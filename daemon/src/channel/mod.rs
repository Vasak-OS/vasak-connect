//! El canal directo teléfono↔escritorio, estilo KDE Connect.
//!
//! Junta las piezas: la identidad TLS ([`identity`]), el transporte mutuo y el
//! enmarcado ([`transport`]), y toda la lógica que se decide sin entorno
//! ([`pure`]). Acá viven el descubrimiento por mDNS, el bucle que acepta
//! conexiones, el manejo de una sesión y el pareo, más la superficie que los
//! métodos de D-Bus de `main` llaman para listar pares, parear, confirmar y
//! desparear.
//!
//! El estado de ejecución del canal cuelga del mismo `State` tras el candado que
//! ya tiene el servicio: los métodos de D-Bus y las tareas del canal lo tocan
//! por ese candado, y nunca lo sostienen mientras esperan un socket.

pub mod identity;
pub mod pure;
pub mod transport;

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use ring::agreement;
use ring::rand::SystemRandom;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::ChildStdout;
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio::time::{interval, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::StreamExt;
use tokio_util::codec::FramedRead;
use tracing::{debug, info, warn};
use vasak_connect_protocol::wire::{
    BatteryStatus, Capability, DeviceKind, FileOffer, InputEvent, MediaAction, Message, PeerInfo,
    PowerAction, ScreencastCodec, ScreencastRequest, PROTOCOL_VERSION,
};
use vasak_connect_protocol::SecondScreenState;

use crate::{notify, screencast, wayfire_ipc, State};
use identity::Identity;
use pure::{
    admit_session, advance_pairing, derive_sas, device_id_from_fingerprint, evaluate_peer_cert,
    keepalive_exhausted, mdns_instance_label, owns_session_slot, parse_peer_txt, sas_commitment,
    self_name, PairingEvent, PairingState, SessionAdmission, TrustDecision,
};
use transport::{peer_fingerprint, read_frame, write_frame, MessageDecoder, SessionError};

/// Numerador de sesiones: le da a cada `handle_session` un id único, para que la
/// limpieza de una sesión vieja no toque la entrada de una de reemplazo.
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(0);

/// Numerador de temporales de descarga: le da a cada archivo entrante un nombre
/// `.part` único y propio, para que dos transferencias a la vez no se pisen y
/// para no derivar el temporal de nada que el par controle.
static NEXT_PART_ID: AtomicU64 = AtomicU64::new(0);

/// Numerador de envíos: da a cada transferencia saliente un id único con el que
/// el panel correlaciona las señales de progreso y de fin.
static NEXT_SEND_ID: AtomicU64 = AtomicU64::new(0);

/// Numerador de flujos de segunda pantalla: le da a cada `ScreencastOffer` un id
/// único con el que se casa su `ScreencastStop`.
static NEXT_SCREENCAST_ID: AtomicU64 = AtomicU64::new(0);

/// Época del permiso maestro de entrada. Se incrementa cada vez que llega un
/// `PermissionChanged` del recurso `input` (ver [`apply_master_input_revocation`]).
///
/// Cierra una carrera (TOCTOU) del corte en vivo: una autorización en vuelo
/// ([`authorize_and_enable_input`]) pudo consultar el permiso **antes** de que la
/// revocación aterrice y traer `Allowed`; sin esto, su `commit` escribiría
/// `Some(true)` **después** del corte y lo reabriría. `authorize_and_enable_input`
/// captura la época al arrancar y [`commit_input_authorization`] se niega a asentar
/// `Some(true)` si la época se movió mientras tanto —lo trata como no disponible—.
static MASTER_INPUT_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Si la escucha de revocación del maestro `input` está **viva** (suscripta y
/// reconciliada). Es una compuerta de salud **fail-closed**: la reconciliación al
/// re-suscribir ([`watch_master_input_once`]) cierra la revocación perdida en el borde,
/// pero NO la ventana **durante** una caída del watch —si `vasak-permissions` está caído,
/// [`spawn_master_input_watch`] reintenta cada [`MASTER_WATCH_REINTENTO`] sin fin y, sin
/// esta compuerta, una sesión `input_granted=Some(true)` seguiría inyectando aunque el
/// maestro se haya revocado (ventana no acotada, CWE-863, el invariante que el gate
/// declaró matar)—.
///
/// Arranca en `false` (ciego): al boot no hay ningún `Some(true)` en memoria, el primer
/// reconcile es no-op y la pone en `true` sub-segundo si el servicio está arriba. Sólo se
/// pone en `true` tras suscribir **y** reconciliar, y vuelve a `false` si el stream se
/// cierra. `admit_input_event` no inyecta y `commit_input_authorization` no asienta
/// `Some(true)` mientras está en `false`. Es un overlay transitorio: no muta
/// `input_granted`, así que al recuperar la salud el reconcile es autoritativo.
static MASTER_WATCH_HEALTHY: AtomicBool = AtomicBool::new(false);

/// Si hay una reconciliación del maestro `input` **en vuelo**: desde que
/// [`apply_master_input_revocation`] arranca el re-check (hasta ~1.5s, sin el candado)
/// hasta que asienta el `input_granted` autoritativo **bajo** el candado.
///
/// Es distinta de [`MASTER_WATCH_HEALTHY`] a propósito: bajar la salud en cada
/// `PermissionChanged` cortaría un arrastre legítimo en cada señal (grants incluidos),
/// reintroduciendo el drop-por-blip. Esta compuerta, en cambio, **no** baja la salud:
/// sólo bloquea los eventos **nuevos** (press, motion, scroll) durante la ventana del
/// re-check, dejando pasar la suelta de un botón ya sostenido para no trabar un arrastre.
/// Cierra la ventana residual tras una revocación **oída**: hasta que el re-check asienta,
/// una sesión `input_granted=Some(true)`+`Granted`+salud `true` todavía pasaría el gate.
/// Se lee en [`admit_input_event`] bajo el mismo candado de `State`; como baja **con** el
/// asentamiento bajo ese candado, al bajar el `input_granted` autoritativo ya está escrito
/// (si revocado, el gate bloquea igual; si concedido, se reanuda) —sin hueco—.
///
/// **Supuesto:** su corrección se apoya en que hay **un solo** watcher
/// ([`spawn_master_input_watch`] se invoca una vez), así que los re-checks corren en serie y
/// nunca hay dos escritores concurrentes de este flag. Dos watchers solapados podrían pisar
/// el `store(false)` de uno con el `store(true)` del otro y reabrir la ventana del primero.
static RECHECK_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Cada cuánto se manda un `Ping` para mantener viva la sesión y notar un corte
/// que el socket todavía no reportó.
const KEEPALIVE: Duration = Duration::from_secs(30);

/// Cuántos `Ping` seguidos sin `Pong` se toleran antes de cerrar la sesión. Una
/// sesión que dejó de contestar no debe quedar colgada ocupando memoria.
const MAX_MISSED_PONGS: u32 = 3;

/// Tope de sesiones abiertas a la vez.
const MAX_CONCURRENT_SESSIONS: usize = 32;

/// Sesiones reservadas para pares de confianza. Un par ya pareado, cuyo
/// certificado fijado verifica, no debe quedar afuera porque un atacante llenó el
/// cupo con sesiones sin parear: las sin parear sólo llegan hasta
/// `MAX_CONCURRENT_SESSIONS - TRUSTED_RESERVE`, y estas quedan para los de
/// confianza.
const TRUSTED_RESERVE: usize = 8;

/// Tope de conexiones a la vez, contando las que todavía no completaron el
/// handshake. Es un techo **antes** de arrancar la tarea de cada conexión, para
/// que un no autenticado no abra muchas dentro de `HANDSHAKE_TIMEOUT`.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Lo que se le da al handshake y al primer `Hello` para completarse. Una
/// conexión que abre el socket y no habla no debe retener una tarea para siempre.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Plazo de una escritura. Un par que manda pero no lee llena el buffer de envío
/// y dejaría una escritura colgada para siempre, con la sesión sin atender el
/// keepalive ni el cierre. Pasado esto, la sesión se da por muerta.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Cuánto puede vivir una sesión sin completar el pareo. Una sesión sin parear que
/// se queda ocupando lugar se cierra: así no se puede tener el cupo lleno de
/// sesiones a medio parear para siempre.
const PAIR_TIMEOUT: Duration = Duration::from_secs(120);
/// Ventana de agrupación de los avisos de pareo entrantes (ver
/// [`allow_pair_prompt`]).
const PAIR_PROMPT_COOLDOWN: Duration = Duration::from_secs(10);

/// Cuánto se espera cada trozo de un archivo entrante antes de dar la
/// transferencia por muerta. Es un plazo de inactividad —se reinicia con cada
/// trozo que llega—, no un tope del total: así un archivo grande por un enlace
/// lento no se corta, pero un par que deja de enviar no deja la tarea colgada.
const PAYLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Cuánto se espera, ya leídos los `size` bytes, a que el par cierre su lado. Un
/// emisor correcto cierra y el `Ok(0)` llega al toque; este plazo corto sólo
/// acota la ventana para notar un cuerpo más largo que el anunciado sin demorar
/// cada transferencia.
const PAYLOAD_TRAILER_GRACE: Duration = Duration::from_secs(3);

/// Tope de transferencias de carga en vuelo a la vez. Cada una mantiene un
/// socket, un temporal y un buffer de 64 KiB vivos (y un par pareado puede
/// mantenerlas con un byte cada tanto), y el semáforo de la sesión de control no
/// las cubre. 4 alcanza para recibir varios archivos a la vez sin dejar que un
/// par abra miles; una de más se rechaza con `FileResult { ok: false }` en vez
/// de encolarse.
const MAX_CONCURRENT_FILE_TRANSFERS: usize = 4;

/// Tope de autorizaciones de energía en vuelo a la vez. Cada acción de energía se
/// resuelve en su propia tarea (para no frenar el bucle de recepción mientras se
/// consulta el permiso), y sin tope un par pareado podría disparar una ráfaga de
/// tareas —y de diálogos de permiso a la vez—. Con una sola a la vez basta:
/// suspender/bloquear es raro y de cara a la persona; una acción de más mientras
/// hay otra en curso se descarta en vez de encolarse.
const MAX_CONCURRENT_POWER_CONTROLS: usize = 1;

/// Cuánto esperar entre dos intentos **fallidos** de crear el inyector de entrada.
/// El daemon puede arrancar antes que el compositor o antes de que la Puerta 1
/// habilite el binario, así que un fallo no puede quedar grabado; pero reintentar
/// la conexión al compositor evento a evento del flujo lo martillaría. Unos
/// segundos entre intentos equilibran recuperarse pronto sin castigar al compositor.
const INJECTOR_RETRY_BACKOFF: Duration = Duration::from_secs(5);

/// Tope de arranques de segunda pantalla en vuelo a la vez. Como la energía, cada
/// pedido se resuelve en su propia tarea (para no frenar el bucle de recepción
/// mientras se consulta el permiso, que puede tener un diálogo abierto), y sin tope
/// un par pareado podría disparar una ráfaga de tareas y de diálogos. Con uno basta:
/// de todos modos se transmite una sola pantalla a la vez; un pedido de más mientras
/// hay otro en curso se descarta en vez de encolarse.
const MAX_CONCURRENT_SECOND_SCREENS: usize = 1;

/// Cuánto se espera a que el teléfono se conecte al puerto del flujo de video antes
/// de darlo por fallido. Mismo criterio que [`SEND_ACCEPT_TIMEOUT`]: el teléfono
/// disca apenas recibe el `ScreencastOffer`, así que es un plazo generoso, no la
/// demora esperada; si el teléfono no se conecta, esto libera el puerto, el helper
/// y la salida headless en vez de dejarlos tomados.
const SCREENCAST_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Tope del largo de un marco de video del helper. Un marco MJPEG de una pantalla
/// grande con poca compresión ronda el MiB; 16 MiB es holgado y acota lo que se
/// reserva a partir del largo que anuncia el helper (que es nuestro, pero igual se
/// valida para no reservar sin límite si se corrompe).
const MAX_SCREENCAST_FRAME: usize = 16 * 1024 * 1024;

/// Plazo de la espera de init acotada del helper de captura: tras armar el flujo se
/// vigila, hasta este plazo, que el helper no muera antes de dar el arranque por
/// bueno. Cierra el hueco que la comprobación inmediata dejaba abierto —un helper
/// que muere **justo después** del chequeo (un exec que falla, la captura de Wayland
/// que no arranca)—, por el que D-Bus podía reportar éxito aunque el flujo nunca
/// transmitiera. No confirma que lleguen marcos: nadie lee el stdout del helper hasta
/// que el teléfono se conecta, así que la única señal disponible acá es que el
/// proceso haya sobrevivido el arranque. Un helper que muera más tarde lo levantan
/// [`screencast::ScreencastBridge::reap`] o la tarea que sirve.
const SCREENCAST_STARTUP_GRACE: Duration = Duration::from_millis(250);

/// Cada cuánto se vuelve a mirar al helper dentro de [`SCREENCAST_STARTUP_GRACE`]. El
/// candado del canal se re-toma sólo para un `try_wait` no bloqueante y se suelta
/// para dormir entre un sondeo y el siguiente, así la espera **no** retiene el estado
/// del canal mientras transcurre el plazo.
const SCREENCAST_STARTUP_POLL: Duration = Duration::from_millis(25);

/// Rango admitido para el lado de la salida headless de la segunda pantalla, en
/// píxeles. El pedido llega de la red (el teléfono) o de un método D-Bus local, y
/// las dimensiones terminan en `wayfire/create-headless-output`: sin acotarlas, un
/// par pareado y con permiso —o una app local— podría pedir `4e9 × 4e9` y hacer que
/// el compositor intente asignar y colapse (DoS de la sesión). Un panel de teléfono
/// no pasa de ~3200×1440; 16384 es un tope duro holgado por si entra un escritorio.
const SCREENCAST_MIN_SIDE: u32 = 1;
const SCREENCAST_MAX_SIDE: u32 = 16384;

/// Tope del **área** de la salida headless, en píxeles. Acota la memoria por marco
/// aunque cada lado esté en rango (16384×16384 = ~268 Mpx = ~800 MiB de RGB sin
/// comprimir: un DoS de memoria). 8192×4608 ≈ 37,7 Mpx cubre de sobra una pantalla de
/// teléfono o un escritorio grande.
const SCREENCAST_MAX_AREA: u64 = 8192 * 4608;

/// Rango admitido para el refresco pedido, en milihercios (60000 = 60 Hz). Acota un
/// refresco absurdo que se usa como **cadencia del stream** (no se fija el modo de la
/// salida; eso lo da Wayfire por defecto, ver least-privilege): de 1 Hz a 360 Hz.
const SCREENCAST_MIN_REFRESH_MHZ: u32 = 1_000;
const SCREENCAST_MAX_REFRESH_MHZ: u32 = 360_000;

/// Versión de protocolo mínima que entiende la segunda pantalla: se introdujo en la
/// 5 ([`PROTOCOL_VERSION`]). Desde que el `Hello` admite un rango de versiones (piso
/// [`pure::MIN_COMPATIBLE_PROTOCOL_VERSION`], hoy también 5), un par conectado es por
/// fuerza `>= 5`, así que este gate siempre se cumple; se queda explícito para que el
/// `ScreencastOffer` —que sólo el escritorio manda— nunca llegue a un par por debajo
/// de la 5 si mañana el piso baja.
const SCREENCAST_MIN_PROTOCOL_VERSION: u16 = 5;

/// Tope del largo del `request_id` que manda el teléfono. Es un token de correlación
/// opaco —un UUID ronda los 36 caracteres—, así que no necesita ser grande. Un par
/// pareado que mande uno sobre-largo se trata como si no lo hubiera mandado (`None`):
/// acota lo que el escritorio retiene y refleja, por consistencia con el tope de
/// [`pure::sanitize_peer_name`] sobre otras cadenas controladas por el par. El tope de
/// marco ya acota el mensaje entero; esto es defensa en profundidad sobre el campo.
const SCREENCAST_MAX_REQUEST_ID_LEN: usize = 128;

/// Cuánto se espera a que el par se conecte al puerto de carga de un envío antes
/// de darlo por fallido. Un par pareado disca apenas recibe el `FileOffer` (como
/// hace la recepción de este lado), así que es un plazo generoso, no la demora
/// esperada; si el par rechaza el archivo nunca se conecta, y este plazo es lo que
/// libera el puerto y el permiso en vez de dejarlos tomados para siempre.
const SEND_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Plazo de cada llamada D-Bus del control de reproducción. El brazo de
/// `MediaControl` se `await`ea dentro del bucle de la sesión, así que un
/// reproductor MPRIS que posee su nombre pero deja de contestar colgaría el
/// keepalive y el cierre de esa sesión. Con techo, la llamada falla sola y la
/// sesión sigue; corto, porque contestar un control de transporte es inmediato.
const MPRIS_CALL_TIMEOUT: Duration = Duration::from_secs(2);

/// Plazo de la llamada D-Bus a `login1` para suspender o bloquear. Como el
/// control de reproducción, se `await`ea dentro del bucle de la sesión, así que
/// un `login1` que no contesta lo colgaría; con techo, la acción falla sola y la
/// sesión sigue. Es el permiso (no esta llamada) el que puede tardar porque hay
/// una persona leyendo un diálogo, y ése ya tiene su propio plazo en `permiso`.
const POWER_CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Cada cuántos bytes servidos se emite una señal de progreso. Emitir por cada
/// trozo de 64 KiB haría decenas de miles de señales para un archivo grande; un
/// escalón de 1 MiB basta para una barra fluida sin inundar D-Bus. El progreso
/// final (los `size` bytes) se emite siempre, caiga donde caiga el escalón.
const PROGRESS_STEP: u64 = 1024 * 1024;

/// Lo que un par anunció por mDNS y dónde alcanzarlo.
pub struct Discovered {
    pub peer: PeerInfo,
    pub address: SocketAddr,
    /// El nombre completo del servicio mDNS, para poder sacar la entrada cuando el
    /// par desaparece sin cortar su `device_id` por bytes.
    pub fullname: String,
}

/// Lo que se le puede mandar a una sesión en curso desde afuera (desde un método
/// de D-Bus): un mensaje, o la orden de cerrar.
enum Outbound {
    Send(Message),
    Shutdown,
}

/// Una sesión abierta con un par.
pub struct Session {
    pub name: String,
    pub kind: DeviceKind,
    /// La huella del certificado del par en esta sesión, para fijarla si se
    /// confirma el pareo sin volver a bajar a la capa de TLS.
    pub fingerprint: String,
    /// La IP del par en esta sesión. Es a donde se disca el puerto de carga de un
    /// `FileOffer` (el par se saca de `discovered` al abrir la sesión, así que su
    /// dirección se guarda acá).
    peer_ip: IpAddr,
    pub paired: bool,
    /// El estado del pareo de esta sesión. Toda la lógica pasa por
    /// [`advance_pairing`]: fijar al par depende de este estado, no de un mensaje
    /// suelto que mande el par.
    pair: PairingState,
    /// La clave DH efímera propia de este pareo (RFC 6189), generada al iniciar o
    /// al recibir el `PairRequest`. Se **consume** (`take`) al computar el secreto
    /// compartido, así no se reusa; `None` fuera de un pareo en curso.
    dh_secret: Option<agreement::EphemeralPrivateKey>,
    /// Nuestra clave pública DH en bytes crudos, para revelarla y para derivar el
    /// SAS con el orden canónico. Vacía fuera de un pareo en curso.
    dh_public: Vec<u8>,
    /// Id único de esta sesión. Distingue una sesión de su reemplazo para que la
    /// limpieza de la vieja no borre la entrada de la nueva.
    session_id: u64,
    /// Última batería que empujó el par, ya recortada a 0–100. `None` hasta el
    /// primer empuje. Deja que la pantalla de ajustes la consulte sin esperar al
    /// próximo evento.
    battery: Option<BatteryStatus>,
    /// Si el teléfono puede controlar la entrada en **esta** sesión, cacheado tras
    /// consultar el permiso `input` una sola vez. `None` hasta la primera consulta,
    /// `Some(true)` concedido, `Some(false)` denegado o no consultable. La entrada
    /// es un flujo y no puede abrir un diálogo por cada evento, así que la decisión
    /// se guarda por sesión; cerrar la sesión la olvida y se vuelve a preguntar.
    input_granted: Option<bool>,
    /// Si hay una consulta del permiso `input` en vuelo para esta sesión. Evita
    /// spawnear una tarea —y abrir otro diálogo— por cada evento mientras la
    /// persona todavía no contestó el primero.
    input_authorizing: bool,
    /// Los botones del puntero que **esta** sesión dejó apretados (los que ruteó al
    /// inyector sin su suelta). Es la cuenta por sesión del estado apretado,
    /// **desacoplada** de [`Session::input_granted`]: decide si al cerrar, reemplazar
    /// o resetearle el grant a la sesión hay que pedirle al inyector que suelte, aun
    /// cuando una revocación o un reemplazo ya dejaron el cache en `None`. El inyector
    /// es compartido y la suelta sigue siendo global (la suelta por par queda
    /// pendiente, ver el PR); acá sólo se decide **cuándo** pedirla.
    held_buttons: crate::input_inject::PressedButtons,
    outbound: mpsc::UnboundedSender<Outbound>,
}

/// Órdenes para la tarea del canal, que es la única que abre conexiones salientes.
enum Command {
    /// Conectarse a un par descubierto y pedirle pareo.
    RequestPairing(String),
}

/// El estado de ejecución del canal, tras el candado de `State`.
pub struct ChannelRuntime {
    pub identity: Arc<Identity>,
    pub name: String,
    pub discovered: HashMap<String, Discovered>,
    sessions: HashMap<String, Session>,
    commands: mpsc::UnboundedSender<Command>,
    /// Acota las transferencias de carga en vuelo (ver
    /// [`MAX_CONCURRENT_FILE_TRANSFERS`]). Cada recepción toma un permiso antes de
    /// spawnear y lo suelta al terminar.
    file_transfers: Arc<Semaphore>,
    /// Acota las autorizaciones de energía en vuelo (ver
    /// [`MAX_CONCURRENT_POWER_CONTROLS`]). El brazo de `PowerControl` toma un
    /// permiso antes de spawnear la tarea de autorización, y ésta lo sostiene
    /// hasta terminar.
    power_controls: Arc<Semaphore>,
    /// El inyector de entrada del KVM (puntero virtual de Wayland). Se crea una
    /// sola vez, la primera vez que un par pareado y con permiso manda un evento:
    /// hay un solo puntero del sistema, así que lo comparten todas las sesiones.
    /// `None` hasta ese momento, o si no se pudo crear, o si murió con el
    /// compositor. Una sesión ya concedida que lo encuentra en `None` dispara una
    /// recreación con guarda (ver `input_injector_creating`), así que un fallo
    /// temprano —el daemon puede arrancar antes que el compositor o antes de que la
    /// Puerta 1 habilite el binario— **no** queda grabado para toda la corrida.
    input_injector: Option<crate::input_inject::InputInjector>,
    /// Si hay una creación del inyector en vuelo. Guarda contra spawnear una tarea
    /// de creación —y abrir otra conexión al compositor— por **cada** evento del
    /// flujo mientras la anterior todavía no terminó.
    input_injector_creating: bool,
    /// Cuándo fue el último intento de creación **fallido**, para frenar los
    /// reintentos con un backoff de unos segundos en vez de martillar al compositor
    /// evento a evento. Se **limpia** en cada creación exitosa: un inyector que
    /// murió después se recrea enseguida, sin arrastrar el backoff de un fallo viejo.
    input_injector_last_attempt: Option<Instant>,
    /// La próxima generación a asignarle a un inyector. Incrementa en cada intento
    /// de creación (reservada bajo el candado), así dos creaciones nunca comparten
    /// generación y un olvido tardío no puede pisar un inyector nuevo.
    next_injector_generation: u64,
    /// Acota los arranques de segunda pantalla en vuelo (ver
    /// [`MAX_CONCURRENT_SECOND_SCREENS`]). El brazo de `ScreencastRequest` toma un
    /// permiso antes de spawnear la tarea de autorización, y ésta lo sostiene hasta
    /// terminar de arrancar o fallar.
    second_screens: Arc<Semaphore>,
    /// Cuándo se mostró el último aviso de pareo entrante. Global a propósito: un
    /// par sin parear puede disparar el handshake a repetición y ciclar certs para
    /// reaparecer como sesiones nuevas, así que el throttle no puede ser por par.
    last_pair_prompt: Option<Instant>,
    /// La conexión de D-Bus del servicio, para que las tareas que arranca el canal
    /// (p. ej. servir un archivo saliente) emitan sus señales sin que el método de
    /// D-Bus tenga que recibir la conexión como parámetro. La pone `run`; es `None`
    /// sólo en pruebas, que construyen el runtime sin bus.
    connection: Option<zbus::Connection>,
}

impl ChannelRuntime {
    /// Una línea por par para la pantalla de ajustes y el panel: id, nombre,
    /// categoría, huella, si está pareado y si está conectado ahora. Une lo
    /// descubierto, lo conectado y lo pareado, sin repetir un par que esté en más
    /// de una lista.
    pub fn peer_rows(&self, registry: &crate::registry::Registry) -> Vec<PeerRow> {
        let mut rows: HashMap<String, PeerRow> = HashMap::new();

        for (device_id, discovered) in &self.discovered {
            rows.insert(device_id.clone(), PeerRow::from_peer(&discovered.peer));
        }
        for (device_id, session) in &self.sessions {
            let row = rows.entry(device_id.clone()).or_insert_with(|| PeerRow {
                device_id: device_id.clone(),
                name: session.name.clone(),
                kind: session.kind.as_str().to_string(),
                fingerprint: session.fingerprint.clone(),
                paired: false,
                connected: false,
            });
            row.connected = true;
            if row.fingerprint.is_empty() {
                row.fingerprint = session.fingerprint.clone();
            }
        }
        for (device_id, known) in registry.paired_peers() {
            let row = rows.entry(device_id.clone()).or_insert_with(|| PeerRow {
                device_id: device_id.clone(),
                name: known.display_name().to_string(),
                kind: DeviceKind::Unknown.as_str().to_string(),
                fingerprint: known.fingerprint.clone(),
                paired: true,
                connected: false,
            });
            row.paired = true;
        }

        rows.into_values().collect()
    }

    /// Pide parear con un par. Vale tanto para uno descubierto (hay que discar)
    /// como para uno que ya tiene una sesión abierta sin parear (el pareo va por
    /// esa sesión): si no, un par entrante sin parear no podría iniciar el pareo, y
    /// uno saliente rechazado no podría reintentar. Devuelve si se conocía el par.
    pub fn request_pairing(&self, device_id: &str) -> bool {
        if !self.discovered.contains_key(device_id) && !self.sessions.contains_key(device_id) {
            return false;
        }
        self.commands
            .send(Command::RequestPairing(device_id.to_string()))
            .is_ok()
    }

    /// Manda un mensaje a una sesión abierta, si existe.
    fn send_to(&self, device_id: &str, message: Message) -> bool {
        match self.sessions.get(device_id) {
            Some(session) => session.outbound.send(Outbound::Send(message)).is_ok(),
            None => false,
        }
    }

    /// Manda un mensaje a cada par pareado y conectado. Devuelve a cuántos llegó.
    /// Es el camino del portapapeles saliente: lo que se copió en el escritorio va
    /// a los teléfonos de confianza, nunca a uno sin parear ni sólo descubierto.
    fn broadcast_paired(&self, message: Message) -> u32 {
        self.sessions
            .values()
            .filter(|session| session.paired)
            .filter(|session| {
                session
                    .outbound
                    .send(Outbound::Send(message.clone()))
                    .is_ok()
            })
            .count() as u32
    }

    /// Cierra una sesión abierta, si existe.
    fn shutdown(&self, device_id: &str) {
        if let Some(session) = self.sessions.get(device_id) {
            let _ = session.outbound.send(Outbound::Shutdown);
        }
    }
}

/// Una fila de par para D-Bus, aplanada a tipos simples.
pub struct PeerRow {
    pub device_id: String,
    pub name: String,
    pub kind: String,
    pub fingerprint: String,
    pub paired: bool,
    pub connected: bool,
}

impl PeerRow {
    fn from_peer(peer: &PeerInfo) -> Self {
        PeerRow {
            device_id: peer.device_id.clone(),
            name: peer.name.clone(),
            kind: peer.kind.as_str().to_string(),
            fingerprint: peer.fingerprint.clone(),
            paired: false,
            connected: false,
        }
    }
}

/// Lee el nombre del equipo de `/etc/hostname`, con la regla pura de
/// [`self_name`] para el caso vacío o ausente.
async fn read_self_name() -> String {
    let contents = tokio::fs::read_to_string("/etc/hostname").await.ok();
    self_name(contents.as_deref())
}

/// Las capacidades que el escritorio anuncia en su `Hello`. Hoy, el control de
/// entrada del KVM: el escritorio siempre puede inyectar (tiene el inyector wlr), así
/// que la disponibilidad del KVM la termina de decidir que el **par** también anuncie
/// [`Capability::Input`] (ver [`pure::capability_negotiated`]). Se cachea una sola vez
/// para no reconstruir el conjunto en el camino caliente de la entrada.
fn own_capabilities() -> &'static BTreeSet<Capability> {
    static OWN_CAPABILITIES: std::sync::OnceLock<BTreeSet<Capability>> = std::sync::OnceLock::new();
    OWN_CAPABILITIES.get_or_init(|| BTreeSet::from([Capability::Input]))
}

/// Nuestra propia tarjeta de presentación, a partir de la identidad y el nombre.
fn own_peer_info(identity: &Identity, name: &str) -> PeerInfo {
    PeerInfo {
        device_id: identity.device_id.clone(),
        name: name.to_string(),
        kind: DeviceKind::Desktop,
        protocol_version: PROTOCOL_VERSION,
        fingerprint: identity.fingerprint.clone(),
        capabilities: own_capabilities().clone(),
    }
}

/// Arranca el canal: carga la identidad, publica el anuncio mDNS, escucha
/// conexiones TLS y atiende las órdenes de pareo.
///
/// Si la identidad no se puede cargar ni crear (sin llavero, sin config), el
/// canal no arranca y se registra el motivo: el resto del servicio (adb, cámara,
/// ventanas) sigue funcionando. Un canal roto no tira el teléfono por USB.
pub async fn run(connection: zbus::Connection, state: Arc<Mutex<State>>) {
    let identity = match identity::load_or_create().await {
        Ok(identity) => Arc::new(identity),
        Err(err) => {
            warn!(%err, "no se pudo preparar la identidad TLS: el canal de red queda apagado");
            return;
        }
    };

    let name = read_self_name().await;
    info!(device_id = %identity.device_id, %name, "identidad del canal lista");

    let server_cfg = match transport::server_config(&identity) {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            warn!(%err, "configuración TLS de servidor inválida: canal apagado");
            return;
        }
    };
    let client_cfg = match transport::client_config(&identity) {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            warn!(%err, "configuración TLS de cliente inválida: canal apagado");
            return;
        }
    };

    let listener = match TcpListener::bind(("0.0.0.0", 0)).await {
        Ok(listener) => listener,
        Err(err) => {
            warn!(%err, "no se pudo abrir el puerto del canal: canal apagado");
            return;
        }
    };
    let port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(err) => {
            warn!(%err, "no se pudo leer el puerto del canal: canal apagado");
            return;
        }
    };

    let (command_tx, mut command_rx) = mpsc::unbounded_channel::<Command>();

    {
        let mut guard = state.lock().await;
        guard.channel = Some(ChannelRuntime {
            identity: identity.clone(),
            name: name.clone(),
            discovered: HashMap::new(),
            sessions: HashMap::new(),
            commands: command_tx,
            file_transfers: Arc::new(Semaphore::new(MAX_CONCURRENT_FILE_TRANSFERS)),
            power_controls: Arc::new(Semaphore::new(MAX_CONCURRENT_POWER_CONTROLS)),
            input_injector: None,
            input_injector_creating: false,
            input_injector_last_attempt: None,
            next_injector_generation: 0,
            second_screens: Arc::new(Semaphore::new(MAX_CONCURRENT_SECOND_SCREENS)),
            last_pair_prompt: None,
            connection: Some(connection.clone()),
        });
    }

    // El descubrimiento por mDNS: anunciarse y navegar. Vive en su propia tarea
    // porque `mdns-sd` entrega los eventos por un canal propio.
    spawn_discovery(&identity, &name, port, state.clone(), connection.clone());

    // Escucha `PermissionChanged` del servicio de permisos para cortar la entrada EN
    // VIVO cuando se revoca el maestro `input` (CWE-863). En su propia tarea y
    // resiliente: si el servicio no está, reintenta y el canal arranca igual.
    spawn_master_input_watch(state.clone());

    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);

    // Techo de conexiones a la vez, incluidas las que todavía no completaron el
    // handshake. El permiso se toma **antes** de arrancar la tarea y se retiene
    // mientras dura la conexión, así un no autenticado no puede abrir muchas.
    let connections = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    info!(port, "canal escuchando");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, addr)) => {
                        let Ok(permit) = connections.clone().try_acquire_owned() else {
                            debug!(%addr, "tope de conexiones del canal alcanzado: se descarta");
                            continue;
                        };
                        debug!(%addr, "conexión entrante al canal");
                        let acceptor = acceptor.clone();
                        let state = state.clone();
                        let connection = connection.clone();
                        tokio::spawn(async move {
                            // El permiso se suelta al terminar la tarea: acota las
                            // conexiones en vuelo, no sólo las sesiones ya armadas.
                            let _permit = permit;
                            // El handshake tiene un plazo: una conexión que abre el
                            // socket y no completa el TLS no debe retener la tarea.
                            match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                                Ok(Ok(tls)) => {
                                    let (_, server_conn) = tls.get_ref();
                                    let fingerprint = peer_fingerprint(server_conn.peer_certificates());
                                    handle_session(tls, fingerprint, addr, false, state, connection).await;
                                }
                                Ok(Err(err)) => debug!(%err, "handshake entrante fallido"),
                                Err(_) => debug!("handshake entrante sin completar a tiempo"),
                            }
                        });
                    }
                    Err(err) => warn!(%err, "fallo al aceptar una conexión"),
                }
            }

            Some(command) = command_rx.recv() => {
                match command {
                    Command::RequestPairing(device_id) => {
                        // Si ya hay una sesión abierta con ese par, el pareo va por
                        // ella (por la máquina de pareo, no mandando a mano). Se mira
                        // **antes** que la dirección descubierta: un par conectado se
                        // saca de `discovered`, así que si no se mirara primero no se
                        // podría parear a través de una sesión ya abierta.
                        let session_peer = {
                            let guard = state.lock().await;
                            guard.channel.as_ref()
                                .and_then(|ch| ch.sessions.get(&device_id))
                                .map(|s| (s.fingerprint.clone(), s.name.clone()))
                        };
                        if let Some((peer_fp, peer_name)) = session_peer {
                            // Genera la clave DH efímera, se compromete a ella y manda
                            // el `PairRequest`. El SAS se mostrará recién al recibir la
                            // clave del par.
                            if let Some(action) = begin_initiate(&state, &device_id).await {
                                apply_pairing_over_outbound(
                                    action, &device_id, &peer_name, &peer_fp, &state, &connection,
                                )
                                .await;
                            }
                            continue;
                        }

                        // Si no hay sesión, hace falta la dirección descubierta para
                        // discar.
                        let address = {
                            let guard = state.lock().await;
                            guard.channel.as_ref()
                                .and_then(|ch| ch.discovered.get(&device_id))
                                .map(|d| d.address)
                        };
                        let Some(address) = address else { continue };
                        let Ok(permit) = connections.clone().try_acquire_owned() else {
                            debug!(%device_id, "tope de conexiones alcanzado: no se puede discar ahora");
                            continue;
                        };

                        let connector = connector.clone();
                        let state = state.clone();
                        let connection = connection.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(err) = dial_and_pair(connector, address, state, connection).await {
                                debug!(%err, %address, "no se pudo parear con el par");
                            }
                        });
                    }
                }
            }
        }
    }
}

/// Se conecta a un par y corre la sesión pidiendo pareo.
///
/// El connect TCP y el handshake TLS tienen un plazo: un par descubierto que
/// acepta el TCP pero nunca completa el TLS, de otro modo, dejaría esta tarea
/// colgada para siempre —y `unpair_peer` no la podría cerrar porque todavía no
/// hay sesión—. El plazo cubre sólo el armado; la sesión activa posterior tiene
/// sus propios cierres (keepalive, cierre de escritura).
async fn dial_and_pair(
    connector: TlsConnector,
    address: SocketAddr,
    state: Arc<Mutex<State>>,
    connection: zbus::Connection,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // El nombre del servidor en el TLS no se valida (no hay CA, se fija la
    // huella), pero rustls pide uno bien formado.
    let server_name = rustls_pki_types::ServerName::try_from("vasak-connect")?.to_owned();
    let tls = timeout(HANDSHAKE_TIMEOUT, async {
        let tcp = TcpStream::connect(address).await?;
        connector.connect(server_name, tcp).await
    })
    .await
    .map_err(|_| "el par no completó la conexión a tiempo")??;
    let (_, client_conn) = tls.get_ref();
    let fingerprint = peer_fingerprint(client_conn.peer_certificates());
    handle_session(tls, fingerprint, address, true, state, connection).await;
    Ok(())
}

/// El resultado de intentar dar de alta la sesión de un par en el registro.
enum SessionRegistration {
    /// Se dio de alta. `paired` es la confianza decidida **bajo el mismo candado**
    /// que la inserción, no una lectura anterior que un desapareo pudo invalidar.
    Admitted { paired: bool },
    /// Un par pareado presentó **otra** huella: se rechaza (posible intermediario o
    /// aparato reaprovisionado).
    RejectedUntrusted,
    /// Se alcanzó el tope de sesiones del canal.
    RejectedFull,
    /// No hay canal activo.
    NoChannel,
}

/// Da de alta la sesión de un par de forma **atómica respecto de `unpin_peer`**.
///
/// Lee la huella fijada, decide la confianza (`paired`) y da de alta la sesión bajo
/// el **mismo** préstamo mutable de `State`, sin soltar el candado en el medio. Esa
/// atomicidad es lo que cierra el TOCTOU de pareo: si la decisión se tomara con un
/// candado y la inserción con otro, un `unpin_peer` concurrente podría colarse en la
/// ventana y dejar entrar una sesión con `paired = true` rancio —la huella ya no está
/// fijada, pero la sesión queda de confianza y habilita el portapapeles
/// (`broadcast_paired`) y la 2ª pantalla—. Leyendo la huella acá, el desapareo o es
/// antes (y la sesión entra sin parear) o es después (y los caminos de desapareo, que
/// toman el candado, marcan la sesión viva como no pareada y la cierran).
///
/// El tope de sesiones acota el gasto de memoria; un par que reconecta con el mismo
/// certificado **reemplaza** su sesión en vez de sumar una, y para que eso acote de
/// verdad hay que terminar la sesión vieja —si no, su tarea queda colgada hasta agotar
/// el keepalive—. Las sesiones sin parear sólo llegan hasta `MAX - TRUSTED_RESERVE`:
/// así un atacante no puede llenar el cupo con sesiones sin parear y dejar afuera a un
/// par de confianza, que sí puede usar hasta `MAX`.
#[allow(clippy::too_many_arguments)]
fn register_peer_session(
    state: &mut State,
    device_id: &str,
    fingerprint: &str,
    name: &str,
    kind: DeviceKind,
    peer_ip: IpAddr,
    session_id: u64,
    out_tx: mpsc::UnboundedSender<Outbound>,
) -> SessionRegistration {
    // Decisión de confianza contra la huella fijada, leída bajo este mismo candado.
    let pinned = state
        .registry
        .peer_fingerprint(device_id)
        .map(str::to_string);
    let decision = evaluate_peer_cert(fingerprint, pinned.as_deref());
    if decision == TrustDecision::Reject {
        return SessionRegistration::RejectedUntrusted;
    }
    let paired = decision == TrustDecision::Trusted;
    let effective_max = if paired {
        MAX_CONCURRENT_SESSIONS
    } else {
        MAX_CONCURRENT_SESSIONS - TRUSTED_RESERVE
    };

    let Some(ch) = state.channel.as_mut() else {
        return SessionRegistration::NoChannel;
    };
    match admit_session(
        ch.sessions.contains_key(device_id),
        ch.sessions.len(),
        effective_max,
    ) {
        SessionAdmission::Reject => return SessionRegistration::RejectedFull,
        SessionAdmission::Replace => {
            // Terminar la sesión vieja antes de poner la nueva. Su tarea sale del
            // bucle al recibir `Shutdown`; su limpieza no tocará esta entrada porque
            // compara el id de sesión.
            //
            // Si la vieja dejó un botón apretado, soltarlo **acá**, antes de pisar su
            // entrada: su tarea, al correr la limpieza, fallará el chequeo de propiedad
            // (la ranura ya es de la nueva) y **saltará** la suelta, y la nueva entra
            // con el registro de botones vacío. Sin esto el botón quedaría trabado.
            if let Some(old) = ch.sessions.get(device_id) {
                let _ = old.outbound.send(Outbound::Shutdown);
                if old.held_buttons.any_pressed() {
                    if let Some(injector) = ch.input_injector.as_ref() {
                        injector.sink().request_release_all();
                    }
                }
            }
        }
        SessionAdmission::Admit => {}
    }
    ch.discovered.remove(device_id);
    ch.sessions.insert(
        device_id.to_string(),
        Session {
            name: name.to_string(),
            kind,
            fingerprint: fingerprint.to_string(),
            peer_ip,
            paired,
            pair: PairingState::Idle,
            dh_secret: None,
            dh_public: Vec::new(),
            session_id,
            battery: None,
            input_granted: None,
            input_authorizing: false,
            held_buttons: crate::input_inject::PressedButtons::default(),
            outbound: out_tx,
        },
    );
    SessionRegistration::Admitted { paired }
}

/// Atiende una sesión TLS ya establecida, venga de donde venga.
///
/// Intercambia `Hello`, decide la confianza y corre el bucle de la sesión:
/// `Ping`/`Pong` para mantenerla viva, y el pareo. Las decisiones salen de
/// [`pure`]; acá está sólo el movimiento de mensajes y el estado compartido.
async fn handle_session<S>(
    tls: S,
    fingerprint: Option<String>,
    peer_addr: SocketAddr,
    initiate_pair: bool,
    state: Arc<Mutex<State>>,
    connection: zbus::Connection,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Some(fingerprint) = fingerprint else {
        debug!("el par no presentó certificado: se descarta");
        return;
    };

    let (mut reader, mut writer) = tokio::io::split(tls);

    // Identidad propia para el Hello.
    let own = {
        let guard = state.lock().await;
        let Some(ch) = guard.channel.as_ref() else {
            return;
        };
        own_peer_info(&ch.identity, &ch.name)
    };

    if send_with_deadline(&mut writer, &Message::Hello(own.clone()))
        .await
        .is_err()
    {
        debug!("no se pudo enviar el Hello");
        return;
    }

    // El `Hello` tiene un plazo: una conexión que abre el socket y no habla no
    // debe retener esta tarea para siempre.
    let peer = match timeout(HANDSHAKE_TIMEOUT, read_frame(&mut reader)).await {
        Ok(Ok(Message::Hello(peer))) => peer,
        Ok(Ok(other)) => {
            debug!(?other, "el primer mensaje no fue un Hello");
            return;
        }
        Ok(Err(err)) => {
            debug!(%err, "no llegó el Hello del par");
            return;
        }
        Err(_) => {
            debug!("el par no mandó el Hello a tiempo");
            return;
        }
    };

    if let Err(err) = pure::verify_hello(&peer, &fingerprint) {
        debug!(%err, "Hello rechazado");
        return;
    }

    // El nombre lo elige el par, sin parear todavía, y va a un aviso del sistema
    // y a la UI de ajustes: se acota y se limpia antes de usarlo en cualquier lado.
    let mut peer = peer;
    peer.name = pure::sanitize_peer_name(&peer.name);

    // El `device_id` se deriva de la huella del certificado, **no** se toma el que
    // el par declara: así la identidad con la que se lo recuerda y se decide la
    // confianza queda atada al certificado, no a un campo que el par elige.
    let device_id = device_id_from_fingerprint(&fingerprint);

    // Dar de alta la sesión bajo un **único** candado que cubre tanto la decisión
    // de confianza como la inserción en el registro: así son atómicas respecto de
    // `unpin_peer`. Un desapareo concurrente (local o del par) no puede colarse
    // entre leer la huella fijada y el alta, que es la ventana por la que una sesión
    // entraba con `paired` rancio —y con eso habilitaba el portapapeles
    // (`broadcast_paired`) y la 2ª pantalla—. Ver `register_peer_session`.
    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outbound>();
    let paired = {
        let mut guard = state.lock().await;
        match register_peer_session(
            &mut guard,
            &device_id,
            &fingerprint,
            &peer.name,
            peer.kind,
            peer_addr.ip(),
            session_id,
            out_tx,
        ) {
            SessionRegistration::RejectedUntrusted => {
                warn!(%device_id, "un par pareado presentó otro certificado: se rechaza");
                return;
            }
            SessionRegistration::RejectedFull => {
                warn!(%device_id, "se alcanzó el tope de sesiones del canal: se rechaza");
                return;
            }
            SessionRegistration::NoChannel => return,
            SessionRegistration::Admitted { paired } => paired,
        }
    };
    emit_peer_changed(&connection).await;
    info!(%device_id, paired, "sesión del canal abierta");

    // Si somos nosotros los que iniciamos el pareo, pedirlo ahora: se genera la
    // clave DH efímera, se manda el compromiso, y el SAS se muestra al recibir la
    // clave del par.
    if initiate_pair && !paired {
        if let Some(action) = begin_initiate(&state, &device_id).await {
            apply_pairing_over_writer(
                action,
                &device_id,
                &peer.name,
                &fingerprint,
                &mut writer,
                &state,
                &connection,
            )
            .await;
        }
    }

    // El bucle lee con un `FramedRead`: es cancel-safe, así que un `select!` que
    // gana con otro brazo a mitad de un marco no pierde los bytes ya leídos
    // —cosa que `read_frame` (dos `read_exact`) sí haría, corrompiendo el flujo—.
    let mut frames = FramedRead::new(reader, MessageDecoder);

    let mut keepalive = interval(KEEPALIVE);
    keepalive.tick().await; // el primer tick es inmediato; lo descartamos
    let mut missed_pongs: u32 = 0;

    // Plazo para completar el pareo: una sesión que se queda sin parear ocupando
    // lugar se cierra. Una vez pareada, el plazo se corre muy lejos y no vuelve a
    // disparar.
    let pair_deadline = tokio::time::sleep(PAIR_TIMEOUT);
    tokio::pin!(pair_deadline);

    loop {
        tokio::select! {
            incoming = frames.next() => {
                match incoming {
                    // El `Pong` es la respuesta al keepalive: pone a cero la cuenta
                    // de los que faltan. Se mira acá, en el bucle, porque la cuenta
                    // vive acá.
                    Some(Ok(Message::Pong)) => { missed_pongs = 0; }
                    Some(Ok(message)) => {
                        if !handle_message(message, &device_id, session_id, &peer, &own.fingerprint, &fingerprint, &mut writer, &state, &connection).await {
                            break;
                        }
                    }
                    Some(Err(err)) => {
                        debug!(%device_id, %err, "error de sesión: se cierra");
                        break;
                    }
                    None => {
                        debug!(%device_id, "el par cerró la sesión");
                        break;
                    }
                }
            }

            Some(out) = out_rx.recv() => {
                match out {
                    Outbound::Send(message) => {
                        if send_with_deadline(&mut writer, &message).await.is_err() {
                            break;
                        }
                    }
                    Outbound::Shutdown => break,
                }
            }

            _ = keepalive.tick() => {
                // Si el par no contestó los últimos `Ping`, se da por caído y se
                // cierra en vez de seguir mandando a una sesión muerta.
                if keepalive_exhausted(missed_pongs, MAX_MISSED_PONGS) {
                    debug!(%device_id, "el par dejó de contestar el keepalive: se cierra");
                    break;
                }
                if send_with_deadline(&mut writer, &Message::Ping).await.is_err() {
                    break;
                }
                missed_pongs += 1;
            }

            _ = &mut pair_deadline => {
                // Se cierra si todavía no completó el pareo; si ya está pareada, el
                // plazo se desactiva corriéndolo muy lejos.
                let still_unpaired = {
                    let guard = state.lock().await;
                    guard.channel.as_ref()
                        .and_then(|ch| ch.sessions.get(&device_id))
                        .map(|s| !s.paired)
                        .unwrap_or(true)
                };
                if still_unpaired {
                    debug!(%device_id, "la sesión no completó el pareo a tiempo: se cierra");
                    break;
                }
                pair_deadline.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(86_400));
            }
        }
    }

    // Limpieza al cerrar. Se borra la entrada **sólo si sigue siendo la de esta
    // sesión**: si entró una de reemplazo con el mismo `device_id`, su entrada es
    // otra (otro `session_id`) y no hay que borrarla acá, o la sesión viva quedaría
    // inalcanzable.
    {
        let mut guard = state.lock().await;
        if let Some(ch) = guard.channel.as_mut() {
            let current = ch.sessions.get(&device_id).map(|s| s.session_id);
            if owns_session_slot(current, session_id) {
                // Si esta sesión dejó un botón apretado pudo cerrarse a mitad de un
                // clic (el teléfono se desconectó). El inyector es compartido y su
                // `recv` sólo corta al soltar el canal, así que hay que pedirle que
                // suelte ahora, o el botón queda trabado (arrastre eterno). Se decide
                // por el registro por sesión, no por el cache de autorización: una
                // revocación o un reemplazo pudieron dejarlo en `None` con el botón
                // todavía apretado.
                let release = ch
                    .sessions
                    .get(&device_id)
                    .is_some_and(|s| s.held_buttons.any_pressed());
                ch.sessions.remove(&device_id);
                if release {
                    if let Some(injector) = ch.input_injector.as_ref() {
                        injector.sink().request_release_all();
                    }
                }
            }
        }
    }
    // Si **esta** sesión tenía una segunda pantalla, se corta: su destino (el
    // teléfono) se fue, y el puente seguiría reportándose ocupado y la salida
    // headless tomada. Se acota al `session_id`: si entró una conexión de reemplazo
    // con el mismo `device_id` y arrancó su propia pantalla, no hay que cortarle el
    // flujo a la que nos reemplazó.
    stop_screencast_if_device_and_session(&state, &connection, &device_id, session_id).await;
    emit_peer_changed(&connection).await;
    info!(%device_id, "sesión del canal cerrada");
}

/// Escribe un marco con un plazo. Un par que manda pero no lee llena el buffer de
/// envío y, sin plazo, dejaría esta escritura colgada para siempre, con la sesión
/// sin atender el keepalive ni el `Shutdown` del reemplazo —y su tarea y su socket
/// vivos fuera del mapa—. Pasado el plazo, se trata como error y la sesión cierra.
async fn send_with_deadline<W>(writer: &mut W, message: &Message) -> Result<(), SessionError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    match timeout(WRITE_TIMEOUT, write_frame(writer, message)).await {
        Ok(result) => result,
        Err(_) => Err(SessionError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "la escritura no se completó a tiempo",
        ))),
    }
}

/// Procesa un mensaje entrante. Devuelve `false` si la sesión debe cerrarse.
///
/// `own_fingerprint` es la huella propia y `fingerprint` la del par en esta
/// sesión; con las dos se deriva el SAS del pareo, atándolo a los dos
/// certificados que se van a fijar.
/// ¿Mostrar ahora un aviso de pareo entrante? Se agrupa a uno por
/// [`PAIR_PROMPT_COOLDOWN`] para que un par no pareado no tape el área de avisos.
fn allow_pair_prompt(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|previous| now.duration_since(previous) >= PAIR_PROMPT_COOLDOWN)
}

// Son muchos parámetros, pero cada uno es un dato distinto que el despacho de un
// mensaje necesita (quién, con qué huellas, por dónde contestar y a dónde emitir);
// juntarlos en una estructura sólo para la cuenta no lo haría más claro.
#[allow(clippy::too_many_arguments)]
async fn handle_message<W>(
    message: Message,
    device_id: &str,
    session_id: u64,
    peer: &PeerInfo,
    own_fingerprint: &str,
    fingerprint: &str,
    writer: &mut W,
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
{
    match message {
        Message::Ping => send_with_deadline(writer, &Message::Pong).await.is_ok(),
        // El `Pong` lo mira el bucle de la sesión (pone a cero el keepalive); si
        // llega acá, no hay nada que hacer.
        Message::Pong => true,
        Message::PairRequest { commitment } => {
            // El par pide parear y se compromete a su clave DH. Somos el
            // respondedor: generamos la nuestra, la revelamos (`PairDh`) y
            // guardamos el compromiso para verificarlo al llegar el `PairReveal`.
            // No se muestra SAS todavía: falta nuestro cómputo del secreto
            // compartido.
            if let Some(action) = begin_respond(state, device_id, commitment).await {
                apply_pairing_over_writer(
                    action,
                    device_id,
                    &peer.name,
                    fingerprint,
                    writer,
                    state,
                    connection,
                )
                .await;
            }
            true
        }
        Message::PairDh { dh_pub } => {
            // Somos el iniciador: el par reveló su clave DH. Computamos el secreto
            // compartido con la nuestra, derivamos el SAS y revelamos nuestra clave.
            match advance_on_peer_dh(
                state,
                device_id,
                session_id,
                own_fingerprint,
                fingerprint,
                &dh_pub,
            )
            .await
            {
                Some(action) if action.abort => {
                    warn!(%device_id, "el acuerdo DH con la clave del par falló: se aborta el pareo");
                    return false;
                }
                Some(action) => {
                    apply_pairing_over_writer(
                        action,
                        device_id,
                        &peer.name,
                        fingerprint,
                        writer,
                        state,
                        connection,
                    )
                    .await;
                }
                None => {
                    debug!(%device_id, "DH del par inválido o sin pareo saliente en curso: se ignora");
                }
            }
            true
        }
        Message::PairReveal { dh_pub } => {
            // Somos el respondedor: el par reveló su clave. La máquina verifica que
            // su hash coincida con el compromiso en tiempo constante; si no, es un
            // intermediario y se aborta cerrando la sesión.
            let Some(action) = advance_on_peer_reveal(
                state,
                device_id,
                session_id,
                own_fingerprint,
                fingerprint,
                &dh_pub,
            )
            .await
            else {
                debug!(%device_id, "reveal del par inválido o sin pareo entrante en curso: se ignora");
                return true;
            };
            if action.abort {
                warn!(%device_id, "el reveal del par no coincide con el compromiso o el acuerdo DH falló: se aborta el pareo");
                return false;
            }
            // El aviso del sistema es para el pedido entrante, ya con el SAS
            // derivado. La señal de D-Bus la emite `apply_pairing_over_writer`.
            if let Some(code) = action.notify_code.clone() {
                // Agrupar los avisos de pareo: un par no pareado puede repetir el
                // handshake y ciclar certs para reaparecer. El throttle es global
                // (en el runtime del canal), no por par.
                let show = {
                    let mut guard = state.lock().await;
                    match guard.channel.as_mut() {
                        Some(channel) => {
                            let now = Instant::now();
                            let ok = allow_pair_prompt(channel.last_pair_prompt, now);
                            if ok {
                                channel.last_pair_prompt = Some(now);
                            }
                            ok
                        }
                        None => true,
                    }
                };
                if show {
                    notify::send(
                        connection,
                        &format!("{} quiere conectarse", peer.name),
                        &format!("Confirmá el código {code} para parear."),
                        notify::PHONE_ICON,
                    )
                    .await;
                }
            }
            apply_pairing_over_writer(
                action,
                device_id,
                &peer.name,
                fingerprint,
                writer,
                state,
                connection,
            )
            .await;
            true
        }
        Message::PairResponse { accepted } => {
            // Honrar un `PairResponse` sólo tiene sentido si hay un pedido saliente
            // nuestro pendiente; si no, la máquina lo ignora. Y aun cuando es
            // válido, **no fija**: espera la confirmación local.
            if let Some(action) =
                step_pairing(state, device_id, PairingEvent::PeerResponse { accepted }).await
            {
                apply_pairing_over_writer(
                    action,
                    device_id,
                    &peer.name,
                    fingerprint,
                    writer,
                    state,
                    connection,
                )
                .await;
            }
            true
        }
        Message::Unpair => {
            {
                let mut guard = state.lock().await;
                // Comprobar la PROPIEDAD de la ranura bajo el **mismo candado** antes
                // de tocar el pareo o encolar el cierre: un `Unpair` tardío de una
                // sesión ya reemplazada (otro `session_id` para el mismo `device_id`)
                // no debe deshacer el pareo ni cerrar la sesión viva que la reemplazó
                // —ésa re-pareó, no quiere desaparearse—. Mismo patrón que la limpieza
                // al cerrar (`owns_session_slot`) y que el desapareo local. Si no somos
                // el dueño actual, sólo queda cortar el stream de la sesión vieja,
                // abajo, ya acotado al `session_id`.
                let current = guard
                    .channel
                    .as_ref()
                    .and_then(|ch| ch.sessions.get(device_id))
                    .map(|s| s.session_id);
                if owns_session_slot(current, session_id) {
                    // El par nos deshizo el pareo. Si no se guarda, al reiniciar lo
                    // seguiríamos teniendo como de confianza, pero él ya nos olvidó y no
                    // se va a conectar como pareado: best-effort y se registra.
                    if guard.registry.unpin_peer(device_id) {
                        guard.registry.save_or_log();
                    }
                    if let Some(ch) = guard.channel.as_mut() {
                        // Si la sesión dejó un botón apretado hay que soltarlo **acá**,
                        // de forma anticipada: al invalidar el cache de autorización más
                        // abajo, la limpieza del cierre ya no lo dispararía y el botón
                        // quedaría trabado. Se decide por el registro por sesión. La
                        // suelta va antes de limpiar el registro.
                        let release = ch
                            .sessions
                            .get(device_id)
                            .is_some_and(|s| s.held_buttons.any_pressed());
                        if release {
                            if let Some(injector) = ch.input_injector.as_ref() {
                                injector.sink().request_release_all();
                            }
                        }
                        if let Some(session) = ch.sessions.get_mut(device_id) {
                            session.paired = false;
                            // Invalidar el cache de autorización al desaparear: un
                            // re-pareo de **esta misma** sesión la dejaría `paired=true`
                            // con el `Some(true)` viejo e inyectaría aun con el acceso
                            // por par en `Unset`. En `None`, el próximo `Input` vuelve a
                            // autorizar por el camino normal.
                            session.input_granted = None;
                            session.input_authorizing = false;
                            session.held_buttons.clear();
                        }
                        // Cerrar la sesión del par que nos desapareó, igual que el
                        // desapareo local (`unpair_peer_core`): se encola el `Shutdown`
                        // que rompe el bucle de la sesión. El par ya no es de confianza;
                        // si quiere, se reconecta y re-parea en una sesión nueva.
                        ch.shutdown(device_id);
                    }
                }
            }
            // Si este par estaba recibiendo una segunda pantalla, se corta ya mismo
            // al desaparear: ya no es de confianza, y la pantalla extendida seguiría
            // transmitiéndole lo que haya en esa salida. Se acota al `session_id`: así
            // corta sólo el flujo de la sesión que mandó el `Unpair`, no el de una
            // conexión de reemplazo con el mismo `device_id`. Vale incluso cuando el
            // `Unpair` llegó tarde y no somos el dueño: limpia el flujo que esa sesión
            // vieja hubiera dejado, sin tocar a la viva. En el caso dueño el cierre
            // recién encolado también lo cortaría al pasar por la limpieza, pero acá se
            // hace sin esperar a que el bucle procese el `Shutdown`.
            stop_screencast_if_device_and_session(state, connection, device_id, session_id).await;
            emit_peer_changed(connection).await;
            info!(%device_id, "el par deshizo el pareo");
            true
        }
        Message::Battery(raw) => {
            // Sólo de un par pareado, y con el nivel recortado a 0–100: la decisión
            // de confianza y el saneo están en [`pure::sanitize_incoming_battery`].
            let paired = session_paired(state, device_id).await;
            if let Some(status) = pure::sanitize_incoming_battery(paired, raw) {
                set_session_battery(state, device_id, status).await;
                emit_peer_battery(connection, device_id, status).await;
            }
            true
        }
        Message::Clipboard { text } => {
            // Sólo de un par pareado: escribir en el portapapeles local desde un
            // aparato sin parear es una inyección. El escritorio aplica el texto al
            // recibir la señal; el daemon no toca Wayland.
            let paired = session_paired(state, device_id).await;
            if let Some(text) = pure::accept_incoming_clipboard(paired, text) {
                emit_clipboard_received(connection, &text).await;
            }
            true
        }
        Message::MediaControl { action } => {
            // Sólo de un par pareado: controlar el reproductor del escritorio
            // desde un aparato sin parear es dejar que cualquiera en la red maneje
            // la música. La puerta de confianza es pura
            // ([`pure::decide_incoming_media`]); acá sólo se actúa sobre su
            // decisión, aplicando la acción por D-Bus de sesión.
            let paired = session_paired(state, device_id).await;
            if pure::decide_incoming_media(paired) {
                apply_media_control(connection, action).await;
            }
            true
        }
        Message::PowerControl { action } => {
            // Suspender o bloquear el escritorio es la acción más sensible del
            // canal: además del pareo, pasa por un permiso por capacidad
            // revocable. Sin parear ni se consulta el permiso: se ignora en
            // silencio (y así un aparato sin parear no puede provocar diálogos).
            //
            // La consulta del permiso puede tardar —del otro lado puede haber una
            // persona leyendo un diálogo— y **no debe frenar el bucle de
            // recepción**, que tiene que seguir atendiendo el keepalive y el
            // cierre. Por eso se resuelve en una tarea aparte. El pareo se
            // re-verifica DESPUÉS del permiso, justo antes de actuar: entre tanto
            // el par pudo desparearse (TOCTOU). El chequeo de acá es sólo un
            // filtro rápido para no spawnear por un aparato sin parear.
            if session_paired(state, device_id).await {
                // Un permiso del semáforo de energía acota las autorizaciones en
                // vuelo: sin él un par pareado podría abrir una ráfaga de tareas y
                // de diálogos de permiso. Sin permiso se descarta en vez de
                // encolar; la tarea lo sostiene hasta terminar.
                if let Some(permit) = power_control_permit(state).await {
                    tokio::spawn(authorize_and_apply_power(
                        action,
                        pure::sanitize_peer_name(&peer.name),
                        device_id.to_string(),
                        session_id,
                        state.clone(),
                        permit,
                    ));
                } else {
                    debug!(%device_id, "ya hay una acción de energía en curso: se descarta");
                }
            }
            true
        }
        Message::Input(event) => {
            // El KVM se ofrece sólo si la capacidad `Input` quedó **negociada**: la
            // anuncian las dos puntas en su `Hello`. El escritorio siempre la anuncia
            // ([`own_capabilities`]); un par que no la trae —uno en una versión
            // anterior, que ni siquiera manda este mensaje, o uno que no soporta el
            // KVM— la tiene *no disponible*, así que el evento se descarta y el resto
            // del canal se conserva (decisión 2). La capacidad decide sólo la
            // disponibilidad; inyectar de verdad sigue pasando por el pareo, el toggle
            // por par y el permiso `input` del gate de abajo —una capacidad forjada no
            // saltea ninguna de esas puertas—.
            if !pure::capability_negotiated(
                own_capabilities(),
                &peer.capabilities,
                Capability::Input,
            ) {
                debug!(%device_id, "el par no negoció la capacidad Input: KVM no disponible, se descarta el evento");
                return true;
            }
            // Inyectar entrada (mover el puntero, un clic, scroll) es tan sensible
            // como la energía —escribe en cualquier ventana—, así que comparte su
            // puerta: pareo + permiso por capacidad revocable (`input`). Pero la
            // entrada es un **flujo**: no se puede consultar el permiso —ni abrir un
            // diálogo— por cada evento. Por eso la decisión se cachea por sesión
            // ([`Session::input_granted`]) y acá se enruta según ese estado ya
            // resuelto, sin tocar el servicio de permisos en el camino caliente.
            match input_gate(state, device_id).await {
                // Concedido en esta sesión: al inyector, que vive en su propio hilo.
                // Si no se pudo crear el inyector (sin compositor / filtro de
                // globales), el evento se descarta sin romper (decisión 2).
                InputGate::Granted => {
                    // La lectura de arriba sólo enruta: la **admisión** (re-chequeo de
                    // propiedad y gate, registro del botón y envío al inyector) va bajo
                    // UN único candado, sin soltarlo entre la decisión y el envío, para
                    // que una revocación o el corte del maestro no se cuelen en el medio
                    // y dejen un press tardío encolado (1277), ni un press de una sesión
                    // ya reemplazada se inyecte sin quedar registrado (Hallazgo B).
                    match admit_input_event(state, device_id, session_id, event).await {
                        // Entró al inyector vivo, o se descartó (sin inyector no, eso es
                        // abajo; acá es: cola llena —inocuo—, o el gate dejó de conceder
                        // entre la lectura y el candado, o la sesión se reemplazó).
                        InputAdmission::Done => {}
                        // El hilo del inyector murió (se cayó el compositor y soltó el
                        // `Receiver`): se olvida —sólo si sigue siendo el de esta
                        // generación— y se recrea con guarda, ya **fuera** del candado
                        // (esas rutinas lo re-toman), para que una sesión ya concedida
                        // se recupere sin esperar a reconectar el teléfono.
                        InputAdmission::InjectorDied(generation) => {
                            forget_dead_injector(state, generation).await;
                            spawn_injector_recreate(state).await;
                        }
                        // Concedido pero sin inyector vivo (la creación falló temprano o
                        // el inyector murió): se intenta recrearlo con guarda y backoff
                        // —una sola tarea en vuelo, no una por evento— y este evento se
                        // descarta.
                        InputAdmission::NoInjector => spawn_injector_recreate(state).await,
                    }
                }
                // Denegado o no consultable en esta sesión: se descarta en silencio.
                InputGate::Denied => {}
                // Sin decidir: se lanza la consulta del permiso en una tarea aparte
                // (como la energía, para no frenar el bucle de recepción mientras hay
                // un diálogo abierto) y este evento se descarta —el puntero espera a
                // que se conceda—. El re-chequeo del pareo va DESPUÉS del permiso.
                InputGate::Undecided => {
                    // Con la escucha de revocación caída no se abre un diálogo nuevo: aunque
                    // el maestro concediera, `commit_input_authorization` no asentaría el
                    // grant (fail-closed, ver [`MASTER_WATCH_HEALTHY`]). Se espera a recuperar
                    // la salud; `mark_input_authorizing` no se llama, así no deja una consulta
                    // en vuelo trabada. El `&&` corta antes del efecto de `mark_...`.
                    if MASTER_WATCH_HEALTHY.load(Ordering::SeqCst)
                        && mark_input_authorizing(state, device_id, session_id).await
                    {
                        tokio::spawn(authorize_and_enable_input(
                            pure::sanitize_peer_name(&peer.name),
                            device_id.to_string(),
                            session_id,
                            state.clone(),
                        ));
                    }
                }
            }
            true
        }
        Message::FileOffer(offer) => {
            // Sólo de un par pareado, igual que la batería y el portapapeles. La
            // puerta de confianza, el tope de tamaño y el saneo del nombre son
            // puros ([`pure::decide_incoming_file`]); acá sólo se actúa sobre la
            // decisión.
            let paired = session_paired(state, device_id).await;
            match pure::decide_incoming_file(paired, &offer.name, offer.size) {
                // Sin parear: se ignora en silencio, sin confirmarle nada al par.
                pure::FileOfferDecision::Ignore => {}
                // Pareado pero el ofrecimiento no pasa (nombre inseguro o tamaño
                // sobre el tope): se rechaza sin abrir ninguna conexión.
                pure::FileOfferDecision::Reject => {
                    let _ = send_with_deadline(
                        writer,
                        &Message::FileResult {
                            id: offer.id,
                            ok: false,
                        },
                    )
                    .await;
                }
                // Pareado y válido: se recibe en una tarea aparte para no bloquear
                // el bucle de la sesión (keepalive, cierre) durante la
                // transferencia; esa tarea contesta el `FileResult` por el canal de
                // salida al terminar.
                pure::FileOfferDecision::Accept { filename } => {
                    // Un permiso del semáforo de transferencias acota las que
                    // corren a la vez; se toma antes de spawnear y la tarea lo
                    // sostiene hasta terminar. Sin permiso se rechaza en vez de
                    // encolar, para no dejar que un par abra transferencias sin fin.
                    match (
                        session_peer_endpoint(state, device_id, session_id).await,
                        file_transfer_permit(state).await,
                    ) {
                        (Some((peer_ip, fingerprint)), Some(permit)) => {
                            tokio::spawn(receive_file(
                                offer,
                                filename,
                                peer_ip,
                                fingerprint,
                                permit,
                                device_id.to_string(),
                                state.clone(),
                                connection.clone(),
                            ));
                        }
                        (Some(_), None) => {
                            let _ = send_with_deadline(
                                writer,
                                &Message::FileResult {
                                    id: offer.id,
                                    ok: false,
                                },
                            )
                            .await;
                        }
                        (None, _) => {}
                    }
                }
            }
            true
        }
        // El `FileResult` es la respuesta del par a un envío **saliente**. Para la
        // UI del escritorio la tarea que sirve el archivo ya es la autoridad (emite
        // `file_send_finished` según los bytes que logró mandar), así que esto es
        // informativo: se registra y se ignora sin cerrar la sesión.
        Message::FileResult { id, ok } => {
            debug!(%device_id, %id, ok, "el par informó el resultado de un envío");
            true
        }
        Message::ScreencastRequest(request) => {
            // El teléfono pide ser una segunda pantalla. Como la energía, es
            // sensible (transmite lo que haya en esa salida) y pasa, además del
            // pareo, por un permiso por capacidad revocable. Sin parear ni se
            // consulta el permiso: se ignora en silencio. La consulta del permiso
            // y el arranque (crear la salida headless, lanzar el helper, abrir el
            // puerto) pueden tardar —puede haber un diálogo abierto— y **no deben
            // frenar el bucle de recepción**, que tiene que seguir atendiendo el
            // keepalive y el cierre. Por eso se resuelve en una tarea aparte, con
            // el pareo re-verificado DESPUÉS del permiso (TOCTOU), igual que la
            // energía.
            //
            // Gate de versión: la segunda pantalla existe desde la v5. Un par de una
            // versión menor no conoce el `ScreencastOffer`, así que no se le ofrece
            // (hoy `verify_hello` ya lo garantiza, pero el gate lo deja explícito).
            if peer.protocol_version < SCREENCAST_MIN_PROTOCOL_VERSION {
                debug!(
                    %device_id,
                    version = peer.protocol_version,
                    "ScreencastRequest de un par que no habla v5: no se ofrece"
                );
                return true;
            }
            if session_paired(state, device_id).await {
                if let Some(permit) = second_screen_permit(state).await {
                    tokio::spawn(authorize_and_start_screencast(
                        request,
                        pure::sanitize_peer_name(&peer.name),
                        device_id.to_string(),
                        session_id,
                        fingerprint.to_string(),
                        state.clone(),
                        connection.clone(),
                        permit,
                    ));
                } else {
                    debug!(%device_id, "ya hay un arranque de segunda pantalla en curso: se descarta");
                }
            }
            true
        }
        // El `ScreencastOffer` lo manda **el escritorio** al teléfono, nunca al
        // revés. Si llega acá, es un par confundido o malicioso: se registra y se
        // ignora sin cerrar la sesión.
        Message::ScreencastOffer { id, .. } => {
            debug!(%device_id, %id, "se ignora un ScreencastOffer entrante (sólo lo manda el escritorio)");
            true
        }
        Message::ScreencastStop { id } => {
            // El teléfono corta su segunda pantalla. Hay que **autenticar** quién la
            // corta: el id `screencast-<pid>-<contador>` es adivinable, así que sin
            // esto un par sin parear —o un segundo teléfono pareado— podría cortar la
            // pantalla de otro. Se exige el pareo Y que el flujo activo sea de **este**
            // par y de **este** id (`stop_if_id_and_device`): un stop con el id
            // correcto desde un par ajeno o no pareado no corta nada. No se le reenvía
            // el stop al par: fue él quien lo pidió.
            if session_paired(state, device_id).await {
                stop_screencast_by_id_and_device(state, connection, &id, device_id).await;
            } else {
                debug!(%device_id, %id, "ScreencastStop de un par sin parear: se ignora");
            }
            true
        }
        // Un segundo `Hello` en la misma sesión no tiene sentido (ya se consumió en
        // el handshake); se ignora sin cerrar.
        Message::Hello(_) => true,
    }
}

/// Si la sesión con ese par está pareada ahora. Es la puerta de confianza para el
/// estado que empuja el par (batería, portapapeles).
async fn session_paired(state: &Arc<Mutex<State>>, device_id: &str) -> bool {
    let guard = state.lock().await;
    guard
        .channel
        .as_ref()
        .and_then(|ch| ch.sessions.get(device_id))
        .is_some_and(|session| session.paired)
}

/// Si la sesión con ese par sigue pareada **y es la misma** (mismo `session_id`).
///
/// Se re-verifica justo antes de ejecutar una acción de energía, no sólo al
/// recibir el mensaje: entre el chequeo inicial y el fin de la consulta de
/// permiso —que puede tener un diálogo abierto un buen rato— el par pudo
/// desparearse, o una conexión de reemplazo pudo tomar su lugar con el mismo
/// `device_id`. En cualquiera de esos casos la acción no corre (cierra el TOCTOU
/// de «pareado al recibir, ya no al actuar»).
async fn session_still_paired(state: &Arc<Mutex<State>>, device_id: &str, session_id: u64) -> bool {
    let guard = state.lock().await;
    guard
        .channel
        .as_ref()
        .and_then(|ch| ch.sessions.get(device_id))
        .is_some_and(|session| session.paired && session.session_id == session_id)
}

/// Guarda la última batería que empujó el par, para que la consulta `peer_battery`
/// la devuelva sin esperar al próximo evento.
async fn set_session_battery(state: &Arc<Mutex<State>>, device_id: &str, status: BatteryStatus) {
    let mut guard = state.lock().await;
    if let Some(session) = guard
        .channel
        .as_mut()
        .and_then(|ch| ch.sessions.get_mut(device_id))
    {
        session.battery = Some(status);
    }
}

/// La IP y la huella del certificado del par en la sesión abierta con ese
/// `device_id`: a dónde discar el puerto de carga de un `FileOffer` y contra qué
/// huella comparar el certificado que ese puerto presente. `None` si no hay
/// sesión, **o si la que hay ya no es la que atiende la oferta** (`session_id`
/// distinto): si entró una conexión de reemplazo con el mismo `device_id` entre
/// que llegó la oferta y este lookup, es de otra conexión con otra IP, y discar a
/// ésa recibiría el archivo de la oferta vieja por la sesión nueva. Mejor ignorar
/// la oferta de la sesión reemplazada.
async fn session_peer_endpoint(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    session_id: u64,
) -> Option<(IpAddr, String)> {
    let guard = state.lock().await;
    let session = guard.channel.as_ref()?.sessions.get(device_id)?;
    if !owns_session_slot(Some(session.session_id), session_id) {
        return None;
    }
    Some((session.peer_ip, session.fingerprint.clone()))
}

/// Toma un permiso del semáforo de transferencias de carga, o `None` si ya se
/// alcanzó el tope ([`MAX_CONCURRENT_FILE_TRANSFERS`]) o no hay canal. No espera:
/// una transferencia de más se rechaza en vez de encolarse.
async fn file_transfer_permit(
    state: &Arc<Mutex<State>>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let guard = state.lock().await;
    let semaphore = guard.channel.as_ref()?.file_transfers.clone();
    semaphore.try_acquire_owned().ok()
}

/// Toma un permiso del semáforo de autorizaciones de energía, o `None` si ya hay
/// una en curso ([`MAX_CONCURRENT_POWER_CONTROLS`]) o no hay canal. No espera: una
/// acción de energía de más se descarta en vez de encolarse.
async fn power_control_permit(
    state: &Arc<Mutex<State>>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let guard = state.lock().await;
    let semaphore = guard.channel.as_ref()?.power_controls.clone();
    semaphore.try_acquire_owned().ok()
}

/// Qué hacer con un evento de entrada entrante, según el pareo y el permiso
/// `input` ya cacheado en la sesión.
enum InputGate {
    /// Pareado y permiso concedido en esta sesión: se inyecta.
    Granted,
    /// Sin parear, o permiso denegado/no consultable: se descarta en silencio.
    Denied,
    /// Pareado pero el permiso todavía no se consultó en esta sesión: hay que
    /// lanzar la consulta (y descartar este evento mientras tanto).
    Undecided,
}

/// Decide la puerta de entrada con las **tres** condiciones, sin tocar estado: el
/// pareo de la sesión, el permiso global `input` cacheado en la sesión (el
/// interruptor maestro de vasak-permissions) y el acceso por par persistido en el
/// registro de pareo. Puro y medible: qa prueba la tabla de verdad sin compositor.
///
/// - Sin parear → `Denied`.
/// - Par `Revoked` → `Denied` **sin volver a preguntar** (pega), cualquiera sea el
///   cache global.
/// - Para `Unset`/`Granted`, decide el cache global de la sesión: `Some(true)` →
///   `Granted`, `Some(false)` → `Denied`, `None` → `Undecided` (hay que consultar).
///   El flujo de autorización asienta el cache global `Some(true)` **junto con** la
///   transición del par a `Granted` bajo el mismo candado, así que un cache en
///   `Some(true)` implica el par `Granted`: no hace falta re-mirar el estado por
///   par en el camino caliente.
fn decide_input_gate(
    paired: bool,
    global: Option<bool>,
    peer: crate::registry::PeerInputAccess,
) -> InputGate {
    if !paired {
        return InputGate::Denied;
    }
    if matches!(peer, crate::registry::PeerInputAccess::Revoked) {
        return InputGate::Denied;
    }
    match global {
        Some(true) => InputGate::Granted,
        Some(false) => InputGate::Denied,
        None => InputGate::Undecided,
    }
}

/// Lee la puerta de entrada de una sesión: pareo + permiso `input` global cacheado
/// + acceso por par persistido ([`decide_input_gate`]).
///
/// No consulta el servicio de permisos —eso lo hace una vez
/// [`authorize_and_enable_input`]—: acá sólo se mira el estado ya resuelto, que es
/// el camino caliente de cada evento del flujo. El acceso por par se lee del
/// registro para que un par revocado bloquee de entrada, sin disparar un diálogo.
async fn input_gate(state: &Arc<Mutex<State>>, device_id: &str) -> InputGate {
    let guard = state.lock().await;
    let Some(ch) = guard.channel.as_ref() else {
        return InputGate::Denied;
    };
    let Some(session) = ch.sessions.get(device_id) else {
        return InputGate::Denied;
    };
    let paired = session.paired;
    let global = session.input_granted;
    let peer = guard.registry.peer_input_access(device_id);
    decide_input_gate(paired, global, peer)
}

/// El extremo por donde empujarle eventos al inyector de entrada, si existe, con
/// su **generación**. Hoy la admisión envía **bajo el candado** ([`admit_input_event`])
/// para serializarse con los cortes, así que esto quedó sólo como auxiliar de pruebas:
/// comprobar que sin inyector no hay a dónde mandar.
#[cfg(test)]
async fn input_sink(state: &Arc<Mutex<State>>) -> Option<(crate::input_inject::InjectorSink, u64)> {
    let guard = state.lock().await;
    let injector = guard.channel.as_ref()?.input_injector.as_ref()?;
    Some((injector.sink(), injector.generation()))
}

/// Marca que arranca una consulta del permiso `input` para esta sesión, si no hay
/// una en vuelo y sigue sin decidirse. Devuelve `true` si el que llama debe
/// spawnear la tarea de autorización; `false` si ya hay una (o la sesión se fue),
/// para no abrir un segundo diálogo por el mismo flujo.
///
/// Verifica la **propiedad de la ranura** ([`owns_session_slot`]) antes de tocar la
/// bandera, igual que [`settle_input_grant`]: un lector viejo que vio `Undecided`,
/// se suspendió y retomó tras un reemplazo no debe marcar la sesión **nueva**. Su
/// tarea de autorización llevaría el `session_id` **viejo**, así que su `commit`
/// vuelve sin bajar la bandera de la nueva —`owns_session_slot` falla allí— y la
/// dejaría con la autorización trabada para siempre. Por eso sólo marca si la sesión
/// que hoy ocupa el `device_id` es la que llama.
async fn mark_input_authorizing(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    session_id: u64,
) -> bool {
    let mut guard = state.lock().await;
    let Some(session) = guard
        .channel
        .as_mut()
        .and_then(|ch| ch.sessions.get_mut(device_id))
    else {
        return false;
    };
    if !owns_session_slot(Some(session.session_id), session_id) {
        return false;
    }
    if session.input_authorizing || session.input_granted.is_some() {
        return false;
    }
    session.input_authorizing = true;
    true
}

/// Lo que queda pendiente tras intentar admitir un evento de entrada bajo el candado:
/// la recreación del inyector, que toma el candado y por eso corre **después** de
/// soltarlo.
enum InputAdmission {
    /// Nada que hacer: se admitió y entró al inyector vivo, o se descartó (sin
    /// sesión, sesión reemplazada, el gate dejó de conceder, o cola llena —inocuo—).
    Done,
    /// Entró, pero el inyector estaba muerto: olvidarlo (si es su generación) y
    /// recrearlo, ya fuera del candado. Lleva la generación que falló.
    InjectorDied(u64),
    /// Concedido pero sin inyector vivo: recrearlo con guarda, ya fuera del candado.
    NoInjector,
}

/// Admite (o descarta) un evento de entrada **atómicamente**, bajo un único candado
/// de `State` que no se suelta entre la decisión y el envío.
///
/// Re-verifica, en orden y sin soltar el candado: que la sesión siga existiendo, que
/// **esta** sesión siga siendo la dueña de la ranura ([`owns_session_slot`]) y que el
/// gate siga concediendo ([`decide_input_gate`], releyendo el acceso por par del
/// registro). Recién entonces anota el botón en el registro por sesión y empuja el
/// evento al inyector, todo con el candado tomado. Esto serializa la admisión contra
/// los dos cortes que **también** sostienen este candado al mover la época de suelta
/// —la revocación por par/maestro y el kill-switch del #4—: un corte queda antes o
/// después de la admisión, nunca entre el re-chequeo y el envío, así un press tardío
/// no se cuela después de una suelta (1277). La propiedad se re-chequea acá —no sólo
/// al registrar el botón—, de modo que un press de una sesión ya reemplazada no se
/// inyecta ni queda sin registrar en ningún `held_buttons` (Hallazgo B).
///
/// El envío ([`crate::input_inject::InjectorSink::send_event`]) es un `try_send` **no
/// bloqueante**: sostener el `Mutex` async mientras se envía es seguro, no puede
/// deadlockear.
async fn admit_input_event(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    session_id: u64,
    event: InputEvent,
) -> InputAdmission {
    let mut guard = state.lock().await;
    // Propiedad + gate, re-leídos bajo ESTE candado. El bloque acota los préstamos
    // compartidos (canal + registro) para poder re-tomar `&mut` abajo sin soltar el
    // candado.
    let gate = {
        let Some(ch) = guard.channel.as_ref() else {
            return InputAdmission::Done;
        };
        let Some(session) = ch.sessions.get(device_id) else {
            return InputAdmission::Done;
        };
        if !owns_session_slot(Some(session.session_id), session_id) {
            return InputAdmission::Done;
        }
        decide_input_gate(
            session.paired,
            session.input_granted,
            guard.registry.peer_input_access(device_id),
        )
    };
    if !matches!(gate, InputGate::Granted) {
        return InputAdmission::Done;
    }
    // Compuerta de salud fail-closed: si la escucha de revocación del maestro no está
    // viva (servicio de permisos caído o suscripción caída), no se puede saber si el
    // maestro sigue concediendo, así que no se inyecta (ver [`MASTER_WATCH_HEALTHY`]). No
    // muta `input_granted` —es un overlay transitorio: al recuperar la salud el reconcile
    // es autoritativo—. Un `load` atómico, sin deadlock aunque se lea bajo el candado de
    // `State`. Un press ciego no se registra en `held_buttons` (correcto): un botón
    // sostenido se suelta al recuperar si resultó revocado.
    if !MASTER_WATCH_HEALTHY.load(Ordering::SeqCst) {
        return InputAdmission::Done;
    }
    // Reconciliación del maestro en vuelo: mientras [`apply_master_input_revocation`]
    // reconsulta el permiso (hasta ~1.5s sin el candado) y todavía no asentó el
    // `input_granted` autoritativo, se bloquean los eventos NUEVOS para no dejar una
    // ventana residual tras una revocación oída. No se baja la salud —eso cortaría un
    // arrastre legítimo en cada señal de permiso—; sólo se deja pasar la suelta de un
    // botón que ESTA sesión tiene apretado, para que un arrastre no quede trabado (soltar
    // un sostenido durante cualquier reconcile es seguro). Un press nuevo, el motion y el
    // scroll se descartan como `Done`, sin tocar `held_buttons` ni `request_release_all`.
    // Se lee bajo este mismo candado que la salud; al bajar el flag (bajo el candado, con
    // el asentamiento) el grant autoritativo ya está escrito, así que no hay hueco.
    if RECHECK_IN_FLIGHT.load(Ordering::SeqCst) {
        let release_de_sostenido = match &event {
            InputEvent::PointerButton {
                button,
                pressed: false,
            } => guard
                .channel
                .as_ref()
                .and_then(|ch| ch.sessions.get(device_id))
                .is_some_and(|session| {
                    session
                        .held_buttons
                        .is_pressed(crate::input_inject::linux_button_code(*button))
                }),
            _ => false,
        };
        if !release_de_sostenido {
            return InputAdmission::Done;
        }
    }
    let Some(ch) = guard.channel.as_mut() else {
        return InputAdmission::Done;
    };
    // Registro por sesión del botón, bajo el mismo candado que el envío: desacoplado
    // del cache de autorización (806/3189/desapareo). Se anota la intención del evento
    // concedido, entre o no al inyector: soltar de más es inocuo, no soltar traba.
    if let InputEvent::PointerButton { button, pressed } = &event {
        if let Some(session) = ch.sessions.get_mut(device_id) {
            session
                .held_buttons
                .apply(crate::input_inject::linux_button_code(*button), *pressed);
        }
    }
    match ch.input_injector.as_ref() {
        Some(injector) => {
            let generation = injector.generation();
            if injector.sink().send_event(event).injector_survives() {
                InputAdmission::Done
            } else {
                InputAdmission::InjectorDied(generation)
            }
        }
        None => InputAdmission::NoInjector,
    }
}

/// Guarda la decisión del permiso `input` **en la sesión que la pidió** y baja la
/// bandera de consulta en vuelo. Escribe sólo si la sesión que hoy ocupa el lugar
/// del `device_id` es la misma que lanzó la consulta ([`owns_session_slot`]): si
/// durante el diálogo el par se reconectó y una sesión de reemplazo tomó el lugar
/// (mismo `device_id`, otro `session_id`), la decisión calculada para la **vieja**
/// —que puede ser `Some(false)` porque el re-chequeo del pareo la vio irse— no
/// debe caer sobre la **nueva**, o quedaría denegada sin haberle preguntado nunca.
/// Si la sesión ya no está, no hay nada que guardar.
///
/// `cache` es `None` cuando el permiso no se pudo consultar (fallo transitorio):
/// la sesión queda **sin decidir** para que el próximo evento vuelva a preguntar,
/// pero la bandera de consulta en vuelo igual baja. Opera sobre el estado **ya
/// bloqueado** para asentarse junto con [`persist_peer_input_access`] bajo un
/// único candado (ver [`commit_input_authorization`]).
fn settle_input_grant(state: &mut State, device_id: &str, session_id: u64, cache: Option<bool>) {
    if let Some(session) = state
        .channel
        .as_mut()
        .and_then(|ch| ch.sessions.get_mut(device_id))
    {
        if !owns_session_slot(Some(session.session_id), session_id) {
            return;
        }
        session.input_granted = cache;
        session.input_authorizing = false;
    }
}

/// Si se debe intentar crear el inyector ahora: sólo cuando no hay uno vivo, no
/// hay otra creación en vuelo, y pasó el backoff desde el último intento fallido
/// (o nunca falló). **No** es un freno permanente: un `None` por fallo temprano o
/// por muerte del inyector se reintenta apenas vence el backoff. Puro y medible:
/// qa le pasa los `Instant` sin compositor.
fn should_try_create_injector(
    has_injector: bool,
    creating: bool,
    last_attempt: Option<Instant>,
    now: Instant,
    backoff: Duration,
) -> bool {
    !has_injector
        && !creating
        && last_attempt.is_none_or(|t| now.saturating_duration_since(t) >= backoff)
}

/// Si un olvido del inyector corresponde al inyector actual: sólo cuando la
/// generación del `sink` que falló coincide con la del inyector que hay ahora. Así
/// dos envíos concurrentes que fallan sobre un `Sender` viejo no pueden pisar un
/// inyector nuevo que otra tarea ya recreó entre medio. Puro y medible.
fn injector_generation_matches(current: Option<u64>, failed: u64) -> bool {
    current == Some(failed)
}

/// Olvida el inyector de entrada cuando un envío lo encontró muerto, **sólo si
/// sigue siendo el de la generación que falló** ([`injector_generation_matches`]):
/// si otra tarea ya recreó uno nuevo entre medio, no se lo pisa. El próximo evento
/// de una sesión concedida lo volverá a crear con guarda. Si el canal ya no está,
/// no hay nada que limpiar.
async fn forget_dead_injector(state: &Arc<Mutex<State>>, failed_generation: u64) {
    let mut guard = state.lock().await;
    if let Some(ch) = guard.channel.as_mut() {
        let current = ch.input_injector.as_ref().map(|i| i.generation());
        if injector_generation_matches(current, failed_generation) {
            ch.input_injector = None;
        }
    }
}

/// Reserva una creación del inyector si corresponde ([`should_try_create_injector`]).
///
/// Bajo el candado: si hay que crear, pone la guarda `input_injector_creating` (para
/// que no se spawne otra tarea de creación por cada evento del flujo) y **reserva
/// una generación** incrementando el contador, de modo que dos creaciones nunca la
/// compartan. Devuelve `Some(generación)` si el que llama debe crear; `None` si ya
/// hay uno, ya hay una creación en vuelo, el backoff no venció, o no hay canal.
async fn claim_injector_creation(state: &Arc<Mutex<State>>) -> Option<u64> {
    let mut guard = state.lock().await;
    let ch = guard.channel.as_mut()?;
    if !should_try_create_injector(
        ch.input_injector.is_some(),
        ch.input_injector_creating,
        ch.input_injector_last_attempt,
        Instant::now(),
        INJECTOR_RETRY_BACKOFF,
    ) {
        return None;
    }
    ch.input_injector_creating = true;
    let generation = ch.next_injector_generation;
    ch.next_injector_generation = ch.next_injector_generation.wrapping_add(1);
    Some(generation)
}

/// Guarda el resultado de una creación reservada con [`claim_injector_creation`] y
/// baja la guarda. En éxito, olvida el último fallo (para que una muerte posterior
/// se recupere sin backoff); en fallo, anota el instante para frenar el próximo
/// reintento. Si otra tarea ya dejó un inyector vivo mientras tanto, no lo pisa.
async fn finish_injector_creation(
    state: &Arc<Mutex<State>>,
    created: Result<Result<crate::input_inject::InputInjector, String>, tokio::task::JoinError>,
) {
    let mut guard = state.lock().await;
    let Some(ch) = guard.channel.as_mut() else {
        return;
    };
    ch.input_injector_creating = false;
    // Otra tarea pudo haberlo creado mientras tanto: no se pisa el que ya está.
    if ch.input_injector.is_some() {
        return;
    }
    match created {
        Ok(Ok(injector)) => {
            info!(
                generation = injector.generation(),
                "inyector de entrada del KVM listo"
            );
            ch.input_injector = Some(injector);
            ch.input_injector_last_attempt = None;
        }
        Ok(Err(err)) => {
            warn!(%err, "no se pudo crear el inyector de entrada: se descarta la entrada");
            ch.input_injector_last_attempt = Some(Instant::now());
        }
        Err(err) => {
            warn!(%err, "el hilo de creación del inyector de entrada se cayó");
            ch.input_injector_last_attempt = Some(Instant::now());
        }
    }
}

/// Crea el inyector para una generación ya reservada: conecta al compositor en
/// `spawn_blocking` (bloqueante) para no frenar el runtime, y guarda el resultado.
async fn create_injector(state: &Arc<Mutex<State>>, generation: u64) {
    let created =
        tokio::task::spawn_blocking(move || crate::input_inject::InputInjector::spawn(generation))
            .await;
    finish_injector_creation(state, created).await;
}

/// Asegura que el inyector de entrada exista, creándolo cuando haga falta, y
/// **esperando** a que termine. Para el camino que ya corre en su propia tarea
/// ([`authorize_and_enable_input`]). Si no corresponde crear, no hace nada.
async fn ensure_input_injector(state: &Arc<Mutex<State>>) {
    if let Some(generation) = claim_injector_creation(state).await {
        create_injector(state, generation).await;
    }
}

/// Dispara una recreación del inyector **sin esperarla**, con guarda: reserva la
/// creación (una sola en vuelo) y la corre en una tarea aparte, para que una sesión
/// ya concedida se recupere de un inyector muerto sin bloquear el bucle de
/// recepción ni spawnear una tarea por cada evento del flujo.
async fn spawn_injector_recreate(state: &Arc<Mutex<State>>) {
    if let Some(generation) = claim_injector_creation(state).await {
        let state = state.clone();
        tokio::spawn(async move { create_injector(&state, generation).await });
    }
}

/// Consulta el permiso maestro de entrada y asienta la decisión —cache de la
/// sesión y estado por par— en **una sola sección crítica**
/// ([`commit_input_authorization`]), y recién después abre o cierra la conexión al
/// compositor según el resultado.
///
/// Corre en su propia tarea (la spawnea el brazo de `Input`) para no frenar el
/// bucle de recepción mientras el permiso se resuelve —puede haber un diálogo
/// abierto—. **Falla cerrado**: permiso denegado o par que dejó de estar pareado
/// → se descarta la entrada. El permiso maestro distingue **tres** resultados
/// ([`crate::permiso::InputPermission`]): concedido, negado-explícito (persiste,
/// pega) y no-disponible (un fallo transitorio **no** revoca para siempre; el
/// próximo evento vuelve a consultar).
async fn authorize_and_enable_input(
    detail: String,
    device_id: String,
    session_id: u64,
    state: Arc<Mutex<State>>,
) {
    // La época del maestro-input **antes** de consultar: si una revocación en vivo
    // la mueve durante el diálogo, `commit` descarta un `Some(true)` rancio (FIX
    // TOCTOU, ver [`MASTER_INPUT_EPOCH`]).
    let authorize_epoch = MASTER_INPUT_EPOCH.load(Ordering::SeqCst);
    // El diálogo puede estar abierto un buen rato: la consulta va **fuera** del
    // candado. La reconciliación con el estado por par —que una `RevokeInput`
    // pudo cambiar mientras tanto— y la escritura van adentro, bajo un único
    // candado, en [`commit_input_authorization`].
    let master = crate::permiso::can_control_input(&detail).await;
    match commit_input_authorization(&state, &device_id, session_id, master, authorize_epoch).await
    {
        // Concedido y par aún habilitado: recién ahora se abre la conexión al
        // compositor (el cache ya quedó en `Some(true)` junto con el par en
        // `Granted`, atómicamente).
        Some(true) => ensure_input_injector(&state).await,
        // Denegado o par revocado/no pareado: se cierra la puerta. Si quedó algún
        // botón apretado de antes, que se suelte (inocuo si no hay ninguno).
        Some(false) => {
            debug!(%device_id, "entrada: permiso denegado o par revocado/no pareado: no se habilita");
            request_injector_release_all(&state).await;
        }
        // Permiso no disponible (servicio caído/timeout) o sesión reemplazada: no
        // se persistió nada y el cache quedó sin decidir. No se toca el inyector
        // compartido; el próximo evento vuelve a consultar.
        None => {
            debug!(%device_id, "entrada: permiso no disponible o sesión reemplazada: se reintenta en el próximo evento");
        }
    }
}

/// Lo que [`commit_input_authorization`] debe asentar tras consultar el permiso
/// maestro, ya reconciliado con el estado por par releído bajo el candado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InputAuthorization {
    /// El cache global de la sesión (`Session::input_granted`) a escribir.
    /// `Some(true)` concede, `Some(false)` deniega, `None` deja la sesión **sin
    /// decidir** para que el próximo evento vuelva a consultar (fallo transitorio).
    cache: Option<bool>,
    /// La transición a persistir en el estado por par del registro, o `None` para
    /// **no tocarlo** (un par ya `Revoked` no se resucita; un fallo transitorio no
    /// persiste).
    persist: Option<crate::registry::PeerInputAccess>,
}

/// Reconcilia el resultado del permiso maestro con el estado por par **releído
/// bajo el candado** y el pareo de la sesión, para decidir qué asentar. Puro y
/// medible: qa prueba la tabla sin bus ni compositor.
///
/// El orden importa:
/// 1. Par ya `Revoked` (una `RevokeInput` entró durante el diálogo): gana la
///    revocación —cache `Some(false)` y **no** se pisa el par—, así «revoke pega»
///    se sostiene aunque la persona termine aceptando el diálogo.
/// 2. Maestro **negado**: `Revoked` (pega), aun si el par ya no está pareado —en
///    ese caso `set_peer_input_access` lo ignora, pero la intención es revocar—.
/// 3. Par ya no pareado (se fue o hubo reemplazo): falla cerrado y **no** persiste;
///    el próximo `Input` vuelve a consultar.
/// 4. Maestro **concedido**: `Granted` junto con cache `Some(true)` —la invariante
///    que `decide_input_gate` documenta: `Some(true)` implica `Granted`—.
/// 5. Maestro **no disponible**: cache `None` (reintenta) y **no** persiste; un
///    fallo transitorio no deja al par `Revoked` para siempre.
fn resolve_input_authorization(
    master: crate::permiso::InputPermission,
    still_paired: bool,
    current_peer: crate::registry::PeerInputAccess,
) -> InputAuthorization {
    use crate::permiso::InputPermission;
    use crate::registry::PeerInputAccess;
    if matches!(current_peer, PeerInputAccess::Revoked) {
        return InputAuthorization {
            cache: Some(false),
            persist: None,
        };
    }
    if matches!(master, InputPermission::Denied) {
        return InputAuthorization {
            cache: Some(false),
            persist: Some(PeerInputAccess::Revoked),
        };
    }
    if !still_paired {
        return InputAuthorization {
            cache: Some(false),
            persist: None,
        };
    }
    match master {
        InputPermission::Allowed => InputAuthorization {
            cache: Some(true),
            persist: Some(PeerInputAccess::Granted),
        },
        InputPermission::Unavailable => InputAuthorization {
            cache: None,
            persist: None,
        },
        // Defensivo: este camino inicial se alimenta de [`can_control_input`], que nunca
        // devuelve `Unknown` (ante la ausencia de decisión abre diálogo). El outcome
        // `Unknown` sólo lo produce el re-check en vivo, que se asienta por
        // [`apply_master_input_revocation`], no por acá. Se trata como `Unavailable`: sin
        // decisión, cache `None` (el próximo evento vuelve a preguntar) y nada que persistir.
        InputPermission::Unknown => InputAuthorization {
            cache: None,
            persist: None,
        },
        // `Denied` ya se resolvió arriba.
        InputPermission::Denied => InputAuthorization {
            cache: Some(false),
            persist: Some(PeerInputAccess::Revoked),
        },
    }
}

/// Asienta la decisión del permiso maestro en **una sola adquisición del
/// candado**: comprueba que la sesión siga ocupando la ranura, **relee** el estado
/// por par (que una `RevokeInput` pudo cambiar durante el diálogo), reconcilia con
/// [`resolve_input_authorization`] y escribe el cache de la sesión **y** la
/// transición del par juntos, sin soltar el candado entre medio.
///
/// Fusionar las dos escrituras cierra la carrera que rompía «revoke pega»: antes
/// `settle` y `persist` iban en candados distintos, así que una aceptación del
/// diálogo podía pisar una revocación que había entrado en el medio. Ahora la
/// invariante de [`decide_input_gate`] (`Some(true)` implica `Granted`, asentados
/// bajo el mismo candado) vale de verdad.
///
/// Si la auto-transición deja el estado por par en un valor **distinto** al que
/// tenía (p. ej. `Unset`→`Granted` al conceder el maestro en el primer contacto,
/// o `Unset`→`Revoked` al negarlo), emite `peers_changed` —igual que
/// `revoke_input`/`enable_input`— para que el panel repinte el toggle sin sondear.
/// La señal va **después de soltar el candado**, como el resto de los emisores.
///
/// Devuelve qué hacer con el inyector: `Some(true)` abrirlo, `Some(false)`
/// soltar los botones, `None` no tocarlo (fallo transitorio o sesión reemplazada).
async fn commit_input_authorization(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    session_id: u64,
    master: crate::permiso::InputPermission,
    authorize_epoch: u64,
) -> Option<bool> {
    let mut guard = state.lock().await;
    // ¿Sigue esta sesión ocupando la ranura del par? Si un reemplazo la tomó
    // (mismo `device_id`, otro `session_id`) o la sesión se fue, no se toca nada:
    // su estado es de la sesión nueva, no de la que lanzó esta consulta.
    let owns = guard
        .channel
        .as_ref()
        .and_then(|ch| ch.sessions.get(device_id))
        .is_some_and(|session| owns_session_slot(Some(session.session_id), session_id));
    if !owns {
        return None;
    }
    let still_paired = guard
        .channel
        .as_ref()
        .and_then(|ch| ch.sessions.get(device_id))
        .is_some_and(|session| session.paired);
    // Releído bajo ESTE candado: una `RevokeInput` que entró durante el diálogo ya
    // dejó el par en `Revoked`, y esa revocación debe ganar.
    let current_peer = guard.registry.peer_input_access(device_id);
    let mut auth = resolve_input_authorization(master, still_paired, current_peer);
    // FIX TOCTOU: si el maestro-input cambió MIENTRAS esta autorización consultaba (la
    // época se movió), la lectura del maestro quedó rancia y no se asienta nada derivado
    // de ella: cache `None` (el próximo evento re-consulta) y el par no se toca. Ver
    // [`MASTER_INPUT_EPOCH`]. El guard es simétrico, cubre los dos sentidos:
    //
    // - `Allowed` rancio → `Some(true)`: reabriría el corte que `apply_master_input_revocation`
    //   acaba de hacer. (El barrido de `apply_...` cubre además el orden inverso sobre el
    //   cache de la sesión: si esta escritura llega antes del bump, el barrido la pisa.)
    // - `Denied` rancio → `persist: Some(Revoked)`: persistiría una revocación por par que
    //   un re-grant del maestro NO limpia (el maestro es ortogonal al estado por par: el
    //   barrido de `apply_...` con `Allowed` sólo levanta el cache, no toca el registro),
    //   así que el par quedaría bloqueado entre reconexiones hasta habilitar input localmente.
    //   Acá no hay barrido que lo deshaga, por eso el guard tiene que atrapar la escritura.
    //
    // Fail-closed: un grant nuevo se descarta TAMBIÉN si la escucha de revocación no está
    // viva (`!MASTER_WATCH_HEALTHY`): con el watch caído no se puede saber si el maestro
    // sigue concediendo. La revocación, en cambio, se mira SÓLO contra la época: un `Denied`
    // con la escucha caída es fail-closed y SÍ debe persistir. En ambos casos se reusa el
    // camino «no disponible»; al recuperar la salud, el próximo evento vuelve a consultar.
    let epoch_moved = MASTER_INPUT_EPOCH.load(Ordering::SeqCst) != authorize_epoch;
    let stale_grant = matches!(auth.cache, Some(true))
        && (epoch_moved || !MASTER_WATCH_HEALTHY.load(Ordering::SeqCst));
    let stale_revoke = matches!(
        auth.persist,
        Some(crate::registry::PeerInputAccess::Revoked)
    ) && epoch_moved;
    if stale_grant || stale_revoke {
        auth = InputAuthorization {
            cache: None,
            persist: None,
        };
    }
    // Las dos escrituras, juntas, bajo el mismo candado.
    settle_input_grant(&mut guard, device_id, session_id, auth.cache);
    let peer_changed = persist_peer_input_access(&mut guard, device_id, session_id, auth.persist);
    // Si el estado por par cambió de verdad, el panel tiene que repintar el toggle.
    // La conexión guardada (la puso `run`; `None` en pruebas) se clona **bajo el
    // candado** y la señal se emite **después de soltarlo**, para no sostenerlo
    // durante la emisión, como el resto de los emisores del canal.
    let connection = peer_changed
        .then(|| guard.channel.as_ref().and_then(|ch| ch.connection.clone()))
        .flatten();
    drop(guard);
    if let Some(connection) = connection {
        emit_peer_changed(&connection).await;
    }
    auth.cache
}

/// Persiste la transición del estado por par en el registro de pareo, bajo la
/// misma guarda de propiedad de ranura que [`settle_input_grant`]: sólo si la
/// sesión que hoy ocupa el `device_id` es la que lanzó la consulta
/// ([`owns_session_slot`]). Así una decisión calculada para una sesión vieja no
/// pisa la de reemplazo. `None` no persiste nada. Opera sobre el estado **ya
/// bloqueado** para asentarse junto con [`settle_input_grant`] bajo un único
/// candado (ver [`commit_input_authorization`]). Es best-effort
/// ([`crate::registry::Registry::save_or_log`]): un fallo de disco se recupera
/// solo —al reiniciar, un par sin asentar vuelve a consultar y uno revocado por
/// maestro denegado se revoca de nuevo—; la revocación explícita por la persona va
/// por [`revoke_input`], que sí falla si no se guarda.
///
/// Devuelve si el estado por par **cambió de verdad** (un valor distinto al que ya
/// tenía), para que [`commit_input_authorization`] emita `peers_changed` sólo ante
/// un cambio efectivo —reescribir el mismo estado no repinta nada—.
fn persist_peer_input_access(
    state: &mut State,
    device_id: &str,
    session_id: u64,
    access: Option<crate::registry::PeerInputAccess>,
) -> bool {
    let Some(access) = access else {
        return false;
    };
    let owns = state
        .channel
        .as_ref()
        .and_then(|ch| ch.sessions.get(device_id))
        .is_some_and(|session| owns_session_slot(Some(session.session_id), session_id));
    if !owns {
        return false;
    }
    // El valor previo, bajo el mismo candado, para distinguir un cambio efectivo
    // (p. ej. `Unset`→`Granted`) de reescribir el mismo estado.
    let previous = state.registry.peer_input_access(device_id);
    if state.registry.set_peer_input_access(device_id, access) {
        state.registry.save_or_log();
        return previous != access;
    }
    false
}

/// Le pide al inyector de entrada, si hay uno, que suelte todos los botones
/// apretados. Se usa al cerrar la puerta de entrada (denegar el permiso) o al
/// desparear: un botón que el par dejó apretado no debe quedar trabado en el
/// compositor. Si no hay inyector no hay botones que soltar.
async fn request_injector_release_all(state: &Arc<Mutex<State>>) {
    let guard = state.lock().await;
    if let Some(injector) = guard
        .channel
        .as_ref()
        .and_then(|ch| ch.input_injector.as_ref())
    {
        injector.sink().request_release_all();
    }
}

/// Detalle para el re-check del maestro `input` en vivo. No identifica un teléfono —el
/// maestro es de toda la máquina— y no cambia la decisión: sólo alimentaría un diálogo,
/// que en una reconsulta de un permiso ya decidido no se abre.
const MASTER_RECHECK_DETAIL: &str = "revocación en vivo del control de entrada";

/// Reacciona a un `PermissionChanged` del maestro `input` cortando (o reconciliando) EN
/// VIVO **todas** las sesiones, sin esperar al próximo evento del par. Es el kill-switch
/// del CWE-863: hasta acá el cache `Some(true)` sobrevivía a una revocación del Resource
/// maestro y el teléfono seguía inyectando.
///
/// Barre todas las sesiones porque la señal trae `(uid, resource_id)` sin `device_id` y
/// el maestro es de toda la máquina. Primero mueve [`MASTER_INPUT_EPOCH`] para invalidar
/// cualquier autorización en vuelo (FIX TOCTOU), después reconsulta con timeout corto
/// ([`crate::permiso::recheck_input_master`]) y asienta según el resultado:
/// - **Denegado** (autoritativo): cada sesión concedida (`Some(true)`) pasa a `Some(false)`.
/// - **No disponible** (tras los reintentos): cada concedida pasa a `None` —corta igual
///   (el hot path no inyecta en `None`) y se auto-cura: el próximo evento re-consulta—.
/// - **Concedido**: sólo se levanta un `Some(false)` rancio a `None` (una concesión en
///   vivo, o un blip recuperado); una sesión ya `Some(true)` se deja como está.
///
/// Todo **en memoria**: el maestro es un interruptor global por-uid, ortogonal al estado
/// por par ([`crate::registry::PeerInputAccess`]); no se rutea por [`revoke_input`], que
/// persistiría `Revoked` y dejaría a cada par revocado tras re-habilitar el maestro. El
/// inyector compartido se suelta una sola vez (idempotente, «soltar de más es inocuo»).
async fn apply_master_input_revocation(state: &Arc<Mutex<State>>) {
    use crate::permiso::InputPermission;
    // Mover la época ANTES de reconsultar y de barrer: invalida toda autorización en
    // vuelo que haya consultado antes de esta revocación.
    MASTER_INPUT_EPOCH.fetch_add(1, Ordering::SeqCst);

    // Marcar la reconciliación en vuelo ANTES del re-check (que corre sin el candado y
    // tarda hasta ~1.5s): mientras tanto [`admit_input_event`] bloquea los eventos nuevos
    // sin bajar la salud, dejando pasar sólo la suelta de un botón ya sostenido. El flag
    // baja recién BAJO el candado, junto con el asentamiento, en todos los caminos de
    // retorno de abajo (ver [`RECHECK_IN_FLIGHT`]).
    RECHECK_IN_FLIGHT.store(true, Ordering::SeqCst);

    let master = crate::permiso::recheck_input_master(MASTER_RECHECK_DETAIL).await;

    let mut guard = state.lock().await;
    let Some(ch) = guard.channel.as_mut() else {
        // Sin canal no hay nada que asentar ni sesión que admita entrada, pero el flag
        // igual baja acá, bajo el candado, para no dejarlo colgado bloqueando.
        RECHECK_IN_FLIGHT.store(false, Ordering::SeqCst);
        return;
    };
    let mut cut = false;
    for session in ch.sessions.values_mut() {
        match master {
            InputPermission::Denied => {
                if session.input_granted == Some(true) {
                    session.input_granted = Some(false);
                    cut = true;
                }
            }
            InputPermission::Unavailable => {
                if session.input_granted == Some(true) {
                    session.input_granted = None;
                    cut = true;
                }
            }
            // Nunca se escribe `Some(true)` directo: saltearía la reconciliación con el
            // par y rompería la invariante `Some(true)`⟹par `Granted`. Sólo se levanta un
            // `Some(false)` rancio a `None` para que el próximo evento vuelva a autorizar.
            InputPermission::Allowed => {
                if session.input_granted == Some(false) {
                    session.input_granted = None;
                }
            }
            // Decisión LIMPIADA (`unknown`, ni allow ni deny): la ausencia de decisión es
            // autoritativa. Se suelta el grant activo (`Some(true)`→`None`, con corte de
            // botones) y además se levanta una denegación **rancia** (`Some(false)`→`None`),
            // para que el próximo evento caiga en `Undecided` y vuelva a preguntar. A
            // diferencia de `Unavailable` (timeout/error transitorio, que PRESERVA la
            // denegación por par), acá la decisión dejó de existir, así que no se conserva.
            InputPermission::Unknown => match session.input_granted {
                Some(true) => {
                    session.input_granted = None;
                    cut = true;
                }
                Some(false) => session.input_granted = None,
                None => {}
            },
        }
    }
    if cut {
        if let Some(injector) = ch.input_injector.as_ref() {
            injector.sink().request_release_all();
        }
    }
    // Asentamiento hecho: el `input_granted` autoritativo ya está escrito bajo este
    // candado. Recién ahora baja el flag —en el MISMO guard que el barrido— para que no
    // quede hueco: un evento que corra entre el asentamiento y este `store` ve el flag
    // todavía activo (bloqueado), y el que corra después ya lee el grant autoritativo.
    RECHECK_IN_FLIGHT.store(false, Ordering::SeqCst);
}

/// Espera entre intentos de (re)suscripción a `PermissionChanged`: si el servicio no está
/// o el bus se cae, se reintenta sin ocupar la CPU.
const MASTER_WATCH_REINTENTO: std::time::Duration = std::time::Duration::from_secs(5);

/// Lanza la tarea que escucha `PermissionChanged` y corta la entrada en vivo al revocarse
/// el maestro `input`. Resiliente: si el servicio no está o el bus se cae, reintenta con
/// espera; el canal no depende de esto para arrancar (patrón «dos buses» de
/// [`crate::permiso`]: la conexión al bus del sistema se abre acá, no al boot).
fn spawn_master_input_watch(state: Arc<Mutex<State>>) {
    tokio::spawn(async move {
        loop {
            if let Err(err) = watch_master_input_once(&state).await {
                debug!(%err, "escucha de PermissionChanged no disponible: se reintenta");
            }
            tokio::time::sleep(MASTER_WATCH_REINTENTO).await;
        }
    });
}

/// Una vuelta de la escucha: arma el proxy, se suscribe y procesa señales hasta que el
/// stream se cierra o falla. Cada `PermissionChanged` del recurso `input` dispara
/// [`apply_master_input_revocation`]. Reaccionar a señales de otros uids es inocuo: el
/// re-check es auto-ámbito (nuestro pid/exe), así que a lo sumo reconsulta de más.
///
/// Además de las señales, sigue el **dueño del nombre** del servicio. En zbus 5 un stream
/// de señal plano sólo termina cuando cae la CONEXIÓN (el bus), no cuando el dueño del
/// nombre `ar.net.vasak.os.Permissions` desaparece: si `vasak-permissions` se reinicia con
/// el dbus-daemon vivo (upgrade, crash, `systemctl restart` — la interrupción más común),
/// `stream.next()` quedaría bloqueado para siempre, la salud seguiría `true` y
/// `admit_input_event` seguiría inyectando sobre un `input_granted=Some(true)` rancio. El
/// cambio de dueño cierra esa ceguera.
async fn watch_master_input_once(state: &Arc<Mutex<State>>) -> Result<(), String> {
    // Ciego hasta probar lo contrario: mientras no haya una suscripción viva Y
    // reconciliada, la compuerta fail-closed ([`MASTER_WATCH_HEALTHY`]) no deja inyectar.
    // El orden de abajo es la clave de «sin ventana nueva»: cualquier `?` que corte antes
    // de `store(true)` deja la salud en `false`.
    MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
    let proxy = crate::permiso::connect_permissions_events().await?;
    let mut stream = proxy
        .receive_permission_changed()
        .await
        .map_err(|e| format!("no se pudo suscribir a PermissionChanged: {e}"))?;
    // Seguir el dueño del nombre bien conocido del servicio (sobre el MISMO proxy/nombre que
    // las señales): `None` ⇒ el servicio se cayó (ciego inmediato), `Some(_)` ⇒ volvió o fue
    // reemplazado (reconciliar y re-sanar). Sin esto, un reinicio del servicio con el bus
    // vivo dejaría el watch bloqueado en `stream.next()` con la salud rancia en `true`.
    let mut owner_changes = proxy
        .inner()
        .receive_owner_changed()
        .await
        .map_err(|e| format!("no se pudo seguir al dueño del servicio de permisos: {e}"))?;
    // Reconciliar UNA vez recién suscripto: las señales de D-Bus no son durables, así
    // que una revocación caída durante la interrupción de la suscripción o entre
    // reintentos se perdió y dejaría una sesión con `input_granted=Some(true)` admitiendo
    // entrada (bypass). Va DESPUÉS de suscribir y ANTES del loop a propósito: suscribir →
    // reconciliar → procesar no deja ventana (lo perdido se reconcilia acá, lo posterior
    // llega por el stream); si fuera antes de suscribir, quedaría una ventana entre
    // reconciliar y suscribir por donde una revocación podría colarse sin verse.
    apply_master_input_revocation(state).await;
    // La reconciliación de arranque recicla hasta ~1.5s y en ese lapso todavía no se polea
    // `owner_changes`: si el servicio se cae (o es reemplazado) mientras tanto, su cambio de
    // dueño queda buffereado en el stream. Re-sanar sin drenarlo abriría una ventana con la
    // salud en `true` sobre un grant reconciliado contra un dueño que ya no es el actual, y
    // otra tarea podría admitir entrada antes de que el `select!` procese la pérdida (misma
    // carrera que el reemplazo directo, #3, pero en el arranque/retry). Con la salud aún en
    // `false` se vacían acá los cambios de dueño ya disponibles; lo que decide re-sanar es la
    // ÚLTIMA presencia vista. `now_or_never` no espera por los que todavía no llegaron (esos
    // los cubre el `select!`).
    let mut owner_present = true;
    loop {
        match owner_changes.next().now_or_never() {
            // Nada más buffereado de inmediato: se decide con la última presencia vista.
            None => break,
            // El stream de dueño se cerró: a ciego y se sale del watch (como los brazos que
            // cierran el watch); el reintento de `spawn_master_input_watch` reconectará.
            Some(None) => {
                MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
                return Ok(());
            }
            // El dueño desapareció: queda fail-closed; se sigue drenando por si después llega
            // un reemplazo. Con la salud aún en `false` ya no se admite ningún `release`, así que
            // un botón que el par dejó apretado quedaría trabado en el escritorio: se suelta acá,
            // igual que el brazo vivo de pérdida de dueño. `request_injector_release_all` toma el
            // candado, con lo que el cleanup se serializa con la admisión.
            Some(Some(None)) => {
                owner_present = false;
                request_injector_release_all(state).await;
            }
            // Otro dueño ya buffereado: reconciliar de nuevo contra él y marcar presencia.
            Some(Some(Some(_))) => {
                apply_master_input_revocation(state).await;
                owner_present = true;
            }
        }
    }
    // Sana SÓLO tras suscribir, reconciliar Y confirmar que el dueño sigue presente: recién
    // ahora el stream cubre toda revocación futura y lo perdido ya se reconcilió, así que
    // admitir entrada vuelve a ser seguro. Si lo último drenado fue una ausencia de dueño, la
    // salud queda en `false` (fail-closed) y el `select!` espera a un dueño nuevo que la sane.
    if owner_present {
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);
    }
    'watch: loop {
        tokio::select! {
            // `PermissionChanged`: lo de siempre. `None` ⇒ se cerró el stream (cayó la
            // conexión/el bus) ⇒ a ciego y a reintentar.
            signal = stream.next() => {
                let Some(signal) = signal else {
                    break;
                };
                let Ok(args) = signal.args() else {
                    continue;
                };
                if args.resource_id() == crate::permiso::INPUT {
                    apply_master_input_revocation(state).await;
                }
            }
            // Cambio de dueño del nombre del servicio.
            owner = owner_changes.next() => {
                match owner {
                    // Dueño → `None`: el servicio se cayó. A ciego de inmediato; la
                    // compuerta en `admit_input_event` ya bloquea con salud=false, así que
                    // NO se toca `input_granted` acá (reconciliar sin servicio daría
                    // `Unavailable` y lo limpiaría de más; basta con cerrar la inyección).
                    // Con la salud en `false` ya no se admite ningún `release`, así que un
                    // botón que el par dejó apretado quedaría trabado en el escritorio: se
                    // suelta acá. `request_injector_release_all` toma el candado, con lo que
                    // el cleanup se serializa con la admisión (un press que pasó el chequeo de
                    // salud=true queda antes de la suelta, o nunca ocurre porque ya lee
                    // salud=false). La suelta es global (limitación del inyector compartido).
                    Some(None) => {
                        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
                        request_injector_release_all(state).await;
                    }
                    // Dueño → `Some`: el servicio volvió o fue reemplazado. Un reemplazo
                    // directo (otro dueño toma el nombre con `ReplaceExisting`) llega como
                    // `Some(nuevo)` SIN un `None` previo, así que la salud seguiría en `true`:
                    // hay que bajarla ANTES de reconciliar, o durante la consulta (que puede
                    // tardar) una sesión con un grant previo seguiría admitiendo. Reconciliar
                    // como en el arranque (una revocación caída mientras no estaba se perdió) y
                    // recién entonces re-sanar. Nunca `store(true)` antes de reconciliar: se
                    // mantiene el orden fail-closed.
                    Some(Some(_)) => {
                        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
                        apply_master_input_revocation(state).await;
                        // `apply_master_input_revocation` recicla hasta ~1.5s y en ese lapso el
                        // `select!` no polea `owner_changes`: si el dueño vuelve a cambiar mientras
                        // tanto, su `NameOwnerChanged` queda buffereada en el stream. Re-sanar sin
                        // drenarla reabriría la admisión sobre un grant reconciliado contra un
                        // dueño que ya no es el actual (CWE-863). Con la salud en `false`, se
                        // vacían acá y ahora los cambios de dueño ya disponibles; `now_or_never` no
                        // espera por los que todavía no llegaron (esos los cubre el `select!`). Lo
                        // que decide re-sanar es la ÚLTIMA presencia vista, no «vi algún `None`»:
                        // si durante el drenado el servicio se cae y lo último es un dueño AUSENTE,
                        // se queda fail-closed y el `select!` espera a un dueño nuevo; recién si lo
                        // último es un dueño PRESENTE (y ya reconciliado) se re-sana.
                        let mut dueno_presente = true;
                        loop {
                            match owner_changes.next().now_or_never() {
                                // Nada más buffereado de inmediato: se decide con la última
                                // presencia vista.
                                None => break,
                                // El stream se cerró: a ciego; se sale del watch (la salida hace
                                // `store(false)`), como en los otros brazos.
                                Some(None) => break 'watch,
                                // El dueño desapareció: queda fail-closed; se sigue drenando por si
                                // después llega un reemplazo. Con la salud ya en `false` no se admite
                                // ningún `release`, así que un botón que el par dejó apretado quedaría
                                // trabado: se suelta acá, igual que el brazo vivo de pérdida de dueño
                                // (el candado serializa el cleanup con la admisión).
                                Some(Some(None)) => {
                                    dueno_presente = false;
                                    request_injector_release_all(state).await;
                                }
                                // Otro dueño ya buffereado: reconciliar de nuevo contra él y marcar
                                // presencia antes de volver a chequear si queda algo pendiente.
                                Some(Some(Some(_))) => {
                                    apply_master_input_revocation(state).await;
                                    dueno_presente = true;
                                }
                            }
                        }
                        // Sólo se re-sana si el dueño final está PRESENTE y reconciliado. Si lo
                        // último fue un dueño ausente (el servicio se fue durante el drenado), la
                        // salud queda en `false` (fail-closed) y el `select!` externo espera a un
                        // dueño nuevo que la vuelva a sanar.
                        if dueno_presente {
                            MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);
                        }
                    }
                    // El stream de dueño se cerró (cayó la conexión): a ciego, igual que con
                    // el de señales.
                    None => break,
                }
            }
        }
    }
    // Algún stream se cerró: sin suscripción viva se vuelve a ciego, y el reintento de
    // `spawn_master_input_watch` reconciliará y re-sanará al reconectar.
    MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
    Ok(())
}

/// Toma un permiso del semáforo de segunda pantalla, o `None` si ya hay un arranque
/// en curso ([`MAX_CONCURRENT_SECOND_SCREENS`]) o no hay canal. No espera: un pedido
/// de más se descarta en vez de encolarse.
async fn second_screen_permit(
    state: &Arc<Mutex<State>>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let guard = state.lock().await;
    let semaphore = guard.channel.as_ref()?.second_screens.clone();
    semaphore.try_acquire_owned().ok()
}

/// Recibe un archivo ofrecido por un par pareado: lo baja, emite la señal de
/// D-Bus si salió bien y, en todo caso, le contesta al par con el `FileResult`
/// por la sesión de control. Corre en su propia tarea para no bloquear el bucle
/// de la sesión durante la transferencia.
#[allow(clippy::too_many_arguments)]
async fn receive_file(
    offer: FileOffer,
    filename: String,
    peer_ip: IpAddr,
    expected_fingerprint: String,
    // El permiso del semáforo de transferencias: se sostiene mientras dura la
    // recepción y se suelta al terminar la tarea.
    _permit: tokio::sync::OwnedSemaphorePermit,
    device_id: String,
    state: Arc<Mutex<State>>,
    connection: zbus::Connection,
) {
    let ok = match download_file(&offer, &filename, peer_ip, &expected_fingerprint, &state).await {
        Ok(path) => {
            // El nombre final puede diferir del propuesto si hubo que desambiguar
            // (`foto (1).jpg`): se saca de la ruta para que la señal y el archivo
            // coincidan.
            let final_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| filename.clone());
            info!(%device_id, file = %final_name, "archivo recibido");
            // El daemon no abre el archivo ni toca el escritorio: sólo avisa el
            // nombre y la ruta final para que otro decida qué hacer.
            emit_file_received(&connection, &final_name, &path.to_string_lossy()).await;
            true
        }
        Err(err) => {
            debug!(%device_id, %err, "no se pudo recibir el archivo ofrecido");
            false
        }
    };
    let guard = state.lock().await;
    if let Some(ch) = guard.channel.as_ref() {
        ch.send_to(&device_id, Message::FileResult { id: offer.id, ok });
    }
}

/// Baja los bytes de un `FileOffer`: disca el puerto de carga del par por el mismo
/// TLS mutuo que la sesión de control, **comprueba que presente la misma huella
/// fijada** que el par pareado, lee exactamente `size` bytes a un temporal y lo
/// renombra al nombre final (desambiguado si ya existe). Devuelve la ruta final, o
/// un error que deja `ok: false` y no deja ningún archivo a medias.
async fn download_file(
    offer: &FileOffer,
    filename: &str,
    peer_ip: IpAddr,
    expected_fingerprint: &str,
    state: &Arc<Mutex<State>>,
) -> Result<std::path::PathBuf, String> {
    let dir = dirs::download_dir().ok_or("no hay carpeta de descargas")?;

    // Mismo TLS mutuo que el control: se arma el config de cliente desde la
    // identidad del canal y se disca a la IP del par con el puerto de **carga**
    // del offer (no el de control).
    let identity = {
        let guard = state.lock().await;
        guard.channel.as_ref().map(|ch| ch.identity.clone())
    }
    .ok_or("el canal no está activo")?;
    let client_cfg = transport::client_config(&identity)
        .map_err(|err| format!("configuración TLS de carga inválida: {err}"))?;
    let connector = TlsConnector::from(Arc::new(client_cfg));
    // El nombre del servidor en el TLS no se valida (no hay CA, la confianza la da
    // la huella del certificado), pero rustls pide uno bien formado.
    let server_name = rustls_pki_types::ServerName::try_from("vasak-connect")
        .map_err(|err| format!("nombre de servidor inválido: {err}"))?
        .to_owned();
    let addr = SocketAddr::new(peer_ip, offer.payload_port);
    let mut tls = timeout(HANDSHAKE_TIMEOUT, async {
        let tcp = TcpStream::connect(addr).await?;
        connector.connect(server_name, tcp).await
    })
    .await
    .map_err(|_| "la conexión de carga no se completó a tiempo".to_string())?
    .map_err(|err| format!("no se pudo abrir la conexión de carga: {err}"))?;

    // El verificador de TLS acepta cualquier certificado (la confianza es posterior
    // al handshake, como en la ruta de control): acá se cierra el pinning. El puerto
    // de carga tiene que presentar la **misma huella fijada** que el par pareado de
    // la sesión de control; si no, es un atacante on-path que ganó la carrera a la
    // IP:puerto, y se corta antes de abrir ningún archivo en descargas.
    let presented = {
        let (_, conn) = tls.get_ref();
        peer_fingerprint(conn.peer_certificates())
    };
    match presented {
        Some(fp) if pure::fingerprints_equal(&fp, expected_fingerprint) => {}
        _ => {
            return Err(
                "el puerto de carga presentó otro certificado que el del par pareado".into(),
            )
        }
    }

    // Temporal oculto y único: no deriva de nada que el par controle.
    // `stream_payload_to_file` lo abre con O_EXCL y, si lo creó, lo borra ante
    // cualquier error; si la apertura falla porque el `.part` ya existe (no es
    // nuestro: un leftover o un symlink plantado), vuelve con error sin tocarlo.
    let part = NEXT_PART_ID.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".vsk-connect-{part}.part"));
    stream_payload_to_file(&mut tls, offer.size, &tmp).await?;

    // Publicado atómico sin reemplazo: `hard_link` crea el nombre final apuntando
    // al mismo inodo que el temporal (misma carpeta, mismo FS) y **falla con
    // `AlreadyExists`** si el destino ya existe —así dos transferencias del mismo
    // nombre no se pisan, cosa que un `try_exists` + `rename` no evita por la
    // carrera—. Tampoco sigue un symlink en el destino. En colisión se prueba el
    // siguiente nombre numerado; al enlazar bien, se borra el temporal.
    let mut n = 0u32;
    let final_path = loop {
        let candidate = dir.join(pure::numbered_filename(filename, n));
        match tokio::fs::hard_link(&tmp, &candidate).await {
            Ok(()) => break candidate,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                n += 1;
                if n > 10_000 {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err("demasiados archivos con ese nombre en descargas".into());
                }
            }
            Err(err) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(format!("no se pudo publicar el archivo: {err}"));
            }
        }
    };
    let _ = tokio::fs::remove_file(&tmp).await;
    Ok(final_path)
}

/// Abre el temporal con O_EXCL y recibe en él exactamente `size` bytes. Devuelve
/// error sin tocar nada si la apertura falla porque el `.part` ya existe —no es
/// nuestro: un leftover o un symlink plantado que O_EXCL se niega a seguir— y, si
/// el temporal **sí** lo creó esta transferencia, lo borra ante cualquier error de
/// la recepción, para no dejar un archivo a medias.
async fn stream_payload_to_file(
    reader: &mut (impl AsyncReadExt + Unpin),
    size: u64,
    tmp: &std::path::Path,
) -> Result<(), String> {
    // `create_new` (O_EXCL) crea el temporal sólo si no existe: falla en vez de
    // escribir a través de un symlink que una app local hostil haya plantado con
    // ese nombre predecible. Si falla acá el archivo no es nuestro, así que se
    // vuelve con error **antes** de que haya nada que limpiar.
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)
        .await
        .map_err(|err| format!("no se pudo crear el temporal: {err}"))?;
    // De acá en más el temporal es nuestro: si la recepción falla, se borra.
    match write_payload(file, reader, size).await {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = tokio::fs::remove_file(tmp).await;
            Err(err)
        }
    }
}

/// Recibe exactamente `size` bytes de `reader` al `file` ya abierto, en trozos para
/// no cargar el archivo entero en memoria. Falla si el par cierra antes (cuerpo
/// corto), si manda de más (cuerpo largo) o si deja de enviar más de
/// [`PAYLOAD_IDLE_TIMEOUT`] (se da por muerta).
async fn write_payload(
    mut file: tokio::fs::File,
    reader: &mut (impl AsyncReadExt + Unpin),
    size: u64,
) -> Result<(), String> {
    let mut remaining = size;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = match timeout(PAYLOAD_IDLE_TIMEOUT, reader.read(&mut buf[..want])).await {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(format!("error al leer el payload: {err}")),
            Err(_) => return Err("el par dejó de enviar: se agotó el tiempo".into()),
        };
        if n == 0 {
            return Err("el par cerró antes de enviar todos los bytes anunciados".into());
        }
        file.write_all(&buf[..n])
            .await
            .map_err(|err| format!("no se pudo escribir el archivo: {err}"))?;
        remaining -= n as u64;
    }
    // Ya están los `size` bytes: un emisor correcto cierra ahora. Si en una
    // ventana corta todavía llegan bytes, el cuerpo es más largo que el anunciado
    // y se rechaza; un cierre (`Ok(0)`) o el silencio dentro de esa ventana se
    // toman como fin para no demorar cada transferencia.
    match timeout(PAYLOAD_TRAILER_GRACE, reader.read(&mut buf[..1])).await {
        Ok(Ok(0)) | Err(_) => {}
        Ok(Ok(_)) => return Err("el par envió más bytes que los anunciados".into()),
        Ok(Err(err)) => return Err(format!("error al cerrar el payload: {err}")),
    }
    file.flush()
        .await
        .map_err(|err| format!("no se pudo vaciar el temporal: {err}"))?;
    Ok(())
}

/// Envía un archivo local a un par pareado y conectado. Es la superficie del
/// método de D-Bus `send_file`: valida el archivo y el par, abre un puerto TLS de
/// carga, le anuncia el `FileOffer` al par por la sesión de control, y deja que
/// una tarea sirva los bytes cuando el par disque (simétrico a [`download_file`],
/// que es la recepción: allá nosotros discamos, acá servimos). Devuelve el id de
/// la transferencia, con el que el panel correlaciona las señales de progreso y
/// de fin; o un error si no se puede siquiera empezar.
pub async fn send_file(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    path: &str,
) -> Result<String, String> {
    // Toda la validación y el armado (archivo, par pareado, puerto, oferta) viven
    // en `prepare_send`, que no toca D-Bus y por eso se puede probar. Acá sólo
    // queda enganchar la conexión a la tarea que sirve los bytes; la conexión sale
    // del runtime (la guardó `run`), para que el método de D-Bus no la reciba y
    // quede como un delegador mínimo.
    let prepared = prepare_send(state, device_id, path).await?;
    let connection = {
        let guard = state.lock().await;
        guard.channel.as_ref().and_then(|ch| ch.connection.clone())
    }
    .ok_or("el canal no tiene conexión de D-Bus")?;
    let id = prepared.id.clone();
    tokio::spawn(serve_file(
        prepared.listener,
        prepared.acceptor,
        prepared.file,
        prepared.size,
        prepared.fingerprint,
        prepared.permit,
        device_id.to_string(),
        prepared.id,
        connection,
    ));
    Ok(id)
}

/// Lo que `prepare_send` deja listo para que la tarea de `serve_file` sirva el
/// archivo: el puerto TLS ya abierto y su aceptador, la ruta y el tamaño, la huella
/// fijada contra la que comprobar al par, el permiso del semáforo y el id de la
/// transferencia (ya anunciada al par por la sesión de control).
struct PreparedSend {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    /// El archivo ya abierto: se abre al pedir el envío, no al servir, para fallar
    /// sincrónicamente si es ilegible y para que el descriptor quede fijado al
    /// inodo (un symlink plantado después no desvía el envío).
    file: tokio::fs::File,
    size: u64,
    fingerprint: String,
    permit: tokio::sync::OwnedSemaphorePermit,
    id: String,
}

/// Valida un envío y lo deja listo: comprueba el archivo, exige un par pareado y
/// conectado, toma el permiso de transferencia, abre el puerto TLS de carga, arma
/// el `FileOffer` y se lo anuncia al par por la sesión de control. No toca D-Bus
/// —eso queda para la tarea que sirve—, así que se puede probar entero. Devuelve
/// las piezas para servir, o el motivo por el que no se puede ni empezar.
async fn prepare_send(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    path: &str,
) -> Result<PreparedSend, String> {
    // El archivo tiene que existir y ser un archivo regular. Se **abre** acá (no al
    // servir): un archivo inexistente o ilegible falla ya, con un error que vuelve
    // sincrónico por D-Bus en vez de recién en `file_send_finished`; y el descriptor
    // queda fijado al inodo, así un symlink plantado en la ventana de espera no
    // desvía el envío a otro archivo. El tamaño sale del `fstat` del descriptor ya
    // abierto, para anunciarlo y servir exactamente esos bytes.
    let path = std::path::PathBuf::from(path);
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .map(str::to_string)
        .ok_or("la ruta no termina en un nombre de archivo")?;
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|err| format!("no se puede abrir el archivo: {err}"))?;
    let meta = file
        .metadata()
        .await
        .map_err(|err| format!("no se puede leer el archivo: {err}"))?;
    if !meta.is_file() {
        return Err("la ruta no es un archivo".into());
    }
    let size = meta.len();

    // El par tiene que estar pareado y con sesión abierta: a uno sin parear no se
    // le ofrece nada, igual que la recepción sólo acepta de pares pareados. De la
    // sesión se saca la huella fijada para comprobar el cert que presente al
    // conectarse al puerto de carga.
    let (fingerprint, identity) = {
        let guard = state.lock().await;
        let ch = guard.channel.as_ref().ok_or("el canal no está activo")?;
        let session = ch
            .sessions
            .get(device_id)
            .filter(|session| session.paired)
            .ok_or("no hay un par pareado y conectado con ese id")?;
        (session.fingerprint.clone(), ch.identity.clone())
    };

    // Un permiso del mismo semáforo que la recepción acota las transferencias en
    // vuelo. Se toma antes de abrir el puerto y la tarea lo sostiene hasta terminar.
    let permit = file_transfer_permit(state)
        .await
        .ok_or("hay demasiadas transferencias en curso")?;

    // Puerto TLS de carga, con el mismo config de servidor que el control (presenta
    // nuestra identidad y exige el cert del cliente). Efímero: uno por envío.
    let server_cfg = transport::server_config(&identity)
        .map_err(|err| format!("configuración TLS de carga inválida: {err}"))?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind(("0.0.0.0", 0))
        .await
        .map_err(|err| format!("no se pudo abrir el puerto de carga: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("no se pudo leer el puerto de carga: {err}"))?
        .port();

    let id = format!(
        "send-{}-{}",
        std::process::id(),
        NEXT_SEND_ID.fetch_add(1, Ordering::Relaxed)
    );
    let offer = pure::build_outgoing_offer(id.clone(), &name, size, port)
        .ok_or("el archivo no se puede ofrecer (vacío o más grande que el tope)")?;

    // Anunciar el archivo por la sesión de control, re-chequeando el pareo bajo el
    // mismo candado: entre que se leyó la huella y acá el par pudo desaparear
    // (`Unpair` deja la sesión pero pone `paired = false`), y `send_to` sólo mira
    // que la sesión exista. Sin este re-chequeo el archivo se serviría a un par
    // recién desapareado. Si ya no está pareado (o no hay sesión), se corta acá: el
    // listener y el permiso se sueltan sin spawnear nada.
    {
        let guard = state.lock().await;
        let ch = guard.channel.as_ref().ok_or("el canal no está activo")?;
        let session = ch
            .sessions
            .get(device_id)
            .filter(|session| session.paired)
            .ok_or("el par se desapareó mientras se preparaba el envío")?;
        if session
            .outbound
            .send(Outbound::Send(Message::FileOffer(offer)))
            .is_err()
        {
            return Err("no se pudo avisar al par del archivo".into());
        }
    }

    Ok(PreparedSend {
        listener,
        acceptor,
        file,
        size,
        fingerprint,
        permit,
        id,
    })
}

/// Sirve un archivo saliente: espera a que el par se conecte al puerto de carga,
/// le manda los bytes emitiendo progreso, y al terminar emite el resultado por
/// D-Bus. Corre en su propia tarea para no bloquear a quien llamó `send_file`.
#[allow(clippy::too_many_arguments)]
async fn serve_file(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mut file: tokio::fs::File,
    size: u64,
    expected_fingerprint: String,
    // El permiso del semáforo de transferencias: se sostiene mientras dura el envío
    // y se suelta al terminar la tarea.
    _permit: tokio::sync::OwnedSemaphorePermit,
    device_id: String,
    id: String,
    connection: zbus::Connection,
) {
    // El progreso va por un canal: la tarea que sirve lo empuja (sin `await` a
    // D-Bus en medio del copiado) y un emisor aparte lo convierte en señales.
    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<u64>();
    let emitter = {
        let connection = connection.clone();
        let device_id = device_id.clone();
        let id = id.clone();
        tokio::spawn(async move {
            while let Some(sent) = progress_rx.recv().await {
                emit_file_send_progress(&connection, &device_id, &id, sent, size).await;
            }
        })
    };

    let result = serve_file_once(
        &listener,
        &acceptor,
        &mut file,
        size,
        &expected_fingerprint,
        &progress_tx,
    )
    .await;

    // Cerrar el canal de progreso para que el emisor termine antes de la señal de
    // fin, y que ésta llegue después del último progreso.
    drop(progress_tx);
    let _ = emitter.await;

    match result {
        Ok(()) => {
            info!(%device_id, %id, "archivo enviado");
            emit_file_send_finished(&connection, &device_id, &id, true, "").await;
        }
        Err(err) => {
            debug!(%device_id, %id, %err, "no se pudo enviar el archivo");
            emit_file_send_finished(&connection, &device_id, &id, false, &err).await;
        }
    }
}

/// Acepta una conexión al puerto de carga, comprueba que el par presente la misma
/// huella fijada, y le manda exactamente `size` bytes del archivo ya abierto.
///
/// El pinning es simétrico al de [`download_file`]: el verificador de TLS acepta
/// cualquier certificado (no hay CA), así que acá se cierra comparando la huella
/// presentada contra la fijada del par. Un atacante que gane la carrera al puerto
/// no recibe el archivo. El archivo viene **ya abierto** desde `send_file` (su
/// descriptor), no se reabre por ruta: así un symlink plantado en la ventana de
/// espera no desvía el envío a otro archivo, y un archivo ilegible ya falló
/// sincrónicamente al pedir el envío. `None` del progreso lo maneja
/// [`stream_file_to_peer`].
async fn serve_file_once(
    listener: &TcpListener,
    acceptor: &TlsAcceptor,
    file: &mut tokio::fs::File,
    size: u64,
    expected_fingerprint: &str,
    progress: &mpsc::UnboundedSender<u64>,
) -> Result<(), String> {
    let (tcp, _addr) = timeout(SEND_ACCEPT_TIMEOUT, listener.accept())
        .await
        .map_err(|_| "el par no se conectó al puerto de carga a tiempo".to_string())?
        .map_err(|err| format!("no se pudo aceptar la conexión de carga: {err}"))?;
    let mut tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| "el par no completó el TLS de carga a tiempo".to_string())?
        .map_err(|err| format!("handshake de carga fallido: {err}"))?;

    let presented = {
        let (_, server_conn) = tls.get_ref();
        peer_fingerprint(server_conn.peer_certificates())
    };
    match presented {
        Some(fp) if pure::fingerprints_equal(&fp, expected_fingerprint) => {}
        _ => return Err("el par presentó otro certificado que el fijado".into()),
    }

    stream_file_to_peer(file, &mut tls, size, progress).await?;
    // Cerrar el lado de escritura para que el receptor vea el fin tras los `size`
    // bytes (es lo que su `write_payload` espera para cerrar bien). Con plazo: un
    // par que dejó de leer con el buffer de envío lleno colgaría el `shutdown` para
    // siempre, reteniendo el permiso y sin emitir nunca el fin. El payload ya se
    // escribió y vació; pasado el plazo, se da por cerrado igual.
    let _ = timeout(WRITE_TIMEOUT, tls.shutdown()).await;
    Ok(())
}

/// Manda exactamente `size` bytes del archivo por el stream, en trozos para no
/// cargarlo entero en memoria, empujando el total enviado por `progress` cada
/// [`PROGRESS_STEP`] y al terminar. Simétrico a [`write_payload`] (la recepción).
/// Falla si el archivo se acorta (menos bytes de los anunciados) o si la escritura
/// al par se corta o se cuelga ([`WRITE_TIMEOUT`]): una desconexión a mitad deja
/// esta transferencia en error, sin tocar nada más.
async fn stream_file_to_peer<W>(
    file: &mut tokio::fs::File,
    writer: &mut W,
    size: u64,
    progress: &mpsc::UnboundedSender<u64>,
) -> Result<(), String>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut sent = 0u64;
    let mut last_reported = 0u64;
    let mut buf = [0u8; 64 * 1024];
    while sent < size {
        let want = (size - sent).min(buf.len() as u64) as usize;
        let n = file
            .read(&mut buf[..want])
            .await
            .map_err(|err| format!("no se pudo leer el archivo: {err}"))?;
        if n == 0 {
            return Err("el archivo se acortó durante el envío".into());
        }
        match timeout(WRITE_TIMEOUT, writer.write_all(&buf[..n])).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(format!("el par se desconectó durante el envío: {err}")),
            Err(_) => return Err("el envío no avanzó a tiempo".into()),
        }
        sent += n as u64;
        if sent - last_reported >= PROGRESS_STEP || sent == size {
            last_reported = sent;
            let _ = progress.send(sent);
        }
    }
    match timeout(WRITE_TIMEOUT, writer.flush()).await {
        Ok(Ok(())) => {
            // Un archivo vacío no entra al bucle, así que el progreso final (0 de 0)
            // no se emitió arriba: se emite acá, **después** de vaciar bien, para no
            // anunciar el 100% si el flush falla. Para un archivo no vacío el bucle
            // ya mandó `sent == size` y esto no dispara.
            if size == 0 {
                let _ = progress.send(0);
            }
            Ok(())
        }
        Ok(Err(err)) => Err(format!("no se pudo vaciar el envío al par: {err}")),
        Err(_) => Err("el envío no se vació a tiempo".into()),
    }
}

/// Hace avanzar la máquina de pareo de una sesión con un evento y guarda el
/// estado nuevo. Devuelve la acción a aplicar, o `None` si no hay sesión.
///
/// Es el único lugar donde se decide el pareo: la decisión es pura
/// ([`advance_pairing`]); acá sólo se lee y se escribe el estado de la sesión.
async fn step_pairing(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    event: PairingEvent,
) -> Option<pure::PairingAction> {
    let mut guard = state.lock().await;
    let ch = guard.channel.as_mut()?;
    let session = ch.sessions.get_mut(device_id)?;
    let action = advance_pairing(&session.pair, event);
    session.pair = action.next.clone();
    Some(action)
}

/// Genera un par DH efímero X25519: la clave privada y su pública en bytes
/// crudos. `None` si el generador del sistema falla, en cuyo caso el pareo no
/// arranca (mejor que parear sin el compromiso).
fn generate_ephemeral() -> Option<(agreement::EphemeralPrivateKey, Vec<u8>)> {
    let rng = SystemRandom::new();
    let secret = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).ok()?;
    let public = secret.compute_public_key().ok()?;
    Some((secret, public.as_ref().to_vec()))
}

/// Computa el secreto compartido X25519 con la clave privada propia (que se
/// consume) y la pública del par. `None` si la pública del par es inválida.
fn compute_shared(secret: agreement::EphemeralPrivateKey, peer_public: &[u8]) -> Option<Vec<u8>> {
    agreement::agree_ephemeral(
        secret,
        &agreement::UnparsedPublicKey::new(&agreement::X25519, peer_public),
        |shared| shared.to_vec(),
    )
    .ok()
}

/// Inicia el pareo (somos el iniciador): genera la clave DH efímera, se
/// compromete a ella y hace avanzar la máquina con `LocalInitiate`. Sólo actúa si
/// la sesión no tenía un pareo en curso; si no, `None` y no se toca el material
/// DH. No hay `.await` tras tomar el candado, así que generar la clave con el
/// candado puesto no bloquea el runtime.
async fn begin_initiate(state: &Arc<Mutex<State>>, device_id: &str) -> Option<pure::PairingAction> {
    let mut guard = state.lock().await;
    let ch = guard.channel.as_mut()?;
    let session = ch.sessions.get_mut(device_id)?;
    if !matches!(session.pair, PairingState::Idle) {
        return None;
    }
    let (secret, public) = generate_ephemeral()?;
    let commitment = sas_commitment(&public);
    session.dh_secret = Some(secret);
    session.dh_public = public;
    let action = advance_pairing(&session.pair, PairingEvent::LocalInitiate { commitment });
    session.pair = action.next.clone();
    Some(action)
}

/// Responde a un `PairRequest` (somos el respondedor): guarda el compromiso del
/// par, genera nuestra clave DH efímera y hace avanzar la máquina con
/// `PeerRequest`, que manda el `PairDh`. Sólo actúa desde reposo; un `PairRequest`
/// repetido en medio de un pareo se ignora sin regenerar la clave.
async fn begin_respond(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    commitment: String,
) -> Option<pure::PairingAction> {
    let mut guard = state.lock().await;
    let ch = guard.channel.as_mut()?;
    let session = ch.sessions.get_mut(device_id)?;
    if !matches!(session.pair, PairingState::Idle) {
        return None;
    }
    let (secret, public) = generate_ephemeral()?;
    let own_dh_pub = hex::encode(&public);
    session.dh_secret = Some(secret);
    session.dh_public = public;
    let action = advance_pairing(
        &session.pair,
        PairingEvent::PeerRequest {
            commitment,
            own_dh_pub,
        },
    );
    session.pair = action.next.clone();
    Some(action)
}

/// La acción de abortar cuando el acuerdo X25519 con la clave del par falla. El
/// secreto efímero ya se consumió (`agree_ephemeral` lo consume aun al fallar),
/// así que dejar la sesión en su estado comprometido la dejaría trabada: no
/// podría completar el pareo ni reintentar (`begin_initiate` sólo arranca desde
/// `Idle`). Se trata como terminal: se resetea y se aborta para que el handler
/// cierre la sesión.
fn agreement_failed_abort(session: &mut Session) -> pure::PairingAction {
    session.pair = PairingState::Idle;
    pure::PairingAction {
        next: PairingState::Idle,
        send: None,
        pin: false,
        notify_code: None,
        abort: true,
    }
}

/// Procesa el `PairDh` del par (somos el iniciador): computa el secreto
/// compartido con nuestra clave, deriva el SAS con el orden canónico (iniciador
/// primero) y hace avanzar la máquina revelando nuestra clave. `None` si no
/// estábamos esperando el DH, si la ranura ya es de otra sesión o si la clave del
/// par es inválida; una acción con `abort` si el acuerdo DH falla.
async fn advance_on_peer_dh(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    session_id: u64,
    own_fingerprint: &str,
    peer_fingerprint: &str,
    peer_dh_hex: &str,
) -> Option<pure::PairingAction> {
    let mut guard = state.lock().await;
    let ch = guard.channel.as_mut()?;
    let session = ch.sessions.get_mut(device_id)?;
    // Sólo el dueño actual de la ranura toca el material DH: si esta sesión fue
    // reemplazada por otra con el mismo `device_id`, el lector viejo no debe
    // consumir la clave efímera de la nueva (dejaría a la nueva sin poder parear).
    if !owns_session_slot(Some(session.session_id), session_id) {
        return None;
    }
    if !matches!(session.pair, PairingState::OutgoingCommitted) {
        return None;
    }
    let peer_public = hex::decode(peer_dh_hex).ok()?;
    let secret = session.dh_secret.take()?;
    let own_public = session.dh_public.clone();
    let Some(shared) = compute_shared(secret, &peer_public) else {
        return Some(agreement_failed_abort(session));
    };
    // Iniciador: nuestra clave es `init_pub`, la del par `resp_pub`.
    let sas = derive_sas(
        &shared,
        &own_public,
        &peer_public,
        own_fingerprint,
        peer_fingerprint,
    );
    let action = advance_pairing(
        &session.pair,
        PairingEvent::PeerDh {
            reveal: hex::encode(&own_public),
            sas,
        },
    );
    session.pair = action.next.clone();
    Some(action)
}

/// Procesa el `PairReveal` del par (somos el respondedor): computa el secreto
/// compartido, deriva el mismo SAS (iniciador = el par) y hace avanzar la
/// máquina, que verifica el compromiso contra la clave revelada. `None` si no
/// estábamos esperando el reveal o si la clave del par es inválida; una acción
/// con `abort` si el compromiso no coincide.
async fn advance_on_peer_reveal(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    session_id: u64,
    own_fingerprint: &str,
    peer_fingerprint: &str,
    peer_dh_hex: &str,
) -> Option<pure::PairingAction> {
    let mut guard = state.lock().await;
    let ch = guard.channel.as_mut()?;
    let session = ch.sessions.get_mut(device_id)?;
    // Igual que en `advance_on_peer_dh`: sólo el dueño actual de la ranura toca el
    // material DH, para que un lector reemplazado no consuma la clave de la nueva.
    if !owns_session_slot(Some(session.session_id), session_id) {
        return None;
    }
    if !matches!(session.pair, PairingState::IncomingCommitted { .. }) {
        return None;
    }
    let peer_public = hex::decode(peer_dh_hex).ok()?;
    let secret = session.dh_secret.take()?;
    let own_public = session.dh_public.clone();
    let Some(shared) = compute_shared(secret, &peer_public) else {
        return Some(agreement_failed_abort(session));
    };
    // Respondedor: la clave del par es `init_pub`, la nuestra `resp_pub`.
    let sas = derive_sas(
        &shared,
        &peer_public,
        &own_public,
        peer_fingerprint,
        own_fingerprint,
    );
    let action = advance_pairing(
        &session.pair,
        PairingEvent::PeerReveal {
            revealed: peer_public,
            sas,
        },
    );
    session.pair = action.next.clone();
    Some(action)
}

/// Aplica una acción de pareo cuando se tiene el `writer` de la sesión a mano
/// (en el bucle o al iniciar): manda el mensaje que corresponda, avisa a la
/// persona con el código, y fija al par si la acción lo indica.
async fn apply_pairing_over_writer<W>(
    action: pure::PairingAction,
    device_id: &str,
    peer_name: &str,
    fingerprint: &str,
    writer: &mut W,
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
) where
    W: tokio::io::AsyncWrite + Unpin,
{
    if let Some(message) = &action.send {
        let _ = send_with_deadline(writer, message).await;
    }
    if let Some(code) = &action.notify_code {
        emit_pairing_requested(connection, device_id, peer_name, code).await;
    }
    if action.pin {
        pin_peer(state, device_id, peer_name, fingerprint).await;
        emit_peer_changed(connection).await;
        info!(%device_id, "par fijado tras la confirmación local");
    }
}

/// Aplica una acción de pareo cuando el mensaje va por el canal de salida de la
/// sesión (desde un método de D-Bus, sin el `writer` a mano). Mismo efecto que
/// [`apply_pairing_over_writer`], pero el envío va por [`ChannelRuntime::send_to`].
async fn apply_pairing_over_outbound(
    action: pure::PairingAction,
    device_id: &str,
    peer_name: &str,
    fingerprint: &str,
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
) {
    if action.pin {
        pin_peer(state, device_id, peer_name, fingerprint).await;
    }
    if let Some(message) = action.send {
        let guard = state.lock().await;
        if let Some(ch) = guard.channel.as_ref() {
            ch.send_to(device_id, message);
        }
    }
    if let Some(code) = &action.notify_code {
        emit_pairing_requested(connection, device_id, peer_name, code).await;
    }
    if action.pin {
        emit_peer_changed(connection).await;
        info!(%device_id, "par fijado tras la confirmación local");
    }
}

/// Fija un par como pareado en el registro y lo guarda.
async fn pin_peer(state: &Arc<Mutex<State>>, device_id: &str, name: &str, fingerprint: &str) {
    let mut guard = state.lock().await;
    let now = crate::now_iso8601();
    guard.registry.pin_peer(device_id, name, fingerprint, &now);
    // Si no se guarda, en memoria el par queda pareado para esta sesión; al
    // reiniciar habría que reparear, que falla seguro (no deja entrar a nadie de
    // más). Por eso es best-effort, a diferencia del desapareo.
    guard.registry.save_or_log();
    if let Some(ch) = guard.channel.as_mut() {
        if let Some(session) = ch.sessions.get_mut(device_id) {
            session.paired = true;
        }
    }
}

/// Anuncio mDNS: publica nuestro servicio y navega para encontrar pares.
fn spawn_discovery(
    identity: &Arc<Identity>,
    name: &str,
    port: u16,
    state: Arc<Mutex<State>>,
    connection: zbus::Connection,
) {
    use vasak_connect_protocol::wire::SERVICE_TYPE;

    let own = own_peer_info(identity, name);
    let device_id = identity.device_id.clone();

    tokio::spawn(async move {
        let daemon = match mdns_sd::ServiceDaemon::new() {
            Ok(daemon) => daemon,
            Err(err) => {
                warn!(%err, "sin mDNS: no hay descubrimiento automático");
                return;
            }
        };

        // Se anuncia y se escucha sólo por IPv4, para que lo anunciado y lo que se
        // escucha coincidan: el listener está en `0.0.0.0` (IPv4), y `enable_addr_auto`
        // anunciaría también las IPv6 de un host dual-stack —que el par podría
        // elegir y no poder conectar—.
        if let Err(err) = daemon.disable_interface(mdns_sd::IfKind::IPv6) {
            warn!(%err, "no se pudo limitar mDNS a IPv4");
        }

        // Etiqueta de instancia: el id es de 64 hex y una etiqueta DNS-SD no pasa
        // de 63 octetos, así que se recorta **por caracteres** (ver
        // `mdns_instance_label`); la identidad completa va en el TXT igual.
        let instance = mdns_instance_label(&device_id);
        let host = format!("{instance}.local.");
        let properties: Vec<(String, String)> = pure::build_txt(&own);

        match mdns_sd::ServiceInfo::new(SERVICE_TYPE, &instance, &host, "", port, &properties[..]) {
            Ok(info) => {
                let info = info.enable_addr_auto();
                if let Err(err) = daemon.register(info) {
                    warn!(%err, "no se pudo publicar el anuncio mDNS");
                }
            }
            Err(err) => warn!(%err, "no se pudo armar el anuncio mDNS"),
        }

        let receiver = match daemon.browse(SERVICE_TYPE) {
            Ok(receiver) => receiver,
            Err(err) => {
                warn!(%err, "no se pudo navegar mDNS");
                return;
            }
        };

        while let Ok(event) = receiver.recv_async().await {
            match event {
                mdns_sd::ServiceEvent::ServiceResolved(info) => {
                    handle_resolved(info, &device_id, &state, &connection).await;
                }
                mdns_sd::ServiceEvent::ServiceRemoved(_, fullname) => {
                    handle_removed(&fullname, &state, &connection).await;
                }
                _ => {}
            }
        }
    });
}

/// Del servicio resuelto: el TXT como mapa y la primera dirección con el puerto.
fn resolved_parts(
    info: &mdns_sd::ResolvedService,
) -> (HashMap<String, String>, Option<SocketAddr>) {
    let properties = info
        .txt_properties
        .iter()
        .map(|prop| (prop.key().to_string(), prop.val_str().to_string()))
        .collect();
    let address = info
        .addresses
        .iter()
        .next()
        .map(|ip| SocketAddr::new(ip.to_ip_addr(), info.port));
    (properties, address)
}

/// Un par resuelto por mDNS: se guarda en lo descubierto si es ajeno y bien
/// formado.
async fn handle_resolved(
    info: Box<mdns_sd::ResolvedService>,
    own_device_id: &str,
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
) {
    let (properties, address) = resolved_parts(&info);

    let Some(mut peer) = parse_peer_txt(&properties) else {
        return;
    };
    // El id con el que se recuerda al par se **deriva de la huella anunciada**, no
    // se usa el `device_id` que el par puso en el TXT: así coincide con el id
    // derivado del certificado que usa `handle_session` (para un par honesto, que
    // anuncia su huella de verdad), y no aparece el mismo aparato dos veces ni se
    // pierde el pedido de pareo por el id anunciado. La confianza la sigue
    // decidiendo el certificado del TLS, no el TXT.
    peer.device_id = device_id_from_fingerprint(&peer.fingerprint);

    // No descubrirse a sí mismo.
    if peer.device_id == own_device_id {
        return;
    }
    let Some(address) = address else {
        return;
    };
    let fullname = info.fullname.clone();

    {
        let mut guard = state.lock().await;
        if let Some(ch) = guard.channel.as_mut() {
            // Si ya hay sesión abierta con ese par, no hace falta listarlo como
            // "descubierto" aparte.
            if ch.sessions.contains_key(&peer.device_id) {
                return;
            }
            ch.discovered.insert(
                peer.device_id.clone(),
                Discovered {
                    peer,
                    address,
                    fullname,
                },
            );
        }
    }
    emit_peer_changed(connection).await;
}

/// Un par que desapareció del mDNS: se saca de lo descubierto por su nombre
/// completo de servicio, que es lo que trae el evento —sin cortar ningún id por
/// bytes—.
async fn handle_removed(fullname: &str, state: &Arc<Mutex<State>>, connection: &zbus::Connection) {
    let mut changed = false;
    {
        let mut guard = state.lock().await;
        if let Some(ch) = guard.channel.as_mut() {
            let gone: Vec<String> = ch
                .discovered
                .iter()
                .filter(|(_, discovered)| discovered.fullname == fullname)
                .map(|(id, _)| id.clone())
                .collect();
            for id in gone {
                ch.discovered.remove(&id);
                changed = true;
            }
        }
    }
    if changed {
        emit_peer_changed(connection).await;
    }
}

// ── Superficie para los metodos de D-Bus ─────────────────────────────────────

/// Confirma o rechaza un pareo **desde la persona local**. Es el único camino por
/// el que un par queda fijado como de confianza.
///
/// Sólo hace algo si hay un pareo pendiente para ese par (un pedido entrante o uno
/// saliente nuestro); un `confirm_pairing` sobre un par sin nada pendiente no fija
/// nada. La decisión (fijar, qué contestarle al par) sale de [`advance_pairing`].
/// Devuelve si había un pareo pendiente que resolver.
/// Decide si una confirmación local de pareo puede avanzar. Un `accept` sólo
/// vale si `verification` reproduce el SAS del intento pendiente: ata la
/// decisión al intento que de verdad se mostró en las dos pantallas, no a un
/// `device_id` suelto que podría reciclarse entre intentos. Un rechazo siempre
/// avanza —cerrar nunca es inseguro—. Fail-closed: en un estado sin SAS
/// pendiente, un `accept` no avanza. La comparación es en tiempo constante para
/// no filtrar el SAS por el reloj.
fn pairing_confirm_allowed(state: &PairingState, verification: &str, accept: bool) -> bool {
    use subtle::ConstantTimeEq;
    if !accept {
        return true;
    }
    let pending = match state {
        PairingState::OutgoingPending { sas, .. } | PairingState::IncomingPending { sas } => sas,
        _ => return false,
    };
    bool::from(pending.as_bytes().ct_eq(verification.as_bytes()))
}

pub async fn confirm_pairing(
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
    device_id: &str,
    verification: &str,
    accept: bool,
) -> bool {
    // Hacer avanzar la máquina con la confirmación local, leyendo de paso nombre y
    // huella para fijar. Si no hay pareo pendiente (`Idle`), no se hace nada.
    let (action, name, fingerprint) = {
        let mut guard = state.lock().await;
        let Some(ch) = guard.channel.as_mut() else {
            return false;
        };
        let Some(session) = ch.sessions.get_mut(device_id) else {
            return false;
        };
        if matches!(session.pair, PairingState::Idle) {
            return false;
        }
        // Ata el `accept` al SAS mostrado: sin esta puerta, quien pueda llamar al
        // método podría confirmar un pareo que nunca vio. Fail-closed.
        if !pairing_confirm_allowed(&session.pair, verification, accept) {
            return false;
        }
        let name = session.name.clone();
        let fingerprint = session.fingerprint.clone();
        let action = advance_pairing(&session.pair, PairingEvent::LocalConfirm { accept });
        session.pair = action.next.clone();
        (action, name, fingerprint)
    };

    apply_pairing_over_outbound(action, device_id, &name, &fingerprint, state, connection).await;
    // Un rechazo cierra la sesión: ya se le mandó el `PairResponse { false }`.
    if !accept {
        let guard = state.lock().await;
        if let Some(ch) = guard.channel.as_ref() {
            ch.shutdown(device_id);
        }
        drop(guard);
        emit_peer_changed(connection).await;
    }
    true
}

/// Deshace el pareo de un par: borra la huella fijada y, si está conectado, le
/// avisa con `Unpair` y cierra la sesión.
///
/// Devuelve `Err` si el cambio **no se pudo guardar**: desparear es un cambio de
/// confianza, y reportarlo como hecho cuando no llegó al disco deja volver el pin
/// viejo al reiniciar —y con él un certificado revocado como de confianza—. Si no
/// se pudo guardar, se restaura el pin en memoria para que el estado vivo no
/// mienta respecto del disco. `Ok(false)` significa que no había nada que
/// desparear.
pub async fn unpair_peer(
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
    device_id: &str,
) -> Result<bool, String> {
    let removed = unpair_peer_core(state, device_id).await?;
    if removed {
        emit_peer_changed(connection).await;
    }
    Ok(removed)
}

/// El desapareo local sin la parte de D-Bus (emitir la señal), para poder
/// probarlo sin un bus.
///
/// Saca el pareo del registro, le avisa al par, encola el cierre de la sesión
/// **y la marca como no pareada bajo el mismo candado**. Lo último importa:
/// `shutdown` sólo encola el cierre, así que hasta que la sesión lo procese
/// `session_still_paired` la seguiría viendo pareada, y una acción de energía
/// con el permiso pendiente podría ejecutarse tras el desapareo. Es el mismo
/// gesto que hace el brazo `Message::Unpair` cuando desparea el par.
async fn unpair_peer_core(state: &Arc<Mutex<State>>, device_id: &str) -> Result<bool, String> {
    let mut guard = state.lock().await;
    // Se copia la entrada antes de tocarla, para poder restaurarla si no se puede
    // guardar.
    let Some(previous) = guard.registry.paired_peer(device_id).cloned() else {
        return Ok(false);
    };
    guard.registry.unpin_peer(device_id);
    if let Err(err) = guard.registry.save() {
        // No se guardó: el desapareo no es durable, así que se restaura el par en
        // memoria **completo** —no sólo modelo y huella— para que el estado vivo y
        // el disco digan lo mismo, y se avisa para poder reintentar. Reponer con
        // `pin_peer` perdía `input_access` (un par revocado volvía a `Unset`, un
        // «revoke pega» que ya no pegaba) y `first_seen`.
        guard.registry.restore_peer(device_id, previous);
        return Err(format!("no se pudo guardar el desapareo: {err}"));
    }
    if let Some(ch) = guard.channel.as_mut() {
        ch.send_to(device_id, Message::Unpair);
        ch.shutdown(device_id);
        // Si la sesión dejó un botón apretado hay que soltarlo ya, sin esperar a que
        // el cierre encolado se procese. El inyector es compartido, así que se le pide
        // la suelta directo. Se decide por el registro por sesión, no por el cache de
        // autorización, que acá se invalida.
        let release = ch
            .sessions
            .get(device_id)
            .is_some_and(|s| s.held_buttons.any_pressed());
        if release {
            if let Some(injector) = ch.input_injector.as_ref() {
                injector.sink().request_release_all();
            }
        }
        if let Some(session) = ch.sessions.get_mut(device_id) {
            session.paired = false;
            // Invalidar el cache de autorización al desaparear: un re-pareo de la
            // misma sesión la dejaría `paired=true` con el `Some(true)` viejo e
            // inyectaría aun con el acceso por par en `Unset`. En `None`, el próximo
            // `Input` vuelve a autorizar por el camino normal.
            session.input_granted = None;
            session.input_authorizing = false;
            session.held_buttons.clear();
        }
    }
    Ok(true)
}

/// Revoca el acceso a la entrada (KVM) de un par **desde la persona local**:
/// persiste el estado por par en `Revoked` y, si está conectado, suelta cualquier
/// botón que hubiera dejado apretado. `Revoked` **pega**: el próximo `Input` del
/// par ve el estado y el gate bloquea sin volver a preguntar; sólo [`enable_input`]
/// lo reactiva.
///
/// Devuelve `Err` si el cambio **no se pudo guardar** (como el desapareo): revocar
/// es un cambio de control, y reportarlo como hecho cuando no llegó al disco deja
/// volver el acceso viejo al reiniciar. `Ok(false)` significa que no había un par
/// pareado con ese id que revocar.
pub async fn revoke_input(state: &Arc<Mutex<State>>, device_id: &str) -> Result<bool, String> {
    let changed = set_peer_input_access_persisted(
        state,
        device_id,
        crate::registry::PeerInputAccess::Revoked,
    )
    .await?;
    if changed {
        // Soltar los botones que ese par pudo dejar apretados —el inyector es
        // compartido, así que se le pide la suelta directo (soltar de más es
        // inocuo)— y cortar el cache global de la sesión viva, para que el camino
        // caliente deje de inyectar sin esperar a releer el registro.
        let mut guard = state.lock().await;
        if let Some(ch) = guard.channel.as_mut() {
            if let Some(session) = ch.sessions.get_mut(device_id) {
                session.input_granted = Some(false);
                // Los botones ya se sueltan abajo: limpiar el registro por sesión por
                // consistencia con `enable_input`/el desapareo, para que un cierre
                // posterior no vuelva a pedir una suelta ya hecha.
                session.held_buttons.clear();
            }
            if let Some(injector) = ch.input_injector.as_ref() {
                injector.sink().request_release_all();
            }
        }
    }
    Ok(changed)
}

/// Habilita explícitamente el acceso a la entrada (KVM) de un par **desde la
/// persona local**: persiste el estado por par en `Granted` y, si hay sesión viva,
/// limpia el cache global para que el próximo `Input` vuelva a consultar el permiso
/// maestro (que sigue decidiendo; habilitar un par no saltea el global). Es la
/// superficie para re-habilitar un par revocado.
///
/// Devuelve `Err` si no se pudo guardar; `Ok(false)` si no había un par pareado con
/// ese id.
pub async fn enable_input(state: &Arc<Mutex<State>>, device_id: &str) -> Result<bool, String> {
    let changed = set_peer_input_access_persisted(
        state,
        device_id,
        crate::registry::PeerInputAccess::Granted,
    )
    .await?;
    if changed {
        // Limpiar el cache global de la sesión viva: tras una revocación quedó en
        // `Some(false)`, y sin resetearlo el gate seguiría denegando aun con el par
        // en `Granted`. En `None`, el próximo `Input` dispara el flujo de
        // autorización, que reconsulta el permiso maestro.
        let mut guard = state.lock().await;
        if let Some(ch) = guard.channel.as_mut() {
            // `EnableInput` también entra para un par ya habilitado que estaba
            // inyectando. Si dejó un botón apretado, soltarlo **antes** de resetear el
            // grant: el reset borra la condición que usa la limpieza del cierre, y si
            // el teléfono se desconecta antes de la próxima autorización el botón
            // quedaría trabado. Se decide por el registro por sesión.
            let release = ch
                .sessions
                .get(device_id)
                .is_some_and(|s| s.held_buttons.any_pressed());
            if release {
                if let Some(injector) = ch.input_injector.as_ref() {
                    injector.sink().request_release_all();
                }
            }
            if let Some(session) = ch.sessions.get_mut(device_id) {
                session.input_granted = None;
                session.input_authorizing = false;
                session.held_buttons.clear();
            }
        }
    }
    Ok(changed)
}

/// Fija y persiste el estado de acceso a la entrada por par, con restauración si no
/// se pudo guardar (como el desapareo): sólo actúa sobre un par pareado, y si el
/// `save` falla restaura el valor previo en memoria para que el estado vivo y el
/// disco digan lo mismo. `Ok(false)` si no había un par pareado con ese id.
async fn set_peer_input_access_persisted(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    access: crate::registry::PeerInputAccess,
) -> Result<bool, String> {
    let mut guard = state.lock().await;
    let previous = guard.registry.peer_input_access(device_id);
    if !guard.registry.set_peer_input_access(device_id, access) {
        return Ok(false);
    }
    if let Err(err) = guard.registry.save() {
        guard.registry.set_peer_input_access(device_id, previous);
        return Err(format!(
            "no se pudo guardar el acceso a la entrada del par: {err}"
        ));
    }
    Ok(true)
}

/// Emite la señal de que cambió el conjunto de pares (descubierto, conectado o
/// pareado). Un solo evento que el panel usa para repintar la lista —también tras
/// cambiar el toggle de entrada por par, para que la fila repinte su estado—.
pub async fn emit_peer_changed(connection: &zbus::Connection) {
    let Ok(emitter) =
        zbus::object_server::SignalEmitter::new(connection, vasak_connect_protocol::SERVICE_PATH)
    else {
        return;
    };
    let _ = crate::ConnectService::peers_changed(&emitter).await;
}

/// Emite la señal de pedido de pareo con el código que la persona debe confirmar.
async fn emit_pairing_requested(
    connection: &zbus::Connection,
    device_id: &str,
    name: &str,
    code: &str,
) {
    let Ok(emitter) =
        zbus::object_server::SignalEmitter::new(connection, vasak_connect_protocol::SERVICE_PATH)
    else {
        return;
    };
    let _ = crate::ConnectService::pairing_requested(&emitter, device_id, name, code).await;
}

/// Emite la señal de que un par informó su batería. El panel y los ajustes la
/// pintan contra `device_id`.
async fn emit_peer_battery(connection: &zbus::Connection, device_id: &str, status: BatteryStatus) {
    let Ok(emitter) =
        zbus::object_server::SignalEmitter::new(connection, vasak_connect_protocol::SERVICE_PATH)
    else {
        return;
    };
    let _ = crate::ConnectService::peer_battery_changed(
        &emitter,
        device_id,
        status.level,
        status.charging,
    )
    .await;
}

/// Emite la señal de texto de portapapeles recibido. El escritorio decide
/// aplicarlo al portapapeles de Wayland; el daemon no lo toca.
async fn emit_clipboard_received(connection: &zbus::Connection, text: &str) {
    let Ok(emitter) =
        zbus::object_server::SignalEmitter::new(connection, vasak_connect_protocol::SERVICE_PATH)
    else {
        return;
    };
    let _ = crate::ConnectService::clipboard_received(&emitter, text).await;
}

/// Aplica una acción de control de reproducción sobre el reproductor MPRIS activo
/// del escritorio.
///
/// Best-effort: si no hay bus, no hay reproductores o la llamada falla, se
/// registra y se sigue —un teléfono pareado no debe poder tumbar el daemon
/// pidiendo pausa—. El daemon atiende en el bus de **sesión**, que es donde viven
/// los reproductores (`org.mpris.MediaPlayer2.*`). Qué método llamar y a qué
/// reproductor son decisiones puras ([`pure::mpris_method`],
/// [`pure::choose_mpris_target`]); acá sólo se hace la llamada, con un plazo
/// ([`MPRIS_CALL_TIMEOUT`]) para que un reproductor colgado no trabe la sesión.
async fn apply_media_control(connection: &zbus::Connection, action: MediaAction) {
    let players = mpris_players(connection).await;
    let Some(target) = pure::choose_mpris_target(&players) else {
        debug!("ningún reproductor MPRIS activo para la acción de control");
        return;
    };
    let method = pure::mpris_method(action);
    let call = connection.call_method(
        Some(target),
        "/org/mpris/MediaPlayer2",
        Some("org.mpris.MediaPlayer2.Player"),
        method,
        &(),
    );
    match timeout(MPRIS_CALL_TIMEOUT, call).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            debug!(error = %err, target, method, "la acción de control de reproducción falló")
        }
        Err(_) => debug!(
            target,
            method, "el reproductor no contestó la acción a tiempo"
        ),
    }
}

/// Lista los reproductores MPRIS del bus de sesión con su estado de reproducción.
///
/// Best-effort: ante cualquier fallo o demora (`ListNames` no contesta a tiempo,
/// tipo inesperado) devuelve lo que haya —vaciando la lista si hace falta— en vez
/// de un error; sin reproductores no hay nada que controlar. Un nombre que no
/// contesta su `PlaybackStatus` se toma como "no sonando" en vez de descartarlo:
/// igual se lo puede controlar (p. ej. un `PlayPause` que reanuda).
async fn mpris_players(connection: &zbus::Connection) -> Vec<pure::MprisPlayer> {
    let call = connection.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        "ListNames",
        &(),
    );
    let names: Vec<String> = match timeout(MPRIS_CALL_TIMEOUT, call).await {
        Ok(Ok(reply)) => reply.body().deserialize().unwrap_or_default(),
        Ok(Err(err)) => {
            debug!(error = %err, "no se pudieron listar los reproductores MPRIS");
            return Vec::new();
        }
        Err(_) => {
            debug!("el bus no contestó la lista de reproductores a tiempo");
            return Vec::new();
        }
    };
    let mut players = Vec::new();
    for name in names {
        if !name.starts_with("org.mpris.MediaPlayer2.") {
            continue;
        }
        let playing = mpris_is_playing(connection, &name).await;
        players.push(pure::MprisPlayer { name, playing });
    }
    players
}

/// Si un reproductor MPRIS está sonando, leyendo su `PlaybackStatus`. Cualquier
/// error o demora (no contesta a tiempo, propiedad ausente, tipo inesperado) se
/// toma como "no sonando": es sólo una pista para elegir a cuál mandarle la
/// acción, no una decisión de seguridad. El plazo evita que un reproductor
/// colgado trabe la enumeración —y con ella la sesión que la disparó—.
async fn mpris_is_playing(connection: &zbus::Connection, name: &str) -> bool {
    let call = connection.call_method(
        Some(name),
        "/org/mpris/MediaPlayer2",
        Some("org.freedesktop.DBus.Properties"),
        "Get",
        &("org.mpris.MediaPlayer2.Player", "PlaybackStatus"),
    );
    let status = timeout(MPRIS_CALL_TIMEOUT, call)
        .await
        .ok()
        .and_then(|reply| reply.ok())
        .and_then(|reply| {
            reply
                .body()
                .deserialize::<zbus::zvariant::OwnedValue>()
                .ok()
        })
        .and_then(|value| String::try_from(value).ok());
    status.as_deref() == Some("Playing")
}

/// Consulta el permiso por capacidad de energía y, si se concede **y el par
/// sigue pareado en la misma sesión**, aplica la acción.
///
/// Corre en su propia tarea (la spawnea el brazo de `PowerControl`) para no
/// frenar el bucle de recepción mientras el permiso se resuelve —puede haber un
/// diálogo abierto—. **Falla cerrado**: permiso denegado o no consultable (el
/// servicio no está, no contesta), o par que dejó de estar pareado mientras
/// tanto → no actúa. La decisión es pura y medible
/// ([`pure::decide_incoming_power`]); acá se juntan el permiso y el re-chequeo
/// del pareo.
async fn authorize_and_apply_power(
    action: PowerAction,
    detalle: String,
    device_id: String,
    session_id: u64,
    state: Arc<Mutex<State>>,
    // El permiso del semáforo de energía: se sostiene mientras dura esta tarea
    // (consulta del permiso + acción) y se suelta al terminar, para acotar las
    // autorizaciones en vuelo. No se usa; sólo se retiene.
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let granted = crate::permiso::puede(crate::permiso::POWER, &detalle)
        .await
        .is_ok();
    let still_paired = session_still_paired(&state, &device_id, session_id).await;
    if pure::decide_incoming_power(still_paired, granted) {
        apply_power_control(action).await;
    } else {
        debug!(%device_id, "energía: permiso denegado/no consultable o par ya no pareado: no se actúa");
    }
}

/// Aplica una acción de energía por `org.freedesktop.login1`.
///
/// Va por el bus de **sistema** (como el servicio de permisos), no por el de
/// sesión: `login1` vive ahí. Best-effort y con plazo ([`POWER_CALL_TIMEOUT`]):
/// un `login1` que no contesta no debe colgar la sesión. El permiso por
/// capacidad ya se consultó y concedió antes de llamar acá (ver el brazo de
/// `PowerControl`). Suspender no necesita id; bloquear usa el id de la sesión en
/// curso (`XDG_SESSION_ID`) —el mismo mecanismo que `loginctl lock-session`—; sin
/// ese id no hay sesión que bloquear y se registra en vez de actuar a ciegas.
async fn apply_power_control(action: PowerAction) {
    let connection = match zbus::Connection::system().await {
        Ok(connection) => connection,
        Err(err) => {
            debug!(error = %err, "no se pudo hablar con login1 para la acción de energía");
            return;
        }
    };
    let method = pure::login1_method(action);
    let result = match action {
        // `Suspend(interactive)`: no interactivo, para que no abra su propio
        // diálogo de confirmación —la decisión ya la tomó el permiso por capacidad—.
        PowerAction::Suspend => {
            let call = connection.call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                Some("org.freedesktop.login1.Manager"),
                method,
                &(false,),
            );
            timeout(POWER_CALL_TIMEOUT, call).await
        }
        // `LockSession(session_id)`: emite la señal `Lock` de login1 que el
        // bloqueador de la sesión (vasak-session-manager) atiende.
        PowerAction::Lock => {
            let Some(session_id) = std::env::var("XDG_SESSION_ID")
                .ok()
                .filter(|id| !id.is_empty())
            else {
                debug!("sin XDG_SESSION_ID: no se puede bloquear la sesión");
                return;
            };
            // La tupla de argumentos vive en una variable para que su préstamo
            // dure lo que dura el `await`, no sólo hasta el `;` de la llamada.
            let args = (session_id,);
            let call = connection.call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                Some("org.freedesktop.login1.Manager"),
                method,
                &args,
            );
            timeout(POWER_CALL_TIMEOUT, call).await
        }
    };
    match result {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => debug!(error = %err, method, "la acción de energía falló"),
        Err(_) => debug!(method, "login1 no contestó la acción de energía a tiempo"),
    }
}

// ── Segunda pantalla (screencast) ────────────────────────────────────────────
//
// La segunda pantalla transmite una salida headless del escritorio a un teléfono
// pareado como pantalla extendida. La inician dos vías que convergen en
// `start_second_screen_stream`: el teléfono (un `ScreencastRequest` por el canal, que
// entra por `authorize_and_start_screencast` —es quien conoce su geometría y
// densidad—) y el escritorio (el método de D-Bus `start_second_screen`, por
// `request_second_screen`, p. ej. un botón del panel). `start_second_screen_stream`
// crea la salida headless, lanza el helper de captura y abre el puerto TLS por donde
// el teléfono lee los marcos. El puente que maneja el helper vive en
// `State::second_screen` (patrón de `webcam`); acá sólo se lo arranca, se sirve el
// flujo y se lo corta, destruyendo la salida headless y avisando por D-Bus. El
// escritorio además la corta y consulta su estado por D-Bus
// (`stop_second_screen`/`second_screen_state`).

/// Resuelve un `ScreencastRequest` que empujó el teléfono: chequea el permiso por
/// capacidad (`second-screen`), re-verifica el pareo (TOCTOU) y, si pasa, arranca la
/// segunda pantalla. Corre en su propia tarea para no frenar el bucle de recepción
/// mientras el permiso espera un diálogo. Gemela de [`authorize_and_apply_power`].
#[allow(clippy::too_many_arguments)]
async fn authorize_and_start_screencast(
    request: ScreencastRequest,
    detalle: String,
    device_id: String,
    session_id: u64,
    fingerprint: String,
    state: Arc<Mutex<State>>,
    connection: zbus::Connection,
    // El permiso del semáforo de segunda pantalla: se sostiene mientras dura esta
    // tarea (consulta del permiso + arranque) y se suelta al terminar. No se usa;
    // sólo se retiene para acotar los arranques en vuelo.
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let granted = crate::permiso::puede(crate::permiso::SECOND_SCREEN, &detalle)
        .await
        .is_ok();
    let still_paired = session_still_paired(&state, &device_id, session_id).await;
    if !pure::decide_incoming_screencast(still_paired, granted) {
        debug!(%device_id, "segunda pantalla: permiso denegado/no consultable o par ya no pareado: no se arranca");
        return;
    }
    // El teléfono generó un `request_id` para ESTE pedido: se lo pasamos al arranque
    // para echarlo en la oferta y que el teléfono la case con su pedido
    // (connect-mobile#20). Vacío = un teléfono de una versión anterior que no lo manda;
    // sobre-largo = un par que se excede del token de correlación: en los dos casos va
    // `None` (sin correlación, el teléfono cae a su comportamiento previo), acotando lo
    // que el escritorio retiene y refleja (ver [`SCREENCAST_MAX_REQUEST_ID_LEN`]).
    let request_id = correlatable_request_id(request.request_id);
    if let Err(err) = start_second_screen_stream(
        &state,
        &connection,
        &device_id,
        session_id,
        request.width,
        request.height,
        request.refresh_mhz,
        request.density,
        fingerprint,
        request_id,
    )
    .await
    {
        debug!(%device_id, %err, "no se pudo arrancar la segunda pantalla");
    }
}

/// Decide qué `request_id` del teléfono se echa en la oferta: vacío o más largo que
/// [`SCREENCAST_MAX_REQUEST_ID_LEN`] no sirve para correlacionar y va `None`.
fn correlatable_request_id(request_id: String) -> Option<String> {
    Some(request_id).filter(|rid| !rid.is_empty() && rid.len() <= SCREENCAST_MAX_REQUEST_ID_LEN)
}

/// Valida la geometría pedida para una segunda pantalla antes de tocar Wayfire o
/// lanzar el helper. El pedido llega de afuera (lo manda el teléfono por el canal, o
/// el escritorio por el método de D-Bus), así que se acota acá, en el punto único por
/// el que pasan las dos vías, antes de crear nada: dimensiones fuera de
/// `[SCREENCAST_MIN_SIDE, SCREENCAST_MAX_SIDE]` por lado, un **área** sobre
/// [`SCREENCAST_MAX_AREA`] (un cuadro de 16384×16384 son ~800 MiB de RGB: DoS de
/// memoria aunque cada lado pase), un refresco fuera de banda o una densidad cero se
/// rechazan sin crear la salida headless ni spawnear nada. Pura para poder probar los
/// bordes sin Wayfire.
fn validate_screencast_geometry(
    width: u32,
    height: u32,
    refresh_mhz: u32,
    density: u32,
) -> Result<(), String> {
    if !(SCREENCAST_MIN_SIDE..=SCREENCAST_MAX_SIDE).contains(&width)
        || !(SCREENCAST_MIN_SIDE..=SCREENCAST_MAX_SIDE).contains(&height)
    {
        return Err(format!(
            "dimensiones de segunda pantalla fuera de rango: {width}×{height} \
             (válido {SCREENCAST_MIN_SIDE}..={SCREENCAST_MAX_SIDE} por lado)"
        ));
    }
    // El área acota la memoria por marco aunque cada lado esté en rango: un cuadro
    // alargado válido por lado (16384×1) pasa, pero 16384×16384 no. `u64` para que el
    // producto no desborde.
    let area = width as u64 * height as u64;
    if area > SCREENCAST_MAX_AREA {
        return Err(format!(
            "área de segunda pantalla fuera de rango: {width}×{height} = {area} px \
             (tope {SCREENCAST_MAX_AREA})"
        ));
    }
    if !(SCREENCAST_MIN_REFRESH_MHZ..=SCREENCAST_MAX_REFRESH_MHZ).contains(&refresh_mhz) {
        return Err(format!(
            "refresco de segunda pantalla fuera de rango: {refresh_mhz} mHz \
             (válido {SCREENCAST_MIN_REFRESH_MHZ}..={SCREENCAST_MAX_REFRESH_MHZ})"
        ));
    }
    if density == 0 {
        return Err("densidad de segunda pantalla inválida: 0".to_string());
    }
    Ok(())
}

/// Arranca una segunda pantalla hacia un par pareado: valida la geometría, crea la
/// salida headless, lanza el helper de captura, abre el puerto TLS del flujo, le
/// ofrece el video al teléfono por el canal de control y deja una tarea sirviendo los
/// marcos. Emite la señal de D-Bus al quedar activa. Es el punto único donde
/// convergen la vía del teléfono ([`authorize_and_start_screencast`]) y la del
/// escritorio ([`request_second_screen`]); el permiso ya se chequeó en esas capas,
/// acá no se vuelve a pedir, pero la geometría sí se acota acá para las dos.
///
/// Si algo falla después de crear la salida o arrancar el helper, se limpia lo
/// hecho (se destruye la salida, se corta el helper) para no dejar recursos
/// tomados.
#[allow(clippy::too_many_arguments)]
async fn start_second_screen_stream(
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
    device_id: &str,
    session_id: u64,
    width: u32,
    height: u32,
    refresh_mhz: u32,
    density: u32,
    expected_fingerprint: String,
    // El `request_id` del `ScreencastRequest` del teléfono, que se echa en el
    // `ScreencastOffer` para la correlación (connect-mobile#20). `None` por la vía de
    // D-Bus (el panel del escritorio): no hay pedido del teléfono que casar.
    request_id: Option<String>,
) -> Result<(), String> {
    // 0) Acotar la geometría que llegó de afuera ANTES de tocar Wayfire o lanzar el
    //    helper: sin esto, un pedido con dimensiones absurdas haría que el compositor
    //    intente asignar y colapse. Cubre las dos vías (red y D-Bus), que convergen
    //    acá.
    validate_screencast_geometry(width, height, refresh_mhz, density)?;

    // 0.5) Si ya hay una pantalla activa, cortar acá —antes de crear la salida
    //      headless—: en este corte se transmite una sola a la vez y el `start` de
    //      más abajo rebota por ocupado igual, pero sin este chequeo previo se
    //      crearía una salida en Wayfire para destruirla enseguida. Cubre las dos
    //      vías (red y D-Bus), que convergen acá. No reemplaza al `start` como puerta
    //      final (hay una ventana entre este chequeo y él), sólo evita el trabajo de
    //      más en el caso común.
    if state.lock().await.second_screen.is_active() {
        return Err("ya hay una segunda pantalla activa: se transmite una sola a la vez".into());
    }

    // 1) La salida headless, por el socket IPC de Wayfire (sin allowlist). Si no se
    //    puede crear, no hay nada que limpiar todavía.
    let output = wayfire_ipc::create_headless_output(width, height)
        .await
        .map_err(|err| format!("no se pudo crear la salida headless: {err}"))?;

    // 2) Id del flujo, con el que se casa el `ScreencastStop`.
    let id = format!(
        "screencast-{}-{}",
        std::process::id(),
        NEXT_SCREENCAST_ID.fetch_add(1, Ordering::Relaxed)
    );

    // 3) El helper de captura, bajo el candado (el puente vive en `State`). Si ya
    //    hay una segunda pantalla (o no), el `start` decide; si rebota por ocupado,
    //    hay que destruir la salida recién creada.
    let stdout = {
        let mut guard = state.lock().await;
        guard.second_screen.start(screencast::StartParams {
            device_id: device_id.to_string(),
            session_id,
            id: id.clone(),
            output: output.clone(),
            width,
            height,
            refresh_mhz,
            density,
        })
    };
    let stdout = match stdout {
        Ok(stdout) => stdout,
        Err(err) => {
            if let Err(e) = wayfire_ipc::destroy_headless_output(&output).await {
                debug!(output = %output, error = %e, "no se pudo destruir la salida headless tras fallar el arranque");
            }
            return Err(format!("no se pudo lanzar el helper de captura: {err}"));
        }
    };

    // 4) Lo que queda (puerto, oferta, tarea que sirve). Si falla, se corta el
    //    helper y se destruye la salida: no se deja una captura corriendo a ciegas.
    if let Err(err) = offer_and_serve_screencast(
        state,
        connection,
        device_id,
        session_id,
        &id,
        expected_fingerprint,
        request_id,
        stdout,
    )
    .await
    {
        let stopped = {
            let mut guard = state.lock().await;
            guard.second_screen.stop_if_id(&id).await
        };
        if let Some(stopped) = stopped {
            if let Err(e) = wayfire_ipc::destroy_headless_output(&stopped.output).await {
                debug!(output = %stopped.output, error = %e, "no se pudo destruir la salida headless tras fallar la oferta");
            }
        }
        return Err(err);
    }

    // 4.5) Confirmar que el helper no murió al arrancar antes de dar éxito: que el
    //      `spawn` haya andado no garantiza que el proceso siga vivo (un exec que
    //      falla, un helper que sale enseguida). Es una espera **acotada** (ver
    //      [`SCREENCAST_STARTUP_GRACE`]): vigila al helper por un plazo corto, así
    //      caza también al que muere justo después del primer chequeo —el hueco que
    //      la comprobación inmediata dejaba abierto—. No prueba que la captura
    //      funcione ni que lleguen marcos —en este corte la captura es un stub que
    //      falla a propósito, y un helper que muere más tarde lo levanta el recolector
    //      o la tarea que sirve, que emiten el cambio de estado—, pero cierra el caso
    //      de «el arranque devolvió éxito con el helper ya muerto», que es lo que haría
    //      que la vía de D-Bus reportara éxito en falso. Si murió, se limpia (destruye
    //      la salida, emite el estado) y se devuelve el error.
    confirm_screencast_started(state, connection, &id).await?;

    // 5) Quedó activa: avisar por D-Bus para que el panel la muestre.
    let announced = { state.lock().await.second_screen.state() };
    emit_second_screen_changed(connection, announced).await;
    info!(%device_id, %id, %output, "segunda pantalla iniciada");
    Ok(())
}

/// Vigila, con un plazo acotado, que el helper del flujo `id` no muera apenas
/// arranca. Sondea el estado del puente ([`screencast::ScreencastBridge::confirm_still_running`])
/// re-tomando el candado del canal sólo para cada comprobación inmediata y soltándolo
/// para dormir entre un sondeo y el siguiente: así la espera **no** retiene el candado
/// mientras transcurre el plazo. Corta apenas detecta que el helper murió (`Died`) o
/// que el flujo ya no está (`Gone`, por el recolector o un corte concurrente); si
/// sobrevive el plazo entero, el arranque quedó bueno (`Alive`).
///
/// La espera va acá, en la capa de canal, y no dentro del puente a propósito: el
/// puente (`ScreencastBridge`) es un campo de `State` y no tiene acceso al `Mutex` que
/// lo guarda, así que no puede tomar ni soltar el candado entre sondeos. Sólo expone el
/// primitivo de un chequeo inmediato (`confirm_still_running`); la vigilancia acotada
/// —tomar el candado para cada chequeo y soltarlo para dormir— tiene que vivir donde se
/// puede lockear el `State`, que es esta capa. Así la ventana de lock queda mínima.
/// Aparte, es probable sin Wayfire: sólo necesita el `state` y un helper falso.
async fn await_screencast_startup(
    state: &Arc<Mutex<State>>,
    id: &str,
    grace: Duration,
) -> screencast::StartupCheck {
    let deadline = tokio::time::Instant::now() + grace;
    loop {
        let check = {
            let mut guard = state.lock().await;
            guard.second_screen.confirm_still_running(id).await
        };
        // `Died`/`Gone` son definitivos; sólo `Alive` sigue vigilando hasta el plazo.
        if !matches!(check, screencast::StartupCheck::Alive) {
            return check;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return screencast::StartupCheck::Alive;
        }
        // Dormir sin el candado, hasta el próximo sondeo o el plazo, lo que llegue
        // antes, para no pasarse del `deadline`.
        let next = (now + SCREENCAST_STARTUP_POLL).min(deadline);
        tokio::time::sleep_until(next).await;
    }
}

/// Paso 4.5 de [`start_second_screen_stream`], aparte para poder probarlo sin
/// Wayfire: confirma que el flujo `id` sobrevivió el arranque. Espera de forma
/// acotada ([`await_screencast_startup`]) para cazar también al helper que muere justo
/// después del primer chequeo. Si el helper murió se termina la limpieza y se devuelve
/// el error; si el flujo ya no está (lo quitó el recolector o un corte concurrente, que
/// ya limpiaron) no se repite el teardown pero el arranque **también** falla, para no
/// dar éxito con la pantalla inactiva.
async fn confirm_screencast_started(
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
    id: &str,
) -> Result<(), String> {
    let check = await_screencast_startup(state, id, SCREENCAST_STARTUP_GRACE).await;
    // El flujo ausente (`Gone`) ya lo limpió quien lo quitó: no se repite el
    // teardown, pero el arranque falla igual.
    match check {
        screencast::StartupCheck::Alive => Ok(()),
        screencast::StartupCheck::Died(stopped) => {
            // El teléfono ya recibió el `ScreencastOffer` (paso 4), así que avisale que
            // el flujo se cortó: si no, queda esperando un puerto de video que ya nadie
            // va a abrir (recibiría conexión rechazada o EOF). Es la otra mitad del
            // mismo caso #53: el helper que muere al arrancar.
            notify_peer_screencast_stopped(state, &stopped.device_id, &stopped.id).await;
            finish_screencast_teardown(state, connection, Some(stopped)).await;
            Err("el helper de captura murió apenas arrancó".into())
        }
        screencast::StartupCheck::Gone => {
            Err("la segunda pantalla se cortó mientras arrancaba".into())
        }
    }
}

/// Abre el puerto TLS del flujo de video, le anuncia el `ScreencastOffer` al par por
/// la sesión de control (re-chequeando el pareo bajo el candado) y arranca la tarea
/// que sirve los marcos. El `stdout` del helper se lo lleva esa tarea.
#[allow(clippy::too_many_arguments)]
async fn offer_and_serve_screencast(
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
    device_id: &str,
    session_id: u64,
    id: &str,
    expected_fingerprint: String,
    // El `request_id` del pedido del teléfono, para echarlo en el `ScreencastOffer`;
    // `None` si la pantalla la inició el panel del escritorio (no hay pedido que casar).
    request_id: Option<String>,
    stdout: ChildStdout,
) -> Result<(), String> {
    // Identidad del canal para el TLS del puerto de video (mismo config de servidor
    // que el control y que la carga de archivos: presenta nuestra identidad y exige
    // el cert del cliente).
    let identity = {
        let guard = state.lock().await;
        guard.channel.as_ref().map(|ch| ch.identity.clone())
    }
    .ok_or("el canal no está activo")?;
    let server_cfg = transport::server_config(&identity)
        .map_err(|err| format!("configuración TLS del flujo inválida: {err}"))?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind(("0.0.0.0", 0))
        .await
        .map_err(|err| format!("no se pudo abrir el puerto del flujo: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("no se pudo leer el puerto del flujo: {err}"))?
        .port();

    // Anunciar el flujo por la sesión de control, re-chequeando que el par siga
    // pareado y que sea la misma sesión: entre el chequeo del permiso y acá pudo
    // desparearse o entrar un reemplazo. Si ya no está, se corta sin spawnear: el
    // puerto se suelta y el llamador limpia el helper y la salida.
    //
    // El anuncio, el `spawn` de la tarea que sirve y el `attach_serve_task` van bajo
    // **el mismo candado**: son atómicos frente al estado. Así se cierra la ventana
    // spawn→attach en la que un `Unpair` o un corte concurrente tomaba el `running`
    // con `serve_task` todavía en `None` —sin abortar la tarea, que seguía sirviendo
    // marcos en búfer y podía pisar un teardown ya empezado—. Con la tarea referenciada
    // antes de soltar el candado, cualquier corte posterior la aborta por `stop`. La
    // tarea que sirve hace primero `accept()` (red), que no toma este candado, así que
    // spawnearla con el guard tomado no la bloquea ni genera deadlock.
    let orphan = {
        let mut guard = state.lock().await;
        // La pantalla de este `id` tiene que seguir siendo la activa: un `stop`
        // entre `start()` y acá la pudo quitar sin desaparear. Si ya no es la
        // activa, cortar sin ofertar ni spawnear —no hay flujo que servir—.
        if guard.second_screen.active_id() != Some(id) {
            return Err("la segunda pantalla se cortó mientras se preparaba la oferta".into());
        }
        let ch = guard.channel.as_ref().ok_or("el canal no está activo")?;
        let session = ch
            .sessions
            .get(device_id)
            .filter(|session| session.paired && session.session_id == session_id)
            .ok_or("el par se desapareó mientras se preparaba la segunda pantalla")?;
        if session
            .outbound
            .send(Outbound::Send(Message::ScreencastOffer {
                id: id.to_string(),
                payload_port: port,
                codec: ScreencastCodec::Mjpeg,
                // Se echa de vuelta el `request_id` del pedido del teléfono (si lo
                // hubo) para que case la oferta con SU pedido (connect-mobile#20); es
                // `None` cuando la pantalla la inició el panel del escritorio.
                request_id,
            }))
            .is_err()
        {
            return Err("no se pudo avisar al par de la segunda pantalla".into());
        }

        let handle = tokio::spawn(serve_screencast(
            stdout,
            listener,
            acceptor,
            expected_fingerprint,
            device_id.to_string(),
            id.to_string(),
            state.clone(),
            connection.clone(),
        ));
        // Guardar la tarea en el puente bajo el mismo candado que el `spawn`: si no, un
        // corte la dejaría colgada en `accept()` reteniendo el puerto hasta su timeout.
        guard.second_screen.attach_serve_task(id, handle)
    };
    // Chequeo defensivo: con el `spawn` y el `attach` bajo el mismo candado la rama
    // huérfana queda inalcanzable (el `running` no pudo cambiar entremedio). Si aun así
    // la tarea no quedó guardada, se aborta acá para no dejarla colgada en `accept()`.
    if let Some(orphan) = orphan {
        orphan.abort();
    }
    Ok(())
}

/// Sirve el flujo de video: espera a que el teléfono se conecte al puerto, verifica
/// que presente la misma huella fijada y le reenvía los marcos del helper hasta que
/// el flujo termina (el teléfono se va, el helper muere o se corta la pantalla). Al
/// terminar, corta la segunda pantalla si sigue siendo la de este `id` —destruyendo
/// la salida headless y avisando por D-Bus—. Corre en su propia tarea.
#[allow(clippy::too_many_arguments)]
async fn serve_screencast(
    mut stdout: ChildStdout,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    expected_fingerprint: String,
    device_id: String,
    id: String,
    state: Arc<Mutex<State>>,
    connection: zbus::Connection,
) {
    match serve_screencast_once(&mut stdout, &listener, &acceptor, &expected_fingerprint).await {
        Ok(()) => info!(%device_id, %id, "la segunda pantalla terminó"),
        Err(err) => debug!(%device_id, %id, %err, "la segunda pantalla terminó con error"),
    }
    // Antes de la limpieza, soltar la referencia que el puente tiene a **esta** tarea:
    // el corte por id de abajo llama a `stop`, que aborta la tarea que sirve, y sin
    // esto se abortaría a sí misma a mitad del desarmado. Un corte concurrente que
    // llegue antes de esto sí la aborta —que es justo lo que se busca mientras espera
    // en `accept()`—; si llega después, la tarea ya terminó sola.
    {
        let mut guard = state.lock().await;
        guard.second_screen.detach_serve_task(&id);
    }
    // El `stdout` del helper se cierra al salir de esta función (lo suelta el
    // `drop`), lo que corta el helper por `kill_on_drop` si seguía vivo. La limpieza
    // de la salida headless y el aviso por D-Bus los hace el corte por id.
    stop_screencast_by_id(&state, &connection, &id).await;
}

/// Acepta la conexión del teléfono al puerto del flujo, cierra el pinning (la misma
/// huella fijada que el par pareado) y le reenvía los marcos. Simétrico a
/// [`serve_file_once`]: allá se manda un archivo de largo conocido, acá un flujo
/// abierto de marcos JPEG.
async fn serve_screencast_once(
    stdout: &mut ChildStdout,
    listener: &TcpListener,
    acceptor: &TlsAcceptor,
    expected_fingerprint: &str,
) -> Result<(), String> {
    let (tcp, _addr) = timeout(SCREENCAST_ACCEPT_TIMEOUT, listener.accept())
        .await
        .map_err(|_| "el teléfono no se conectó al puerto del flujo a tiempo".to_string())?
        .map_err(|err| format!("no se pudo aceptar la conexión del flujo: {err}"))?;
    let mut tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| "el teléfono no completó el TLS del flujo a tiempo".to_string())?
        .map_err(|err| format!("handshake del flujo fallido: {err}"))?;

    let presented = {
        let (_, server_conn) = tls.get_ref();
        peer_fingerprint(server_conn.peer_certificates())
    };
    match presented {
        Some(fp) if pure::fingerprints_equal(&fp, expected_fingerprint) => {}
        _ => return Err("el teléfono presentó otro certificado que el fijado".into()),
    }

    forward_screencast_frames(stdout, &mut tls).await?;
    // Cerrar el lado de escritura para que el teléfono vea el fin del flujo.
    let _ = timeout(WRITE_TIMEOUT, tls.shutdown()).await;
    Ok(())
}

/// Reenvía marcos del helper al teléfono, tal cual: lee el prefijo de largo de 4
/// bytes big-endian y el cuerpo, y los escribe enteros en el otro socket. El helper
/// es nuestro, pero el largo se valida igual contra [`MAX_SCREENCAST_FRAME`] para no
/// reservar sin tope si se corrompe. Un EOF en un borde de marco es el fin normal
/// del flujo (el helper se fue o lo cortaron), no un error.
async fn forward_screencast_frames<R, W>(reader: &mut R, writer: &mut W) -> Result<(), String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut header = [0u8; 4];
    loop {
        match reader.read_exact(&mut header).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(format!("no se pudo leer el marco del helper: {err}")),
        }
        let len = pure::frame_len(header);
        if len == 0 || len > MAX_SCREENCAST_FRAME {
            return Err(format!(
                "el helper anunció un marco de {len} bytes (tope {MAX_SCREENCAST_FRAME})"
            ));
        }
        let mut body = vec![0u8; len];
        reader
            .read_exact(&mut body)
            .await
            .map_err(|err| format!("el flujo del helper se cortó en medio de un marco: {err}"))?;
        // El marco se reenvía entero —prefijo y cuerpo— tal cual lo espera el
        // teléfono (el mismo enmarcado del canal de control).
        match timeout(WRITE_TIMEOUT, async {
            writer.write_all(&header).await?;
            writer.write_all(&body).await
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(format!("el teléfono se desconectó del flujo: {err}")),
            Err(_) => return Err("el flujo no avanzó a tiempo".into()),
        }
    }
}

/// Corta la segunda pantalla si la activa es la de este `id`, destruye la salida
/// headless y avisa por D-Bus. La usa la tarea que sirve al terminar su propio flujo,
/// que conoce su id (no hay par ajeno que autenticar ahí).
async fn stop_screencast_by_id(state: &Arc<Mutex<State>>, connection: &zbus::Connection, id: &str) {
    let stopped = {
        let mut guard = state.lock().await;
        guard.second_screen.stop_if_id(id).await
    };
    finish_screencast_teardown(state, connection, stopped).await;
}

/// Corta la segunda pantalla si la activa es de **este par** y **este id**, destruye
/// la salida headless y avisa por D-Bus. Es el camino autenticado de un
/// `ScreencastStop` que llega por la red: exige el `device_id` además del id (que es
/// adivinable), así un par ajeno no corta la pantalla de otro. No se le reenvía el
/// stop al par: fue él quien lo pidió.
async fn stop_screencast_by_id_and_device(
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
    id: &str,
    device_id: &str,
) {
    let stopped = {
        let mut guard = state.lock().await;
        guard
            .second_screen
            .stop_if_id_and_device(id, device_id)
            .await
    };
    finish_screencast_teardown(state, connection, stopped).await;
}

/// Corta la segunda pantalla si la activa es de este par y la arrancó esta sesión.
/// La usan la limpieza al cerrarse la sesión del canal con ese `device_id` y el
/// desapareo remoto (`Message::Unpair`). Acotar al `session_id` evita cortarle el
/// flujo a una conexión de reemplazo con el mismo `device_id`.
async fn stop_screencast_if_device_and_session(
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
    device_id: &str,
    session_id: u64,
) {
    let stopped = {
        let mut guard = state.lock().await;
        guard
            .second_screen
            .stop_if_device_and_session(device_id, session_id)
            .await
    };
    finish_screencast_teardown(state, connection, stopped).await;
}

/// Termina el corte de una segunda pantalla: destruye la salida headless y emite la
/// señal de D-Bus con el estado nuevo. No hace nada si no se cortó ninguna.
///
/// # Deuda conocida: una salida headless que no se pudo destruir queda huérfana
///
/// Si `destroy_headless_output` falla (Wayfire no contesta, el socket se cayó), la
/// salida headless puede quedar viva en el compositor y acá sólo se registra el
/// error, sin reintento ni reconciliación. Lo mismo del lado de crear: si la
/// creación falla de forma ambigua (se mandó el pedido pero no llegó respuesta
/// clara), puede haber quedado una salida que nunca se nombró y no se puede destruir
/// porque no se conoce su nombre. Cerrarlo bien pide un registro de salidas
/// pendientes de limpiar y un reconciliador que las barra contra lo que Wayfire
/// reporta —un subsistema fuera del alcance de este corte MVP—. Seguimiento en el
/// issue de la segunda pantalla (ver el cuerpo del PR).
async fn finish_screencast_teardown(
    state: &Arc<Mutex<State>>,
    connection: &zbus::Connection,
    stopped: Option<screencast::Stopped>,
) {
    let Some(stopped) = stopped else {
        return;
    };
    if let Err(err) = wayfire_ipc::destroy_headless_output(&stopped.output).await {
        debug!(output = %stopped.output, %err, "no se pudo destruir la salida headless al cortar");
    }
    let announced = { state.lock().await.second_screen.state() };
    emit_second_screen_changed(connection, announced).await;
}

/// Le avisa al par (`device_id`) que su flujo de segunda pantalla `id` se cortó, con un
/// `ScreencastStop`, para que deje de pintar la pantalla extendida. Es para los cortes
/// que decide el escritorio —se cortó a mano, o el helper murió al arrancar—, nunca para
/// el corte que pidió el propio par (ahí no se le reenvía su propio stop).
async fn notify_peer_screencast_stopped(state: &Arc<Mutex<State>>, device_id: &str, id: &str) {
    let guard = state.lock().await;
    if let Some(ch) = guard.channel.as_ref() {
        ch.send_to(device_id, Message::ScreencastStop { id: id.to_string() });
    }
}

/// Arranca una segunda pantalla pedida desde el escritorio (el método de D-Bus
/// `start_second_screen`, p. ej. un botón del panel) hacia un par pareado y
/// conectado. Dos protecciones, para que no la dispare cualquier código del webview
/// sin intención:
///
/// * **Exige un par pareado con sesión viva**: busca la sesión de ese `device_id` y
///   la filtra por `paired`; si no hay ninguna, devuelve error **sin** crear la
///   salida headless (el mismo chequeo de confianza que la vía del teléfono). Como
///   toda sesión abierta pasó `verify_hello` (piso de versión `>= 5`), ese par es por
///   fuerza `>= v5`, así que el gate de versión de la vía de red queda cubierto acá
///   por construcción.
/// * **Acota la geometría**: delega en [`start_second_screen_stream`], que valida con
///   [`validate_screencast_geometry`] (lados, área, refresco, densidad) antes de tocar
///   Wayfire o lanzar el helper —el mismo punto único que la vía del teléfono—.
///
/// El permiso por capacidad (`second-screen`) ya lo chequeó el método de D-Bus (como
/// `start_webcam`), así que acá no se vuelve a pedir.
pub async fn request_second_screen(
    state: &Arc<Mutex<State>>,
    device_id: &str,
    width: u32,
    height: u32,
    refresh_mhz: u32,
    density: u32,
) -> Result<(), String> {
    // Tomar el permiso del semáforo de segunda pantalla, igual que la vía del
    // teléfono: acota los arranques en vuelo a uno. Sin esto, dos llamadas de D-Bus
    // casi simultáneas crearían cada una su salida headless antes de que el `start`
    // rebote a la segunda. Se sostiene hasta el final del arranque.
    let _permit = second_screen_permit(state)
        .await
        .ok_or("ya hay un arranque de segunda pantalla en curso")?;
    let (session_id, fingerprint, connection) = {
        let guard = state.lock().await;
        let ch = guard.channel.as_ref().ok_or("el canal no está activo")?;
        let session = ch
            .sessions
            .get(device_id)
            .filter(|session| session.paired)
            .ok_or("no hay un par pareado y conectado con ese id")?;
        let connection = ch
            .connection
            .clone()
            .ok_or("el canal no tiene conexión de D-Bus")?;
        (session.session_id, session.fingerprint.clone(), connection)
    };
    start_second_screen_stream(
        state,
        &connection,
        device_id,
        session_id,
        width,
        height,
        refresh_mhz,
        density,
        fingerprint,
        // Vía del panel del escritorio: no hay pedido del teléfono que correlacionar.
        None,
    )
    .await
}

/// Corta la segunda pantalla activa desde el escritorio (el método de D-Bus
/// `stop_second_screen`). Destruye la salida, le avisa al teléfono con un
/// `ScreencastStop` para que deje de pintarla, y emite la señal. Devuelve `true` si
/// había una que cortar.
pub async fn stop_second_screen(state: &Arc<Mutex<State>>) -> bool {
    let connection = {
        let guard = state.lock().await;
        guard.channel.as_ref().and_then(|ch| ch.connection.clone())
    };
    let stopped = {
        let mut guard = state.lock().await;
        guard.second_screen.stop().await
    };
    let Some(stopped) = stopped else {
        return false;
    };
    if let Err(err) = wayfire_ipc::destroy_headless_output(&stopped.output).await {
        debug!(output = %stopped.output, %err, "no se pudo destruir la salida headless al cortar desde el escritorio");
    }
    // Avisarle al teléfono que se cortó desde el escritorio para que deje de
    // pintar la pantalla extendida.
    notify_peer_screencast_stopped(state, &stopped.device_id, &stopped.id).await;
    if let Some(connection) = connection {
        let announced = { state.lock().await.second_screen.state() };
        emit_second_screen_changed(&connection, announced).await;
    }
    true
}

/// Junta el helper de captura si murió por su cuenta (el compositor se fue, la
/// captura falló) y, si cortó algo, destruye la salida headless y avisa por D-Bus.
/// Es el respaldo del recolector periódico del servicio: la tarea que sirve el
/// flujo normalmente nota el fin antes (su lectura de los marcos corta), pero si
/// esa tarea no llegó a arrancar —el teléfono nunca se conectó— esto lo limpia.
///
/// # Deuda conocida: revocar el permiso no corta un flujo vivo
///
/// El permiso `second-screen` se consulta **una vez**, al arrancar. Si la persona lo
/// revoca desde Privacidad y seguridad mientras una pantalla está transmitiendo, el
/// flujo **no** se corta hasta que termina por otra vía (el teléfono se va, se corta
/// a mano, el helper muere). Cerrar eso necesita o bien una señal de cambio de
/// permiso en `vasak-permissions` —que hoy **no existe**: su única señal es
/// `ConnectionObserved`— o un sondeo periódico del permiso guardado desde este
/// recolector (con `query_permission_for`, que no abre diálogo). Las dos son trabajo
/// fuera del alcance de este corte MVP y la de la señal toca otro repo. Seguimiento
/// en el issue de la segunda pantalla (ver el cuerpo del PR).
pub async fn reap_second_screen(state: &Arc<Mutex<State>>, connection: &zbus::Connection) {
    let stopped = {
        let mut guard = state.lock().await;
        guard.second_screen.reap().await
    };
    // Si el recolector se adelanta a la espera de init y se lleva un helper que murió
    // al arrancar, la rama `Died` de `confirm_screencast_started` nunca llega a avisarle
    // al par (la espera ve `Gone`, que no notifica). Avisale también desde acá, como
    // corte del lado del escritorio: así el teléfono no queda esperando el puerto sea
    // cual sea la tarea que detecte la muerte. `reap` no corre para un stop que pidió el
    // par, así que no se rompe el no-reenvío de ese caso.
    if let Some(stopped) = &stopped {
        notify_peer_screencast_stopped(state, &stopped.device_id, &stopped.id).await;
    }
    finish_screencast_teardown(state, connection, stopped).await;
}

/// Emite la señal `second_screen_changed` con el estado actual de la segunda
/// pantalla, para que el panel y la pantalla de ajustes repinten.
async fn emit_second_screen_changed(connection: &zbus::Connection, state: SecondScreenState) {
    let Ok(emitter) =
        zbus::object_server::SignalEmitter::new(connection, vasak_connect_protocol::SERVICE_PATH)
    else {
        return;
    };
    let _ = crate::ConnectService::second_screen_changed(&emitter, state).await;
}

/// Emite la señal de que un par pareado envió un archivo, ya recibido y guardado.
/// El escritorio o la galería deciden qué hacer con él; el daemon sólo avisa el
/// nombre y la ruta final.
async fn emit_file_received(connection: &zbus::Connection, name: &str, path: &str) {
    let Ok(emitter) =
        zbus::object_server::SignalEmitter::new(connection, vasak_connect_protocol::SERVICE_PATH)
    else {
        return;
    };
    let _ = crate::ConnectService::file_received(&emitter, name, path).await;
}

/// Emite el progreso de un envío saliente: cuántos bytes de `total` se le
/// mandaron ya al par. El panel la casa con el `id` que devolvió `send_file`.
async fn emit_file_send_progress(
    connection: &zbus::Connection,
    device_id: &str,
    id: &str,
    sent: u64,
    total: u64,
) {
    let Ok(emitter) =
        zbus::object_server::SignalEmitter::new(connection, vasak_connect_protocol::SERVICE_PATH)
    else {
        return;
    };
    let _ = crate::ConnectService::file_send_progress(&emitter, device_id, id, sent, total).await;
}

/// Emite el fin de un envío saliente: `ok` si se mandó todo el archivo, o `ok`
/// falso con el motivo en `error` (el par no se conectó, presentó otra huella, o
/// se cortó la transferencia). Es la autoridad para la UI; el `FileResult` del par
/// es informativo.
async fn emit_file_send_finished(
    connection: &zbus::Connection,
    device_id: &str,
    id: &str,
    ok: bool,
    error: &str,
) {
    let Ok(emitter) =
        zbus::object_server::SignalEmitter::new(connection, vasak_connect_protocol::SERVICE_PATH)
    else {
        return;
    };
    let _ = crate::ConnectService::file_send_finished(&emitter, device_id, id, ok, error).await;
}

/// Manda el texto copiado en el escritorio a cada par pareado y conectado.
/// Devuelve a cuántos llegó. Lo llama el escritorio por D-Bus cuando cambia el
/// portapapeles local.
pub async fn send_clipboard(state: &Arc<Mutex<State>>, text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    let guard = state.lock().await;
    match guard.channel.as_ref() {
        Some(ch) => ch.broadcast_paired(Message::Clipboard {
            text: text.to_string(),
        }),
        None => 0,
    }
}

/// La última batería conocida de un par: `(conocida, nivel, cargando)`. `conocida`
/// es `false` si el par nunca empujó su batería en esta sesión.
pub async fn peer_battery(state: &Arc<Mutex<State>>, device_id: &str) -> (bool, u8, bool) {
    let guard = state.lock().await;
    match guard
        .channel
        .as_ref()
        .and_then(|ch| ch.sessions.get(device_id))
        .and_then(|session| session.battery)
    {
        Some(status) => (true, status.level, status.charging),
        None => (false, 0, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    fn resolved(ips: &[std::net::IpAddr], port: u16) -> mdns_sd::ResolvedService {
        let props = [("fp", "abc123"), ("name", "Pixel 8")];
        mdns_sd::ServiceInfo::new(
            "_vasak._tcp.local.",
            "equipo",
            "equipo.local.",
            ips,
            port,
            &props[..],
        )
        .unwrap()
        .as_resolved_service()
    }

    #[test]
    fn el_servicio_resuelto_da_la_direccion_ipv4_y_el_puerto_anunciados() {
        let ip: std::net::IpAddr = "192.168.1.42".parse().unwrap();
        let (_, address) = resolved_parts(&resolved(&[ip], 5151));
        assert_eq!(address, Some(SocketAddr::new(ip, 5151)));
    }

    #[test]
    fn el_servicio_resuelto_da_la_direccion_ipv6_sin_alterar_los_octetos() {
        let ip: std::net::IpAddr = "2001:db8::7".parse().unwrap();
        let (_, address) = resolved_parts(&resolved(&[ip], 6000));
        assert_eq!(address, Some(SocketAddr::new(ip, 6000)));
    }

    #[test]
    fn con_varias_direcciones_se_elige_una_de_las_anunciadas() {
        let ips: Vec<std::net::IpAddr> =
            vec!["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()];
        let (_, address) = resolved_parts(&resolved(&ips, 7));
        let address = address.unwrap();
        assert!(ips.contains(&address.ip()));
        assert_eq!(address.port(), 7);
    }

    #[test]
    fn el_servicio_resuelto_vuelca_el_txt_a_un_mapa() {
        let ip: std::net::IpAddr = "192.168.1.42".parse().unwrap();
        let (props, _) = resolved_parts(&resolved(&[ip], 1));
        assert_eq!(props.len(), 2);
        assert_eq!(props["fp"], "abc123");
        assert_eq!(props["name"], "Pixel 8");
    }

    fn session(paired: bool, session_id: u64) -> (Session, mpsc::UnboundedReceiver<Outbound>) {
        let (outbound, rx) = mpsc::unbounded_channel();
        let session = Session {
            name: "Pixel 8".into(),
            kind: DeviceKind::Phone,
            fingerprint: String::new(),
            peer_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            paired,
            pair: PairingState::default(),
            dh_secret: None,
            dh_public: Vec::new(),
            session_id,
            battery: None,
            input_granted: None,
            input_authorizing: false,
            held_buttons: crate::input_inject::PressedButtons::default(),
            outbound,
        };
        (session, rx)
    }

    fn runtime(sessions: Vec<(&str, Session)>) -> ChannelRuntime {
        let (commands, _) = mpsc::unbounded_channel();
        ChannelRuntime {
            identity: Arc::new(Identity {
                cert_der: CertificateDer::from(Vec::new()),
                key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(Vec::new())),
                fingerprint: String::new(),
                device_id: "yo".into(),
            }),
            name: "Escritorio".into(),
            discovered: HashMap::new(),
            sessions: sessions
                .into_iter()
                .map(|(id, s)| (id.to_string(), s))
                .collect(),
            commands,
            file_transfers: Arc::new(Semaphore::new(MAX_CONCURRENT_FILE_TRANSFERS)),
            power_controls: Arc::new(Semaphore::new(MAX_CONCURRENT_POWER_CONTROLS)),
            input_injector: None,
            input_injector_creating: false,
            input_injector_last_attempt: None,
            next_injector_generation: 0,
            second_screens: Arc::new(Semaphore::new(MAX_CONCURRENT_SECOND_SCREENS)),
            last_pair_prompt: None,
            connection: None,
        }
    }

    #[test]
    fn el_portapapeles_saliente_llega_solo_a_los_pares_pareados() {
        let (paired, mut paired_rx) = session(true, 1);
        let (unpaired, mut unpaired_rx) = session(false, 2);
        let rt = runtime(vec![("pareado", paired), ("sin-parear", unpaired)]);
        let msg = Message::Clipboard {
            text: "secreto".into(),
        };

        assert_eq!(rt.broadcast_paired(msg.clone()), 1);

        match paired_rx.try_recv() {
            Ok(Outbound::Send(got)) => assert_eq!(got, msg),
            _ => panic!("el par pareado debía recibir el mensaje"),
        }
        assert!(
            unpaired_rx.try_recv().is_err(),
            "el par sin parear no debe recibir nada"
        );
    }

    /// Estado con una sola sesión en `pair`, con una clave efímera real lista
    /// para consumirse; devuelve también la pública propia.
    fn state_with_pairing(pair: PairingState, session_id: u64) -> Arc<Mutex<State>> {
        let (mut s, _rx) = session(false, session_id);
        let (secret, public) = generate_ephemeral().expect("el generador del sistema debe andar");
        s.pair = pair;
        s.dh_secret = Some(secret);
        s.dh_public = public;
        let mut rt = runtime(vec![("par", s)]);
        // El receptor se descarta con `_rx`: estas pruebas no leen lo enviado.
        rt.commands = mpsc::unbounded_channel().0;
        Arc::new(Mutex::new(State {
            devices: HashMap::new(),
            apps: HashMap::new(),
            icon_gen: HashMap::new(),
            cameras: HashMap::new(),
            windows: Default::default(),
            webcam: Default::default(),
            second_screen: Default::default(),
            registry: Default::default(),
            channel: Some(rt),
        }))
    }

    async fn has_secret(state: &Arc<Mutex<State>>) -> bool {
        let guard = state.lock().await;
        guard.channel.as_ref().unwrap().sessions["par"]
            .dh_secret
            .is_some()
    }

    #[tokio::test]
    async fn un_lector_reemplazado_no_consume_la_clave_al_recibir_el_dh() {
        let state = state_with_pairing(PairingState::OutgoingCommitted, 7);
        let (_, peer_public) = generate_ephemeral().unwrap();

        let action =
            advance_on_peer_dh(&state, "par", 6, "yo", "otro", &hex::encode(peer_public)).await;

        assert!(
            action.is_none(),
            "una sesión vieja no debe avanzar el pareo"
        );
        assert!(
            has_secret(&state).await,
            "la clave de la sesión nueva sigue intacta"
        );
    }

    #[tokio::test]
    async fn un_acuerdo_dh_fallido_aborta_el_pareo_del_iniciador() {
        let state = state_with_pairing(PairingState::OutgoingCommitted, 7);

        let action = advance_on_peer_dh(&state, "par", 7, "yo", "otro", "")
            .await
            .expect("el acuerdo fallido debe devolver una acción, no dejar la sesión trabada");

        assert!(action.abort);
        assert_eq!(action.next, PairingState::Idle);
        assert!(action.send.is_none());
    }

    #[tokio::test]
    async fn un_lector_reemplazado_no_consume_la_clave_al_recibir_el_reveal() {
        let pair = PairingState::IncomingCommitted {
            commitment: String::new(),
        };
        let state = state_with_pairing(pair, 7);
        let (_, peer_public) = generate_ephemeral().unwrap();

        let action =
            advance_on_peer_reveal(&state, "par", 6, "yo", "otro", &hex::encode(peer_public)).await;

        assert!(
            action.is_none(),
            "una sesión vieja no debe avanzar el pareo"
        );
        assert!(
            has_secret(&state).await,
            "la clave de la sesión nueva sigue intacta"
        );
    }

    #[tokio::test]
    async fn un_acuerdo_dh_fallido_aborta_el_pareo_del_respondedor() {
        let pair = PairingState::IncomingCommitted {
            commitment: String::new(),
        };
        let state = state_with_pairing(pair, 7);

        let action = advance_on_peer_reveal(&state, "par", 7, "yo", "otro", "")
            .await
            .expect("el acuerdo fallido debe devolver una acción, no dejar la sesión trabada");

        assert!(action.abort);
        assert_eq!(action.next, PairingState::Idle);
    }

    /// Una identidad real (cert autofirmado + clave) para levantar TLS de verdad.
    fn real_identity() -> Identity {
        let certified = rcgen::generate_simple_self_signed(vec!["vasak-connect".to_string()])
            .expect("rcgen debe generar el certificado");
        let cert_der = certified.cert.der().to_vec();
        Identity {
            fingerprint: pure::fingerprint_from_der(&cert_der),
            cert_der: CertificateDer::from(cert_der),
            key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certified.signing_key.serialize_der(),
            )),
            device_id: "servidor".into(),
        }
    }

    /// Carpeta temporal única, borrada por quien la pide al terminar.
    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vsk-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Un "teléfono" TLS en localhost que presenta `server` y manda `body` en el
    /// puerto de carga. Devuelve el puerto.
    async fn spawn_payload_server(server: Identity, body: Vec<u8>) -> u16 {
        let acceptor = TlsAcceptor::from(Arc::new(transport::server_config(&server).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.write_all(&body).await;
                    let _ = tls.shutdown().await;
                }
            }
        });
        port
    }

    fn offer(port: u16, size: u64) -> FileOffer {
        FileOffer {
            id: "t1".into(),
            name: "foto.jpg".into(),
            size,
            mime: String::new(),
            payload_port: port,
        }
    }

    fn only_files(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    /// Un solo test porque redirige `XDG_CONFIG_HOME` (proceso entero) para que
    /// `dirs::download_dir()` caiga en una carpeta de prueba; en dos tests en
    /// paralelo se pisarían.
    #[tokio::test]
    async fn el_puerto_de_carga_con_otra_huella_no_deja_ningun_archivo() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("cfg");
        let downloads = scratch_dir("descargas");
        std::fs::write(
            cfg.join("user-dirs.dirs"),
            format!("XDG_DOWNLOAD_DIR=\"{}\"\n", downloads.display()),
        )
        .unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        assert_eq!(
            dirs::download_dir().as_deref(),
            Some(downloads.as_path()),
            "la redirección de la carpeta de descargas debe funcionar"
        );

        let client = real_identity();
        let (mut s, _rx) = session(true, 1);
        s.fingerprint = String::new();
        let mut rt = runtime(vec![("par", s)]);
        rt.identity = Arc::new(client);
        let state = Arc::new(Mutex::new(State {
            devices: HashMap::new(),
            apps: HashMap::new(),
            icon_gen: HashMap::new(),
            cameras: HashMap::new(),
            windows: Default::default(),
            webcam: Default::default(),
            second_screen: Default::default(),
            registry: Default::default(),
            channel: Some(rt),
        }));
        let loopback: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();

        // Atacante: otro certificado que el fijado para el par.
        let pinned = real_identity();
        let impostor = real_identity();
        let port = spawn_payload_server(impostor, b"hola".to_vec()).await;
        let res = download_file(
            &offer(port, 4),
            "foto.jpg",
            loopback,
            &pinned.fingerprint,
            &state,
        )
        .await;
        assert!(res.is_err(), "otra huella debe cortar la descarga: {res:?}");
        assert!(
            only_files(&downloads).is_empty(),
            "no debe quedar ningún archivo: {:?}",
            only_files(&downloads)
        );

        // Control: con la huella correcta el mismo montaje sí escribe (si no, la
        // prueba de arriba sería vacía).
        let port = spawn_payload_server(pinned_clone(&pinned), b"hola".to_vec()).await;
        let path = download_file(
            &offer(port, 4),
            "foto.jpg",
            loopback,
            &pinned.fingerprint,
            &state,
        )
        .await
        .expect("con la huella fijada debe recibir");
        assert_eq!(std::fs::read(path).unwrap(), b"hola");

        let _ = std::fs::remove_dir_all(&cfg);
        let _ = std::fs::remove_dir_all(&downloads);
    }

    fn pinned_clone(i: &Identity) -> Identity {
        Identity {
            cert_der: i.cert_der.clone(),
            key_der: i.key_der.clone_key(),
            fingerprint: i.fingerprint.clone(),
            device_id: i.device_id.clone(),
        }
    }

    #[tokio::test]
    async fn el_temporal_no_sigue_un_symlink_plantado() {
        let dir = scratch_dir("symlink");
        let victim = dir.join("victima.txt");
        std::fs::write(&victim, b"intacto").unwrap();
        let tmp = dir.join(".vsk-connect-0.part");
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();

        let mut body: &[u8] = b"hola";
        let res = stream_payload_to_file(&mut body, 4, &tmp).await;

        assert!(res.is_err(), "O_EXCL debe fallar ante un symlink: {res:?}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"intacto");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Serializa las pruebas que redirigen `XDG_CONFIG_HOME` (global del proceso).
    static ENV_LOCK: Mutex<()> = Mutex::const_new(());

    /// Redirige `dirs::download_dir()` a una carpeta nueva; devuelve (config, descargas).
    fn redirect_downloads() -> (std::path::PathBuf, std::path::PathBuf) {
        let cfg = scratch_dir("cfg");
        let downloads = scratch_dir("descargas");
        std::fs::write(
            cfg.join("user-dirs.dirs"),
            format!("XDG_DOWNLOAD_DIR=\"{}\"\n", downloads.display()),
        )
        .unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        assert_eq!(dirs::download_dir().as_deref(), Some(downloads.as_path()));
        (cfg, downloads)
    }

    fn state_with_identity(identity: Identity) -> Arc<Mutex<State>> {
        let mut rt = runtime(vec![]);
        rt.identity = Arc::new(identity);
        Arc::new(Mutex::new(State {
            devices: HashMap::new(),
            apps: HashMap::new(),
            icon_gen: HashMap::new(),
            cameras: HashMap::new(),
            windows: Default::default(),
            webcam: Default::default(),
            second_screen: Default::default(),
            registry: Default::default(),
            channel: Some(rt),
        }))
    }

    #[tokio::test]
    async fn el_quinto_permiso_de_transferencia_se_niega_hasta_que_se_suelta_uno() {
        let state = state_with_identity(real_identity());
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_FILE_TRANSFERS {
            held.push(
                file_transfer_permit(&state)
                    .await
                    .expect("hasta el tope se concede"),
            );
        }
        assert!(
            file_transfer_permit(&state).await.is_none(),
            "pasado el tope no se concede ni se encola"
        );
        held.pop();
        assert!(
            file_transfer_permit(&state).await.is_some(),
            "al soltar uno vuelve a haber lugar"
        );
    }

    #[tokio::test]
    async fn sin_canal_no_hay_permiso_de_transferencia() {
        let state = state_with_identity(real_identity());
        state.lock().await.channel = None;
        assert!(file_transfer_permit(&state).await.is_none());
    }

    #[tokio::test]
    async fn dos_recepciones_del_mismo_nombre_no_se_pisan_ni_siguen_un_symlink() {
        let _env = ENV_LOCK.lock().await;
        let (cfg, downloads) = redirect_downloads();
        let pinned = real_identity();
        let state = state_with_identity(real_identity());
        let loopback: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        let fp = pinned.fingerprint.clone();

        // Un symlink plantado en el destino final: no se sigue ni se pisa.
        let victim = downloads.join("victima.txt");
        std::fs::write(&victim, b"intacto").unwrap();
        std::os::unix::fs::symlink(&victim, downloads.join("foto.jpg")).unwrap();

        let port = spawn_payload_server(pinned_clone(&pinned), b"uno".to_vec()).await;
        let first = download_file(&offer(port, 3), "foto.jpg", loopback, &fp, &state)
            .await
            .expect("primera recepción");
        let port = spawn_payload_server(pinned_clone(&pinned), b"dos".to_vec()).await;
        let second = download_file(&offer(port, 3), "foto.jpg", loopback, &fp, &state)
            .await
            .expect("segunda recepción");

        // El nombre final (el que lleva la señal `file_received`) sale de la ruta.
        assert_eq!(first.file_name().unwrap(), "foto (1).jpg");
        assert_eq!(second.file_name().unwrap(), "foto (2).jpg");
        assert_eq!(std::fs::read(&first).unwrap(), b"uno");
        assert_eq!(std::fs::read(&second).unwrap(), b"dos");
        assert_eq!(std::fs::read(&victim).unwrap(), b"intacto");
        assert!(
            std::fs::symlink_metadata(downloads.join("foto.jpg"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "el symlink del destino sigue siendo el que era"
        );
        assert!(
            !only_files(&downloads).iter().any(|f| f.ends_with(".part")),
            "no queda ningún temporal: {:?}",
            only_files(&downloads)
        );

        let _ = std::fs::remove_dir_all(&cfg);
        let _ = std::fs::remove_dir_all(&downloads);
    }

    #[tokio::test]
    async fn la_oferta_de_una_sesion_reemplazada_no_resuelve_el_endpoint() {
        let state = state_with_identity(real_identity());
        let (mut s, _rx) = session(true, 7);
        s.fingerprint = "aa:bb".into();
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .insert("par".into(), s);

        let got = session_peer_endpoint(&state, "par", 7).await;
        assert_eq!(
            got,
            Some((std::net::Ipv4Addr::LOCALHOST.into(), "aa:bb".to_string()))
        );
        assert_eq!(
            session_peer_endpoint(&state, "par", 6).await,
            None,
            "otra sesión con el mismo device_id no hereda el endpoint"
        );
        assert_eq!(session_peer_endpoint(&state, "otro", 7).await, None);
    }

    #[test]
    fn sin_aviso_previo_se_muestra_el_de_pareo() {
        assert!(allow_pair_prompt(None, Instant::now()));
    }

    #[test]
    fn un_segundo_aviso_de_pareo_dentro_de_la_ventana_se_agrupa() {
        let t0 = Instant::now();
        assert!(!allow_pair_prompt(Some(t0), t0));
        assert!(!allow_pair_prompt(
            Some(t0),
            t0 + PAIR_PROMPT_COOLDOWN - Duration::from_millis(1)
        ));
    }

    #[test]
    fn pasada_la_ventana_vuelve_a_mostrarse_el_aviso_de_pareo() {
        let t0 = Instant::now();
        assert!(allow_pair_prompt(Some(t0), t0 + PAIR_PROMPT_COOLDOWN));
        assert!(allow_pair_prompt(Some(t0), t0 + Duration::from_secs(60)));
    }

    #[test]
    fn el_runtime_arranca_sin_aviso_de_pareo_registrado() {
        assert!(runtime(vec![]).last_pair_prompt.is_none());
    }

    /// Levanta el lado que envía (el escritorio) en loopback: devuelve el puerto y
    /// la tarea de `serve_file_once`, que espera la huella del cliente que disca.
    async fn spawn_sender(
        server: &Identity,
        path: std::path::PathBuf,
        size: u64,
        client_fingerprint: String,
        progress: mpsc::UnboundedSender<u64>,
    ) -> (u16, tokio::task::JoinHandle<Result<(), String>>) {
        let acceptor = TlsAcceptor::from(Arc::new(transport::server_config(server).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut file = tokio::fs::File::open(&path).await.unwrap();
            serve_file_once(
                &listener,
                &acceptor,
                &mut file,
                size,
                &client_fingerprint,
                &progress,
            )
            .await
        });
        (port, task)
    }

    #[tokio::test]
    async fn un_archivo_enviado_llega_igual_y_con_progreso_creciente_hasta_el_total() {
        let _env = ENV_LOCK.lock().await;
        let (cfg, downloads) = redirect_downloads();
        let src_dir = scratch_dir("origen");
        // 2,5 MiB + 7 bytes: cruza PROGRESS_STEP dos veces y termina en un trozo corto.
        let body: Vec<u8> = (0..(5 * 512 * 1024 + 7)).map(|i| (i % 251) as u8).collect();
        let path = src_dir.join("foto.jpg");
        std::fs::write(&path, &body).unwrap();
        let size = body.len() as u64;

        let desktop = real_identity();
        let phone = real_identity();
        let (tx, mut rx) = mpsc::unbounded_channel();
        // Cada lado fija la huella del otro.
        let (port, sender) =
            spawn_sender(&desktop, path, size, phone.fingerprint.clone(), tx).await;
        let phone_fp = desktop.fingerprint.clone();
        let phone_state = state_with_identity(phone);
        let loopback: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();

        let got = download_file(
            &offer(port, size),
            "foto.jpg",
            loopback,
            &phone_fp,
            &phone_state,
        )
        .await
        .expect("la recepción debe completarse");
        sender.await.unwrap().expect("el envío debe completarse");

        assert_eq!(std::fs::read(&got).unwrap(), body, "bytes idénticos");
        let mut seen = Vec::new();
        while let Ok(v) = rx.try_recv() {
            seen.push(v);
        }
        assert!(seen.len() >= 3, "progreso intermedio y final: {seen:?}");
        assert!(seen.windows(2).all(|w| w[0] < w[1]), "monótono: {seen:?}");
        assert_eq!(*seen.last().unwrap(), size);

        for d in [&cfg, &downloads, &src_dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[tokio::test]
    async fn el_envio_con_otra_huella_del_cliente_no_manda_ningun_byte() {
        let src_dir = scratch_dir("origen-huella");
        let path = src_dir.join("secreto.txt");
        std::fs::write(&path, b"contenido privado").unwrap();
        let desktop = real_identity();
        let loopback: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();

        // Control: con la huella correcta, el mismo cliente sí recibe el archivo.
        let phone = real_identity();
        let (tx, _rx) = mpsc::unbounded_channel();
        let (port, ok) =
            spawn_sender(&desktop, path.clone(), 17, phone.fingerprint.clone(), tx).await;
        let mut tls = dial_raw(&phone, loopback, port).await;
        let mut got = Vec::new();
        tls.read_to_end(&mut got).await.unwrap();
        ok.await.unwrap().expect("con la huella fijada se sirve");
        assert_eq!(got, b"contenido privado");

        // Impostor: otra identidad; el escritorio espera la huella del teléfono real.
        let real_phone = real_identity();
        let impostor = real_identity();
        let (tx, _rx) = mpsc::unbounded_channel();
        let (port, bad) =
            spawn_sender(&desktop, path, 17, real_phone.fingerprint.clone(), tx).await;
        let mut tls = dial_raw(&impostor, loopback, port).await;
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got).await;
        let res = bad.await.unwrap();

        assert!(res.is_err(), "otra huella debe cortar el envío: {res:?}");
        assert!(got.is_empty(), "no debe llegar ningún byte: {got:?}");
        let _ = std::fs::remove_dir_all(&src_dir);
    }

    /// Disca el puerto de carga como `identity` (TLS mutuo, sin pinning del servidor).
    async fn dial_raw(
        identity: &Identity,
        ip: IpAddr,
        port: u16,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let cfg = transport::client_config(identity).unwrap();
        let connector = TlsConnector::from(Arc::new(cfg));
        let name = rustls_pki_types::ServerName::try_from("vasak-connect")
            .unwrap()
            .to_owned();
        let tcp = TcpStream::connect(SocketAddr::new(ip, port)).await.unwrap();
        connector.connect(name, tcp).await.unwrap()
    }

    #[tokio::test]
    async fn un_archivo_que_se_acorta_corta_el_envio_con_error() {
        let dir = scratch_dir("acortado");
        let path = dir.join("corto.bin");
        std::fs::write(&path, b"12345").unwrap();
        let mut file = tokio::fs::File::open(&path).await.unwrap();
        let (mut w, mut r) = tokio::io::duplex(64 * 1024);
        let (tx, _rx) = mpsc::unbounded_channel();

        // Se anunciaron 10 bytes pero el archivo sólo tiene 5.
        let res = stream_file_to_peer(&mut file, &mut w, 10, &tx).await;
        drop(w);
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();

        assert!(res.is_err(), "debe fallar si el archivo se acortó: {res:?}");
        assert_eq!(got, b"12345");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn el_envio_se_corta_con_error_si_el_par_cierra_la_conexion() {
        let dir = scratch_dir("par-cierra");
        let path = dir.join("grande.bin");
        std::fs::write(&path, vec![1u8; 256 * 1024]).unwrap();
        let mut file = tokio::fs::File::open(&path).await.unwrap();
        // El lector se cierra antes de leer: la escritura falla.
        let (mut w, r) = tokio::io::duplex(1024);
        drop(r);
        let (tx, _rx) = mpsc::unbounded_channel();

        let res = stream_file_to_peer(&mut file, &mut w, 256 * 1024, &tx).await;

        assert!(
            res.is_err(),
            "una desconexión deja la transferencia en error"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn state_with_session(
        paired: bool,
    ) -> (Arc<Mutex<State>>, mpsc::UnboundedReceiver<Outbound>) {
        let state = state_with_identity(real_identity());
        let (mut s, rx) = session(paired, 1);
        s.fingerprint = "AA:BB".into();
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .insert("par".into(), s);
        (state, rx)
    }

    #[tokio::test]
    async fn el_par_pareado_con_la_misma_sesion_sigue_pareado() {
        let (state, _rx) = state_with_session(true).await;
        assert!(session_still_paired(&state, "par", 1).await);
    }

    #[tokio::test]
    async fn el_par_que_se_desparejo_durante_la_consulta_no_cuenta_como_pareado() {
        let (state, _rx) = state_with_session(false).await;
        assert!(!session_still_paired(&state, "par", 1).await);
    }

    #[tokio::test]
    async fn una_conexion_de_reemplazo_no_hereda_el_permiso_de_la_sesion_anterior() {
        let (state, _rx) = state_with_session(true).await;
        assert!(!session_still_paired(&state, "par", 999).await);
    }

    /// Redirige `XDG_CONFIG_HOME` (global del proceso, de ahí `ENV_LOCK`) para que
    /// `registry.save()` no escriba en el disco real.
    #[tokio::test]
    async fn desparear_localmente_marca_la_sesion_como_no_pareada() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("desapareo");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);

        let (state, _rx) = state_with_session(true).await;
        state
            .lock()
            .await
            .registry
            .pin_peer("par", "Teléfono", "AA:BB", "2026-01-01T00:00:00Z");
        assert!(session_still_paired(&state, "par", 1).await);

        assert_eq!(unpair_peer_core(&state, "par").await, Ok(true));

        assert!(
            !session_still_paired(&state, "par", 1).await,
            "tras desparear, una acción pendiente no debe verse como pareada"
        );
        assert_eq!(unpair_peer_core(&state, "desconocido").await, Ok(false));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn solo_una_accion_de_energia_cabe_en_vuelo() {
        let (state, _rx) = state_with_session(true).await;
        let first = power_control_permit(&state).await;
        assert!(first.is_some(), "la primera se concede");
        assert!(
            power_control_permit(&state).await.is_none(),
            "con una en vuelo la segunda se descarta"
        );
        drop(first);
        assert!(
            power_control_permit(&state).await.is_some(),
            "al soltar la primera vuelve a haber lugar"
        );
    }

    #[tokio::test]
    async fn un_par_inexistente_no_cuenta_como_pareado() {
        let (state, _rx) = state_with_session(true).await;
        assert!(!session_still_paired(&state, "otro", 1).await);
    }

    #[tokio::test]
    async fn preparar_un_envio_de_una_ruta_inexistente_falla_sin_avisar_al_par() {
        let (state, mut rx) = state_with_session(true).await;
        let res = prepare_send(&state, "par", "/no/existe/nada.bin").await;
        assert!(res.is_err());
        assert!(rx.try_recv().is_err(), "no se encola ninguna oferta");
    }

    #[tokio::test]
    async fn preparar_un_envio_de_un_directorio_falla_porque_no_es_un_archivo() {
        let dir = scratch_dir("dir-envio");
        let (state, mut rx) = state_with_session(true).await;
        let err = prepare_send(&state, "par", dir.to_str().unwrap())
            .await
            .err()
            .expect("un directorio no se envía");
        assert_eq!(err, "la ruta no es un archivo");
        assert!(rx.try_recv().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn preparar_un_envio_a_un_par_sin_parear_o_inexistente_falla_sin_encolar() {
        let dir = scratch_dir("sin-parear");
        let path = dir.join("a.txt");
        std::fs::write(&path, b"hola").unwrap();
        let (state, mut rx) = state_with_session(false).await;
        assert!(prepare_send(&state, "par", path.to_str().unwrap())
            .await
            .is_err());
        assert!(prepare_send(&state, "otro", path.to_str().unwrap())
            .await
            .is_err());
        assert!(rx.try_recv().is_err(), "no se encola ninguna oferta");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn preparar_un_envio_sin_permisos_de_lectura_falla_sincronicamente() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch_dir("sin-permiso");
        let path = dir.join("cerrado.txt");
        std::fs::write(&path, b"x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root ignora los bits de permiso: ahí no hay nada que comprobar.
        if std::fs::File::open(&path).is_ok() {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let (state, mut rx) = state_with_session(true).await;
        assert!(prepare_send(&state, "par", path.to_str().unwrap())
            .await
            .is_err());
        assert!(rx.try_recv().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn preparar_un_envio_valido_anuncia_la_oferta_con_nombre_tamano_y_puerto() {
        let dir = scratch_dir("envio-ok");
        let path = dir.join("foto.jpg");
        std::fs::write(&path, b"hola mundo").unwrap();
        let (state, mut rx) = state_with_session(true).await;

        let prepared = prepare_send(&state, "par", path.to_str().unwrap())
            .await
            .expect("un archivo real a un par pareado se prepara");

        assert!(prepared.id.starts_with("send-"));
        assert_eq!(prepared.size, 10);
        assert_eq!(prepared.fingerprint, "AA:BB");
        match rx.try_recv().expect("la oferta se encoló") {
            Outbound::Send(Message::FileOffer(o)) => {
                assert_eq!(o.name, "foto.jpg");
                assert_eq!(o.size, 10);
                assert_ne!(o.payload_port, 0);
                assert_eq!(
                    o.payload_port,
                    prepared.listener.local_addr().unwrap().port()
                );
                assert_eq!(o.id, prepared.id);
            }
            _ => panic!("se esperaba un FileOffer"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn un_archivo_vacio_se_envia_y_emite_un_unico_progreso_en_cero() {
        let _env = ENV_LOCK.lock().await;
        let (cfg, downloads) = redirect_downloads();
        let src_dir = scratch_dir("vacio");
        let path = src_dir.join("vacio.txt");
        std::fs::write(&path, b"").unwrap();
        let desktop = real_identity();
        let phone = real_identity();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (port, sender) = spawn_sender(&desktop, path, 0, phone.fingerprint.clone(), tx).await;
        let phone_fp = desktop.fingerprint.clone();
        let phone_state = state_with_identity(phone);
        let loopback: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();

        let got = download_file(
            &offer(port, 0),
            "vacio.txt",
            loopback,
            &phone_fp,
            &phone_state,
        )
        .await
        .expect("la recepción de un vacío debe completarse");
        sender
            .await
            .unwrap()
            .expect("el envío de un vacío termina bien");

        assert_eq!(std::fs::read(&got).unwrap(), b"");
        assert_eq!(rx.try_recv(), Ok(0), "un único progreso final en cero");
        assert!(rx.try_recv().is_err());
        for d in [&cfg, &downloads, &src_dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// Escritor que acepta todo pero cuyo `flush` siempre falla.
    struct FlushFalla;

    impl tokio::io::AsyncWrite for FlushFalla {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::other("flush roto")))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn un_flush_fallido_de_un_archivo_vacio_no_emite_progreso() {
        let dir = scratch_dir("flush-falla");
        let path = dir.join("vacio.txt");
        std::fs::write(&path, b"").unwrap();
        let mut file = tokio::fs::File::open(&path).await.unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();

        let res = stream_file_to_peer(&mut file, &mut FlushFalla, 0, &tx).await;

        assert!(res.is_err(), "el flush roto debe ser error: {res:?}");
        assert!(rx.try_recv().is_err(), "no se anuncia un 100% falso");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Puerta de entrada del KVM ────────────────────────────────────────────
    //
    // El brazo `Message::Input` de `handle_message` pide una conexión de D-Bus, que
    // acá no hay; pero toda su decisión pasa por estos tres auxiliares sobre el
    // estado de la sesión, que sí se prueban: qué ruta toma un evento y quién puede
    // lanzar la consulta del permiso.

    async fn state_with_input(
        paired: bool,
        granted: Option<bool>,
    ) -> (Arc<Mutex<State>>, mpsc::UnboundedReceiver<Outbound>) {
        let (state, rx) = state_with_session(paired).await;
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut("par")
            .unwrap()
            .input_granted = granted;
        (state, rx)
    }

    #[tokio::test]
    async fn un_par_sin_parear_nunca_pasa_la_puerta_de_entrada() {
        // Ni siquiera con un permiso que (por error) figure concedido.
        for granted in [None, Some(false), Some(true)] {
            let (state, _rx) = state_with_input(false, granted).await;
            assert!(
                matches!(input_gate(&state, "par").await, InputGate::Denied),
                "sin parear debe descartarse (granted={granted:?})"
            );
        }
    }

    #[tokio::test]
    async fn una_sesion_inexistente_no_pasa_la_puerta_de_entrada() {
        let (state, _rx) = state_with_input(true, Some(true)).await;
        assert!(matches!(
            input_gate(&state, "otro").await,
            InputGate::Denied
        ));
    }

    #[tokio::test]
    async fn un_par_pareado_sin_permiso_input_no_llega_al_inyector() {
        let (state, _rx) = state_with_input(true, Some(false)).await;
        assert!(matches!(input_gate(&state, "par").await, InputGate::Denied));
    }

    #[tokio::test]
    async fn un_par_pareado_con_permiso_concedido_pasa_la_puerta() {
        let (state, _rx) = state_with_input(true, Some(true)).await;
        assert!(matches!(
            input_gate(&state, "par").await,
            InputGate::Granted
        ));
    }

    #[tokio::test]
    async fn un_par_pareado_sin_decidir_dispara_la_consulta_y_no_inyecta() {
        let (state, _rx) = state_with_input(true, None).await;
        assert!(matches!(
            input_gate(&state, "par").await,
            InputGate::Undecided
        ));
    }

    #[tokio::test]
    async fn desparear_despues_de_conceder_corta_la_entrada() {
        let (state, _rx) = state_with_input(true, Some(true)).await;
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut("par")
            .unwrap()
            .paired = false;
        assert!(matches!(input_gate(&state, "par").await, InputGate::Denied));
    }

    #[tokio::test]
    async fn la_consulta_del_permiso_se_lanza_una_sola_vez_por_sesion() {
        let (state, _rx) = state_with_input(true, None).await;
        assert!(
            mark_input_authorizing(&state, "par", 1).await,
            "el primer evento lanza la consulta"
        );
        assert!(
            !mark_input_authorizing(&state, "par", 1).await,
            "con una consulta en vuelo, los eventos siguientes no abren otro diálogo"
        );
    }

    #[tokio::test]
    async fn no_se_consulta_de_nuevo_un_permiso_ya_decidido() {
        for granted in [true, false] {
            let (state, _rx) = state_with_input(true, Some(granted)).await;
            assert!(
                !mark_input_authorizing(&state, "par", 1).await,
                "la decisión (granted={granted}) se cachea: no se vuelve a preguntar"
            );
        }
        let (state, _rx) = state_with_input(true, None).await;
        assert!(!mark_input_authorizing(&state, "fantasma", 1).await);
    }

    #[tokio::test]
    async fn resolver_la_consulta_guarda_la_decision_y_baja_la_bandera() {
        let (state, _rx) = state_with_input(true, None).await;
        assert!(mark_input_authorizing(&state, "par", 1).await);

        settle_input_grant(&mut *state.lock().await, "par", 1, Some(false));
        {
            let guard = state.lock().await;
            let s = &guard.channel.as_ref().unwrap().sessions["par"];
            assert_eq!(s.input_granted, Some(false));
            assert!(!s.input_authorizing);
        }
        assert!(matches!(input_gate(&state, "par").await, InputGate::Denied));

        settle_input_grant(&mut *state.lock().await, "par", 1, Some(true));
        assert!(matches!(
            input_gate(&state, "par").await,
            InputGate::Granted
        ));
        // Una sesión que ya se fue no revienta al resolver.
        settle_input_grant(&mut *state.lock().await, "fantasma", 1, Some(true));
    }

    #[tokio::test]
    async fn sin_inyector_no_hay_a_donde_mandar_la_entrada() {
        let (state, _rx) = state_with_input(true, Some(true)).await;
        assert!(input_sink(&state).await.is_none());
    }

    #[test]
    fn solo_se_intenta_crear_el_inyector_si_no_hay_uno_ni_una_creacion_en_vuelo() {
        let now = Instant::now();
        let backoff = Duration::from_secs(5);
        // Sin inyector, sin creación en vuelo y sin fallo previo: se intenta.
        assert!(should_try_create_injector(false, false, None, now, backoff));
        // Ya hay inyector: no.
        assert!(!should_try_create_injector(true, false, None, now, backoff));
        // Hay una creación en vuelo: no (no se spawnea otra por cada evento).
        assert!(!should_try_create_injector(false, true, None, now, backoff));
    }

    #[test]
    fn el_backoff_frena_el_reintento_pero_no_para_siempre() {
        let now = Instant::now();
        let backoff = Duration::from_secs(5);
        // Un fallo recién ocurrido frena el reintento inmediato…
        assert!(!should_try_create_injector(
            false,
            false,
            Some(now),
            now,
            backoff
        ));
        // …pero pasado el backoff se vuelve a intentar (no es permanente).
        assert!(should_try_create_injector(
            false,
            false,
            Some(now - Duration::from_secs(6)),
            now,
            backoff
        ));
    }

    #[test]
    fn solo_se_olvida_el_inyector_de_la_generacion_que_fallo() {
        // El fallo es del inyector actual: se olvida.
        assert!(injector_generation_matches(Some(7), 7));
        // Otra tarea ya recreó uno nuevo (otra generación): no se lo pisa.
        assert!(!injector_generation_matches(Some(8), 7));
        // Ya no hay inyector: nada que olvidar.
        assert!(!injector_generation_matches(None, 7));
    }

    #[tokio::test]
    async fn la_decision_de_una_sesion_vieja_no_pisa_a_la_sesion_nueva() {
        let (state, _rx) = state_with_input(true, None).await;
        assert!(mark_input_authorizing(&state, "par", 1).await);
        // El diálogo lo lanzó otra sesión (id 999) que ya fue reemplazada por la
        // actual (id 1): su Some(false) no puede caer sobre la nueva.
        settle_input_grant(&mut *state.lock().await, "par", 999, Some(false));
        {
            let guard = state.lock().await;
            let s = &guard.channel.as_ref().unwrap().sessions["par"];
            assert_eq!(s.input_granted, None, "la sesión nueva sigue sin decidir");
            assert!(s.input_authorizing, "y su consulta en vuelo no se toca");
        }
        // La dueña legítima sí escribe.
        settle_input_grant(&mut *state.lock().await, "par", 1, Some(true));
        assert!(matches!(
            input_gate(&state, "par").await,
            InputGate::Granted
        ));
    }

    // ── Toggle de entrada por par (opción c: maestro + interruptor por par) ──

    #[test]
    fn la_tabla_del_gate_exige_pareo_global_concedido_y_par_no_revocado() {
        use crate::registry::PeerInputAccess::{Granted, Revoked, Unset};
        // Las tres condiciones juntas: pareado, global Some(true), par habilitado.
        assert!(matches!(
            decide_input_gate(true, Some(true), Granted),
            InputGate::Granted
        ));
        // Sin parear: nunca, aunque lo demás diga que sí.
        for global in [None, Some(false), Some(true)] {
            for peer in [Unset, Granted, Revoked] {
                assert!(
                    matches!(decide_input_gate(false, global, peer), InputGate::Denied),
                    "sin parear debe denegar (global={global:?}, peer={peer:?})"
                );
            }
        }
        // El cache global decide para un par no revocado.
        for peer in [Unset, Granted] {
            assert!(matches!(
                decide_input_gate(true, Some(false), peer),
                InputGate::Denied
            ));
            assert!(matches!(
                decide_input_gate(true, None, peer),
                InputGate::Undecided
            ));
        }
    }

    #[test]
    fn un_par_revocado_queda_bloqueado_aunque_el_global_siga_concedido() {
        use crate::registry::PeerInputAccess::Revoked;
        // `Revoked` pega: ni con el global concedido ni sin decidir (no re-pregunta).
        for global in [Some(true), Some(false), None] {
            assert!(
                matches!(decide_input_gate(true, global, Revoked), InputGate::Denied),
                "un par revocado no inyecta ni se re-consulta (global={global:?})"
            );
        }
    }

    #[test]
    fn un_par_nuevo_sin_resolver_no_inyecta_hasta_pasar_a_granted() {
        use crate::registry::PeerInputAccess::{Granted, Unset};
        // Default apagado: `Unset` sin decisión global no es `Granted`…
        assert_eq!(crate::registry::PeerInputAccess::default(), Unset);
        assert!(!matches!(
            decide_input_gate(true, None, Unset),
            InputGate::Granted
        ));
        // …y sólo la concesión explícita (global + par) abre la puerta.
        assert!(matches!(
            decide_input_gate(true, Some(true), Granted),
            InputGate::Granted
        ));
    }

    #[test]
    fn la_transicion_por_par_concede_solo_con_global_y_pareo_y_revoca_al_denegar() {
        use crate::permiso::InputPermission::{Allowed, Denied};
        use crate::registry::PeerInputAccess::{Granted, Revoked, Unset};
        // Concedido y par aún pareado → `Granted` junto con cache `Some(true)`.
        assert_eq!(
            resolve_input_authorization(Allowed, true, Unset),
            InputAuthorization {
                cache: Some(true),
                persist: Some(Granted),
            }
        );
        // Maestro denegado: `Revoked`, esté o no pareado (pega).
        assert_eq!(
            resolve_input_authorization(Denied, true, Unset),
            InputAuthorization {
                cache: Some(false),
                persist: Some(Revoked),
            }
        );
        assert_eq!(
            resolve_input_authorization(Denied, false, Unset),
            InputAuthorization {
                cache: Some(false),
                persist: Some(Revoked),
            }
        );
        // Concedido pero ya sin parear: no se persiste nada (falla cerrado).
        assert_eq!(
            resolve_input_authorization(Allowed, false, Unset),
            InputAuthorization {
                cache: Some(false),
                persist: None,
            }
        );
    }

    #[tokio::test]
    async fn persistir_el_acceso_por_par_lo_escribe_en_el_registro() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("par-persiste");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _rx) = state_with_session(true).await;
        state
            .lock()
            .await
            .registry
            .pin_peer("par", "Teléfono", "AA:BB", "t1");

        persist_peer_input_access(
            &mut *state.lock().await,
            "par",
            1,
            Some(crate::registry::PeerInputAccess::Granted),
        );
        assert_eq!(
            state.lock().await.registry.peer_input_access("par"),
            crate::registry::PeerInputAccess::Granted
        );
        // `None` no toca nada.
        persist_peer_input_access(&mut *state.lock().await, "par", 1, None);
        assert_eq!(
            state.lock().await.registry.peer_input_access("par"),
            crate::registry::PeerInputAccess::Granted
        );
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn una_sesion_vieja_no_pisa_el_acceso_por_par_de_la_de_reemplazo() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("par-vieja");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _rx) = state_with_session(true).await;
        state
            .lock()
            .await
            .registry
            .pin_peer("par", "Teléfono", "AA:BB", "t1");

        // La sesión actual es la 1; la 999 ya fue reemplazada.
        persist_peer_input_access(
            &mut *state.lock().await,
            "par",
            999,
            Some(crate::registry::PeerInputAccess::Revoked),
        );
        assert_eq!(
            state.lock().await.registry.peer_input_access("par"),
            crate::registry::PeerInputAccess::Unset,
            "la decisión de una sesión vieja no se asienta"
        );
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn persistir_el_acceso_por_par_informa_si_hubo_cambio_efectivo() {
        use crate::registry::PeerInputAccess::{Granted, Revoked, Unset};
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("par-bool");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _rx) = state_with_session(true).await;
        state
            .lock()
            .await
            .registry
            .pin_peer("par", "Teléfono", "AA:BB", "t1");

        // (valor previo, nuevo, hubo cambio): sólo las transiciones reales emiten.
        let tabla = [
            (Unset, Granted, true),
            (Granted, Granted, false),
            (Granted, Revoked, true),
            (Revoked, Revoked, false),
            (Revoked, Granted, true),
        ];
        for (previo, nuevo, esperado) in tabla {
            state
                .lock()
                .await
                .registry
                .set_peer_input_access("par", previo);
            let cambio = persist_peer_input_access(&mut *state.lock().await, "par", 1, Some(nuevo));
            assert_eq!(cambio, esperado, "{previo:?} -> {nuevo:?}");
            assert_eq!(state.lock().await.registry.peer_input_access("par"), nuevo);
        }
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn persistir_el_acceso_por_par_no_informa_cambio_si_no_lo_hubo() {
        use crate::registry::PeerInputAccess::{Granted, Unset};
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("par-bool-no");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _rx) = state_with_session(true).await;
        state
            .lock()
            .await
            .registry
            .pin_peer("par", "Teléfono", "AA:BB", "t1");

        // `None`: no hay nada que persistir.
        assert!(!persist_peer_input_access(
            &mut *state.lock().await,
            "par",
            1,
            None
        ));
        // Sesión vieja (no es dueña de la ranura): no asienta ni informa cambio.
        assert!(!persist_peer_input_access(
            &mut *state.lock().await,
            "par",
            999,
            Some(Granted)
        ));
        // Par no pareado (sin entrada): no hay a quién asentarle nada.
        assert!(!persist_peer_input_access(
            &mut *state.lock().await,
            "fantasma",
            1,
            Some(Granted)
        ));
        assert_eq!(state.lock().await.registry.peer_input_access("par"), Unset);
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn el_gate_vivo_bloquea_a_un_par_revocado_con_el_global_concedido() {
        let (state, _rx) = state_with_input(true, Some(true)).await;
        state
            .lock()
            .await
            .registry
            .pin_peer("par", "Teléfono", "AA:BB", "t1");
        // Sin revocar el par (Unset) y global concedido: pasa.
        assert!(matches!(
            input_gate(&state, "par").await,
            InputGate::Granted
        ));
        state
            .lock()
            .await
            .registry
            .set_peer_input_access("par", crate::registry::PeerInputAccess::Revoked);
        assert!(matches!(input_gate(&state, "par").await, InputGate::Denied));
    }

    /// Un estado con dos pares pareados y una sesión viva para cada uno, más un
    /// inyector falso cuya bandera de suelta devuelve. `XDG_CONFIG_HOME` debe estar
    /// redirigido (con `ENV_LOCK`) antes de llamar a `revoke_input`/`enable_input`.
    async fn state_con_dos_pares(
        cache: Option<bool>,
    ) -> (Arc<Mutex<State>>, Arc<std::sync::atomic::AtomicBool>) {
        // Arrange compartido del gate de entrada: la compuerta de salud fail-closed
        // ([`MASTER_WATCH_HEALTHY`]) arranca ciega y sólo la sana el watch, que no corre en
        // estas pruebas. Se la pone sana acá, en el arrange común, para que la admisión y
        // la autorización se prueben como con el servicio arriba, sin tocar cada prueba una
        // por una. La única prueba que la vuelve a bajar (`watch_master_input_once`, que
        // toma `ENV_LOCK`) está serializada contra las que dependen de que esté sana.
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);
        // Higiene entre pruebas: `RECHECK_IN_FLIGHT` también es un global del proceso. Si una
        // prueba aborta su `watcher` entre el `store(true)` y el `store(false)` de la
        // reconciliación, el flag queda colgado y la admisión de las pruebas siguientes
        // recibe `Done` en vez del `InjectorDied` esperado. Se baja acá, junto con la salud.
        RECHECK_IN_FLIGHT.store(false, Ordering::SeqCst);
        let state = state_with_identity(real_identity());
        let (injector, release) = crate::input_inject::InputInjector::for_test(1);
        {
            let mut guard = state.lock().await;
            for id in ["a", "b"] {
                guard.registry.pin_peer(
                    id,
                    "Teléfono",
                    &format!("FP:{id}"),
                    "2026-01-01T00:00:00Z",
                );
            }
            let ch = guard.channel.as_mut().unwrap();
            for id in ["a", "b"] {
                let (mut s, _rx) = session(true, 1);
                s.input_granted = cache;
                ch.sessions.insert(id.into(), s);
            }
            ch.input_injector = Some(injector);
        }
        (state, release)
    }

    async fn cache_de(state: &Arc<Mutex<State>>, id: &str) -> Option<bool> {
        let guard = state.lock().await;
        guard.channel.as_ref().unwrap().sessions[id].input_granted
    }

    #[tokio::test]
    async fn revocar_el_input_de_un_par_lo_persiste_corta_el_cache_y_suelta_los_botones() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("revoke-input");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, release) = state_con_dos_pares(Some(true)).await;

        assert_eq!(revoke_input(&state, "a").await, Ok(true));

        let guard = state.lock().await;
        assert_eq!(
            guard.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Revoked
        );
        drop(guard);
        assert_eq!(
            cache_de(&state, "a").await,
            Some(false),
            "se corta el cache"
        );
        assert!(
            release.load(std::sync::atomic::Ordering::SeqCst),
            "se pidió soltar los botones"
        );
        // Persistido: un registro nuevo leído del disco ve la revocación.
        let reloaded = crate::registry::Registry::load();
        assert_eq!(
            reloaded.peer_input_access("a"),
            crate::registry::PeerInputAccess::Revoked
        );
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn revocar_el_input_de_un_par_no_toca_a_otro() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("revoke-aislado");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        assert_eq!(revoke_input(&state, "a").await, Ok(true));

        assert_eq!(
            state.lock().await.registry.peer_input_access("b"),
            crate::registry::PeerInputAccess::Unset
        );
        assert_eq!(cache_de(&state, "b").await, Some(true));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn revocar_el_input_de_un_par_desconocido_devuelve_false_sin_soltar_nada() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("revoke-desconocido");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, release) = state_con_dos_pares(Some(true)).await;

        assert_eq!(revoke_input(&state, "fantasma").await, Ok(false));

        assert!(!release.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(cache_de(&state, "a").await, Some(true));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn habilitar_el_input_persiste_granted_y_obliga_a_reconsultar_el_permiso_maestro() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("enable-input");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _release) = state_con_dos_pares(Some(false)).await;
        {
            let mut guard = state.lock().await;
            guard
                .registry
                .set_peer_input_access("a", crate::registry::PeerInputAccess::Revoked);
            guard
                .channel
                .as_mut()
                .unwrap()
                .sessions
                .get_mut("a")
                .unwrap()
                .input_authorizing = true;
        }

        assert_eq!(enable_input(&state, "a").await, Ok(true));

        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Granted
        );
        assert_eq!(
            cache_de(&state, "a").await,
            None,
            "habilitar un par no saltea el permiso maestro: el cache vuelve a None"
        );
        assert!(!state.lock().await.channel.as_ref().unwrap().sessions["a"].input_authorizing);
        assert_eq!(cache_de(&state, "b").await, Some(false), "otro par intacto");
        let reloaded = crate::registry::Registry::load();
        assert_eq!(
            reloaded.peer_input_access("a"),
            crate::registry::PeerInputAccess::Granted
        );
        assert_eq!(enable_input(&state, "fantasma").await, Ok(false));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn si_no_se_puede_guardar_el_acceso_se_restaura_el_estado_anterior_y_se_propaga_el_error()
    {
        let _env = ENV_LOCK.lock().await;
        // `XDG_CONFIG_HOME` apunta a un archivo: crear el directorio del registro
        // falla, y `save` devuelve error.
        let dir = scratch_dir("save-falla");
        let ocupado = dir.join("es-un-archivo");
        std::fs::write(&ocupado, b"x").unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &ocupado);
        let (state, release) = state_con_dos_pares(Some(true)).await;
        state
            .lock()
            .await
            .registry
            .set_peer_input_access("a", crate::registry::PeerInputAccess::Granted);

        let revoked = revoke_input(&state, "a").await;
        assert!(
            revoked.is_err(),
            "el fallo de guardado se propaga: {revoked:?}"
        );
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Granted,
            "se restaura el estado previo en memoria"
        );
        assert_eq!(
            cache_de(&state, "a").await,
            Some(true),
            "el cache no se corta"
        );
        assert!(
            !release.load(std::sync::atomic::Ordering::SeqCst),
            "sin cambio durable no se suelta nada"
        );

        let enabled = enable_input(&state, "b").await;
        assert!(enabled.is_err());
        assert_eq!(
            state.lock().await.registry.peer_input_access("b"),
            crate::registry::PeerInputAccess::Unset
        );
        assert_eq!(cache_de(&state, "b").await, Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn la_tabla_de_autorizacion_respeta_el_orden_de_precedencia() {
        use crate::permiso::InputPermission::{Allowed, Denied, Unavailable};
        use crate::registry::PeerInputAccess::{Granted, Revoked, Unset};
        let auth = |cache, persist| InputAuthorization { cache, persist };
        // 1. Un par ya `Revoked` gana sobre todo: no se resucita ni se pisa.
        for master in [Allowed, Denied, Unavailable] {
            for paired in [true, false] {
                assert_eq!(
                    resolve_input_authorization(master, paired, Revoked),
                    auth(Some(false), None),
                    "revocado gana: {master:?} pareado={paired}"
                );
            }
        }
        // 2. Maestro denegado: `Revoked` persistido, esté o no pareado.
        for current in [Unset, Granted] {
            assert_eq!(
                resolve_input_authorization(Denied, true, current),
                auth(Some(false), Some(Revoked))
            );
            assert_eq!(
                resolve_input_authorization(Denied, false, current),
                auth(Some(false), Some(Revoked))
            );
        }
        // 3. Par ya no pareado: falla cerrado sin persistir (concedido o no disponible).
        for master in [Allowed, Unavailable] {
            assert_eq!(
                resolve_input_authorization(master, false, Unset),
                auth(Some(false), None)
            );
        }
        // 4. Concedido y pareado: `Granted` junto con cache `Some(true)`.
        for current in [Unset, Granted] {
            assert_eq!(
                resolve_input_authorization(Allowed, true, current),
                auth(Some(true), Some(Granted))
            );
        }
        // 5. No disponible y pareado: no decide ni persiste (se reconsulta).
        for current in [Unset, Granted] {
            assert_eq!(
                resolve_input_authorization(Unavailable, true, current),
                auth(None, None)
            );
            // `Unknown` (defensivo en este camino) se comporta igual.
            assert_eq!(
                resolve_input_authorization(
                    crate::permiso::InputPermission::Unknown,
                    true,
                    current
                ),
                auth(None, None)
            );
        }
    }

    #[tokio::test]
    async fn una_revocacion_durante_el_dialogo_gana_aunque_el_maestro_conceda_despues() {
        use crate::registry::PeerInputAccess::{Granted, Revoked};
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("carrera-revoke");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        // Par `Granted`, cache sin decidir: la consulta al maestro está en vuelo.
        let (state, _release) = state_con_dos_pares(None).await;
        state
            .lock()
            .await
            .registry
            .set_peer_input_access("a", Granted);

        // Mientras el diálogo está abierto, la persona revoca el par.
        assert_eq!(revoke_input(&state, "a").await, Ok(true));
        assert_eq!(cache_de(&state, "a").await, Some(false));

        // Recién ahora el maestro responde que sí.
        let verdict = commit_input_authorization(
            &state,
            "a",
            1,
            crate::permiso::InputPermission::Allowed,
            MASTER_INPUT_EPOCH.load(Ordering::SeqCst),
        )
        .await;

        assert_eq!(
            verdict,
            Some(false),
            "la revocación gana sobre la concesión"
        );
        assert_eq!(state.lock().await.registry.peer_input_access("a"), Revoked);
        assert_eq!(cache_de(&state, "a").await, Some(false));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn con_el_maestro_no_disponible_el_par_no_queda_revocado_y_se_reconsulta() {
        use crate::registry::PeerInputAccess::Unset;
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("maestro-no-disponible");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _release) = state_con_dos_pares(None).await;

        let verdict = commit_input_authorization(
            &state,
            "a",
            1,
            crate::permiso::InputPermission::Unavailable,
            MASTER_INPUT_EPOCH.load(Ordering::SeqCst),
        )
        .await;

        assert_eq!(verdict, None, "no se decide: el inyector no se toca");
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            Unset,
            "un fallo transitorio no revoca al par para siempre"
        );
        assert_eq!(cache_de(&state, "a").await, None, "se reconsultará");
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn si_desparear_no_se_puede_guardar_el_par_vuelve_completo_y_sigue_revocado() {
        use crate::registry::PeerInputAccess::Revoked;
        let _env = ENV_LOCK.lock().await;
        let dir = scratch_dir("unpair-save-falla");
        let ocupado = dir.join("es-un-archivo");
        std::fs::write(&ocupado, b"x").unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &ocupado);
        let (state, _rx) = state_with_session(true).await;
        {
            let mut guard = state.lock().await;
            guard
                .registry
                .pin_peer("par", "Teléfono", "AA:BB", "2026-01-01T00:00:00Z");
            guard.registry.set_peer_input_access("par", Revoked);
        }

        let res = unpair_peer_core(&state, "par").await;

        assert!(res.is_err(), "el fallo de guardado se propaga: {res:?}");
        let guard = state.lock().await;
        let peer = guard
            .registry
            .paired_peer("par")
            .expect("el par se restauró");
        assert_eq!(peer.input_access, Revoked, "no vuelve a `Unset`");
        assert_eq!(peer.first_seen, "2026-01-01T00:00:00Z");
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Segunda pantalla ─────────────────────────────────────────────────────

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    #[tokio::test]
    async fn los_marcos_del_helper_se_reenvian_enteros_y_en_orden() {
        let mut input = framed(&[0xFF, 0xD8, 1, 2, 0xFF, 0xD9]);
        input.extend(framed(&[0xFF, 0xD8, 9, 0xFF, 0xD9]));
        let mut reader = &input[..];
        let mut out: Vec<u8> = Vec::new();

        forward_screencast_frames(&mut reader, &mut out)
            .await
            .expect("EOF en el borde de un marco es el fin normal");

        assert_eq!(out, input, "prefijo y cuerpo pasan tal cual");
    }

    #[tokio::test]
    async fn un_flujo_vacio_termina_sin_error() {
        let mut reader: &[u8] = &[];
        let mut out: Vec<u8> = Vec::new();
        assert!(forward_screencast_frames(&mut reader, &mut out)
            .await
            .is_ok());
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn un_marco_de_largo_cero_o_sobre_el_tope_corta_el_flujo() {
        for len in [0u32, MAX_SCREENCAST_FRAME as u32 + 1] {
            let input = len.to_be_bytes();
            let mut reader = &input[..];
            let mut out: Vec<u8> = Vec::new();
            let err = forward_screencast_frames(&mut reader, &mut out)
                .await
                .unwrap_err();
            assert!(err.contains("marco de"), "{err}");
            assert!(out.is_empty(), "no se reenvía nada de un marco inválido");
        }
    }

    #[tokio::test]
    async fn un_marco_cortado_a_la_mitad_es_error_y_no_se_reenvia() {
        // Anuncia 10 bytes y trae 3.
        let mut input = 10u32.to_be_bytes().to_vec();
        input.extend_from_slice(&[1, 2, 3]);
        let mut reader = &input[..];
        let mut out: Vec<u8> = Vec::new();
        let err = forward_screencast_frames(&mut reader, &mut out)
            .await
            .unwrap_err();
        assert!(err.contains("en medio de un marco"), "{err}");
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn si_el_telefono_cierra_el_flujo_el_reenvio_termina_con_error() {
        let input = framed(&[0xFF, 0xD8, 0xFF, 0xD9]);
        let mut reader = &input[..];
        // El otro extremo ya se cerró: la escritura falla.
        let (mut writer, peer) = tokio::io::duplex(8);
        drop(peer);
        let err = forward_screencast_frames(&mut reader, &mut writer)
            .await
            .unwrap_err();
        assert!(err.contains("se desconectó"), "{err}");
    }

    #[tokio::test]
    async fn solo_hay_un_arranque_de_segunda_pantalla_a_la_vez() {
        let state = state_with_pairing(PairingState::Idle, 1);

        let first = second_screen_permit(&state).await;
        assert!(first.is_some());
        assert!(
            second_screen_permit(&state).await.is_none(),
            "el segundo pedido se descarta, no se encola"
        );

        drop(first);
        assert!(
            second_screen_permit(&state).await.is_some(),
            "al terminar el primero se libera el lugar"
        );
    }

    #[tokio::test]
    async fn sin_canal_no_hay_permiso_de_segunda_pantalla() {
        let state = state_with_pairing(PairingState::Idle, 1);
        state.lock().await.channel = None;
        assert!(second_screen_permit(&state).await.is_none());
    }

    #[test]
    fn la_geometria_de_segunda_pantalla_acepta_los_bordes_validos() {
        for (w, h, r, d) in [
            (1, 1, 1_000, 1),
            // Los lados en su tope con el área justo en su tope (8192×4608 = 16384×2304).
            (8_192, 4_608, 360_000, 1),
            (16_384, 2_304, 1_000, 1),
            (2_304, 16_384, 1_000, 1),
            (16_384, 1, 1_000, 1),
            (2400, 1080, 60_000, 420),
        ] {
            assert!(
                validate_screencast_geometry(w, h, r, d).is_ok(),
                "debía aceptar {w}x{h} @ {r} mHz, densidad {d}"
            );
        }
    }

    #[test]
    fn la_geometria_de_segunda_pantalla_rechaza_lo_que_esta_fuera_de_rango() {
        for (w, h, r, d) in [
            (0, 1080, 60_000, 420),
            (2400, 0, 60_000, 420),
            (16_385, 1080, 60_000, 420),
            (2400, 16_385, 60_000, 420),
            (2400, 1080, 999, 420),
            (2400, 1080, 0, 420),
            (2400, 1080, 360_001, 420),
            (2400, 1080, 60_000, 0),
            (u32::MAX, u32::MAX, u32::MAX, u32::MAX),
        ] {
            assert!(
                validate_screencast_geometry(w, h, r, d).is_err(),
                "debía rechazar {w}x{h} @ {r} mHz, densidad {d}"
            );
        }
    }

    // ── Segunda pantalla: desapareo remoto y arranque ────────────────────────

    /// Un `zbus::Connection` par-a-par sobre un par de sockets, sin bus ni D-Bus de
    /// sesión: alcanza para que las funciones que emiten señales corran de verdad.
    /// Devuelve también el otro extremo, que tiene que seguir vivo.
    async fn test_connection() -> (zbus::Connection, zbus::Connection) {
        let (a, b) = tokio::net::UnixStream::pair().unwrap();
        let guid = zbus::Guid::generate();
        let server = zbus::connection::Builder::unix_stream(a)
            .server(guid)
            .unwrap()
            .p2p()
            .build();
        let client = zbus::connection::Builder::unix_stream(b).p2p().build();
        let (server, client) = tokio::join!(server, client);
        (server.unwrap(), client.unwrap())
    }

    /// Estado con una sesión pareada `par` (con su `session_id`) y el receptor de lo
    /// que se le encola, para ver si se le pidió cerrar.
    fn state_with_paired_session(
        session_id: u64,
    ) -> (Arc<Mutex<State>>, mpsc::UnboundedReceiver<Outbound>) {
        let (s, rx) = session(true, session_id);
        let rt = runtime(vec![("par", s)]);
        let state = Arc::new(Mutex::new(State {
            devices: HashMap::new(),
            apps: HashMap::new(),
            icon_gen: HashMap::new(),
            cameras: HashMap::new(),
            windows: Default::default(),
            webcam: Default::default(),
            second_screen: Default::default(),
            registry: Default::default(),
            channel: Some(rt),
        }));
        (state, rx)
    }

    fn peer_info() -> PeerInfo {
        PeerInfo {
            device_id: "par".into(),
            name: "Pixel 8".into(),
            kind: DeviceKind::Phone,
            protocol_version: PROTOCOL_VERSION,
            fingerprint: String::new(),
            // Un teléfono que ejercita el KVM anuncia la capacidad `Input`: así las
            // pruebas del gate de permiso llegan al gate, no las corta antes la
            // negociación de capacidad.
            capabilities: BTreeSet::from([Capability::Input]),
        }
    }

    fn fake_helper_script(dir: &tempfile::TempDir, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join("helper.sh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    /// Arranca en el puente una pantalla de `par` para `session_id`. La salida se
    /// llama distinto de cualquier `HEADLESS-N` real: el corte intenta destruirla.
    fn start_bridge(state: &mut State, session_id: u64) {
        state
            .second_screen
            .start(screencast::StartParams {
                device_id: "par".into(),
                session_id,
                id: "s1".into(),
                output: "PRUEBA-NO-EXISTE".into(),
                width: 100,
                height: 100,
                refresh_mhz: 60_000,
                density: 1,
            })
            .expect("arranca");
    }

    async fn drain_has_shutdown(rx: &mut mpsc::UnboundedReceiver<Outbound>) -> bool {
        let mut found = false;
        while let Ok(msg) = rx.try_recv() {
            found |= matches!(msg, Outbound::Shutdown);
        }
        found
    }

    #[tokio::test]
    async fn el_desapareo_remoto_corta_el_flujo_aborta_al_lector_y_cierra_la_sesion() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        let (state, mut rx) = state_with_paired_session(7);
        // El «lector» del flujo: una tarea que avisa al abortarse.
        let (tx, aborted) = tokio::sync::oneshot::channel::<()>();
        {
            let mut guard = state.lock().await;
            start_bridge(&mut guard, 7);
            let handle = tokio::spawn(async move {
                let _tx = tx;
                std::future::pending::<()>().await;
            });
            // Es el flujo activo («s1»): la tarea queda guardada, así que `attach`
            // devuelve `None` y no hay huérfana que abortar.
            let orphan = guard.second_screen.attach_serve_task("s1", handle);
            assert!(orphan.is_none());
        }
        let mut writer: Vec<u8> = Vec::new();

        let keep = handle_message(
            Message::Unpair,
            "par",
            7,
            &peer_info(),
            "yo",
            "otro",
            &mut writer,
            &state,
            &connection,
        )
        .await;

        assert!(keep);
        assert!(
            !state.lock().await.second_screen.is_active(),
            "el par ya no es de confianza: no se le sigue transmitiendo"
        );
        assert!(
            matches!(
                tokio::time::timeout(std::time::Duration::from_millis(500), aborted).await,
                Ok(Err(_))
            ),
            "el lector del flujo debía abortarse"
        );
        assert!(
            drain_has_shutdown(&mut rx).await,
            "se debía encolar el cierre de la sesión"
        );
        assert!(!state.lock().await.channel.as_ref().unwrap().sessions["par"].paired);
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn el_desapareo_de_una_sesion_vieja_no_corta_la_pantalla_de_la_de_reemplazo() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        // La sesión viva es la 8 (reemplazó a la 7) y la pantalla es suya.
        let (state, _rx) = state_with_paired_session(8);
        start_bridge(&mut *state.lock().await, 8);
        let mut writer: Vec<u8> = Vec::new();

        // Llega el `Unpair` de la lectora VIEJA, la de la sesión 7.
        handle_message(
            Message::Unpair,
            "par",
            7,
            &peer_info(),
            "yo",
            "otro",
            &mut writer,
            &state,
            &connection,
        )
        .await;

        assert!(
            state.lock().await.second_screen.is_active(),
            "la pantalla de la sesión de reemplazo sigue"
        );
        state.lock().await.second_screen.stop().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn un_desapareo_tardio_no_cierra_la_sesion_de_reemplazo() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        // La sesión viva del `device_id` es la 8 (reemplazó a la 7, que ya cerró)...
        let (state, mut rx) = state_with_paired_session(8);
        // ...pero la pantalla que quedó colgada es la de la sesión 7, con su lector.
        let (tx, aborted) = tokio::sync::oneshot::channel::<()>();
        {
            let mut guard = state.lock().await;
            start_bridge(&mut guard, 7);
            let handle = tokio::spawn(async move {
                let _tx = tx;
                std::future::pending::<()>().await;
            });
            assert!(guard
                .second_screen
                .attach_serve_task("s1", handle)
                .is_none());
        }
        let mut writer: Vec<u8> = Vec::new();

        // Llega, tarde, el `Unpair` de la lectora vieja (sesión 7).
        let keep = handle_message(
            Message::Unpair,
            "par",
            7,
            &peer_info(),
            "yo",
            "otro",
            &mut writer,
            &state,
            &connection,
        )
        .await;

        assert!(keep);
        // La sesión de reemplazo no se toca: sigue pareada y sin cierre encolado.
        assert!(
            state.lock().await.channel.as_ref().unwrap().sessions["par"].paired,
            "el desapareo tardío no debe desparear a la sesión de reemplazo"
        );
        assert!(
            !drain_has_shutdown(&mut rx).await,
            "no se le debe encolar el cierre a la sesión de reemplazo"
        );
        // Lo que sí se corta es el flujo de la sesión vieja que mandó el `Unpair`.
        assert!(
            !state.lock().await.second_screen.is_active(),
            "el flujo de la sesión vieja debía cortarse"
        );
        assert!(
            matches!(
                tokio::time::timeout(std::time::Duration::from_millis(500), aborted).await,
                Ok(Err(_))
            ),
            "el lector del flujo de la sesión vieja debía abortarse"
        );
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    /// Llama a la oferta con un helper falso y devuelve su resultado junto con el receptor
    /// de la sesión, para comprobar que no se encoló nada.
    async fn offer_with_fake_helper(
        state: &Arc<Mutex<State>>,
        connection: &zbus::Connection,
        id: &str,
    ) -> Result<(), String> {
        let mut helper = tokio::process::Command::new("sleep")
            .arg("30")
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("lanza sleep");
        let stdout = helper.stdout.take().unwrap();
        let result = offer_and_serve_screencast(
            state,
            connection,
            "par",
            7,
            id,
            String::new(),
            None,
            stdout,
        )
        .await;
        let _ = helper.kill().await;
        result
    }

    #[tokio::test]
    async fn sin_flujo_activo_la_oferta_falla_sin_ofertar_ni_spawnear() {
        let (_server, connection) = test_connection().await;
        let (state, mut rx) = state_with_paired_session(7);
        state.lock().await.channel.as_mut().unwrap().identity = Arc::new(real_identity());
        // Sin `running`: un corte se lo llevó entre `start()` y la oferta.
        assert!(!state.lock().await.second_screen.is_active());

        let err = offer_with_fake_helper(&state, &connection, "s1")
            .await
            .expect_err("sin flujo activo no hay oferta");

        assert!(err.contains("se cortó"), "error inesperado: {err}");
        assert!(
            rx.try_recv().is_err(),
            "no se debe encolar ningún mensaje al par"
        );
    }

    // Determinista, sin timing: el flujo activo del puente ya no es el de este `id`
    // (un `stop` seguido de otro `start`, o un `stop` a secas) al entrar a la oferta.
    // Sin el chequeo de `active_id` la oferta salía igual y se spawneaba la tarea que
    // sirve; con él, falla antes de encolar nada.
    #[tokio::test]
    async fn si_el_flujo_activo_ya_no_es_el_de_este_id_la_oferta_falla_sin_encolar_nada() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        // Helper falso: `start()` no debe depender del binario real de captura.
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        let (state, mut rx) = state_with_paired_session(7);
        state.lock().await.channel.as_mut().unwrap().identity = Arc::new(real_identity());
        // El flujo activo es otro (`s1`); la oferta es del que se cortó (`viejo`).
        start_bridge(&mut *state.lock().await, 7);

        let err = offer_with_fake_helper(&state, &connection, "viejo")
            .await
            .expect_err("el flujo de otro id no se ofrece");

        assert!(err.contains("se cortó"), "error inesperado: {err}");
        assert!(
            rx.try_recv().is_err(),
            "no se debe encolar ninguna oferta para un flujo que ya no es el activo"
        );
        assert_eq!(
            state.lock().await.second_screen.active_id(),
            Some("s1"),
            "el flujo activo ajeno no se toca"
        );
        state.lock().await.second_screen.stop().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    /// Espera a que el puerto del flujo (el de la oferta) se pueda volver a abrir: señal
    /// de que la tarea que lo servía se abortó y soltó su listener. Cede el turno al
    /// ejecutor en vez de dormir.
    async fn port_gets_released(port: u16) -> bool {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if TcpListener::bind(("0.0.0.0", port)).await.is_ok() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    }

    fn offered_port(rx: &mut mpsc::UnboundedReceiver<Outbound>) -> u16 {
        loop {
            if let Outbound::Send(Message::ScreencastOffer { payload_port, .. }) =
                rx.try_recv().expect("se encola la oferta")
            {
                break payload_port;
            }
        }
    }

    // Invariante de la oferta con el flujo activo: tras `offer_and_serve_screencast` la
    // tarea que sirve queda guardada en el puente (spawn y attach bajo el mismo candado),
    // así que un corte posterior la aborta por `stop` y suelta el puerto. Si no
    // estuviera guardada, quedaría colgada en `accept()` reteniendo el puerto.
    //
    // No hay rojo determinista sin el arreglo: la ventana spawn→attach sólo se ve por
    // timing, y el chequeo defensivo posterior abortaba la tarea huérfana, de modo que el
    // efecto observable final era el mismo. Esta prueba fija el invariante observable.
    #[tokio::test]
    async fn tras_ofrecer_la_pantalla_la_tarea_que_sirve_queda_guardada_y_el_corte_la_aborta() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        let (state, mut rx) = state_with_paired_session(7);
        state.lock().await.channel.as_mut().unwrap().identity = Arc::new(real_identity());
        start_bridge(&mut *state.lock().await, 7);
        let mut helper = tokio::process::Command::new("sleep")
            .arg("30")
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("lanza sleep");
        let stdout = helper.stdout.take().unwrap();

        offer_and_serve_screencast(
            &state,
            &connection,
            "par",
            7,
            "s1",
            String::new(),
            None,
            stdout,
        )
        .await
        .expect("la oferta sale");
        let port = offered_port(&mut rx);
        assert!(
            TcpListener::bind(("0.0.0.0", port)).await.is_err(),
            "mientras el flujo está activo la tarea sigue sirviendo en el puerto"
        );

        state.lock().await.second_screen.stop().await;

        assert!(
            port_gets_released(port).await,
            "el corte debía abortar la tarea guardada y soltar el puerto {port}"
        );
        let _ = helper.kill().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[test]
    fn el_request_id_vacio_o_sobre_largo_no_se_correlaciona() {
        assert_eq!(correlatable_request_id(String::new()), None);
        let uuid = "123e4567-e89b-12d3-a456-426614174000".to_string();
        assert_eq!(correlatable_request_id(uuid.clone()), Some(uuid));
        let at_limit = "a".repeat(SCREENCAST_MAX_REQUEST_ID_LEN);
        assert_eq!(correlatable_request_id(at_limit.clone()), Some(at_limit));
        let too_long = "a".repeat(SCREENCAST_MAX_REQUEST_ID_LEN + 1);
        assert_eq!(correlatable_request_id(too_long), None);
    }

    fn offered_request_id(rx: &mut mpsc::UnboundedReceiver<Outbound>) -> Option<String> {
        loop {
            if let Outbound::Send(Message::ScreencastOffer { request_id, .. }) =
                rx.try_recv().expect("se encola la oferta")
            {
                break request_id;
            }
        }
    }

    // Ofrece la pantalla con el `request_id` dado y devuelve el que salió en la oferta.
    async fn offer_with_request_id(request_id: Option<String>) -> Option<String> {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        let (state, mut rx) = state_with_paired_session(7);
        state.lock().await.channel.as_mut().unwrap().identity = Arc::new(real_identity());
        start_bridge(&mut *state.lock().await, 7);
        let mut helper = tokio::process::Command::new("sleep")
            .arg("30")
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("lanza sleep");
        let stdout = helper.stdout.take().unwrap();

        offer_and_serve_screencast(
            &state,
            &connection,
            "par",
            7,
            "s1",
            String::new(),
            request_id,
            stdout,
        )
        .await
        .expect("la oferta sale");
        let offered = offered_request_id(&mut rx);

        state.lock().await.second_screen.stop().await;
        let _ = helper.kill().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
        offered
    }

    #[tokio::test]
    async fn la_oferta_de_segunda_pantalla_echa_el_request_id_del_pedido() {
        assert_eq!(
            offer_with_request_id(Some("req-xyz".into())).await,
            Some("req-xyz".to_string())
        );
    }

    #[tokio::test]
    async fn la_oferta_de_segunda_pantalla_sin_pedido_del_telefono_no_lleva_request_id() {
        assert_eq!(offer_with_request_id(None).await, None);
    }

    // Un `stop` justo antes de la oferta: el flujo se cortó tras `start()`. La oferta
    // debe fallar sin encolar nada y sin dejar tarea que sirva.
    #[tokio::test]
    async fn un_corte_antes_de_la_oferta_la_hace_fallar_sin_ofertar() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        let (state, mut rx) = state_with_paired_session(7);
        state.lock().await.channel.as_mut().unwrap().identity = Arc::new(real_identity());
        start_bridge(&mut *state.lock().await, 7);
        assert!(state.lock().await.second_screen.stop().await.is_some());

        let err = offer_with_fake_helper(&state, &connection, "s1")
            .await
            .expect_err("tras el corte no hay oferta");

        assert!(err.contains("se cortó"), "error inesperado: {err}");
        assert!(
            rx.try_recv().is_err(),
            "no se debe encolar ningún mensaje al par"
        );
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn un_arranque_con_el_flujo_ausente_devuelve_error() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        let (state, _rx) = state_with_paired_session(7);

        // Sin flujo: el recolector o un corte concurrente ya se lo llevó (y limpió).
        let sin_flujo = confirm_screencast_started(&state, &connection, "s1").await;
        assert!(sin_flujo
            .expect_err("un flujo ausente no es un arranque exitoso")
            .contains("se cortó mientras arrancaba"));

        // Hay un flujo, pero es de otro `id`: tampoco es el que se confirma.
        start_bridge(&mut *state.lock().await, 7);
        let otro_id = confirm_screencast_started(&state, &connection, "otro").await;
        assert!(
            otro_id.is_err(),
            "un flujo de otro id no confirma el arranque"
        );
        assert_eq!(
            state.lock().await.second_screen.active_id(),
            Some("s1"),
            "no se repite el teardown: el flujo ajeno no se toca"
        );

        // El flujo propio vivo sí confirma.
        assert!(confirm_screencast_started(&state, &connection, "s1")
            .await
            .is_ok());
        state.lock().await.second_screen.stop().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn arrancar_con_una_pantalla_activa_se_rechaza_antes_de_crear_la_salida() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (_server, connection) = test_connection().await;
        let (state, _rx) = state_with_paired_session(7);
        start_bridge(&mut *state.lock().await, 7);

        let err = start_second_screen_stream(
            &state,
            &connection,
            "par",
            7,
            800,
            600,
            60_000,
            1,
            String::new(),
            None,
        )
        .await
        .unwrap_err();

        // Con el chequeo, el rechazo es por «ya hay una»; sin él seguiría a crear la
        // salida headless por el socket de Wayfire y el error sería otro.
        assert!(err.contains("ya hay una segunda pantalla activa"), "{err}");
        assert_eq!(
            state.lock().await.second_screen.active_id(),
            Some("s1"),
            "la pantalla activa no se toca"
        );
        state.lock().await.second_screen.stop().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[test]
    fn el_area_de_segunda_pantalla_se_rechaza_aunque_cada_lado_este_en_rango() {
        // Cada lado pasa (1..=16384), pero el producto supera 8192×4608.
        for (w, h) in [
            (16_384, 16_385),
            (16_384, 16_384),
            (8_193, 4_609),
            (16_384, 2_305),
            (2_305, 16_384),
        ] {
            let side_ok = |s: u32| (1..=16_384).contains(&s);
            if side_ok(w) && side_ok(h) {
                let err = validate_screencast_geometry(w, h, 60_000, 420).unwrap_err();
                assert!(err.contains("área"), "{w}x{h}: {err}");
            }
        }
        // El borde exacto del área pasa y un píxel más no.
        assert!(validate_screencast_geometry(8_192, 4_608, 60_000, 420).is_ok());
        assert!(validate_screencast_geometry(8_192, 4_609, 60_000, 420).is_err());
    }

    #[test]
    fn los_bordes_de_lado_refresco_y_densidad_de_segunda_pantalla() {
        let ok = |w, h, r, d| validate_screencast_geometry(w, h, r, d).is_ok();
        // Lado: 1 y 16384 pasan; 0 y 16385 no.
        assert!(ok(1, 1, 60_000, 1));
        assert!(ok(16_384, 1, 60_000, 1));
        assert!(!ok(0, 1, 60_000, 1));
        assert!(!ok(16_385, 1, 60_000, 1));
        assert!(!ok(1, 0, 60_000, 1));
        assert!(!ok(1, 16_385, 60_000, 1));
        // Refresco: 1000 y 360000 pasan; 999 y 360001 no.
        assert!(ok(100, 100, 1_000, 1));
        assert!(ok(100, 100, 360_000, 1));
        assert!(!ok(100, 100, 999, 1));
        assert!(!ok(100, 100, 360_001, 1));
        // Densidad: 0 no; 1 sí.
        assert!(!ok(100, 100, 60_000, 0));
        assert!(ok(100, 100, 60_000, 1));
    }

    fn state_para_alta(pinned: Option<(&str, &str)>) -> State {
        let mut registry = crate::registry::Registry::default();
        if let Some((device_id, fingerprint)) = pinned {
            registry.pin_peer(device_id, "Pixel 8", fingerprint, "2026-01-01T00:00:00Z");
        }
        State {
            devices: HashMap::new(),
            apps: HashMap::new(),
            icon_gen: HashMap::new(),
            cameras: HashMap::new(),
            windows: Default::default(),
            webcam: Default::default(),
            second_screen: Default::default(),
            registry,
            channel: Some(runtime(vec![])),
        }
    }

    fn dar_de_alta(
        state: &mut State,
        device_id: &str,
        fingerprint: &str,
    ) -> (SessionRegistration, mpsc::UnboundedReceiver<Outbound>) {
        let (out_tx, rx) = mpsc::unbounded_channel();
        let result = register_peer_session(
            state,
            device_id,
            fingerprint,
            "Pixel 8",
            DeviceKind::Phone,
            std::net::Ipv4Addr::LOCALHOST.into(),
            7,
            out_tx,
        );
        (result, rx)
    }

    fn sesion_pareada(state: &State, device_id: &str) -> bool {
        state.channel.as_ref().unwrap().sessions[device_id].paired
    }

    #[test]
    fn el_par_con_la_huella_fijada_entra_pareado() {
        let mut state = state_para_alta(Some(("par", "AA:BB")));
        let (result, _rx) = dar_de_alta(&mut state, "par", "AA:BB");
        assert!(matches!(
            result,
            SessionRegistration::Admitted { paired: true }
        ));
        assert!(sesion_pareada(&state, "par"));
    }

    #[test]
    fn un_desapareo_antes_del_alta_no_deja_entrar_la_sesion_pareada() {
        // Modela #52: el desapareo se cuela entre la decisión de confianza y el alta.
        // Como el alta decide bajo el mismo candado, ve la huella ya desfijada.
        let mut state = state_para_alta(Some(("par", "AA:BB")));
        assert!(state.registry.unpin_peer("par"));
        let (result, _rx) = dar_de_alta(&mut state, "par", "AA:BB");
        assert!(matches!(
            result,
            SessionRegistration::Admitted { paired: false }
        ));
        assert!(
            !sesion_pareada(&state, "par"),
            "una sesión sin huella fijada no puede quedar de confianza"
        );
    }

    #[test]
    fn el_par_pareado_que_presenta_otra_huella_se_rechaza_sin_alta() {
        let mut state = state_para_alta(Some(("par", "AA:BB")));
        let (result, _rx) = dar_de_alta(&mut state, "par", "CC:DD");
        assert!(matches!(result, SessionRegistration::RejectedUntrusted));
        assert!(state.channel.as_ref().unwrap().sessions.is_empty());
    }

    #[test]
    fn sin_canal_no_se_da_de_alta_la_sesion() {
        let mut state = state_para_alta(Some(("par", "AA:BB")));
        state.channel = None;
        let (result, _rx) = dar_de_alta(&mut state, "par", "AA:BB");
        assert!(matches!(result, SessionRegistration::NoChannel));
    }

    #[test]
    fn una_reconexion_del_mismo_par_reemplaza_su_sesion() {
        let mut state = state_para_alta(Some(("par", "AA:BB")));
        let (vieja, mut rx_vieja) = session(true, 1);
        state
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .insert("par".into(), vieja);
        let (result, _rx) = dar_de_alta(&mut state, "par", "AA:BB");
        assert!(matches!(
            result,
            SessionRegistration::Admitted { paired: true }
        ));
        assert!(matches!(rx_vieja.try_recv(), Ok(Outbound::Shutdown)));
        let sessions = &state.channel.as_ref().unwrap().sessions;
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions["par"].session_id, 7);
    }

    #[test]
    fn con_el_cupo_lleno_de_sesiones_sin_parear_se_rechaza() {
        let mut state = state_para_alta(Some(("conocido", "AA:BB")));
        let mut rxs = Vec::new();
        for i in 0..(MAX_CONCURRENT_SESSIONS - TRUSTED_RESERVE) {
            let (s, rx) = session(false, 100 + i as u64);
            rxs.push(rx);
            state
                .channel
                .as_mut()
                .unwrap()
                .sessions
                .insert(format!("otro{i}"), s);
        }
        let (result, _rx) = dar_de_alta(&mut state, "nuevo", "EE:FF");
        assert!(matches!(result, SessionRegistration::RejectedFull));
        assert!(!state
            .channel
            .as_ref()
            .unwrap()
            .sessions
            .contains_key("nuevo"));

        // La reserva: un par con huella fijada sí entra con el cupo sin parear lleno.
        let (result, _rx2) = dar_de_alta(&mut state, "conocido", "AA:BB");
        assert!(matches!(
            result,
            SessionRegistration::Admitted { paired: true }
        ));
    }

    // ── Puerta de entrada del KVM: revocación en vivo, admisión atómica y suelta ──
    //
    // Pruebas del rework del gate (PR #55). Las que mueven `MASTER_INPUT_EPOCH` o el
    // bus de permisos toman `ENV_LOCK`: la época es global del proceso y el bus se
    // elige con una variable de entorno.

    fn boton_izquierdo(pressed: bool) -> InputEvent {
        InputEvent::PointerButton {
            button: vasak_connect_protocol::wire::PointerButton::Left,
            pressed,
        }
    }

    fn tiene_boton_apretado(state: &State, id: &str) -> bool {
        state.channel.as_ref().unwrap().sessions[id]
            .held_buttons
            .any_pressed()
    }

    fn apretar_boton_en(state: &mut State, id: &str) {
        state
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut(id)
            .unwrap()
            .held_buttons
            .apply(
                crate::input_inject::linux_button_code(
                    vasak_connect_protocol::wire::PointerButton::Left,
                ),
                true,
            );
    }

    fn se_pidio_soltar(release: &Arc<std::sync::atomic::AtomicBool>) -> bool {
        release.load(Ordering::SeqCst)
    }

    /// Un bus de D-Bus propio (un `dbus-daemon` con configuración mínima) con un
    /// servicio de permisos de mentira que contesta siempre `respuesta`, o —con
    /// `None`— una dirección que no existe, para el caso «servicio no disponible».
    /// Apunta `DBUS_SYSTEM_BUS_ADDRESS` ahí y lo restaura al soltarse: quien lo usa
    /// debe tener `ENV_LOCK`.
    struct BusDePermisos {
        child: Option<std::process::Child>,
        servicio: Option<zbus::Connection>,
        /// Lo que contesta el servicio de mentira; se puede cambiar en vivo
        /// ([`BusDePermisos::set_respuesta`]).
        respuesta: Arc<std::sync::atomic::AtomicBool>,
        /// Mientras valga `true`, `CheckPermission` queda en vuelo sin contestar: abre una
        /// ventana determinística en la reconciliación ([`BusDePermisos::pausar`]).
        pausa: Arc<tokio::sync::watch::Sender<bool>>,
        /// Cuántas veces entró `CheckPermission` (conteo de consultas en vuelo o hechas).
        consultas: Arc<std::sync::atomic::AtomicUsize>,
        /// Cuántas veces entró `CheckPermission` (la consulta que PUEDE preguntar y auditar).
        /// Aparte de `consultas`, que cuenta ambas.
        checks: Arc<std::sync::atomic::AtomicUsize>,
        /// Cuántas veces entró `QueryPermission` (la re-lectura silenciosa).
        queries: Arc<std::sync::atomic::AtomicUsize>,
        /// Mientras valga `true`, `QueryPermission` contesta `"unknown"` (sin decisión
        /// guardada) en vez de mapear `respuesta`.
        desconocido: Arc<std::sync::atomic::AtomicBool>,
        /// Mientras valga `true`, `QueryPermission` contesta un string fuera del contrato
        /// (`"garbage"`).
        anomalo: Arc<std::sync::atomic::AtomicBool>,
        /// Segundo dueño del nombre, tras un reemplazo directo
        /// ([`BusDePermisos::reemplazar_dueno`]); se mantiene vivo hasta soltarse el bus.
        reemplazo: Option<zbus::Connection>,
        direccion: String,
        _dir: std::path::PathBuf,
        previo: Option<std::ffi::OsString>,
    }

    struct PermisosFalso {
        respuesta: Arc<std::sync::atomic::AtomicBool>,
        pausa: Arc<tokio::sync::watch::Sender<bool>>,
        consultas: Arc<std::sync::atomic::AtomicUsize>,
        checks: Arc<std::sync::atomic::AtomicUsize>,
        queries: Arc<std::sync::atomic::AtomicUsize>,
        desconocido: Arc<std::sync::atomic::AtomicBool>,
        /// Mientras valga `true`, `QueryPermission` contesta un string fuera del contrato
        /// (`"garbage"`).
        anomalo: Arc<std::sync::atomic::AtomicBool>,
    }

    #[zbus::interface(name = "ar.net.vasak.os.Permissions")]
    impl PermisosFalso {
        async fn check_permission(&self, _resource: &str, _detail: &str) -> bool {
            self.consultas.fetch_add(1, Ordering::SeqCst);
            self.checks.fetch_add(1, Ordering::SeqCst);
            // Si está en pausa, no contesta hasta que se la levante (sin dormir a ciegas).
            let mut pausa = self.pausa.subscribe();
            let _ = pausa.wait_for(|pausada| !*pausada).await;
            self.respuesta.load(Ordering::SeqCst)
        }

        /// La re-lectura silenciosa del re-check en vivo ([`crate::permiso::recheck_input_master`]):
        /// re-lee la decisión guardada sin preguntar ni auditar. El mock la mapea desde el mismo
        /// `respuesta`/`pausa`/`consultas` que `check_permission` para conservar el conteo y las
        /// ventanas de las pruebas del kill-switch: `true` → `"allowed"`, `false` → `"denied"`.
        async fn query_permission(&self, _resource: &str) -> String {
            self.consultas.fetch_add(1, Ordering::SeqCst);
            self.queries.fetch_add(1, Ordering::SeqCst);
            let mut pausa = self.pausa.subscribe();
            let _ = pausa.wait_for(|pausada| !*pausada).await;
            if self.anomalo.load(Ordering::SeqCst) {
                return "garbage".to_string();
            }
            if self.desconocido.load(Ordering::SeqCst) {
                return "unknown".to_string();
            }
            if self.respuesta.load(Ordering::SeqCst) {
                "allowed".to_string()
            } else {
                "denied".to_string()
            }
        }

        #[zbus(signal)]
        async fn permission_changed(
            emitter: &zbus::object_server::SignalEmitter<'_>,
            uid: u32,
            resource_id: String,
        ) -> zbus::Result<()>;
    }

    impl Drop for BusDePermisos {
        fn drop(&mut self) {
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            match self.previo.take() {
                Some(v) => std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", v),
                None => std::env::remove_var("DBUS_SYSTEM_BUS_ADDRESS"),
            }
            let _ = std::fs::remove_dir_all(&self._dir);
        }
    }

    async fn bus_de_permisos(respuesta: Option<bool>) -> BusDePermisos {
        use std::io::BufRead;
        let dir = scratch_dir("bus-permisos");
        let previo = std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS");
        let Some(respuesta) = respuesta else {
            std::env::set_var(
                "DBUS_SYSTEM_BUS_ADDRESS",
                format!("unix:path={}/no-existe", dir.display()),
            );
            return BusDePermisos {
                child: None,
                servicio: None,
                respuesta: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                pausa: Arc::new(tokio::sync::watch::channel(false).0),
                consultas: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                checks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                queries: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                desconocido: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                anomalo: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                reemplazo: None,
                direccion: String::new(),
                _dir: dir,
                previo,
            };
        };
        let config = dir.join("bus.conf");
        std::fs::write(
            &config,
            format!(
                "<busconfig><type>session</type><listen>unix:path={}/bus</listen>\
                 <auth>EXTERNAL</auth><policy context=\"default\"><allow send_destination=\"*\" \
                 eavesdrop=\"true\"/><allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
                dir.display()
            ),
        )
        .unwrap();
        let mut child = std::process::Command::new("dbus-daemon")
            .arg("--config-file")
            .arg(&config)
            .args(["--nofork", "--print-address=1"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("hace falta `dbus-daemon` para estas pruebas");
        let mut direccion = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut direccion)
            .unwrap();
        let direccion = direccion.trim().to_string();
        assert!(direccion.starts_with("unix:"), "dirección: {direccion:?}");
        let respuesta = Arc::new(std::sync::atomic::AtomicBool::new(respuesta));
        let pausa = Arc::new(tokio::sync::watch::channel(false).0);
        let consultas = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let desconocido = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let anomalo = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let servicio = zbus::connection::Builder::address(direccion.as_str())
            .unwrap()
            .name("ar.net.vasak.os.Permissions")
            .unwrap()
            // Permite que otro proceso le tome el nombre con `ReplaceExisting` (reemplazo
            // directo del dueño, sin que el actual lo suelte antes).
            .allow_name_replacements(true)
            .serve_at(
                "/ar/net/vasak/os/Permissions",
                PermisosFalso {
                    respuesta: respuesta.clone(),
                    pausa: pausa.clone(),
                    consultas: consultas.clone(),
                    checks: checks.clone(),
                    queries: queries.clone(),
                    desconocido: desconocido.clone(),
                    anomalo: anomalo.clone(),
                },
            )
            .unwrap()
            .build()
            .await
            .unwrap();
        std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", &direccion);
        BusDePermisos {
            child: Some(child),
            servicio: Some(servicio),
            respuesta,
            pausa,
            consultas,
            checks,
            queries,
            desconocido,
            anomalo,
            reemplazo: None,
            direccion,
            _dir: dir,
            previo,
        }
    }

    /// Dos pares: `a` con el cache `Some(true)` y `b` con `Some(false)`.
    async fn estado_con_a_concedido_y_b_denegado(
    ) -> (Arc<Mutex<State>>, Arc<std::sync::atomic::AtomicBool>) {
        let (state, release) = state_con_dos_pares(Some(true)).await;
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut("b")
            .unwrap()
            .input_granted = Some(false);
        (state, release)
    }

    #[tokio::test]
    async fn una_autorizacion_que_capturo_una_epoca_vieja_no_asienta_el_cache_concedido() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("epoca-vieja");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _release) = state_con_dos_pares(None).await;
        // La autorización arranca y captura la época…
        let epoca = MASTER_INPUT_EPOCH.load(Ordering::SeqCst);
        // …y mientras consulta, el maestro se revoca (el barrido movió la época).
        MASTER_INPUT_EPOCH.fetch_add(1, Ordering::SeqCst);

        // Llega el `Allowed` rancio, calculado antes de la revocación.
        let verdict = commit_input_authorization(
            &state,
            "a",
            1,
            crate::permiso::InputPermission::Allowed,
            epoca,
        )
        .await;

        assert_eq!(
            verdict, None,
            "el `Allowed` rancio se trata como no disponible"
        );
        assert_eq!(cache_de(&state, "a").await, None, "no reabre el corte");
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Unset,
            "tampoco toca el estado por par"
        );
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn una_autorizacion_con_la_epoca_vigente_si_asienta_el_cache_concedido() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("epoca-vigente");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _release) = state_con_dos_pares(None).await;

        let verdict = commit_input_authorization(
            &state,
            "a",
            1,
            crate::permiso::InputPermission::Allowed,
            MASTER_INPUT_EPOCH.load(Ordering::SeqCst),
        )
        .await;

        assert_eq!(verdict, Some(true));
        assert_eq!(cache_de(&state, "a").await, Some(true));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn una_autorizacion_que_capturo_una_epoca_vieja_no_persiste_la_revocacion_por_par() {
        // Un `Denied` calculado antes de que el maestro cambiara es rancio: persistir
        // `Revoked` bloquearía al par entre reconexiones, porque un re-grant del maestro no
        // limpia el estado por par. Debe quedar sin asentar (fail-closed: se re-consulta).
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("epoca-vieja-denegado");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _release) = state_con_dos_pares(None).await;
        let epoca = MASTER_INPUT_EPOCH.load(Ordering::SeqCst);
        MASTER_INPUT_EPOCH.fetch_add(1, Ordering::SeqCst);

        let verdict = commit_input_authorization(
            &state,
            "a",
            1,
            crate::permiso::InputPermission::Denied,
            epoca,
        )
        .await;

        assert_eq!(
            verdict, None,
            "el `Denied` rancio se trata como no disponible"
        );
        assert_eq!(
            cache_de(&state, "a").await,
            None,
            "el próximo evento re-consulta"
        );
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Unset,
            "no persiste `Revoked`: un re-grant del maestro no lo limpiaría"
        );
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn una_autorizacion_denegada_con_la_epoca_vigente_si_persiste_la_revocacion_por_par() {
        // Control del camino que el guard no debe romper: con la época sin mover, un
        // `Denied` sí corta la sesión y deja al par en `Revoked`.
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("epoca-vigente-denegado");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _release) = state_con_dos_pares(None).await;

        let verdict = commit_input_authorization(
            &state,
            "a",
            1,
            crate::permiso::InputPermission::Denied,
            MASTER_INPUT_EPOCH.load(Ordering::SeqCst),
        )
        .await;

        assert_eq!(verdict, Some(false));
        assert_eq!(cache_de(&state, "a").await, Some(false));
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Revoked
        );
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn una_autorizacion_denegada_con_la_escucha_caida_si_persiste_la_revocacion_por_par() {
        // La salud sólo descarta un grant nuevo: una revocación con la escucha caída es
        // fail-closed y debe persistir (la época, sin mover, no la invalida).
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("escucha-caida-denegado");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, _release) = state_con_dos_pares(None).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);

        let verdict = commit_input_authorization(
            &state,
            "a",
            1,
            crate::permiso::InputPermission::Denied,
            MASTER_INPUT_EPOCH.load(Ordering::SeqCst),
        )
        .await;
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert_eq!(verdict, Some(false));
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Revoked
        );
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn el_corte_con_el_maestro_denegado_pasa_las_sesiones_concedidas_a_denegadas() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(false)).await;
        let (state, release) = estado_con_a_concedido_y_b_denegado().await;
        let epoca = MASTER_INPUT_EPOCH.load(Ordering::SeqCst);

        apply_master_input_revocation(&state).await;

        assert_eq!(
            cache_de(&state, "a").await,
            Some(false),
            "se corta la concedida"
        );
        assert_eq!(cache_de(&state, "b").await, Some(false));
        assert!(se_pidio_soltar(&release), "se sueltan los botones");
        assert!(
            MASTER_INPUT_EPOCH.load(Ordering::SeqCst) > epoca,
            "el barrido mueve la época antes de reconsultar"
        );
        let guard = state.lock().await;
        for id in ["a", "b"] {
            assert_eq!(
                guard.registry.peer_input_access(id),
                crate::registry::PeerInputAccess::Unset,
                "el corte del maestro no persiste nada por par ({id})"
            );
        }
        drop(guard);
        assert!(matches!(input_gate(&state, "a").await, InputGate::Denied));
        drop(bus);
    }

    #[tokio::test]
    async fn el_corte_con_el_maestro_no_disponible_baja_a_none_y_no_inyecta_hasta_reconsultar() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(None).await;
        let (state, release) = estado_con_a_concedido_y_b_denegado().await;

        apply_master_input_revocation(&state).await;

        assert_eq!(
            cache_de(&state, "a").await,
            None,
            "no disponible no es una denegación: queda sin decidir, no `Some(false)`"
        );
        assert_eq!(
            cache_de(&state, "b").await,
            Some(false),
            "la denegada no cambia"
        );
        assert!(se_pidio_soltar(&release));
        assert!(
            matches!(input_gate(&state, "a").await, InputGate::Undecided),
            "sin decidir: el hot path no inyecta y el próximo evento vuelve a consultar"
        );
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Unset
        );
        drop(bus);
    }

    #[tokio::test]
    async fn el_corte_con_el_maestro_concedido_no_corta_y_levanta_solo_la_denegacion_rancia() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, release) = estado_con_a_concedido_y_b_denegado().await;

        apply_master_input_revocation(&state).await;

        assert_eq!(
            cache_de(&state, "a").await,
            Some(true),
            "no se corta lo vigente"
        );
        assert_eq!(
            cache_de(&state, "b").await,
            None,
            "la denegada rancia vuelve a sin decidir, nunca a `Some(true)` directo"
        );
        assert!(!se_pidio_soltar(&release), "no hubo corte: nada que soltar");
        drop(bus);
    }

    #[tokio::test]
    async fn el_corte_sin_sesiones_concedidas_no_pide_soltar_botones() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(false)).await;
        let (state, release) = state_con_dos_pares(None).await;

        apply_master_input_revocation(&state).await;

        assert!(!se_pidio_soltar(&release));
        assert_eq!(cache_de(&state, "a").await, None);
        drop(bus);
    }

    #[tokio::test]
    async fn el_recheck_del_maestro_distingue_concedido_denegado_y_no_disponible() {
        use crate::permiso::InputPermission;
        let _env = ENV_LOCK.lock().await;
        {
            let _bus = bus_de_permisos(Some(true)).await;
            assert_eq!(
                crate::permiso::recheck_input_master("prueba").await,
                InputPermission::Allowed
            );
        }
        {
            let _bus = bus_de_permisos(Some(false)).await;
            assert_eq!(
                crate::permiso::recheck_input_master("prueba").await,
                InputPermission::Denied
            );
        }
        {
            // Decisión limpiada (`unknown`): outcome propio, distinto de `Unavailable`.
            let bus = bus_de_permisos(Some(true)).await;
            bus.set_desconocido(true);
            assert_eq!(
                crate::permiso::recheck_input_master("prueba").await,
                InputPermission::Unknown
            );
        }
        {
            let bus = bus_de_permisos(Some(true)).await;
            bus.set_anomalo(true);
            assert_eq!(
                crate::permiso::recheck_input_master("prueba").await,
                InputPermission::Unavailable,
                "un estado fuera de contrato sigue siendo `Unavailable`, no `Unknown`"
            );
        }
        {
            let _bus = bus_de_permisos(None).await;
            assert_eq!(
                crate::permiso::recheck_input_master("prueba").await,
                InputPermission::Unavailable
            );
        }
    }

    #[tokio::test]
    async fn el_recheck_en_vivo_lee_en_silencio_y_nunca_pregunta_ni_audita() {
        // El silencio: el re-check disparado por `PermissionChanged` usa `QueryPermission`
        // (re-lee la decisión guardada) y NO `CheckPermission` (que puede abrir un diálogo y
        // deja rastro de auditoría). Se afirma sobre contadores separados del mock.
        let _env = ENV_LOCK.lock().await;
        for concede in [true, false] {
            let bus = bus_de_permisos(Some(concede)).await;
            let (state, _release) = state_con_dos_pares(Some(true)).await;

            apply_master_input_revocation(&state).await;

            assert_eq!(
                bus.checks.load(Ordering::SeqCst),
                0,
                "el re-check NO puede llamar a CheckPermission: preguntaría y auditaría (concede={concede})"
            );
            assert!(
                bus.queries.load(Ordering::SeqCst) >= 1,
                "el re-check debía re-leer con QueryPermission (concede={concede})"
            );
            drop(bus);
        }
    }

    #[tokio::test]
    async fn el_recheck_con_decision_desconocida_corta_sin_revocar_al_par() {
        // `unknown` = el servicio no tiene decisión guardada: no es un «no» del usuario.
        // Corta fail-closed (cache `None`, el hot path no inyecta) pero NO lo trata como
        // denegado: no deja el cache en `Some(false)` ni toca el registro por par.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        bus.set_desconocido(true);
        let (state, release) = state_con_dos_pares(Some(true)).await;
        let antes = state.lock().await.registry.peer_input_access("a");

        apply_master_input_revocation(&state).await;

        assert_eq!(
            cache_de(&state, "a").await,
            None,
            "`unknown` (decisión limpiada) corta a `None`, no como denegado (`Some(false)`)"
        );
        assert_eq!(cache_de(&state, "b").await, None);
        assert!(se_pidio_soltar(&release), "corta: se sueltan los botones");
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            antes,
            "no se persiste una revocación por par"
        );
        assert_ne!(antes, crate::registry::PeerInputAccess::Revoked);
        assert_eq!(bus.checks.load(Ordering::SeqCst), 0);
        // Contraste: `denied` sí es un «no» explícito y deja `Some(false)`.
        bus.set_desconocido(false);
        bus.set_respuesta(false);
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        apply_master_input_revocation(&state).await;
        assert_eq!(cache_de(&state, "a").await, Some(false));
        drop(bus);
    }

    #[tokio::test]
    async fn el_recheck_con_un_estado_inesperado_corta_sin_revocar_al_par() {
        // Un string que no es `allowed`/`denied`/`unknown` es una respuesta fuera del contrato:
        // el re-check la trata como error (reintenta y concluye `Unavailable`), nunca como
        // `Allowed`, y no persiste una revocación por par que la persona no hizo.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        bus.set_anomalo(true);
        let (state, release) = state_con_dos_pares(Some(true)).await;
        let antes = state.lock().await.registry.peer_input_access("a");

        apply_master_input_revocation(&state).await;

        assert_eq!(
            cache_de(&state, "a").await,
            None,
            "un estado inesperado corta como no disponible (`None`), no concede ni deniega"
        );
        assert_eq!(cache_de(&state, "b").await, None);
        assert!(se_pidio_soltar(&release), "corta: se sueltan los botones");
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            antes,
            "no se persiste una revocación por par"
        );
        assert_ne!(antes, crate::registry::PeerInputAccess::Revoked);
        assert_eq!(bus.checks.load(Ordering::SeqCst), 0);
        drop(bus);
    }

    #[tokio::test]
    async fn una_denegacion_en_vivo_seguida_de_la_decision_limpiada_no_deja_la_sesion_pegada_en_denegado(
    ) {
        // Regresión: tras una denegación maestra en vivo (`Some(false)`), si la decisión se
        // LIMPIA el re-check obtiene `unknown`. La sesión no puede quedar en `Some(false)`
        // (el hot path descarta en silencio y nunca re-pregunta): debe volver a `None`.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(false)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        // 1. Denegación maestra en vivo: la sesión concedida pasa a denegada.
        apply_master_input_revocation(&state).await;
        assert_eq!(cache_de(&state, "a").await, Some(false));
        assert!(matches!(input_gate(&state, "a").await, InputGate::Denied));

        // 2. La decisión se limpia: el siguiente re-check lee `unknown`.
        bus.set_desconocido(true);
        apply_master_input_revocation(&state).await;

        // 3. Ya no está pegada: sin decidir, el próximo evento vuelve a preguntar.
        assert_eq!(
            cache_de(&state, "a").await,
            None,
            "la denegación rancia se levanta al limpiarse la decisión"
        );
        assert_eq!(cache_de(&state, "b").await, None);
        assert!(
            matches!(input_gate(&state, "a").await, InputGate::Undecided),
            "el gate debe volver a preguntar, no descartar en silencio"
        );
        drop(bus);
    }

    #[tokio::test]
    async fn un_recheck_no_disponible_preserva_la_denegacion_por_par_rancia() {
        // Fail-closed: un timeout/error de D-Bus es transitorio, NO una decisión limpiada.
        // Una sesión ya denegada (`Some(false)`) debe seguir denegada; sólo `unknown`
        // (ausencia autoritativa de decisión) la levanta.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(None).await;
        let (state, release) = state_con_dos_pares(Some(false)).await;

        apply_master_input_revocation(&state).await;

        assert_eq!(
            cache_de(&state, "a").await,
            Some(false),
            "un fallo transitorio no levanta la denegación por par"
        );
        assert_eq!(cache_de(&state, "b").await, Some(false));
        assert!(matches!(input_gate(&state, "a").await, InputGate::Denied));
        assert!(
            !se_pidio_soltar(&release),
            "no había grant activo: no hay nada que cortar"
        );
        drop(bus);
    }

    #[tokio::test]
    async fn un_estado_fuera_de_contrato_tambien_preserva_la_denegacion_rancia() {
        // Sólo el literal `unknown` levanta la denegación; `garbage` concluye `Unavailable`.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        bus.set_anomalo(true);
        let (state, _release) = state_con_dos_pares(Some(false)).await;

        apply_master_input_revocation(&state).await;

        assert_eq!(cache_de(&state, "a").await, Some(false));
        drop(bus);
    }

    #[tokio::test]
    async fn la_decision_limpiada_en_una_sesion_sin_decidir_no_hace_nada() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        bus.set_desconocido(true);
        let (state, release) = state_con_dos_pares(None).await;

        apply_master_input_revocation(&state).await;

        assert_eq!(cache_de(&state, "a").await, None);
        assert!(!se_pidio_soltar(&release));
        drop(bus);
    }

    #[tokio::test]
    async fn la_admision_registra_el_boton_y_manda_el_evento_si_el_gate_concede() {
        // Serializa con la prueba del watch, que es la única que baja la compuerta de
        // salud (`MASTER_WATCH_HEALTHY`); así su `store(false)` no se cuela entre el
        // arrange (que la deja sana) y la admisión de esta prueba.
        let _env = ENV_LOCK.lock().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        let res = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;

        // El inyector de prueba no tiene hilo: el envío informa «inyector muerto»,
        // lo que prueba que el evento llegó hasta `send_event`.
        assert!(matches!(res, InputAdmission::InjectorDied(1)));
        assert!(tiene_boton_apretado(&*state.lock().await, "a"));
    }

    #[tokio::test]
    async fn la_admision_descarta_el_evento_si_la_revocacion_gano_la_carrera() {
        // Serializa con las pruebas que bajan la salud del watch (`MASTER_WATCH_HEALTHY`,
        // global del proceso): el arrange común la sube y no debe pisar su ventana ciega.
        let _env = ENV_LOCK.lock().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        // El gate se leyó concedido, pero antes de que el evento entre al candado la
        // revocación (cache cortado) ya aterrizó.
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut("a")
            .unwrap()
            .input_granted = Some(false);

        let res = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;

        assert!(matches!(res, InputAdmission::Done), "no se envía");
        assert!(
            !tiene_boton_apretado(&*state.lock().await, "a"),
            "y no deja un botón registrado que nadie va a soltar"
        );
    }

    #[tokio::test]
    async fn la_admision_relee_el_acceso_por_par_y_descarta_si_fue_revocado() {
        // Serializa con las pruebas que bajan la salud del watch (`MASTER_WATCH_HEALTHY`,
        // global del proceso): el arrange común la sube y no debe pisar su ventana ciega.
        let _env = ENV_LOCK.lock().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        state
            .lock()
            .await
            .registry
            .set_peer_input_access("a", crate::registry::PeerInputAccess::Revoked);

        let res = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;

        assert!(matches!(res, InputAdmission::Done));
        assert!(!tiene_boton_apretado(&*state.lock().await, "a"));
    }

    #[tokio::test]
    async fn la_admision_descarta_el_press_de_una_sesion_ya_reemplazada() {
        // Serializa con las pruebas que bajan la salud del watch (`MASTER_WATCH_HEALTHY`,
        // global del proceso): el arrange común la sube y no debe pisar su ventana ciega.
        let _env = ENV_LOCK.lock().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        // La sesión viva de `a` es la 1; el evento viene de la 2, que ya no es dueña.
        let res = admit_input_event(&state, "a", 2, boton_izquierdo(true)).await;

        assert!(matches!(res, InputAdmission::Done), "no se inyecta");
        assert!(
            !tiene_boton_apretado(&*state.lock().await, "a"),
            "ni queda anotado en la sesión de reemplazo"
        );
    }

    #[tokio::test]
    async fn la_admision_de_una_sesion_inexistente_no_hace_nada() {
        // Serializa con las pruebas que bajan la salud del watch (`MASTER_WATCH_HEALTHY`,
        // global del proceso): el arrange común la sube y no debe pisar su ventana ciega.
        let _env = ENV_LOCK.lock().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        let res = admit_input_event(&state, "fantasma", 1, boton_izquierdo(true)).await;
        assert!(matches!(res, InputAdmission::Done));
    }

    #[tokio::test]
    async fn un_lector_viejo_no_marca_la_autorizacion_de_la_sesion_de_reemplazo() {
        // La sesión viva es la 1; el lector viejo, de la 99, vio `Undecided` antes del
        // reemplazo y retoma tarde.
        let (state, _rx) = state_with_input(true, None).await;

        assert!(
            !mark_input_authorizing(&state, "par", 99).await,
            "quien no es dueño de la ranura no lanza la consulta"
        );
        assert!(
            !state.lock().await.channel.as_ref().unwrap().sessions["par"].input_authorizing,
            "la bandera de la sesión nueva queda intacta: si no, quedaría trabada"
        );
        assert!(mark_input_authorizing(&state, "par", 1).await);
    }

    #[tokio::test]
    async fn tras_desparear_por_el_par_el_cache_queda_sin_decidir_y_se_suelta_el_boton() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let (_server, connection) = test_connection().await;
        let (state, _rx) = state_with_paired_session(7);
        let (injector, release) = crate::input_inject::InputInjector::for_test(1);
        {
            let mut guard = state.lock().await;
            guard.channel.as_mut().unwrap().input_injector = Some(injector);
            let s = guard
                .channel
                .as_mut()
                .unwrap()
                .sessions
                .get_mut("par")
                .unwrap();
            s.input_granted = Some(true);
            s.input_authorizing = true;
        }
        apretar_boton_en(&mut *state.lock().await, "par");
        let mut writer: Vec<u8> = Vec::new();

        handle_message(
            Message::Unpair,
            "par",
            7,
            &peer_info(),
            "yo",
            "otro",
            &mut writer,
            &state,
            &connection,
        )
        .await;

        assert!(
            se_pidio_soltar(&release),
            "la suelta se pidió ANTES de limpiar el registro por sesión"
        );
        let guard = state.lock().await;
        let s = &guard.channel.as_ref().unwrap().sessions["par"];
        assert!(!s.paired);
        assert_eq!(
            s.input_granted, None,
            "el cache viejo no sobrevive al desapareo"
        );
        assert!(!s.input_authorizing);
        assert!(!s.held_buttons.any_pressed());
        drop(guard);

        // Un re-pareo de la MISMA sesión: pareada de nuevo, pero sin cache rancio.
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut("par")
            .unwrap()
            .paired = true;
        assert!(
            matches!(input_gate(&state, "par").await, InputGate::Undecided),
            "va por el camino normal de primera autorización, no `Granted` por cache"
        );
        assert!(mark_input_authorizing(&state, "par", 7).await);
    }

    #[tokio::test]
    async fn tras_desparear_localmente_el_cache_queda_sin_decidir_y_se_suelta_el_boton() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("unpair-cache");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");

        assert_eq!(unpair_peer_core(&state, "a").await, Ok(true));

        assert!(
            se_pidio_soltar(&release),
            "suelta anticipada antes de limpiar"
        );
        assert_eq!(cache_de(&state, "a").await, None);
        assert!(!tiene_boton_apretado(&*state.lock().await, "a"));
        assert_eq!(
            cache_de(&state, "b").await,
            Some(true),
            "el otro par no se toca"
        );
        // Re-pareo de la misma sesión: sin `Some(true)` rancio.
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut("a")
            .unwrap()
            .paired = true;
        assert!(matches!(
            input_gate(&state, "a").await,
            InputGate::Undecided
        ));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[test]
    fn reemplazar_una_sesion_con_un_boton_apretado_pide_la_suelta() {
        let mut state = state_para_alta(Some(("par", "AA:BB")));
        let (injector, release) = crate::input_inject::InputInjector::for_test(1);
        let (vieja, _rx_vieja) = session(true, 1);
        {
            let ch = state.channel.as_mut().unwrap();
            ch.input_injector = Some(injector);
            ch.sessions.insert("par".into(), vieja);
        }
        apretar_boton_en(&mut state, "par");

        let (result, _rx) = dar_de_alta(&mut state, "par", "AA:BB");

        assert!(matches!(result, SessionRegistration::Admitted { .. }));
        assert!(
            se_pidio_soltar(&release),
            "la tarea vieja saltea su limpieza por propiedad: la suelta va acá"
        );
        assert!(
            !tiene_boton_apretado(&state, "par"),
            "la sesión nueva entra con el registro vacío"
        );
    }

    #[test]
    fn reemplazar_una_sesion_sin_botones_apretados_no_pide_soltar() {
        let mut state = state_para_alta(Some(("par", "AA:BB")));
        let (injector, release) = crate::input_inject::InputInjector::for_test(1);
        let (vieja, _rx_vieja) = session(true, 1);
        {
            let ch = state.channel.as_mut().unwrap();
            ch.input_injector = Some(injector);
            ch.sessions.insert("par".into(), vieja);
        }

        let _ = dar_de_alta(&mut state, "par", "AA:BB");

        assert!(!se_pidio_soltar(&release));
    }

    #[tokio::test]
    async fn habilitar_el_input_con_un_boton_apretado_pide_la_suelta_antes_de_resetear() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("enable-suelta");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");

        assert_eq!(enable_input(&state, "a").await, Ok(true));

        assert!(
            se_pidio_soltar(&release),
            "el reset del grant no saltea la suelta"
        );
        assert_eq!(cache_de(&state, "a").await, None);
        assert!(!tiene_boton_apretado(&*state.lock().await, "a"));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn habilitar_el_input_sin_botones_apretados_no_pide_soltar() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("enable-sin-suelta");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, release) = state_con_dos_pares(Some(true)).await;

        assert_eq!(enable_input(&state, "a").await, Ok(true));

        assert!(!se_pidio_soltar(&release));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    /// Apunta `WAYLAND_DISPLAY` a un socket que no existe, para que crear el inyector
    /// falle limpio aunque la prueba corra dentro de una sesión de escritorio real:
    /// nunca debe tocar el compositor de quien corre las pruebas. Quien lo usa debe
    /// tener `ENV_LOCK`.
    struct SinCompositor(Option<std::ffi::OsString>);

    impl SinCompositor {
        fn nuevo() -> Self {
            let previo = std::env::var_os("WAYLAND_DISPLAY");
            std::env::set_var("WAYLAND_DISPLAY", "vasak-connect-prueba-no-existe");
            Self(previo)
        }
    }

    impl Drop for SinCompositor {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("WAYLAND_DISPLAY", v),
                None => std::env::remove_var("WAYLAND_DISPLAY"),
            }
        }
    }

    async fn sin_inyector(state: &Arc<Mutex<State>>) {
        state.lock().await.channel.as_mut().unwrap().input_injector = None;
    }

    #[tokio::test]
    async fn autorizar_con_el_maestro_concedido_asienta_el_cache_el_par_y_busca_el_inyector() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("autoriza-allowed");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let _compositor = SinCompositor::nuevo();
        let _bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(None).await;
        sin_inyector(&state).await;

        authorize_and_enable_input("Pixel".into(), "a".into(), 1, state.clone()).await;

        assert_eq!(cache_de(&state, "a").await, Some(true));
        let guard = state.lock().await;
        assert_eq!(
            guard.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Granted
        );
        let ch = guard.channel.as_ref().unwrap();
        assert!(
            ch.input_injector_last_attempt.is_some(),
            "intentó crear el inyector y, sin compositor, anotó el fallo para el backoff"
        );
        assert!(!ch.input_injector_creating);
        drop(guard);
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn autorizar_con_el_maestro_denegado_revoca_al_par_y_suelta_los_botones() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("autoriza-denied");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let _bus = bus_de_permisos(Some(false)).await;
        let (state, release) = state_con_dos_pares(None).await;

        authorize_and_enable_input("Pixel".into(), "a".into(), 1, state.clone()).await;

        assert_eq!(cache_de(&state, "a").await, Some(false));
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Revoked
        );
        assert!(se_pidio_soltar(&release));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn autorizar_con_el_maestro_no_disponible_deja_la_sesion_sin_decidir() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("autoriza-unavailable");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let _bus = bus_de_permisos(None).await;
        let (state, release) = state_con_dos_pares(None).await;

        authorize_and_enable_input("Pixel".into(), "a".into(), 1, state.clone()).await;

        assert_eq!(cache_de(&state, "a").await, None);
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Unset
        );
        assert!(
            !se_pidio_soltar(&release),
            "no se toca el inyector compartido"
        );
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn solo_se_olvida_el_inyector_muerto_de_la_generacion_que_fallo() {
        // Serializa con las pruebas que bajan la salud del watch (`MASTER_WATCH_HEALTHY`,
        // global del proceso): el arrange común la sube y no debe pisar su ventana ciega.
        let _env = ENV_LOCK.lock().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        forget_dead_injector(&state, 2).await;
        assert!(
            state
                .lock()
                .await
                .channel
                .as_ref()
                .unwrap()
                .input_injector
                .is_some(),
            "otra generación: no se pisa el inyector vivo"
        );

        forget_dead_injector(&state, 1).await;
        assert!(state
            .lock()
            .await
            .channel
            .as_ref()
            .unwrap()
            .input_injector
            .is_none());
    }

    #[tokio::test]
    async fn la_creacion_del_inyector_se_reserva_una_vez_y_el_fallo_frena_el_reintento() {
        // Serializa con las pruebas que bajan la salud del watch (`MASTER_WATCH_HEALTHY`,
        // global del proceso): el arrange común la sube y no debe pisar su ventana ciega.
        let _env = ENV_LOCK.lock().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        sin_inyector(&state).await;

        let generation = claim_injector_creation(&state).await;
        assert!(
            generation.is_some(),
            "sin inyector ni creación en vuelo, se reserva"
        );
        assert!(
            claim_injector_creation(&state).await.is_none(),
            "con una creación en vuelo no se reserva otra"
        );

        finish_injector_creation(&state, Ok(Err("sin compositor".into()))).await;
        {
            let guard = state.lock().await;
            let ch = guard.channel.as_ref().unwrap();
            assert!(!ch.input_injector_creating, "baja la guarda");
            assert!(ch.input_injector_last_attempt.is_some());
        }
        assert!(
            claim_injector_creation(&state).await.is_none(),
            "el backoff frena el reintento inmediato"
        );

        // Una creación exitosa deja el inyector y olvida el fallo previo.
        {
            let mut guard = state.lock().await;
            guard.channel.as_mut().unwrap().input_injector_creating = true;
        }
        let (injector, _flag) = crate::input_inject::InputInjector::for_test(9);
        finish_injector_creation(&state, Ok(Ok(injector))).await;
        let guard = state.lock().await;
        let ch = guard.channel.as_ref().unwrap();
        assert_eq!(ch.input_injector.as_ref().unwrap().generation(), 9);
        assert!(ch.input_injector_last_attempt.is_none());
    }

    #[tokio::test]
    async fn un_evento_de_entrada_de_un_par_denegado_se_descarta_sin_tocar_nada() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let (_server, connection) = test_connection().await;
        let (state, _rx) = state_with_paired_session(7);
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut("par")
            .unwrap()
            .input_granted = Some(false);
        let mut writer: Vec<u8> = Vec::new();

        let keep = handle_message(
            Message::Input(boton_izquierdo(true)),
            "par",
            7,
            &peer_info(),
            "yo",
            "otro",
            &mut writer,
            &state,
            &connection,
        )
        .await;

        assert!(keep, "la sesión sigue");
        assert!(!tiene_boton_apretado(&*state.lock().await, "par"));
    }

    /// Manda un `Message::Input` por `handle_message` de la sesión «a» (concedida,
    /// con inyector de prueba) desde un par que anuncia `capabilities`.
    async fn mandar_entrada_desde_par_con(capabilities: BTreeSet<Capability>) -> (bool, bool) {
        let _env = ENV_LOCK.lock().await;
        let _compositor = SinCompositor::nuevo();
        let (_server, connection) = test_connection().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        let mut peer = peer_info();
        peer.device_id = "a".into();
        peer.capabilities = capabilities;
        let mut writer: Vec<u8> = Vec::new();

        let keep = handle_message(
            Message::Input(boton_izquierdo(true)),
            "a",
            1,
            &peer,
            "yo",
            "otro",
            &mut writer,
            &state,
            &connection,
        )
        .await;

        let inyectado = tiene_boton_apretado(&*state.lock().await, "a");
        (keep, inyectado)
    }

    #[tokio::test]
    async fn un_par_sin_la_capacidad_input_no_inyecta_y_el_canal_sigue_vivo() {
        // Pareado y con el permiso concedido: sin la capacidad, el KVM no está
        // disponible, así que el evento se descarta antes del gate de permiso.
        let (keep, inyectado) = mandar_entrada_desde_par_con(BTreeSet::new()).await;

        assert!(keep, "descartar el evento no corta el resto del canal");
        assert!(!inyectado, "sin la capacidad Input no se inyecta");
    }

    #[tokio::test]
    async fn un_par_con_la_capacidad_input_llega_al_gate_de_permiso_y_se_inyecta() {
        let (keep, inyectado) =
            mandar_entrada_desde_par_con(BTreeSet::from([Capability::Input])).await;

        assert!(keep);
        assert!(
            inyectado,
            "con la capacidad negociada el evento llega al gate y, concedido, se admite"
        );
    }

    impl BusDePermisos {
        /// Emite `PermissionChanged(uid, recurso)` desde el servicio de mentira.
        async fn emitir_cambio(&self, recurso: &str) {
            let emitter = zbus::object_server::SignalEmitter::new(
                self.servicio.as_ref().unwrap(),
                "/ar/net/vasak/os/Permissions",
            )
            .unwrap();
            PermisosFalso::permission_changed(&emitter, 1000, recurso.to_string())
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn la_senal_de_cambio_del_maestro_input_corta_la_entrada_en_vivo() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(false)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });

        // El suscriptor se engancha de forma asíncrona: se emite hasta que el corte
        // se vea, con un techo, en vez de adivinar cuánto tarda en suscribirse.
        let cortado = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                bus.emitir_cambio("input").await;
                if cache_de(&state, "a").await == Some(false) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;

        watcher.abort();
        assert!(
            cortado.is_ok(),
            "la señal de `input` debía cortar la sesión"
        );
        assert!(se_pidio_soltar(&release));
        drop(bus);
    }

    // ── Compuerta de salud fail-closed del watch (`MASTER_WATCH_HEALTHY`) ─────────
    //
    // `MASTER_WATCH_HEALTHY` es un global del proceso y `watch_master_input_once` lo baja
    // al entrar: toda prueba que lo toque o que spawnee el watch toma `ENV_LOCK`.

    impl BusDePermisos {
        /// Cambia lo que contesta `CheckPermission` desde ya.
        fn set_respuesta(&self, concede: bool) {
            self.respuesta.store(concede, Ordering::SeqCst);
        }

        /// Hace que `QueryPermission` conteste `"unknown"` (sin decisión guardada).
        fn set_desconocido(&self, desconocido: bool) {
            self.desconocido.store(desconocido, Ordering::SeqCst);
        }

        /// Hace que `QueryPermission` conteste un string fuera del contrato (`"garbage"`).
        fn set_anomalo(&self, anomalo: bool) {
            self.anomalo.store(anomalo, Ordering::SeqCst);
        }

        /// El servicio se cae con el bus VIVO: suelta el nombre `ar.net.vasak.os.Permissions`
        /// (el dueño pasa a `None`), como un `systemctl restart` de `vasak-permissions`.
        /// El stream de señales del suscriptor NO se cierra (sigue conectado al bus).
        async fn soltar_nombre(&self) {
            let soltado = self
                .servicio
                .as_ref()
                .unwrap()
                .release_name("ar.net.vasak.os.Permissions")
                .await
                .unwrap();
            assert!(soltado, "el servicio debía tener el nombre");
        }

        /// El servicio vuelve a tomar el nombre (el dueño pasa a `Some`).
        async fn retomar_nombre(&self) {
            self.servicio
                .as_ref()
                .unwrap()
                .request_name("ar.net.vasak.os.Permissions")
                .await
                .unwrap();
        }

        /// Pausa (o reanuda) las respuestas de `CheckPermission`: en pausa, la consulta
        /// entra (se cuenta en `consultas`) pero no contesta.
        fn pausar(&self, pausada: bool) {
            self.pausa.send_replace(pausada);
        }

        /// Reemplazo DIRECTO del dueño: una segunda conexión toma el nombre con
        /// `ReplaceExisting` mientras la primera todavía lo tiene (permitió el reemplazo),
        /// así que el dueño pasa de `Some(viejo)` a `Some(nuevo)` sin un `None` intermedio.
        async fn reemplazar_dueno(&mut self) {
            let nuevo = zbus::connection::Builder::address(self.direccion.as_str())
                .unwrap()
                .name("ar.net.vasak.os.Permissions")
                .unwrap()
                .replace_existing_names(true)
                .serve_at(
                    "/ar/net/vasak/os/Permissions",
                    PermisosFalso {
                        respuesta: self.respuesta.clone(),
                        pausa: self.pausa.clone(),
                        consultas: self.consultas.clone(),
                        checks: self.checks.clone(),
                        queries: self.queries.clone(),
                        desconocido: self.desconocido.clone(),
                        anomalo: self.anomalo.clone(),
                    },
                )
                .unwrap()
                .build()
                .await
                .unwrap();
            self.reemplazo = Some(nuevo);
        }

        /// Mata el `dbus-daemon`: la conexión del suscriptor se cae y su stream se cierra.
        fn matar(&mut self) {
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    /// Espera (con techo, sin dormir) a que la compuerta de salud pase a `esperada`.
    async fn esperar_salud(esperada: bool) -> bool {
        esperar_salud_hasta(esperada, Duration::from_secs(10)).await
    }

    async fn esperar_salud_hasta(esperada: bool, techo: Duration) -> bool {
        tokio::time::timeout(techo, async {
            while MASTER_WATCH_HEALTHY.load(Ordering::SeqCst) != esperada {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    }

    /// Vigía de la compuerta de salud: un hilo del SO (no una tarea) que, una vez
    /// [`armado`](VigiaDeSalud::armar), anota si ALGUNA vez leyó `MASTER_WATCH_HEALTHY` en
    /// `true`. Un muestreo desde una tarea del mismo runtime no ve un `store(true)` seguido
    /// de un `store(false)` sin ningún `await` que ceda en el medio; este hilo sí. Las
    /// pruebas que lo usan corren con runtime multihilo.
    ///
    /// Límite honesto: es un detector de la ventana, no una garantía. Que no haya un
    /// `await` entre el drenado de `owner_changes` y el `store(true)` lo garantiza la
    /// CONSTRUCCIÓN del watch (el bloque es síncrono salvo el re-reconciliar), no esta prueba.
    struct VigiaDeSalud {
        armado: Arc<std::sync::atomic::AtomicBool>,
        visto_sano: Arc<std::sync::atomic::AtomicBool>,
        parar: Arc<std::sync::atomic::AtomicBool>,
        hilo: Option<std::thread::JoinHandle<()>>,
    }

    impl VigiaDeSalud {
        fn iniciar() -> Self {
            let armado = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let visto_sano = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let parar = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let hilo = std::thread::spawn({
                let (armado, visto_sano, parar) =
                    (armado.clone(), visto_sano.clone(), parar.clone());
                move || {
                    while !parar.load(Ordering::SeqCst) {
                        if armado.load(Ordering::SeqCst)
                            && MASTER_WATCH_HEALTHY.load(Ordering::SeqCst)
                        {
                            visto_sano.store(true, Ordering::SeqCst);
                        }
                        std::hint::spin_loop();
                    }
                }
            });
            Self {
                armado,
                visto_sano,
                parar,
                hilo: Some(hilo),
            }
        }

        /// Desde acá, cualquier lectura en `true` cuenta. Armar sólo con la salud ya en `false`.
        fn armar(&self) {
            assert!(
                !MASTER_WATCH_HEALTHY.load(Ordering::SeqCst),
                "el vigía se arma con la compuerta ya cerrada"
            );
            self.armado.store(true, Ordering::SeqCst);
        }

        /// Detiene el hilo y dice si la salud llegó a leerse en `true` estando armado.
        fn detener(mut self) -> bool {
            self.parar.store(true, Ordering::SeqCst);
            if let Some(hilo) = self.hilo.take() {
                let _ = hilo.join();
            }
            self.visto_sano.load(Ordering::SeqCst)
        }
    }

    impl Drop for VigiaDeSalud {
        fn drop(&mut self) {
            self.parar.store(true, Ordering::SeqCst);
            if let Some(hilo) = self.hilo.take() {
                let _ = hilo.join();
            }
        }
    }

    #[tokio::test]
    async fn con_el_watch_ciego_no_se_inyecta_aunque_la_sesion_este_concedida() {
        let _env = ENV_LOCK.lock().await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        // Control: sano, la admisión llega hasta el inyector (de prueba, sin hilo).
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);
        let sano = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        assert!(matches!(sano, InputAdmission::InjectorDied(1)));
        state
            .lock()
            .await
            .channel
            .as_mut()
            .unwrap()
            .sessions
            .get_mut("a")
            .unwrap()
            .held_buttons
            .clear();

        // Ciego: sin saber si el maestro sigue concediendo, no se inyecta ni se anota.
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let ciego = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(matches!(ciego, InputAdmission::Done), "no inyecta a ciegas");
        assert!(
            !tiene_boton_apretado(&*state.lock().await, "a"),
            "un press ciego no se registra"
        );
        assert_eq!(
            cache_de(&state, "a").await,
            Some(true),
            "es un overlay transitorio: no muta el cache de la sesión"
        );
    }

    #[tokio::test]
    async fn un_grant_nuevo_no_se_asienta_con_el_watch_ciego() {
        let _env = ENV_LOCK.lock().await;
        let cfg = scratch_dir("grant-ciego");
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        let (state, release) = state_con_dos_pares(None).await;
        let epoca = MASTER_INPUT_EPOCH.load(Ordering::SeqCst);

        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let verdict = commit_input_authorization(
            &state,
            "a",
            1,
            crate::permiso::InputPermission::Allowed,
            epoca,
        )
        .await;
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert_eq!(
            verdict, None,
            "ciego: el `Allowed` se trata como no disponible"
        );
        assert_eq!(cache_de(&state, "a").await, None);
        assert_eq!(
            state.lock().await.registry.peer_input_access("a"),
            crate::registry::PeerInputAccess::Unset,
            "no persiste el grant"
        );
        assert!(
            !state
                .lock()
                .await
                .channel
                .as_ref()
                .unwrap()
                .input_injector_creating,
            "no abre el inyector"
        );
        assert!(!se_pidio_soltar(&release));
        let _ = std::fs::remove_dir_all(&cfg);
    }

    #[tokio::test]
    async fn sin_el_servicio_de_permisos_el_watch_falla_y_queda_ciego() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(None).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        // Había salud de una vuelta anterior: al entrar se vuelve a ciego.
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        let res = watch_master_input_once(&state).await;

        assert!(res.is_err(), "sin servicio no se puede suscribir");
        assert!(
            !MASTER_WATCH_HEALTHY.load(Ordering::SeqCst),
            "un corte antes de suscribir y reconciliar deja la salud en falso"
        );
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);
        drop(bus);
    }

    #[tokio::test]
    async fn el_watch_se_declara_sano_solo_despues_de_reconciliar() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(false)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });

        let sano = esperar_salud(true).await;
        // En cuanto se ve sano, el reconcile ya cortó la sesión: lo contrario sería
        // declarar la salud antes de reconciliar.
        let cache = cache_de(&state, "a").await;
        let soltar = se_pidio_soltar(&release);
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(
            sano,
            "tras suscribir y reconciliar el watch se declara sano"
        );
        assert_eq!(
            cache,
            Some(false),
            "la salud no puede verse antes de que el reconcile haya cortado la sesión"
        );
        assert!(soltar, "y el reconcile ya pidió soltar los botones");
        drop(bus);
    }

    #[tokio::test]
    async fn al_cerrarse_el_stream_del_watch_vuelve_a_quedar_ciego() {
        let _env = ENV_LOCK.lock().await;
        let mut bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        assert!(esperar_salud(true).await, "primero se declara sano");

        // Cae el bus: el stream de señales se cierra y la vuelta termina.
        bus.matar();
        let termino = tokio::time::timeout(Duration::from_secs(10), watcher).await;

        let sano = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);
        assert!(
            termino.is_ok(),
            "al caer el bus la vuelta del watch termina"
        );
        assert!(!sano, "sin suscripción viva no hay salud");
        drop(bus);
    }

    #[tokio::test]
    async fn una_revocacion_perdida_durante_la_caida_se_corta_al_recuperar_el_watch() {
        // Regresión del hallazgo de CodeRabbit: el maestro se revocó mientras el watch
        // estaba caído (la señal de D-Bus no es durable y se perdió).
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(false)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;

        // Caído: la sesión sigue en `Some(true)` pero no se inyecta.
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let durante = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        assert!(matches!(durante, InputAdmission::Done), "caído no inyecta");
        assert_eq!(cache_de(&state, "a").await, Some(true));
        assert!(!se_pidio_soltar(&release));

        // Se recupera el watch: suscribe y reconcilia contra el maestro, ahora denegado.
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let sano = esperar_salud(true).await;
        let cache = cache_de(&state, "a").await;
        let soltar = se_pidio_soltar(&release);
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(sano);
        assert_eq!(
            cache,
            Some(false),
            "la revocación perdida se corta al recuperar"
        );
        assert!(soltar, "y se pidió soltar los botones");
        drop(bus);
    }

    // ── Reinicio del servicio de permisos con el bus vivo, y revocación por señal ──

    #[tokio::test]
    async fn al_caerse_el_servicio_de_permisos_con_el_bus_vivo_no_se_inyecta_mas() {
        // El camino más común de interrupción: `vasak-permissions` se reinicia pero el
        // `dbus-daemon` sigue arriba, así que el stream de señales NO se cierra. La
        // compuerta tiene que bajar igual, por el cambio de dueño del nombre.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let arranco_sano = esperar_salud(true).await;

        bus.soltar_nombre().await;
        let quedo_ciego = esperar_salud(false).await;
        let evento = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        let cache = cache_de(&state, "a").await;
        let boton = tiene_boton_apretado(&*state.lock().await, "a");
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(arranco_sano, "control: el watch arranca sano");
        assert!(
            quedo_ciego,
            "al desaparecer el dueño del nombre la salud debe bajar aunque el bus siga vivo"
        );
        assert!(
            matches!(evento, InputAdmission::Done),
            "con el servicio caído el evento se descarta, no se inyecta"
        );
        assert!(!boton, "y no se registra un press");
        assert_eq!(
            cache,
            Some(true),
            "caer el servicio no toca la concesión: sólo se cierra la inyección"
        );
        drop(bus);
    }

    #[tokio::test]
    async fn al_volver_el_servicio_de_permisos_denegado_se_reconcilia_antes_de_sanar() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let arranco_sano = esperar_salud(true).await;
        // Con el maestro concediendo, el arranque no corta nada.
        let antes = cache_de(&state, "a").await;

        // El servicio se cae, y mientras estaba caído el maestro pasó a denegado.
        bus.soltar_nombre().await;
        let ciego = esperar_salud(false).await;
        bus.set_respuesta(false);
        bus.retomar_nombre().await;
        let sano_de_nuevo = esperar_salud(true).await;
        // En cuanto se ve sano, la reconciliación ya cortó la sesión.
        let cache = cache_de(&state, "a").await;
        let soltar = se_pidio_soltar(&release);
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(arranco_sano && ciego, "control: sano, luego ciego");
        assert_eq!(antes, Some(true), "control: el arranque no cortó");
        assert!(sano_de_nuevo, "al volver el servicio el watch se re-sana");
        assert_eq!(
            cache,
            Some(false),
            "la revocación ocurrida durante la caída se corta ANTES de volver a sano"
        );
        assert!(soltar, "y se pidió soltar los botones");
        drop(bus);
    }

    #[tokio::test]
    async fn ante_un_reemplazo_directo_del_dueno_no_se_inyecta_mientras_se_reconcilia() {
        // Hallazgo de CodeRabbit: otro proceso toma el nombre con `ReplaceExisting` mientras
        // el anterior lo tiene, así que llega `Some(nuevo)` SIN un `None` previo y la salud
        // seguía en `true` durante la consulta de reconciliación: una sesión `Some(true)`
        // seguía admitiendo aunque el maestro ya estuviera denegado.
        let _env = ENV_LOCK.lock().await;
        let mut bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let arranco_sano = esperar_salud(true).await;
        let antes = cache_de(&state, "a").await;

        // Se observan los cambios de dueño del nombre para comprobar que el reemplazo es
        // directo (dueño viejo → dueño nuevo, sin pasar por «sin dueño»).
        let dbus = zbus::fdo::DBusProxy::new(bus.servicio.as_ref().unwrap())
            .await
            .unwrap();
        let mut cambios = dbus
            .receive_name_owner_changed_with_args(&[(0, "ar.net.vasak.os.Permissions")])
            .await
            .unwrap();

        // El maestro pasa a denegado y la consulta de reconciliación queda en vuelo.
        bus.set_respuesta(false);
        bus.pausar(true);
        let consultas_previas = bus.consultas.load(Ordering::SeqCst);
        bus.reemplazar_dueno().await;
        let en_vuelo = tokio::time::timeout(Duration::from_secs(10), async {
            while bus.consultas.load(Ordering::SeqCst) == consultas_previas {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();

        // Ventana: la reconciliación está en vuelo y el maestro ya es denegado.
        let salud_en_ventana = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);
        let evento = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        let boton = tiene_boton_apretado(&*state.lock().await, "a");
        let cache_en_ventana = cache_de(&state, "a").await;

        // Se levanta la pausa: la reconciliación termina y corta la sesión.
        bus.pausar(false);
        let sano_de_nuevo = esperar_salud(true).await;
        let cache = cache_de(&state, "a").await;
        let soltar = se_pidio_soltar(&release);
        let primer_cambio = tokio::time::timeout(Duration::from_secs(10), cambios.next()).await;
        let otro_cambio = tokio::time::timeout(Duration::ZERO, cambios.next()).await;
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        let senal = primer_cambio
            .expect("debía llegar el cambio de dueño")
            .expect("el stream de dueño no debía cerrarse");
        let args = senal.args().unwrap();
        assert!(
            args.old_owner().is_some() && args.new_owner().is_some(),
            "control: el reemplazo es directo (Some→Some): {args:?}"
        );
        assert!(
            otro_cambio.is_err(),
            "control: no hubo un `None` intermedio ni otro cambio de dueño"
        );
        assert!(arranco_sano, "control: el watch arranca sano");
        assert_eq!(antes, Some(true), "control: el arranque no cortó");
        assert!(
            en_vuelo,
            "la consulta de reconciliación debía quedar en vuelo"
        );
        assert!(
            !salud_en_ventana,
            "la salud debe bajar ANTES de reconciliar, sin esperar un `None` previo"
        );
        assert!(
            matches!(evento, InputAdmission::Done),
            "en la ventana de reconciliación el evento se descarta, no se inyecta"
        );
        assert!(!boton, "y no se registra un press");
        assert_eq!(
            cache_en_ventana,
            Some(true),
            "control: en la ventana la sesión todavía no se cortó"
        );
        assert!(sano_de_nuevo, "al reconciliar el watch se re-sana");
        assert_eq!(cache, Some(false), "la reconciliación corta la sesión");
        assert!(soltar, "y se pidió soltar los botones");
        drop(bus);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn una_caida_durante_la_reconciliacion_de_un_reemplazo_no_re_sana_la_compuerta() {
        // Mientras la reconciliación de un reemplazo directo está en vuelo, el servicio
        // nuevo se cae: su `NameOwnerChanged(Some → None)` queda buffereado en el stream.
        // Al terminar la reconciliación la compuerta NO puede re-sanarse: el servicio ya no
        // existe y admitir entrada sobre un grant reconciliado contra él sería fail-open.
        //
        // Qué es determinista y qué no. Determinista: con la reconciliación pausada y la caída
        // ya buffereada, la salud es `false` (se afirma en ese instante, no al final). El
        // `store(true)` espurio, en cambio, duraría el tiempo de un `select!` sin ceder: un
        // muestreo desde una tarea no lo ve, así que lo vigila un hilo del SO ([`VigiaDeSalud`])
        // que anota si la salud llegó a leerse `true` desde que se cerró la compuerta. Residual
        // garantizado por CONSTRUCCIÓN y no por prueba: que otra tarea no pueda leer `true` en la
        // ventana entre el drenado y el `store` (no hay `await` en el medio); el vigía lo
        // detecta con muy alta probabilidad, no con certeza.
        //
        // Por qué el muestreo del vigía alcanza (y no hace falta registrar las escrituras).
        // El código DRENA la pérdida ANTES del `store(true)` condicional. Quitar el guard
        // (`dueno_presente`) deja un `store(true)` INCONDICIONAL tras haber consumido ya la
        // pérdida: nadie vuelve a bajar la salud (el `select!` no la ve de nuevo), así que la
        // regresión es un `true` PERSISTENTE, no una transición breve true→false: lo ve el
        // vigía, `esperar_salud_hasta` y `salud_final`. Sólo omitir el drenado entero produciría
        // un `true` breve (el `select!` lo bajaría enseguida); es probabilístico por naturaleza,
        // pero se verificó por mutación que el vigía lo caza (10/10).
        let _env = ENV_LOCK.lock().await;
        let mut bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let arranco_sano = esperar_salud(true).await;

        let dbus = zbus::fdo::DBusProxy::new(bus.servicio.as_ref().unwrap())
            .await
            .unwrap();
        let mut cambios = dbus
            .receive_name_owner_changed_with_args(&[(0, "ar.net.vasak.os.Permissions")])
            .await
            .unwrap();

        // Reemplazo directo con la reconciliación en vuelo (pausada).
        bus.pausar(true);
        let consultas_previas = bus.consultas.load(Ordering::SeqCst);
        bus.reemplazar_dueno().await;
        let en_vuelo = tokio::time::timeout(Duration::from_secs(10), async {
            while bus.consultas.load(Ordering::SeqCst) == consultas_previas {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        // Con la consulta en vuelo la salud ya bajó: desde acá se vigila que no suba.
        let vigia = VigiaDeSalud::iniciar();
        vigia.armar();

        // Durante la reconciliación el servicio nuevo se cae.
        let soltado = bus
            .reemplazo
            .as_ref()
            .unwrap()
            .release_name("ar.net.vasak.os.Permissions")
            .await
            .unwrap();
        // El observador ve el reemplazo y la caída: el segundo cambio ya salió del bus y
        // queda buffereado en el stream del watch mientras `apply` sigue pausado.
        let reemplazo = tokio::time::timeout(Duration::from_secs(10), cambios.next()).await;
        let caida = tokio::time::timeout(Duration::from_secs(10), cambios.next()).await;
        // Instante determinista: caída buffereada y reconciliación aún pausada.
        let salud_con_la_caida_buffereada = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);

        bus.pausar(false);
        // Techo corto: de re-sanarse (el bug) se ve; no se espera un valor final por muestreo.
        let re_sano = esperar_salud_hasta(true, Duration::from_secs(1)).await;
        let vio_sano = vigia.detener();
        let salud_final = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(arranco_sano, "control: el watch arranca sano");
        assert!(en_vuelo, "la reconciliación debía quedar en vuelo");
        assert!(soltado, "control: el servicio nuevo tenía el nombre");
        let reemplazo = reemplazo.unwrap().unwrap();
        let caida = caida.unwrap().unwrap();
        assert!(
            reemplazo.args().unwrap().new_owner().is_some(),
            "control: el primer cambio es el reemplazo"
        );
        assert!(
            caida.args().unwrap().new_owner().is_none(),
            "control: el segundo cambio es la caída del servicio"
        );
        assert!(
            !salud_con_la_caida_buffereada,
            "con la caída buffereada y la reconciliación en vuelo la compuerta sigue cerrada"
        );
        assert!(
            !re_sano && !vio_sano && !salud_final,
            "sin servicio del otro lado la compuerta no puede re-sanarse tras drenar la caída"
        );
        drop(bus);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn una_caida_durante_la_reconciliacion_de_arranque_no_re_sana_la_compuerta() {
        // Igual que el reemplazo directo, pero en el ARRANQUE/retry del watch: la
        // reconciliación inicial está en vuelo cuando el servicio se cae. Su cambio de dueño
        // queda buffereado y la compuerta no puede subir a `true` sobre un grant reconciliado
        // contra un dueño que ya no existe. (Ver el residual por construcción en la prueba del
        // reemplazo.)
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let dbus = zbus::fdo::DBusProxy::new(bus.servicio.as_ref().unwrap())
            .await
            .unwrap();
        let mut cambios = dbus
            .receive_name_owner_changed_with_args(&[(0, "ar.net.vasak.os.Permissions")])
            .await
            .unwrap();

        // La reconciliación de arranque queda en vuelo (pausada), sin reemplazo previo.
        bus.pausar(true);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let en_vuelo = tokio::time::timeout(Duration::from_secs(10), async {
            while bus.consultas.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        let vigia = VigiaDeSalud::iniciar();
        vigia.armar();

        // El servicio se cae durante esa reconciliación.
        bus.soltar_nombre().await;
        let caida = tokio::time::timeout(Duration::from_secs(10), cambios.next()).await;
        let salud_con_la_caida_buffereada = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);

        bus.pausar(false);
        let re_sano = esperar_salud_hasta(true, Duration::from_secs(1)).await;
        let vio_sano = vigia.detener();
        let salud_final = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);

        // Control positivo: el watch sigue vivo y, al volver el servicio, sí re-sana.
        bus.retomar_nombre().await;
        let sana_al_volver = esperar_salud(true).await;
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(
            en_vuelo,
            "la reconciliación de arranque debía quedar en vuelo"
        );
        assert!(
            caida
                .unwrap()
                .unwrap()
                .args()
                .unwrap()
                .new_owner()
                .is_none(),
            "control: el cambio observado es la caída del servicio"
        );
        assert!(
            !salud_con_la_caida_buffereada,
            "con la caída buffereada la compuerta de arranque sigue cerrada"
        );
        assert!(
            !re_sano && !vio_sano && !salud_final,
            "la compuerta de arranque no puede re-sanarse con el servicio caído"
        );
        assert!(
            sana_al_volver,
            "control: con el servicio de vuelta el watch re-sana"
        );
        drop(bus);
    }

    #[tokio::test]
    async fn al_perder_el_duenio_del_servicio_se_sueltan_los_botones_apretados() {
        // Con la salud en `false` la admisión descarta hasta los `release`: sin esta suelta,
        // un botón que el par dejó apretado quedaría trabado en el escritorio.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let arranco_sano = esperar_salud(true).await;
        let soltado_antes = se_pidio_soltar(&release);

        bus.soltar_nombre().await;
        let ciego = esperar_salud(false).await;
        // Positivo con techo: la suelta llega tras bajar la salud.
        let solto = tokio::time::timeout(Duration::from_secs(5), async {
            while !se_pidio_soltar(&release) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(arranco_sano, "control: el watch arranca sano");
        assert!(!soltado_antes, "control: hasta acá nadie pidió soltar");
        assert!(ciego, "la pérdida del dueño deja la compuerta cerrada");
        assert!(solto, "y se pide soltar el botón que quedó apretado");
        drop(bus);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn una_caida_buffereada_en_el_drenado_de_arranque_suelta_los_botones_apretados() {
        // La reconciliación de arranque está en vuelo (pausada) y el servicio se cae: su
        // pérdida de dueño queda buffereada y la consume el DRENADO de arranque, no el
        // `select!`. Con la salud en `false` la admisión descarta hasta los `release`, así
        // que ese drenado tiene que soltar el botón que el par dejó apretado.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let dbus = zbus::fdo::DBusProxy::new(bus.servicio.as_ref().unwrap())
            .await
            .unwrap();
        let mut cambios = dbus
            .receive_name_owner_changed_with_args(&[(0, "ar.net.vasak.os.Permissions")])
            .await
            .unwrap();

        bus.pausar(true);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let en_vuelo = tokio::time::timeout(Duration::from_secs(10), async {
            while bus.consultas.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        let soltado_antes = se_pidio_soltar(&release);

        bus.soltar_nombre().await;
        let caida = tokio::time::timeout(Duration::from_secs(10), cambios.next()).await;
        bus.pausar(false);
        // Positivo con techo: la suelta sale del drenado al terminar la reconciliación.
        let solto = tokio::time::timeout(Duration::from_secs(5), async {
            while !se_pidio_soltar(&release) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        let salud_final = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(
            en_vuelo,
            "la reconciliación de arranque debía quedar en vuelo"
        );
        assert!(!soltado_antes, "control: hasta acá nadie pidió soltar");
        assert!(
            caida
                .unwrap()
                .unwrap()
                .args()
                .unwrap()
                .new_owner()
                .is_none(),
            "control: el cambio observado es la caída del servicio"
        );
        assert!(
            solto,
            "el drenado de arranque que ve la pérdida del dueño debe soltar el botón apretado"
        );
        assert!(
            !salud_final,
            "control: sin servicio la compuerta sigue cerrada"
        );
        drop(bus);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn una_caida_buffereada_en_el_drenado_de_reemplazo_suelta_los_botones_apretados() {
        // Igual, pero en el reemplazo directo: durante su reconciliación (pausada) el
        // servicio nuevo se cae y la pérdida la consume el DRENADO de reemplazo.
        let _env = ENV_LOCK.lock().await;
        let mut bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let arranco_sano = esperar_salud(true).await;
        let dbus = zbus::fdo::DBusProxy::new(bus.servicio.as_ref().unwrap())
            .await
            .unwrap();
        let mut cambios = dbus
            .receive_name_owner_changed_with_args(&[(0, "ar.net.vasak.os.Permissions")])
            .await
            .unwrap();

        bus.pausar(true);
        let consultas_previas = bus.consultas.load(Ordering::SeqCst);
        bus.reemplazar_dueno().await;
        let en_vuelo = tokio::time::timeout(Duration::from_secs(10), async {
            while bus.consultas.load(Ordering::SeqCst) == consultas_previas {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        let soltado_antes = se_pidio_soltar(&release);

        let soltado = bus
            .reemplazo
            .as_ref()
            .unwrap()
            .release_name("ar.net.vasak.os.Permissions")
            .await
            .unwrap();
        let reemplazo = tokio::time::timeout(Duration::from_secs(10), cambios.next()).await;
        let caida = tokio::time::timeout(Duration::from_secs(10), cambios.next()).await;
        bus.pausar(false);
        let solto = tokio::time::timeout(Duration::from_secs(5), async {
            while !se_pidio_soltar(&release) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        let salud_final = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(arranco_sano, "control: el watch arranca sano");
        assert!(
            en_vuelo,
            "la reconciliación del reemplazo debía quedar en vuelo"
        );
        assert!(soltado, "control: el servicio nuevo tenía el nombre");
        assert!(!soltado_antes, "control: hasta acá nadie pidió soltar");
        assert!(
            reemplazo
                .unwrap()
                .unwrap()
                .args()
                .unwrap()
                .new_owner()
                .is_some(),
            "control: el primer cambio es el reemplazo"
        );
        assert!(
            caida
                .unwrap()
                .unwrap()
                .args()
                .unwrap()
                .new_owner()
                .is_none(),
            "control: el segundo cambio es la caída del servicio"
        );
        assert!(
            solto,
            "el drenado de reemplazo que ve la pérdida del dueño debe soltar el botón apretado"
        );
        assert!(
            !salud_final,
            "control: sin servicio la compuerta sigue cerrada"
        );
        drop(bus);
    }

    #[tokio::test]
    async fn un_reemplazo_directo_con_el_maestro_concedido_no_suelta_los_botones() {
        // La suelta es sólo de la pérdida real del dueño: un reemplazo que sigue concediendo
        // (recheck en vuelo) no corta nada y no debe soltar botones.
        let _env = ENV_LOCK.lock().await;
        let mut bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let arranco_sano = esperar_salud(true).await;

        let consultas_previas = bus.consultas.load(Ordering::SeqCst);
        bus.reemplazar_dueno().await;
        let reconsulto = tokio::time::timeout(Duration::from_secs(10), async {
            while bus.consultas.load(Ordering::SeqCst) == consultas_previas {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        let sano_de_nuevo = esperar_salud(true).await;
        let soltado = se_pidio_soltar(&release);
        let boton = tiene_boton_apretado(&*state.lock().await, "a");
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(arranco_sano, "control: el watch arranca sano");
        assert!(reconsulto, "control: el reemplazo reconcilia");
        assert!(sano_de_nuevo, "control: el watch re-sana");
        assert!(
            !soltado,
            "el maestro sigue concediendo: no se sueltan botones"
        );
        assert!(boton, "el botón de la sesión sigue apretado");
        drop(bus);
    }

    #[tokio::test]
    async fn la_senal_del_maestro_input_corta_una_sesion_concedida_que_el_arranque_dejo_viva() {
        // Aísla el camino de la señal: el maestro arranca concediendo, así que la
        // reconciliación de arranque NO corta; sólo `PermissionChanged` puede hacerlo.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        MASTER_WATCH_HEALTHY.store(false, Ordering::SeqCst);
        let watcher = tokio::spawn({
            let state = state.clone();
            async move { watch_master_input_once(&state).await }
        });
        let sano = esperar_salud(true).await;
        let tras_arranque = cache_de(&state, "a").await;
        let soltar_tras_arranque = se_pidio_soltar(&release);

        // El maestro se revoca y el servicio avisa con la señal.
        bus.set_respuesta(false);
        bus.emitir_cambio("input").await;
        let cortado = tokio::time::timeout(Duration::from_secs(10), async {
            while cache_de(&state, "a").await != Some(false) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let soltar = se_pidio_soltar(&release);
        watcher.abort();
        MASTER_WATCH_HEALTHY.store(true, Ordering::SeqCst);

        assert!(sano, "control: el watch se declara sano");
        assert_eq!(
            tras_arranque,
            Some(true),
            "control: el arranque con el maestro concediendo no corta"
        );
        assert!(!soltar_tras_arranque, "control: nada se soltó todavía");
        assert!(
            cortado.is_ok(),
            "la señal de `input` debía cortar la sesión"
        );
        assert!(soltar, "y se pidió soltar los botones");
        drop(bus);
    }

    // ── Brazo vivo del gate: `RECHECK_IN_FLIGHT` ─────────────────────────────────
    //
    // Tras una revocación OÍDA (`PermissionChanged`) la reconciliación consulta el permiso
    // sin el candado, hasta ~1.5s. En esa ventana la salud sigue en `true` (bajarla cortaría
    // un arrastre legítimo en cada señal), así que lo único que cierra el hueco es
    // `RECHECK_IN_FLIGHT`. Estas pruebas pausan `CheckPermission` en el bus de mentira para
    // sostener la ventana abierta sin dormir. Los atomics son globales del proceso: todas
    // toman `ENV_LOCK`.

    /// Deja una reconciliación (`apply_master_input_revocation`) en vuelo: la consulta de
    /// permiso entró al servicio de mentira y está pausada. Devuelve la tarea para esperarla
    /// tras `bus.pausar(false)`.
    async fn recheck_vivo_en_vuelo(
        state: &Arc<Mutex<State>>,
        bus: &BusDePermisos,
    ) -> tokio::task::JoinHandle<()> {
        bus.pausar(true);
        let previas = bus.consultas.load(Ordering::SeqCst);
        let tarea = tokio::spawn({
            let state = state.clone();
            async move { apply_master_input_revocation(&state).await }
        });
        let en_vuelo = tokio::time::timeout(Duration::from_secs(10), async {
            while bus.consultas.load(Ordering::SeqCst) == previas {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        assert!(
            en_vuelo,
            "la consulta de reconciliación debía quedar en vuelo"
        );
        tarea
    }

    /// Termina la reconciliación pausada y espera a que asiente (el flag baja bajo el candado).
    async fn terminar_recheck(bus: &BusDePermisos, tarea: tokio::task::JoinHandle<()>) {
        bus.pausar(false);
        tokio::time::timeout(Duration::from_secs(10), tarea)
            .await
            .expect("la reconciliación debía terminar")
            .unwrap();
    }

    #[tokio::test]
    async fn durante_el_recheck_vivo_un_press_nuevo_no_se_inyecta() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        let tarea = recheck_vivo_en_vuelo(&state, &bus).await;
        let salud = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);
        let evento = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        let boton = tiene_boton_apretado(&*state.lock().await, "a");
        terminar_recheck(&bus, tarea).await;

        assert!(
            salud,
            "control: la ventana del brazo vivo es con salud `true`"
        );
        assert!(
            matches!(evento, InputAdmission::Done),
            "el press nuevo no llega al sink durante el recheck"
        );
        assert!(!boton, "y no queda registrado un botón que nadie suelte");
    }

    #[tokio::test]
    async fn durante_el_recheck_vivo_el_motion_tampoco_se_inyecta() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;

        let tarea = recheck_vivo_en_vuelo(&state, &bus).await;
        let motion =
            admit_input_event(&state, "a", 1, InputEvent::PointerMotion { dx: 3, dy: 4 }).await;
        let soltar = se_pidio_soltar(&release);
        terminar_recheck(&bus, tarea).await;

        assert!(
            matches!(motion, InputAdmission::Done),
            "el motion se descarta durante la ventana"
        );
        assert!(
            !soltar,
            "descartar no es revocar: no se piden sueltas por cada evento"
        );
    }

    #[tokio::test]
    async fn durante_el_recheck_vivo_la_suelta_de_un_boton_sostenido_si_pasa() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");

        let tarea = recheck_vivo_en_vuelo(&state, &bus).await;
        let evento = admit_input_event(&state, "a", 1, boton_izquierdo(false)).await;
        let sigue_apretado = tiene_boton_apretado(&*state.lock().await, "a");
        terminar_recheck(&bus, tarea).await;

        // El inyector de prueba no tiene hilo: `InjectorDied` prueba que llegó al sink.
        assert!(
            matches!(evento, InputAdmission::InjectorDied(1)),
            "la suelta de un sostenido debe inyectarse aunque haya recheck en vuelo"
        );
        assert!(
            !sigue_apretado,
            "y el botón sale de `held_buttons`: no queda trabado"
        );
    }

    #[tokio::test]
    async fn durante_el_recheck_vivo_la_suelta_de_un_boton_no_sostenido_no_se_inyecta() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        let tarea = recheck_vivo_en_vuelo(&state, &bus).await;
        let evento = admit_input_event(&state, "a", 1, boton_izquierdo(false)).await;
        terminar_recheck(&bus, tarea).await;

        assert!(
            matches!(evento, InputAdmission::Done),
            "sólo pasa la suelta de lo que ESTA sesión tiene apretado"
        );
    }

    #[tokio::test]
    async fn un_blip_del_recheck_vivo_no_suelta_el_arrastre_ni_baja_la_salud() {
        // Un `PermissionChanged` que termina en «sigue concedido» (blip, o un grant) durante
        // un arrastre no puede cortarlo: ni bajar la salud, ni soltar los sostenidos.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");

        let tarea = recheck_vivo_en_vuelo(&state, &bus).await;
        let salud_en_ventana = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);
        let soltar_en_ventana = se_pidio_soltar(&release);
        let press_en_ventana = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        terminar_recheck(&bus, tarea).await;

        let salud_final = MASTER_WATCH_HEALTHY.load(Ordering::SeqCst);
        let soltar_final = se_pidio_soltar(&release);
        let apretado = tiene_boton_apretado(&*state.lock().await, "a");
        let cache = cache_de(&state, "a").await;
        let tras = admit_input_event(&state, "a", 1, boton_izquierdo(false)).await;

        assert!(
            salud_en_ventana && salud_final,
            "el brazo vivo no baja `MASTER_WATCH_HEALTHY` (sería el drop-por-blip)"
        );
        assert!(!soltar_en_ventana, "en la ventana no se suelta nada");
        assert!(
            matches!(press_en_ventana, InputAdmission::Done),
            "control: los eventos nuevos sí se descartan en la ventana"
        );
        assert!(
            !soltar_final,
            "un recheck que concluye concedido no suelta el arrastre"
        );
        assert!(apretado, "el botón sostenido sobrevive al blip");
        assert_eq!(cache, Some(true), "la sesión sigue concedida");
        assert!(
            matches!(tras, InputAdmission::InjectorDied(1)),
            "y el arrastre se puede terminar con su suelta"
        );
    }

    #[tokio::test]
    async fn al_asentarse_un_recheck_concedido_la_entrada_nueva_se_reanuda() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        let tarea = recheck_vivo_en_vuelo(&state, &bus).await;
        let en_ventana = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        terminar_recheck(&bus, tarea).await;
        let flag = RECHECK_IN_FLIGHT.load(Ordering::SeqCst);
        let tras = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;

        assert!(
            matches!(en_ventana, InputAdmission::Done),
            "control: bloqueado en la ventana"
        );
        assert!(!flag, "el flag baja al asentar");
        assert!(
            matches!(tras, InputAdmission::InjectorDied(1)),
            "concedido: el press nuevo vuelve a admitirse"
        );
    }

    #[tokio::test]
    async fn al_asentarse_un_recheck_revocado_se_sueltan_los_botones_y_la_entrada_queda_cortada() {
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, release) = state_con_dos_pares(Some(true)).await;
        apretar_boton_en(&mut *state.lock().await, "a");

        let tarea = recheck_vivo_en_vuelo(&state, &bus).await;
        // El maestro se revocó mientras la consulta estaba en vuelo.
        bus.set_respuesta(false);
        let en_ventana = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        let soltar_en_ventana = se_pidio_soltar(&release);
        terminar_recheck(&bus, tarea).await;

        let flag = RECHECK_IN_FLIGHT.load(Ordering::SeqCst);
        let cache = cache_de(&state, "a").await;
        let soltar = se_pidio_soltar(&release);
        let tras = admit_input_event(&state, "a", 1, boton_izquierdo(true)).await;
        let movimiento =
            admit_input_event(&state, "a", 1, InputEvent::PointerMotion { dx: 1, dy: 1 }).await;

        assert!(
            matches!(en_ventana, InputAdmission::Done),
            "control: bloqueado en la ventana"
        );
        assert!(
            !soltar_en_ventana,
            "control: el corte llega al asentar, no antes"
        );
        assert!(!flag, "el flag baja al asentar, también al revocar");
        assert_eq!(cache, Some(false), "el recheck revocado corta la sesión");
        assert!(soltar, "y se pidió soltar los botones sostenidos");
        assert!(
            matches!(tras, InputAdmission::Done) && matches!(movimiento, InputAdmission::Done),
            "con el flag abajo, el gate por grant sigue cortando los eventos nuevos"
        );
    }

    #[tokio::test]
    async fn un_recheck_vivo_sin_canal_no_deja_el_flag_colgado() {
        // El camino de retorno temprano (canal ausente) también baja el flag; si no, el
        // próximo canal arrancaría descartando toda la entrada.
        let _env = ENV_LOCK.lock().await;
        let bus = bus_de_permisos(Some(true)).await;
        let (state, _release) = state_con_dos_pares(Some(true)).await;

        let tarea = recheck_vivo_en_vuelo(&state, &bus).await;
        state.lock().await.channel = None;
        terminar_recheck(&bus, tarea).await;

        assert!(
            !RECHECK_IN_FLIGHT.load(Ordering::SeqCst),
            "el flag no queda colgado"
        );
    }

    #[tokio::test]
    async fn un_recheck_con_el_connect_colgado_concluye_no_disponible() {
        // Un socket que acepta la conexión pero nunca contesta el handshake: el connect de
        // `Connection::system()` queda colgado ANTES de cualquier timeout per-intento.
        let _env = ENV_LOCK.lock().await;
        let dir = scratch_dir("connect-colgado");
        let _escucha = std::os::unix::net::UnixListener::bind(dir.join("colgado")).unwrap();
        let previo = std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS");
        std::env::set_var(
            "DBUS_SYSTEM_BUS_ADDRESS",
            format!("unix:path={}/colgado", dir.display()),
        );

        let veredicto = tokio::time::timeout(
            Duration::from_secs(10),
            crate::permiso::recheck_input_master(""),
        )
        .await;

        match previo {
            Some(v) => std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", v),
            None => std::env::remove_var("DBUS_SYSTEM_BUS_ADDRESS"),
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(veredicto, Ok(crate::permiso::InputPermission::Unavailable)),
            "un connect colgado debe acotarse y concluir Unavailable, no colgar: {veredicto:?}"
        );
    }

    #[tokio::test]
    async fn la_consulta_inicial_con_el_connect_colgado_vence_por_su_propia_espera() {
        // La autorización inicial no tiene cota externa: si el connect al bus quedara fuera
        // del `timeout` de la consulta, nunca settlearía y `input_authorizing` quedaría
        // trabado. Se llama directo con una espera corta: la cota es la propia consulta.
        let _env = ENV_LOCK.lock().await;
        let dir = scratch_dir("connect-colgado-inicial");
        let _escucha = std::os::unix::net::UnixListener::bind(dir.join("colgado")).unwrap();
        let previo = std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS");
        std::env::set_var(
            "DBUS_SYSTEM_BUS_ADDRESS",
            format!("unix:path={}/colgado", dir.display()),
        );

        // El techo de 10s sólo evita colgar la suite si la cota faltara: no se mide el tiempo.
        let resultado = tokio::time::timeout(
            Duration::from_secs(10),
            crate::permiso::query_permission_timeout("input", "", Duration::from_millis(200)),
        )
        .await;

        match previo {
            Some(v) => std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", v),
            None => std::env::remove_var("DBUS_SYSTEM_BUS_ADDRESS"),
        }
        let _ = std::fs::remove_dir_all(&dir);
        let interna = resultado.expect("la consulta debía acotarse sola, no colgar");
        assert!(
            interna.is_err_and(|e| e.contains("no se contestó a tiempo")),
            "un connect colgado debe vencer como `Err` por la espera de la consulta"
        );
    }

    // ── Segunda pantalla: espera acotada de init del helper ─────────────────

    #[tokio::test]
    async fn un_helper_que_muere_poco_despues_de_arrancar_falla_el_arranque() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        // Vivo en el primer chequeo, muerto a los 200 ms: el hueco del chequeo único.
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "sleep 0.2\nexit 1"),
        );
        let (state, _rx) = state_with_paired_session(7);
        start_bridge(&mut *state.lock().await, 7);

        let check = await_screencast_startup(&state, "s1", Duration::from_secs(2)).await;

        assert!(
            matches!(check, screencast::StartupCheck::Died(_)),
            "el helper murió dentro del plazo: tiene que reportarse como muerto"
        );
        assert!(
            !state.lock().await.second_screen.is_active(),
            "el flujo con el helper muerto no queda activo"
        );
    }

    #[tokio::test]
    async fn un_helper_vivo_sobrevive_el_plazo_y_la_espera_no_cuelga() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exec sleep 30"),
        );
        let (state, _rx) = state_with_paired_session(7);
        start_bridge(&mut *state.lock().await, 7);

        let started = std::time::Instant::now();
        let check = await_screencast_startup(&state, "s1", Duration::from_millis(60)).await;
        let elapsed = started.elapsed();

        let active = state.lock().await.second_screen.is_active();
        // Limpieza ANTES de los asserts: si uno falla no queda el `sleep 30` huérfano.
        let _ = state.lock().await.second_screen.stop().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");

        assert!(matches!(check, screencast::StartupCheck::Alive));
        assert!(
            elapsed < Duration::from_secs(1),
            "la espera respeta el plazo acotado: tardó {elapsed:?}"
        );
        assert!(active);
    }

    #[tokio::test]
    async fn sin_flujo_arrancado_la_espera_de_init_devuelve_gone() {
        let (state, _rx) = state_with_paired_session(7);

        let check = await_screencast_startup(&state, "s1", Duration::from_millis(60)).await;

        assert!(matches!(check, screencast::StartupCheck::Gone));
    }

    #[tokio::test]
    async fn confirmar_el_arranque_falla_si_el_helper_muere_poco_despues() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "sleep 0.1\nexit 1"),
        );
        let (_server, connection) = test_connection().await;
        let (state, _rx) = state_with_paired_session(7);
        start_bridge(&mut *state.lock().await, 7);

        let result = confirm_screencast_started(&state, &connection, "s1").await;

        assert!(
            result.is_err(),
            "el arranque no puede dar éxito con el helper muerto"
        );
        assert!(!state.lock().await.second_screen.is_active());
    }

    #[tokio::test]
    async fn si_el_helper_muere_en_el_arranque_se_avisa_al_par_con_screencast_stop() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "sleep 0.1\nexit 1"),
        );
        let (_server, connection) = test_connection().await;
        let (state, mut rx) = state_with_paired_session(7);
        start_bridge(&mut *state.lock().await, 7);

        let result = confirm_screencast_started(&state, &connection, "s1").await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");

        assert!(result.is_err(), "el arranque falla con el helper muerto");
        let mut stop_ids = Vec::new();
        while let Ok(out) = rx.try_recv() {
            if let Outbound::Send(Message::ScreencastStop { id }) = out {
                stop_ids.push(id);
            }
        }
        assert!(
            stop_ids.iter().any(|id| id == "s1"),
            "el par debe recibir ScreencastStop de s1; recibió: {stop_ids:?}"
        );
    }

    #[tokio::test]
    async fn el_recolector_avisa_al_par_con_screencast_stop_si_se_lleva_un_helper_muerto() {
        let _env = screencast::TEST_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper_script(&dir, "exit 1"),
        );
        let (_server, connection) = test_connection().await;
        let (state, mut rx) = state_with_paired_session(7);
        start_bridge(&mut *state.lock().await, 7);

        // El helper sale enseguida; se recolecta con reintentos acotados hasta que el
        // flujo deje de estar activo, sin depender de cuánto tarde en morir.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while state.lock().await.second_screen.is_active() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "el recolector no se llevó el helper muerto a tiempo"
            );
            reap_second_screen(&state, &connection).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");

        assert!(!state.lock().await.second_screen.is_active());
        let mut stop_ids = Vec::new();
        while let Ok(out) = rx.try_recv() {
            if let Outbound::Send(Message::ScreencastStop { id }) = out {
                stop_ids.push(id);
            }
        }
        assert!(
            stop_ids.iter().any(|id| id == "s1"),
            "el recolector debe avisar al par con ScreencastStop de s1; recibió: {stop_ids:?}"
        );
    }

    fn outgoing_pending(sas: &str) -> PairingState {
        PairingState::OutgoingPending {
            sas: sas.to_string(),
            peer_accepted: false,
        }
    }

    #[test]
    fn aceptar_con_el_sas_correcto_avanza_en_un_pareo_saliente() {
        assert!(pairing_confirm_allowed(
            &outgoing_pending("123456"),
            "123456",
            true
        ));
    }

    #[test]
    fn aceptar_con_el_sas_correcto_avanza_en_un_pareo_entrante() {
        let state = PairingState::IncomingPending {
            sas: "654321".to_string(),
        };
        assert!(pairing_confirm_allowed(&state, "654321", true));
    }

    #[test]
    fn aceptar_con_un_sas_distinto_no_avanza_en_un_pareo_saliente() {
        assert!(!pairing_confirm_allowed(
            &outgoing_pending("123456"),
            "000000",
            true
        ));
    }

    #[test]
    fn aceptar_con_un_sas_distinto_no_avanza_en_un_pareo_entrante() {
        let state = PairingState::IncomingPending {
            sas: "654321".to_string(),
        };
        assert!(!pairing_confirm_allowed(&state, "123456", true));
    }

    #[test]
    fn aceptar_con_un_sas_vacio_o_de_otro_largo_no_avanza() {
        assert!(!pairing_confirm_allowed(
            &outgoing_pending("123456"),
            "",
            true
        ));
        assert!(!pairing_confirm_allowed(
            &outgoing_pending("123456"),
            "12345",
            true
        ));
        assert!(!pairing_confirm_allowed(
            &outgoing_pending("123456"),
            "1234567",
            true
        ));
    }

    #[test]
    fn aceptar_sin_sas_pendiente_no_avanza_en_ningun_estado() {
        let sin_sas = [
            PairingState::Idle,
            PairingState::OutgoingCommitted,
            PairingState::OutgoingConfirmed {
                sas: "123456".to_string(),
            },
            PairingState::IncomingCommitted {
                commitment: "abc".to_string(),
            },
        ];
        for state in &sin_sas {
            assert!(
                !pairing_confirm_allowed(state, "123456", true),
                "un accept en {state:?} no debe avanzar"
            );
            assert!(!pairing_confirm_allowed(state, "", true));
        }
    }

    #[test]
    fn rechazar_siempre_avanza_en_cualquier_estado() {
        let estados = [
            PairingState::Idle,
            PairingState::OutgoingCommitted,
            outgoing_pending("123456"),
            PairingState::OutgoingConfirmed {
                sas: "123456".to_string(),
            },
            PairingState::IncomingCommitted {
                commitment: "abc".to_string(),
            },
            PairingState::IncomingPending {
                sas: "654321".to_string(),
            },
        ];
        for state in &estados {
            assert!(pairing_confirm_allowed(state, "000000", false));
            assert!(pairing_confirm_allowed(state, "", false));
        }
    }
}
