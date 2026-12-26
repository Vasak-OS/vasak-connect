//! Inyectar en el escritorio la entrada que manda el teléfono (KVM).
//!
//! # Qué hace
//!
//! El teléfono manda eventos de entrada **semánticos** por el canal pareado
//! ([`wire::InputEvent`]): mover el puntero esto, apretar tal botón, hacer scroll.
//! Acá se traducen a los protocolos de entrada virtual de wlroots/Wayfire y se los
//! aplica sobre el compositor. Es el inyector de la punta Linux/Wayland; otra
//! plataforma (Windows, macOS) traería el suyo sin tocar el contrato de red.
//!
//! # Dos protocolos, dos cortes
//!
//! El puntero va por `zwlr_virtual_pointer_v1`: movimiento relativo, botones y
//! scroll, sin estado previo. Eso es lo que entrega este módulo, **completo**.
//!
//! El teclado (`zwp_virtual_keyboard_v1`) es un segundo corte a propósito. A
//! diferencia del puntero, exige **subir un keymap xkb** al compositor por un
//! descriptor de archivo (como hace `wtype`, y como ya hace
//! `vasak-press-and-hold`): generar el mapa, escribirlo en un `memfd`
//! terminado en NUL —un cero de menos y el compositor se queda con la distribución
//! de la sesión y las teclas significan otra cosa, un error que ya mordió en
//! producción— y mantener el mapeo de códigos. Es materia sensible («escribir
//! teclas en cualquier ventana», la gravedad más alta del filtro de globales) y
//! merece su propio PR con su propia revisión. El contrato de red ya transporta
//! [`wire::InputEvent::Key`] y [`wire::InputEvent::Text`] desde la versión 5 para
//! no volver a subir `PROTOCOL_VERSION`; mientras tanto el inyector los **descarta
//! sin romper** (decisión 2: lo no disponible se muestra así, nunca roto).
//!
//! # Por qué un hilo propio
//!
//! La entrada es un **flujo** de alta frecuencia (el puntero se mueve de a muchos
//! eventos). El cliente Wayland es síncrono y bloqueante por naturaleza, así que
//! vive en un hilo dedicado que posee la conexión y el puntero virtual; el canal
//! le pasa los eventos por un `mpsc` **acotado** (un pico se descarta en vez de
//! encolarse sin fin, ver [`INJECTOR_QUEUE_CAPACITY`]). Así no se bloquea el runtime de Tokio
//! (regla de async del taller) ni se abre una conexión al compositor hasta que de
//! verdad hace falta.
//!
//! # Puerta de sistema
//!
//! Que el compositor **ofrezca** el manager de puntero virtual depende del filtro
//! de globales de VasakOS (`libpermisos-globales`, decisión 4): hasta que
//! `/usr/bin/vasak-connect` esté en su allowlist, el global no aparece y
//! [`InputInjector::spawn`] falla limpio. No es un error de acá: es la primera de
//! las dos puertas del diseño, y vive en otro repo (`vasak-wayfire-plugins`).

use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::Instant;

use tracing::debug;
use vasak_connect_protocol::wire::{InputEvent, PointerButton};
use wayland_client::backend::WaylandError;
use wayland_client::protocol::{wl_pointer, wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};
use wayland_protocols_wlr::virtual_pointer::v1::client::{
    zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1,
    zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1,
};

/// El código de botón de `linux/input-event-codes.h` que corresponde a un botón
/// abstracto del contrato. El protocolo wlr toma estos números crudos; traducir
/// acá —y no en el cable— evita que un par mande un código arbitrario.
///
/// Puro y aislado para probar el mapeo sin compositor, igual que `login1_method`
/// o `mpris_method` del lado del protocolo.
pub fn linux_button_code(button: PointerButton) -> u32 {
    match button {
        // BTN_LEFT / BTN_RIGHT / BTN_MIDDLE.
        PointerButton::Left => 0x110,
        PointerButton::Right => 0x111,
        PointerButton::Middle => 0x112,
    }
}

/// El bit que representa un botón del puntero en la máscara durable de sueltas
/// forzadas. Un bit por botón alcanza: el contrato sólo transporta left/right/middle
/// ([`PointerButton`]). Puro y aislado, como [`linux_button_code`].
pub fn button_bit(button: PointerButton) -> u8 {
    match button {
        PointerButton::Left => 1 << 0,
        PointerButton::Right => 1 << 1,
        PointerButton::Middle => 1 << 2,
    }
}

/// Cuántas unidades de eje vale un paso de rueda. El valor histórico de un
/// *detent* de scroll en el protocolo de puntero de Wayland; el teléfono manda
/// pasos enteros y acá se llevan a esas unidades.
const SCROLL_STEP: f64 = 15.0;

/// El valor de eje (en unidades del compositor) para una cantidad de pasos de
/// rueda. Puro, para probar la escala sin compositor.
pub fn axis_value(steps: i32) -> f64 {
    steps as f64 * SCROLL_STEP
}

/// El tope por evento para un delta de puntero o un paso de scroll. Un touchpad
/// normal manda deltas chicos; esto sólo frena un pico hostil (un par que manda
/// un salto enorme para tirar el puntero a un rincón o scrollear de golpe).
pub const MAX_POINTER_DELTA: i32 = 2000;

/// Acota un delta de puntero —o un paso de scroll— al rango sano por evento,
/// antes de pasarlo al compositor. Puro, para probar la cota sin compositor.
pub fn clamp_delta(v: i32) -> i32 {
    v.clamp(-MAX_POINTER_DELTA, MAX_POINTER_DELTA)
}

/// Cuenta de los botones del puntero que están apretados. Sirve para soltarlos si
/// el canal se cierra con un botón a medio apretar: sin esto, un `PointerButton`
/// con `pressed: true` sin su release deja el botón trabado en el compositor (un
/// arrastre eterno).
///
/// El set y el cálculo de las sueltas son puros: qa los prueba sin compositor,
/// igual que [`linux_button_code`] o [`axis_value`].
#[derive(Default)]
pub struct PressedButtons {
    codes: std::collections::BTreeSet<u32>,
}

impl PressedButtons {
    /// Anota el cambio de un botón: apretado lo agrega, soltado lo saca.
    pub fn apply(&mut self, code: u32, pressed: bool) {
        if pressed {
            self.codes.insert(code);
        } else {
            self.codes.remove(&code);
        }
    }

    /// Los códigos que siguen apretados, en orden ascendente, para soltarlos al
    /// cerrar el canal.
    pub fn pending_releases(&self) -> Vec<u32> {
        self.codes.iter().copied().collect()
    }

    /// Si queda algún botón apretado. Del lado del canal decide, por sesión, si al
    /// cerrarla, reemplazarla o resetearle el grant hay que pedir una suelta —sin
    /// mirar el cache de autorización, que una revocación o un reemplazo pueden
    /// dejar en `None` con un botón todavía apretado—.
    pub fn any_pressed(&self) -> bool {
        !self.codes.is_empty()
    }

    /// Si un código concreto sigue apretado, para soltar sólo lo que está apretado
    /// al honrar una suelta forzada.
    pub fn is_pressed(&self, code: u32) -> bool {
        self.codes.contains(&code)
    }

    /// Olvida todos los botones apretados, tras soltarlos. Se usa después de una
    /// suelta explícita ([`InjectorCmd::ReleaseAll`]) para no volver a soltar lo ya
    /// soltado en la siguiente.
    pub fn clear(&mut self) {
        self.codes.clear();
    }
}

/// Tope de eventos en vuelo hacia el hilo de inyección. El puntero es un **flujo**
/// de alta frecuencia; si el compositor se traba en `flush`, sin tope la cola
/// crecería sin límite y se comería la memoria. Con tope, un pico se **descarta**
/// (en un flujo de puntero, perder un delta intermedio es inocuo), nunca se encola
/// sin fin. La suelta de botones ([`InjectorCmd::ReleaseAll`]) **no** puede
/// perderse por cola llena: va por un camino aparte (la bandera de `InjectorSink`).
const INJECTOR_QUEUE_CAPACITY: usize = 1024;

/// Las órdenes internas que recibe el hilo de inyección. Un enum propio, no el
/// [`InputEvent`] del contrato de red: así se puede mandar la orden de **soltar
/// todo** sin ensuciar el contrato ni esperar a que muera el hilo.
enum InjectorCmd {
    /// Un evento de entrada para aplicar sobre el puntero virtual, con la **época de
    /// suelta** vigente al encolarlo. Una pulsación cuya época quedó atrás de una
    /// revocación ([`InjectorSink::request_release_all`]) es obsoleta: el hilo la
    /// descarta en vez de volver a apretar el botón después de haber soltado.
    Event { event: InputEvent, epoch: u64 },
    /// Soltar todos los botones que el par dejó apretados, ya. Se manda cuando la
    /// sesión se cierra, el par se desparea o se deniega el permiso `input`: sin
    /// esto, un botón apretado al desconectarse el teléfono quedaría trabado en el
    /// compositor (arrastre eterno) hasta que muriera el hilo.
    ReleaseAll,
}

/// Qué pasó al empujarle un evento al inyector. Distingue **descartar** (la cola
/// está llena: el inyector sigue vivo, el evento se pierde sin consecuencia) de
/// **inyector muerto** (el `Receiver` se soltó porque el hilo terminó): sólo lo
/// segundo obliga a recrearlo. Puro y medible, para decidir sin compositor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// El evento entró en la cola del inyector.
    Sent,
    /// La cola estaba llena: el evento se descartó, pero el inyector sigue vivo.
    Dropped,
    /// El hilo del inyector terminó (se soltó el `Receiver`): hay que recrearlo.
    InjectorGone,
}

impl SendOutcome {
    /// Si el inyector sobrevive a este envío. Un descarte por cola llena **no** lo
    /// mata; sólo `InjectorGone` obliga a olvidarlo y recrearlo.
    pub fn injector_survives(self) -> bool {
        !matches!(self, SendOutcome::InjectorGone)
    }
}

/// Clasifica el resultado de un `try_send` acotado en un [`SendOutcome`]. Puro,
/// para probar el descarte y la detección de inyector muerto sin compositor.
fn classify_try_send<T>(res: Result<(), TrySendError<T>>) -> SendOutcome {
    match res {
        Ok(()) => SendOutcome::Sent,
        Err(TrySendError::Full(_)) => SendOutcome::Dropped,
        Err(TrySendError::Disconnected(_)) => SendOutcome::InjectorGone,
    }
}

/// Decide, del lado del hilo, si en esta iteración hay que soltar todos los
/// botones: porque llegó la orden explícita, o porque la bandera durable quedó
/// puesta (su despertador se perdió por cola llena, pero la suelta no se pierde).
/// Puro, para probar que la suelta **sobrevive** al descarte acotado.
fn should_release_all(flag_was_set: bool, cmd_is_release: bool) -> bool {
    flag_was_set || cmd_is_release
}

/// Un extremo por donde empujarle órdenes al inyector, sin tomar el candado del
/// estado. Clonar es barato. Lleva la bandera de **soltar todo**, que es durable:
/// aunque la cola acotada esté llena y el despertador se descarte, el hilo ve la
/// bandera en la próxima iteración y suelta igual.
#[derive(Clone)]
pub struct InjectorSink {
    events: SyncSender<InjectorCmd>,
    release: Arc<AtomicBool>,
    /// La **época de suelta**: [`InjectorSink::request_release_all`] la incrementa
    /// para marcar una frontera. Toda pulsación encolada con una época anterior es
    /// obsoleta —precede a la revocación— y el hilo la descarta, así una pulsación
    /// vieja no vuelve a apretar un botón después de soltar.
    release_epoch: Arc<AtomicU64>,
    /// Máscara durable de las **sueltas** que la cola acotada descartó por estar
    /// llena: un `pressed: false` perdido dejaría el botón trabado, así que se
    /// registra acá y el hilo lo suelta en la próxima iteración, aunque su evento
    /// nunca haya entrado en la cola. El movimiento y las **pulsaciones** sí pueden
    /// descartarse: no mantienen ningún botón apretado.
    force_release: Arc<AtomicU8>,
}

impl InjectorSink {
    /// Empuja un evento al inyector sin esperar. Si la cola está llena, lo
    /// **descarta** (flujo de puntero: un delta de más no importa) y lo informa;
    /// sólo si el hilo murió devuelve [`SendOutcome::InjectorGone`].
    ///
    /// Una **suelta** de botón es la excepción: si se descarta por cola llena, se
    /// registra en la máscara durable [`InjectorSink::force_release`] para que el
    /// hilo la honre igual; perderla dejaría el botón trabado.
    pub fn send_event(&self, event: InputEvent) -> SendOutcome {
        // Los bits del botón se calculan **antes** de mover el evento a la cola: el de la
        // suelta para registrarlo si el envío se descarta, el de la pulsación para
        // limpiarlo si el envío entra.
        let (dropped_release_bit, delivered_press_bit) = match &event {
            InputEvent::PointerButton {
                button,
                pressed: false,
            } => (Some(button_bit(*button)), None),
            InputEvent::PointerButton {
                button,
                pressed: true,
            } => (None, Some(button_bit(*button))),
            _ => (None, None),
        };
        let epoch = self.release_epoch.load(Ordering::SeqCst);
        let outcome = classify_try_send(self.events.try_send(InjectorCmd::Event { event, epoch }));
        match outcome {
            // Una SUELTA descartada dejaría el botón trabado: se registra en la máscara
            // durable para honrarla igual. Una pulsación descartada no toca nada (perderla
            // no traba).
            SendOutcome::Dropped => {
                if let Some(bit) = dropped_release_bit {
                    self.force_release.fetch_or(bit, Ordering::SeqCst);
                }
            }
            // Una PULSACIÓN entregada supera a una suelta descartada previa del mismo
            // botón: el botón vuelve a estar apretado a propósito, así que se limpia su bit
            // de la máscara durable. Si no se limpiara, la reconciliación al drenar soltaría
            // un botón que el par dejó apretado. Una suelta posterior que se descarte volverá
            // a setear el bit.
            SendOutcome::Sent => {
                if let Some(bit) = delivered_press_bit {
                    self.force_release.fetch_and(!bit, Ordering::SeqCst);
                }
            }
            SendOutcome::InjectorGone => {}
        }
        outcome
    }

    /// Pide soltar todos los botones apretados. **No se pierde** aunque la cola
    /// esté llena: primero marca la bandera durable (que el hilo mira en cada
    /// iteración) y recién después intenta despertar al hilo con una orden; si ese
    /// despertador no entra por cola llena, la bandera lo cubre.
    pub fn request_release_all(&self) {
        // Mover la frontera de época **primero**: toda pulsación ya encolada queda con
        // una época anterior y el hilo la descarta en vez de volver a apretar el botón
        // después de esta suelta (una revocación no debe reabrirse con input viejo).
        self.release_epoch.fetch_add(1, Ordering::SeqCst);
        // El orden importa: la bandera se pone **antes** de intentar encolar, para
        // que el hilo nunca procese el despertador sin ver la bandera.
        self.release.store(true, Ordering::SeqCst);
        let _ = self.events.try_send(InjectorCmd::ReleaseAll);
    }
}

/// El inyector de entrada: un hilo que posee la conexión Wayland y el puntero
/// virtual, alimentado por una cola **acotada** de órdenes.
///
/// Se crea con [`InputInjector::spawn`] recién cuando hay un evento que inyectar y
/// el permiso está concedido. [`InputInjector::sink`] da un extremo clonable por
/// donde empujarle órdenes sin tomar el candado del estado. Al soltar el inyector
/// (cerrar el canal), el hilo termina solo: el `recv` corta y el bucle sale,
/// soltando primero los botones que quedaron apretados.
///
/// Cada inyector lleva una **generación** incremental: cuando dos envíos
/// concurrentes fallan sobre un `Sender` viejo y entre medio otra tarea ya recreó
/// el inyector, la generación evita que el segundo fallo olvide al inyector nuevo
/// (vivo). La compara [`crate::channel`] contra la del inyector actual.
pub struct InputInjector {
    sink: InjectorSink,
    generation: u64,
    // El handle del hilo de inyección. Mantenerlo vivo no lo **une**: soltar un
    // `JoinHandle` desacopla el hilo, no espera a que termine. El hilo igual
    // termina solo cuando se cierra el `SyncSender` de arriba (al soltar el
    // inyector) y su `recv` corta. Se conserva para poder unirlo en el futuro si
    // hiciera falta, no porque soltarlo frene el hilo.
    _worker: std::thread::JoinHandle<()>,
}

/// Los globals que el inyector necesita del compositor: el seat y el manager de
/// puntero virtual. Se juntan en un `roundtrip` del registro.
#[derive(Default)]
struct Globals {
    seat: Option<wl_seat::WlSeat>,
    manager: Option<ZwlrVirtualPointerManagerV1>,
}

impl InputInjector {
    /// Conecta al compositor, bindea el puntero virtual y arranca el hilo.
    ///
    /// Falla —sin pánico— si no hay `WAYLAND_DISPLAY`, si el compositor no ofrece
    /// el manager (la puerta del filtro de globales todavía no habilitó a este
    /// binario) o si la conexión se cae en el camino. El que llama trata el error
    /// como «no se puede inyectar» y reintenta con backoff, no en cada evento.
    ///
    /// `generation` es la generación que [`crate::channel`] reservó para este
    /// inyector: queda grabada acá para que un olvido tardío no pise un inyector
    /// nuevo de otra generación.
    pub fn spawn(generation: u64) -> Result<Self, String> {
        let connection = Connection::connect_to_env()
            .map_err(|e| format!("no se pudo conectar al compositor: {e}"))?;
        let display = connection.display();
        let mut queue: EventQueue<Globals> = connection.new_event_queue();
        let handle = queue.handle();
        display.get_registry(&handle, ());

        let mut globals = Globals::default();
        queue
            .roundtrip(&mut globals)
            .map_err(|e| format!("no se pudo leer la lista de protocolos: {e}"))?;

        let manager = globals.manager.ok_or(
            "el compositor no ofrece zwlr_virtual_pointer_manager_v1: \
             el filtro de globales todavía no habilita a este binario",
        )?;
        // El seat es opcional en el protocolo (el compositor elige si es `None`),
        // pero si lo tenemos se lo pasamos para que el puntero quede en el correcto.
        let pointer = manager.create_virtual_pointer(globals.seat.as_ref(), &handle, ());
        flush_retrying(&connection)
            .map_err(|e| format!("no se pudo crear el puntero virtual: {e}"))?;

        let (events, rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(INJECTOR_QUEUE_CAPACITY);
        let release = Arc::new(AtomicBool::new(false));
        let release_epoch = Arc::new(AtomicU64::new(0));
        let force_release = Arc::new(AtomicU8::new(0));
        let release_worker = release.clone();
        let epoch_worker = release_epoch.clone();
        let force_worker = force_release.clone();
        let worker = std::thread::Builder::new()
            .name("vasak-connect-input".into())
            .spawn(move || {
                run_injector(
                    connection,
                    queue,
                    pointer,
                    rx,
                    release_worker,
                    epoch_worker,
                    force_worker,
                )
            })
            .map_err(|e| format!("no se pudo arrancar el hilo de inyección: {e}"))?;

        Ok(Self {
            sink: InjectorSink {
                events,
                release,
                release_epoch,
                force_release,
            },
            generation,
            _worker: worker,
        })
    }

    /// Un inyector sin compositor para las pruebas de `channel`: la bandera
    /// de suelta queda a la vista para comprobar si se pidió soltar los botones.
    #[cfg(test)]
    pub(crate) fn for_test(generation: u64) -> (Self, Arc<AtomicBool>) {
        let (events, _rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(INJECTOR_QUEUE_CAPACITY);
        let release = Arc::new(AtomicBool::new(false));
        let injector = Self {
            sink: InjectorSink {
                events,
                release: release.clone(),
                release_epoch: Arc::new(AtomicU64::new(0)),
                force_release: Arc::new(AtomicU8::new(0)),
            },
            generation,
            _worker: std::thread::spawn(|| {}),
        };
        (injector, release)
    }

    /// Un extremo clonable por donde empujarle órdenes al inyector. Clonar es
    /// barato y no toma ningún candado: la cola arma la orden y la manda sin
    /// esperar.
    pub fn sink(&self) -> InjectorSink {
        self.sink.clone()
    }

    /// La generación de este inyector, para que [`crate::channel`] no olvide un
    /// inyector nuevo por el fallo de un `Sender` de uno viejo.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// Cuánto espera cada `poll` a que el socket acepte escritura antes de reintentar un
/// `flush` que dio `WouldBlock`, para no quemar CPU en el bucle de reintento. Es el
/// tope de **una** espera, no del reintento entero: ese lo acota
/// [`FLUSH_TOTAL_DEADLINE`]. Un timeout o una interrupción del `poll` vuelven al
/// reintento, que re-evalúa el `flush`.
const FLUSH_WRITABLE_TIMEOUT_MS: libc::c_int = 100;

/// Tope **total** del reintento de `flush` ante `WouldBlock`. Un compositor colgado
/// puede no volver a aceptar escritura nunca; sin este tope el hilo giraría para
/// siempre reintentando y nunca volvería a `rx.recv()`, con lo que un `ReleaseAll` o
/// una revocación encolados jamás se procesarían (regresión de liveness que
/// introdujo el reintento). Pasado el tope, el `flush` devuelve el `WouldBlock` como
/// terminal: el hilo termina y el canal recrea el inyector.
const FLUSH_TOTAL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// Espera (acotada) a que el fd acepte escritura. El hilo es síncrono y propio, así
/// que puede bloquear sin tocar el runtime de Tokio.
fn wait_writable(fd: BorrowedFd<'_>) {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `pfd` es un `pollfd` válido en la pila; `poll` sólo lo lee y escribe
    // `revents`, y no retiene el puntero tras volver.
    unsafe {
        libc::poll(&mut pfd as *mut libc::pollfd, 1, FLUSH_WRITABLE_TIMEOUT_MS);
    }
}

/// Vacía la conexión reintentando ante `WouldBlock`. El compositor puede aplicar
/// contrapresión (su buffer de recepción se llena): `wayland-backend` documenta ese
/// `WouldBlock` como **reintentable**, no como conexión caída. En vez de terminar la
/// inyección y descartar lo pendiente, se espera a que el socket acepte escritura y
/// se reintenta, **hasta** [`FLUSH_TOTAL_DEADLINE`]: pasado ese tope se devuelve el
/// `WouldBlock` como terminal, para que el hilo salga y vuelva a procesar la cola en
/// vez de girar para siempre. Cualquier **otro** error sí es terminal y se devuelve.
fn flush_retrying(connection: &Connection) -> Result<(), WaylandError> {
    let deadline = Instant::now() + FLUSH_TOTAL_DEADLINE;
    loop {
        match connection.flush() {
            Ok(()) => return Ok(()),
            Err(WaylandError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(WaylandError::Io(e));
                }
                wait_writable(connection.as_fd());
            }
            Err(other) => return Err(other),
        }
    }
}

/// Suelta los botones marcados en una máscara de **sueltas forzadas** (las que una
/// cola llena descartó, ver [`InjectorSink::force_release`]), **sólo** los que siguen
/// apretados. Devuelve la máscara de los que realmente soltó, para que el que llama
/// limpie de la bandera **sólo** esos: un botón cuyo press todavía no aterrizó
/// conserva su bit y se suelta en la iteración en que el press llega.
fn release_forced(
    pointer: &ZwlrVirtualPointerV1,
    pressed: &mut PressedButtons,
    mask: u8,
    time: u32,
) -> u8 {
    let mut honored = 0u8;
    for button in [
        PointerButton::Left,
        PointerButton::Right,
        PointerButton::Middle,
    ] {
        let bit = button_bit(button);
        if mask & bit == 0 {
            continue;
        }
        let code = linux_button_code(button);
        if pressed.is_pressed(code) {
            pointer.button(time, code, wl_pointer::ButtonState::Released);
            pointer.frame();
            pressed.apply(code, false);
            honored |= bit;
        }
    }
    honored
}

/// Suelta todos los botones que siguen apretados y vacía el registro, para no
/// volver a soltarlos en la próxima suelta. Compartido entre la suelta explícita
/// ([`InjectorCmd::ReleaseAll`]) y la de salida del bucle.
fn release_pressed(pointer: &ZwlrVirtualPointerV1, pressed: &mut PressedButtons, time: u32) {
    for code in pressed.pending_releases() {
        pointer.button(time, code, wl_pointer::ButtonState::Released);
        pointer.frame();
    }
    pressed.clear();
}

/// Suelta explícita (llegó la orden [`InjectorCmd::ReleaseAll`] o quedó puesta la
/// bandera durable, cuyo despertador se perdió por cola llena). Devuelve `true` si al
/// soltar se cayó la conexión con el compositor y hay que terminar el hilo.
fn handle_release_all(
    flag_was_set: bool,
    cmd_is_release: bool,
    pointer: &ZwlrVirtualPointerV1,
    pressed: &mut PressedButtons,
    connection: &Connection,
    time: u32,
) -> bool {
    if !should_release_all(flag_was_set, cmd_is_release) {
        return false;
    }
    release_pressed(pointer, pressed, time);
    if let Err(err) = flush_retrying(connection) {
        debug!(error = %err, "se cayó la conexión con el compositor al soltar: termina la inyección");
        return true;
    }
    false
}

/// Honra las sueltas que la cola llena descartó: la máscara durable marca qué botones
/// soltar ahora, aunque su `pressed: false` nunca haya entrado en la cola. Sin esto, un
/// botón apretado quedaría trabado en el compositor. **No** se limpia con `swap(0)`: se
/// limpian sólo los bits que de verdad se soltaron, así el bit de un botón cuyo press
/// todavía no aterrizó persiste hasta la iteración en que el press llega y recién ahí se
/// suelta (si se limpiara todo, esa suelta se perdería). Devuelve `true` si al soltar se
/// cayó la conexión con el compositor y hay que terminar el hilo.
fn handle_forced_releases(
    pointer: &ZwlrVirtualPointerV1,
    pressed: &mut PressedButtons,
    force_release: &AtomicU8,
    connection: &Connection,
    time: u32,
) -> bool {
    let pending = force_release.load(Ordering::SeqCst);
    if pending == 0 {
        return false;
    }
    let honored = release_forced(pointer, pressed, pending, time);
    if honored != 0 {
        force_release.fetch_and(!honored, Ordering::SeqCst);
        if let Err(err) = flush_retrying(connection) {
            debug!(error = %err, "se cayó la conexión con el compositor al soltar forzado: termina la inyección");
            return true;
        }
    }
    false
}

/// Aplica un comando sobre el puntero virtual. Devuelve `true` si el hilo tiene que
/// terminar (se cayó la conexión con el compositor al soltar o al vaciar).
///
/// La **suelta explícita** (orden [`InjectorCmd::ReleaseAll`] o bandera durable, cuyo
/// despertador se perdió por cola llena) es inmediata, por comando: una revocación no
/// puede esperar al drenado de la cola. Las sueltas **forzadas** por descarte
/// ([`InjectorSink::force_release`]), en cambio, las reconcilia el bucle al drenar, no
/// acá: ver [`run_injector`].
fn process_command(
    cmd: InjectorCmd,
    pointer: &ZwlrVirtualPointerV1,
    pressed: &mut PressedButtons,
    connection: &Connection,
    release_flag: &AtomicBool,
    release_epoch: &AtomicU64,
    time: u32,
) -> bool {
    // Suelta explícita: la orden llegó, o la bandera durable quedó puesta (su
    // despertador se perdió por cola llena). En cualquier caso se suelta todo ya.
    let flag_was_set = release_flag.swap(false, Ordering::SeqCst);
    let cmd_is_release = matches!(cmd, InjectorCmd::ReleaseAll);
    if handle_release_all(
        flag_was_set,
        cmd_is_release,
        pointer,
        pressed,
        connection,
        time,
    ) {
        return true;
    }

    let (event, epoch) = match cmd {
        InjectorCmd::Event { event, epoch } => (event, epoch),
        // Ya se soltó todo arriba; el despertador no trae evento propio.
        InjectorCmd::ReleaseAll => return false,
    };

    match event {
        InputEvent::PointerMotion { dx, dy } => {
            pointer.motion(time, clamp_delta(dx) as f64, clamp_delta(dy) as f64);
            pointer.frame();
        }
        InputEvent::PointerButton {
            button,
            pressed: is_down,
        } => {
            let code = linux_button_code(button);
            // Descartar una PULSACIÓN obsoleta: encolada antes de una frontera de
            // suelta (una revocación movió la época). Reaplicarla volvería a apretar
            // el botón después de haberlo soltado. Una SUELTA siempre se aplica: no
            // puede dejar un botón trabado.
            if is_down && epoch < release_epoch.load(Ordering::SeqCst) {
                return false;
            }
            pressed.apply(code, is_down);
            let state = if is_down {
                wl_pointer::ButtonState::Pressed
            } else {
                wl_pointer::ButtonState::Released
            };
            pointer.button(time, code, state);
            pointer.frame();
        }
        InputEvent::PointerScroll { dx, dy } => {
            let (dx, dy) = (clamp_delta(dx), clamp_delta(dy));
            if dy != 0 {
                pointer.axis(time, wl_pointer::Axis::VerticalScroll, axis_value(dy));
            }
            if dx != 0 {
                pointer.axis(time, wl_pointer::Axis::HorizontalScroll, axis_value(dx));
            }
            pointer.frame();
        }
        // Segundo corte: el teclado necesita subir un keymap xkb. El contrato
        // ya transporta estos eventos; el inyector todavía no los aplica.
        InputEvent::Key { .. } | InputEvent::Text { .. } => {
            debug!("inyección de teclado todavía no implementada: se descarta");
            return false;
        }
    }
    if let Err(err) = flush_retrying(connection) {
        debug!(error = %err, "se cayó la conexión con el compositor: termina la inyección");
        return true;
    }
    false
}

/// El bucle del hilo de inyección: recibe órdenes y las aplica sobre el puntero
/// virtual hasta que se cierra el canal (se soltó el inyector) o el compositor se
/// cae. Posee la conexión, la cola y el puntero para que vivan lo que vive el hilo.
///
/// `release_flag` es la señal durable de **soltar todo**: aunque el despertador
/// [`InjectorCmd::ReleaseAll`] se descarte por cola llena, la bandera se mira en
/// cada iteración, así un botón apretado nunca queda trabado por un descarte.
///
/// `release_epoch` marca la frontera de la última revocación: una pulsación encolada
/// con una época anterior es obsoleta y se descarta (no vuelve a apretar tras soltar).
/// `force_release` lleva las sueltas que la cola llena descartó, que el hilo honra
/// igual para que un `pressed: false` perdido no deje el botón trabado.
fn run_injector(
    connection: Connection,
    // La cola de eventos del cliente Wayland. No se despacha: este inyector es de
    // **sólo escritura** (crea el puntero virtual y le manda movimientos/botones;
    // ningún objeto que bindea le manda eventos que importen, ver `empty_dispatch`).
    // Se conserva para que la conexión y los objetos vivan lo que vive el hilo.
    _event_queue: EventQueue<Globals>,
    pointer: ZwlrVirtualPointerV1,
    rx: Receiver<InjectorCmd>,
    release_flag: Arc<AtomicBool>,
    release_epoch: Arc<AtomicU64>,
    force_release: Arc<AtomicU8>,
) {
    let start = Instant::now();
    // El protocolo pide una marca de tiempo monotónica en milisegundos; los ms
    // desde que arrancó el hilo alcanzan. `as u32` los trunca, así que el contador
    // da la vuelta a ~49 días de corrida continua; el compositor usa estas marcas
    // sólo como relativas y tolera el salto, rarísimo en la práctica.
    let now = |start: &Instant| start.elapsed().as_millis() as u32;

    // Los botones que el par dejó apretados. Si el canal se cierra con un botón a
    // medio apretar hay que soltarlo (ver [`PressedButtons`]), o queda un arrastre
    // eterno en el compositor.
    let mut pressed_buttons = PressedButtons::default();

    // El bucle drena la cola antes de reconciliar las sueltas forzadas: una ráfaga de
    // eventos se aplica entera y recién cuando la cola queda vacía se honra
    // `force_release` contra el estado final. Así la máscara (un bit por botón) nunca
    // suelta "temprano" contra una pulsación intermedia de la misma ráfaga —el caso en
    // que `pulsar, soltar, pulsar, soltar` con las dos sueltas descartadas funde ambas en
    // un bit y, honrando al tope de cada iteración, soltaba la primera pulsación y limpiaba
    // el bit antes de que llegara la segunda, dejando el botón trabado—.
    // Bloquear por el próximo comando. Si el canal se cerró (se soltó el inyector), el
    // `while let` corta y se sale a la suelta final como hasta ahora.
    'main: while let Ok(mut cmd) = rx.recv() {
        // Drenar: aplicar todo lo disponible ahora mismo. La suelta explícita (orden
        // ReleaseAll o bandera durable) sigue siendo inmediata, por comando, dentro de
        // `process_command`: una revocación no espera al drenado.
        let channel_open = loop {
            let time = now(&start);
            if process_command(
                cmd,
                &pointer,
                &mut pressed_buttons,
                &connection,
                &release_flag,
                &release_epoch,
                time,
            ) {
                break 'main;
            }
            cmd = match rx.try_recv() {
                Ok(next) => next,
                // Cola vacía: queda drenada, se reconcilia abajo y se vuelve a bloquear.
                Err(std::sync::mpsc::TryRecvError::Empty) => break true,
                // El canal se cerró: se reconcilia abajo y se sale a la suelta final.
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break false,
            };
        };

        // Cola drenada: recién ahora honrar las sueltas que la cola llena descartó
        // (máscara durable). El bit refleja el estado final tras todas las transiciones
        // encoladas, así que el worker nunca suelta contra una pulsación intermedia.
        if handle_forced_releases(
            &pointer,
            &mut pressed_buttons,
            &force_release,
            &connection,
            now(&start),
        ) {
            break;
        }
        if !channel_open {
            break;
        }
    }

    // El canal se cerró (se soltó el inyector) o se cayó el compositor: soltar los
    // botones que quedaron apretados, para no dejar un arrastre trabado. Si la
    // conexión ya está muerta el flush falla sin consecuencia.
    release_pressed(&pointer, &mut pressed_buttons, now(&start));
    let _ = connection.flush();
}

impl Dispatch<wl_registry::WlRegistry, ()> for Globals {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            match interface.as_str() {
                "wl_seat" => {
                    state.seat = Some(registry.bind(name, version.min(7), handle, ()));
                }
                "zwlr_virtual_pointer_manager_v1" => {
                    state.manager = Some(registry.bind(name, version.min(2), handle, ()));
                }
                _ => {}
            }
        }
    }
}

macro_rules! empty_dispatch {
    ($($ty:ty),*) => {$(
        impl Dispatch<$ty, ()> for Globals {
            fn event(
                _: &mut Self,
                _: &$ty,
                _: <$ty as wayland_client::Proxy>::Event,
                _: &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
            }
        }
    )*};
}

// Ninguno nos manda eventos que importen: sólo escribimos sobre el puntero.
empty_dispatch!(
    wl_seat::WlSeat,
    ZwlrVirtualPointerManagerV1,
    ZwlrVirtualPointerV1
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cada_boton_mapea_a_su_codigo_de_evdev() {
        assert_eq!(linux_button_code(PointerButton::Left), 0x110);
        assert_eq!(linux_button_code(PointerButton::Right), 0x111);
        assert_eq!(linux_button_code(PointerButton::Middle), 0x112);
    }

    #[test]
    fn el_scroll_escala_los_pasos_a_unidades_del_compositor() {
        assert_eq!(axis_value(0), 0.0);
        assert_eq!(axis_value(1), SCROLL_STEP);
        assert_eq!(axis_value(-2), -2.0 * SCROLL_STEP);
    }

    #[test]
    fn un_delta_dentro_del_rango_pasa_igual() {
        for v in [
            0,
            1,
            -1,
            640,
            -640,
            MAX_POINTER_DELTA - 1,
            -MAX_POINTER_DELTA + 1,
        ] {
            assert_eq!(clamp_delta(v), v);
        }
    }

    #[test]
    fn un_delta_enorme_se_recorta_al_tope_en_ambos_signos() {
        assert_eq!(clamp_delta(MAX_POINTER_DELTA + 1), MAX_POINTER_DELTA);
        assert_eq!(clamp_delta(i32::MAX), MAX_POINTER_DELTA);
        assert_eq!(clamp_delta(-MAX_POINTER_DELTA - 1), -MAX_POINTER_DELTA);
        assert_eq!(clamp_delta(i32::MIN), -MAX_POINTER_DELTA);
    }

    #[test]
    fn los_limites_exactos_del_delta_no_se_alteran() {
        assert_eq!(clamp_delta(MAX_POINTER_DELTA), MAX_POINTER_DELTA);
        assert_eq!(clamp_delta(-MAX_POINTER_DELTA), -MAX_POINTER_DELTA);
    }

    #[test]
    fn un_paso_de_scroll_gigante_no_escala_crudo() {
        // El scroll se acota antes de escalar: un paso hostil no da un valor sin tope.
        assert_eq!(
            axis_value(clamp_delta(i32::MAX)),
            axis_value(MAX_POINTER_DELTA)
        );
    }

    #[test]
    fn sin_botones_apretados_no_hay_nada_que_soltar() {
        assert!(PressedButtons::default().pending_releases().is_empty());
    }

    #[test]
    fn apretar_y_soltar_un_boton_no_deja_pendientes() {
        let mut b = PressedButtons::default();
        b.apply(0x110, true);
        b.apply(0x110, false);
        assert!(b.pending_releases().is_empty());
    }

    #[test]
    fn los_botones_apretados_quedan_pendientes_de_soltar() {
        let mut b = PressedButtons::default();
        b.apply(0x111, true);
        b.apply(0x110, true);
        b.apply(0x112, true);
        b.apply(0x112, false);
        assert_eq!(b.pending_releases(), vec![0x110, 0x111]);
    }

    #[test]
    fn apretar_dos_veces_el_mismo_boton_no_duplica_la_suelta() {
        let mut b = PressedButtons::default();
        b.apply(0x110, true);
        b.apply(0x110, true);
        assert_eq!(b.pending_releases(), vec![0x110]);
        b.apply(0x110, false);
        assert!(b.pending_releases().is_empty());
    }

    #[test]
    fn soltar_un_boton_que_no_estaba_apretado_es_inocuo() {
        let mut b = PressedButtons::default();
        b.apply(0x110, false);
        assert!(b.pending_releases().is_empty());
    }

    #[test]
    fn clear_deja_el_registro_vacio_y_no_se_vuelve_a_soltar() {
        let mut b = PressedButtons::default();
        b.apply(0x110, true);
        b.apply(0x111, true);
        b.clear();
        assert!(b.pending_releases().is_empty());
        // Tras la suelta, un botón nuevo vuelve a registrarse normalmente.
        b.apply(0x112, true);
        assert_eq!(b.pending_releases(), vec![0x112]);
    }

    #[test]
    fn con_la_cola_llena_el_evento_se_descarta_pero_el_inyector_sobrevive() {
        let (tx, _rx) = std::sync::mpsc::sync_channel::<u8>(1);
        assert_eq!(classify_try_send(tx.try_send(1)), SendOutcome::Sent);
        let full = classify_try_send(tx.try_send(2));
        assert_eq!(full, SendOutcome::Dropped);
        assert!(full.injector_survives());
    }

    #[test]
    fn con_el_hilo_muerto_el_envio_informa_inyector_perdido() {
        let (tx, rx) = std::sync::mpsc::sync_channel::<u8>(1);
        drop(rx);
        let gone = classify_try_send(tx.try_send(1));
        assert_eq!(gone, SendOutcome::InjectorGone);
        assert!(!gone.injector_survives());
        assert!(SendOutcome::Sent.injector_survives());
    }

    #[test]
    fn se_suelta_todo_por_la_orden_o_por_la_bandera_durable() {
        assert!(should_release_all(false, true));
        assert!(should_release_all(true, false));
        assert!(should_release_all(true, true));
        assert!(!should_release_all(false, false));
    }

    #[test]
    fn la_suelta_no_se_pierde_aunque_el_despertador_se_descarte_por_cola_llena() {
        let (events, rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(1);
        let release = Arc::new(AtomicBool::new(false));
        let sink = InjectorSink {
            events,
            release: release.clone(),
            release_epoch: Arc::new(AtomicU64::new(0)),
            force_release: Arc::new(AtomicU8::new(0)),
        };
        // Se llena la cola: el despertador de ReleaseAll no va a entrar.
        let ev = InputEvent::PointerMotion { dx: 1, dy: 1 };
        assert_eq!(sink.send_event(ev.clone()), SendOutcome::Sent);
        assert_eq!(sink.send_event(ev), SendOutcome::Dropped);

        sink.request_release_all();

        // En la cola sólo está el evento viejo: el despertador se perdió…
        assert!(matches!(rx.try_recv(), Ok(InjectorCmd::Event { .. })));
        assert!(rx.try_recv().is_err());
        // …pero la bandera durable quedó puesta, y el hilo suelta igual.
        let flag_was_set = release.swap(false, Ordering::SeqCst);
        assert!(flag_was_set);
        assert!(should_release_all(flag_was_set, false));
    }

    #[test]
    fn pedir_soltar_con_la_cola_libre_marca_la_bandera_y_encola_el_despertador() {
        let (events, rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(4);
        let release = Arc::new(AtomicBool::new(false));
        let sink = InjectorSink {
            events,
            release: release.clone(),
            release_epoch: Arc::new(AtomicU64::new(0)),
            force_release: Arc::new(AtomicU8::new(0)),
        };
        sink.request_release_all();
        assert!(release.load(Ordering::SeqCst));
        assert!(matches!(rx.try_recv(), Ok(InjectorCmd::ReleaseAll)));
    }
    // ── Inyector contra un compositor de mentira ─────────────────────────────
    //
    // No hay compositor en las pruebas, pero el cliente Wayland habla por un socket:
    // se le da un `UnixStream` a medias y se lee del otro extremo lo que el inyector
    // escribió. Los pedidos del puntero virtual (`button`, `motion`) se reconocen por
    // el id del objeto y el opcode del cable, sin servidor.

    /// Opcodes de `zwlr_virtual_pointer_v1` que importan acá.
    const OP_MOTION: u16 = 0;
    const OP_BUTTON: u16 = 2;

    /// Lo que el inyector le pidió al compositor, en orden.
    #[derive(Debug, PartialEq, Eq)]
    enum Pedido {
        Motion,
        Button { code: u32, pressed: bool },
    }

    struct BancoWayland {
        connection: Connection,
        queue: EventQueue<Globals>,
        pointer: ZwlrVirtualPointerV1,
        peer: std::os::unix::net::UnixStream,
    }

    /// Una conexión sobre un socket pareado, con un puntero virtual ya creado **del
    /// lado del cliente** (el `bind` del registro no espera respuesta del servidor).
    fn banco_wayland(sndbuf: Option<libc::c_int>) -> BancoWayland {
        use wayland_client::Proxy;
        let (cliente, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        if let Some(bytes) = sndbuf {
            // SAFETY: `setsockopt` sobre un fd vivo con un `c_int` en la pila.
            unsafe {
                libc::setsockopt(
                    cliente.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    &bytes as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        let connection = Connection::from_socket(cliente).unwrap();
        let queue: EventQueue<Globals> = connection.new_event_queue();
        let handle = queue.handle();
        let registry = connection.display().get_registry(&handle, ());
        let manager: ZwlrVirtualPointerManagerV1 = registry.bind(1, 2, &handle, ());
        let pointer = manager.create_virtual_pointer(None, &handle, ());
        assert!(pointer.id().protocol_id() > 1);
        connection.flush().unwrap();
        BancoWayland {
            connection,
            queue,
            pointer,
            peer,
        }
    }

    /// Decodifica los mensajes **completos** de `bytes` y se queda con los pedidos del
    /// puntero. Devuelve también cuántos bytes consumió: un mensaje a medio llegar
    /// (lectura parcial del socket) se deja para la próxima vuelta.
    fn decodificar_pedidos(bytes: &[u8], pointer_id: u32) -> (Vec<Pedido>, usize) {
        let mut pedidos = Vec::new();
        let mut i = 0;
        while i + 8 <= bytes.len() {
            let id = u32::from_ne_bytes(bytes[i..i + 4].try_into().unwrap());
            let cabecera = u32::from_ne_bytes(bytes[i + 4..i + 8].try_into().unwrap());
            let (size, opcode) = ((cabecera >> 16) as usize, (cabecera & 0xffff) as u16);
            assert!(size >= 8, "mensaje corrupto");
            if i + size > bytes.len() {
                break;
            }
            if id == pointer_id {
                let palabra = |n: usize| {
                    u32::from_ne_bytes(bytes[i + 8 + 4 * n..i + 12 + 4 * n].try_into().unwrap())
                };
                match opcode {
                    OP_MOTION => pedidos.push(Pedido::Motion),
                    OP_BUTTON => pedidos.push(Pedido::Button {
                        code: palabra(1),
                        pressed: palabra(2) == 1,
                    }),
                    _ => {}
                }
            }
            i += size;
        }
        (pedidos, i)
    }

    /// Decodifica lo escrito por el cliente y se queda con los pedidos del puntero.
    fn leer_pedidos(peer: &mut std::os::unix::net::UnixStream, pointer_id: u32) -> Vec<Pedido> {
        use std::io::Read;
        peer.set_nonblocking(true).unwrap();
        let mut bytes = Vec::new();
        let _ = peer.read_to_end(&mut bytes);
        let (pedidos, consumidos) = decodificar_pedidos(&bytes, pointer_id);
        assert_eq!(consumidos, bytes.len(), "mensaje truncado");
        pedidos
    }

    /// Como [`correr_inyector`], pero **sin cerrar el canal**: el hilo queda vivo, bloqueado
    /// en la cola ya drenada, y se leen del socket los primeros `esperados` pedidos. Sirve
    /// para ver el estado de los botones **al terminar de drenar**, antes de que la suelta
    /// de salida (al cerrar el canal) tape un botón trabado. No duerme: bloquea en la
    /// lectura del socket hasta que llega lo esperado, con un techo para no colgar.
    fn correr_inyector_abierto(
        cmds: Vec<InjectorCmd>,
        release_epoch: u64,
        force_release: u8,
        esperados: usize,
    ) -> Vec<Pedido> {
        use std::io::Read;
        use wayland_client::Proxy;
        let banco = banco_wayland(None);
        let pointer_id = banco.pointer.id().protocol_id();
        let mut peer = banco.peer;
        let (tx, rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(64);
        for cmd in cmds {
            tx.send(cmd).unwrap();
        }
        let force = Arc::new(AtomicU8::new(force_release));
        let (connection, queue, pointer) = (banco.connection, banco.queue, banco.pointer);
        let hilo = std::thread::spawn(move || {
            run_injector(
                connection,
                queue,
                pointer,
                rx,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicU64::new(release_epoch)),
                force,
            );
        });
        peer.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut pedidos = Vec::new();
        while pedidos.len() < esperados {
            let mut trozo = [0u8; 4096];
            let n = peer
                .read(&mut trozo)
                .expect("el inyector no escribió los pedidos esperados a tiempo");
            assert!(n > 0, "el inyector cerró la conexión antes de tiempo");
            bytes.extend_from_slice(&trozo[..n]);
            pedidos = decodificar_pedidos(&bytes, pointer_id).0;
        }
        drop(tx);
        hilo.join().unwrap();
        pedidos.truncate(esperados);
        pedidos
    }

    /// Corre `run_injector` de verdad sobre el banco, le manda `cmds` y devuelve lo
    /// que escribió, una vez que el hilo terminó (al soltar el extremo de envío).
    fn correr_inyector(
        cmds: Vec<InjectorCmd>,
        release_epoch: u64,
        force_release: u8,
    ) -> (Vec<Pedido>, u8) {
        use wayland_client::Proxy;
        let banco = banco_wayland(None);
        let pointer_id = banco.pointer.id().protocol_id();
        let mut peer = banco.peer;
        let (tx, rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(64);
        for cmd in cmds {
            tx.send(cmd).unwrap();
        }
        drop(tx);
        let force = Arc::new(AtomicU8::new(force_release));
        run_injector(
            banco.connection,
            banco.queue,
            banco.pointer,
            rx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(release_epoch)),
            force.clone(),
        );
        (
            leer_pedidos(&mut peer, pointer_id),
            force.load(Ordering::SeqCst),
        )
    }

    fn evento_boton(button: PointerButton, pressed: bool, epoch: u64) -> InjectorCmd {
        InjectorCmd::Event {
            event: InputEvent::PointerButton { button, pressed },
            epoch,
        }
    }

    fn evento_motion(epoch: u64) -> InjectorCmd {
        InjectorCmd::Event {
            event: InputEvent::PointerMotion { dx: 1, dy: 1 },
            epoch,
        }
    }

    const LEFT: u32 = 0x110;

    fn boton(code: u32, pressed: bool) -> Pedido {
        Pedido::Button { code, pressed }
    }

    #[test]
    fn una_pulsacion_anterior_a_la_revocacion_se_descarta_y_no_vuelve_a_apretar() {
        // La época vigente es 1; la pulsación se encoló con la 0, antes de la revocación.
        let (pedidos, _) = correr_inyector(
            vec![evento_boton(PointerButton::Left, true, 0), evento_motion(1)],
            1,
            0,
        );
        assert_eq!(pedidos, vec![Pedido::Motion]);
    }

    #[test]
    fn un_click_sin_revocacion_se_aplica_completo() {
        let (pedidos, _) = correr_inyector(
            vec![
                evento_boton(PointerButton::Left, true, 1),
                evento_boton(PointerButton::Left, false, 1),
                evento_motion(1),
            ],
            1,
            0,
        );
        assert_eq!(
            pedidos,
            vec![boton(LEFT, true), boton(LEFT, false), Pedido::Motion]
        );
    }

    #[test]
    fn una_suelta_con_epoca_vieja_siempre_se_aplica_para_no_dejar_el_boton_trabado() {
        // El movimiento final fija el orden: si la suelta se descartara, la soltaría
        // recién la limpieza de salida, **después** del movimiento.
        let (pedidos, _) = correr_inyector(
            vec![
                evento_boton(PointerButton::Left, true, 1),
                evento_boton(PointerButton::Left, false, 0),
                evento_motion(1),
            ],
            1,
            0,
        );
        assert_eq!(
            pedidos,
            vec![boton(LEFT, true), boton(LEFT, false), Pedido::Motion]
        );
    }

    #[test]
    fn la_suelta_forzada_de_un_press_que_aun_no_aterrizo_se_honra_cuando_llega() {
        // La máscara trae el bit de Left antes de que el press llegue al hilo: el worker
        // drena la ráfaga (press + movimiento) y recién con la cola vacía reconcilia
        // `force_release` contra el estado final, soltando Left ya apretado. Por eso la
        // suelta forzada cae al final de la ráfaga, después del movimiento (antes, cuando
        // se honraba al tope de cada iteración, iba antes del movimiento). También viene el
        // bit de Right, cuyo press nunca llega: ése tiene que seguir pendiente al final, no
        // limpiarse junto con el de Left.
        let (pedidos, mascara) = correr_inyector(
            vec![evento_boton(PointerButton::Left, true, 0), evento_motion(0)],
            0,
            button_bit(PointerButton::Left) | button_bit(PointerButton::Right),
        );
        assert_eq!(
            pedidos,
            vec![boton(LEFT, true), Pedido::Motion, boton(LEFT, false)],
            "la suelta forzada se reconcilia al drenar la cola, al final de la ráfaga"
        );
        assert_eq!(
            mascara,
            button_bit(PointerButton::Right),
            "se limpia sólo el bit que se honró; el de un press que no llegó persiste"
        );
    }

    #[test]
    fn release_forced_devuelve_solo_los_botones_que_de_verdad_solto() {
        use wayland_client::Proxy;
        let banco = banco_wayland(None);
        let pointer_id = banco.pointer.id().protocol_id();
        let mut peer = banco.peer;
        let mut pressed = PressedButtons::default();
        pressed.apply(linux_button_code(PointerButton::Left), true);
        let mask = button_bit(PointerButton::Left) | button_bit(PointerButton::Right);

        let honored = release_forced(&banco.pointer, &mut pressed, mask, 0);

        assert_eq!(honored, button_bit(PointerButton::Left));
        assert_eq!(
            mask & !honored,
            button_bit(PointerButton::Right),
            "el bit de Right, que nunca estuvo apretado, sigue pendiente"
        );
        assert!(!pressed.any_pressed());
        banco.connection.flush().unwrap();
        assert_eq!(
            leer_pedidos(&mut peer, pointer_id),
            vec![boton(LEFT, false)]
        );
    }

    #[test]
    fn una_suelta_descartada_por_cola_llena_queda_en_la_mascara_forzada() {
        let (events, _rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(1);
        let force = Arc::new(AtomicU8::new(0));
        let sink = InjectorSink {
            events,
            release: Arc::new(AtomicBool::new(false)),
            release_epoch: Arc::new(AtomicU64::new(0)),
            force_release: force.clone(),
        };
        assert_eq!(
            sink.send_event(InputEvent::PointerMotion { dx: 1, dy: 1 }),
            SendOutcome::Sent
        );
        let suelta = InputEvent::PointerButton {
            button: PointerButton::Right,
            pressed: false,
        };
        assert_eq!(sink.send_event(suelta), SendOutcome::Dropped);
        assert_eq!(
            force.load(Ordering::SeqCst),
            button_bit(PointerButton::Right)
        );
        // Una pulsación descartada, en cambio, no deja nada: perderla no traba.
        let pulsacion = InputEvent::PointerButton {
            button: PointerButton::Left,
            pressed: true,
        };
        assert_eq!(sink.send_event(pulsacion), SendOutcome::Dropped);
        assert_eq!(
            force.load(Ordering::SeqCst),
            button_bit(PointerButton::Right)
        );
    }

    /// Un sink de prueba con cola de `capacidad` y la máscara durable compartida.
    fn sink_con_cola(
        capacidad: usize,
    ) -> (
        InjectorSink,
        std::sync::mpsc::Receiver<InjectorCmd>,
        Arc<AtomicU8>,
    ) {
        let (events, rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(capacidad);
        let force = Arc::new(AtomicU8::new(0));
        let sink = InjectorSink {
            events,
            release: Arc::new(AtomicBool::new(false)),
            release_epoch: Arc::new(AtomicU64::new(0)),
            force_release: force.clone(),
        };
        (sink, rx, force)
    }

    fn pulsacion_izquierda(pressed: bool) -> InputEvent {
        InputEvent::PointerButton {
            button: PointerButton::Left,
            pressed,
        }
    }

    #[test]
    fn pulsar_soltar_pulsar_soltar_con_las_dos_sueltas_descartadas_deja_el_boton_soltado() {
        // Cola de 2: pulsación + relleno la llenan y la suelta se descarta. El worker se
        // lleva lo encolado y se repite la jugada: las DOS sueltas se descartan y se funden
        // en el único bit de Left de la máscara durable.
        let (sink, rx, force) = sink_con_cola(2);
        let mut encoladas = Vec::new();
        for _ in 0..2 {
            assert_eq!(
                sink.send_event(pulsacion_izquierda(true)),
                SendOutcome::Sent
            );
            assert_eq!(
                sink.send_event(InputEvent::PointerMotion { dx: 1, dy: 1 }),
                SendOutcome::Sent
            );
            assert_eq!(
                sink.send_event(pulsacion_izquierda(false)),
                SendOutcome::Dropped
            );
            while let Ok(cmd) = rx.try_recv() {
                encoladas.push(cmd);
            }
        }
        let mascara = force.load(Ordering::SeqCst);
        assert_eq!(mascara, button_bit(PointerButton::Left));

        // El worker aplica la ráfaga entera (pulsar, mover, pulsar, mover) y recién con
        // la cola drenada honra la máscara: son 5 pedidos, el último la suelta forzada.
        let pedidos = correr_inyector_abierto(encoladas, 0, mascara, 5);

        // Estado del botón al terminar de drenar (el canal sigue abierto: no hay suelta
        // de salida que tape un botón trabado).
        let apretado = pedidos.iter().fold(false, |estado, pedido| match pedido {
            Pedido::Button { code, pressed } if *code == LEFT => *pressed,
            _ => estado,
        });
        assert!(
            !apretado,
            "el botón no puede quedar trabado tras drenar la ráfaga: {pedidos:?}"
        );
        assert_eq!(pedidos.last(), Some(&boton(LEFT, false)));
    }

    #[test]
    fn una_pulsacion_entregada_limpia_el_bit_de_la_suelta_descartada_del_mismo_boton() {
        let (sink, rx, force) = sink_con_cola(1);
        let izquierda = button_bit(PointerButton::Left);
        let derecha = button_bit(PointerButton::Right);

        // Una suelta descartada por cola llena deja el bit de Left (y otra el de Right).
        assert_eq!(
            sink.send_event(InputEvent::PointerMotion { dx: 1, dy: 1 }),
            SendOutcome::Sent
        );
        assert_eq!(
            sink.send_event(pulsacion_izquierda(false)),
            SendOutcome::Dropped
        );
        assert_eq!(
            sink.send_event(InputEvent::PointerButton {
                button: PointerButton::Right,
                pressed: false
            }),
            SendOutcome::Dropped
        );
        assert_eq!(force.load(Ordering::SeqCst), izquierda | derecha);

        // Una pulsación descartada (cola llena) no toca la máscara: perderla no traba.
        assert_eq!(
            sink.send_event(pulsacion_izquierda(true)),
            SendOutcome::Dropped
        );
        assert_eq!(force.load(Ordering::SeqCst), izquierda | derecha);

        // Con lugar en la cola, la pulsación de Left se entrega: el botón vuelve a estar
        // apretado a propósito, así que su bit se limpia —y sólo el suyo—.
        while rx.try_recv().is_ok() {}
        assert_eq!(
            sink.send_event(pulsacion_izquierda(true)),
            SendOutcome::Sent
        );
        assert_eq!(
            force.load(Ordering::SeqCst),
            derecha,
            "la pulsación entregada limpia el bit de Left y deja el de Right"
        );
    }

    #[test]
    fn pedir_soltar_deja_las_pulsaciones_ya_encoladas_con_una_epoca_vieja() {
        let (events, rx) = std::sync::mpsc::sync_channel::<InjectorCmd>(4);
        let epoch = Arc::new(AtomicU64::new(0));
        let sink = InjectorSink {
            events,
            release: Arc::new(AtomicBool::new(false)),
            release_epoch: epoch.clone(),
            force_release: Arc::new(AtomicU8::new(0)),
        };
        let pulsacion = InputEvent::PointerButton {
            button: PointerButton::Left,
            pressed: true,
        };
        sink.send_event(pulsacion.clone());
        sink.request_release_all();
        sink.send_event(pulsacion);

        let Ok(InjectorCmd::Event { epoch: vieja, .. }) = rx.try_recv() else {
            panic!("falta la pulsación previa a la revocación");
        };
        assert!(matches!(rx.try_recv(), Ok(InjectorCmd::ReleaseAll)));
        let Ok(InjectorCmd::Event { epoch: nueva, .. }) = rx.try_recv() else {
            panic!("falta la pulsación posterior a la revocación");
        };
        let actual = epoch.load(Ordering::SeqCst);
        assert!(vieja < actual, "la previa queda obsoleta");
        assert_eq!(nueva, actual, "la posterior sigue vigente");
    }

    #[test]
    fn un_flush_que_nunca_se_destraba_termina_con_el_deadline_en_vez_de_girar() {
        // Socket con el buffer de envío al mínimo y nadie leyendo del otro lado: tras
        // encolar suficientes pedidos el `flush` da `WouldBlock` y no se destraba.
        let banco = banco_wayland(Some(1024));
        let mut trabado = false;
        for _ in 0..200_000 {
            banco.pointer.motion(0, 1.0, 1.0);
            match banco.connection.flush() {
                Ok(()) => {}
                Err(WaylandError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    trabado = true;
                    break;
                }
                Err(otro) => panic!("error inesperado al llenar el socket: {otro}"),
            }
        }
        assert!(trabado, "no se logró llenar el socket");

        let inicio = Instant::now();
        let res = flush_retrying(&banco.connection);
        let tardo = inicio.elapsed();

        assert!(
            matches!(res, Err(WaylandError::Io(ref e)) if e.kind() == std::io::ErrorKind::WouldBlock),
            "el WouldBlock persistente se devuelve como terminal: {res:?}"
        );
        assert!(tardo >= FLUSH_TOTAL_DEADLINE, "no corta antes del deadline");
        assert!(
            tardo < FLUSH_TOTAL_DEADLINE + std::time::Duration::from_secs(3),
            "corta poco después del deadline, no gira para siempre: {tardo:?}"
        );
        drop(banco.peer);
    }

    #[test]
    fn un_flush_que_se_destraba_antes_del_deadline_termina_bien() {
        let banco = banco_wayland(Some(1024));
        for _ in 0..200_000 {
            banco.pointer.motion(0, 1.0, 1.0);
            if banco.connection.flush().is_err() {
                break;
            }
        }
        // El «compositor» vuelve a leer: el reintento tiene que poder terminar.
        let mut peer = banco.peer.try_clone().unwrap();
        let lector = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = [0u8; 65536];
            while let Ok(n) = peer.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        });
        assert!(flush_retrying(&banco.connection).is_ok());
        drop(banco);
        let _ = lector.join();
    }

    #[test]
    fn la_orden_de_soltar_todo_libera_los_botones_apretados_sin_esperar_la_salida() {
        let (pedidos, _) = correr_inyector(
            vec![
                evento_boton(PointerButton::Left, true, 0),
                InjectorCmd::ReleaseAll,
                evento_motion(0),
            ],
            0,
            0,
        );
        // La suelta va antes del movimiento: no queda para la limpieza de salida.
        assert_eq!(
            pedidos,
            vec![boton(LEFT, true), boton(LEFT, false), Pedido::Motion]
        );
    }

    #[test]
    fn el_scroll_y_las_teclas_no_traban_el_hilo_ni_se_confunden_con_botones() {
        let scroll = InjectorCmd::Event {
            event: InputEvent::PointerScroll { dx: 1, dy: -1 },
            epoch: 0,
        };
        let tecla = InjectorCmd::Event {
            event: InputEvent::Text {
                text: "hola".into(),
            },
            epoch: 0,
        };
        let (pedidos, _) = correr_inyector(vec![scroll, tecla, evento_motion(0)], 0, 0);
        // El teclado todavía se descarta; el movimiento posterior llega igual.
        assert_eq!(pedidos, vec![Pedido::Motion]);
    }
}
