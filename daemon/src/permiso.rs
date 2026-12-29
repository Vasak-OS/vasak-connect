//! Preguntar antes de encender la cámara del teléfono.
//!
//! # Por qué
//!
//! Este servicio expone la cámara del teléfono como un dispositivo de video más
//! del equipo. Es una cámara que el escritorio enciende, y hasta acá la
//! encendía **sin consultarle nada a nadie**.
//!
//! La regla del escritorio es que todo lo que se concede se pueda retirar, y la
//! cámara del equipo ya la cumple: se pregunta, queda anotada en Privacidad y
//! seguridad, y se revoca desde ahí. Ésta era la única que quedaba afuera.
//!
//! Y es la que más falta le hace preguntar. La del equipo tiene una luz al
//! lado; la del teléfono, cuando la enciende el escritorio, no necesariamente
//! da ninguna señal en el teléfono.
//!
//! # Cómo
//!
//! Se le pregunta al servicio de permisos con `CheckPermission`, que identifica
//! a quien llama por el ejecutable detrás de su pid — o sea, a nosotros. La
//! decisión que queda guardada es «el escritorio puede usar la cámara del
//! teléfono», que es la pregunta que la persona entiende.
//!
//! Distinguir además **qué programa** consume el dispositivo de video sería
//! otro trabajo: quien lo abre habla con el kernel, no con nosotros, así que no
//! hay forma de saberlo desde acá.
//!
//! # Dos buses
//!
//! El servicio de permisos vive en el bus del **sistema** y éste atiende en el
//! de **sesión**. Es una conexión aparte, abierta cuando hace falta y no al
//! arrancar: un equipo sin el servicio instalado tiene que poder levantar este
//! daemon igual.

use std::time::Duration;

/// La cámara del teléfono, tal como la nombra el servicio de permisos.
pub const CAMERA: &str = "camera";

/// El control de energía del escritorio (suspender/bloquear), tal como lo nombra
/// el servicio de permisos. Es un recurso aparte de la cámara: la persona concede
/// o revoca «el teléfono puede suspender o bloquear el equipo» por su cuenta.
pub const POWER: &str = "power";

/// El control de entrada del escritorio (puntero y teclado), tal como lo nombra el
/// servicio de permisos. Es un recurso aparte: la persona concede o revoca «el
/// teléfono puede controlar el teclado y el mouse» por su cuenta. Tan sensible
/// como la energía —inyecta eventos en cualquier ventana—, así que comparte su
/// trato de permiso por capacidad revocable que falla cerrado.
pub const INPUT: &str = "input";

/// La segunda pantalla, tal como la nombra el servicio de permisos. Es un recurso
/// aparte: la persona concede o revoca «el teléfono puede recibir una pantalla
/// extendida del equipo» por su cuenta. El recurso lo agrega `vasak-permissions`
/// con este mismo id de string; si no está, la consulta falla cerrado y la segunda
/// pantalla no arranca.
pub const SECOND_SCREEN: &str = "second-screen";

/// Cuánto se espera una respuesta.
///
/// Generoso a propósito: si es la primera vez, del otro lado hay una persona
/// leyendo un diálogo. Pero con techo, porque sin él una sesión sin agente
/// dejaría la llamada colgada para siempre y el pedido no terminaría nunca — ni
/// con un sí ni con un no.
const ESPERA: Duration = Duration::from_secs(120);

/// Si se puede encender la cámara del teléfono. Es el permiso de [`CAMERA`].
pub async fn puede_usar_la_camara(detalle: &str) -> Result<(), String> {
    puede(CAMERA, detalle).await
}

/// El resultado de consultar el permiso maestro de entrada ([`INPUT`]), con la
/// distinción que el camino de autorización necesita: una negación **explícita**
/// de la persona no es lo mismo que no haber podido preguntar (el servicio no
/// está, no contesta o tarda). Colapsar las dos en un `bool` revocaba para
/// siempre a un par por un fallo transitorio —un teléfono que manda `Input`
/// justo al arrancar el daemon quedaba bloqueado sin forma de volver—.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputPermission {
    /// El servicio concedió: el par puede controlar la entrada.
    Allowed,
    /// El servicio **negó** explícitamente: la decisión pega (se persiste como
    /// revocada por par).
    Denied,
    /// No se pudo consultar (servicio ausente, timeout, bus de sistema caído):
    /// falla cerrado en esta sesión, pero **no** se persiste nada, para que el
    /// próximo evento vuelva a preguntar.
    Unavailable,
    /// El servicio contestó que **no hay decisión guardada** (`"unknown"`): la
    /// decisión por par se **limpió** (ni allow ni deny). A diferencia de
    /// `Unavailable` (fallo transitorio, que preserva una denegación por par
    /// rancia), acá la ausencia de decisión es la respuesta autoritativa: el
    /// barrido en vivo suelta el grant activo **y** levanta una denegación rancia
    /// a `None`, para que el próximo evento vuelva a preguntar. Sólo lo produce el
    /// re-check en vivo ([`recheck_input_master`]); el check inicial
    /// ([`can_control_input`]) nunca lo devuelve (abre diálogo ante la ausencia de
    /// decisión).
    Unknown,
}

/// Si el teléfono puede controlar la entrada del escritorio. Es el permiso de
/// [`INPUT`]. Se consulta una vez por sesión y la respuesta se cachea del lado del
/// canal: la entrada es un flujo y no puede abrir un diálogo por cada evento.
///
/// A diferencia de la cámara y la energía —que colapsan a «falla cerrado» con un
/// `Result`—, la entrada distingue los **tres** resultados ([`InputPermission`]):
/// el toggle por par persiste la negación explícita pero no un fallo transitorio.
pub async fn can_control_input(detail: &str) -> InputPermission {
    match query_permission(INPUT, detail).await {
        Ok(true) => InputPermission::Allowed,
        Ok(false) => InputPermission::Denied,
        Err(_) => InputPermission::Unavailable,
    }
}

/// Si el servicio de permisos concede un `recurso` para esta máquina.
///
/// **Falla cerrado.** Si el servicio no está, no contesta o tarda demasiado, la
/// respuesta es que no. Estos recursos (la cámara del teléfono, el control de
/// energía) son justo lo que no se concede por omisión: un fallo del servicio no
/// puede terminar en «bueno, dale», porque entonces bastaría con voltear el
/// servicio para saltearse el permiso.
///
/// `detalle` es para el diálogo —de qué teléfono se trata— y no cambia la
/// decisión guardada: sirve para que la pregunta diga algo, no para poder
/// hacerla dos veces con distinto texto.
pub async fn puede(recurso: &str, detalle: &str) -> Result<(), String> {
    match query_permission(recurso, detalle).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("no se concedió el permiso de {recurso}")),
        Err(e) => Err(e),
    }
}

/// Consulta cruda del servicio de permisos, con la **distinción** que [`puede`]
/// aplana: `Ok(true)` concedido, `Ok(false)` negado explícitamente, `Err` no se
/// pudo preguntar (ausente, timeout, respuesta inesperada). El toggle de entrada
/// la usa por [`can_control_input`] para no confundir un «no» con un fallo.
async fn query_permission(recurso: &str, detalle: &str) -> Result<bool, String> {
    query_permission_timeout(recurso, detalle, ESPERA).await
}

/// Igual que [`query_permission`], pero con el `espera` explícito. Llama a
/// `CheckPermission`, que **pregunta** (abre diálogo si la decisión es `Unknown`) y
/// **audita** cada llamada. El re-check en vivo del maestro NO la usa: para una reconsulta
/// silenciosa está [`requery_decision_timeout`] (`QueryPermission`, sin diálogo ni
/// auditoría).
pub(crate) async fn query_permission_timeout(
    recurso: &str,
    detalle: &str,
    espera: Duration,
) -> Result<bool, String> {
    let argumentos = (recurso, detalle);
    // Conectar al bus Y llamar quedan AMBOS acotados por `espera`. Si
    // `Connection::system()` cuelga (el bus de sistema no responde), dejarlo fuera
    // del timeout —como estaba— hacía que la consulta nunca settleara: en la
    // autorización inicial eso deja `input_authorizing=true` trabado para la sesión
    // y bloquea toda consulta posterior, sin que el watch recovery limpie el flag.
    // `ESPERA` sigue siendo un deadline largo para que el diálogo del permiso tenga
    // tiempo en el camino inicial; la expiración acá adentro mapea a `Err`.
    let respuesta = tokio::time::timeout(espera, async {
        let connection = zbus::Connection::system()
            .await
            .map_err(|e| format!("no se pudo hablar con el servicio de permisos: {e}"))?;
        connection
            .call_method(
                Some("ar.net.vasak.os.Permissions"),
                "/ar/net/vasak/os/Permissions",
                Some("ar.net.vasak.os.Permissions"),
                "CheckPermission",
                &argumentos,
            )
            .await
            .map_err(|e| format!("no se pudo consultar el permiso de {recurso}: {e}"))
    })
    .await
    .map_err(|_| format!("el permiso de {recurso} no se contestó a tiempo"))??;

    respuesta
        .body()
        .deserialize()
        .map_err(|e| format!("respuesta inesperada del servicio de permisos: {e}"))
}

/// Las tres respuestas de `QueryPermission`, que **re-lee** la decisión guardada sin
/// preguntar ni auditar: `Allowed` (`"allowed"`) concedida, `Denied` (`"denied"`) negada
/// explícitamente, `Unknown` (`"unknown"`) sin decisión guardada —ausencia de decisión, no
/// una negación—.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequeryDecision {
    Allowed,
    Denied,
    Unknown,
}

/// Re-lee **en silencio** la decisión guardada de un `recurso` con el método D-Bus
/// `QueryPermission`: a diferencia de `CheckPermission` ([`query_permission_timeout`]), NO
/// pregunta (nunca abre diálogo) y NO audita la llamada. Devuelve la decisión de tres
/// valores ([`RequeryDecision`]) que el servicio tiene guardada, o `Err` si no se pudo
/// consultar (servicio ausente, timeout, bus de sistema caído, o respuesta inesperada).
///
/// Mismo servicio/objeto/interfaz y mismo patrón `call_method` + timeout que
/// [`query_permission_timeout`], con dos diferencias: el método contesta un **String**
/// (`"allowed"|"denied"|"unknown"`) en vez de un bool, y sólo lleva el `resource_id` —sin
/// `detalle`, porque no hay diálogo que describir—. `connect` y llamada quedan AMBOS
/// acotados por `espera`, igual que en [`query_permission_timeout`]. El re-check en vivo del
/// maestro ([`recheck_input_master`]) es su único uso. Se llama por el string literal
/// `"QueryPermission"`: `vasak-connect` no depende del crate del protocolo, igual que con
/// `"CheckPermission"`.
///
/// # Dependencia de runtime
///
/// `QueryPermission` existe en `vasak-permissions` **≥ 0.27.20** (lo agregó
/// `vasak-permissions#140`). Contra un servicio anterior, el método no existe y la llamada
/// da `Err` → el re-check concluye `Unavailable` y suelta el grant en vivo. Es fail-closed
/// («no disponible, nunca roto», decisión 2) y se auto-recupera en el próximo evento (que va
/// por `CheckPermission` en [`can_control_input`]), pero significa que el escenario en vivo
/// del kill-switch requiere `vasak-permissions ≥ 0.27.20` desplegado. El orden de despliegue
/// (recetas + ola) lo maneja el empaquetado; acá sólo se documenta la dependencia.
async fn requery_decision_timeout(
    recurso: &str,
    espera: Duration,
) -> Result<RequeryDecision, String> {
    let argumentos = (recurso,);
    let respuesta = tokio::time::timeout(espera, async {
        let connection = zbus::Connection::system()
            .await
            .map_err(|e| format!("no se pudo hablar con el servicio de permisos: {e}"))?;
        connection
            .call_method(
                Some("ar.net.vasak.os.Permissions"),
                "/ar/net/vasak/os/Permissions",
                Some("ar.net.vasak.os.Permissions"),
                "QueryPermission",
                &argumentos,
            )
            .await
            .map_err(|e| format!("no se pudo re-leer el permiso de {recurso}: {e}"))
    })
    .await
    .map_err(|_| format!("el permiso de {recurso} no se re-leyó a tiempo"))??;

    let decision: String = respuesta
        .body()
        .deserialize()
        .map_err(|e| format!("respuesta inesperada del servicio de permisos: {e}"))?;

    match decision.as_str() {
        "allowed" => Ok(RequeryDecision::Allowed),
        "denied" => Ok(RequeryDecision::Denied),
        "unknown" => Ok(RequeryDecision::Unknown),
        otro => Err(format!("estado de permiso inesperado de {recurso}: {otro}")),
    }
}

/// Timeout del re-check en vivo del maestro ([`recheck_input_master`]). Corto a
/// propósito: a diferencia de [`ESPERA`] (120s, para que una persona lea un diálogo),
/// acá no hay diálogo —es una reconsulta de un permiso ya decidido, que contesta al
/// toque—. El disparador es la señal `PermissionChanged`, que llega justo cuando el
/// servicio pudo quedar un instante inalcanzable; con 120s el cache `Some(true)` viejo
/// seguiría inyectando hasta dos minutos antes de que el kill-switch concluya nada.
const RECHECK_ESPERA: Duration = Duration::from_millis(500);

/// Intentos del re-check corto antes de concluir [`InputPermission::Unavailable`]. Un
/// par de reintentos absorbe un blip momentáneo del bus sin alargar la revocación.
const RECHECK_INTENTOS: u32 = 3;

/// Re-consulta el permiso maestro de entrada ([`INPUT`]) para el **corte en vivo**, con
/// timeout corto y reintento. Re-lee **en silencio** con `QueryPermission`
/// ([`requery_decision_timeout`]): NO abre diálogo y NO audita, a diferencia de
/// [`can_control_input`] —la consulta inicial, que con `CheckPermission` puede preguntar y
/// espera [`ESPERA`]—. Es lo correcto acá: el re-check lo dispara `PermissionChanged` y
/// puede venir seguido; con `CheckPermission` cada reconsulta abriría un diálogo y dejaría
/// rastro de auditoría. Corta al primer `Allowed`/`Denied` claro y, si los intentos se
/// agotan en fallo, concluye `Unavailable`. Lo usa el canal al recibir `PermissionChanged`.
///
/// `_detail` queda por compatibilidad con el sitio de llamada; `QueryPermission` no lleva
/// detalle (no hay diálogo que describir), así que se ignora.
pub async fn recheck_input_master(_detail: &str) -> InputPermission {
    // Cota externa sobre TODO el loop de reintentos. Desde que `requery_decision_timeout` abre
    // la conexión al bus DENTRO de su `timeout` per-intento, cada intento ya acota su propio
    // connect; esta cota externa queda como defensa redundante sobre el loop completo. Al
    // expirar se concluye `Unavailable`, que el camino de corte trata como no disponible y
    // limpia las concesiones a `None`.
    let espera_total = RECHECK_ESPERA * RECHECK_INTENTOS;
    let recheck = async {
        for _ in 0..RECHECK_INTENTOS {
            match requery_decision_timeout(INPUT, RECHECK_ESPERA).await {
                Ok(RequeryDecision::Allowed) => return InputPermission::Allowed,
                // Negación EXPLÍCITA de la persona: persiste la revocación por par. Es el
                // contrato de `InputPermission::Denied` («la decisión pega»).
                Ok(RequeryDecision::Denied) => return InputPermission::Denied,
                // DECISIÓN DE DISEÑO (`unknown` → `Unknown`): `"unknown"` = NO hay decisión
                // guardada = la decisión por par se **limpió** (ni allow ni deny). No es una
                // negación explícita, así que no mapea a `Denied` (que persiste la revocación
                // por par). Mapea al outcome propio `Unknown`, que el barrido en vivo
                // ([`apply_master_input_revocation`]) trata DISTINTO de `Unavailable`: suelta el
                // grant activo y además levanta una denegación por par **rancia** (`Some(false)`)
                // a `None`, para que el próximo evento caiga en `Undecided` y vuelva a preguntar
                // ([`can_control_input`]). Sigue siendo fail-closed en esta sesión (el hot path no
                // inyecta sin un `Allowed` claro), pero no deja la sesión pegada en `Denied` tras
                // una denegación previa seguida de la limpieza de la decisión. El timeout/error
                // de D-Bus, en cambio, concluye `Unavailable` abajo y PRESERVA la denegación.
                // NOTA PARA SECURITY: si se prefiere fail-closed más duro (`unknown` →
                // `Denied`, que persiste la revocación por par), se cambia sólo este brazo.
                Ok(RequeryDecision::Unknown) => return InputPermission::Unknown,
                // Error de D-Bus / timeout: reintenta dentro del loop; si se agotan, el loop
                // concluye `Unavailable` abajo.
                Err(_) => continue,
            }
        }
        InputPermission::Unavailable
    };
    tokio::time::timeout(espera_total, recheck)
        .await
        .unwrap_or(InputPermission::Unavailable)
}

/// Proxy mínimo para **suscribirse** a la señal `PermissionChanged` del servicio de
/// permisos: lleva `(uid, resource_id)` y avisa que un permiso cambió (concesión o
/// revocación), para reaccionar en vivo. El resto de la interfaz se usa por `call_method`
/// crudo ([`query_permission_timeout`]); este proxy existe sólo por la señal.
#[zbus::proxy(
    interface = "ar.net.vasak.os.Permissions",
    default_service = "ar.net.vasak.os.Permissions",
    default_path = "/ar/net/vasak/os/Permissions"
)]
pub trait PermissionsEvents {
    #[zbus(signal)]
    fn permission_changed(&self, uid: u32, resource_id: String) -> zbus::Result<()>;
}

/// Abre una conexión al bus del **sistema** y arma el proxy de eventos. Conexión
/// persistente aparte —como [`query_permission_timeout`] abre una por consulta, pero el
/// suscriptor la mantiene viva mientras escucha—. Si el servicio no está, falla y quien
/// llama sigue sin revocación en vivo: el gate por-evento ya falla cerrado para lo nuevo.
pub async fn connect_permissions_events() -> Result<PermissionsEventsProxy<'static>, String> {
    let connection = zbus::Connection::system()
        .await
        .map_err(|e| format!("no se pudo hablar con el servicio de permisos: {e}"))?;
    PermissionsEventsProxy::new(&connection)
        .await
        .map_err(|e| format!("no se pudo armar el proxy de eventos de permisos: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Los recursos tienen que ser los que el servicio conoce. Si se escribiera
    /// otro, el servicio lo rechazaría por desconocido y el recurso quedaría
    /// bloqueado sin que ninguna pantalla ofrezca desbloquearlo — que es
    /// exactamente lo que este permiso viene a evitar.
    #[test]
    fn los_recursos_son_los_que_el_servicio_nombra() {
        assert_eq!(CAMERA, "camera");
        assert_eq!(POWER, "power");
        assert_eq!(INPUT, "input");
        assert_eq!(SECOND_SCREEN, "second-screen");
    }

    /// El permiso de entrada es un recurso propio: si compartiera nombre con otro,
    /// conceder «energía» concedería también el teclado y el mouse.
    #[test]
    fn el_permiso_de_entrada_es_un_recurso_distinto_de_los_demas() {
        assert_ne!(INPUT, POWER);
        assert_ne!(INPUT, CAMERA);
        assert!(!INPUT.is_empty());
    }

    /// La espera tiene techo, y no es corto.
    ///
    /// Sin techo, una sesión sin agente de permisos deja el pedido colgado para
    /// siempre. Corto, se cancelaría mientras la persona lee el diálogo, que es
    /// peor: sería un «no» que nadie dijo.
    #[test]
    fn la_espera_da_tiempo_a_leer_pero_no_es_infinita() {
        assert!(ESPERA >= Duration::from_secs(30));
        assert!(ESPERA <= Duration::from_secs(300));
    }
}
