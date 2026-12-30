//! El contrato de red entre la app del teléfono y el daemon del escritorio.
//!
//! Lo que hay en [`crate`] (al lado de este módulo) es el contrato de **D-Bus**:
//! viaja entre el daemon y los paneles de VasakOS, que están en la misma
//! máquina, y por eso usa `zbus`. Esto es otra cosa: viaja por la red, entre
//! dos aparatos, y lo tiene que entender también la app móvil —que vive en otro
//! repositorio y no puede depender de `zbus`—. Por eso el módulo es
//! deliberadamente pobre en dependencias: `serde` y `serde_json`, nada que no
//! compile en Android o iOS. El cálculo del SAS (compromiso DH, derivación) vive
//! del lado del daemon; acá sólo viaja la forma de los mensajes.
//!
//! El modelo copia el de KDE Connect porque está probado: cada aparato tiene
//! una identidad de larga vida (un certificado autofirmado), el descubrimiento
//! es por mDNS, el pareo intercambia y fija las huellas de los certificados, y
//! a partir de ahí todo va por un TLS mutuo. La seguridad la da el *pinning* del
//! certificado; lo de este archivo es sólo la forma de los mensajes.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Versión del protocolo de red. Se anuncia en el descubrimiento y se manda en
/// [`Message::Hello`]; dos puntas con versiones incompatibles se descartan antes
/// de intentar parear, en vez de fallar a mitad de una conversación.
///
/// La versión 2 trae el SAS con compromiso (RFC 6189): el pareo dejó de mandar
/// un código derivado de las huellas y pasó a un intercambio Diffie-Hellman
/// efímero con compromiso. Una punta con la versión 1 se rechaza limpio en el
/// `Hello` en vez de hablar un pareo que ya no existe.
///
/// La versión 3 suma el control de reproducción del escritorio desde el teléfono
/// ([`Message::MediaControl`]). Una punta en la versión 2 no conoce el mensaje y
/// lo rechazaría al deserializar; por eso se negocia la versión en el `Hello`
/// antes de mandarlo, en vez de que falle a mitad de la conversación.
///
/// La versión 4 suma el control de energía ([`Message::PowerControl`]): suspender
/// o bloquear el escritorio. Es más sensible que la reproducción, así que además
/// del pareo pasa por un permiso por capacidad revocable del lado del daemon.
///
/// La versión 5 suma la segunda pantalla ([`Message::ScreencastRequest`],
/// [`Message::ScreencastOffer`], [`Message::ScreencastStop`]): el teléfono pide
/// que una salida headless del escritorio se le transmita como pantalla extendida.
/// Como la energía, pasa por un permiso por capacidad revocable (`second-screen`)
/// además del pareo. El códec se negocia en el ofrecimiento ([`ScreencastCodec`]);
/// una punta en la versión 4 no conoce estos mensajes y los rechazaría al
/// deserializar, por eso se negocia la versión en el `Hello` antes de mandarlos.
///
/// La versión 6 suma el control de entrada ([`Message::Input`]): el teléfono mueve
/// el puntero, hace clic, hace scroll y (a futuro) teclea en el escritorio. Es tan
/// sensible como la energía —inyecta eventos en cualquier ventana—, así que
/// comparte su puerta: además del pareo pasa por un permiso por capacidad
/// revocable del lado del daemon. Una punta en una versión anterior no conoce el
/// mensaje y lo rechazaría al deserializar; por eso se negocia la versión en el
/// `Hello` antes de mandarlo, en vez de que falle a mitad de la conversación.
pub const PROTOCOL_VERSION: u16 = 6;

/// El tipo de servicio DNS-SD que el daemon publica y la app busca.
///
/// Con el punto final, como lo quiere la librería de mDNS: es un nombre de
/// dominio absoluto, no un prefijo.
pub const SERVICE_TYPE: &str = "_vasakconnect._tcp.local.";

/// Claves del registro TXT del anuncio mDNS. Bastan para pintar el aparato en la
/// lista y decidir si vale la pena conectarse, sin abrir todavía el TLS.
pub mod txt {
    pub const DEVICE_ID: &str = "id";
    pub const NAME: &str = "name";
    pub const KIND: &str = "kind";
    pub const PROTOCOL: &str = "proto";
    pub const FINGERPRINT: &str = "fp";
}

/// Qué es el aparato del otro lado. Sólo cambia el ícono y el texto que ve la
/// persona; no cambia el protocolo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    Phone,
    Tablet,
    Desktop,
    /// Un aparato que se anunció con una palabra que esta versión no conoce. Se
    /// lista igual —con un ícono genérico— en vez de descartarlo.
    Unknown,
}

impl DeviceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceKind::Phone => "phone",
            DeviceKind::Tablet => "tablet",
            DeviceKind::Desktop => "desktop",
            DeviceKind::Unknown => "unknown",
        }
    }

    /// Cualquier cosa que no se reconozca cae en [`DeviceKind::Unknown`] en vez
    /// de ser un error: un teléfono con una categoría nueva se sigue pudiendo
    /// parear.
    pub fn parse(text: &str) -> Self {
        match text.trim() {
            "phone" => DeviceKind::Phone,
            "tablet" => DeviceKind::Tablet,
            "desktop" => DeviceKind::Desktop,
            _ => DeviceKind::Unknown,
        }
    }
}

/// Una función del canal que una punta declara soportar en su [`PeerInfo`].
///
/// Las capacidades **negocian funciones por acuerdo de las dos puntas**, no por
/// número de versión: una función está disponible sólo si las dos la anuncian. Así
/// una punta que no la conoce —típicamente una más vieja— conserva el resto del
/// canal en vez de perderlo entero; la función que no comparten queda *no
/// disponible* (ver la decisión 2). Es el mecanismo que deja relajar el piso de
/// versión del `Hello` ([`crate::pure::verify_hello`]) sin ofrecerle a un par algo
/// que no entiende: la versión abre el canal, la capacidad decide qué se ofrece.
///
/// Hoy hay una sola: [`Capability::Input`], el control de entrada del KVM. El
/// conjunto es **extensible y compatible hacia adelante** —una capacidad que esta
/// versión no conozca se ignora al deserializar (ver [`PeerInfo::capabilities`]) en
/// vez de hacer fallar el `Hello`—, igual que un [`DeviceKind`] desconocido no
/// descarta el anuncio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Control de entrada: el par puede inyectar puntero, botones, scroll (y a
    /// futuro teclado) en el escritorio ([`Message::Input`]). La capacidad decide
    /// sólo la **disponibilidad** del KVM; inyectar de verdad sigue pasando por el
    /// pareo y el permiso por capacidad `input` del daemon.
    Input,
}

impl Capability {
    /// La etiqueta con la que viaja por el cable, en `snake_case`.
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::Input => "input",
        }
    }

    /// La capacidad que nombra una etiqueta, o `None` si esta versión no la
    /// conoce. Una etiqueta desconocida no es un error: se ignora, para que una
    /// punta más nueva pueda anunciar capacidades futuras sin romper el `Hello`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "input" => Some(Capability::Input),
            _ => None,
        }
    }
}

/// Lee el arreglo de capacidades descartando las que esta versión no conoce, en vez
/// de hacer fallar la deserialización del `Hello` entero. Es lo que hace el campo
/// compatible hacia adelante: una punta más nueva puede anunciar capacidades
/// futuras y esta versión se queda con las que entiende (ver [`Capability::parse`]).
fn deserialize_capabilities<'de, D>(deserializer: D) -> Result<BTreeSet<Capability>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Vec::<String>::deserialize(deserializer)?;
    Ok(raw
        .iter()
        .filter_map(|name| Capability::parse(name))
        .collect())
}

/// Lo que cada punta dice de sí misma al abrir la conexión.
///
/// La `fingerprint` es la del certificado TLS con el que está hablando. Se
/// manda también acá —y no sólo se lee del TLS— para poder compararla con la
/// fijada en el pareo sin bajar a la capa de transporte en cada mensaje.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Identidad estable del aparato. Sobrevive a reinicios y a cambios de red;
    /// es la clave por la que se lo recuerda como de confianza.
    pub device_id: String,
    /// Lo que se le muestra a la persona: "Pixel 8 de Joaco", no el `device_id`.
    pub name: String,
    pub kind: DeviceKind,
    pub protocol_version: u16,
    /// Huella SHA-256 del certificado, en hexadecimal con dos puntos, como la
    /// imprime OpenSSL.
    pub fingerprint: String,
    /// Las funciones que esta punta declara soportar, para negociar por acuerdo en
    /// vez de por versión (ver [`Capability`]). **Aditivo**: un `Hello` viejo sin el
    /// campo deserializa con el conjunto vacío (`#[serde(default)]`), y una capacidad
    /// que esta versión no conozca se descarta al leer en vez de hacer fallar todo el
    /// `Hello`. No viaja en el TXT de mDNS (se negocia en el `Hello`, no en el
    /// descubrimiento), así que un par resuelto por mDNS lo trae vacío hasta que
    /// abre la sesión.
    #[serde(default, deserialize_with = "deserialize_capabilities")]
    pub capabilities: BTreeSet<Capability>,
}

/// Una acción de control de reproducción que el teléfono manda al escritorio.
///
/// Cada variante corresponde a un método del reproductor MPRIS
/// (`org.mpris.MediaPlayer2.Player`) que el daemon aplica sobre el reproductor
/// activo. Una acción que esta versión no conoce **falla al deserializar**: no
/// se interpreta mal, igual que un `Message` de otra versión, y por eso primero
/// se negocia [`PROTOCOL_VERSION`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaAction {
    /// Alterna reproducir/pausar: un solo botón en la tarjeta de now-playing.
    PlayPause,
    /// Pista siguiente.
    Next,
    /// Pista anterior.
    Previous,
}

/// Una acción de control de energía que el teléfono manda al escritorio.
///
/// Es la acción más sensible del canal: apaga o bloquea el equipo. El daemon la
/// aplica por `org.freedesktop.login1`, y a diferencia de la reproducción, cada
/// acción pasa además por un permiso por capacidad revocable. Una acción que
/// esta versión no conoce **falla al deserializar**, igual que el resto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    /// Suspender el equipo (a RAM).
    Suspend,
    /// Bloquear la sesión en curso.
    Lock,
}

/// Un botón del puntero, en el modelo abstracto del canal.
///
/// Se nombran los botones, no sus códigos de `linux/input-event-codes.h`: el
/// teléfono manda una intención («clic principal») y el receptor la traduce al
/// código que su sistema usa (`BTN_LEFT` y compañía en el inyector wlr de
/// Wayland, otra cosa en Windows o macOS el día que existan). Así el contrato no
/// deja que un par mande un código arbitrario, y no queda atado a los números de
/// Linux. Un botón que esta versión no conoce **falla al deserializar**, igual
/// que el resto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerButton {
    /// Clic principal (el izquierdo en una configuración diestra).
    Left,
    /// Clic secundario / contextual.
    Right,
    /// Clic de la rueda.
    Middle,
}

/// Un evento de entrada que el teléfono inyecta en el escritorio.
///
/// El modelo es **semántico**, no de transporte: se manda la intención (mover el
/// puntero esto, apretar tal botón, teclear tal cosa), no un paquete de evdev ni
/// un evento de Wayland. Cada receptor futuro trae su propio inyector —los
/// protocolos wlr de entrada virtual en Wayland, `SendInput` en Windows,
/// `CGEvent` en macOS— sin que el contrato de red se ate a ninguno.
///
/// El movimiento y el scroll son **relativos** (un touchpad manda desplazamientos,
/// no coordenadas absolutas): el inyector los acumula sobre la posición actual del
/// puntero. `event` es la etiqueta interna que distingue la variante, en
/// `snake_case`; un evento que esta versión no conoce **falla al deserializar**,
/// igual que un [`Message`] de otra versión, y por eso primero se negocia
/// [`PROTOCOL_VERSION`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum InputEvent {
    /// Movimiento relativo del puntero, en píxeles: `dx` a la derecha, `dy` hacia
    /// abajo (los dos pueden ser negativos).
    PointerMotion { dx: i32, dy: i32 },
    /// Un botón del puntero cambia de estado: `pressed` es `true` al apretar y
    /// `false` al soltar. Un clic es un apretar seguido de un soltar.
    PointerButton {
        button: PointerButton,
        pressed: bool,
    },
    /// Scroll relativo por eje: `dx` horizontal, `dy` vertical (positivo hacia
    /// abajo). La magnitud es en pasos de rueda; el inyector la lleva a las
    /// unidades del compositor.
    PointerScroll { dx: i32, dy: i32 },
    /// Una tecla cambia de estado, por su **código evdev** (`pressed` apretar /
    /// soltar). Es la vía de bajo nivel para teclas sin texto (modificadores,
    /// flechas, función). La inyección de teclado es un segundo corte: el contrato
    /// la transporta desde ya para no volver a subir [`PROTOCOL_VERSION`], pero el
    /// inyector del daemon todavía no la aplica (requiere subir un keymap xkb).
    Key { keycode: u32, pressed: bool },
    /// Texto Unicode a «tipear» tal cual (la vía de alto nivel para escribir). Como
    /// [`InputEvent::Key`], viaja desde ya y se inyecta en el segundo corte.
    Text { text: String },
}

/// Estado de la batería del teléfono, empujado al escritorio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryStatus {
    /// Porcentaje, 0–100.
    pub level: u8,
    pub charging: bool,
}

/// El ofrecimiento de un archivo. Los bytes **no** van por acá.
///
/// El control va por JSON, que es cómodo de leer y de versionar; meter los
/// bytes de un archivo ahí los infla en base64 y hace lentos los mensajes
/// chicos. Igual que KDE Connect, el que envía abre un puerto TLS aparte y
/// anuncia acá dónde; el que recibe se conecta y lee exactamente `size` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOffer {
    /// Identifica la transferencia para casar el ofrecimiento, la aceptación y
    /// el resultado.
    pub id: String,
    /// Nombre propuesto. El que envía NO garantiza que no tenga barras ni `..`:
    /// el que recibe decide la carpeta y **debe sanitizar el nombre** antes de
    /// unirlo a una ruta, o un par malicioso escribe fuera de ella (path
    /// traversal). El contrato sólo transporta el nombre; validarlo es del
    /// receptor (daemon, PR del canal).
    pub name: String,
    pub size: u64,
    /// Tipo MIME declarado, o vacío si el que envía no lo sabe.
    pub mime: String,
    /// Puerto TCP donde esperan los bytes, en la misma dirección que la sesión
    /// de control.
    pub payload_port: u16,
}

/// El códec con el que viaja el video de la segunda pantalla.
///
/// El enum lleva las **dos** variantes desde el día uno, aunque este corte sólo
/// implemente [`ScreencastCodec::Mjpeg`]: tenerlo en el contrato desde el inicio
/// deja subir a H.264 más adelante sin tocar el protocolo ni volver a negociar la
/// versión. El teléfono mira el códec del [`Message::ScreencastOffer`] para elegir
/// cómo decodificar; un códec que esta versión no conoce **falla al deserializar**,
/// igual que el resto del contrato.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreencastCodec {
    /// H.264 (Annex-B). Reservado: no se implementa en este corte.
    H264,
    /// Motion-JPEG: cada marco es un JPEG completo y autocontenido. Es el códec
    /// del MVP —cero codificación por hardware, cero nativo— y el que prueba toda
    /// la cañería punta a punta.
    Mjpeg,
}

impl ScreencastCodec {
    pub fn as_str(self) -> &'static str {
        match self {
            ScreencastCodec::H264 => "h264",
            ScreencastCodec::Mjpeg => "mjpeg",
        }
    }
}

/// El pedido de segunda pantalla que el teléfono manda al escritorio.
///
/// Lo manda el **teléfono** porque es quien conoce su propia geometría y
/// densidad: la salida headless del escritorio nace con ese tamaño, y el
/// consentimiento nace donde está el hardware. El escritorio contesta con un
/// [`Message::ScreencastOffer`] tras chequear el permiso por capacidad.
///
/// Ya no es `Copy`: lleva `request_id`, que es un `String`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreencastRequest {
    /// Id que el teléfono genera para ESTE pedido, con el que casa la oferta que
    /// vuelve. El escritorio lo transporta y lo echa de vuelta en el
    /// [`Message::ScreencastOffer`], así el teléfono correlaciona la oferta con SU
    /// pedido aunque haya dos pedidos en vuelo en la misma sesión (connect-mobile#20).
    /// `#[serde(default)]` para degradar sin romper: un escritorio o un teléfono de una
    /// versión anterior que no lo manda deserializa con la cadena vacía, en vez de
    /// fallar; por eso el campo es aditivo y **no** sube [`PROTOCOL_VERSION`] (igual que
    /// `density` y las teclas de entrada, que viajan desde ya sin bump).
    #[serde(default)]
    pub request_id: String,
    /// Ancho en píxeles de la pantalla extendida.
    pub width: u32,
    /// Alto en píxeles de la pantalla extendida.
    pub height: u32,
    /// Refresco pedido, en milihercios (p. ej. `60000` = 60 Hz), para no perder los
    /// refrescos fraccionarios (59,94 Hz). En este corte el escritorio lo usa como
    /// **cadencia del stream** (cada cuánto emite un marco MJPEG), no para fijar el
    /// modo de la salida headless: ésa toma el refresco por defecto de Wayfire (ver la
    /// decisión least-privilege en el daemon).
    pub refresh_mhz: u32,
    /// Densidad de la pantalla del teléfono, en puntos por pulgada. **Informativa por
    /// ahora**: el escritorio la transporta pero todavía no la usa para un factor de
    /// escala de la salida headless. El campo existe desde ya para no cambiar el
    /// contrato cuando el escalado entre.
    pub density: u32,
}

/// Todo lo que viaja por la sesión de control, en un solo tipo etiquetado.
///
/// `tag = "type"` hace que cada mensaje lleve su nombre adentro
/// (`{"type":"ping"}`), que es lo que mira el otro lado para despachar. Un
/// `Message` nuevo que una versión vieja no conoce falla al deserializar, no se
/// interpreta mal: por eso primero se negocia [`PROTOCOL_VERSION`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    /// Primer mensaje de cada punta: quién soy.
    Hello(PeerInfo),
    /// Pedido de pareo (lo manda el iniciador). `commitment` es
    /// `hex(SHA-256(A))`, el compromiso a la clave DH efímera `A` del iniciador,
    /// que **no** se revela todavía. Comprometerse antes de ver la clave del par
    /// es lo que impide grindear el SAS offline (RFC 6189).
    PairRequest {
        commitment: String,
    },
    /// Respuesta del respondedor al `PairRequest`: revela su clave DH efímera
    /// `B` en `hex(B)`. Como el respondedor todavía no vio `A`, revelarla acá no
    /// le da nada que grindear al iniciador.
    PairDh {
        dh_pub: String,
    },
    /// El iniciador revela su clave DH efímera `A` en `hex(A)`, recién después de
    /// ver `B`. El respondedor verifica que `SHA-256(A)` coincida con el
    /// `commitment` del `PairRequest`; si no, aborta (es la señal del
    /// intermediario).
    PairReveal {
        dh_pub: String,
    },
    /// Respuesta final del pareo, tras comparar el SAS en las dos pantallas.
    PairResponse {
        accepted: bool,
    },
    /// Deshacer el pareo. El que lo recibe olvida la huella fijada.
    Unpair,
    Ping,
    Pong,
    Battery(BatteryStatus),
    /// Texto copiado en una punta, para pegar en la otra.
    Clipboard {
        text: String,
    },
    /// El teléfono controla la reproducción del escritorio (now-playing): el
    /// daemon aplica la acción sobre el reproductor MPRIS activo. Sólo de un par
    /// pareado; la decisión de confianza está en
    /// [`crate::pure::decide_incoming_media`].
    MediaControl {
        action: MediaAction,
    },
    /// El teléfono suspende o bloquea el escritorio. Además del pareo, el daemon
    /// exige un permiso por capacidad revocable antes de actuar; la decisión pura
    /// está en [`crate::pure::decide_incoming_power`].
    PowerControl {
        action: PowerAction,
    },
    /// El teléfono inyecta un evento de entrada (mover el puntero, un botón,
    /// scroll, una tecla o texto). Como la energía, es sensible —escribe en
    /// cualquier ventana—, así que además del pareo el daemon exige un permiso por
    /// capacidad revocable; la decisión pura está en
    /// [`crate::pure::decide_incoming_input`]. Los campos de [`InputEvent`] se
    /// aplanan junto al `type`, igual que [`Message::Hello`].
    Input(InputEvent),
    FileOffer(FileOffer),
    /// Cómo terminó una transferencia, para la punta que ofreció.
    FileResult {
        id: String,
        ok: bool,
    },
    /// El teléfono pide ser una pantalla extendida del escritorio. El escritorio
    /// chequea el permiso por capacidad (`second-screen`), crea la salida headless
    /// y contesta con [`Message::ScreencastOffer`]. La decisión de confianza pura
    /// está en [`crate::pure::decide_incoming_screencast`].
    ScreencastRequest(ScreencastRequest),
    /// El escritorio ofrece el flujo de video de la segunda pantalla. Como
    /// [`FileOffer`] pero **sin `size`**: el flujo es abierto, no un archivo de
    /// largo conocido. El teléfono se conecta a `payload_port` (TLS mutuo, misma
    /// identidad y pinning que la sesión de control) y lee marcos con prefijo de
    /// largo de 4 bytes; cada marco es un JPEG completo cuando `codec` es
    /// [`ScreencastCodec::Mjpeg`].
    ScreencastOffer {
        /// Identifica este flujo, para casar el ofrecimiento con el
        /// [`Message::ScreencastStop`] que lo corta.
        id: String,
        /// Puerto TCP donde esperan los marcos, en la misma dirección que la
        /// sesión de control.
        payload_port: u16,
        codec: ScreencastCodec,
        /// El `request_id` del [`Message::ScreencastRequest`] que originó esta oferta,
        /// echado de vuelta para que el teléfono la case con SU pedido —y no con otro
        /// pedido armado al mismo tiempo en la misma sesión (connect-mobile#20)—.
        /// `None` cuando no hay pedido del teléfono que correlacionar: la pantalla la
        /// inició el panel del escritorio, o es un escritorio de una versión anterior
        /// que todavía no lo echa (ahí el teléfono cae a su comportamiento previo). Se
        /// omite del JSON cuando es `None`, así el mensaje hacia un teléfono viejo queda
        /// igual que antes; `#[serde(default)]` lo recupera como `None` al recibirlo.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    /// Corta la segunda pantalla. La puede mandar cualquiera de las dos puntas: el
    /// teléfono cuando el usuario cierra la pantalla, el escritorio cuando la corta
    /// desde el panel o cuando el par se va.
    ScreencastStop {
        id: String,
    },
}

/// Serializa un mensaje a bytes JSON. El marco (largo o salto de línea) lo pone
/// el transporte; acá sólo va el cuerpo.
pub fn encode(message: &Message) -> Vec<u8> {
    // `to_vec` sobre un enum derivado no puede fallar: no hay claves no-string
    // ni flotantes que no sean número. Si alguna vez falla, es un bug del tipo,
    // no un dato de red, y vale que explote en las pruebas.
    serde_json::to_vec(message).expect("Message siempre serializa")
}

/// Reconstruye un mensaje desde los bytes de un marco. El error es dato de red
/// (un marco corrupto o de una versión incompatible), así que se devuelve para
/// que el que llama decida cerrar la sesión en vez de caerse.
pub fn decode(bytes: &[u8]) -> Result<Message, serde_json::Error> {
    serde_json::from_slice(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerInfo {
        PeerInfo {
            device_id: "abc-123".into(),
            name: "Pixel 8 de Joaco".into(),
            kind: DeviceKind::Phone,
            protocol_version: PROTOCOL_VERSION,
            fingerprint: "AA:BB:CC".into(),
            capabilities: BTreeSet::from([Capability::Input]),
        }
    }

    fn offer() -> FileOffer {
        FileOffer {
            id: "t1".into(),
            name: "foto.jpg".into(),
            size: 4_000_000_000,
            mime: "image/jpeg".into(),
            payload_port: 1716,
        }
    }

    fn every_message() -> Vec<Message> {
        vec![
            Message::Hello(peer()),
            Message::PairRequest {
                commitment: "ab12".into(),
            },
            Message::PairDh {
                dh_pub: "cd34".into(),
            },
            Message::PairReveal {
                dh_pub: "ef56".into(),
            },
            Message::PairResponse { accepted: true },
            Message::PairResponse { accepted: false },
            Message::Unpair,
            Message::Ping,
            Message::Pong,
            Message::Battery(BatteryStatus {
                level: 87,
                charging: true,
            }),
            Message::Clipboard {
                text: "hola \"mundo\"\n ñ 🙂".into(),
            },
            Message::FileOffer(offer()),
            Message::FileResult {
                id: "t1".into(),
                ok: false,
            },
            Message::MediaControl {
                action: MediaAction::PlayPause,
            },
            Message::MediaControl {
                action: MediaAction::Next,
            },
            Message::MediaControl {
                action: MediaAction::Previous,
            },
            Message::PowerControl {
                action: PowerAction::Suspend,
            },
            Message::PowerControl {
                action: PowerAction::Lock,
            },
            Message::Input(InputEvent::PointerMotion { dx: -3, dy: 12 }),
            Message::Input(InputEvent::PointerButton {
                button: PointerButton::Left,
                pressed: true,
            }),
            Message::Input(InputEvent::PointerButton {
                button: PointerButton::Right,
                pressed: false,
            }),
            Message::Input(InputEvent::PointerScroll { dx: 0, dy: -1 }),
            Message::Input(InputEvent::Key {
                keycode: 103,
                pressed: true,
            }),
            Message::Input(InputEvent::Text {
                text: "hola ñ 🙂".into(),
            }),
        ]
    }

    fn json(message: &Message) -> serde_json::Value {
        serde_json::from_slice(&encode(message)).unwrap()
    }

    #[test]
    fn cada_mensaje_sobrevive_al_viaje_de_ida_y_vuelta() {
        for message in every_message() {
            let back = decode(&encode(&message)).expect("debe decodificar");
            assert_eq!(back, message);
        }
    }

    #[test]
    fn los_mensajes_sin_campos_llevan_solo_su_etiqueta() {
        assert_eq!(decode(br#"{"type":"ping"}"#).unwrap(), Message::Ping);
        assert_eq!(decode(br#"{"type":"pong"}"#).unwrap(), Message::Pong);
        assert_eq!(decode(br#"{"type":"unpair"}"#).unwrap(), Message::Unpair);
        assert_eq!(json(&Message::Ping), serde_json::json!({"type":"ping"}));
    }

    #[test]
    fn la_etiqueta_va_en_snake_case() {
        let tag = |m: Message| json(&m)["type"].as_str().unwrap().to_owned();
        assert_eq!(
            tag(Message::PairRequest {
                commitment: "1".into()
            }),
            "pair_request"
        );
        assert_eq!(tag(Message::PairDh { dh_pub: "1".into() }), "pair_dh");
        assert_eq!(
            tag(Message::PairReveal { dh_pub: "1".into() }),
            "pair_reveal"
        );
        assert_eq!(
            tag(Message::PairResponse { accepted: true }),
            "pair_response"
        );
        assert_eq!(tag(Message::FileOffer(offer())), "file_offer");
        assert_eq!(
            tag(Message::FileResult {
                id: "x".into(),
                ok: true
            }),
            "file_result"
        );
    }

    #[test]
    fn hello_battery_y_file_offer_aplanan_sus_campos_junto_al_type() {
        let hello = json(&Message::Hello(peer()));
        assert_eq!(hello["type"], "hello");
        assert_eq!(hello["device_id"], "abc-123");
        assert_eq!(hello["kind"], "phone");
        assert_eq!(hello["protocol_version"], PROTOCOL_VERSION);

        let battery = json(&Message::Battery(BatteryStatus {
            level: 5,
            charging: false,
        }));
        assert_eq!(
            battery,
            serde_json::json!({"type":"battery","level":5,"charging":false})
        );

        let file = json(&Message::FileOffer(offer()));
        assert_eq!(file["type"], "file_offer");
        assert_eq!(file["payload_port"], 1716);
        assert_eq!(file["size"], 4_000_000_000u64);
    }

    #[test]
    fn un_marco_de_la_app_movil_se_entiende() {
        let wire = r#"{"type":"clipboard","text":"pegá esto"}"#.as_bytes();
        assert_eq!(
            decode(wire).unwrap(),
            Message::Clipboard {
                text: "pegá esto".into()
            }
        );
    }

    #[test]
    fn bytes_basura_dan_error_y_no_panico() {
        assert!(decode(b"\xff\xfe\x00 no es json").is_err());
        assert!(decode(b"").is_err());
        assert!(decode(b"{").is_err());
    }

    #[test]
    fn un_type_desconocido_o_ausente_da_error() {
        assert!(decode(br#"{"type":"teleport"}"#).is_err());
        assert!(decode(br#"{"text":"sin type"}"#).is_err());
        // falta un campo obligatorio de la variante
        assert!(decode(br#"{"type":"pair_response"}"#).is_err());
    }

    #[test]
    fn un_tipo_de_aparato_desconocido_cae_en_unknown() {
        assert_eq!(DeviceKind::parse("smartwatch"), DeviceKind::Unknown);
        assert_eq!(DeviceKind::parse(""), DeviceKind::Unknown);
        assert_eq!(DeviceKind::parse(" phone "), DeviceKind::Phone);
    }

    #[test]
    fn as_str_y_parse_son_inversos() {
        for kind in [
            DeviceKind::Phone,
            DeviceKind::Tablet,
            DeviceKind::Desktop,
            DeviceKind::Unknown,
        ] {
            assert_eq!(DeviceKind::parse(kind.as_str()), kind);
        }
    }

    #[test]
    fn device_kind_viaja_en_minusculas() {
        for kind in [
            DeviceKind::Phone,
            DeviceKind::Tablet,
            DeviceKind::Desktop,
            DeviceKind::Unknown,
        ] {
            let text = serde_json::to_string(&kind).unwrap();
            assert_eq!(text, format!("\"{}\"", kind.as_str()));
            assert_eq!(serde_json::from_str::<DeviceKind>(&text).unwrap(), kind);
        }
    }

    #[test]
    fn el_control_de_medios_viaja_con_la_accion_en_snake_case() {
        for (action, tag) in [
            (MediaAction::PlayPause, "play_pause"),
            (MediaAction::Next, "next"),
            (MediaAction::Previous, "previous"),
        ] {
            assert_eq!(
                json(&Message::MediaControl { action }),
                serde_json::json!({"type":"media_control","action":tag})
            );
        }
    }

    #[test]
    fn una_accion_de_medios_desconocida_no_se_decodifica() {
        assert!(decode(br#"{"type":"media_control","action":"teleport"}"#).is_err());
        assert!(decode(br#"{"type":"media_control"}"#).is_err());
    }

    #[test]
    fn la_version_del_protocolo_es_la_6() {
        assert_eq!(PROTOCOL_VERSION, 6);
    }

    #[test]
    fn el_pedido_de_segunda_pantalla_va_en_snake_case_y_sobrevive_al_viaje() {
        let msg = Message::ScreencastRequest(ScreencastRequest {
            request_id: "req-abc".into(),
            width: 2400,
            height: 1080,
            refresh_mhz: 60_000,
            density: 420,
        });
        assert_eq!(
            json(&msg),
            serde_json::json!({
                "type": "screencast_request",
                "request_id": "req-abc",
                "width": 2400,
                "height": 1080,
                "refresh_mhz": 60000,
                "density": 420
            })
        );
        assert_eq!(decode(&encode(&msg)).unwrap(), msg);
    }

    #[test]
    fn el_ofrecimiento_de_segunda_pantalla_lleva_el_codec_en_snake_case() {
        for (codec, tag) in [
            (ScreencastCodec::Mjpeg, "mjpeg"),
            (ScreencastCodec::H264, "h264"),
        ] {
            let msg = Message::ScreencastOffer {
                id: "s1".into(),
                payload_port: 40123,
                codec,
                // `None` se omite del JSON (skip_serializing_if): el mensaje hacia un
                // teléfono viejo queda idéntico al de antes del campo.
                request_id: None,
            };
            assert_eq!(
                json(&msg),
                serde_json::json!({
                    "type": "screencast_offer",
                    "id": "s1",
                    "payload_port": 40123,
                    "codec": tag
                })
            );
            assert_eq!(decode(&encode(&msg)).unwrap(), msg);
            assert_eq!(codec.as_str(), tag);
        }
    }

    #[test]
    fn el_request_id_del_pedido_de_segunda_pantalla_sobrevive_al_viaje() {
        let msg = Message::ScreencastRequest(ScreencastRequest {
            request_id: "req-xyz".into(),
            width: 1,
            height: 1,
            refresh_mhz: 60_000,
            density: 160,
        });
        assert_eq!(json(&msg)["request_id"], "req-xyz");
        match decode(&encode(&msg)).unwrap() {
            Message::ScreencastRequest(request) => assert_eq!(request.request_id, "req-xyz"),
            otro => panic!("se esperaba un ScreencastRequest, llegó {otro:?}"),
        }
    }

    #[test]
    fn el_ofrecimiento_con_request_id_lo_serializa_y_sobrevive_al_viaje() {
        let msg = Message::ScreencastOffer {
            id: "s1".into(),
            payload_port: 40123,
            codec: ScreencastCodec::Mjpeg,
            request_id: Some("req-xyz".into()),
        };
        assert_eq!(json(&msg)["request_id"], "req-xyz");
        assert_eq!(decode(&encode(&msg)).unwrap(), msg);
    }

    #[test]
    fn el_ofrecimiento_sin_request_id_lo_omite_del_json_y_vuelve_como_none() {
        let msg = Message::ScreencastOffer {
            id: "s1".into(),
            payload_port: 40123,
            codec: ScreencastCodec::H264,
            request_id: None,
        };
        assert!(json(&msg).get("request_id").is_none());
        assert_eq!(decode(&encode(&msg)).unwrap(), msg);
    }

    #[test]
    fn un_pedido_de_un_telefono_viejo_sin_request_id_decodifica_con_cadena_vacia() {
        let decoded = decode(
            br#"{"type":"screencast_request","width":1,"height":1,"refresh_mhz":60000,"density":160}"#,
        )
        .expect("un pedido sin request_id no debe fallar");
        match decoded {
            Message::ScreencastRequest(request) => assert_eq!(request.request_id, ""),
            otro => panic!("se esperaba un ScreencastRequest, llegó {otro:?}"),
        }
    }

    #[test]
    fn un_ofrecimiento_de_un_escritorio_viejo_sin_request_id_decodifica_como_none() {
        let decoded = decode(
            br#"{"type":"screencast_offer","id":"s1","payload_port":40123,"codec":"mjpeg"}"#,
        )
        .expect("una oferta sin request_id no debe fallar");
        match decoded {
            Message::ScreencastOffer { request_id, .. } => assert_eq!(request_id, None),
            otro => panic!("se esperaba un ScreencastOffer, llegó {otro:?}"),
        }
    }

    #[test]
    fn el_corte_de_segunda_pantalla_va_en_snake_case_y_sobrevive_al_viaje() {
        let msg = Message::ScreencastStop { id: "s1".into() };
        assert_eq!(
            json(&msg),
            serde_json::json!({"type": "screencast_stop", "id": "s1"})
        );
        assert_eq!(decode(&encode(&msg)).unwrap(), msg);
    }

    #[test]
    fn un_codec_de_segunda_pantalla_desconocido_no_se_decodifica() {
        assert!(
            decode(br#"{"type":"screencast_offer","id":"s1","payload_port":1,"codec":"av1"}"#)
                .is_err()
        );
    }

    #[test]
    fn un_mensaje_de_segunda_pantalla_con_campos_faltantes_no_se_decodifica() {
        // Al pedido le falta la densidad.
        assert!(decode(
            br#"{"type":"screencast_request","width":1,"height":1,"refresh_mhz":60000}"#
        )
        .is_err());
        // Al ofrecimiento le falta el códec y el puerto.
        assert!(decode(br#"{"type":"screencast_offer","id":"s1","payload_port":1}"#).is_err());
        assert!(decode(br#"{"type":"screencast_offer","id":"s1","codec":"mjpeg"}"#).is_err());
        // Al corte le falta el id.
        assert!(decode(br#"{"type":"screencast_stop"}"#).is_err());
    }

    #[test]
    fn un_puerto_fuera_de_rango_en_el_ofrecimiento_no_se_decodifica() {
        assert!(decode(
            br#"{"type":"screencast_offer","id":"s1","payload_port":70000,"codec":"mjpeg"}"#
        )
        .is_err());
    }

    #[test]
    fn el_control_de_energia_sobrevive_al_viaje_de_ida_y_vuelta() {
        for action in [PowerAction::Suspend, PowerAction::Lock] {
            let msg = Message::PowerControl { action };
            assert_eq!(decode(&encode(&msg)).unwrap(), msg);
        }
    }

    #[test]
    fn el_control_de_energia_va_en_snake_case() {
        assert_eq!(
            json(&Message::PowerControl {
                action: PowerAction::Suspend
            }),
            serde_json::json!({"type":"power_control","action":"suspend"})
        );
        assert_eq!(
            json(&Message::PowerControl {
                action: PowerAction::Lock
            }),
            serde_json::json!({"type":"power_control","action":"lock"})
        );
    }

    #[test]
    fn una_accion_de_energia_desconocida_no_se_decodifica() {
        assert!(decode(br#"{"type":"power_control","action":"explode"}"#).is_err());
        assert!(decode(br#"{"type":"power_control"}"#).is_err());
    }

    #[test]
    fn la_entrada_aplana_el_evento_junto_al_type() {
        // El newtype `Input(InputEvent)` aplana los campos del evento al lado del
        // `type`, igual que `Hello`: la etiqueta de la variante interna es `event`.
        assert_eq!(
            json(&Message::Input(InputEvent::PointerMotion {
                dx: -3,
                dy: 12
            })),
            serde_json::json!({"type":"input","event":"pointer_motion","dx":-3,"dy":12})
        );
        assert_eq!(
            json(&Message::Input(InputEvent::PointerScroll { dx: 0, dy: -1 })),
            serde_json::json!({"type":"input","event":"pointer_scroll","dx":0,"dy":-1})
        );
    }

    #[test]
    fn el_boton_del_puntero_viaja_con_su_nombre_en_snake_case() {
        for (button, name) in [
            (PointerButton::Left, "left"),
            (PointerButton::Right, "right"),
            (PointerButton::Middle, "middle"),
        ] {
            assert_eq!(
                json(&Message::Input(InputEvent::PointerButton {
                    button,
                    pressed: true
                })),
                serde_json::json!({"type":"input","event":"pointer_button","button":name,"pressed":true})
            );
        }
    }

    #[test]
    fn la_tecla_y_el_texto_viajan_con_su_etiqueta() {
        assert_eq!(
            json(&Message::Input(InputEvent::Key {
                keycode: 103,
                pressed: false
            })),
            serde_json::json!({"type":"input","event":"key","keycode":103,"pressed":false})
        );
        assert_eq!(
            json(&Message::Input(InputEvent::Text {
                text: "ñandú 🙂".into()
            })),
            serde_json::json!({"type":"input","event":"text","text":"ñandú 🙂"})
        );
    }

    #[test]
    fn un_evento_de_entrada_desconocido_o_incompleto_no_se_decodifica() {
        // `event` desconocido.
        assert!(decode(br#"{"type":"input","event":"teleport"}"#).is_err());
        // sin `event`.
        assert!(decode(br#"{"type":"input"}"#).is_err());
        // falta un campo obligatorio de la variante.
        assert!(decode(br#"{"type":"input","event":"pointer_motion","dx":1}"#).is_err());
        // botón desconocido.
        assert!(decode(
            br#"{"type":"input","event":"pointer_button","button":"extra","pressed":true}"#
        )
        .is_err());
    }

    /// Lo que manda el teléfono, escrito a mano como JSON: si el contrato del cable
    /// cambia (otro nombre de etiqueta o de campo), el teléfono ya instalado deja de
    /// entenderse con el escritorio, así que esto se fija contra literales y no sólo
    /// contra la ida y vuelta de los tipos.
    #[test]
    fn el_json_que_manda_el_telefono_se_decodifica_a_cada_variante_de_entrada() {
        let casos: [(&[u8], InputEvent); 5] = [
            (
                br#"{"type":"input","event":"pointer_motion","dx":-4,"dy":9}"#,
                InputEvent::PointerMotion { dx: -4, dy: 9 },
            ),
            (
                br#"{"type":"input","event":"pointer_button","button":"middle","pressed":false}"#,
                InputEvent::PointerButton {
                    button: PointerButton::Middle,
                    pressed: false,
                },
            ),
            (
                br#"{"type":"input","event":"pointer_scroll","dx":2,"dy":-5}"#,
                InputEvent::PointerScroll { dx: 2, dy: -5 },
            ),
            (
                br#"{"type":"input","event":"key","keycode":30,"pressed":true}"#,
                InputEvent::Key {
                    keycode: 30,
                    pressed: true,
                },
            ),
            (
                br#"{"type":"input","event":"text","text":"hola"}"#,
                InputEvent::Text {
                    text: "hola".into(),
                },
            ),
        ];
        for (bytes, esperado) in casos {
            assert_eq!(decode(bytes).unwrap(), Message::Input(esperado));
        }
    }

    #[test]
    fn un_evento_de_entrada_con_campos_mal_tipados_o_faltantes_no_se_decodifica() {
        for bytes in [
            // `dx` como texto en vez de número.
            &br#"{"type":"input","event":"pointer_motion","dx":"1","dy":2}"#[..],
            // `dy` desbordando i32.
            br#"{"type":"input","event":"pointer_motion","dx":1,"dy":99999999999}"#,
            // `event` nulo.
            br#"{"type":"input","event":null}"#,
            // `event` con otra capitalización: las etiquetas son exactas.
            br#"{"type":"input","event":"PointerMotion","dx":1,"dy":2}"#,
            // `pressed` ausente.
            br#"{"type":"input","event":"pointer_button","button":"left"}"#,
            // `button` ausente.
            br#"{"type":"input","event":"pointer_button","pressed":true}"#,
            // `dy` ausente en el scroll.
            br#"{"type":"input","event":"pointer_scroll","dx":1}"#,
            // tecla sin código.
            br#"{"type":"input","event":"key","pressed":true}"#,
            // keycode negativo (es u32).
            br#"{"type":"input","event":"key","keycode":-1,"pressed":true}"#,
            // texto sin `text`.
            br#"{"type":"input","event":"text"}"#,
        ] {
            assert!(
                decode(bytes).is_err(),
                "debía fallar cerrado: {}",
                String::from_utf8_lossy(bytes)
            );
        }
    }
}
