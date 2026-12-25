//! Habla el socket IPC de Wayfire para crear y destruir la salida headless que
//! es la segunda pantalla.
//!
//! # Dos canales, no uno
//!
//! La segunda pantalla toca a Wayfire por **dos** vías distintas, y es a
//! propósito:
//!
//! * **Crear/destruir la salida** va por el socket IPC (`$WAYFIRE_SOCKET`), que
//!   es lo que hace este módulo. Ese socket **no** tiene lista de permitidos: lo
//!   habla cualquiera de la sesión. Por eso el daemon crea la salida headless y no
//!   el helper de captura.
//! * **Capturar** la salida va por los protocolos Wayland privilegiados de captura
//!   (`wlr-screencopy`/`ext-image-copy-capture` y su fuente), que `permisos-globales`
//!   sí restringe por ruta de binario. Eso lo hace el helper empaquetado en
//!   `/usr/bin`, no este módulo. Por **least-privilege**, el helper **no** usa
//!   `wlr-output-management` (`zwlr_output_manager_v1`): el modo y el refresco de la
//!   salida headless los da Wayfire al crearla por IPC, así que ese protocolo
//!   privilegiado queda fuera de la allowlist (ver `daemon/src/screencast_helper.rs`).
//!
//! # Qué es puro y qué no
//!
//! La E/S del socket vive detrás de [`WayfireLink`] para que el **armado** del
//! mensaje IPC y el **parseo** de la respuesta queden puros y testeables sin un
//! Wayfire vivo. [`create_headless_message`], [`destroy_headless_message`],
//! [`frame_message`], [`parse_frame_header`] y [`parse_created_output`] no abren
//! nada; [`UnixSocketLink`] es la única parte que toca el sistema.
//!
//! # Formato del cable
//!
//! Wayfire enmarca cada mensaje con un prefijo de largo de 4 bytes en el orden de
//! bytes del equipo (little-endian en x86) seguido del cuerpo JSON. Un pedido es
//! `{"method": "<método>", "data": {<parámetros>}}`; la respuesta es otro marco
//! con su propio JSON. Los nombres de campo exactos de la respuesta de
//! `create-headless-output` dependen de la versión de Wayfire y **no se pudieron
//! verificar contra un compositor vivo** en este corte, así que [`parse_created_output`]
//! es tolerante: busca el nombre de la salida en varias formas conocidas.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// Método IPC para crear una salida headless.
const METHOD_CREATE: &str = "wayfire/create-headless-output";
/// Método IPC para destruirla.
const METHOD_DESTROY: &str = "wayfire/destroy-headless-output";

/// Cuánto se le da a una llamada IPC (conectar, escribir, leer la respuesta). Con
/// techo: un Wayfire que no contesta no debe colgar el pedido de segunda pantalla
/// para siempre.
const IPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Tope del cuerpo de una respuesta IPC, para no reservar memoria sin límite a
/// partir de un largo que anuncia el otro lado. La respuesta de crear/destruir una
/// salida es un objeto JSON chico; 1 MiB es holgado de sobra.
const MAX_RESPONSE: usize = 1024 * 1024;

#[derive(Debug)]
pub enum WayfireError {
    /// No se encontró el socket IPC: ni `$WAYFIRE_SOCKET` ni el fallback existen.
    /// El compositor no es Wayfire, o el plugin `ipc` no está activo.
    NoSocket,
    /// No se pudo conectar, escribir o leer el socket.
    Io(std::io::Error),
    /// La llamada no se completó a tiempo.
    TimedOut,
    /// La respuesta no es un JSON entendible, o no trae el nombre de la salida.
    BadResponse(String),
}

impl std::fmt::Display for WayfireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WayfireError::NoSocket => write!(
                f,
                "no se encontró el socket IPC de Wayfire ($WAYFIRE_SOCKET): \
                 ¿el compositor es Wayfire con el plugin ipc activo?"
            ),
            WayfireError::Io(err) => write!(f, "no se pudo hablar con Wayfire: {err}"),
            WayfireError::TimedOut => write!(f, "Wayfire no contestó a tiempo"),
            WayfireError::BadResponse(msg) => {
                write!(f, "respuesta inesperada de Wayfire: {msg}")
            }
        }
    }
}

impl std::error::Error for WayfireError {}

impl From<std::io::Error> for WayfireError {
    fn from(err: std::io::Error) -> Self {
        WayfireError::Io(err)
    }
}

/// Dónde está el socket IPC de Wayfire.
///
/// Primero `$WAYFIRE_SOCKET`, que es lo que exporta Wayfire con el plugin `ipc`.
/// Si no está en el entorno del servicio de usuario, se cae al nombre por omisión
/// dentro de `$XDG_RUNTIME_DIR`, armado con [`default_socket_name`] a partir de
/// `$WAYLAND_DISPLAY`. Que la variable no llegue al servicio es un riesgo anotado
/// en el diseño; el fallback cubre el caso común de una sola sesión Wayland.
pub fn socket_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("WAYFIRE_SOCKET") {
        if !path.is_empty() {
            return Some(PathBuf::from(path));
        }
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")?;
    if runtime.is_empty() {
        return None;
    }
    let display = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
    let display = if display.is_empty() {
        "wayland-1"
    } else {
        display.as_str()
    };
    Some(PathBuf::from(runtime).join(default_socket_name(display)))
}

/// El nombre del socket IPC por omisión que Wayfire crea dentro de
/// `$XDG_RUNTIME_DIR` para un `wayland_display` dado.
///
/// Wayfire 0.11 lo nombra `wayfire-<display>-.socket` —con un guion **después**
/// del nombre del display, antes de `.socket`—, p. ej. `wayfire-wayland-1-.socket`
/// para `WAYLAND_DISPLAY=wayland-1`. Ese guion de más es fácil de perder: sin él se
/// arma un nombre que no existe y la conexión falla con [`WayfireError::NoSocket`].
/// Pura para poder probar el nombre sin un `$XDG_RUNTIME_DIR` ni un Wayfire vivos.
fn default_socket_name(wayland_display: &str) -> String {
    format!("wayfire-{wayland_display}-.socket")
}

/// El JSON del pedido para crear una salida headless de `width`×`height`.
pub fn create_headless_message(width: u32, height: u32) -> String {
    serde_json::json!({
        "method": METHOD_CREATE,
        "data": { "width": width, "height": height },
    })
    .to_string()
}

/// El JSON del pedido para destruir la salida headless llamada `output`.
pub fn destroy_headless_message(output: &str) -> String {
    serde_json::json!({
        "method": METHOD_DESTROY,
        "data": { "output": output },
    })
    .to_string()
}

/// Enmarca un cuerpo JSON como lo quiere Wayfire: largo de 4 bytes en el orden de
/// bytes del equipo, y después el cuerpo.
pub fn frame_message(json: &str) -> Vec<u8> {
    let body = json.as_bytes();
    let mut framed = Vec::with_capacity(4 + body.len());
    framed.extend_from_slice(&(body.len() as u32).to_ne_bytes());
    framed.extend_from_slice(body);
    framed
}

/// El largo que anuncia la cabecera de 4 bytes de un marco de Wayfire, en el orden
/// de bytes del equipo.
pub fn parse_frame_header(header: [u8; 4]) -> usize {
    u32::from_ne_bytes(header) as usize
}

/// Saca el nombre de la salida creada (`HEADLESS-1`) de la respuesta de Wayfire.
///
/// Tolerante a propósito: la forma exacta de la respuesta de
/// `create-headless-output` no se pudo verificar contra un Wayfire vivo en este
/// corte, así que se prueban las formas conocidas en orden —`output` como string,
/// `output.name`, o `name` al tope— y, si ninguna trae un nombre, se devuelve el
/// cuerpo para que el error diga qué llegó. Si hay un campo `result` distinto de
/// `"ok"`, se toma como fallo aunque haya un nombre.
pub fn parse_created_output(json: &str) -> Result<String, WayfireError> {
    let value: Value = serde_json::from_str(json)
        .map_err(|err| WayfireError::BadResponse(format!("{err}: {json}")))?;

    // Un `error` explícito o un `result` distinto de `"ok"` es un fallo aunque venga
    // un nombre: no se toma la salida como creada.
    response_failure(&value, json)?;

    let name = output_name_field(&value);
    match name {
        Some(name) if !name.is_empty() => Ok(name.to_string()),
        _ => Err(WayfireError::BadResponse(format!(
            "sin nombre de salida en la respuesta: {json}"
        ))),
    }
}

/// Mira una respuesta de Wayfire por una señal de fallo: un campo `error` presente
/// (lo trata como fallo explícito, mostrando su contenido) o un `result` distinto de
/// `"ok"`. `Ok(())` si no hay ninguna de las dos. Compartido por crear y destruir una
/// salida, para que el destroy no trague un `{"error":...}` y deje la salida viva.
fn response_failure(value: &Value, json: &str) -> Result<(), WayfireError> {
    if let Some(error) = value.get("error") {
        if !error.is_null() {
            return Err(WayfireError::BadResponse(format!(
                "error = {error}: {json}"
            )));
        }
    }
    if let Some(result) = value.get("result").and_then(Value::as_str) {
        if result != "ok" {
            return Err(WayfireError::BadResponse(format!(
                "result = {result:?}: {json}"
            )));
        }
    }
    Ok(())
}

/// Busca el nombre de la salida en las formas conocidas de la respuesta.
fn output_name_field(value: &Value) -> Option<&str> {
    if let Some(name) = value.get("output").and_then(Value::as_str) {
        return Some(name);
    }
    if let Some(name) = value
        .get("output")
        .and_then(|o| o.get("name"))
        .and_then(Value::as_str)
    {
        return Some(name);
    }
    value.get("name").and_then(Value::as_str)
}

/// La E/S del socket IPC, detrás de un trait para que el armado y el parseo queden
/// probables sin un Wayfire vivo. Una llamada escribe el marco del pedido y
/// devuelve el cuerpo JSON de la respuesta (sin el prefijo de largo).
pub trait WayfireLink {
    fn request(
        &mut self,
        framed: &[u8],
    ) -> impl std::future::Future<Output = Result<String, WayfireError>> + Send;
}

/// La implementación real: una conexión al socket Unix de Wayfire.
pub struct UnixSocketLink {
    stream: UnixStream,
}

impl UnixSocketLink {
    /// Se conecta al socket IPC. `None` del path es [`WayfireError::NoSocket`].
    pub async fn connect() -> Result<Self, WayfireError> {
        let path = socket_path().ok_or(WayfireError::NoSocket)?;
        let stream = timeout(IPC_TIMEOUT, UnixStream::connect(&path))
            .await
            .map_err(|_| WayfireError::TimedOut)??;
        Ok(UnixSocketLink { stream })
    }
}

impl WayfireLink for UnixSocketLink {
    async fn request(&mut self, framed: &[u8]) -> Result<String, WayfireError> {
        timeout(IPC_TIMEOUT, async {
            self.stream.write_all(framed).await?;
            self.stream.flush().await?;

            let mut header = [0u8; 4];
            self.stream.read_exact(&mut header).await?;
            let len = parse_frame_header(header);
            if len == 0 || len > MAX_RESPONSE {
                return Err(WayfireError::BadResponse(format!(
                    "la respuesta anuncia {len} bytes"
                )));
            }
            let mut body = vec![0u8; len];
            self.stream.read_exact(&mut body).await?;
            String::from_utf8(body)
                .map_err(|err| WayfireError::BadResponse(format!("respuesta no-UTF8: {err}")))
        })
        .await
        .map_err(|_| WayfireError::TimedOut)?
    }
}

/// Crea una salida headless de `width`×`height` y devuelve su nombre
/// (`HEADLESS-N`). Abre una conexión nueva al socket, la usa y la cierra.
pub async fn create_headless_output(width: u32, height: u32) -> Result<String, WayfireError> {
    let mut link = UnixSocketLink::connect().await?;
    create_headless_output_over(&mut link, width, height).await
}

/// Destruye la salida headless llamada `output`. Best-effort desde el punto de
/// vista de quien llama, pero devuelve el error para que se registre.
pub async fn destroy_headless_output(output: &str) -> Result<(), WayfireError> {
    let mut link = UnixSocketLink::connect().await?;
    destroy_headless_output_over(&mut link, output).await
}

/// Lo mismo que [`create_headless_output`] pero sobre un [`WayfireLink`] dado, para
/// poder probar el armado del pedido y el parseo de la respuesta con un doble.
pub async fn create_headless_output_over<L: WayfireLink>(
    link: &mut L,
    width: u32,
    height: u32,
) -> Result<String, WayfireError> {
    let framed = frame_message(&create_headless_message(width, height));
    let response = link.request(&framed).await?;
    parse_created_output(&response)
}

/// Lo mismo que [`destroy_headless_output`] pero sobre un [`WayfireLink`] dado. Se
/// mira el cuerpo de la respuesta: un `error` explícito o un `result` distinto de
/// `"ok"` es un fallo, para no dar por destruida una salida que Wayfire dejó viva (un
/// `{"error":...}` tragado dejaría la headless colgada y la 2ª pantalla reportándose
/// ocupada). El nombre de la salida no se parsea: sólo interesa que la orden no haya
/// fallado.
pub async fn destroy_headless_output_over<L: WayfireLink>(
    link: &mut L,
    output: &str,
) -> Result<(), WayfireError> {
    let framed = frame_message(&destroy_headless_message(output));
    let response = link.request(&framed).await?;
    let value: Value = serde_json::from_str(&response)
        .map_err(|err| WayfireError::BadResponse(format!("{err}: {response}")))?;
    response_failure(&value, &response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Dobla un [`WayfireLink`]: guarda lo que se le escribió y contesta con una
    /// respuesta fija (o un error), sin socket ni compositor.
    struct FakeLink {
        reply: Result<String, ()>,
        seen: Vec<Vec<u8>>,
    }

    impl FakeLink {
        fn ok(reply: &str) -> Self {
            FakeLink {
                reply: Ok(reply.to_string()),
                seen: Vec::new(),
            }
        }
        fn failing() -> Self {
            FakeLink {
                reply: Err(()),
                seen: Vec::new(),
            }
        }
    }

    impl WayfireLink for FakeLink {
        async fn request(&mut self, framed: &[u8]) -> Result<String, WayfireError> {
            self.seen.push(framed.to_vec());
            self.reply.clone().map_err(|_| WayfireError::TimedOut)
        }
    }

    /// Serializa las pruebas que tocan el entorno del proceso.
    static ENV: Mutex<()> = Mutex::new(());

    fn body_of(framed: &[u8]) -> serde_json::Value {
        let len = parse_frame_header(framed[..4].try_into().unwrap());
        assert_eq!(
            len,
            framed.len() - 4,
            "el prefijo anuncia el largo del cuerpo"
        );
        serde_json::from_slice(&framed[4..]).unwrap()
    }

    #[test]
    fn el_pedido_de_crear_la_salida_lleva_metodo_y_tamano() {
        let msg: serde_json::Value =
            serde_json::from_str(&create_headless_message(2400, 1080)).unwrap();
        assert_eq!(
            msg,
            serde_json::json!({
                "method": "wayfire/create-headless-output",
                "data": {"width": 2400, "height": 1080}
            })
        );
    }

    #[test]
    fn el_pedido_de_destruir_la_salida_lleva_su_nombre() {
        let msg: serde_json::Value =
            serde_json::from_str(&destroy_headless_message("HEADLESS-3")).unwrap();
        assert_eq!(
            msg,
            serde_json::json!({
                "method": "wayfire/destroy-headless-output",
                "data": {"output": "HEADLESS-3"}
            })
        );
    }

    #[test]
    fn el_marco_de_wayfire_antepone_el_largo_en_orden_del_equipo() {
        let framed = frame_message(r#"{"a":1}"#);
        assert_eq!(&framed[..4], &7u32.to_ne_bytes());
        assert_eq!(&framed[4..], br#"{"a":1}"#);
        assert_eq!(parse_frame_header(7u32.to_ne_bytes()), 7);
        assert_eq!(parse_frame_header([0, 0, 0, 0]), 0);
    }

    #[test]
    fn el_nombre_de_la_salida_se_lee_de_las_tres_formas_conocidas() {
        assert_eq!(
            parse_created_output(r#"{"result":"ok","output":"HEADLESS-1"}"#).unwrap(),
            "HEADLESS-1"
        );
        assert_eq!(
            parse_created_output(r#"{"output":{"name":"HEADLESS-2"}}"#).unwrap(),
            "HEADLESS-2"
        );
        assert_eq!(
            parse_created_output(r#"{"name":"HEADLESS-3"}"#).unwrap(),
            "HEADLESS-3"
        );
    }

    #[test]
    fn una_respuesta_sin_nombre_vacia_o_que_no_es_json_es_error() {
        for bad in [
            r#"{"result":"ok"}"#,
            r#"{"output":""}"#,
            r#"{"output":42}"#,
            "no es json",
            "",
        ] {
            assert!(
                matches!(parse_created_output(bad), Err(WayfireError::BadResponse(_))),
                "debía fallar: {bad:?}"
            );
        }
    }

    #[test]
    fn un_result_distinto_de_ok_es_fallo_aunque_venga_un_nombre() {
        let err = parse_created_output(r#"{"result":"error","output":"HEADLESS-1"}"#).unwrap_err();
        assert!(matches!(err, WayfireError::BadResponse(_)));
    }

    #[tokio::test]
    async fn crear_la_salida_manda_el_pedido_enmarcado_y_devuelve_el_nombre() {
        let mut link = FakeLink::ok(r#"{"result":"ok","output":"HEADLESS-1"}"#);
        let name = create_headless_output_over(&mut link, 800, 600)
            .await
            .unwrap();
        assert_eq!(name, "HEADLESS-1");
        assert_eq!(link.seen.len(), 1);
        let body = body_of(&link.seen[0]);
        assert_eq!(body["method"], "wayfire/create-headless-output");
        assert_eq!(body["data"]["width"], 800);
        assert_eq!(body["data"]["height"], 600);
    }

    #[tokio::test]
    async fn crear_la_salida_propaga_el_fallo_de_e_s_y_el_de_parseo() {
        let mut caido = FakeLink::failing();
        assert!(matches!(
            create_headless_output_over(&mut caido, 1, 1).await,
            Err(WayfireError::TimedOut)
        ));
        let mut raro = FakeLink::ok("{}");
        assert!(matches!(
            create_headless_output_over(&mut raro, 1, 1).await,
            Err(WayfireError::BadResponse(_))
        ));
    }

    #[tokio::test]
    async fn destruir_la_salida_manda_su_nombre_y_acepta_una_respuesta_ok() {
        for reply in [
            r#"{"result":"ok"}"#,
            "{}",
            r#"{"result":"ok","error":null}"#,
        ] {
            let mut link = FakeLink::ok(reply);
            destroy_headless_output_over(&mut link, "HEADLESS-1")
                .await
                .unwrap_or_else(|e| panic!("debía aceptar {reply:?}: {e}"));
            let body = body_of(&link.seen[0]);
            assert_eq!(body["method"], "wayfire/destroy-headless-output");
            assert_eq!(body["data"]["output"], "HEADLESS-1");
        }

        let mut caido = FakeLink::failing();
        assert!(destroy_headless_output_over(&mut caido, "HEADLESS-1")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn destruir_la_salida_con_error_o_result_distinto_de_ok_es_fallo() {
        for reply in [
            r#"{"error":"no such output"}"#,
            r#"{"error":{"code":1}}"#,
            r#"{"error":false}"#,
            r#"{"result":"error"}"#,
            r#"{"result":"fail","error":null}"#,
            "cualquier cosa",
            "",
        ] {
            let mut link = FakeLink::ok(reply);
            assert!(
                matches!(
                    destroy_headless_output_over(&mut link, "HEADLESS-1").await,
                    Err(WayfireError::BadResponse(_))
                ),
                "debía ser fallo: {reply:?}"
            );
        }
    }

    #[test]
    fn crear_con_error_presente_es_fallo_aunque_venga_un_nombre() {
        for bad in [
            r#"{"error":"boom","output":"HEADLESS-1"}"#,
            r#"{"result":"ok","error":"boom","output":"HEADLESS-1"}"#,
            r#"{"error":0,"name":"HEADLESS-1"}"#,
            r#"{"error":"","name":"HEADLESS-1"}"#,
        ] {
            assert!(
                matches!(parse_created_output(bad), Err(WayfireError::BadResponse(_))),
                "debía fallar: {bad:?}"
            );
        }
        // `error: null` no es un error.
        assert_eq!(
            parse_created_output(r#"{"error":null,"output":"HEADLESS-1"}"#).unwrap(),
            "HEADLESS-1"
        );
    }

    #[test]
    fn una_respuesta_hostil_no_entra_en_panico() {
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        let big = format!(r#"{{"output":"{}"}}"#, "A".repeat(200_000));
        for hostile in [
            "null",
            "[]",
            "42",
            r#""HEADLESS-1""#,
            r#"{"output":null}"#,
            r#"{"output":[]}"#,
            r#"{"output":{"name":7}}"#,
            r#"{"result":7,"output":"HEADLESS-1"}"#,
            "\u{0}\u{0}",
            "{\"output\":",
            deep.as_str(),
        ] {
            let _ = parse_created_output(hostile);
        }
        // Un nombre enorme pero bien formado se devuelve tal cual, sin panic.
        assert_eq!(parse_created_output(&big).unwrap().len(), 200_000);
        // El largo anunciado se convierte sin desbordar.
        assert_eq!(
            parse_frame_header(u32::MAX.to_ne_bytes()),
            u32::MAX as usize
        );
    }

    /// Un Wayfire de mentira del otro lado de un par de sockets: contesta con los
    /// bytes crudos que se le den, para probar el enmarcado de `UnixSocketLink`.
    async fn link_answering(raw: Vec<u8>) -> UnixSocketLink {
        let (mine, mut theirs) = UnixStream::pair().unwrap();
        tokio::spawn(async move {
            let mut header = [0u8; 4];
            if theirs.read_exact(&mut header).await.is_ok() {
                let mut body = vec![0u8; parse_frame_header(header)];
                let _ = theirs.read_exact(&mut body).await;
                let _ = theirs.write_all(&raw).await;
                let _ = theirs.flush().await;
                // Se queda abierto un rato para que la lectura no vea EOF antes de tiempo.
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        UnixSocketLink { stream: mine }
    }

    fn reply_frame(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_ne_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    #[tokio::test]
    async fn el_enlace_real_lee_un_marco_bien_formado() {
        let mut link =
            link_answering(reply_frame(br#"{"result":"ok","output":"HEADLESS-9"}"#)).await;
        let name = create_headless_output_over(&mut link, 10, 10)
            .await
            .unwrap();
        assert_eq!(name, "HEADLESS-9");
    }

    #[tokio::test]
    async fn el_enlace_real_rechaza_un_largo_cero_o_sobre_el_tope() {
        for len in [0u32, MAX_RESPONSE as u32 + 1, u32::MAX] {
            let mut link = link_answering(len.to_ne_bytes().to_vec()).await;
            let err = create_headless_output_over(&mut link, 10, 10)
                .await
                .unwrap_err();
            assert!(matches!(err, WayfireError::BadResponse(_)), "{len}: {err}");
        }
    }

    #[tokio::test]
    async fn el_enlace_real_rechaza_una_respuesta_que_no_es_utf8() {
        let mut link = link_answering(reply_frame(&[0xFF, 0xFE, 0xFD])).await;
        let err = create_headless_output_over(&mut link, 10, 10)
            .await
            .unwrap_err();
        assert!(matches!(err, WayfireError::BadResponse(_)), "{err}");
    }

    #[tokio::test]
    async fn el_enlace_real_da_error_de_e_s_si_el_marco_viene_cortado() {
        // Anuncia 50 bytes y trae 3, y el otro lado cierra.
        let (mine, mut theirs) = UnixStream::pair().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let _ = theirs.read(&mut buf).await;
            let mut raw = 50u32.to_ne_bytes().to_vec();
            raw.extend_from_slice(b"abc");
            let _ = theirs.write_all(&raw).await;
        });
        let mut link = UnixSocketLink { stream: mine };
        let err = create_headless_output_over(&mut link, 10, 10)
            .await
            .unwrap_err();
        assert!(matches!(err, WayfireError::Io(_)), "{err}");
    }

    #[test]
    fn el_nombre_por_omision_lleva_el_guion_antes_de_socket() {
        // Wayfire 0.11 arma `wayfire-<display>-.socket`: el guion final antes de
        // `.socket` es parte del nombre real y no se puede omitir.
        assert_eq!(
            default_socket_name("wayland-1"),
            "wayfire-wayland-1-.socket"
        );
        assert_eq!(
            default_socket_name("wayland-0"),
            "wayfire-wayland-0-.socket"
        );
    }

    #[test]
    fn el_socket_sale_de_wayfire_socket_y_si_no_del_runtime_dir() {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let prev_sock = std::env::var_os("WAYFIRE_SOCKET");
        let prev_run = std::env::var_os("XDG_RUNTIME_DIR");
        let prev_disp = std::env::var_os("WAYLAND_DISPLAY");

        std::env::set_var("WAYFIRE_SOCKET", "/tmp/w.sock");
        assert_eq!(socket_path(), Some(PathBuf::from("/tmp/w.sock")));

        // Sin `$WAYFIRE_SOCKET` se arma el nombre por omisión con `$WAYLAND_DISPLAY`,
        // con el guion final antes de `.socket`.
        std::env::set_var("WAYFIRE_SOCKET", "");
        std::env::set_var("XDG_RUNTIME_DIR", "/run/user/1000");
        std::env::set_var("WAYLAND_DISPLAY", "wayland-1");
        assert_eq!(
            socket_path(),
            Some(PathBuf::from("/run/user/1000/wayfire-wayland-1-.socket"))
        );

        // Un display distinto se refleja en el nombre.
        std::env::set_var("WAYLAND_DISPLAY", "wayland-2");
        assert_eq!(
            socket_path(),
            Some(PathBuf::from("/run/user/1000/wayfire-wayland-2-.socket"))
        );

        // Sin `$WAYLAND_DISPLAY` se usa `wayland-1` por omisión.
        std::env::remove_var("WAYLAND_DISPLAY");
        assert_eq!(
            socket_path(),
            Some(PathBuf::from("/run/user/1000/wayfire-wayland-1-.socket"))
        );

        std::env::remove_var("WAYFIRE_SOCKET");
        std::env::remove_var("XDG_RUNTIME_DIR");
        assert_eq!(socket_path(), None);

        for (k, v) in [
            ("WAYFIRE_SOCKET", prev_sock),
            ("XDG_RUNTIME_DIR", prev_run),
            ("WAYLAND_DISPLAY", prev_disp),
        ] {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }

    #[test]
    fn los_errores_de_wayfire_se_explican_en_castellano() {
        assert!(WayfireError::NoSocket
            .to_string()
            .contains("WAYFIRE_SOCKET"));
        assert!(WayfireError::TimedOut.to_string().contains("no contestó"));
        assert!(WayfireError::BadResponse("x".into())
            .to_string()
            .contains("inesperada"));
        let io: WayfireError = std::io::Error::other("boom").into();
        assert!(io.to_string().contains("boom"));
    }
}
