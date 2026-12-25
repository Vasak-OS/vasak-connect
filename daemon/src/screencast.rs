//! La segunda pantalla: una salida headless del escritorio transmitida a un
//! teléfono pareado como pantalla extendida.
//!
//! Este módulo es el **puente**, con la misma forma que [`crate::webcam`]: una
//! máquina de estados que maneja un solo flujo a la vez y el proceso que lo
//! produce. No toca ni la red ni Wayland directamente —eso queda para la tarea que
//! sirve el side-stream ([`crate::channel`]) y para el helper empaquetado—, así que
//! la parte que decide (arrancar, cortar, qué reportar) queda probable sin un
//! compositor vivo.
//!
//! # El helper hace la captura; el daemon reenvía
//!
//! La captura de Wayland usa protocolos **privilegiados** que `permisos-globales`
//! restringe por ruta de binario, así que la hace un helper empaquetado en
//! `/usr/bin/vasak-connect-screencast` —identificado por esa ruta exacta— y no el
//! daemon. El helper captura la salida, la codifica a JPEG por software (este
//! corte es MJPEG, sin hardware) y escribe cada marco con prefijo de largo de 4
//! bytes por su salida estándar. El daemon lee esos marcos y los reenvía tal cual
//! por el canal TLS efímero al teléfono.
//!
//! # Uno a la vez
//!
//! En este corte se transmite **una** segunda pantalla a la vez: arrancar otra
//! mientras hay una se rechaza como ocupado. La salida headless se crea por el IPC
//! de Wayfire ([`crate::wayfire_ipc`]) antes de arrancar el helper y se destruye al
//! cortar.

use std::process::Stdio;

use tokio::process::{Child, ChildStdout, Command};
use tracing::{info, warn};

use vasak_connect_protocol::SecondScreenState;

/// La ruta del helper de captura, fija a propósito: `permisos-globales` lo
/// identifica por su ruta `/usr/bin/...` real para darle los protocolos de
/// captura, así que tiene que ser el binario empaquetado y no uno del `PATH`.
///
/// `VASAK_CONNECT_SCREENCAST_BIN` la sobreescribe para desarrollo y pruebas (un
/// helper falso que produzca marcos sin un compositor): en un sistema instalado la
/// variable no está y se usa la ruta empaquetada.
pub fn helper_path() -> String {
    std::env::var("VASAK_CONNECT_SCREENCAST_BIN")
        .unwrap_or_else(|_| "/usr/bin/vasak-connect-screencast".to_string())
}

#[derive(Debug)]
pub enum ScreencastError {
    /// Ya hay una segunda pantalla activa, y en este corte se transmite una sola.
    Busy,
    /// No se pudo lanzar el helper de captura.
    Spawn(std::io::Error),
    /// El helper arrancó pero no entregó su salida estándar, de donde salen los
    /// marcos. No debería pasar (se pide `Stdio::piped`), pero si pasa no hay flujo.
    NoFrames,
}

impl std::fmt::Display for ScreencastError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScreencastError::Busy => write!(
                f,
                "ya hay una segunda pantalla activa: en este corte se transmite una sola a la vez"
            ),
            ScreencastError::Spawn(err) => {
                write!(f, "no se pudo lanzar el helper de captura: {err}")
            }
            ScreencastError::NoFrames => {
                write!(f, "el helper de captura no entregó un flujo de marcos")
            }
        }
    }
}

impl std::error::Error for ScreencastError {}

/// Los datos de un arranque de segunda pantalla.
pub struct StartParams {
    /// `device_id` del par del canal que recibe la pantalla.
    pub device_id: String,
    /// `session_id` de la sesión del canal que pidió la pantalla. Identifica **esta**
    /// conexión, no sólo el par: si entra una sesión de reemplazo con el mismo
    /// `device_id`, su `session_id` es otro, y la limpieza al cerrarse una sesión no
    /// debe cortar el flujo de la que la reemplazó.
    pub session_id: u64,
    /// Id de este flujo, el mismo del [`vasak_connect_protocol::wire::Message::ScreencastOffer`].
    pub id: String,
    /// La salida headless ya creada en Wayfire, p. ej. `HEADLESS-1`.
    pub output: String,
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
    pub density: u32,
}

/// Lo que deja un corte para que quien lo pidió termine la limpieza fuera del
/// puente: destruir la salida headless y avisarle al par.
pub struct Stopped {
    pub device_id: String,
    pub output: String,
    pub id: String,
}

/// El resultado de [`ScreencastBridge::confirm_still_running`]: hay que distinguir
/// «el helper murió y lo cortamos acá» de «ya no hay flujo de este `id`», porque el
/// segundo caso ya fue limpiado por quien lo quitó y repetir el teardown estaría de
/// más. Confundir los dos —devolver `None` para ambos— hacía que, cuando el
/// recolector se había llevado el helper, el arranque reportara éxito con el flujo
/// ya inactivo.
pub enum StartupCheck {
    /// El helper de este `id` sigue vivo: el arranque quedó bueno.
    Alive,
    /// El helper de este `id` ya había muerto apenas arrancó. Se cortó acá; hay que
    /// terminar la limpieza con esto (destruir la salida, emitir el estado).
    Died(Stopped),
    /// Ya no hay un flujo de este `id`: lo quitó el recolector o un corte concurrente
    /// entre el arranque y esta comprobación. El arranque **no** quedó activo, pero
    /// la limpieza ya la hizo quien lo quitó, así que no hay que repetirla.
    Gone,
}

struct Running {
    device_id: String,
    session_id: u64,
    id: String,
    output: String,
    width: u32,
    height: u32,
    /// El proceso del helper. Su salida estándar ya se tomó (la lee la tarea que
    /// sirve el side-stream); acá queda para poder matarlo al cortar.
    child: Child,
    /// La tarea que sirve el side-stream, mientras espera la conexión del teléfono o
    /// reenvía marcos. Se guarda para poder **abortarla** al cortar: sin esto, un
    /// corte (desde el escritorio, por desapareo o al cerrarse la sesión) mata al
    /// helper y destruye la salida, pero la tarea seguiría colgada en `accept()`
    /// reteniendo el puerto hasta su timeout. La fija [`ScreencastBridge::attach_serve_task`]
    /// una vez spawneada; la tarea la quita con [`ScreencastBridge::detach_serve_task`]
    /// antes de su propia limpieza para no abortarse a sí misma a mitad de camino.
    serve_task: Option<tokio::task::JoinHandle<()>>,
}

/// La única segunda pantalla, si hay una.
#[derive(Default)]
pub struct ScreencastBridge {
    running: Option<Running>,
}

impl ScreencastBridge {
    /// Qué reportar por D-Bus.
    pub fn state(&self) -> SecondScreenState {
        match &self.running {
            Some(running) => SecondScreenState {
                active: true,
                device_id: running.device_id.clone(),
                output: running.output.clone(),
                width: running.width,
                height: running.height,
            },
            None => SecondScreenState {
                active: false,
                device_id: String::new(),
                output: String::new(),
                width: 0,
                height: 0,
            },
        }
    }

    /// El par que está recibiendo la pantalla, si hay alguno.
    pub fn active_device(&self) -> Option<&str> {
        self.running.as_ref().map(|r| r.device_id.as_str())
    }

    /// El id del flujo activo, si hay alguno.
    pub fn active_id(&self) -> Option<&str> {
        self.running.as_ref().map(|r| r.id.as_str())
    }

    /// Si hay un flujo activo ahora mismo.
    pub fn is_active(&self) -> bool {
        self.running.is_some()
    }

    /// Fija la tarea que sirve el side-stream, para poder abortarla al cortar. Sólo
    /// la fija si el flujo activo es el de este `id`. Si entre el spawn y acá el flujo
    /// cambió o se cortó (ya no hay `running`, o es de otro `id`), la tarea **no es de
    /// este flujo**: se devuelve sin guardar, para que el llamador la aborte. Así una
    /// tarea que quedó esperando en `accept()` no retiene el puerto efímero hasta su
    /// timeout —cerrando la ventana spawn→attach, en la que un corte concurrente toma
    /// el `running` con `serve_task` todavía en `None` y por eso no la aborta él—.
    #[must_use = "la tarea devuelta no quedó guardada: hay que abortarla para no colgarla en accept()"]
    pub fn attach_serve_task(
        &mut self,
        id: &str,
        task: tokio::task::JoinHandle<()>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        match self.running.as_mut() {
            Some(running) if running.id == id => {
                running.serve_task = Some(task);
                None
            }
            // El flujo cambió o ya no hay: la tarea no es de este `running`. Se
            // devuelve para que el llamador la aborte.
            _ => Some(task),
        }
    }

    /// Suelta la referencia a la tarea que sirve el side-stream sin abortarla, si es
    /// la de este `id`. La llama la propia tarea justo antes de su limpieza, para que
    /// un corte concurrente no la aborte a mitad del desarmado.
    pub fn detach_serve_task(&mut self, id: &str) {
        if let Some(running) = self.running.as_mut() {
            if running.id == id {
                running.serve_task = None;
            }
        }
    }

    /// Arranca el helper de captura y devuelve su salida estándar, de donde la
    /// tarea que sirve el side-stream lee los marcos con prefijo de largo.
    ///
    /// La salida headless ya tiene que existir (la crea [`crate::wayfire_ipc`]
    /// antes). Falla con [`ScreencastError::Busy`] si ya hay una pantalla activa.
    pub fn start(&mut self, params: StartParams) -> Result<ChildStdout, ScreencastError> {
        if self.running.is_some() {
            return Err(ScreencastError::Busy);
        }

        let mut command = Command::new(helper_path());
        command
            .arg("--output")
            .arg(&params.output)
            .arg("--width")
            .arg(params.width.to_string())
            .arg("--height")
            .arg(params.height.to_string())
            .arg("--refresh-mhz")
            .arg(params.refresh_mhz.to_string())
            .arg("--density")
            .arg(params.density.to_string())
            // Los marcos salen por stdout; el helper no espera nada por stdin. La
            // salida de error va al journal del servicio. `kill_on_drop` cierra el
            // helper si el puente se cae sin cortarlo a mano.
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);

        let mut child = command.spawn().map_err(ScreencastError::Spawn)?;
        let stdout = child.stdout.take().ok_or(ScreencastError::NoFrames)?;

        info!(
            device_id = %params.device_id,
            output = %params.output,
            width = params.width,
            height = params.height,
            "segunda pantalla: helper de captura lanzado"
        );

        self.running = Some(Running {
            device_id: params.device_id,
            session_id: params.session_id,
            id: params.id,
            output: params.output,
            width: params.width,
            height: params.height,
            child,
            serve_task: None,
        });

        Ok(stdout)
    }

    /// Corta la segunda pantalla activa, mate quien la haya pedido. Devuelve lo que
    /// hace falta para terminar la limpieza (destruir la salida, avisar al par), o
    /// `None` si no había ninguna.
    pub async fn stop(&mut self) -> Option<Stopped> {
        let mut running = self.running.take()?;
        // Abortar la tarea que sirve el side-stream si sigue referenciada: así un
        // corte no la deja colgada en `accept()` reteniendo el puerto hasta su
        // timeout. La tarea se auto-desreferencia antes de su propia limpieza
        // (`detach_serve_task`), así que acá sólo queda una tarea que todavía no
        // terminó.
        if let Some(task) = running.serve_task.take() {
            task.abort();
        }
        let _ = running.child.kill().await;
        info!(device_id = %running.device_id, output = %running.output, "segunda pantalla cortada");
        Some(Stopped {
            device_id: running.device_id,
            output: running.output,
            id: running.id,
        })
    }

    /// Corta sólo si el flujo activo es el de este `id`. Evita que un
    /// `ScreencastStop` de un flujo viejo corte uno nuevo que lo reemplazó. Lo usa la
    /// tarea que sirve al terminar su propio flujo, que conoce su id.
    pub async fn stop_if_id(&mut self, id: &str) -> Option<Stopped> {
        if self.active_id() == Some(id) {
            self.stop().await
        } else {
            None
        }
    }

    /// Corta sólo si el flujo activo es de **este par** Y de **este id**. Es la puerta
    /// autenticada para un `ScreencastStop` que llega por la red: el id es adivinable,
    /// así que exigir también el `device_id` impide que un par ajeno corte la pantalla
    /// de otro aunque acierte el id.
    pub async fn stop_if_id_and_device(&mut self, id: &str, device_id: &str) -> Option<Stopped> {
        if self.active_id() == Some(id) && self.active_device() == Some(device_id) {
            self.stop().await
        } else {
            None
        }
    }

    /// Corta sólo si la pantalla activa es de **este par** Y la arrancó **esta
    /// sesión** (mismo `session_id`). Lo usan la limpieza al cerrarse una sesión del
    /// canal y el desapareo remoto: si entró una conexión de reemplazo con el mismo
    /// `device_id` y arrancó su propia pantalla, su `session_id` es otro, así que la
    /// sesión que se cierra no le corta el flujo a la que la reemplazó.
    pub async fn stop_if_device_and_session(
        &mut self,
        device_id: &str,
        session_id: u64,
    ) -> Option<Stopped> {
        let matches = self
            .running
            .as_ref()
            .is_some_and(|r| r.device_id == device_id && r.session_id == session_id);
        if matches {
            self.stop().await
        } else {
            None
        }
    }

    /// Comprueba, justo después de arrancar, que el helper de este `id` no haya
    /// muerto ya (un exec que falla, un helper que sale apenas arranca). Devuelve
    /// [`StartupCheck::Alive`] si sigue vivo, [`StartupCheck::Died`] si murió (ya
    /// cortado acá, con lo de la limpieza), y [`StartupCheck::Gone`] si el flujo
    /// activo ya no es el de este `id` —lo quitó el recolector o un corte
    /// concurrente, que ya limpió—. Distinguir `Died` de `Gone` importa: en `Gone`
    /// no hay teardown que repetir, pero el arranque igual falló.
    ///
    /// Es una comprobación **inmediata**, sin espera: confirma que el arranque llegó
    /// a producir un proceso vivo, no que la captura funcione ni que lleguen marcos
    /// (en este corte la captura es un stub que falla a propósito; que un helper que
    /// muere más tarde corte el flujo lo nota [`reap`] o la tarea que sirve, que
    /// emiten el cambio de estado). Cierra el hueco de «el arranque devolvió éxito
    /// aunque el helper ya no estaba».
    pub async fn confirm_still_running(&mut self, id: &str) -> StartupCheck {
        let dead = match self.running.as_mut() {
            Some(running) if running.id == id => match running.child.try_wait() {
                // Salió solo (un exec que falla, un helper que muere apenas arranca).
                Ok(Some(_)) => {
                    warn!(%id, "segunda pantalla: el helper de captura murió apenas arrancó");
                    true
                }
                // Sigue vivo: el arranque llegó a producir un proceso corriendo.
                Ok(None) => false,
                // No se pudo consultar el estado del helper: se trata como no-vivo y se
                // corta, igual que `reap`. Reportarlo `Alive` dejaría el arranque como
                // bueno con un estado desconocido.
                Err(err) => {
                    warn!(%id, %err, "segunda pantalla: no se pudo consultar el helper de captura al arrancar, se corta");
                    true
                }
            },
            // Ya no hay flujo de este `id` (el recolector o un corte concurrente lo
            // quitó y ya limpió): el arranque no quedó activo, y no hay teardown que
            // repetir.
            _ => return StartupCheck::Gone,
        };
        if dead {
            // `running` sigue presente (no hubo `await` desde que se comprobó), así
            // que `stop` devuelve `Some`; aun así, si no hubiera nada que cortar, es
            // un `Gone`.
            self.stop()
                .await
                .map_or(StartupCheck::Gone, StartupCheck::Died)
        } else {
            StartupCheck::Alive
        }
    }

    /// Junta el helper si terminó por su cuenta (la captura falló, el compositor se
    /// fue). Devuelve lo que hace falta para la limpieza, o `None` si sigue vivo o
    /// no había ninguno. Es el respaldo de la tarea que sirve, que normalmente nota
    /// el fin antes (su lectura de los marcos corta).
    pub async fn reap(&mut self) -> Option<Stopped> {
        let running = self.running.as_mut()?;
        match running.child.try_wait() {
            Ok(Some(status)) => {
                warn!(
                    device_id = %running.device_id,
                    "segunda pantalla: el helper de captura terminó ({status})"
                );
                self.stop().await
            }
            Ok(None) => None,
            Err(err) => {
                warn!(%err, "no se pudo consultar el helper de captura, se corta");
                self.stop().await
            }
        }
    }
}

/// Serializa las pruebas, de este módulo y de `channel`, que fijan
/// `VASAK_CONNECT_SCREENCAST_BIN`: es una variable del proceso entero.
#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    // `helper_path` lee una variable del entorno del proceso: las pruebas que la
    // tocan van de a una, también las de otros módulos (`channel`).
    use super::TEST_ENV_LOCK as ENV;

    /// Un helper falso: un guion que reemplaza al binario empaquetado.
    fn fake_helper(dir: &tempfile::TempDir, body: &str) -> String {
        let path = dir.path().join("helper.sh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn params(device: &str, id: &str) -> StartParams {
        StartParams {
            device_id: device.into(),
            session_id: 1,
            id: id.into(),
            output: "HEADLESS-1".into(),
            width: 2400,
            height: 1080,
            refresh_mhz: 60_000,
            density: 420,
        }
    }

    #[test]
    fn sin_pantalla_activa_el_estado_esta_vacio() {
        let bridge = ScreencastBridge::default();
        let state = bridge.state();
        assert!(!state.active);
        assert!(state.device_id.is_empty() && state.output.is_empty());
        assert_eq!((state.width, state.height), (0, 0));
        assert_eq!(bridge.active_device(), None);
        assert_eq!(bridge.active_id(), None);
    }

    #[tokio::test]
    async fn arrancar_deja_el_estado_activo_y_una_segunda_vez_da_ocupado() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );

        let mut bridge = ScreencastBridge::default();
        bridge.start(params("pixel", "s1")).expect("arranca");

        let state = bridge.state();
        assert!(state.active);
        assert_eq!(state.device_id, "pixel");
        assert_eq!(state.output, "HEADLESS-1");
        assert_eq!((state.width, state.height), (2400, 1080));
        assert_eq!(bridge.active_device(), Some("pixel"));
        assert_eq!(bridge.active_id(), Some("s1"));

        // Una sola a la vez: la segunda se rechaza y no pisa a la primera.
        let busy = bridge.start(params("otro", "s2"));
        assert!(matches!(busy, Err(ScreencastError::Busy)));
        assert_eq!(bridge.active_id(), Some("s1"));

        bridge.stop().await.expect("había una");
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn un_helper_que_no_existe_da_error_de_arranque_y_no_deja_estado() {
        let _env = ENV.lock().await;
        std::env::set_var("VASAK_CONNECT_SCREENCAST_BIN", "/no/existe/helper");

        let mut bridge = ScreencastBridge::default();
        let result = bridge.start(params("pixel", "s1"));
        assert!(matches!(result, Err(ScreencastError::Spawn(_))));
        assert!(!bridge.state().active);

        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn el_helper_recibe_la_salida_y_la_geometria_por_argumentos() {
        use tokio::io::AsyncReadExt;
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "echo \"$@\""),
        );

        let mut bridge = ScreencastBridge::default();
        let mut stdout = bridge.start(params("pixel", "s1")).unwrap();
        let mut out = String::new();
        stdout.read_to_string(&mut out).await.unwrap();
        assert_eq!(
            out.trim(),
            "--output HEADLESS-1 --width 2400 --height 1080 --refresh-mhz 60000 --density 420"
        );

        bridge.stop().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn cortar_devuelve_lo_necesario_para_limpiar_y_libera_el_puente() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );

        let mut bridge = ScreencastBridge::default();
        assert!(
            bridge.stop().await.is_none(),
            "sin pantalla no hay nada que cortar"
        );

        bridge.start(params("pixel", "s1")).unwrap();
        let stopped = bridge.stop().await.expect("había una");
        assert_eq!(stopped.device_id, "pixel");
        assert_eq!(stopped.output, "HEADLESS-1");
        assert_eq!(stopped.id, "s1");
        assert!(!bridge.state().active);

        // Liberado: se puede arrancar otra.
        bridge
            .start(params("otro", "s2"))
            .expect("arranca de nuevo");
        bridge.stop().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn stop_if_id_no_corta_un_flujo_que_no_es_el_suyo() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );

        let mut bridge = ScreencastBridge::default();
        bridge.start(params("pixel", "nuevo")).unwrap();

        // Un corte tardío de un flujo viejo no mata al nuevo.
        assert!(bridge.stop_if_id("viejo").await.is_none());
        assert_eq!(bridge.active_id(), Some("nuevo"));

        let stopped = bridge.stop_if_id("nuevo").await.expect("es el suyo");
        assert_eq!(stopped.id, "nuevo");
        assert!(!bridge.state().active);
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn stop_if_id_and_device_corta_solo_si_coinciden_el_id_y_el_par() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );

        let mut bridge = ScreencastBridge::default();
        assert!(
            bridge.stop_if_id_and_device("s1", "pixel").await.is_none(),
            "sin pantalla no hay nada que cortar"
        );
        bridge.start(params("pixel", "s1")).unwrap();

        // Id equivocado con el par correcto: no corta.
        assert!(bridge
            .stop_if_id_and_device("otro-id", "pixel")
            .await
            .is_none());
        assert!(bridge.state().active);

        // Id y par correctos: corta y devuelve lo de la limpieza.
        let stopped = bridge
            .stop_if_id_and_device("s1", "pixel")
            .await
            .expect("coinciden los dos");
        assert_eq!(
            (stopped.id.as_str(), stopped.device_id.as_str()),
            ("s1", "pixel")
        );
        assert_eq!(stopped.output, "HEADLESS-1");
        assert!(!bridge.state().active);
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    // El caso de ataque: el id `screencast-<pid>-<n>` es adivinable, así que un
    // segundo par pareado que acierta el id del flujo de A no lo corta.
    #[tokio::test]
    async fn un_par_ajeno_que_acierta_el_id_no_corta_la_pantalla_de_otro() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );

        let mut bridge = ScreencastBridge::default();
        bridge
            .start(params("telefono-a", "screencast-1-1"))
            .unwrap();

        assert!(
            bridge
                .stop_if_id_and_device("screencast-1-1", "telefono-b")
                .await
                .is_none(),
            "el par B manda el id correcto de A y no debe cortar"
        );
        assert!(bridge.state().active, "la pantalla de A sigue");
        assert_eq!(bridge.active_device(), Some("telefono-a"));
        assert_eq!(bridge.active_id(), Some("screencast-1-1"));

        // También con el par correcto y otro id (un flujo viejo de A).
        assert!(bridge
            .stop_if_id_and_device("screencast-1-0", "telefono-a")
            .await
            .is_none());
        assert!(bridge.state().active);

        assert!(bridge
            .stop_if_id_and_device("screencast-1-1", "telefono-a")
            .await
            .is_some());
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn stop_if_device_and_session_corta_solo_si_coinciden_el_par_y_la_sesion() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );

        let mut bridge = ScreencastBridge::default();
        assert!(bridge
            .stop_if_device_and_session("pixel", 1)
            .await
            .is_none());
        let mut p = params("pixel", "s1");
        p.session_id = 7;
        bridge.start(p).unwrap();

        // Se cierra la sesión de otro par: la pantalla de «pixel» sigue.
        assert!(bridge.stop_if_device_and_session("otro", 7).await.is_none());
        // Se cierra la sesión VIEJA del mismo par (la reemplazó la 7): sigue.
        assert!(bridge
            .stop_if_device_and_session("pixel", 6)
            .await
            .is_none());
        assert!(bridge.state().active);

        assert!(bridge
            .stop_if_device_and_session("pixel", 7)
            .await
            .is_some());
        assert!(!bridge.state().active);
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    /// Una tarea que se queda esperando para siempre y avisa cuando se la suelta
    /// (se aborta): al soltarse el emisor, el receptor ve el canal cerrado.
    fn parked_task() -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _tx = tx;
            std::future::pending::<()>().await;
        });
        (handle, rx)
    }

    async fn was_aborted(rx: tokio::sync::oneshot::Receiver<()>) -> bool {
        matches!(
            tokio::time::timeout(Duration::from_millis(500), rx).await,
            Ok(Err(_))
        )
    }

    #[tokio::test]
    async fn cortar_aborta_la_tarea_que_sirve_el_flujo() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );
        let mut bridge = ScreencastBridge::default();
        bridge.start(params("pixel", "s1")).unwrap();
        let (handle, rx) = parked_task();
        // Es el flujo activo: se guarda, así que no devuelve ninguna huérfana.
        assert!(bridge.attach_serve_task("s1", handle).is_none());

        bridge.stop().await.expect("había una");
        assert!(was_aborted(rx).await, "la tarea que sirve debía abortarse");
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn una_tarea_soltada_o_de_otro_flujo_no_se_aborta_al_cortar() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );
        let mut bridge = ScreencastBridge::default();
        bridge.start(params("pixel", "s1")).unwrap();

        // La tarea se suelta a sí misma antes de su limpieza: el corte no la aborta
        // (si no, se abortaría a mitad de su propio desarmado).
        let (handle, rx) = parked_task();
        assert!(bridge.attach_serve_task("s1", handle).is_none());
        bridge.detach_serve_task("s1");
        // Una tarea de otro flujo no se guarda: se devuelve para que el llamador la
        // aborte. Acá, a propósito, no se aborta, para comprobar que el corte del
        // puente no toca una tarea que nunca guardó.
        let (other, other_rx) = parked_task();
        assert!(
            bridge.attach_serve_task("otro-id", other).is_some(),
            "una tarea ajena se devuelve, no se guarda"
        );

        bridge.stop().await.expect("había una");
        assert!(!was_aborted(rx).await, "la soltada no debe abortarse");
        assert!(
            !was_aborted(other_rx).await,
            "la ajena no se guarda ni se aborta"
        );
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn is_active_dice_si_hay_un_flujo() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );
        let mut bridge = ScreencastBridge::default();
        assert!(!bridge.is_active());
        bridge.start(params("pixel", "s1")).unwrap();
        assert!(bridge.is_active());
        bridge.stop().await;
        assert!(!bridge.is_active());
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn un_helper_que_muere_al_arrancar_se_detecta_y_se_corta() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("VASAK_CONNECT_SCREENCAST_BIN", fake_helper(&dir, "exit 1"));

        let mut bridge = ScreencastBridge::default();
        bridge.start(params("pixel", "s1")).unwrap();
        // Sin esperar a una captura real: sólo a que el proceso ya haya salido.
        let mut stopped = None;
        for _ in 0..100 {
            if let StartupCheck::Died(s) = bridge.confirm_still_running("s1").await {
                stopped = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let stopped = stopped.expect("el helper murió y el arranque debe fallar");
        assert_eq!(
            (stopped.id.as_str(), stopped.output.as_str()),
            ("s1", "HEADLESS-1")
        );
        assert!(!bridge.is_active());
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn un_helper_vivo_o_un_id_ajeno_no_se_cortan_al_confirmar() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );
        let mut bridge = ScreencastBridge::default();
        // Sin ningún flujo arrancado: no hay nada de este `id`, así que `Gone`.
        assert!(matches!(
            bridge.confirm_still_running("s1").await,
            StartupCheck::Gone
        ));
        bridge.start(params("pixel", "s1")).unwrap();
        // El helper de «s1» sigue vivo: `Alive`, no se corta.
        assert!(matches!(
            bridge.confirm_still_running("s1").await,
            StartupCheck::Alive
        ));
        // Un id ajeno no es el flujo activo: `Gone`, y no se corta «s1».
        assert!(matches!(
            bridge.confirm_still_running("otro").await,
            StartupCheck::Gone
        ));
        assert!(bridge.is_active());
        bridge.stop().await;

        // Un helper muerto de OTRO flujo tampoco se corta por un id que no es el suyo.
        std::env::set_var("VASAK_CONNECT_SCREENCAST_BIN", fake_helper(&dir, "exit 1"));
        use tokio::io::AsyncReadExt;
        let mut stdout = bridge.start(params("pixel", "s2")).unwrap();
        // Su salida se cierra cuando el helper sale: ya murió.
        stdout.read_to_end(&mut Vec::new()).await.unwrap();
        assert!(matches!(
            bridge.confirm_still_running("s1").await,
            StartupCheck::Gone
        ));
        assert!(bridge.is_active());
        bridge.stop().await;
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    /// Fuerza que `try_wait()` devuelva `Err` sobre un hijo real: se junta el proceso
    /// por fuera (`waitpid`), así que el `waitpid` posterior de `try_wait` falla con
    /// `ECHILD`. Es determinista y no toca producción.
    fn reap_helper_behind_the_bridges_back(bridge: &ScreencastBridge) {
        let pid = bridge
            .running
            .as_ref()
            .and_then(|r| r.child.id())
            .expect("el helper tiene pid") as libc::pid_t;
        // El helper es `sleep`: se lo mata y se lo junta acá, sin que el puente se entere.
        unsafe {
            assert_eq!(libc::kill(pid, libc::SIGKILL), 0);
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        }
    }

    #[tokio::test]
    async fn si_no_se_puede_consultar_al_helper_al_confirmar_el_arranque_no_se_da_por_vivo() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );
        let mut bridge = ScreencastBridge::default();
        bridge.start(params("pixel", "s1")).unwrap();
        reap_helper_behind_the_bridges_back(&bridge);
        // Comprobación de la premisa: `try_wait` falla de verdad sobre este hijo.
        assert!(
            bridge.running.as_mut().unwrap().child.try_wait().is_err(),
            "la prueba necesita que try_wait devuelva Err"
        );

        let check = bridge.confirm_still_running("s1").await;

        assert!(
            !matches!(check, StartupCheck::Alive),
            "un estado desconocido del helper no puede confirmar el arranque"
        );
        match check {
            StartupCheck::Died(stopped) => {
                assert_eq!(
                    (stopped.id.as_str(), stopped.output.as_str()),
                    ("s1", "HEADLESS-1")
                );
            }
            _ => panic!("debía cortarse el flujo y devolver lo de la limpieza (Died)"),
        }
        assert!(!bridge.is_active(), "el flujo debía cortarse como en reap");
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn si_no_se_puede_consultar_al_helper_reap_tambien_corta() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );
        let mut bridge = ScreencastBridge::default();
        bridge.start(params("pixel", "s1")).unwrap();
        reap_helper_behind_the_bridges_back(&bridge);

        assert!(bridge.reap().await.is_some(), "reap corta ante un Err");
        assert!(!bridge.is_active());
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[tokio::test]
    async fn reap_junta_al_helper_que_termino_y_deja_al_que_sigue_vivo() {
        let _env = ENV.lock().await;
        let dir = tempfile::tempdir().unwrap();

        // Sigue vivo: no hay nada que juntar.
        std::env::set_var(
            "VASAK_CONNECT_SCREENCAST_BIN",
            fake_helper(&dir, "exec sleep 30"),
        );
        let mut bridge = ScreencastBridge::default();
        assert!(bridge.reap().await.is_none(), "sin pantalla no hay nada");
        bridge.start(params("pixel", "s1")).unwrap();
        assert!(bridge.reap().await.is_none());
        assert!(bridge.state().active);
        bridge.stop().await;

        // Terminó por su cuenta (la captura falló): se junta y se limpia.
        std::env::set_var("VASAK_CONNECT_SCREENCAST_BIN", fake_helper(&dir, "exit 3"));
        bridge.start(params("pixel", "s2")).unwrap();
        let mut stopped = None;
        for _ in 0..100 {
            stopped = bridge.reap().await;
            if stopped.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let stopped = stopped.expect("el helper terminó y tiene que juntarse");
        assert_eq!(stopped.id, "s2");
        assert!(!bridge.state().active);
        std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
    }

    #[test]
    fn la_ruta_del_helper_es_la_empaquetada_salvo_que_se_sobreescriba() {
        // Sin la variable: la ruta fija que `permisos-globales` reconoce.
        // `try_lock` porque no hace falta esperar: si otra prueba la tiene
        // puesta, se omite el chequeo del valor por omisión.
        if let Ok(_guard) = ENV.try_lock() {
            std::env::remove_var("VASAK_CONNECT_SCREENCAST_BIN");
            assert_eq!(helper_path(), "/usr/bin/vasak-connect-screencast");
        }
    }

    #[test]
    fn los_errores_de_la_segunda_pantalla_se_explican_en_castellano() {
        assert!(ScreencastError::Busy.to_string().contains("ya hay"));
        assert!(ScreencastError::NoFrames.to_string().contains("marcos"));
        let spawn = ScreencastError::Spawn(std::io::Error::other("boom"));
        assert!(spawn.to_string().contains("boom"));
    }
}
