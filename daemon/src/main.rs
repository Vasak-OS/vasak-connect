//! The VasakOS Android device service.
//!
//! Watches for phones, lists what is installed on them, and opens their apps as
//! ordinary windows on this desktop — one window per app, not a phone screen in
//! a box.
//!
//! It draws nothing. The panel menu, the notification centre and the settings
//! screen all live in applications that already exist, and none of them can
//! render into another's window; there is no interface for a process here to
//! own. That is why this is a plain Rust daemon and not a Tauri application:
//! a WebKit runtime resident for a service with no window is the mistake
//! already documented for two other daemons in this system.
//!
//! Runs on the session bus. Everything it touches — the phone, the adb server,
//! the windows, the list of known devices — belongs to the logged-in user.

mod adb;
mod caller;
mod channel;
mod hotplug;
mod icon_extract;
mod icons;
mod input_inject;
mod notify;
mod permiso;
mod registry;
mod screencast;
mod wayfire_ipc;
mod webcam;
mod windows;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::Mutex;
use tokio::time::{interval, sleep};
use tracing::{debug, error, info, warn};
use zbus::fdo::Error as FdoError;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{connection, interface};

use registry::Registry;
use screencast::ScreencastBridge;
use vasak_connect_protocol::{
    App, Camera, Device, DeviceState, RunningApp, SecondScreenState, WebcamState, SERVICE_NAME,
    SERVICE_PATH,
};
use webcam::WebcamBridge;
use windows::WindowManager;

/// How often finished scrcpy processes are collected.
///
/// A closed window should disappear from the panel promptly, but this runs
/// forever, so it is a compromise rather than a tight loop: one wakeup per
/// second in a service that is otherwise idle is exactly the cost this project
/// has been removing elsewhere.
const REAP_INTERVAL: Duration = Duration::from_secs(2);

/// Cuánto se le da a scrcpy para fracasar antes de dar el arranque por bueno.
///
/// Medido contra un motorola edge 40 por USB: un modo que el codificador del
/// teléfono no puede configurar muere a los **2,5 s** —scrcpy tiene que empujar
/// su servidor, abrir la cámara y recién ahí configurar el codificador—, y un
/// túnel que no levanta tarda **7 s** en darse por vencido. Tres segundos cubren
/// el primero, que es el que queda una vez arreglado el segundo.
///
/// No más, porque es tiempo que paga **cada** arranque que sí funciona: el
/// fallo contesta apenas ocurre, pero el caso bueno espera hasta el final para
/// poder decir que sí.
const ESPERA_DE_ARRANQUE: Duration = Duration::from_secs(3);

/// Cada cuánto se mira si scrcpy sigue vivo durante esa espera.
///
/// Se mira varias veces en lugar de dormir la espera entera de un saque: así un
/// fallo contesta cuando ocurre y no cuando se acaba el plazo.
const PASO_DE_ESPERA: Duration = Duration::from_millis(250);

/// After udev reports a device, adb needs a moment before it lists it.
const SETTLE: Duration = Duration::from_millis(600);

struct State {
    devices: HashMap<String, Device>,
    /// Cached per device. Listing takes seconds, and the menu is opened far
    /// more often than apps are installed.
    apps: HashMap<String, Vec<App>>,
    /// El número de la última extracción de íconos lanzada por serial.
    ///
    /// La extracción corre en segundo plano y puede tardar hasta su techo, así
    /// que dos `list_apps(refresh)` solapados dejan dos tareas vivas. Cada una se
    /// lleva un número al nacer; al terminar, sólo la que sigue siendo la última
    /// (su número coincide con éste) actualiza el caché y emite la señal. Las
    /// superadas se callan, para que el menú no reciba señales rancias.
    icon_gen: HashMap<String, u64>,
    /// Cached like the app list, and for the same reason: enumerating sensor
    /// modes takes seconds. Camera hardware does not change while a phone is
    /// plugged in, so this only needs dropping when the device leaves.
    cameras: HashMap<String, Vec<Camera>>,
    windows: WindowManager,
    /// At most one stream: a V4L2 device takes a single producer.
    webcam: WebcamBridge,
    /// La segunda pantalla activa, si hay una. En este corte se transmite una sola
    /// a la vez (ver [`ScreencastBridge`]).
    second_screen: ScreencastBridge,
    registry: Registry,
    /// El estado del canal de red teléfono↔escritorio. `None` hasta que arranca
    /// (o si no pudo: sin identidad TLS, el resto del servicio sigue andando).
    channel: Option<channel::ChannelRuntime>,
}

impl State {
    fn device(&self, serial: &str) -> Result<&Device, FdoError> {
        self.devices.get(serial).ok_or_else(|| {
            FdoError::Failed(format!("no hay ningún dispositivo con el serial {serial}"))
        })
    }
}

struct ConnectService {
    state: Arc<Mutex<State>>,
}

#[interface(name = "ar.net.vasak.os.Connect")]
impl ConnectService {
    /// Every phone the service can currently see.
    async fn list_devices(&self) -> Vec<Device> {
        self.state.lock().await.devices.values().cloned().collect()
    }

    /// Phones this person has accepted before, whether or not they are here now.
    ///
    /// This is what the settings screen shows. A device that is not connected
    /// still has to be listed, or there is no way to forget one.
    async fn list_known_devices(&self) -> Vec<(String, String, String, String)> {
        let state = self.state.lock().await;
        state
            .registry
            .all()
            .map(|(serial, known)| {
                (
                    serial.clone(),
                    known.display_name().to_owned(),
                    known.first_seen.clone(),
                    known.last_address.clone(),
                )
            })
            .collect()
    }

    /// The apps installed on a device.
    ///
    /// Answers from cache when it can. `refresh` forces a re-read, which is
    /// what the menu should do after the person installs something on the
    /// phone — there is no signal for that.
    ///
    /// Los íconos son un extra best-effort y **nunca** bloquean esta llamada:
    /// devuelve la lista enumerada ya, con los íconos que haya en el caché en
    /// disco, y lanza la extracción en segundo plano. Cuando termina, actualiza
    /// el caché y emite [`ConnectService::apps_updated`] para que el menú abierto
    /// repinte releyendo `list_apps`. Antes esperaba a la extracción y, con caché
    /// frío, un teléfono trabado colgaba la primera apertura hasta su techo.
    async fn list_apps(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        serial: &str,
        refresh: bool,
    ) -> Result<Vec<App>, FdoError> {
        {
            let state = self.state.lock().await;
            let device = state.device(serial)?;
            if device.state == DeviceState::Unauthorized {
                return Err(FdoError::Failed(
                    "el teléfono todavía no aceptó la depuración USB: mirá la pantalla del dispositivo"
                        .into(),
                ));
            }
            if device.state != DeviceState::Ready {
                return Err(FdoError::Failed(format!(
                    "el dispositivo está {}",
                    device.state.as_str()
                )));
            }
            if !refresh {
                if let Some(cached) = state.apps.get(serial) {
                    return Ok(cached.clone());
                }
            }
        }

        // The lock is released while adb works: listing takes seconds and
        // holding it would freeze the panel and every other caller.
        let listed = adb::list_apps(serial)
            .await
            .map_err(|err| FdoError::Failed(err.to_string()))?;

        let apps: Vec<App> = listed
            .into_iter()
            .map(|(package, label, system)| App {
                package,
                label,
                system,
                icon: String::new(),
            })
            .collect();

        // La lista ya enumerada se cachea y se devuelve de inmediato, con los
        // íconos que haya en disco; la extracción no la retiene. `prime_apps`
        // además se lleva el número de esta corrida para el trabajo de fondo.
        let packages: Vec<String> = apps.iter().map(|app| app.package.clone()).collect();
        let (apps, generation) = {
            let mut state = self.state.lock().await;
            prime_apps(&mut state, serial, apps)
        };

        // El teléfono se desconectó mientras adb enumeraba (el candado estaba
        // suelto): devolvemos la lista que alcanzamos a sacar, pero sin cachearla
        // ni lanzar la extracción. No hay a quién avisarle, y `prime_apps` no
        // resembró su entrada en `state.apps`.
        let Some(generation) = generation else {
            return Ok(apps);
        };

        // La extracción corre en segundo plano: empuja el extractor al teléfono,
        // baja los PNG y, al terminar, vuelca los íconos nuevos sobre el caché y
        // avisa al menú. Best-effort de verdad — si falla (adb caído, el teléfono
        // se desenchufó) el menú ya se armó con el ícono de tema o la inicial, y
        // el error sólo se anota. El candado de `State` nunca cruza la extracción.
        let state = self.state.clone();
        let connection = connection.clone();
        let serial = serial.to_string();
        tokio::spawn(async move {
            if let Err(err) = icon_extract::extract_icons(&serial, &packages).await {
                warn!(%serial, %err, "no se pudieron extraer los íconos de las apps");
            }

            let outcome = {
                let mut state = state.lock().await;
                apply_extracted_icons(&mut state, &serial, generation)
            };

            if matches!(outcome, IconRefreshOutcome::Emit) {
                if let Ok(emitter) = SignalEmitter::new(&connection, SERVICE_PATH) {
                    let _ = ConnectService::apps_updated(&emitter, &serial).await;
                }
            }
        });

        Ok(apps)
    }

    /// Opens an app in its own window.
    async fn launch_app(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        serial: &str,
        package: &str,
    ) -> Result<u32, FdoError> {
        caller::authorize_caller(&caller::CONNECT_UI, connection, &header).await?;
        let mut state = self.state.lock().await;
        let device = state.device(serial)?.clone();

        if device.state != DeviceState::Ready {
            return Err(FdoError::Failed(format!(
                "el dispositivo está {}",
                device.state.as_str()
            )));
        }

        let label = state
            .apps
            .get(serial)
            .and_then(|apps| apps.iter().find(|app| app.package == package))
            .map(|app| app.label.clone())
            .unwrap_or_else(|| package.to_string());

        state
            .windows
            .launch(serial, package, &label, device.transport)
            .map_err(|err| FdoError::Failed(err.to_string()))
    }

    async fn stop_app(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        serial: &str,
        package: &str,
    ) -> Result<bool, FdoError> {
        caller::authorize_caller(&caller::CONNECT_UI, connection, &header).await?;
        Ok(self.state.lock().await.windows.stop(serial, package).await)
    }

    /// Every app open in a window right now.
    async fn list_running(&self) -> Vec<RunningApp> {
        let state = self.state.lock().await;
        state
            .windows
            .list()
            .map(|((serial, package), window)| RunningApp {
                serial: serial.clone(),
                package: package.clone(),
                label: window.label.clone(),
                pid: window.pid,
            })
            .collect()
    }

    /// Renames a device in the settings screen.
    async fn set_alias(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        serial: &str,
        alias: &str,
    ) -> Result<bool, FdoError> {
        caller::authorize_caller(&caller::REGISTRY_UI, connection, &header).await?;
        let mut state = self.state.lock().await;
        let changed = state.registry.set_alias(serial, alias);
        if changed {
            state.registry.save_or_log();
        }
        Ok(changed)
    }

    /// Drops a device from the known list.
    ///
    /// This does **not** revoke adb's authorisation, which lives on the phone
    /// and is the thing that actually grants access. Saying otherwise in the
    /// interface would be a lie: revoking for real means "Revoke USB debugging
    /// authorisations" in the phone's developer options.
    async fn forget_device(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        serial: &str,
    ) -> Result<bool, FdoError> {
        caller::authorize_caller(&caller::REGISTRY_UI, connection, &header).await?;
        let mut state = self.state.lock().await;
        let removed = state.registry.forget(serial);
        if removed {
            state.registry.save_or_log();
        }
        Ok(removed)
    }

    // ── Canal de red teléfono↔escritorio ─────────────────────────────────────
    //
    // Estos métodos cruzan una frontera de confianza: deciden con quién se parea,
    // a quién se trata como de confianza y qué puede hacer el teléfono (lanzar
    // apps, mandar archivos). Como todo lo de este servicio corren en el bus de
    // **sesión**, donde cualquier proceso de esa sesión puede invocar cualquier
    // método; para una frontera de confianza eso es demasiado, así que la frontera
    // se cierra **acá**, en el servicio, no se delega al confinamiento del proceso:
    //   • Los métodos con UI viva se limitan a ese binario por la ruta del ejecutable
    //     del llamante (`caller::authorize_caller`): el pareo y las apps
    //     (`request_pairing`, `confirm_pairing`, `launch_app`, `stop_app`) a
    //     `caller::CONNECT_UI` (el escritorio), como el toggle de entrada de más abajo;
    //     y el registro de dispositivos (`set_alias`, `forget_device`) a
    //     `caller::REGISTRY_UI` (la pantalla de ajustes, su único consumidor).
    //   • Los que **todavía no tienen** consumidor (`send_file`, `send_clipboard`,
    //     `unpair_peer`) se niegan enteros (`caller::deny`, deny-all fail-closed) hasta
    //     que aterrice su UI y se les ponga una allowlist: no hay a quién dejar pasar.
    // El cierre por llamante **dificulta** —no impide— que un proceso de la sesión
    // los invoque: no cubre a uno que pueda inyectarse en la UI autorizada
    // (LD_PRELOAD, ptrace según ptrace_scope). El permiso maestro y el confinamiento
    // del proceso siguen valiendo por encima. La lectura (`list_peers`,
    // `list_paired_peers`, `peer_input_access`, `peer_battery`) no muta nada y queda
    // abierta.

    /// Los pares del canal que el servicio ve ahora: descubiertos por mDNS,
    /// conectados o pareados. Una fila por par: `device_id`, nombre, categoría,
    /// huella del certificado, si está pareado y si está conectado.
    async fn list_peers(&self) -> Vec<(String, String, String, String, bool, bool)> {
        let state = self.state.lock().await;
        let Some(ch) = state.channel.as_ref() else {
            return Vec::new();
        };
        ch.peer_rows(&state.registry)
            .into_iter()
            .map(|row| {
                (
                    row.device_id,
                    row.name,
                    row.kind,
                    row.fingerprint,
                    row.paired,
                    row.connected,
                )
            })
            .collect()
    }

    /// Los pares pareados, estén o no conectados ahora. Es lo que la pantalla de
    /// ajustes necesita para poder desparear uno que no está presente.
    async fn list_paired_peers(&self) -> Vec<(String, String, String)> {
        let state = self.state.lock().await;
        state
            .registry
            .paired_peers()
            .map(|(device_id, known)| {
                (
                    device_id.clone(),
                    known.display_name().to_owned(),
                    known.fingerprint.clone(),
                )
            })
            .collect()
    }

    /// Pide parear con un par descubierto. Abre la conexión y le manda el pedido;
    /// las dos pantallas muestran el mismo código. Devuelve si se conocía la
    /// dirección del par para intentarlo.
    async fn request_pairing(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        device_id: &str,
    ) -> Result<bool, FdoError> {
        caller::authorize_caller(&caller::CONNECT_UI, connection, &header).await?;
        let state = self.state.lock().await;
        Ok(match state.channel.as_ref() {
            Some(ch) => ch.request_pairing(device_id),
            None => false,
        })
    }

    /// Confirma o rechaza un pedido de pareo entrante. Al confirmar se fija la
    /// huella del par y queda de confianza; al rechazar se cierra la sesión.
    ///
    /// `verification` es el SAS que las dos pantallas mostraron: confirmar sólo
    /// avanza si reproduce el del intento pendiente, atando la decisión a ese
    /// intento concreto y no a un `device_id` suelto. Fail-closed si no coincide
    /// o si no hay un SAS pendiente.
    async fn confirm_pairing(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        device_id: &str,
        verification: &str,
        accept: bool,
    ) -> Result<bool, FdoError> {
        caller::authorize_caller(&caller::CONNECT_UI, connection, &header).await?;
        Ok(
            channel::confirm_pairing(&self.state, connection, device_id, verification, accept)
                .await,
        )
    }

    /// Deshace el pareo de un par: borra su huella fijada y, si está conectado, le
    /// avisa y cierra la sesión.
    ///
    /// Devuelve error si el cambio no se pudo guardar: desparear es un cambio de
    /// confianza, y hay que avisarle a quien lo pidió si no quedó en el disco —al
    /// reiniciar volvería el par viejo— en vez de reportar un éxito falso. `false`
    /// significa que no había nada que desparear.
    async fn unpair_peer(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        device_id: &str,
    ) -> Result<bool, FdoError> {
        caller::deny("UnpairPeer")?;
        channel::unpair_peer(&self.state, connection, device_id)
            .await
            .map_err(FdoError::Failed)
    }

    // ── Toggle de entrada (KVM) por par ──────────────────────────────────────
    //
    // `revoke_input`/`enable_input` son el interruptor **por teléfono**, aparte
    // del permiso maestro global `input` de vasak-permissions. Corren en el bus
    // de **sesión**, donde cualquier proceso puede invocar cualquier método, así
    // que los dos mutadores se cierran a la UI que ofrece el interruptor
    // (`caller::authorize_caller` con `caller::INPUT_TOGGLE`, allowlist por ruta del
    // ejecutable): un
    // proceso cualquiera de la sesión no debería poder volver a habilitarse el
    // KVM que la persona apagó. El permiso maestro global sigue decidiendo por
    // encima (habilitar un par no lo saltea) y el confinamiento del proceso
    // (AppArmor) sigue valiendo; el cierre por llamante **dificulta** —no impide—
    // que un proceso de la misma sesión toque el toggle: no cubre a uno que pueda
    // inyectarse en la UI autorizada (LD_PRELOAD, ptrace según ptrace_scope). La
    // lectura (`peer_input_access`) no muta nada y queda abierta.
    //
    // El cierre por llamante del toggle no es, por sí solo, lo que sostiene la
    // revocación: desaparear tampoco la resetea. `unpair_peer` corre sin cierre por
    // llamante, pero [`registry::Registry::unpin_peer`] conserva el `input_access`
    // del par (borra sólo la huella), así que re-parearlo lo deja `Revoked` y no
    // `Unset`. Cierra el hueco de que la vía desaparear→re-parear —`unpair_peer` y
    // el pareo, sin cierre por llamante— sirviera para reabrir el KVM que la persona
    // apagó sin volver a pasar por `enable_input`.

    /// Revoca el acceso a la entrada (KVM) de un par: deja su estado por par en
    /// `Revoked` y, si está conectado, le suelta cualquier botón apretado. La
    /// revocación **pega**: el par no vuelve a pasar la puerta de entrada ni se le
    /// vuelve a preguntar hasta re-habilitarlo con [`ConnectService::enable_input`].
    ///
    /// Es un control por teléfono, **aparte** del permiso global `input` de
    /// vasak-permissions (el interruptor maestro, por binario, que queda como está).
    /// Devuelve error si el cambio no se pudo guardar —al reiniciar volvería el
    /// acceso viejo—; `false` si no había un par pareado con ese id.
    async fn revoke_input(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        device_id: &str,
    ) -> Result<bool, FdoError> {
        caller::authorize_caller(&caller::INPUT_TOGGLE, connection, &header).await?;
        let changed = channel::revoke_input(&self.state, device_id)
            .await
            .map_err(FdoError::Failed)?;
        if changed {
            // Para que el panel repinte el toggle del par sin tener que sondear.
            channel::emit_peer_changed(connection).await;
        }
        Ok(changed)
    }

    /// Re-habilita el acceso a la entrada (KVM) de un par revocado: deja su estado
    /// por par en `Granted`. El permiso global `input` sigue decidiendo —habilitar
    /// un par no lo saltea—: el próximo evento del par reconsulta el maestro.
    ///
    /// Devuelve error si el cambio no se pudo guardar; `false` si no había un par
    /// pareado con ese id.
    async fn enable_input(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        device_id: &str,
    ) -> Result<bool, FdoError> {
        caller::authorize_caller(&caller::INPUT_TOGGLE, connection, &header).await?;
        let changed = channel::enable_input(&self.state, device_id)
            .await
            .map_err(FdoError::Failed)?;
        if changed {
            channel::emit_peer_changed(connection).await;
        }
        Ok(changed)
    }

    /// El estado del toggle de entrada (KVM) **por par**, de sólo lectura. Es el
    /// lado de lectura de [`ConnectService::revoke_input`]/[`ConnectService::enable_input`],
    /// para que una UI por-dispositivo pinte el interruptor —y sepa cuál mostrar—
    /// sin sondear ni cambiar nada. Devuelve `"unset"`, `"granted"` o `"revoked"`;
    /// un `device_id` desconocido (o sin pareo) da `"unset"`, el default, sin error.
    /// No toca el estado por par ni el inyector.
    async fn peer_input_access(&self, device_id: &str) -> String {
        self.state
            .lock()
            .await
            .registry
            .peer_input_access(device_id)
            .as_str()
            .to_owned()
    }

    /// La última batería conocida de un par: `(conocida, nivel 0–100, cargando)`.
    /// `conocida` es `false` si el par nunca la informó en esta sesión.
    async fn peer_battery(&self, device_id: &str) -> (bool, u8, bool) {
        channel::peer_battery(&self.state, device_id).await
    }

    /// Manda el texto copiado en el escritorio a cada par pareado y conectado.
    /// Devuelve a cuántos llegó. Lo llama el escritorio cuando cambia el
    /// portapapeles local.
    async fn send_clipboard(&self, text: &str) -> Result<u32, FdoError> {
        caller::deny("SendClipboard")?;
        Ok(channel::send_clipboard(&self.state, text).await)
    }

    /// Envía un archivo local a un par pareado y conectado. Abre un puerto TLS de
    /// carga, le anuncia el archivo al par y le sirve los bytes cuando se conecta.
    /// Devuelve el id de la transferencia: el panel lo usa para casar las señales
    /// `file_send_progress` y `file_send_finished`. Error si el archivo no existe o
    /// no es legible, o si no hay un par pareado y conectado con ese id.
    async fn send_file(&self, device_id: &str, path: &str) -> Result<String, FdoError> {
        caller::deny("SendFile")?;
        channel::send_file(&self.state, device_id, path)
            .await
            .map_err(FdoError::Failed)
    }

    /// The cameras on a device.
    ///
    /// Cached: the phone has to walk every sensor mode to answer, which takes
    /// seconds, and a picker that stalls each time it opens is worse than one
    /// that shows slightly stale hardware — which cannot change anyway while
    /// the same phone is plugged in.
    async fn list_cameras(&self, serial: &str, refresh: bool) -> Result<Vec<Camera>, FdoError> {
        {
            let state = self.state.lock().await;
            let device = state.device(serial)?;
            if device.state != DeviceState::Ready {
                return Err(FdoError::Failed(format!(
                    "el dispositivo está {}",
                    device.state.as_str()
                )));
            }
            if !refresh {
                if let Some(cached) = state.cameras.get(serial) {
                    return Ok(cached.clone());
                }
            }
        }

        // Lock released while scrcpy asks the phone, for the same reason as the
        // app list: holding it would freeze the panel for the whole call.
        let cameras = webcam::list_cameras(serial)
            .await
            .map_err(|err| FdoError::Failed(err.to_string()))?;

        let mut state = self.state.lock().await;
        state.cameras.insert(serial.to_string(), cameras.clone());
        Ok(cameras)
    }

    /// Starts feeding a phone camera into the loopback device.
    ///
    /// Returns the device path other applications should open. `size` may be
    /// empty to let the phone choose, and `fps` may be 0 for the same reason;
    /// both should otherwise come from [`ConnectService::list_cameras`], since
    /// a mode the sensor does not have makes the stream die on start.
    async fn start_webcam(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        serial: &str,
        camera_id: &str,
        size: &str,
        fps: u32,
    ) -> Result<String, FdoError> {
        // El nombre del teléfono se lee antes de soltar el candado, y el
        // permiso se pregunta **después** de soltarlo: del otro lado puede
        // haber una persona leyendo un diálogo, y sostener el candado durante
        // ese rato dejaría al resto del servicio esperando a que conteste.
        let (nombre, listo) = {
            let state = self.state.lock().await;
            let device = state.device(serial)?.clone();
            (device.model.clone(), device.state == DeviceState::Ready)
        };

        if !listo {
            let state = self.state.lock().await;
            let device = state.device(serial)?.clone();
            return Err(FdoError::Failed(format!(
                "el dispositivo está {}",
                device.state.as_str()
            )));
        }

        // La cámara del teléfono es una cámara que enciende el escritorio, así
        // que pasa por el mismo permiso que la del equipo: se pregunta una vez,
        // queda anotada en Privacidad y seguridad, y se puede revocar desde
        // ahí. Y falla cerrado — si el servicio no contesta, no se enciende.
        permiso::puede_usar_la_camara(&nombre)
            .await
            .map_err(FdoError::AccessDenied)?;

        let mut state = self.state.lock().await;

        let (path, intento) = state
            .webcam
            .start(serial, camera_id, size, fps)
            .map_err(|err| FdoError::Failed(err.to_string()))?;
        drop(state);

        // `spawn` contesta que sí mucho antes de que haya cámara: scrcpy todavía
        // tiene que empujar su servidor al teléfono, y el arranque que fracasa
        // fracasa después. Sin esta espera la llamada devolvía la ruta del
        // dispositivo igual, así que quien la hizo no tenía error que mostrar y
        // el interruptor se apagaba solo un par de segundos más tarde.
        //
        // El candado va suelto durante la espera, por lo mismo que el permiso se
        // pregunta con el candado suelto: sostenerlo deja al resto del servicio
        // esperando, y acá adentro está el recolector, que corre cada dos
        // segundos.
        let limite = Instant::now() + ESPERA_DE_ARRANQUE;
        loop {
            sleep(PASO_DE_ESPERA).await;

            let mut state = self.state.lock().await;
            if let Some(motivo) = state.webcam.murio_al_arrancar(intento) {
                return Err(FdoError::Failed(motivo));
            }
            if Instant::now() >= limite {
                break;
            }
        }

        let state = self.state.lock().await;

        let announced = state.webcam.state();
        drop(state);
        let _ = ConnectService::webcam_changed(&emitter, announced).await;
        Ok(path)
    }

    /// Stops the stream, if there is one.
    async fn stop_webcam(&self, #[zbus(signal_emitter)] emitter: SignalEmitter<'_>) -> bool {
        let mut state = self.state.lock().await;
        let stopped = state.webcam.stop().await;
        if stopped {
            let announced = state.webcam.state();
            drop(state);
            let _ = ConnectService::webcam_changed(&emitter, announced).await;
        }
        stopped
    }

    /// What the webcam bridge is doing, and whether it could run at all.
    ///
    /// The loopback path is reported even when nothing is streaming: an empty
    /// one means the kernel module is missing, and a settings screen has to be
    /// able to say that *before* somebody presses a button that cannot work.
    async fn webcam_state(&self) -> WebcamState {
        self.state.lock().await.webcam.state()
    }

    /// Arranca una segunda pantalla hacia un teléfono pareado y conectado: crea la
    /// salida headless en Wayfire, lanza el helper de captura y le ofrece el flujo
    /// de video al teléfono por el canal pareado. El teléfono la pinta a pantalla
    /// completa como pantalla extendida. Es la vía desde la PC (p. ej. un botón del
    /// panel); el teléfono también la inicia por su cuenta con un `ScreencastRequest`,
    /// y las dos convergen en la misma maquinaria.
    ///
    /// `device_id` es el del par (el de `list_peers`); `width`/`height` son el tamaño
    /// de la pantalla extendida, `refresh_mhz` el refresco en milihercios (60000 = 60
    /// Hz, cadencia del stream) y `density` la densidad del teléfono en DPI
    /// (informativa por ahora).
    ///
    /// Tres puertas, para que no la dispare cualquier código del webview sin
    /// intención: (1) el permiso por capacidad revocable (`second-screen`), que
    /// **falla cerrado** —si el servicio de permisos no está, no contesta o deniega,
    /// no arranca—; (2) exige un par **pareado** con sesión viva (si no, error sin
    /// tocar Wayfire); (3) acota la geometría con el mismo `validate_screencast_geometry`
    /// que la vía del teléfono. En este corte se transmite **una** a la vez.
    async fn start_second_screen(
        &self,
        device_id: &str,
        width: u32,
        height: u32,
        refresh_mhz: u32,
        density: u32,
    ) -> Result<(), FdoError> {
        // El permiso se pregunta con el candado suelto: del otro lado puede haber
        // una persona leyendo un diálogo. Falla cerrado, igual que la cámara.
        permiso::puede(permiso::SECOND_SCREEN, device_id)
            .await
            .map_err(FdoError::AccessDenied)?;
        channel::request_second_screen(&self.state, device_id, width, height, refresh_mhz, density)
            .await
            .map_err(FdoError::Failed)
    }

    /// Corta la segunda pantalla activa, si hay una. Devuelve `true` si había una
    /// que cortar. Le avisa además al teléfono para que deje de pintarla.
    async fn stop_second_screen(&self) -> bool {
        channel::stop_second_screen(&self.state).await
    }

    /// Qué está haciendo la segunda pantalla: si hay un teléfono recibiendo una
    /// salida del escritorio y, en ese caso, cuál y con qué geometría. Deja que el
    /// panel y la pantalla de ajustes muestren «Pixel 8 como 2ª pantalla» sin
    /// esperar a la próxima señal.
    async fn second_screen_state(&self) -> SecondScreenState {
        self.state.lock().await.second_screen.state()
    }

    #[zbus(signal)]
    async fn device_added(emitter: &SignalEmitter<'_>, device: Device) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn device_removed(emitter: &SignalEmitter<'_>, serial: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn device_changed(emitter: &SignalEmitter<'_>, device: Device) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn app_closed(
        emitter: &SignalEmitter<'_>,
        serial: &str,
        package: &str,
    ) -> zbus::Result<()>;

    /// Los íconos de las apps de un dispositivo terminaron de extraerse y el
    /// caché quedó actualizado.
    ///
    /// `list_apps` devuelve de inmediato con los íconos que haya en disco y lanza
    /// la extracción en segundo plano; esta señal avisa cuando terminó, para que
    /// el menú abierto repinte releyendo [`ConnectService::list_apps`] (que ahora
    /// contesta al instante desde el caché). La primera apertura con caché frío
    /// muestra iniciales y, un instante después, los íconos reales.
    #[zbus(signal)]
    async fn apps_updated(emitter: &SignalEmitter<'_>, serial: &str) -> zbus::Result<()>;

    /// The bridge started, stopped, or died on its own.
    ///
    /// The last case is why this is a signal and not just a return value: the
    /// phone locking or another app grabbing the camera ends the stream with
    /// nobody having asked, and a panel showing "streaming" forever after is
    /// the bug this prevents.
    #[zbus(signal)]
    async fn webcam_changed(emitter: &SignalEmitter<'_>, state: WebcamState) -> zbus::Result<()>;

    /// La segunda pantalla arrancó, se cortó, o terminó sola.
    ///
    /// Como con la cámara, el último caso es por lo que es una señal y no sólo un
    /// valor de retorno: el teléfono se desconecta, se despara o el helper de
    /// captura muere sin que nadie lo pida, y un panel que siga mostrando «2ª
    /// pantalla activa» para siempre es justo el bug que esto evita.
    #[zbus(signal)]
    async fn second_screen_changed(
        emitter: &SignalEmitter<'_>,
        state: SecondScreenState,
    ) -> zbus::Result<()>;

    /// Cambió el conjunto de pares del canal: alguno apareció, se conectó, se
    /// pareó o se fue. El panel y la pantalla de ajustes repintan la lista con
    /// [`ConnectService::list_peers`].
    #[zbus(signal)]
    async fn peers_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// Un par pide parear. Trae el código de verificación que las dos pantallas
    /// muestran; la persona confirma con [`ConnectService::confirm_pairing`].
    #[zbus(signal)]
    async fn pairing_requested(
        emitter: &SignalEmitter<'_>,
        device_id: &str,
        name: &str,
        verification: &str,
    ) -> zbus::Result<()>;

    /// Un par informó su batería. `level` ya viene recortado a 0–100.
    #[zbus(signal)]
    async fn peer_battery_changed(
        emitter: &SignalEmitter<'_>,
        device_id: &str,
        level: u8,
        charging: bool,
    ) -> zbus::Result<()>;

    /// Un par pareado copió texto; el escritorio lo aplica al portapapeles local.
    #[zbus(signal)]
    async fn clipboard_received(emitter: &SignalEmitter<'_>, text: &str) -> zbus::Result<()>;

    /// Un par pareado envió un archivo, ya recibido y guardado en la carpeta de
    /// descargas. Trae el nombre final y la ruta; el escritorio o la galería
    /// deciden qué hacer, el daemon no abre el archivo.
    #[zbus(signal)]
    async fn file_received(emitter: &SignalEmitter<'_>, name: &str, path: &str)
        -> zbus::Result<()>;

    /// Progreso de un envío saliente: `sent` de `total` bytes mandados al par. El
    /// `id` es el que devolvió [`ConnectService::send_file`].
    #[zbus(signal)]
    async fn file_send_progress(
        emitter: &SignalEmitter<'_>,
        device_id: &str,
        id: &str,
        sent: u64,
        total: u64,
    ) -> zbus::Result<()>;

    /// Fin de un envío saliente: `ok` si llegó entero; si no, `error` dice por qué
    /// (el par no se conectó, presentó otra huella, o se cortó a mitad).
    #[zbus(signal)]
    async fn file_send_finished(
        emitter: &SignalEmitter<'_>,
        device_id: &str,
        id: &str,
        ok: bool,
        error: &str,
    ) -> zbus::Result<()>;
}

pub(crate) fn now_iso8601() -> String {
    // Seconds since the epoch, formatted by hand. Pulling in a date library to
    // stamp one field in a config file is not worth the dependency.
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Qué hacer con una extracción de íconos que terminó, ya decidido sin tocar el
/// teléfono.
#[derive(Debug, PartialEq, Eq)]
enum IconRefreshOutcome {
    /// Emitir `AppsUpdated(serial)`: este trabajo es el último y el dispositivo
    /// sigue conectado.
    Emit,
    /// Callarse: lo superó un `list_apps(refresh)` más nuevo, o el dispositivo se
    /// fue a mitad de la extracción.
    Skip,
}

/// Cachea la lista recién enumerada y prepara la extracción en segundo plano.
///
/// Rellena los íconos con lo que ya haya en el caché en disco (vacío la primera
/// vez), guarda la lista en `state.apps` para que las siguientes llamadas
/// contesten al instante, y le asigna a esta corrida el próximo número de
/// extracción del serial. Devuelve la lista —siempre, con sus íconos de disco—
/// para devolverla ya, y el número de corrida para el trabajo de fondo.
///
/// Devuelve `None` como número —sin cachear ni numerar— si el dispositivo ya no
/// está en `state.devices`: el candado estuvo suelto mientras adb enumeraba, y
/// `refresh_devices` pudo sacar el teléfono en esa ventana. Resembrar su entrada
/// en `state.apps` lo resucitaría justo después de que la limpieza la borró, y
/// eso autorizaría una `AppsUpdated` de un teléfono que ya no está (el chequeo de
/// presencia de [`apply_extracted_icons`] mira `state.apps`, que acá quedaría
/// repoblada). `state.devices` es la única fuente de verdad de la presencia. No
/// toca adb ni el teléfono.
fn prime_apps(state: &mut State, serial: &str, mut apps: Vec<App>) -> (Vec<App>, Option<u64>) {
    icons::fill(&mut apps, &icons::cache_dir(serial));
    if !state.devices.contains_key(serial) {
        return (apps, None);
    }
    state.apps.insert(serial.to_string(), apps.clone());
    let generation = state
        .icon_gen
        .entry(serial.to_string())
        .and_modify(|gen| *gen += 1)
        .or_insert(1);
    (apps, Some(*generation))
}

/// Vuelca sobre el caché los íconos recién extraídos y decide si emitir la señal.
///
/// Corre al terminar la extracción, con el candado tomado y sin tocar el
/// teléfono: relee los PNG del caché en disco sobre la lista ya cacheada. Se
/// calla —y no emite— si un `list_apps(refresh)` más nuevo tomó el relevo (su
/// número ya no coincide) o si el dispositivo se desconectó a mitad
/// (`refresh_devices` sacó su entrada de `state.apps`): emitir ahí mandaría al
/// menú a releer una lista rancia o de un teléfono que ya no está.
fn apply_extracted_icons(state: &mut State, serial: &str, generation: u64) -> IconRefreshOutcome {
    if state.icon_gen.get(serial).copied() != Some(generation) {
        return IconRefreshOutcome::Skip;
    }
    let Some(apps) = state.apps.get_mut(serial) else {
        return IconRefreshOutcome::Skip;
    };
    icons::fill(apps, &icons::cache_dir(serial));
    IconRefreshOutcome::Emit
}

/// Reconciles what adb sees with what the service believes, and announces the
/// difference.
///
/// Everything funnels through here — udev events, the periodic sweep, the
/// initial scan — so there is one place where a device is considered to have
/// arrived or left, instead of three that can disagree.
async fn refresh_devices(
    state: &Arc<Mutex<State>>,
    emitter: &SignalEmitter<'_>,
    connection: &zbus::Connection,
) {
    let seen = match adb::devices().await {
        Ok(devices) => devices,
        Err(adb::AdbError::Missing) => {
            error!("adb no está instalado: el servicio no puede hacer nada");
            return;
        }
        Err(err) => {
            warn!(%err, "no se pudo consultar adb");
            return;
        }
    };

    let mut announcements: Vec<(String, String)> = Vec::new();
    let mut gone: Vec<String> = Vec::new();

    {
        let mut state = state.lock().await;
        let now = now_iso8601();

        let mut fresh: HashMap<String, Device> = HashMap::new();
        for mut device in seen {
            device.trusted = state.registry.is_known(&device.serial);

            // A device reached over the network often reports no model, and a
            // menu entry called "172.19.30.45:5555" tells nobody which phone
            // that is. The name recorded the first time it was plugged in is
            // the one the person recognises.
            if device.model.is_empty() {
                if let Some(known) = state.registry.get(&device.serial) {
                    device.model = known.display_name().to_owned();
                }
            }

            // A phone waiting for the debugging prompt is not yet a device the
            // person owns: remembering it here would mark it trusted before
            // they ever tapped "Allow".
            if device.state == DeviceState::Ready {
                let first_time = !state.registry.is_known(&device.serial);
                state
                    .registry
                    .remember(&device.serial, &device.model, &device.address, &now);
                if first_time {
                    state.registry.save_or_log();
                }
            }

            let previous = state.devices.get(&device.serial);
            match previous {
                None => announcements.push((device.serial.clone(), device.model.clone())),
                Some(old) if old.state != device.state => {
                    let _ = ConnectService::device_changed(emitter, device.clone()).await;
                }
                Some(_) => {}
            }

            fresh.insert(device.serial.clone(), device);
        }

        for serial in state.devices.keys() {
            if !fresh.contains_key(serial) {
                gone.push(serial.clone());
            }
        }

        state.devices = fresh;

        // The app list belongs to a device that is no longer here; keeping it
        // would show a menu for a phone that is gone.
        //
        // `icon_gen` se deja a propósito: es monótono y, al sacar la entrada de
        // `apps`, una extracción en vuelo de este teléfono ya corta en
        // `apply_extracted_icons` (no encuentra su lista). Borrar el número
        // dejaría que un reenchufe lo reiniciara en 1 y una tarea vieja volviera
        // a coincidir con una nueva — justo la señal rancia que evita.
        for serial in &gone {
            state.apps.remove(serial);
            state.cameras.remove(serial);
        }
    }

    for (serial, model) in announcements {
        let device = {
            let state = state.lock().await;
            state.devices.get(&serial).cloned()
        };
        let Some(device) = device else { continue };

        let _ = ConnectService::device_added(emitter, device.clone()).await;

        match device.state {
            DeviceState::Unauthorized => {
                notify::send(
                    connection,
                    &format!("{model} conectado"),
                    "Aceptá la depuración USB en la pantalla del teléfono para poder usar sus aplicaciones.",
                    notify::PHONE_ICON,
                )
                .await;
            }
            DeviceState::Ready => {
                notify::send(
                    connection,
                    &format!("{model} conectado"),
                    "Sus aplicaciones ya están disponibles en el menú.",
                    notify::PHONE_ICON,
                )
                .await;
            }
            _ => {}
        }
    }

    for serial in gone {
        let (closed, webcam_stopped, webcam) = {
            let mut state = state.lock().await;
            let closed = state.windows.stop_all(&serial).await;
            // The stream would die on its own once scrcpy noticed, but until
            // then the bridge still reports itself busy and the next `start`
            // would be refused for a phone that is no longer here.
            let stopped = state.webcam.stop_if_device(&serial).await;
            let announced = state.webcam.state();
            (closed, stopped, announced)
        };
        for package in closed {
            let _ = ConnectService::app_closed(emitter, &serial, &package).await;
        }
        if webcam_stopped {
            let _ = ConnectService::webcam_changed(emitter, webcam).await;
        }
        info!(%serial, "teléfono desconectado");
        let _ = ConnectService::device_removed(emitter, &serial).await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The crate name comes from the compiler rather than a literal: the binary
    // is `vasak-connect` but the package is `vasak-connect-daemon`, and writing
    // either by hand gives a filter that matches no target at all. That is not
    // a loud failure — it is simply a service that logs nothing, which is how
    // the first version of this shipped with an empty journal.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| format!("{}=info", env!("CARGO_CRATE_NAME")).into()),
        )
        .init();

    let state = Arc::new(Mutex::new(State {
        devices: HashMap::new(),
        apps: HashMap::new(),
        icon_gen: HashMap::new(),
        cameras: HashMap::new(),
        windows: WindowManager::default(),
        webcam: WebcamBridge::default(),
        second_screen: ScreencastBridge::default(),
        registry: Registry::load(),
        channel: None,
    }));

    let connection = connection::Builder::session()?
        .name(SERVICE_NAME)?
        .serve_at(
            SERVICE_PATH,
            ConnectService {
                state: state.clone(),
            },
        )?
        .build()
        .await?;

    let emitter = SignalEmitter::new(&connection, SERVICE_PATH)?;
    info!("servicio en {SERVICE_NAME}");

    // El canal de red teléfono↔escritorio corre junto a adb/scrcpy/cámara,
    // compartiendo el mismo `State` tras el candado. Si no puede arrancar (sin
    // identidad TLS), se registra y el resto del servicio sigue andando.
    tokio::spawn(channel::run(connection.clone(), state.clone()));

    // A phone plugged in before the service started produces no udev event, so
    // the first look has to be explicit. The adb server is only started if
    // something is actually there — checked by asking udev, not by running adb.
    if any_android_attached() {
        debug!("hay un teléfono conectado desde antes de arrancar");
        if let Err(err) = adb::start_server().await {
            warn!(%err, "no se pudo iniciar el servidor de adb");
        }
        refresh_devices(&state, &emitter, &connection).await;
    }

    let mut hotplug = match hotplug::watch() {
        Ok(rx) => rx,
        Err(err) => {
            error!(%err, "sin udev no hay detección automática; sólo responderá a consultas");
            tokio::sync::mpsc::channel(1).1
        }
    };

    let mut reaper = interval(REAP_INTERVAL);

    loop {
        tokio::select! {
            Some(event) = hotplug.recv() => {
                match event {
                    hotplug::HotplugEvent::Attached { serial, model } => {
                        info!(%serial, %model, "udev: conectado");
                        if let Err(err) = adb::start_server().await {
                            warn!(%err, "no se pudo iniciar el servidor de adb");
                            continue;
                        }
                        // adb does not see the device the instant udev does.
                        sleep(SETTLE).await;
                        refresh_devices(&state, &emitter, &connection).await;
                    }
                    hotplug::HotplugEvent::Detached { serial } => {
                        debug!(?serial, "udev: desconectado");
                        refresh_devices(&state, &emitter, &connection).await;
                    }
                }
            }

            _ = reaper.tick() => {
                let (finished, webcam_ended, webcam, settling) = {
                    let mut state = state.lock().await;
                    let finished = state.windows.reap();
                    // The camera can end without anybody asking: the phone
                    // locks, or another app on it grabs the sensor. Nothing
                    // else would notice, and the panel would show a stream
                    // that stopped minutes ago.
                    let webcam_ended = state.webcam.reap();
                    let webcam = state.webcam.state();
                    // Tapping "Allow USB debugging" on the phone produces no
                    // udev event: the USB device does not re-enumerate, only
                    // adb's answer changes. So a device left in a transient
                    // state has to be asked about again, or the menu keeps
                    // showing "not authorised" for a phone that already is —
                    // and nothing would ever correct it.
                    let settling = state.devices.values().any(|device| {
                        matches!(device.state, DeviceState::Unauthorized | DeviceState::Connecting)
                    });
                    (finished, webcam_ended, webcam, settling)
                };

                for (serial, package) in finished {
                    debug!(%serial, %package, "la ventana se cerró");
                    let _ = ConnectService::app_closed(&emitter, &serial, &package).await;
                }

                if webcam_ended {
                    debug!("la cámara se cerró sola");
                    let _ = ConnectService::webcam_changed(&emitter, webcam).await;
                }

                // La segunda pantalla también puede terminar sola: el helper de
                // captura muere o el compositor se va. Si el teléfono nunca llegó a
                // conectarse al flujo, no hay tarea que lo note; esto lo junta,
                // destruye la salida headless y emite `second_screen_changed`.
                channel::reap_second_screen(&state, &connection).await;

                // Only while something is in flight. With every device ready —
                // or none connected — this costs nothing, which is the whole
                // point of not polling adb in the first place.
                if settling {
                    refresh_devices(&state, &emitter, &connection).await;
                }
            }
        }
    }
}

/// Whether any USB device currently exposes the ADB interface.
///
/// Asked at startup so the adb server is not woken for a machine with no phone
/// attached — the whole point of the service costing nothing while idle.
fn any_android_attached() -> bool {
    let Ok(mut enumerator) = udev::Enumerator::new() else {
        return false;
    };
    if enumerator.match_subsystem("usb").is_err() {
        return false;
    }
    match enumerator.scan_devices() {
        Ok(devices) => devices.into_iter().any(|device| {
            device
                .property_value("ID_USB_INTERFACES")
                .and_then(|v| v.to_str())
                .is_some_and(|interfaces| interfaces.contains(":ff4201:"))
        }),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_epoch_formats_correctly() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn a_leap_day_is_not_off_by_one() {
        // 2024-02-29 is 19782 days after the epoch.
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    #[test]
    fn the_stamp_has_the_shape_the_config_expects() {
        let stamp = now_iso8601();
        assert_eq!(stamp.len(), 20, "{stamp}");
        assert!(stamp.ends_with('Z'));
        assert_eq!(stamp.as_bytes()[10], b'T');
    }
}

/// `list_apps` contesta sin esperar la extracción de íconos, y la señal
/// `AppsUpdated` sólo sale si el trabajo de fondo sigue siendo el último y el
/// dispositivo sigue conectado. Todo se prueba sobre las dos funciones puras,
/// sin adb, sin teléfono y sin bus.
#[cfg(test)]
mod icon_refresh_tests {
    use super::*;
    use std::path::Path;

    fn estado_vacio() -> State {
        State {
            devices: HashMap::new(),
            apps: HashMap::new(),
            icon_gen: HashMap::new(),
            cameras: HashMap::new(),
            windows: Default::default(),
            webcam: Default::default(),
            second_screen: Default::default(),
            registry: Default::default(),
            channel: None,
        }
    }

    /// Registra un teléfono presente en `state.devices`, que es la fuente de
    /// verdad de la presencia que mira `prime_apps`.
    fn con_device(mut state: State, serial: &str) -> State {
        state.devices.insert(
            serial.to_string(),
            Device {
                serial: serial.to_string(),
                model: "modelo".to_string(),
                transport: vasak_connect_protocol::Transport::Usb,
                state: DeviceState::Ready,
                trusted: true,
                address: String::new(),
            },
        );
        state
    }

    fn app(package: &str) -> App {
        App {
            package: package.to_string(),
            label: package.to_string(),
            system: false,
            icon: String::new(),
        }
    }

    fn lista() -> Vec<App> {
        vec![app("org.uno"), app("org.dos")]
    }

    /// Corre `cuerpo` con `XDG_CACHE_HOME` apuntando a un directorio temporal,
    /// tomando el mismo candado que las pruebas de `icons.rs` (la variable es
    /// global al proceso) y restaurándola aunque `cuerpo` entre en pánico.
    fn con_cache<T>(cuerpo: impl FnOnce(&Path) -> T) -> T {
        let _guarda = icons::tests::ENTORNO
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let previo = std::env::var_os("XDG_CACHE_HOME");
        let base = tempfile::tempdir().unwrap();
        std::env::set_var("XDG_CACHE_HOME", base.path());
        let resultado =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cuerpo(base.path())));
        match previo {
            Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
            None => std::env::remove_var("XDG_CACHE_HOME"),
        }
        match resultado {
            Ok(v) => v,
            Err(e) => std::panic::resume_unwind(e),
        }
    }

    /// Deja un PNG en el caché del serial, como lo haría la extracción.
    fn soltar_png(serial: &str, package: &str) -> String {
        let dir = icons::cache_dir(serial);
        std::fs::create_dir_all(&dir).unwrap();
        let ruta = dir.join(icons::file_name(package));
        std::fs::write(&ruta, b"png").unwrap();
        ruta.to_string_lossy().into_owned()
    }

    fn icono_de(state: &State, serial: &str, package: &str) -> String {
        state.apps[serial]
            .iter()
            .find(|a| a.package == package)
            .unwrap()
            .icon
            .clone()
    }

    #[test]
    fn list_apps_devuelve_la_lista_al_instante_con_el_cache_frio() {
        con_cache(|_| {
            let mut state = con_device(estado_vacio(), "SER1");
            let (apps, generacion) = prime_apps(&mut state, "SER1", lista());

            assert_eq!(apps.len(), 2);
            assert!(apps.iter().all(|a| a.icon.is_empty()), "{apps:?}");
            assert_eq!(generacion, Some(1));
            // La segunda lectura sale del caché de memoria, sin volver a enumerar.
            assert_eq!(state.apps["SER1"].len(), 2);
            assert!(state.apps["SER1"].iter().all(|a| a.icon.is_empty()));
        });
    }

    #[test]
    fn list_apps_devuelve_los_iconos_que_ya_haya_en_disco_sin_extraer() {
        con_cache(|_| {
            let ruta = soltar_png("SER1", "org.uno");
            let mut state = con_device(estado_vacio(), "SER1");
            let (apps, _) = prime_apps(&mut state, "SER1", lista());

            let uno = apps.iter().find(|a| a.package == "org.uno").unwrap();
            let dos = apps.iter().find(|a| a.package == "org.dos").unwrap();
            assert_eq!(uno.icon, ruta);
            assert!(dos.icon.is_empty());
            assert_eq!(icono_de(&state, "SER1", "org.uno"), ruta);
        });
    }

    #[test]
    fn al_terminar_la_extraccion_se_emite_y_la_lista_queda_con_el_icono() {
        con_cache(|_| {
            let mut state = con_device(estado_vacio(), "SER1");
            let (_, generacion) = prime_apps(&mut state, "SER1", lista());
            let generacion = generacion.unwrap();
            assert!(icono_de(&state, "SER1", "org.uno").is_empty());

            // La extracción de fondo deja el PNG en el caché.
            let ruta = soltar_png("SER1", "org.uno");
            let salida = apply_extracted_icons(&mut state, "SER1", generacion);

            assert_eq!(salida, IconRefreshOutcome::Emit);
            assert_eq!(icono_de(&state, "SER1", "org.uno"), ruta);
        });
    }

    #[test]
    fn el_ultimo_refresh_gana_y_el_trabajo_superado_no_emite() {
        con_cache(|_| {
            let mut state = con_device(estado_vacio(), "SER1");
            let (_, primera) = prime_apps(&mut state, "SER1", lista());
            let (_, segunda) = prime_apps(&mut state, "SER1", lista());
            assert_eq!((primera, segunda), (Some(1), Some(2)));

            soltar_png("SER1", "org.uno");
            assert_eq!(
                apply_extracted_icons(&mut state, "SER1", primera.unwrap()),
                IconRefreshOutcome::Skip
            );
            // El trabajo superado no tocó la lista.
            assert!(icono_de(&state, "SER1", "org.uno").is_empty());
            assert_eq!(
                apply_extracted_icons(&mut state, "SER1", segunda.unwrap()),
                IconRefreshOutcome::Emit
            );
            assert!(!icono_de(&state, "SER1", "org.uno").is_empty());
        });
    }

    #[test]
    fn las_generaciones_de_dos_telefonos_no_se_pisan() {
        con_cache(|_| {
            let mut state = con_device(con_device(estado_vacio(), "SER1"), "SER2");
            let (_, a) = prime_apps(&mut state, "SER1", lista());
            let (_, b) = prime_apps(&mut state, "SER2", lista());
            assert_eq!((a, b), (Some(1), Some(1)));
            assert_eq!(
                apply_extracted_icons(&mut state, "SER1", a.unwrap()),
                IconRefreshOutcome::Emit
            );
        });
    }

    #[test]
    fn no_emite_si_el_dispositivo_se_desconecto_a_mitad_de_la_extraccion() {
        con_cache(|_| {
            let mut state = con_device(estado_vacio(), "SER1");
            let (_, generacion) = prime_apps(&mut state, "SER1", lista());
            let generacion = generacion.unwrap();

            // Lo que hace `refresh_devices` al ver que el teléfono se fue.
            state.apps.remove("SER1");
            soltar_png("SER1", "org.uno");

            assert_eq!(
                apply_extracted_icons(&mut state, "SER1", generacion),
                IconRefreshOutcome::Skip
            );
            assert!(!state.apps.contains_key("SER1"));
        });
    }

    #[test]
    fn un_telefono_que_se_fue_durante_la_enumeracion_no_se_resucita() {
        con_cache(|_| {
            let mut state = con_device(estado_vacio(), "SER1");
            let (_, generacion) = prime_apps(&mut state, "SER1", lista());
            let generacion = generacion.unwrap();
            assert!(state.apps.contains_key("SER1"));

            // `refresh_devices` ve que el teléfono se fue y limpia su rastro,
            // mientras otra enumeración de adb seguía en vuelo sin el candado.
            state.devices.remove("SER1");
            state.apps.remove("SER1");
            let gen_antes = state.icon_gen.clone();

            let (apps, tardia) = prime_apps(&mut state, "SER1", lista());

            // Sigue devolviendo la lista, pero sin numerar ni cachear.
            assert_eq!(apps.len(), 2);
            assert_eq!(tardia, None);
            assert!(!state.apps.contains_key("SER1"), "se resucitó state.apps");
            assert_eq!(state.icon_gen, gen_antes, "se tocó icon_gen");

            // Y la extracción en vuelo no emite una señal de un teléfono ausente.
            soltar_png("SER1", "org.uno");
            assert_eq!(
                apply_extracted_icons(&mut state, "SER1", generacion),
                IconRefreshOutcome::Skip
            );
            assert!(!state.apps.contains_key("SER1"));
        });
    }
}

/// Los métodos sin UI que los consuma niegan antes de tocar el estado ni el bus:
/// que ninguno se reabra sin una política es lo que fijan estas pruebas.
#[cfg(test)]
mod deny_all_tests {
    use super::*;

    fn servicio_vacio() -> ConnectService {
        ConnectService {
            state: Arc::new(Mutex::new(State {
                devices: HashMap::new(),
                apps: HashMap::new(),
                icon_gen: HashMap::new(),
                cameras: HashMap::new(),
                windows: Default::default(),
                webcam: Default::default(),
                second_screen: Default::default(),
                registry: Default::default(),
                channel: None,
            })),
        }
    }

    fn assert_denegado<T: std::fmt::Debug>(resultado: Result<T, FdoError>, metodo: &str) {
        match resultado {
            Err(FdoError::Failed(mensaje)) => assert!(
                mensaje.contains(metodo) && mensaje.contains("no está disponible"),
                "mensaje inesperado para {metodo}: {mensaje}"
            ),
            otro => panic!("{metodo} debía negarse con Failed, dio {otro:?}"),
        }
    }

    #[tokio::test]
    async fn send_file_se_niega_sin_tocar_el_archivo() {
        let r = servicio_vacio()
            .send_file("cualquiera", "/etc/hostname")
            .await;
        assert_denegado(r, "SendFile");
    }

    #[tokio::test]
    async fn send_clipboard_se_niega() {
        let r = servicio_vacio().send_clipboard("texto").await;
        assert_denegado(r, "SendClipboard");
    }

    // `set_alias`/`forget_device` ya no son deny-all: se allowlistean a
    // `REGISTRY_UI` (vasak-settings, su consumidor vivo). Como los demás métodos con
    // allowlist, resuelven un pid real por el bus, así que su cableado es glue
    // (no unit-testeable; lo cubre la revisión de seguridad). El layer puro de
    // `REGISTRY_UI` se prueba en `caller::tests`.
}
