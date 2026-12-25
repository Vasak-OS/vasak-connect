//! The contract between the device service, the panel and the settings screen.
//!
//! Everything that travels over D-Bus is defined here once so the three sides
//! cannot drift apart: a field renamed on one end stops compiling on the other
//! instead of silently becoming a device that never matches.

/// El contrato de red teléfono↔escritorio. Vive aparte del contrato de D-Bus
/// porque viaja por la red, y sólo usa `serde`/`serde_json`. El resto del crate
/// (los tipos de D-Bus) está detrás de la feature `dbus`, activa por omisión; la
/// app móvil depende con `default-features = false` y se lleva sólo `wire`, sin
/// `zbus` —que no compila en Android/iOS—.
pub mod wire;

/// La lógica del canal que se decide **sin** red, TLS, D-Bus ni llavero: huellas,
/// framing, pinning del certificado, el compromiso y la derivación del SAS, y la
/// máquina de estados del pareo. Vive acá —y no sólo en el daemon— porque las dos
/// puntas corren la misma: la app móvil la reúsa en vez de reimplementar código de
/// seguridad que, si difiere en un bit, rompe o debilita el pareo. Sólo depende de
/// `wire` y de cripto pura (`sha2`, `hkdf`, `subtle`, `hex`), que compila en
/// Android/iOS; el DH efímero (`ring::agreement`) lo hace cada punta y le pasa a
/// [`pure::derive_sas`] el secreto compartido ya calculado.
pub mod pure;

#[cfg(feature = "dbus")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "dbus")]
use zbus::zvariant::Type;

// ── Bus addresses ───────────────────────────────────────────────────────────

/// The service runs on the **session** bus, as the logged-in user.
///
/// Unlike the permission service, nothing here needs root or another user's
/// processes: the phone belongs to whoever is sitting at the machine, the adb
/// server is per-user, the scrcpy windows have to appear in *that* session, and
/// the list of trusted devices is personal configuration. A system service
/// would have to hand all of that back to the session anyway, and would need
/// polkit to do it.
pub const SERVICE_NAME: &str = "ar.net.vasak.os.Connect";
pub const SERVICE_PATH: &str = "/ar/net/vasak/os/Connect";
pub const SERVICE_INTERFACE: &str = "ar.net.vasak.os.Connect";

// ── Devices ─────────────────────────────────────────────────────────────────

/// How the daemon is reaching a device.
///
/// The same phone can be plugged in *and* reachable over the network, with the
/// same serial but two different adb identifiers. Everything is keyed by serial
/// so it appears once in the menu, and this says which route is in use.
#[cfg(feature = "dbus")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[zvariant(signature = "s")]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Usb,
    Tcp,
}

#[cfg(feature = "dbus")]
impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Usb => "usb",
            Transport::Tcp => "tcp",
        }
    }
}

/// What adb reports about a device it can see.
///
/// `Unauthorized` is the interesting one: the cable is in and the interface is
/// up, but nobody has tapped "Allow USB debugging" on the phone. It is not an
/// error and it is not a working device — showing it as either one is how a
/// user ends up staring at a menu that never fills.
#[cfg(feature = "dbus")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[zvariant(signature = "s")]
#[serde(rename_all = "lowercase")]
pub enum DeviceState {
    /// Connected and authorised; apps can be listed and launched.
    Ready,
    /// Waiting for the person to accept the debugging prompt on the phone.
    Unauthorized,
    /// Seen at the USB level, but adb cannot talk to it yet.
    Connecting,
    /// adb knows the device but it is not usable (booting, sleeping, lost).
    Offline,
}

#[cfg(feature = "dbus")]
impl DeviceState {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceState::Ready => "ready",
            DeviceState::Unauthorized => "unauthorized",
            DeviceState::Connecting => "connecting",
            DeviceState::Offline => "offline",
        }
    }
}

#[cfg(feature = "dbus")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct Device {
    /// Stable identity of the phone. Survives replugging, changing transport
    /// and rebooting, which is why everything else is keyed by it.
    pub serial: String,
    /// What to show a person: "motorola edge 40", not "lyriq_g".
    pub model: String,
    pub transport: Transport,
    pub state: DeviceState,
    /// Whether this device has been accepted before. A phone the user already
    /// approved should just work; a new one is worth announcing.
    pub trusted: bool,
    /// Only meaningful for `Transport::Tcp`; empty over USB.
    pub address: String,
}

// ── Applications ────────────────────────────────────────────────────────────

#[cfg(feature = "dbus")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct App {
    /// Android package name, e.g. `org.telegram.messenger`.
    pub package: String,
    /// Human name in the phone's language, as Android reports it.
    pub label: String,
    /// Shipped with the system rather than installed by the user. The menu
    /// hides these by default: a list of 128 entries where 39 are
    /// "Configuración de Bluetooth" is not a menu, it is a haystack.
    pub system: bool,
    /// Absolute path to a cached icon, or empty when there is none.
    ///
    /// Empty is the normal case in 0.1.0 — see the README. The field exists now
    /// so adding extraction later does not change the contract.
    pub icon: String,
}

/// An app currently open in its own window on this desktop.
#[cfg(feature = "dbus")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct RunningApp {
    pub serial: String,
    pub package: String,
    pub label: String,
    /// PID of the scrcpy process drawing the window.
    pub pid: u32,
}

// ── Cameras ─────────────────────────────────────────────────────────────────

/// The v4l2loopback card label the service looks for.
///
/// The daemon finds the loopback device by *name*, not by a fixed
/// `/dev/videoN`: the number depends on how many real cameras the machine has
/// and on the order the kernel probed them. This constant is therefore the one
/// place where the name lives — it has to match `packaging/modprobe.d`
/// character for character, and a rename that touches only one of the two
/// produces a service that reports "no loopback" on a system that has one.
///
/// **Keep it under 32 bytes.** V4L2 truncates a card label to 31 characters,
/// and sysfs reports the truncated form: the built-in webcam on the development
/// machine reads back as `BisonCam,NB Pro: BisonCam,NB Pr`. The lookup compares
/// for equality, so a longer name here would match nothing at all — and the
/// symptom would be "no loopback device" on a system where the module is
/// loaded and working.
pub const WEBCAM_CARD_LABEL: &str = "VasakOS Phone";

/// Which way a camera points.
///
/// This is the only thing that tells a person which camera they are choosing:
/// an id of `0` or `2` means nothing to anybody.
#[cfg(feature = "dbus")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[zvariant(signature = "s")]
#[serde(rename_all = "lowercase")]
pub enum CameraFacing {
    Back,
    Front,
    /// Clipped on, or a word scrcpy reported that this version does not know.
    External,
}

#[cfg(feature = "dbus")]
impl CameraFacing {
    pub fn as_str(self) -> &'static str {
        match self {
            CameraFacing::Back => "back",
            CameraFacing::Front => "front",
            CameraFacing::External => "external",
        }
    }

    /// Anything unrecognised becomes `External` rather than an error: a phone
    /// with a camera arrangement this version has not seen should still be
    /// listed, just without a promise about where it points.
    pub fn parse(text: &str) -> Self {
        match text.trim() {
            "back" => CameraFacing::Back,
            "front" => CameraFacing::Front,
            _ => CameraFacing::External,
        }
    }
}

#[cfg(feature = "dbus")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct Camera {
    /// scrcpy's camera id. Opaque, and only unique within one device.
    pub id: String,
    pub facing: CameraFacing,
    /// Capture sizes the sensor accepts, largest first, as `1280x720`.
    ///
    /// Comes from the phone rather than from a list of common resolutions:
    /// asking for a size the sensor does not support is how the stream opens
    /// and dies half a second later.
    pub sizes: Vec<String>,
    /// Frame rates the camera reports, ascending.
    pub fps: Vec<u32>,
}

/// What the webcam bridge is doing.
#[cfg(feature = "dbus")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct WebcamState {
    /// Whether a phone camera is being written to the loopback device now.
    pub active: bool,
    /// The device other applications open, e.g. `/dev/video42`.
    ///
    /// Empty when the v4l2loopback module is not loaded. That is reported here,
    /// outside `active`, because it is the one failure a person can actually
    /// fix — and they need to see it before pressing anything, not as an error
    /// after.
    pub device: String,
    /// Which phone is feeding it. Empty unless `active`.
    pub serial: String,
    /// Empty unless `active`.
    pub camera_id: String,
    /// Empty unless `active`.
    pub size: String,
}

// ── Second screen ─────────────────────────────────────────────────────────────

/// Lo que está haciendo la segunda pantalla, para que el panel y la pantalla de
/// ajustes muestren «Pixel 8 como 2ª pantalla» y puedan cortarla.
///
/// Se reporta por D-Bus (`second_screen_state` y la señal `second_screen_changed`)
/// como lo hace [`WebcamState`] con la cámara. A diferencia de la cámara, no hay un
/// recurso de sistema que pueda faltar (como el módulo del loopback), así que no
/// lleva un campo equivalente a `device`: una segunda pantalla inactiva es
/// simplemente `active = false` con el resto vacío.
#[cfg(feature = "dbus")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct SecondScreenState {
    /// Si hay un teléfono recibiendo una salida del escritorio ahora.
    pub active: bool,
    /// `device_id` del par que la está recibiendo. Vacío salvo que `active`.
    pub device_id: String,
    /// Nombre de la salida headless de Wayfire que se transmite, p. ej.
    /// `HEADLESS-1`. Vacío salvo que `active`.
    pub output: String,
    /// Ancho en píxeles de la salida transmitida. 0 salvo que `active`.
    pub width: u32,
    /// Alto en píxeles de la salida transmitida. 0 salvo que `active`.
    pub height: u32,
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// Reasons a request cannot be honoured, phrased so the caller can decide
/// whether to retry, ask the user something, or give up.
pub mod errors {
    /// adb is installed but the device is not talking yet.
    pub const NOT_READY: &str = "ar.net.vasak.os.Connect.NotReady";
    /// No device with that serial.
    pub const NO_DEVICE: &str = "ar.net.vasak.os.Connect.NoDevice";
    /// The person has not accepted the debugging prompt on the phone.
    pub const UNAUTHORIZED: &str = "ar.net.vasak.os.Connect.Unauthorized";
    /// `adb` or `scrcpy` is missing from the system.
    pub const MISSING_TOOL: &str = "ar.net.vasak.os.Connect.MissingTool";
    /// The app refused to start, or scrcpy could not create a virtual display.
    pub const LAUNCH_FAILED: &str = "ar.net.vasak.os.Connect.LaunchFailed";
    /// The v4l2loopback module is not loaded, so there is nothing to write the
    /// camera into. Distinct from a generic failure because the fix is a
    /// `modprobe` — or a reboot after a kernel update — and not a retry.
    pub const NO_LOOPBACK: &str = "ar.net.vasak.os.Connect.NoLoopback";
    /// The bridge is already streaming. A v4l2 device takes one producer, so a
    /// second camera cannot be added; the caller has to stop the first.
    pub const WEBCAM_BUSY: &str = "ar.net.vasak.os.Connect.WebcamBusy";
    /// Ya hay una segunda pantalla activa. En este corte se transmite una sola a
    /// la vez; para empezar otra hay que cortar la primera.
    pub const SECOND_SCREEN_BUSY: &str = "ar.net.vasak.os.Connect.SecondScreenBusy";
    /// No se pudo hablar con el IPC de Wayfire para crear o destruir la salida
    /// headless. El fix no es reintentar: o falta el socket (`$WAYFIRE_SOCKET`) o
    /// el compositor no es Wayfire.
    pub const WAYFIRE_IPC: &str = "ar.net.vasak.os.Connect.WayfireIpc";
}
