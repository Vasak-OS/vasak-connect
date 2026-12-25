//! El helper de captura de la segunda pantalla: `vasak-connect-screencast`.
//!
//! Es un binario **aparte** del daemon a propósito. La captura de Wayland usa
//! protocolos privilegiados de captura (`wlr-screencopy`/`ext-image-copy-capture` y
//! su fuente de salida) que el plugin `permisos-globales` de Wayfire restringe por
//! **ruta de binario**: sólo un ejecutable en la allowlist —identificado por su ruta
//! `/usr/bin/...` real— los recibe. Por eso la captura la hace este helper
//! empaquetado y no el daemon, que sólo crea/destruye la salida headless por el
//! socket IPC (ese canal no tiene allowlist). Ver `daemon/src/wayfire_ipc.rs` y el
//! diseño de #28.
//!
//! # least-privilege: sin `wlr-output-management`
//!
//! El helper usa **sólo** los protocolos de captura; **no** usa
//! `wlr-output-management` (`zwlr_output_manager_v1`) para fijar el modo de la
//! salida. La salida headless se crea por IPC (`wayfire/create-headless-output`, que
//! upstream sólo acepta `width`/`height`) y toma el **refresco por defecto** de
//! Wayfire; no se fija ningún modo por un protocolo privilegiado. El `refresh_mhz`
//! que manda el teléfono queda **sólo como cadencia del stream** (cada cuánto se
//! emite un marco), no para fijar el modo de la salida. Para identificar la salida
//! `HEADLESS-N` cuando se escriba la captura real, el camino es **no privilegiado**:
//! `xdg-output`, no `wlr-output-management`. Si en el futuro hiciera falta un
//! refresco exacto en la salida, se agrega un método IPC en `vasak-wayfire-plugins`
//! —no se vuelve a `zwlr_output_manager_v1`—. Así ese protocolo queda fuera de la
//! allowlist de `permisos-globales`.
//!
//! # Qué hace
//!
//! 1. Lee de los argumentos la salida a capturar y su geometría (`--output`,
//!    `--width`, `--height`, `--refresh-mhz`, `--density`). `--refresh-mhz` es la
//!    cadencia del stream (ver arriba).
//! 2. Arma una fuente de marcos ([`FrameSource`]). En un sistema real es la captura
//!    de Wayland; para desarrollo y pruebas sin un compositor vivo hay un patrón
//!    sintético (`--test-pattern`).
//! 3. Por cada marco: lo codifica a **JPEG por software** (este corte es MJPEG, sin
//!    aceleración por hardware) y lo escribe por la salida estándar con un prefijo
//!    de largo de 4 bytes big-endian. El daemon lee esos marcos y los reenvía tal
//!    cual al teléfono por el canal TLS efímero.
//!
//! # Qué no se pudo validar sin un compositor vivo
//!
//! La captura Wayland real ([`WaylandCapture`]) no se ejercita sin una sesión
//! Wayland con Wayfire, sus plugins de captura activos y este binario en la
//! allowlist de `permisos-globales`. Queda **detrás del trait** [`FrameSource`] y,
//! en este corte, devuelve un error claro en vez de fingir que captura: lo que se
//! prueba sin compositor es el resto de la cañería (codificar a JPEG y enmarcar),
//! que el patrón sintético ejercita punta a punta.

use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use jpeg_encoder::{ColorType, Encoder};

/// Calidad JPEG del MVP. Un término medio: suficiente para que la pantalla
/// extendida se lea bien sin inflar cada marco (MJPEG manda un JPEG entero por
/// cuadro, así que el tamaño pesa en el ancho de banda). Más adelante, con H.264,
/// esto no aplica.
const JPEG_QUALITY: u8 = 80;

/// Período por omisión entre marcos si no se pidió un refresco válido: ~30 fps.
const DEFAULT_FRAME_PERIOD: Duration = Duration::from_millis(33);

/// Un marco capturado, ya en RGB de 8 bits por canal, listo para codificar.
struct Frame {
    width: u16,
    height: u16,
    /// Píxeles RGB, `width * height * 3` bytes, por filas de arriba hacia abajo.
    rgb: Vec<u8>,
}

/// De dónde salen los marcos. El trait aísla la captura real de Wayland —que no se
/// puede ejercitar sin un compositor vivo— del resto de la cañería (codificar y
/// enmarcar), que sí se prueba con el patrón sintético.
trait FrameSource {
    /// El próximo marco, o un error que corta la transmisión. Devuelve el marco por
    /// valor: el codificador lo consume y no hace falta retenerlo.
    fn next_frame(&mut self) -> Result<Frame, String>;
}

/// La captura real de Wayland. En este corte **no está implementada**: la captura
/// por `wlr-screencopy`/`ext-image-copy-capture` requiere una sesión Wayland con
/// Wayfire, sus protocolos privilegiados y este binario en la allowlist de
/// `permisos-globales`, nada de lo cual se puede validar en este entorno. Queda tras
/// el trait y falla con un mensaje claro en vez de simular una captura. Es el punto
/// exacto por donde entra la implementación del próximo corte (y, después, el encode
/// por hardware).
///
/// Por **least-privilege** la captura real **no** usará `wlr-output-management`: la
/// salida `HEADLESS-N` ya nace con su modo (la crea Wayfire por IPC) y se identifica
/// por el camino no privilegiado `xdg-output`. Por eso `new` no recibe un refresco:
/// el modo no se fija acá. El `refresh_mhz` del teléfono es cadencia del stream y se
/// usa sólo en el bucle principal ([`frame_period`]).
struct WaylandCapture;

impl WaylandCapture {
    fn new(_output: &str, _width: u32, _height: u32) -> Result<Self, String> {
        Err(
            "la captura Wayland de la segunda pantalla todavía no está implementada en este corte \
             (MVP MJPEG): usá --test-pattern para ejercitar la cañería sin un compositor"
                .to_string(),
        )
    }
}

impl FrameSource for WaylandCapture {
    fn next_frame(&mut self) -> Result<Frame, String> {
        Err("captura Wayland no disponible".to_string())
    }
}

/// Un patrón sintético que se mueve, para ejercitar la cañería (codificar JPEG +
/// enmarcar + escribir) sin un compositor. No captura nada del escritorio: genera
/// un degradado que se desplaza con cada marco, así se ve que el flujo avanza.
struct TestPatternSource {
    width: u16,
    height: u16,
    frame: u32,
}

/// Tope de lado del patrón sintético, en píxeles. El patrón reserva `w*h*3` bytes por
/// marco; sin acotar, un `--width`/`--height` enorme (este modo es dev-only y se
/// invoca a mano) reservaría gigabytes y abortaría por OOM. 8192 por lado = a lo sumo
/// ~192 MiB de RGB, holgado para cualquier prueba y lejos del OOM.
const TEST_PATTERN_MAX_SIDE: u32 = 8192;

impl TestPatternSource {
    fn new(width: u32, height: u32) -> Self {
        // Se acota a un tope dev-only razonable (no sólo a `u16::MAX`, que daría
        // ~12 GiB por marco): este modo se invoca a mano y no debe poder tumbar el
        // proceso por OOM. La captura real no pasa por acá.
        TestPatternSource {
            width: width.clamp(1, TEST_PATTERN_MAX_SIDE) as u16,
            height: height.clamp(1, TEST_PATTERN_MAX_SIDE) as u16,
            frame: 0,
        }
    }
}

impl FrameSource for TestPatternSource {
    fn next_frame(&mut self) -> Result<Frame, String> {
        let w = self.width as usize;
        let h = self.height as usize;
        let shift = self.frame;
        let mut rgb = vec![0u8; w * h * 3];
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) * 3;
                rgb[i] = ((x as u32 + shift) & 0xFF) as u8;
                rgb[i + 1] = ((y as u32 + shift) & 0xFF) as u8;
                rgb[i + 2] = (shift & 0xFF) as u8;
            }
        }
        self.frame = self.frame.wrapping_add(4);
        Ok(Frame {
            width: self.width,
            height: self.height,
            rgb,
        })
    }
}

/// Lo que se leyó de los argumentos.
struct Args {
    output: String,
    width: u32,
    height: u32,
    refresh_mhz: u32,
    density: u32,
    test_pattern: bool,
    /// Tope opcional de marcos: para un smoke test que no corra para siempre. `0`
    /// = sin tope (el caso normal: transmite hasta que el daemon cierre el pipe).
    max_frames: u32,
}

/// El período entre marcos a partir del refresco pedido (en milihercios). Un
/// refresco de `0` o inválido cae al período por omisión.
fn frame_period(refresh_mhz: u32) -> Duration {
    if refresh_mhz == 0 {
        return DEFAULT_FRAME_PERIOD;
    }
    // milihercios → período: 1 s / (refresh_mhz / 1000) = 1000 / refresh_mhz s.
    Duration::from_secs_f64(1000.0 / refresh_mhz as f64)
}

/// Codifica un marco RGB a JPEG en memoria.
fn encode_jpeg(frame: &Frame) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let encoder = Encoder::new(&mut buf, JPEG_QUALITY);
    encoder
        .encode(&frame.rgb, frame.width, frame.height, ColorType::Rgb)
        .map_err(|err| format!("no se pudo codificar el JPEG: {err}"))?;
    Ok(buf)
}

/// Escribe un marco por el flujo de salida con el prefijo de largo de 4 bytes
/// big-endian que espera el daemon (el mismo enmarcado del canal de control). Un
/// JPEG mayor que `u32::MAX` es imposible para una pantalla de teléfono, pero el
/// `as u32` se acota igual para no truncar en silencio.
fn write_frame(out: &mut impl Write, jpeg: &[u8]) -> io::Result<()> {
    if jpeg.len() > u32::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "el marco JPEG no entra en el prefijo de largo de 4 bytes",
        ));
    }
    out.write_all(&(jpeg.len() as u32).to_be_bytes())?;
    out.write_all(jpeg)?;
    out.flush()
}

/// Lee los argumentos de la línea de comandos. Se parsea a mano para no sumar una
/// dependencia de CLI a un helper que toma cinco opciones.
fn parse_args() -> Result<Args, String> {
    let mut output = String::new();
    let mut width = 0u32;
    let mut height = 0u32;
    let mut refresh_mhz = 0u32;
    let mut density = 0u32;
    let mut test_pattern = false;
    let mut max_frames = 0u32;

    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--output" => output = take_value(&mut args, &flag)?,
            "--width" => width = parse_u32("--width", &take_value(&mut args, &flag)?)?,
            "--height" => height = parse_u32("--height", &take_value(&mut args, &flag)?)?,
            "--refresh-mhz" => {
                refresh_mhz = parse_u32("--refresh-mhz", &take_value(&mut args, &flag)?)?
            }
            "--density" => density = parse_u32("--density", &take_value(&mut args, &flag)?)?,
            "--max-frames" => {
                max_frames = parse_u32("--max-frames", &take_value(&mut args, &flag)?)?
            }
            "--test-pattern" => test_pattern = true,
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }

    if width == 0 || height == 0 {
        return Err("hay que indicar --width y --height mayores que cero".to_string());
    }

    Ok(Args {
        output,
        width,
        height,
        refresh_mhz,
        density,
        test_pattern,
        max_frames,
    })
}

/// El valor que sigue a una opción, o un error si falta.
fn take_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("falta el valor de {flag}"))
}

fn parse_u32(flag: &str, raw: &str) -> Result<u32, String> {
    raw.parse()
        .map_err(|_| format!("{flag} no es un entero válido: {raw:?}"))
}

/// Arma la fuente de marcos según los argumentos: el patrón sintético si se pidió,
/// o la captura Wayland real.
fn build_source(args: &Args) -> Result<Box<dyn FrameSource>, String> {
    if args.test_pattern {
        Ok(Box::new(TestPatternSource::new(args.width, args.height)))
    } else {
        // `refresh_mhz` no entra acá: es cadencia del stream (ver `frame_period`), no
        // un modo que se fije por `wlr-output-management` (least-privilege).
        Ok(Box::new(WaylandCapture::new(
            &args.output,
            args.width,
            args.height,
        )?))
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    eprintln!(
        "vasak-connect-screencast: salida={} {}x{} @ {} mHz (densidad {})",
        args.output, args.width, args.height, args.refresh_mhz, args.density
    );

    let mut source = build_source(&args)?;
    let period = frame_period(args.refresh_mhz);
    let stdout = io::stdout();
    let mut out = stdout.lock();

    let mut sent = 0u32;
    loop {
        let started = Instant::now();
        let frame = source.next_frame()?;
        let jpeg = encode_jpeg(&frame)?;
        if let Err(err) = write_frame(&mut out, &jpeg) {
            // El daemon cerró el pipe: el teléfono se desconectó o se cortó la
            // segunda pantalla. Es un fin normal, no un error que reportar.
            if err.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(format!("no se pudo escribir el marco: {err}"));
        }

        sent = sent.wrapping_add(1);
        if args.max_frames != 0 && sent >= args.max_frames {
            return Ok(());
        }

        // Ritmo al refresco pedido, descontando lo que tardó capturar y codificar
        // este marco. Si ya se pasó del período, se sigue sin dormir.
        if let Some(rest) = period.checked_sub(started.elapsed()) {
            std::thread::sleep(rest);
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("vasak-connect-screencast: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn el_periodo_sale_del_refresco_en_milihercios() {
        assert_eq!(frame_period(60_000), Duration::from_secs_f64(1.0 / 60.0));
        assert_eq!(frame_period(30_000), Duration::from_secs_f64(1.0 / 30.0));
        // 59,94 Hz no se redondea a 60.
        assert!(frame_period(59_940) > frame_period(60_000));
    }

    #[test]
    fn un_refresco_de_cero_cae_al_periodo_por_omision() {
        assert_eq!(frame_period(0), DEFAULT_FRAME_PERIOD);
    }

    #[test]
    fn el_marco_sale_con_el_largo_de_cuatro_bytes_big_endian() {
        let mut out = Vec::new();
        write_frame(&mut out, &[0xFF, 0xD8, 0xFF, 0xD9]).unwrap();
        assert_eq!(&out[..4], &[0, 0, 0, 4]);
        assert_eq!(&out[4..], &[0xFF, 0xD8, 0xFF, 0xD9]);

        // El mismo enmarcado que lee el daemon (`pure::frame_len`).
        let header: [u8; 4] = out[..4].try_into().unwrap();
        assert_eq!(vasak_connect_protocol::pure::frame_len(header), 4);
    }

    #[test]
    fn el_patron_de_prueba_se_codifica_a_un_jpeg_valido_y_avanza() {
        let mut source = TestPatternSource::new(64, 48);
        let first = source.next_frame().unwrap();
        assert_eq!((first.width, first.height), (64, 48));
        assert_eq!(first.rgb.len(), 64 * 48 * 3);

        let jpeg = encode_jpeg(&first).unwrap();
        assert_eq!(&jpeg[..2], &[0xFF, 0xD8], "empieza con SOI");
        assert_eq!(&jpeg[jpeg.len() - 2..], &[0xFF, 0xD9], "termina con EOI");

        // Cada marco se desplaza: el flujo no se queda congelado.
        let second = source.next_frame().unwrap();
        assert_ne!(first.rgb, second.rgb);
    }

    #[test]
    fn el_patron_acota_el_tamano_a_lo_que_admite_jpeg() {
        let source = TestPatternSource::new(0, 1_000_000);
        assert_eq!(source.width, 1);
        assert_eq!(u32::from(source.height), TEST_PATTERN_MAX_SIDE);
        let source = TestPatternSource::new(TEST_PATTERN_MAX_SIDE, TEST_PATTERN_MAX_SIDE + 1);
        assert_eq!(u32::from(source.width), TEST_PATTERN_MAX_SIDE);
        assert_eq!(u32::from(source.height), TEST_PATTERN_MAX_SIDE);
    }

    #[test]
    fn la_captura_wayland_todavia_no_esta_y_lo_dice_en_vez_de_fingir() {
        let err = WaylandCapture::new("HEADLESS-1", 1, 1)
            .err()
            .expect("no implementada");
        assert!(err.contains("--test-pattern"), "{err}");
        assert!(WaylandCapture.next_frame().is_err());
    }

    #[test]
    fn los_argumentos_numericos_invalidos_y_los_valores_faltantes_son_error() {
        assert_eq!(parse_u32("--width", "2400").unwrap(), 2400);
        assert!(parse_u32("--width", "ancho")
            .unwrap_err()
            .contains("--width"));
        assert!(parse_u32("--width", "-1").is_err());

        let mut args = vec!["HEADLESS-1".to_string()].into_iter();
        assert_eq!(take_value(&mut args, "--output").unwrap(), "HEADLESS-1");
        assert!(take_value(&mut args, "--output")
            .unwrap_err()
            .contains("--output"));
    }

    #[test]
    fn la_fuente_se_elige_segun_el_patron_de_prueba() {
        let args = |test_pattern| Args {
            output: "HEADLESS-1".into(),
            width: 8,
            height: 8,
            refresh_mhz: 60_000,
            density: 420,
            test_pattern,
            max_frames: 1,
        };
        assert!(build_source(&args(true)).is_ok());
        assert!(build_source(&args(false)).is_err());
    }
}
