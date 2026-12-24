//! La capa que habla con el teléfono por `adb` para traer los íconos de sus
//! apps.
//!
//! Empuja el extractor al aparato, lo corre con `app_process` y baja los PNG
//! que produce. Todo pasa por `adb` y por el sistema de archivos del teléfono,
//! así que no hay forma de ejercitarla sin un dispositivo real: por eso **no
//! lleva pruebas unitarias** y se la mantiene lo más delgada posible, con la
//! lógica pura (qué paquetes faltan, dónde se cachean, recoger los PNG) en
//! [`crate::icons`].

use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::debug;

use crate::adb::{run, AdbError, CALL_TIMEOUT};
use crate::icons::{cache_dir, collect_pngs, icon_extractor_dex, missing};

/// Serializa la extracción entre llamadas concurrentes.
///
/// Dos `list_apps` solapados del mismo teléfono entraban juntos a extraer y
/// reseteaban la misma carpeta de salida —en el aparato y la zona de paso
/// local—, así que uno podía borrar lo que el otro estaba renderizando, bajando
/// o recogiendo. Con el candado, el segundo entra recién cuando el primero
/// terminó, y de paso se encuentra los íconos ya cacheados y no hace nada.
static EXTRACT_LOCK: Mutex<()> = Mutex::const_new(());

/// Renderizar y traer por USB los íconos de ~140 apps toma unos segundos; este
/// techo sólo corta un teléfono trabado, no un barrido normal.
const EXTRACT_ICONS_TIMEOUT: Duration = Duration::from_secs(120);

/// Carpeta en el teléfono donde se deja el extractor y los PNG que produce.
/// Bajo `/data/local/tmp`, lo único escribible por el usuario de adb.
const DEVICE_DEX: &str = "/data/local/tmp/vasak-connect/icon-extractor.dex";
const DEVICE_ICONS: &str = "/data/local/tmp/vasak-connect/icons";

/// La clase que `app_process` arranca; ver `android/IconExtractor.java`.
const EXTRACTOR_CLASS: &str = "net.vasak.os.connect.IconExtractor";

/// Lado del PNG que pide el extractor. 128 px alcanza para el menú y no infla
/// la transferencia por USB.
const ICON_SIZE: &str = "128";

/// Saca a la caché del escritorio los íconos que falten de `packages`.
///
/// Empuja el extractor al teléfono y lo corre con `app_process`, pasándole por
/// stdin sólo los paquetes que todavía no están cacheados; después trae los
/// PNG que produjo. Devuelve sin tocar el aparato si no falta ninguno.
pub async fn extract_icons(serial: &str, packages: &[String]) -> Result<(), AdbError> {
    // Desde el chequeo de faltantes hasta la limpieza, una extracción por vez:
    // ver EXTRACT_LOCK.
    let _guard = EXTRACT_LOCK.lock().await;

    let cache_dir = cache_dir(serial);
    let missing = missing(&cache_dir, packages);
    if missing.is_empty() {
        return Ok(());
    }

    let dex = icon_extractor_dex()
        .ok_or_else(|| AdbError::Failed("no se encontró el dex del extractor de íconos".into()))?;
    let dex = dex.to_string_lossy().into_owned();

    tokio::fs::create_dir_all(&cache_dir)
        .await
        .map_err(AdbError::Io)?;

    // El extractor, y una carpeta de salida vacía para que el pull traiga sólo
    // los PNG de esta corrida.
    run(&["-s", serial, "push", &dex, DEVICE_DEX], CALL_TIMEOUT).await?;
    run(
        &[
            "-s",
            serial,
            "shell",
            &format!("rm -rf {DEVICE_ICONS} && mkdir -p {DEVICE_ICONS}"),
        ],
        CALL_TIMEOUT,
    )
    .await?;

    let command = format!(
        "CLASSPATH={DEVICE_DEX} app_process / {EXTRACTOR_CLASS} {DEVICE_ICONS} {ICON_SIZE}"
    );
    run_with_stdin(
        &["-s", serial, "shell", &command],
        &missing.join("\n"),
        EXTRACT_ICONS_TIMEOUT,
    )
    .await?;

    // adb crea una subcarpeta con el nombre remoto al bajar un directorio, y la
    // forma exacta cambia entre versiones; se baja a una zona de paso y se
    // recogen los PNG de donde hayan caído.
    let staging = cache_dir.join(".pull");
    let _ = tokio::fs::remove_dir_all(&staging).await;
    tokio::fs::create_dir_all(&staging)
        .await
        .map_err(AdbError::Io)?;
    let pull_result = run(
        &[
            "-s",
            serial,
            "pull",
            DEVICE_ICONS,
            &staging.to_string_lossy(),
        ],
        EXTRACT_ICONS_TIMEOUT,
    )
    .await;
    if let Err(err) = pull_result {
        let _ = tokio::fs::remove_dir_all(&staging).await;
        return Err(err);
    }

    // Recoger los PNG y borrar la zona de paso es trabajo de disco sincrónico:
    // va a un hilo bloqueante para no frenar el runtime async.
    tokio::task::spawn_blocking(move || {
        let gathered = collect_pngs(&staging, &cache_dir);
        let _ = std::fs::remove_dir_all(&staging);
        gathered
    })
    .await
    .map_err(|err| AdbError::Failed(format!("la recolección de íconos se interrumpió: {err}")))?
    .map_err(AdbError::Io)?;

    Ok(())
}

/// Como [`crate::adb::run`], pero le pasa `stdin_data` por la entrada estándar
/// del proceso.
///
/// El extractor de íconos lee los nombres de paquete por stdin (uno por línea);
/// cerrar la escritura le marca el fin de la lista.
async fn run_with_stdin(
    args: &[&str],
    stdin_data: &str,
    limit: Duration,
) -> Result<String, AdbError> {
    debug!(?args, "adb (con stdin)");
    let mut child = Command::new("adb")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    // La escritura de stdin va en su propia tarea para que `wait_with_output`
    // drene stdout/stderr en paralelo: si el extractor llena su salida mientras
    // todavía le estamos escribiendo, `write_all` quedaría trabado esperando que
    // adb lea, adb esperando que vaciemos su salida, y nadie avanza. Además todo
    // —la escritura incluida— queda bajo el mismo `timeout`, así un teléfono que
    // deja de leer corta en vez de colgar a `list_apps`.
    let writer = child.stdin.take().map(|mut stdin| {
        let data = stdin_data.as_bytes().to_vec();
        tokio::spawn(async move {
            stdin.write_all(&data).await.ok();
            // EOF: sin esto el extractor se queda esperando más paquetes.
            stdin.shutdown().await.ok();
        })
    });

    let output = match timeout(limit, child.wait_with_output()).await {
        Ok(result) => result?,
        Err(_) => {
            if let Some(writer) = writer {
                writer.abort();
            }
            return Err(AdbError::TimedOut);
        }
    };
    if let Some(writer) = writer {
        writer.await.ok();
    }

    if !output.status.success() {
        let msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(AdbError::Failed(if msg.is_empty() {
            format!("código {}", output.status)
        } else {
            msg
        }));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
