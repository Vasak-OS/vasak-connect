//! Resolución del llamante de un método del bus de sesión: glue de bus/`pidfd`/`/proc`.
//!
//! Habla con el bus de sesión, fija el proceso con un `pidfd` y lee
//! `/proc/<pid>/exe`: no se puede probar de forma determinista sin montar un bus y
//! un proceso real (mismo criterio de glue que `instancia_unica.rs`; este archivo se
//! excluye de la cobertura de Sonar). Las piezas **verificables** —parsear el pid
//! del `fdinfo` del `pidfd` ([`super::parse_pidfd_pid`]), confirmar que el `pidfd`
//! siga fijando el mismo proceso tras leer el exe ([`super::pidfd_still_pins`]) y la
//! decisión del guard ([`CallerPolicy::decide`] / [`CallerPolicy::is_allowed`])— viven
//! en el módulo padre, con sus pruebas.

use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;

use tracing::warn;
use zbus::fdo::{DBusProxy, Error as FdoError};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::Connection;

use super::{parse_pidfd_pid, pidfd_still_pins, CallerPolicy};

/// Resuelve la ruta del ejecutable detrás del llamante del mensaje actual.
///
/// El llamante se identifica **sólo** por el `pidfd` que el bus ató a la conexión al
/// abrirse (`SO_PEERPIDFD`, en dbus-broker o dbus-daemon ≥ 1.15 sobre kernel ≥ 6.5):
/// está atado al proceso par y el pid sale de su `fdinfo`. Si el bus no lo entrega se
/// **niega** (fail-closed): sin él no hay forma de atar el mensaje al proceso vivo de la
/// conexión. El pid de `SO_PEERCRED` **no sirve de reserva** —se fija al abrirse la
/// conexión y queda rancio si un hijo heredó el socket y el llamante original murió (su
/// pid pudo reciclarse), con lo que una re-consulta devolvería el número viejo sin notar
/// el reemplazo (CWE-367)—.
///
/// El `pidfd` **no reserva el número** de pid: si el proceso se cosecha (reap), el número
/// se libera y lo puede tomar otro aunque se tenga el descriptor. Por eso, tras leer
/// `/proc/<pid>/exe` se **relee el `fdinfo` del mismo `pidfd`** y se exige que siga
/// fijando ese pid ([`executable_while_pinned`] / [`super::pidfd_still_pins`]): si hubo
/// reap —el único modo de que el número se reciclara— el `fdinfo` muestra `-1` y se
/// niega. El ejecutable sale de `/proc/<pid>/exe`, que el kernel entrega ya resuelto
/// (sin symlinks) para no comparar contra un alias de la ruta instalada.
async fn caller_executable(
    connection: &Connection,
    header: &Header<'_>,
) -> Result<PathBuf, String> {
    let sender = header
        .sender()
        .ok_or_else(|| "el mensaje no tiene remitente".to_string())?;

    let proxy = DBusProxy::new(connection)
        .await
        .map_err(|e| format!("no se pudo consultar al bus: {e}"))?;

    let credentials = proxy
        .get_connection_credentials(BusName::from(sender.clone()))
        .await
        .map_err(|e| format!("no se pudieron obtener las credenciales de {sender}: {e}"))?;

    // El `pidfd` que el bus ató a la conexión al abrirse (`SO_PEERPIDFD`). El descriptor
    // vive mientras `credentials` esté en alcance —hasta el final de la función—, así que
    // señalarlo/esperarlo nunca cae en otro proceso; el número, en cambio, se recicla si
    // el proceso se cosecha, y eso lo caza `executable_while_pinned` releyendo este mismo
    // `fdinfo` tras leer el exe.
    let Some(pidfd) = credentials.process_fd() else {
        // Sin `SO_PEERPIDFD` no hay forma de atar el mensaje al proceso vivo de la
        // conexión: el pid de `SO_PEERCRED` se fija al abrirse y queda rancio si un hijo
        // heredó el socket y el llamante original murió (su pid pudo reciclarse), con lo
        // que una re-consulta devolvería el mismo número sin notar el reemplazo (CWE-367).
        // Se niega: fail-closed. En VasakOS no ocurre (dbus-broker + kernel ≥ 6.5).
        return Err(format!(
            "el bus no entregó el pidfd del remitente {sender} (sin SO_PEERPIDFD): se niega"
        ));
    };

    let raw = pidfd.as_raw_fd();
    let fdinfo = tokio::fs::read_to_string(format!("/proc/self/fdinfo/{raw}"))
        .await
        .map_err(|e| format!("no se pudo leer el pidfd del remitente {sender}: {e}"))?;
    let pid = parse_pidfd_pid(&fdinfo)
        .ok_or_else(|| format!("el llamante {sender} ya no existe (pidfd sin proceso)"))?;
    executable_while_pinned(raw, pid).await
}

/// Lee el ejecutable ya resuelto de un proceso que quien llama mantiene fijado.
///
/// `tokio::fs` (no `std::fs`): leer el symlink es una operación bloqueante y esto
/// corre en una tarea async; `tokio::fs` la manda a un hilo bloqueante para no frenar
/// el runtime. No se canoniza: `/proc/<pid>/exe` ya viene resuelto por el kernel, así
/// que `canonicalize` sería un no-op que sólo agrega una rama de fallo —y caer a la
/// ruta cruda en ese fallo contradiría el fail-closed del guard—. El `pidfd` que fija
/// el proceso lo mantiene vivo quien llama, a través del `await`.
async fn read_executable(pid: u32) -> Result<PathBuf, String> {
    tokio::fs::read_link(format!("/proc/{pid}/exe"))
        .await
        .map_err(|e| format!("no se pudo resolver el ejecutable del proceso {pid}: {e}"))
}

/// Lee el ejecutable del proceso que el `pidfd` (fd crudo `pidfd_raw`) fija, y confirma
/// —releyendo el `fdinfo` del **mismo** descriptor— que no se cosechó entre medio.
///
/// El `pidfd` no reserva el número de pid: si el proceso se cosecha (reap), el número se
/// libera —y el `fdinfo` pasa a `Pid: -1`— aunque se tenga el descriptor. Entre leer el
/// pid y leer `/proc/<pid>/exe` quedaría una ventana para que un binario autorizado
/// heredara el número y se leyera el ejecutable equivocado. Releer el `fdinfo` después y
/// exigir que siga mostrando el mismo pid la cierra (vivo → leo → sigue vivo ⟹ no hubo
/// reap). Quien llama mantiene vivo el `pidfd` (su dueño, el `credentials` del bus) a
/// través de los `await`. La decisión pura es [`super::pidfd_still_pins`].
async fn executable_while_pinned(pidfd_raw: RawFd, pid: u32) -> Result<PathBuf, String> {
    let executable = read_executable(pid).await?;

    let fdinfo = tokio::fs::read_to_string(format!("/proc/self/fdinfo/{pidfd_raw}"))
        .await
        .map_err(|e| format!("no se pudo releer el pidfd del proceso {pid}: {e}"))?;
    if !pidfd_still_pins(pid, parse_pidfd_pid(&fdinfo)) {
        return Err(format!(
            "el proceso {pid} se cosechó mientras se lo resolvía: su número pudo reciclarse"
        ));
    }

    Ok(executable)
}

/// Cierra una frontera del bus de sesión a los binarios que la política autoriza.
///
/// Sólo glue: resuelve la ruta del llamante, deja el rastro en el log y delega la
/// decisión en [`CallerPolicy::decide`]. Falla **cerrado**: si no se pudo resolver
/// quién llama (sin remitente, sin pid, sin ejecutable), se rechaza igual que un
/// llamante no autorizado —la decisión y su fail-closed viven en la política—.
pub async fn authorize_caller(
    policy: &CallerPolicy,
    connection: &Connection,
    header: &Header<'_>,
) -> Result<(), FdoError> {
    let resolved = caller_executable(connection, header).await;

    match &resolved {
        Ok(path) if policy.is_allowed(path) => {}
        Ok(path) => warn!(
            "{} no está autorizado a tocar {}; sólo {:?}",
            path.display(),
            policy.boundary(),
            policy.allowed()
        ),
        Err(motivo) => warn!(
            "no se pudo identificar a quien llama a {}; se niega: {motivo}",
            policy.boundary()
        ),
    }

    policy.decide(resolved)
}
