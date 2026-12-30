//! Resolución del llamante de un método del bus de sesión: glue de bus/`pidfd`/`/proc`.
//!
//! Habla con el bus de sesión, fija el proceso con un `pidfd` y lee
//! `/proc/<pid>/exe`: no se puede probar de forma determinista sin montar un bus y
//! un proceso real (mismo criterio de glue que `instancia_unica.rs`; este archivo se
//! excluye de la cobertura de Sonar). Las piezas **verificables** —parsear el pid
//! del `fdinfo` del `pidfd` ([`super::parse_pidfd_pid`]), confirmar que el remitente
//! sigue dueño de la conexión ([`super::sender_still_owner`]) y la decisión del
//! guard ([`CallerPolicy::decide`] / [`CallerPolicy::is_allowed`])— viven en el
//! módulo padre, con sus pruebas.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;

use tracing::warn;
use zbus::fdo::{DBusProxy, Error as FdoError};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::Connection;

use super::{parse_pidfd_pid, sender_still_owner, CallerPolicy};

/// Resuelve la ruta del ejecutable detrás del llamante del mensaje actual.
///
/// El llamante es una conexión viva del bus de sesión, y se lo identifica cerrando
/// la ventana de reciclado del pid de dos maneras, la robusta primero:
///
/// 1. **`SO_PEERPIDFD`** (bus moderno —dbus-broker, dbus-daemon ≥ 1.15—): el bus
///    entrega en las credenciales un `pidfd` que capturó al abrirse la conexión.
///    Está atado a la conexión y mientras se lo tenga el kernel no reusa ese pid,
///    así que no hay ventana: el pid sale de su `fdinfo` y se lee `/proc/<pid>/exe`.
/// 2. **Reserva** (bus sin `SO_PEERPIDFD`): se toma el pid de las credenciales, se
///    lo fija con `pidfd_open` y se **re-pregunta** al bus el pid del remitente. El
///    nombre único de la conexión no se reusa, así que si el llamante murió entre
///    que el bus dio el pid y el `pidfd_open`, su nombre queda sin dueño y la
///    re-consulta no devuelve el mismo pid: se niega. Sólo si vuelve el mismo pid el
///    proceso fijado es el llamante real y no uno que heredó su número.
///
/// En ambos casos el ejecutable sale de `/proc/<pid>/exe`, que el kernel entrega ya
/// resuelto (sin symlinks) para no comparar contra un alias de la ruta instalada.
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

    // Camino robusto: el `pidfd` que el bus ató a la conexión al abrirse
    // (`SO_PEERPIDFD`). El descriptor sigue vivo mientras `credentials` esté en
    // alcance —hasta el final de la función—, así que el kernel no recicla ese pid
    // durante la lectura de `/proc` y no queda ventana que cerrar.
    if let Some(pidfd) = credentials.process_fd() {
        let fdinfo = tokio::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
            .await
            .map_err(|e| format!("no se pudo leer el pidfd del remitente {sender}: {e}"))?;
        let pid = parse_pidfd_pid(&fdinfo)
            .ok_or_else(|| format!("el llamante {sender} ya no existe (pidfd sin proceso)"))?;
        return read_executable(pid).await;
    }

    // Reserva: pid de las credenciales (`SO_PEERCRED`), fijado y re-confirmado.
    let pid = credentials
        .process_id()
        .ok_or_else(|| format!("el bus no dio el pid de {sender}"))?;

    // Fijar el proceso antes de leer su ejecutable: `pidfd_open` reserva el pid
    // mientras se tenga el descriptor, de modo que a partir de acá no se recicla.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if raw < 0 {
        return Err(format!(
            "no se pudo fijar el proceso {pid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: un descriptor recién devuelto por un `pidfd_open` exitoso.
    let _pidfd = unsafe { OwnedFd::from_raw_fd(raw as std::os::fd::RawFd) };

    // Re-preguntar el pid del remitente tras fijarlo: si el llamante murió entre que
    // el bus dio el pid y el `pidfd_open`, su nombre único quedó sin dueño y esto no
    // devuelve el mismo pid (`None` o distinto). Sólo si coincide, lo fijado es el
    // llamante y no un proceso que heredó un pid reciclado.
    let requeried = proxy
        .get_connection_unix_process_id(BusName::from(sender.clone()))
        .await
        .ok();
    if !sender_still_owner(pid, requeried) {
        return Err(format!(
            "el remitente {sender} dejó de ser dueño de la conexión: el pid {pid} pudo reciclarse"
        ));
    }

    read_executable(pid).await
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
