//! Resolución del llamante de un método del bus de sesión: glue de bus/`pidfd`/`/proc`.
//!
//! Habla con el bus de sesión, abre un `pidfd` y lee `/proc/<pid>/exe`: no se
//! puede probar de forma determinista sin montar un bus y un proceso real (mismo
//! criterio de glue que `instancia_unica.rs`; este archivo se excluye de la
//! cobertura de Sonar). La **decisión** verificable vive en el módulo padre
//! ([`CallerPolicy::decide`] / [`CallerPolicy::is_allowed`]), con sus pruebas.

use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;

use tracing::warn;
use zbus::fdo::{DBusProxy, Error as FdoError};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::Connection;

use super::CallerPolicy;

/// Resuelve la ruta del ejecutable detrás del llamante del mensaje actual.
///
/// pid por el bus → `pidfd` para fijar el proceso (el kernel no reusa ese pid
/// mientras se tiene el descriptor, así que leer `/proc/<pid>/exe` después apunta
/// al mismo proceso) → el enlace del ejecutable, que `/proc/<pid>/exe` entrega ya
/// resuelto (sin symlinks) para no comparar contra un alias de la ruta instalada.
///
/// Queda una ventana chica entre que el bus da el pid y el `pidfd_open`: si el
/// llamante muriera y el pid se reciclara justo ahí, se fijaría otro proceso.
/// Cerrarla del todo —re-confirmar el remitente o pedir el pidfd atado a la
/// conexión— es un endurecimiento aparte, fuera de este cambio.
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

    let pid = proxy
        .get_connection_unix_process_id(BusName::from(sender.clone()))
        .await
        .map_err(|e| format!("no se pudo obtener el PID de {sender}: {e}"))?;

    // Fijar el proceso antes de leer su ejecutable: entre que el bus nos da el
    // pid y que leemos `/proc/<pid>/exe`, ese proceso podría salir y su número
    // pasar a otro.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if raw < 0 {
        return Err(format!(
            "no se pudo fijar el proceso {pid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: un descriptor recién devuelto por un `pidfd_open` exitoso.
    let _pidfd = unsafe { OwnedFd::from_raw_fd(raw as std::os::fd::RawFd) };

    // `tokio::fs` (no `std::fs`): leer el symlink es una operación bloqueante y esto
    // corre en una tarea async; `tokio::fs` la manda a un hilo bloqueante para no
    // frenar el runtime. El `_pidfd` sigue vivo a través del `await`, así que el
    // proceso queda fijado durante la lectura (la fijación anti-TOCTOU se mantiene).
    //
    // No se canoniza: `/proc/<pid>/exe` ya viene resuelto por el kernel, así que
    // `canonicalize` sería un no-op que sólo agrega una rama de fallo —y caer a la
    // ruta cruda en ese fallo contradiría el fail-closed del guard—.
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
