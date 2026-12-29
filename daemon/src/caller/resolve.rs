//! Resolución del llamante del toggle de entrada: glue de bus/`pidfd`/`/proc`.
//!
//! Habla con el bus de sesión, abre un `pidfd` y lee `/proc/<pid>/exe`: no se
//! puede probar de forma determinista sin montar un bus y un proceso real (mismo
//! criterio de glue que `instancia_unica.rs`; este archivo se excluye de la
//! cobertura de Sonar). La **decisión** verificable vive en el módulo padre
//! ([`super::decide`] / [`super::is_authorized_toggle_caller`]), con sus pruebas.

use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;

use tracing::warn;
use zbus::fdo::{DBusProxy, Error as FdoError};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::Connection;

use super::{decide, is_authorized_toggle_caller, AUTHORIZED_TOGGLE_CALLERS};

/// Resuelve la ruta del ejecutable detrás del llamante del mensaje actual.
///
/// pid por el bus → `pidfd` para fijar el proceso (el kernel no reusa ese pid
/// mientras se tiene el descriptor, así que leer `/proc/<pid>/exe` después no es
/// una carrera) → el enlace del ejecutable, con los symlinks resueltos para no
/// comparar contra un alias de la ruta instalada.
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

    // `tokio::fs` (no `std::fs`): estas dos operaciones de archivo son bloqueantes y
    // corren en una tarea async; `tokio::fs` las manda a un hilo bloqueante para no
    // frenar el runtime. El `_pidfd` sigue vivo a través de los `await`, así que el
    // proceso queda fijado durante la lectura (la fijación anti-TOCTOU se mantiene).
    let executable = tokio::fs::read_link(format!("/proc/{pid}/exe"))
        .await
        .map_err(|e| format!("no se pudo resolver el ejecutable del proceso {pid}: {e}"))?;

    Ok(tokio::fs::canonicalize(&executable)
        .await
        .unwrap_or(executable))
}

/// Cierra el toggle de entrada por par a los binarios autorizados.
///
/// Sólo glue: resuelve la ruta del llamante, deja el rastro en el log y delega
/// la decisión en [`super::decide`]. Falla **cerrado**: si no se pudo resolver
/// quién llama (sin remitente, sin pid, sin ejecutable), se rechaza igual que un
/// llamante no autorizado —la decisión y su fail-closed viven en [`super::decide`]—.
pub async fn authorize_toggle_caller(
    connection: &Connection,
    header: &Header<'_>,
) -> Result<(), FdoError> {
    let resolved = caller_executable(connection, header).await;

    match &resolved {
        Ok(path) if is_authorized_toggle_caller(path) => {}
        Ok(path) => warn!(
            "{} no puede cambiar el toggle de entrada por par; sólo {AUTHORIZED_TOGGLE_CALLERS:?}",
            path.display()
        ),
        Err(motivo) => {
            warn!("no se pudo identificar a quien llama al toggle de entrada; se niega: {motivo}")
        }
    }

    decide(resolved)
}
