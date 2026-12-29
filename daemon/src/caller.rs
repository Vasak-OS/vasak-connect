//! Quién llama al toggle de entrada (KVM) por par.
//!
//! El toggle `enable_input`/`revoke_input` vive en el bus de **sesión**, donde
//! cualquier proceso de la sesión puede invocar cualquier método. Para el
//! control de puntero y teclado eso es demasiado: un proceso cualquiera de la
//! sesión no debería poder volver a habilitarse el KVM que la persona apagó. Así
//! que el toggle se cierra a una lista chica de binarios de sistema —la UI que
//! ofrece ese interruptor— identificados por la ruta del ejecutable detrás del
//! pid, no por nombre ni por nada que el llamante controle.
//!
//! El patrón —pid por D-Bus, `pidfd` para fijar el proceso antes de leer su
//! ejecutable (anti-TOCTOU) y después `/proc/<pid>/exe`— es el de
//! `vasak-permissions` (`daemon/src/identity.rs`, `caller_of`). Acá alcanza con
//! la ruta: no se guarda ninguna decisión, sólo se deja pasar o no.

use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use tracing::warn;
use zbus::fdo::{DBusProxy, Error as FdoError};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::Connection;

/// Los únicos binarios que pueden voltear el toggle de entrada por par.
///
/// Es la UI que muestra ese interruptor: el escritorio (su menú de paneles) y
/// la pantalla de configuración. Cualquier otro llamante del bus de sesión se
/// rechaza. La comparación es contra la ruta absoluta instalada y nada más
/// —igual que el registro del agente en `vasak-permissions`—: emparejar por
/// nombre de archivo dejaría que una copia en la carpeta de la persona se
/// colara.
///
/// INVARIANTE DE EMPAQUETADO: estas dos rutas se instalan como **archivos
/// regulares** exactamente ahí. La resolución canoniza la ruta
/// ([`caller_executable`]), así que si una receta futura volviera una de ellas un
/// symlink (a `/usr/lib/...` o a un wrapper), `canonicalize` resolvería al destino,
/// no coincidiría y se negaría a la UI **real** —una regresión de disponibilidad
/// fail-closed, no un hueco de seguridad—. Si eso cambia, se ajusta esta lista o se
/// compara por prefijo (como `SYSTEM_PREFIXES` en `vasak-permissions`).
const AUTHORIZED_TOGGLE_CALLERS: [&str; 2] = ["/usr/bin/vasak-desktop", "/usr/bin/vasak-settings"];

/// Si la ruta de un ejecutable puede voltear el toggle de entrada por par.
///
/// Función pura sobre la ruta ya resuelta: la parte verificable del cierre. La
/// resolución del pid a la ruta (anti-TOCTOU) es aparte y vive en
/// [`authorize_toggle_caller`], que no se puede probar sin un proceso real.
pub fn is_authorized_toggle_caller(path: &Path) -> bool {
    AUTHORIZED_TOGGLE_CALLERS
        .iter()
        .any(|allowed| path == Path::new(allowed))
}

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

    let executable = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map_err(|e| format!("no se pudo resolver el ejecutable del proceso {pid}: {e}"))?;

    Ok(std::fs::canonicalize(&executable).unwrap_or(executable))
}

/// Decide si un llamante ya resuelto puede voltear el toggle de entrada por par.
///
/// Función **pura y sin efectos** sobre la ruta ya resuelta (o el fallo de
/// resolución): es la decisión del guard aislada del glue, incluido el
/// fail-closed. Un fallo de resolución (`Err`) se niega igual que una ruta no
/// autorizada —nunca se da por autorizado lo que no se pudo verificar—. El
/// logging queda en [`authorize_toggle_caller`] para que esta función se pueda
/// probar sin él.
pub(crate) fn decide(resolved: Result<PathBuf, String>) -> Result<(), FdoError> {
    match resolved {
        Ok(path) if is_authorized_toggle_caller(&path) => Ok(()),
        Ok(path) => Err(FdoError::AccessDenied(format!(
            "{} no puede cambiar el acceso a la entrada por par",
            path.display()
        ))),
        Err(_) => Err(FdoError::AccessDenied(
            "no se pudo identificar a quien llama al toggle de entrada".into(),
        )),
    }
}

/// Cierra el toggle de entrada por par a los binarios autorizados.
///
/// Sólo glue: resuelve la ruta del llamante, deja el rastro en el log y delega
/// la decisión en [`decide`]. Falla **cerrado**: si no se pudo resolver quién
/// llama (sin remitente, sin pid, sin ejecutable), se rechaza igual que un
/// llamante no autorizado —la decisión y su fail-closed viven en [`decide`]—.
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

#[cfg(test)]
mod tests {
    use super::*;

    // La resolución pid -> ruta (`caller_executable`) y el guard
    // (`authorize_toggle_caller`) hablan con el bus de sesión, `pidfd_open` y
    // `/proc`: no se pueden probar de forma determinista sin montar un bus y un
    // proceso real. Es glue (mismo criterio que `instancia_unica.rs`); lo que
    // decide es `is_authorized_toggle_caller`, y esa es la que se cubre acá.

    #[test]
    fn el_escritorio_puede_voltear_el_toggle() {
        assert!(is_authorized_toggle_caller(Path::new(
            "/usr/bin/vasak-desktop"
        )));
    }

    #[test]
    fn la_configuracion_puede_voltear_el_toggle() {
        assert!(is_authorized_toggle_caller(Path::new(
            "/usr/bin/vasak-settings"
        )));
    }

    #[test]
    fn un_binario_cualquiera_no_puede_voltear_el_toggle() {
        for ruta in [
            "/usr/bin/bash",
            "/usr/bin/evil",
            "/usr/bin/vasak-connect",
            "",
        ] {
            assert!(
                !is_authorized_toggle_caller(Path::new(ruta)),
                "{ruta:?} no debería estar autorizado"
            );
        }
    }

    #[test]
    fn un_impostor_con_el_mismo_nombre_en_otra_ruta_no_pasa() {
        for ruta in [
            "/tmp/vasak-desktop",
            "/tmp/vasak-settings",
            "/home/atacante/vasak-desktop",
            "/usr/local/bin/vasak-desktop",
            "./vasak-desktop",
            "vasak-settings",
            "/usr/bin/../../tmp/vasak-desktop",
        ] {
            assert!(
                !is_authorized_toggle_caller(Path::new(ruta)),
                "{ruta:?} se coló por llamarse igual que un binario autorizado"
            );
        }
    }

    #[test]
    fn una_ruta_que_solo_empieza_igual_no_pasa() {
        for ruta in [
            "/usr/bin/vasak-desktop-evil",
            "/usr/bin/vasak-desktop/otro",
            "/usr/bin/vasak-desktop.bak",
        ] {
            assert!(
                !is_authorized_toggle_caller(Path::new(ruta)),
                "{ruta:?} no debería estar autorizado"
            );
        }
    }

    #[test]
    fn una_ruta_con_bytes_de_mas_o_otra_capitalizacion_no_pasa() {
        // `readlink` de un ejecutable reemplazado (p. ej. por una actualización)
        // devuelve la ruta con " (deleted)": no es el binario instalado.
        for ruta in [
            "/usr/bin/vasak-desktop (deleted)",
            "/usr/bin/vasak-desktop ",
            " /usr/bin/vasak-settings",
            "/usr/bin/vasak-desktop\0",
            "/usr/bin/Vasak-Desktop",
            "/USR/BIN/vasak-settings",
        ] {
            assert!(
                !is_authorized_toggle_caller(Path::new(ruta)),
                "{ruta:?} no debería estar autorizado"
            );
        }
    }

    // `decide` es la decisión pura del guard: acá se prueba, incluido el
    // fail-closed, que es lo que importa para la seguridad.

    #[test]
    fn decide_deja_pasar_a_un_llamante_autorizado() {
        for ruta in ["/usr/bin/vasak-desktop", "/usr/bin/vasak-settings"] {
            assert!(
                decide(Ok(PathBuf::from(ruta))).is_ok(),
                "{ruta:?} debería poder voltear el toggle"
            );
        }
    }

    #[test]
    fn decide_niega_a_un_llamante_no_autorizado_con_su_ruta() {
        for ruta in ["/usr/bin/bash", "/tmp/vasak-desktop"] {
            match decide(Ok(PathBuf::from(ruta))) {
                Err(FdoError::AccessDenied(mensaje)) => {
                    assert!(
                        mensaje.contains(ruta) && mensaje.contains("no puede cambiar"),
                        "mensaje inesperado para {ruta:?}: {mensaje}"
                    );
                }
                otro => panic!("{ruta:?} debía dar AccessDenied, dio {otro:?}"),
            }
        }
    }

    #[test]
    fn decide_falla_cerrado_si_no_se_pudo_resolver_al_llamante() {
        for motivo in ["lo que sea", "", "no se pudo fijar el proceso 1: ESRCH"] {
            match decide(Err(motivo.to_string())) {
                Err(FdoError::AccessDenied(mensaje)) => {
                    assert!(
                        mensaje.contains("no se pudo identificar"),
                        "mensaje inesperado: {mensaje}"
                    );
                }
                otro => panic!(
                    "un fallo de resolución ({motivo:?}) debía dar AccessDenied, dio {otro:?}"
                ),
            }
        }
    }
}
