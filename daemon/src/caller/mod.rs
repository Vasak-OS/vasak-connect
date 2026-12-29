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
//!
//! La **decisión** verificable ([`is_authorized_toggle_caller`], [`decide`]) vive
//! acá, con sus pruebas. La **resolución** del pid a la ruta (glue de bus/`pidfd`/
//! `/proc`, no testeable sin un proceso real) vive en [`resolve`] y se excluye de
//! la cobertura, con el mismo criterio que `instancia_unica.rs`.

use std::path::{Path, PathBuf};

use zbus::fdo::Error as FdoError;

mod resolve;
pub use resolve::authorize_toggle_caller;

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
/// regulares** exactamente ahí. `/proc/<pid>/exe` devuelve el ejecutable que el
/// kernel arma ya resuelto, así que si una receta futura volviera una de ellas un
/// symlink (a `/usr/lib/...` o a un wrapper), la ruta leída sería el destino y no
/// coincidiría: se negaría a la UI **real** —una regresión de disponibilidad
/// fail-closed, no un hueco de seguridad—. Si eso cambia, se ajusta esta lista o
/// se compara por prefijo (como `SYSTEM_PREFIXES` en `vasak-permissions`).
const AUTHORIZED_TOGGLE_CALLERS: [&str; 2] = ["/usr/bin/vasak-desktop", "/usr/bin/vasak-settings"];

/// Si la ruta de un ejecutable puede voltear el toggle de entrada por par.
///
/// Función pura sobre la ruta ya resuelta: la parte verificable del cierre. La
/// resolución del pid a la ruta (anti-TOCTOU) es aparte y vive en [`resolve`],
/// que no se puede probar sin un proceso real.
pub fn is_authorized_toggle_caller(path: &Path) -> bool {
    AUTHORIZED_TOGGLE_CALLERS
        .iter()
        .any(|allowed| path == Path::new(allowed))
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

#[cfg(test)]
mod tests {
    use super::*;

    // La resolución pid -> ruta y el guard (`authorize_toggle_caller`) hablan con
    // el bus de sesión, `pidfd_open` y `/proc`: no se pueden probar de forma
    // determinista sin montar un bus y un proceso real. Es glue (mismo criterio
    // que `instancia_unica.rs`, vive en `resolve`); lo que decide es
    // `is_authorized_toggle_caller` y `decide`, y esas son las que se cubren acá.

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
