//! Quién puede llamar a los métodos sensibles del bus de **sesión** de Connect.
//!
//! El servicio vive en el bus de sesión, donde cualquier proceso de la sesión
//! puede invocar cualquier método. Para los métodos que cruzan una frontera de
//! confianza —el toggle del KVM por par, el pareo, lanzar apps del teléfono— eso
//! es demasiado: un proceso cualquiera no debería poder volver a habilitarse el
//! KVM que la persona apagó, ni completar un pareo, ni manejar el teléfono. Esos
//! métodos se cierran a una lista chica de binarios de sistema —la UI que ofrece
//! la función— identificados por la ruta del ejecutable detrás del pid, no por
//! nombre ni por nada que el llamante controle.
//!
//! El patrón —pid por D-Bus, `pidfd` para fijar el proceso antes de leer su
//! ejecutable (anti-TOCTOU) y después `/proc/<pid>/exe`— es el de
//! `vasak-permissions` (`daemon/src/identity.rs`, `caller_of`). Acá alcanza con
//! la ruta: no se guarda ninguna decisión, sólo se deja pasar o no.
//!
//! La **decisión** verificable ([`CallerPolicy::is_allowed`], [`CallerPolicy::decide`])
//! vive acá, con sus pruebas. La **resolución** del pid a la ruta (glue de bus/`pidfd`/
//! `/proc`, no testeable sin un proceso real) vive en [`resolve`] y se excluye de
//! la cobertura, con el mismo criterio que `instancia_unica.rs`.
//!
//! Para los métodos que **todavía no tienen UI** que los llame, el cierre no es una
//! allowlist (no hay a quién dejar pasar) sino un deny-all: [`unavailable`], un
//! feature-gate fail-closed que los deja fuera de servicio hasta que aterrice su
//! consumidor y se les ponga una política. Fijar una allowlist a un llamante que
//! no existe no se puede; negar entero sí, y es lo honesto.

use std::path::{Path, PathBuf};

use zbus::fdo::Error as FdoError;

mod resolve;
pub use resolve::authorize_caller;

/// Una política de llamante: qué frontera protege y qué ejecutables la cruzan.
///
/// La comparación es contra la **ruta absoluta instalada** y nada más —igual que el
/// registro del agente en `vasak-permissions`—: emparejar por nombre de archivo
/// dejaría que una copia en la carpeta de la persona se colara.
///
/// INVARIANTE DE EMPAQUETADO: las rutas de `allowed` se instalan como **archivos
/// regulares** exactamente ahí. `/proc/<pid>/exe` devuelve el ejecutable que el
/// kernel arma ya resuelto, así que si una receta futura volviera una de ellas un
/// symlink (a `/usr/lib/...` o a un wrapper), la ruta leída sería el destino y no
/// coincidiría: se negaría a la UI **real** —una regresión de disponibilidad
/// fail-closed, no un hueco de seguridad—. Si eso cambia, se ajusta la lista o se
/// compara por prefijo (como `SYSTEM_PREFIXES` en `vasak-permissions`).
pub struct CallerPolicy {
    /// Frase que nombra lo que se protege, para el log y el mensaje de rechazo.
    boundary: &'static str,
    /// Rutas absolutas instaladas de los binarios autorizados.
    allowed: &'static [&'static str],
}

/// La UI que ofrece el interruptor KVM por par (`enable_input`/`revoke_input`).
///
/// Sólo el escritorio: su menú de paneles es quien muestra el toggle. `vasak-settings`
/// sí consume Connect (el registro de dispositivos, ver [`REGISTRY_UI`]), pero **no**
/// llama a `enable_input`/`revoke_input` (verificado), así que no va en esta lista
/// aunque antes figurara —era más amplio que el consumidor real del toggle—.
pub const INPUT_TOGGLE: CallerPolicy = CallerPolicy {
    boundary: "el acceso a la entrada (KVM) por par",
    allowed: &["/usr/bin/vasak-desktop"],
};

/// La UI de Connect para el pareo y las apps del teléfono (`confirm_pairing`,
/// `request_pairing`, `launch_app`, `stop_app`). Mismo consumidor vivo: el escritorio.
pub const CONNECT_UI: CallerPolicy = CallerPolicy {
    boundary: "el pareo y las apps de Connect",
    allowed: &["/usr/bin/vasak-desktop"],
};

/// La UI del registro de dispositivos conocidos (`set_alias`, `forget_device`):
/// renombrar y olvidar un teléfono USB. El consumidor vivo es la pantalla de ajustes
/// —`vasak-settings`, verificado: su `commands/connect.rs` los llama y el escritorio
/// no—, así que la allowlist es sólo ese binario. No tocan archivos ni exfiltran: sólo
/// mutan el `connect.json` propio del servicio; estaban abiertos y acá se los cierra a
/// su UI (mejor que abiertos, sin romper la pantalla que los usa).
pub const REGISTRY_UI: CallerPolicy = CallerPolicy {
    boundary: "el registro de dispositivos conocidos",
    allowed: &["/usr/bin/vasak-settings"],
};

impl CallerPolicy {
    /// Si la ruta de un ejecutable ya resuelto está autorizada por esta política.
    ///
    /// Función pura sobre la ruta: la parte verificable del cierre. La resolución del
    /// pid a la ruta (anti-TOCTOU) es aparte y vive en [`resolve`].
    pub fn is_allowed(&self, path: &Path) -> bool {
        self.allowed
            .iter()
            .any(|allowed| path == Path::new(allowed))
    }

    /// Decide si un llamante ya resuelto cruza esta frontera.
    ///
    /// Función **pura y sin efectos** sobre la ruta ya resuelta (o el fallo de
    /// resolución): la decisión del guard aislada del glue, incluido el fail-closed.
    /// Un fallo de resolución (`Err`) se niega igual que una ruta no autorizada
    /// —nunca se da por autorizado lo que no se pudo verificar—. El logging queda en
    /// [`authorize_caller`] para que esto se pueda probar sin él.
    pub(crate) fn decide(&self, resolved: Result<PathBuf, String>) -> Result<(), FdoError> {
        match resolved {
            Ok(path) if self.is_allowed(&path) => Ok(()),
            Ok(path) => Err(FdoError::AccessDenied(format!(
                "{} no está autorizado a tocar {}",
                path.display(),
                self.boundary
            ))),
            Err(_) => Err(FdoError::AccessDenied(format!(
                "no se pudo identificar a quien llama a {}",
                self.boundary
            ))),
        }
    }

    pub(crate) fn boundary(&self) -> &'static str {
        self.boundary
    }

    pub(crate) fn allowed(&self) -> &'static [&'static str] {
        self.allowed
    }
}

/// Deny-all: niega a **todo** llamante un método que todavía no tiene UI que lo
/// consuma, hasta que aterrice y se le ponga una política por llamante.
///
/// Es un mecanismo distinto del cierre por llamante ([`authorize_caller`]): no hay a
/// quién dejar pasar, así que se niega a todos. Un método oscuro con allowlist dejaría
/// pasar al binario de UI si éste lo cableara prematuro; el deny-all niega a todos
/// hasta que esté endurecido.
///
/// Devuelve `Result` —y no un `return` incondicional en cada método— a propósito: el
/// `?` deja el cuerpo original del método **compilando y a la vista** (y a sus helpers
/// `channel::`/`registry::` en uso), sin advertencias de código muerto, para que reabrir
/// el método al aterrizar su UI sea cambiar esta línea por un [`authorize_caller`] y nada
/// más. En tiempo de ejecución nunca pasa: el cuerpo no corre.
pub fn deny(method: &str) -> Result<(), FdoError> {
    Err(FdoError::Failed(format!(
        "{method} no está disponible todavía"
    )))
}

/// El pid que un `pidfd` fija, leído del texto de `/proc/self/fdinfo/<fd>`.
///
/// El bus entrega —cuando lo soporta (`SO_PEERPIDFD`)— un `pidfd` atado a la
/// conexión del llamante. El `pidfd` referencia al **proceso** (su `struct pid`), no
/// al número: señalarlo o esperarlo por el descriptor nunca cae en un extraño aunque
/// el número se reutilice. Pero el número en sí **se libera cuando el proceso se
/// cosecha** (reap) aunque se tenga el descriptor, y ahí el `fdinfo` pasa a mostrar
/// `Pid: -1`. Esa transición a `-1` es justo lo que deja detectar el reciclado
/// releyendo el `fdinfo` ([`pidfd_still_pins`]); leer el pid de acá, por sí solo, no
/// cierra la ventana de `/proc/<pid>` por número.
///
/// La línea es `Pid:\t<n>`; vale `-1` cuando el proceso ya se cosechó. Un pid
/// ausente, no numérico o `<= 0` se trata como «no hay a quién fijar» y la resolución
/// falla cerrado. Se parsea como `i32` (el tipo de `pid_t`): un valor fuera de rango
/// —incluido el `-1` del reap— no pasa el `> 0`. Función pura sobre el texto del
/// `fdinfo` —la parte verificable de leer el `pidfd`—; la lectura del archivo (glue)
/// vive en [`resolve`].
pub(crate) fn parse_pidfd_pid(fdinfo: &str) -> Option<u32> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|rest| rest.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 0)
        .map(|pid| pid as u32)
}

/// Si, tras fijar el proceso, la conexión del remitente sigue siendo suya.
///
/// Camino de reserva para un bus sin `SO_PEERPIDFD`: después del `pidfd_open` se le
/// vuelve a preguntar al bus el pid del remitente. El nombre único de una conexión
/// (`:1.N`) no se reusa, así que si el llamante original murió su nombre queda sin
/// dueño y la re-consulta falla (`None`) o devuelve otro pid; sólo si vuelve el mismo
/// pid el proceso fijado era el llamante real y no uno que ya heredó su número en la
/// ventana previa al `pidfd_open`. Cierra esa ventana «previa»; la ventana «posterior»
/// (reap entre la lectura del exe y su confirmación) la cierra [`pidfd_still_pins`].
/// Función pura; la re-consulta al bus (glue) vive en [`resolve`].
pub(crate) fn sender_still_owner(pinned_pid: u32, requeried_pid: Option<u32>) -> bool {
    requeried_pid == Some(pinned_pid)
}

/// Si el `pidfd` sigue fijando el mismo proceso tras leerle el ejecutable.
///
/// El `pidfd` mantiene vivo el `struct pid`, pero **no reserva el número**: cuando el
/// proceso se cosecha, el kernel libera el número (y el `fdinfo` del `pidfd` pasa a
/// `Pid: -1`) aunque se tenga el descriptor. Entre leer el pid del `fdinfo` y leer
/// `/proc/<pid>/exe` queda una ventana: si el proceso saliera, se cosechara y el
/// número lo tomara un binario autorizado justo ahí, se leería el ejecutable
/// equivocado. Releyendo el `fdinfo` del **mismo** `pidfd` después y exigiendo que
/// siga mostrando el mismo pid (no `-1`) se cierra: vivo → leo → sigue vivo ⟹ no hubo
/// reap —ni, por lo tanto, reciclado del número— entre medio. Mismo criterio que el
/// cruce `(pid, start_time)` de `vasak-permissions` (`identity.rs`, `capture_subject`),
/// que tampoco confía en el `pidfd` para fijar el número. Función pura; las lecturas
/// del `fdinfo` (glue) viven en [`resolve`].
pub(crate) fn pidfd_still_pins(pinned_pid: u32, rechecked_pid: Option<u32>) -> bool {
    rechecked_pid == Some(pinned_pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    // La resolución pid -> ruta y el guard (`authorize_caller`) hablan con el bus de
    // sesión, `pidfd_open` y `/proc`: no se pueden probar de forma determinista sin
    // montar un bus y un proceso real. Es glue (mismo criterio que `instancia_unica.rs`,
    // vive en `resolve`); lo que decide es `is_allowed` y `decide`, y eso se cubre acá.

    #[test]
    fn el_escritorio_cruza_las_dos_fronteras() {
        let desktop = Path::new("/usr/bin/vasak-desktop");
        assert!(INPUT_TOGGLE.is_allowed(desktop));
        assert!(CONNECT_UI.is_allowed(desktop));
    }

    #[test]
    fn un_binario_cualquiera_no_cruza() {
        for ruta in [
            "/usr/bin/bash",
            "/usr/bin/evil",
            "/usr/bin/vasak-connect",
            "",
        ] {
            let p = Path::new(ruta);
            assert!(
                !INPUT_TOGGLE.is_allowed(p),
                "{ruta:?} no debería cruzar el toggle"
            );
            assert!(
                !CONNECT_UI.is_allowed(p),
                "{ruta:?} no debería cruzar la UI de Connect"
            );
        }
    }

    #[test]
    fn un_impostor_con_el_mismo_nombre_en_otra_ruta_no_pasa() {
        for ruta in [
            "/tmp/vasak-desktop",
            "/home/atacante/vasak-desktop",
            "/usr/local/bin/vasak-desktop",
            "./vasak-desktop",
            "vasak-desktop",
            "/usr/bin/../../tmp/vasak-desktop",
        ] {
            let p = Path::new(ruta);
            assert!(
                !INPUT_TOGGLE.is_allowed(p) && !CONNECT_UI.is_allowed(p),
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
                !CONNECT_UI.is_allowed(Path::new(ruta)),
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
            " /usr/bin/vasak-desktop",
            "/usr/bin/vasak-desktop\0",
            "/usr/bin/Vasak-Desktop",
            "/USR/BIN/vasak-desktop",
        ] {
            assert!(
                !INPUT_TOGGLE.is_allowed(Path::new(ruta)),
                "{ruta:?} no debería estar autorizado"
            );
        }
    }

    // `decide` es la decisión pura del guard: acá se prueba, incluido el fail-closed,
    // que es lo que importa para la seguridad.

    #[test]
    fn decide_deja_pasar_al_escritorio() {
        assert!(INPUT_TOGGLE
            .decide(Ok(PathBuf::from("/usr/bin/vasak-desktop")))
            .is_ok());
        assert!(CONNECT_UI
            .decide(Ok(PathBuf::from("/usr/bin/vasak-desktop")))
            .is_ok());
    }

    #[test]
    fn decide_niega_a_un_llamante_no_autorizado_con_su_ruta_y_la_frontera() {
        for (policy, frontera) in [
            (&INPUT_TOGGLE, "el acceso a la entrada (KVM) por par"),
            (&CONNECT_UI, "el pareo y las apps de Connect"),
        ] {
            for ruta in ["/usr/bin/bash", "/tmp/vasak-desktop"] {
                match policy.decide(Ok(PathBuf::from(ruta))) {
                    Err(FdoError::AccessDenied(mensaje)) => {
                        assert!(
                            mensaje.contains(ruta) && mensaje.contains(frontera),
                            "mensaje inesperado para {ruta:?}: {mensaje}"
                        );
                    }
                    otro => panic!("{ruta:?} debía dar AccessDenied, dio {otro:?}"),
                }
            }
        }
    }

    #[test]
    fn decide_falla_cerrado_si_no_se_pudo_resolver_al_llamante() {
        for motivo in ["lo que sea", "", "no se pudo fijar el proceso 1: ESRCH"] {
            match CONNECT_UI.decide(Err(motivo.to_string())) {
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

    #[test]
    fn deny_niega_a_todos_nombrando_el_metodo_con_un_failed() {
        match deny("SendFile") {
            Err(FdoError::Failed(mensaje)) => assert!(
                mensaje.contains("SendFile") && mensaje.contains("no está disponible"),
                "mensaje inesperado: {mensaje}"
            ),
            otro => panic!("deny debía dar Err(Failed), dio {otro:?}"),
        }
    }

    // Regresiones del endurecimiento: el recorte de la lista y la exactitud de las
    // allowlists. Si alguien las ensancha, estas pruebas se ponen rojas.

    #[test]
    fn vasak_settings_ya_no_cruza_el_toggle_ni_la_ui() {
        let settings = Path::new("/usr/bin/vasak-settings");
        for (policy, nombre) in [(&INPUT_TOGGLE, "INPUT_TOGGLE"), (&CONNECT_UI, "CONNECT_UI")] {
            assert!(
                !policy.is_allowed(settings),
                "vasak-settings no debería cruzar {nombre}"
            );
            assert!(
                matches!(
                    policy.decide(Ok(PathBuf::from("/usr/bin/vasak-settings"))),
                    Err(FdoError::AccessDenied(_))
                ),
                "decide debía negar a vasak-settings en {nombre}"
            );
        }
    }

    #[test]
    fn las_allowlists_son_exactamente_el_escritorio() {
        for (policy, nombre) in [(&INPUT_TOGGLE, "INPUT_TOGGLE"), (&CONNECT_UI, "CONNECT_UI")] {
            assert!(
                policy.is_allowed(Path::new("/usr/bin/vasak-desktop")),
                "el escritorio debía cruzar {nombre}"
            );
            for otro in [
                "/usr/bin/vasak-settings",
                "/usr/bin/bash",
                "/usr/bin/vasak-connect",
            ] {
                assert!(
                    !policy.is_allowed(Path::new(otro)),
                    "{otro:?} no debía cruzar {nombre}"
                );
            }
        }
    }

    #[test]
    fn deny_niega_los_cinco_metodos_sin_consumidor_por_nombre() {
        for metodo in [
            "SendFile",
            "SendClipboard",
            "UnpairPeer",
            "ForgetDevice",
            "SetAlias",
        ] {
            match deny(metodo) {
                Err(FdoError::Failed(mensaje)) => assert!(
                    mensaje.contains(metodo) && mensaje.contains("no está disponible"),
                    "mensaje inesperado para {metodo}: {mensaje}"
                ),
                otro => panic!("{metodo} debía dar Err(Failed), dio {otro:?}"),
            }
        }
    }

    #[test]
    fn el_registro_se_cierra_a_ajustes() {
        assert!(REGISTRY_UI.is_allowed(Path::new("/usr/bin/vasak-settings")));
        for otro in [
            "/usr/bin/vasak-desktop",
            "/usr/bin/bash",
            "/usr/bin/vasak-connect",
        ] {
            assert!(
                !REGISTRY_UI.is_allowed(Path::new(otro)),
                "{otro:?} no debía cruzar REGISTRY_UI"
            );
        }
    }

    #[test]
    fn decide_del_registro_deja_pasar_a_ajustes_y_niega_al_resto() {
        assert!(REGISTRY_UI
            .decide(Ok(PathBuf::from("/usr/bin/vasak-settings")))
            .is_ok());

        for ruta in ["/usr/bin/vasak-desktop", "/usr/bin/bash"] {
            match REGISTRY_UI.decide(Ok(PathBuf::from(ruta))) {
                Err(FdoError::AccessDenied(mensaje)) => assert!(
                    mensaje.contains(ruta)
                        && mensaje.contains("el registro de dispositivos conocidos"),
                    "mensaje inesperado para {ruta:?}: {mensaje}"
                ),
                otro => panic!("{ruta:?} debía dar AccessDenied, dio {otro:?}"),
            }
        }

        match REGISTRY_UI.decide(Err("no se pudo fijar el proceso".to_string())) {
            Err(FdoError::AccessDenied(mensaje)) => {
                assert!(mensaje.contains("no se pudo identificar"), "{mensaje}")
            }
            otro => panic!("un fallo de resolución debía dar AccessDenied, dio {otro:?}"),
        }
    }

    const FDINFO_REAL: &str =
        "pos:\t0\nflags:\t02000000\nmnt_id:\t15\nino:\t1051\nPid:\t4242\nNSpid:\t4242\t7\n";

    #[test]
    fn el_pid_se_lee_de_la_linea_pid_del_fdinfo() {
        assert_eq!(parse_pidfd_pid("Pid:\t1234\n"), Some(1234));
        assert_eq!(parse_pidfd_pid("Pid:\t1234"), Some(1234));
    }

    #[test]
    fn el_pid_sale_del_campo_correcto_en_un_fdinfo_realista() {
        assert_eq!(parse_pidfd_pid(FDINFO_REAL), Some(4242));
    }

    #[test]
    fn nspid_no_se_confunde_con_pid() {
        // Sin línea `Pid:` el `NSpid:` no debe servir de reemplazo.
        assert_eq!(parse_pidfd_pid("flags:\t02000000\nNSpid:\t4242\t7\n"), None);
        // Y con `NSpid:` antes de `Pid:` gana el valor de `Pid:`.
        assert_eq!(parse_pidfd_pid("NSpid:\t9\t1\nPid:\t55\n"), Some(55));
    }

    #[test]
    fn un_proceso_ya_salido_no_da_pid() {
        assert_eq!(parse_pidfd_pid("Pid:\t-1\nNSpid:\t-1\n"), None);
    }

    #[test]
    fn el_pid_cero_se_descarta() {
        assert_eq!(parse_pidfd_pid("Pid:\t0\n"), None);
    }

    #[test]
    fn un_fdinfo_sin_pid_o_basura_no_da_pid() {
        assert_eq!(parse_pidfd_pid(""), None);
        assert_eq!(parse_pidfd_pid("pos:\t0\nflags:\t02000000\n"), None);
        assert_eq!(parse_pidfd_pid("Pid:\n"), None);
        assert_eq!(parse_pidfd_pid("Pid:\tabc\n"), None);
        assert_eq!(parse_pidfd_pid("Pid:\t12x\n"), None);
        assert_eq!(parse_pidfd_pid("basura sin formato"), None);
        // Fuera de rango de u32 / i64: no debe desbordar ni entrar en pánico.
        assert_eq!(parse_pidfd_pid("Pid:\t99999999999999999999\n"), None);
    }

    #[test]
    fn el_pid_tolera_espacios_y_tabs_alrededor() {
        assert_eq!(parse_pidfd_pid("Pid:   77  \n"), Some(77));
        assert_eq!(parse_pidfd_pid("Pid:\t\t88\t\n"), Some(88));
    }

    #[test]
    fn el_mismo_pid_re_consultado_confirma_al_dueno() {
        assert!(sender_still_owner(1234, Some(1234)));
    }

    #[test]
    fn otro_pid_re_consultado_niega() {
        assert!(!sender_still_owner(1234, Some(4321)));
    }

    #[test]
    fn una_conexion_sin_dueno_niega() {
        // El llamante murió: su nombre único quedó sin dueño y no hay a quién confiar.
        assert!(!sender_still_owner(1234, None));
    }
    #[test]
    fn el_pidfd_que_sigue_fijando_el_mismo_pid_confirma() {
        assert!(pidfd_still_pins(1234, Some(1234)));
    }

    #[test]
    fn un_pidfd_cosechado_niega() {
        // El fdinfo pasó a `Pid: -1`: el proceso se cosechó, su número pudo reciclarse.
        assert!(!pidfd_still_pins(1234, None));
    }

    #[test]
    fn un_pidfd_que_fija_otro_pid_niega() {
        assert!(!pidfd_still_pins(1234, Some(4321)));
    }

    #[test]
    fn la_relectura_del_fdinfo_detecta_la_cosecha_y_confirma_al_vivo() {
        assert!(!pidfd_still_pins(
            1234,
            parse_pidfd_pid("Pid:\t-1\nNSpid:\t-1\n")
        ));
        assert!(pidfd_still_pins(1234, parse_pidfd_pid("Pid:\t1234\n")));
    }
}
