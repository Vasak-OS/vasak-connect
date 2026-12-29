//! Which phones this person has accepted before.
//!
//! Deliberately thin. adb already has a trust mechanism — an RSA key pair, and
//! the "Allow USB debugging?" prompt on the phone — and it is the one that
//! actually decides whether a connection works. Inventing a second one here
//! would create two answers to the same question that drift apart, and the one
//! stored in this file would be the one that cannot enforce anything.
//!
//! So this records only what adb does *not*: a name the person recognises, when
//! the device was first seen, and whether they want it treated as familiar
//! (connect quietly) or as new (announce it).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// Si un par pareado puede controlar la entrada del escritorio (KVM), decidido
/// **por par** y además del permiso global `input` de vasak-permissions (el
/// interruptor maestro). Tri-estado, por defecto apagado:
///
/// - `Unset`: nunca se resolvió para este par. El primer `Input` dispara el flujo
///   de autorización (consulta del permiso global) y lo deja en `Granted` o
///   `Revoked`.
/// - `Granted`: habilitado explícitamente (o al conceder el global en el primer
///   contacto).
/// - `Revoked`: revocado explícitamente. **Pega**: su próximo `Input` ve `Revoked`
///   y el gate bloquea sin volver a preguntar; sólo `enable_input` lo reactiva.
///
/// Se guarda en el registro de pareo, indexado por el `device_id` derivado del
/// certificado del par (la identidad ya confiable), **nunca** por el `device_id`
/// que elige el teléfono ni en el archivo de permisos.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerInputAccess {
    /// Sin resolver: equivale a apagado hasta el primer `Input`.
    #[default]
    Unset,
    /// Habilitado para este par.
    Granted,
    /// Revocado para este par; no se vuelve a preguntar hasta reactivarlo.
    Revoked,
}

impl PeerInputAccess {
    /// El nombre estable del estado para la interfaz de D-Bus: `"unset"`,
    /// `"granted"` o `"revoked"`. Es lo que lee la UI por-dispositivo. Se expone
    /// como un mapeo puro acá —no incrustado en el método de D-Bus— para que se
    /// pueda probar sin bus.
    pub fn as_str(&self) -> &'static str {
        match self {
            PeerInputAccess::Unset => "unset",
            PeerInputAccess::Granted => "granted",
            PeerInputAccess::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnownDevice {
    pub model: String,
    /// A name the user chose; falls back to the model when empty.
    #[serde(default)]
    pub alias: String,
    /// ISO-8601, first time it was seen.
    #[serde(default)]
    pub first_seen: String,
    /// Last address it answered on. This is what makes reconnecting possible on
    /// networks where mDNS does not reach — a segmented office wifi, for
    /// instance — where discovery is impossible but a direct connection is not.
    #[serde(default)]
    pub last_address: String,
    /// Packages the person pinned to the menu.
    #[serde(default)]
    pub favourites: Vec<String>,
    /// La huella del certificado TLS fijada al parear este aparato por el canal
    /// de red (módulo `channel`). Vacía en las entradas de adb, que parean por
    /// otro mecanismo: es lo único que decide si un par de red es de confianza, y
    /// se guarda sólo la huella pública, nunca un secreto del par.
    #[serde(default)]
    pub fingerprint: String,
    /// Acceso a la entrada (KVM) por par, tri-estado. Sólo tiene sentido en los
    /// pares de red (`peers`); las entradas de adb lo arrastran en `Unset` sin
    /// efecto. `#[serde(default)]`: los registros viejos sin el campo cargan como
    /// `Unset` (apagado), que es la migración deseada.
    #[serde(default)]
    pub input_access: PeerInputAccess,
}

impl KnownDevice {
    /// The name the person recognises, which is the alias they chose if there
    /// is one and the model otherwise.
    ///
    /// This is the rule the `alias` field's own comment describes, and it used
    /// to be written out by hand at each of the two places that need it: the
    /// settings screen and the model a device announces itself with when adb
    /// reports none. Two copies of one fallback is two chances to fix it in one
    /// of them, and the copy nobody was looking at is the one that ships.
    pub fn display_name(&self) -> &str {
        if self.alias.is_empty() {
            &self.model
        } else {
            &self.alias
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Registry {
    #[serde(default)]
    devices: BTreeMap<String, KnownDevice>,
    /// Los pares de red pareados por el canal, por `device_id` (derivado del
    /// certificado), separados de `devices` —que es de adb y va por serial— para
    /// que las dos identidades no se mezclen: un teléfono por USB y el mismo por
    /// la red tienen identificadores distintos, y la pantalla de ajustes de adb
    /// no debe listar los pares de red ni al revés.
    #[serde(default)]
    peers: BTreeMap<String, KnownDevice>,
}

impl Registry {
    /// `~/.config/vasak/connect.json`, next to the rest of the session's
    /// configuration.
    pub fn path() -> Option<PathBuf> {
        // Through `dirs` rather than reading the environment here: any value
        // was accepted, including the empty string and any relative path, which
        // the spec says to ignore. This file is written, so a relative base put
        // the registry under the process's working directory — which for a
        // daemon is not anyone's home — and the paired devices would look like
        // they had never been paired. `dirs` applies the rule as one rule and
        // not two: an empty string is not an absolute path either. It only
        // checks `HOME` for emptiness, so the filter closes that other half.
        Self::path_under(dirs::config_dir())
    }

    /// The same decision without reading the environment, so it can be tested:
    /// the environment is process-wide and tests run in parallel.
    fn path_under(base: Option<PathBuf>) -> Option<PathBuf> {
        let base = base.filter(|base| base.is_absolute())?;
        Some(base.join("vasak").join("connect.json"))
    }

    pub fn load() -> Self {
        let Some(path) = Self::path() else {
            warn!("sin HOME ni XDG_CONFIG_HOME: los dispositivos conocidos no se van a recordar");
            return Self::default();
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|err| {
                // A corrupt file must not stop the service: the worst case is
                // that every phone looks new again, which is recoverable.
                warn!(%err, ?path, "no se pudo leer la lista de dispositivos, se arranca vacía");
                Self::default()
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                warn!(%err, ?path, "no se pudo abrir la lista de dispositivos");
                Self::default()
            }
        }
    }

    /// Persiste el registro, devolviendo el error si no se pudo.
    ///
    /// Es fallable a propósito: un cambio de confianza (desparear un par) que no
    /// llega al disco pero se reporta como hecho deja volver el pin viejo al
    /// reiniciar, y con él un certificado revocado como de confianza. Quien hace
    /// un cambio así tiene que poder enterarse de que no se guardó. Los cambios
    /// que no son de confianza usan [`Registry::save_or_log`], que sólo registra.
    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = Self::path() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "sin HOME ni XDG_CONFIG_HOME: no hay dónde guardar",
            ));
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(self)?;

        // Written through a temporary file: a crash midway through would
        // otherwise leave a truncated file, and the next start would decide
        // that no phone had ever been trusted.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text)?;
        if let Err(err) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        debug!(?path, "lista de dispositivos guardada");
        Ok(())
    }

    /// Persiste el registro sin fallar: si no se pudo, lo registra y sigue. Para
    /// los cambios que no son de confianza (un alias, un dispositivo adb visto por
    /// primera vez), donde perder la escritura es recuperable y no un agujero.
    pub fn save_or_log(&self) {
        if let Err(err) = self.save() {
            warn!(%err, "no se pudo guardar la lista de dispositivos");
        }
    }

    pub fn is_known(&self, serial: &str) -> bool {
        self.devices.contains_key(serial)
    }

    pub fn get(&self, serial: &str) -> Option<&KnownDevice> {
        self.devices.get(serial)
    }

    pub fn all(&self) -> impl Iterator<Item = (&String, &KnownDevice)> {
        self.devices.iter()
    }

    /// Records a device, or refreshes what is known about one.
    pub fn remember(&mut self, serial: &str, model: &str, address: &str, now: &str) {
        let entry = self
            .devices
            .entry(serial.to_string())
            .or_insert_with(|| KnownDevice {
                first_seen: now.to_string(),
                ..Default::default()
            });
        if !model.is_empty() {
            entry.model = model.to_string();
        }
        if !address.is_empty() {
            entry.last_address = address.to_string();
        }
    }

    pub fn forget(&mut self, serial: &str) -> bool {
        self.devices.remove(serial).is_some()
    }

    pub fn set_alias(&mut self, serial: &str, alias: &str) -> bool {
        match self.devices.get_mut(serial) {
            Some(device) => {
                device.alias = alias.to_string();
                true
            }
            None => false,
        }
    }

    // ── Pares de red (canal) ─────────────────────────────────────────────────
    //
    // Keyed by `device_id`, no por serial: estos aparatos nunca anuncian un
    // serial de adb, y su confianza la decide la huella del certificado, no el
    // mecanismo de adb.

    /// Fija (o refresca) un par como pareado, guardando la huella de su
    /// certificado. Un par con huella es un par de confianza; olvidarlo la borra.
    pub fn pin_peer(&mut self, device_id: &str, name: &str, fingerprint: &str, now: &str) {
        let entry = self
            .peers
            .entry(device_id.to_string())
            .or_insert_with(|| KnownDevice {
                first_seen: now.to_string(),
                ..Default::default()
            });
        if !name.is_empty() {
            entry.model = name.to_string();
        }
        entry.fingerprint = fingerprint.to_string();
    }

    /// La huella fijada de un par, si está pareado.
    pub fn peer_fingerprint(&self, device_id: &str) -> Option<&str> {
        self.peers
            .get(device_id)
            .map(|peer| peer.fingerprint.as_str())
            .filter(|fingerprint| !fingerprint.is_empty())
    }

    /// Olvida un par pareado **conservando su entrada**: borra sólo la huella, no
    /// la entrada entera. Así `input_access` sobrevive al desapareo —en particular
    /// un par `Revoked`— y re-parearlo con [`pin_peer`] (que conserva el
    /// `input_access` de una entrada existente) lo deja otra vez `Revoked` en lugar
    /// de `Unset`. Si en cambio se borrara la entrada, un ciclo
    /// desaparear→re-parear reseteaba la revocación a `Unset` y el siguiente evento
    /// la re-concedía sin pasar por el toggle `enable_input` —reabriendo por esta
    /// vía el KVM que la persona había apagado—. Con la huella
    /// vacía la entrada deja de contar como pareada ([`paired_peer`] y
    /// [`paired_peers`] filtran por huella no vacía), que es lo que «olvidar»
    /// significa de cara al resto. Devuelve si había un par pareado (con huella) que
    /// olvidar.
    pub fn unpin_peer(&mut self, device_id: &str) -> bool {
        match self.peers.get_mut(device_id) {
            Some(peer) if !peer.fingerprint.is_empty() => {
                peer.fingerprint.clear();
                true
            }
            _ => false,
        }
    }

    /// Repone una entrada de par **tal cual estaba**, para deshacer un cambio que
    /// no se pudo guardar (ver `unpair_peer_core`). A diferencia de [`pin_peer`],
    /// que arma una entrada nueva con los campos por omisión y sólo fija modelo y
    /// huella, acá se restaura todo: `input_access`, `first_seen`, alias y
    /// favoritos. Reponer con `pin_peer` perdía el toggle de entrada por par (un
    /// par `Revoked` volvía a `Unset`) y la fecha de primer visto.
    pub fn restore_peer(&mut self, device_id: &str, peer: KnownDevice) {
        self.peers.insert(device_id.to_string(), peer);
    }

    /// Todos los pares de red pareados, para la pantalla de ajustes.
    pub fn paired_peers(&self) -> impl Iterator<Item = (&String, &KnownDevice)> {
        self.peers
            .iter()
            .filter(|(_, peer)| !peer.fingerprint.is_empty())
    }

    /// La entrada de un par de red pareado, para poder restaurarla si un cambio no
    /// se pudo guardar.
    pub fn paired_peer(&self, device_id: &str) -> Option<&KnownDevice> {
        self.peers
            .get(device_id)
            .filter(|peer| !peer.fingerprint.is_empty())
    }

    /// El estado de acceso a la entrada (KVM) por par. `Unset` (apagado) para un
    /// par sin entrada, sin el campo —el default de la migración— o **sin pareo**:
    /// filtra por huella no vacía igual que [`set_peer_input_access`], así que una
    /// entrada que quedó sólo para conservar su estado a través de un re-pareo (huella
    /// vacía, ver [`unpin_peer`]) se lee como `Unset`. Esto mantiene el contrato de
    /// sólo-lectura del getter de D-Bus —«sin pareo → unset»— sin perder el estado:
    /// el valor guardado vuelve a leerse en cuanto el par se re-parea (huella de
    /// nuevo no vacía). El gate de entrada no se apoya en esto para bloquear a un par
    /// desapareado: lo hace por su `session.paired`, que `unpin_peer` deja en `false`
    /// bajo el mismo candado.
    pub fn peer_input_access(&self, device_id: &str) -> PeerInputAccess {
        self.peers
            .get(device_id)
            .filter(|peer| !peer.fingerprint.is_empty())
            .map(|peer| peer.input_access)
            .unwrap_or_default()
    }

    /// Fija el estado de acceso a la entrada por par. Sólo actúa sobre un par
    /// **pareado** (con huella fijada): el acceso por par no tiene sentido para uno
    /// que no es de confianza, y nunca se crea una entrada nueva desde acá. Devuelve
    /// si había un par pareado que configurar.
    pub fn set_peer_input_access(&mut self, device_id: &str, access: PeerInputAccess) -> bool {
        match self.peers.get_mut(device_id) {
            Some(peer) if !peer.fingerprint.is_empty() => {
                peer.input_access = access;
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembering_twice_keeps_the_first_sighting() {
        let mut registry = Registry::default();
        registry.remember("ZY22HB6KPB", "motorola edge 40", "", "2026-08-13T10:00:00Z");
        registry.remember("ZY22HB6KPB", "motorola edge 40", "", "2026-09-01T10:00:00Z");
        assert_eq!(
            registry.get("ZY22HB6KPB").unwrap().first_seen,
            "2026-08-13T10:00:00Z"
        );
    }

    #[test]
    fn an_empty_model_does_not_erase_a_known_one() {
        // A device seen over TCP may report no model; that is not a reason to
        // forget the name shown in the settings screen.
        let mut registry = Registry::default();
        registry.remember("ZY22HB6KPB", "motorola edge 40", "", "2026-08-13T10:00:00Z");
        registry.remember(
            "ZY22HB6KPB",
            "",
            "172.19.30.45:5555",
            "2026-08-13T11:00:00Z",
        );
        let device = registry.get("ZY22HB6KPB").unwrap();
        assert_eq!(device.model, "motorola edge 40");
        assert_eq!(device.last_address, "172.19.30.45:5555");
    }

    #[test]
    fn forgetting_reports_whether_there_was_anything_to_forget() {
        let mut registry = Registry::default();
        registry.remember("A", "x", "", "now");
        assert!(registry.forget("A"));
        assert!(!registry.forget("A"));
    }

    #[test]
    fn el_alias_manda_y_sin_alias_manda_el_modelo() {
        // La regla que dice el comentario del campo, probada en el único lugar
        // donde ahora está escrita. Antes vivía en dos handlers distintos.
        let con_alias = KnownDevice {
            model: "motorola edge 40".to_string(),
            alias: "el teléfono del trabajo".to_string(),
            ..Default::default()
        };
        assert_eq!(con_alias.display_name(), "el teléfono del trabajo");

        let sin_alias = KnownDevice {
            model: "motorola edge 40".to_string(),
            ..Default::default()
        };
        assert_eq!(sin_alias.display_name(), "motorola edge 40");

        // Un alias vacío es lo que deja `set_alias` con una cadena vacía, y
        // tiene que caer al modelo igual que si nunca se hubiera puesto.
        let alias_vacio = KnownDevice {
            model: "motorola edge 40".to_string(),
            alias: String::new(),
            ..Default::default()
        };
        assert_eq!(alias_vacio.display_name(), "motorola edge 40");
    }

    #[test]
    fn the_registry_hangs_off_the_config_directory() {
        assert_eq!(
            Registry::path_under(Some(PathBuf::from("/home/pato/.config"))),
            Some(PathBuf::from("/home/pato/.config/vasak/connect.json"))
        );
    }

    #[test]
    fn a_relative_base_yields_no_path() {
        // This file is written, so a relative base put the registry under the
        // process's working directory — which for a daemon is not anyone's home
        // — and the paired devices looked like they had never been paired.
        //
        // Empty, bare name, `./` and `../`: the bare name is the one that slips
        // through when only the empty case is remembered.
        for relative in ["", "config", "./config", "../config"] {
            assert_eq!(
                Registry::path_under(Some(PathBuf::from(relative))),
                None,
                "a base of {relative:?} must not yield a path"
            );
        }
        assert_eq!(Registry::path_under(None), None);
    }

    #[test]
    fn un_par_fijado_se_lee_y_se_lista() {
        let mut registry = Registry::default();
        registry.pin_peer("dev1", "Pixel 8", "AA:BB", "t1");
        assert_eq!(registry.peer_fingerprint("dev1"), Some("AA:BB"));
        assert_eq!(registry.peer_fingerprint("otro"), None);
        let listed: Vec<_> = registry.paired_peers().collect();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, "dev1");
        assert_eq!(listed[0].1.model, "Pixel 8");
        assert_eq!(listed[0].1.first_seen, "t1");
    }

    #[test]
    fn volver_a_fijar_refresca_la_huella_y_conserva_la_primera_vez() {
        let mut registry = Registry::default();
        registry.pin_peer("dev1", "Pixel 8", "AA:BB", "t1");
        registry.pin_peer("dev1", "", "CC:DD", "t2");
        assert_eq!(registry.peer_fingerprint("dev1"), Some("CC:DD"));
        let (_, peer) = registry.paired_peers().next().unwrap();
        assert_eq!(peer.model, "Pixel 8");
        assert_eq!(peer.first_seen, "t1");
    }

    #[test]
    fn olvidar_un_par_borra_su_huella() {
        let mut registry = Registry::default();
        registry.pin_peer("dev1", "Pixel 8", "AA:BB", "t1");
        assert!(registry.unpin_peer("dev1"));
        assert!(!registry.unpin_peer("dev1"));
        assert_eq!(registry.peer_fingerprint("dev1"), None);
        assert_eq!(registry.paired_peers().count(), 0);
    }

    #[test]
    fn una_huella_vacia_no_cuenta_como_pareado() {
        let mut registry = Registry::default();
        registry.pin_peer("dev1", "Pixel 8", "", "t1");
        assert_eq!(registry.peer_fingerprint("dev1"), None);
        assert_eq!(registry.paired_peers().count(), 0);
    }

    #[test]
    fn los_pares_de_red_no_se_mezclan_con_los_de_adb() {
        let mut registry = Registry::default();
        registry.remember("SERIAL1", "motorola edge 40", "", "t1");
        registry.pin_peer("dev1", "Pixel 8", "AA:BB", "t2");
        assert!(!registry.is_known("dev1"));
        assert_eq!(registry.peer_fingerprint("SERIAL1"), None);
        assert_eq!(registry.all().count(), 1);
        assert_eq!(registry.paired_peers().count(), 1);
        assert!(!registry.forget("dev1"));
        assert!(registry.is_known("SERIAL1"));
    }

    #[test]
    fn el_acceso_por_par_hace_ida_y_vuelta_y_el_default_es_apagado() {
        let mut registry = Registry::default();
        registry.pin_peer("dev1", "Pixel 8", "AA:BB", "t1");
        assert_eq!(registry.peer_input_access("dev1"), PeerInputAccess::Unset);
        assert!(registry.set_peer_input_access("dev1", PeerInputAccess::Granted));
        assert_eq!(registry.peer_input_access("dev1"), PeerInputAccess::Granted);
        assert!(registry.set_peer_input_access("dev1", PeerInputAccess::Revoked));
        assert_eq!(registry.peer_input_access("dev1"), PeerInputAccess::Revoked);
    }

    #[test]
    fn el_nombre_del_estado_por_par_es_el_que_lee_la_ui() {
        assert_eq!(PeerInputAccess::Unset.as_str(), "unset");
        assert_eq!(PeerInputAccess::Granted.as_str(), "granted");
        assert_eq!(PeerInputAccess::Revoked.as_str(), "revoked");
    }

    #[test]
    fn el_getter_de_un_par_desconocido_da_apagado_sin_error_y_refleja_lo_fijado() {
        let mut registry = Registry::default();
        let desconocido = registry.peer_input_access("nadie");
        assert_eq!(desconocido, PeerInputAccess::Unset);
        assert_eq!(desconocido.as_str(), "unset");
        registry.pin_peer("dev1", "Pixel 8", "AA:BB", "t1");
        registry.set_peer_input_access("dev1", PeerInputAccess::Granted);
        assert_eq!(registry.peer_input_access("dev1").as_str(), "granted");
        registry.set_peer_input_access("dev1", PeerInputAccess::Revoked);
        assert_eq!(registry.peer_input_access("dev1").as_str(), "revoked");
    }

    #[test]
    fn el_acceso_por_par_solo_actua_sobre_un_par_pareado() {
        let mut registry = Registry::default();
        // Desconocido: no crea entrada.
        assert!(!registry.set_peer_input_access("fantasma", PeerInputAccess::Granted));
        assert_eq!(
            registry.peer_input_access("fantasma"),
            PeerInputAccess::Unset
        );
        assert_eq!(registry.paired_peers().count(), 0);
        // Huella vacía (no pareado): tampoco.
        registry.pin_peer("sin-huella", "X", "", "t1");
        assert!(!registry.set_peer_input_access("sin-huella", PeerInputAccess::Granted));
        assert_eq!(
            registry.peer_input_access("sin-huella"),
            PeerInputAccess::Unset
        );
    }

    #[test]
    fn revocar_un_par_no_toca_el_estado_de_otro() {
        let mut registry = Registry::default();
        registry.pin_peer("a", "A", "AA:AA", "t1");
        registry.pin_peer("b", "B", "BB:BB", "t1");
        registry.set_peer_input_access("a", PeerInputAccess::Granted);
        registry.set_peer_input_access("b", PeerInputAccess::Granted);

        registry.set_peer_input_access("a", PeerInputAccess::Revoked);
        assert_eq!(registry.peer_input_access("a"), PeerInputAccess::Revoked);
        assert_eq!(registry.peer_input_access("b"), PeerInputAccess::Granted);

        // Y al revés: habilitar uno no habilita al otro.
        registry.pin_peer("c", "C", "CC:CC", "t1");
        registry.set_peer_input_access("c", PeerInputAccess::Granted);
        assert_eq!(registry.peer_input_access("a"), PeerInputAccess::Revoked);
        assert_eq!(registry.peer_input_access("b"), PeerInputAccess::Granted);
    }

    #[test]
    fn el_acceso_por_par_sobrevive_la_serializacion() {
        let mut registry = Registry::default();
        registry.pin_peer("a", "A", "AA:AA", "t1");
        registry.pin_peer("b", "B", "BB:BB", "t1");
        registry.set_peer_input_access("a", PeerInputAccess::Revoked);
        registry.set_peer_input_access("b", PeerInputAccess::Granted);

        let text = serde_json::to_string(&registry).unwrap();
        let back: Registry = serde_json::from_str(&text).unwrap();
        assert_eq!(back.peer_input_access("a"), PeerInputAccess::Revoked);
        assert_eq!(back.peer_input_access("b"), PeerInputAccess::Granted);
    }

    #[test]
    fn un_registro_viejo_sin_input_access_carga_como_apagado() {
        // Migración: un connect.json escrito antes del campo no lo trae.
        let viejo = r#"{"peers":{"dev1":{"model":"Pixel 8","fingerprint":"AA:BB"}}}"#;
        let registry: Registry = serde_json::from_str(viejo).unwrap();
        assert_eq!(registry.peer_fingerprint("dev1"), Some("AA:BB"));
        assert_eq!(registry.peer_input_access("dev1"), PeerInputAccess::Unset);

        let device: KnownDevice =
            serde_json::from_str(r#"{"model":"x"}"#).expect("KnownDevice sin el campo");
        assert_eq!(device.input_access, PeerInputAccess::Unset);
    }

    #[test]
    fn restaurar_un_par_repone_la_entrada_completa() {
        let mut registry = Registry::default();
        registry.pin_peer("dev1", "Teléfono", "AA:BB", "t1");
        registry.set_peer_input_access("dev1", PeerInputAccess::Revoked);
        let previous = registry.paired_peer("dev1").cloned().unwrap();

        assert!(registry.unpin_peer("dev1"));
        assert!(registry.paired_peer("dev1").is_none());
        registry.restore_peer("dev1", previous);

        let peer = registry.paired_peer("dev1").unwrap();
        assert_eq!(peer.input_access, PeerInputAccess::Revoked);
        assert_eq!(peer.first_seen, "t1");
        assert_eq!(peer.fingerprint, "AA:BB");
    }

    #[test]
    fn la_revocacion_por_par_sobrevive_a_desparear_y_reparear() {
        let mut registry = Registry::default();
        registry.pin_peer("par-1", "laptop", "AA:BB", "t1");
        assert!(registry.set_peer_input_access("par-1", PeerInputAccess::Revoked));

        // Desparear y volver a parear no debe resetear la revocación a `Unset`:
        // si lo hiciera, el próximo evento `Input` volvería a conceder sin pasar
        // por `enable_input`.
        assert!(registry.unpin_peer("par-1"));
        assert!(registry.paired_peer("par-1").is_none());
        registry.pin_peer("par-1", "laptop", "CC:DD", "t2");

        assert_eq!(
            registry.peer_input_access("par-1"),
            PeerInputAccess::Revoked
        );
    }

    #[test]
    fn un_par_desapareado_se_lee_sin_pareo_y_el_estado_guardado_reaparece_al_reparear() {
        let mut registry = Registry::default();
        registry.pin_peer("par-1", "laptop", "AA:BB", "t1");
        assert!(registry.set_peer_input_access("par-1", PeerInputAccess::Granted));
        assert_eq!(
            registry.peer_input_access("par-1"),
            PeerInputAccess::Granted
        );

        // Contrato del getter: sin pareo -> `Unset`, aunque la entrada (con su
        // `input_access`) siga guardada.
        assert!(registry.unpin_peer("par-1"));
        assert_eq!(registry.peer_input_access("par-1"), PeerInputAccess::Unset);

        // Al re-parear (huella otra vez no vacía) el estado guardado vuelve a leerse.
        registry.pin_peer("par-1", "laptop", "CC:DD", "t2");
        assert_eq!(
            registry.peer_input_access("par-1"),
            PeerInputAccess::Granted
        );
    }
}
