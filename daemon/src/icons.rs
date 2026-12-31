//! Caché de los íconos de las apps del teléfono, en el disco del escritorio.
//!
//! Android no tiene un comando de shell que devuelva el PNG del ícono de una
//! app, así que el daemon no lo saca por `adb` a secas. Lo hace un extractor
//! que corre en el teléfono (`android/IconExtractor.java`, empujado y
//! ejecutado con `app_process`): renderiza el ícono real de cada app —los
//! adaptativos incluidos— a un PNG. Este módulo decide dónde se cachean esos
//! PNG en el escritorio y qué paquetes todavía no tienen el suyo; la parte que
//! habla con el aparato vive en [`crate::adb::extract_icons`].

use std::path::{Path, PathBuf};

/// Dónde se guardan los íconos ya extraídos de un dispositivo.
///
/// Bajo la caché XDG del usuario y separado por serial: dos teléfonos no
/// comparten íconos, y borrar la caché no se lleva nada que no se pueda volver
/// a sacar del teléfono.
pub fn cache_dir(serial: &str) -> PathBuf {
    let base = dirs::cache_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("vasak-connect")
        .join("icons")
        .join(safe_component(serial))
}

/// Nombre del archivo PNG de un paquete dentro de un [`cache_dir`].
pub fn file_name(package: &str) -> String {
    format!("{}.png", safe_component(package))
}

/// La ruta del ícono ya cacheado de un paquete, si el PNG existe en disco.
pub fn path_for(cache_dir: &Path, package: &str) -> Option<String> {
    let path = cache_dir.join(file_name(package));
    if path.is_file() {
        Some(path.to_string_lossy().into_owned())
    } else {
        None
    }
}

/// Los paquetes de `packages` que todavía no tienen su PNG en la caché.
pub fn missing(cache_dir: &Path, packages: &[String]) -> Vec<String> {
    packages
        .iter()
        .filter(|package| !cache_dir.join(file_name(package)).is_file())
        .cloned()
        .collect()
}

/// Rellena el ícono de cada app con la ruta de su PNG cacheado, si lo tiene.
///
/// Las apps sin PNG quedan con el ícono vacío: el menú las dibuja igual con el
/// ícono de tema o la inicial, así que un paquete sin caché no es un error.
pub fn fill(apps: &mut [vasak_connect_protocol::App], cache_dir: &Path) {
    for app in apps.iter_mut() {
        if let Some(path) = path_for(cache_dir, &app.package) {
            app.icon = path;
        }
    }
}

/// Dónde está el dex del extractor de íconos.
///
/// Instalado va en `/usr/share/vasak-connect`; en desarrollo (`cargo run`) se
/// toma del árbol de fuentes. Un override por entorno ayuda a correr el daemon
/// sin instalarlo y a las pruebas.
pub fn icon_extractor_dex() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("VASAK_CONNECT_ICON_DEX") {
        if !path.is_empty() {
            return Some(PathBuf::from(path));
        }
    }
    let installed = PathBuf::from("/usr/share/vasak-connect/icon-extractor.dex");
    if installed.is_file() {
        return Some(installed);
    }
    let in_tree = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("android/icon-extractor.dex");
    if in_tree.is_file() {
        return Some(in_tree);
    }
    None
}

/// Mueve a `into` todos los `.png` que haya bajo `from`, sin importar en qué
/// subcarpeta los dejó `adb pull`.
pub fn collect_pngs(from: &Path, into: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_pngs(&path, into)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("png") {
            if let Some(name) = path.file_name() {
                std::fs::rename(&path, into.join(name))?;
            }
        }
    }
    Ok(())
}

/// Deja un texto que el teléfono eligió (serial o nombre de paquete) apto para
/// ser **un** componente de ruta.
///
/// El serial y el paquete los elige el aparato, así que no se confía en ellos
/// para armar rutas: todo lo que no sea alfanumérico, `-`, `_` o `.` pasa a
/// `_`, y los componentes que recorren el árbol (`.`, `..`, vacío) quedan en
/// `_`. Sin esto, un «paquete» con `/` o `..` escribiría fuera de la caché.
fn safe_component(text: &str) -> String {
    let mapped: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if mapped.is_empty() || mapped == "." || mapped == ".." {
        "_".to_owned()
    } else {
        mapped
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// `XDG_CACHE_HOME` es global al proceso: las pruebas que la tocan se
    /// turnan para no pisarse entre hilos.
    pub(crate) static ENTORNO: Mutex<()> = Mutex::new(());

    fn componentes_peligrosos(nombre: &str) -> bool {
        nombre.contains('/') || nombre.contains('\\') || nombre == "." || nombre == ".."
    }

    #[test]
    fn la_cache_respeta_xdg_cache_home_y_separa_por_serial() {
        let _guarda = ENTORNO.lock().unwrap_or_else(|e| e.into_inner());
        let previo = std::env::var_os("XDG_CACHE_HOME");
        let base = tempfile::tempdir().unwrap();
        std::env::set_var("XDG_CACHE_HOME", base.path());

        let dir = cache_dir("ABC123");
        let otro = cache_dir("XYZ789");

        match previo {
            Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
            None => std::env::remove_var("XDG_CACHE_HOME"),
        }
        assert_eq!(dir, base.path().join("vasak-connect/icons/ABC123"));
        assert_ne!(dir, otro);
    }

    #[test]
    fn un_serial_con_recorrido_de_ruta_no_sale_de_la_cache() {
        let _guarda = ENTORNO.lock().unwrap_or_else(|e| e.into_inner());
        let previo = std::env::var_os("XDG_CACHE_HOME");
        let base = tempfile::tempdir().unwrap();
        std::env::set_var("XDG_CACHE_HOME", base.path());

        let dir = cache_dir("../../../etc");

        match previo {
            Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
            None => std::env::remove_var("XDG_CACHE_HOME"),
        }
        let raiz = base.path().join("vasak-connect/icons");
        assert_eq!(dir.parent(), Some(raiz.as_path()));
        assert!(!dir.components().any(|c| c.as_os_str() == ".."));
    }

    #[test]
    fn un_paquete_malicioso_no_escapa_del_directorio_de_la_cache() {
        for malo in [
            "../../etc/passwd",
            "..",
            ".",
            "",
            "/etc/shadow",
            "a/../../b",
            "..\\..\\x",
        ] {
            let nombre = file_name(malo);
            assert!(nombre.ends_with(".png"), "{malo:?} -> {nombre:?}");
            let sin_extension = nombre.trim_end_matches(".png");
            assert!(
                !componentes_peligrosos(sin_extension),
                "{malo:?} -> {nombre:?}"
            );
            assert!(!nombre.contains('/'), "{malo:?} -> {nombre:?}");
            assert_eq!(
                Path::new(&nombre).components().count(),
                1,
                "{malo:?} -> {nombre:?}"
            );
        }
    }

    #[test]
    fn un_nombre_de_paquete_normal_se_conserva() {
        assert_eq!(file_name("com.whatsapp"), "com.whatsapp.png");
        assert_eq!(
            file_name("org.mozilla.fenix_beta-1"),
            "org.mozilla.fenix_beta-1.png"
        );
    }

    #[test]
    fn el_saneado_reemplaza_los_caracteres_raros_y_nunca_devuelve_vacio() {
        assert_eq!(safe_component("a b/c"), "a_b_c");
        assert_eq!(safe_component(""), "_");
        assert_eq!(safe_component(".."), "_");
        assert_eq!(safe_component("."), "_");
    }

    #[test]
    fn path_for_devuelve_la_ruta_si_el_png_existe() {
        let dir = tempfile::tempdir().unwrap();
        let png = dir.path().join("com.ejemplo.app.png");
        std::fs::write(&png, b"png").unwrap();

        assert_eq!(
            path_for(dir.path(), "com.ejemplo.app"),
            Some(png.to_string_lossy().into_owned())
        );
    }

    #[test]
    fn path_for_devuelve_none_si_no_hay_png() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(path_for(dir.path(), "com.ejemplo.app"), None);
    }

    #[test]
    fn path_for_no_toma_un_directorio_por_un_icono() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("com.ejemplo.app.png")).unwrap();
        assert_eq!(path_for(dir.path(), "com.ejemplo.app"), None);
    }

    #[test]
    fn missing_devuelve_exactamente_los_paquetes_sin_png() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("com.a.png"), b"x").unwrap();
        std::fs::write(dir.path().join("com.c.png"), b"x").unwrap();
        let paquetes: Vec<String> = ["com.a", "com.b", "com.c", "com.d"]
            .iter()
            .map(|s| s.to_string())
            .collect();

        assert_eq!(missing(dir.path(), &paquetes), vec!["com.b", "com.d"]);
    }

    #[test]
    fn missing_con_todo_cacheado_o_sin_paquetes_devuelve_vacio() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("com.a.png"), b"x").unwrap();
        assert!(missing(dir.path(), &["com.a".to_owned()]).is_empty());
        assert!(missing(dir.path(), &[]).is_empty());
    }

    fn app(package: &str, icon: &str) -> vasak_connect_protocol::App {
        vasak_connect_protocol::App {
            package: package.to_owned(),
            label: package.to_owned(),
            system: false,
            icon: icon.to_owned(),
        }
    }

    #[test]
    fn fill_pone_la_ruta_solo_a_la_app_que_tiene_png() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("com.b.png"), b"x").unwrap();
        let mut apps = vec![app("com.a", ""), app("com.b", ""), app("com.c", "")];

        fill(&mut apps, dir.path());

        assert_eq!(apps[0].icon, "");
        assert_eq!(apps[1].icon, dir.path().join("com.b.png").to_string_lossy());
        assert_eq!(apps[2].icon, "");
    }

    #[test]
    fn fill_no_pisa_el_icono_que_ya_traia_una_app_sin_png() {
        let dir = tempfile::tempdir().unwrap();
        let mut apps = vec![app("com.a", "/otro/icono.png")];

        fill(&mut apps, dir.path());

        assert_eq!(apps[0].icon, "/otro/icono.png");
    }

    #[test]
    fn collect_pngs_aplana_los_png_de_las_subcarpetas_y_deja_lo_demas() {
        let from = tempfile::tempdir().unwrap();
        let into = tempfile::tempdir().unwrap();
        let icons = from.path().join("icons");
        let hondo = icons.join("mas/hondo");
        std::fs::create_dir_all(&hondo).unwrap();
        std::fs::write(icons.join("com.a.png"), b"a").unwrap();
        std::fs::write(icons.join("com.b.png"), b"b").unwrap();
        std::fs::write(icons.join("nota.txt"), b"n").unwrap();
        std::fs::write(hondo.join("com.c.png"), b"c").unwrap();

        collect_pngs(from.path(), into.path()).unwrap();

        for nombre in ["com.a.png", "com.b.png", "com.c.png"] {
            assert!(into.path().join(nombre).is_file(), "falta {nombre}");
        }
        assert_eq!(std::fs::read(into.path().join("com.c.png")).unwrap(), b"c");
        assert!(!into.path().join("nota.txt").exists());
        assert!(icons.join("nota.txt").is_file());
        assert!(!icons.join("com.a.png").exists());
        assert!(!icons.join("com.b.png").exists());
        assert!(!hondo.join("com.c.png").exists());
    }

    #[test]
    fn collect_pngs_con_una_carpeta_inexistente_devuelve_error() {
        let into = tempfile::tempdir().unwrap();
        assert!(collect_pngs(Path::new("/no/existe/vasak"), into.path()).is_err());
    }

    #[test]
    fn el_dex_del_extractor_prefiere_la_variable_de_entorno() {
        let _guarda = ENTORNO.lock().unwrap_or_else(|e| e.into_inner());
        let previo = std::env::var_os("VASAK_CONNECT_ICON_DEX");
        let dir = tempfile::tempdir().unwrap();
        let dex = dir.path().join("custom.dex");
        std::fs::write(&dex, b"dex").unwrap();
        std::env::set_var("VASAK_CONNECT_ICON_DEX", &dex);

        let resuelto = icon_extractor_dex();

        match previo {
            Some(v) => std::env::set_var("VASAK_CONNECT_ICON_DEX", v),
            None => std::env::remove_var("VASAK_CONNECT_ICON_DEX"),
        }
        assert_eq!(resuelto, Some(dex));
    }

    #[test]
    fn el_dex_del_extractor_con_la_variable_vacia_cae_al_del_arbol() {
        let _guarda = ENTORNO.lock().unwrap_or_else(|e| e.into_inner());
        let previo = std::env::var_os("VASAK_CONNECT_ICON_DEX");
        std::env::set_var("VASAK_CONNECT_ICON_DEX", "");

        let resuelto = icon_extractor_dex();

        match previo {
            Some(v) => std::env::set_var("VASAK_CONNECT_ICON_DEX", v),
            None => std::env::remove_var("VASAK_CONNECT_ICON_DEX"),
        }
        let resuelto = resuelto.expect("debe encontrar el dex del árbol o el instalado");
        assert!(resuelto.ends_with("icon-extractor.dex"));
        assert!(resuelto.is_file());
    }
}
