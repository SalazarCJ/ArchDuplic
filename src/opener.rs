//! Muestra un archivo o carpeta en el gestor de archivos del sistema.
//! Nunca ejecuta ni abre el archivo en sí: solo la carpeta que lo contiene.

use anyhow::{Result, bail};
use std::path::Path;

/// Abre el gestor de archivos en `path`. Si es un archivo, lo deja seleccionado
/// dentro de su carpeta cuando el sistema lo permite.
pub fn reveal(path: &Path) -> Result<()> {
    if !path.exists() {
        bail!("la ruta ya no existe: {}", path.display());
    }
    imp::reveal(path)
}

/// Abre una URL (el dashboard) en el navegador predeterminado.
pub fn open_url(url: &str) {
    imp::open_url(url)
}

#[cfg(target_os = "linux")]
mod imp {
    use anyhow::{Result, bail};
    use std::path::Path;
    use std::process::{Command, Stdio};

    /// Variables que el gestor de archivos necesita para abrir una ventana.
    /// El servicio suele arrancar antes que la sesión gráfica y no las hereda.
    const GRAPHICAL_VARS: &[&str] = &[
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_TYPE",
        "XDG_SESSION_DESKTOP",
        "DESKTOP_SESSION",
        "XDG_DATA_DIRS",
        "DBUS_SESSION_BUS_ADDRESS",
        "HYPRLAND_INSTANCE_SIGNATURE",
    ];

    pub fn reveal(path: &Path) -> Result<()> {
        // 1) Interfaz estándar org.freedesktop.FileManager1 (Dolphin, Nautilus,
        //    Nemo, Thunar…): selecciona el archivo dentro de su carpeta.
        if show_via_dbus(path) {
            return Ok(());
        }
        // 2) xdg-open sobre la carpeta, con el entorno gráfico actual de la sesión.
        let dir = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        let mut cmd = Command::new("xdg-open");
        cmd.arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in session_env() {
            cmd.env(k, v);
        }
        match cmd.status() {
            Ok(st) if st.success() => Ok(()),
            Ok(st) => bail!("xdg-open terminó con {st}"),
            Err(e) => bail!("no se pudo ejecutar xdg-open: {e}"),
        }
    }

    pub fn open_url(url: &str) {
        let mut cmd = Command::new("xdg-open");
        cmd.arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in session_env() {
            cmd.env(k, v);
        }
        let _ = cmd.spawn();
    }

    fn show_via_dbus(path: &Path) -> bool {
        let method = if path.is_dir() {
            "ShowFolders"
        } else {
            "ShowItems"
        };
        let mut cmd = Command::new("dbus-send");
        cmd.args([
            "--session",
            "--print-reply",
            "--reply-timeout=10000",
            "--dest=org.freedesktop.FileManager1",
            "/org/freedesktop/FileManager1",
        ])
        .arg(format!("org.freedesktop.FileManager1.{method}"))
        .arg(format!("array:string:{}", file_uri(path)))
        .arg("string:")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        for (k, v) in session_env() {
            if k == "DBUS_SESSION_BUS_ADDRESS" {
                cmd.env(k, v);
            }
        }
        matches!(cmd.status(), Ok(st) if st.success())
    }

    /// `file://` URI con todo codificado salvo los caracteres seguros, así la
    /// ruta no puede contener comas (separador de dbus-send) ni comillas.
    fn file_uri(path: &Path) -> String {
        use std::os::unix::ffi::OsStrExt;
        let mut s = String::from("file://");
        for &b in path.as_os_str().as_bytes() {
            if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
                s.push(b as char);
            } else {
                s.push_str(&format!("%{b:02X}"));
            }
        }
        s
    }

    /// Entorno gráfico actual del gestor de servicios de systemd del usuario
    /// (Hyprland/uwsm lo importa al arrancar la sesión). Si falla, usa el propio.
    fn session_env() -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        if let Ok(o) = Command::new("systemctl")
            .args(["--user", "show-environment"])
            .stderr(Stdio::null())
            .output()
        {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                // Los valores con caracteres especiales vienen como $'...': ninguna
                // de las variables que usamos los necesita, así que se omiten.
                if GRAPHICAL_VARS.contains(&k) && !v.starts_with("$'") {
                    out.push((k.to_string(), v.to_string()));
                }
            }
        }
        for &k in GRAPHICAL_VARS {
            if !out.iter().any(|(n, _)| n == k) {
                if let Ok(v) = std::env::var(k) {
                    out.push((k.to_string(), v));
                }
            }
        }
        out
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use anyhow::{Result, bail};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
    use windows_sys::Win32::UI::Shell::{
        ILCreateFromPathW, ILFree, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW,
        SHOpenFolderAndSelectItems, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn shell_open(target: &std::ffi::OsStr) -> bool {
        let verb = wide("open".as_ref());
        let t = wide(target);
        unsafe {
            CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            // NOASYNC: espera a que el navegador o el Explorador arranquen; sin
            // esto la petición se pierde si el proceso termina justo después.
            info.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
            info.hwnd = null_mut();
            info.lpVerb = verb.as_ptr();
            info.lpFile = t.as_ptr();
            info.nShow = SW_SHOWNORMAL;
            ShellExecuteExW(&mut info) != 0
        }
    }

    pub fn reveal(path: &Path) -> Result<()> {
        // Abre el Explorador en la carpeta con el archivo ya seleccionado.
        unsafe {
            CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
            let pidl = ILCreateFromPathW(wide(path.as_os_str()).as_ptr());
            if !pidl.is_null() {
                let hr = SHOpenFolderAndSelectItems(pidl, 0, null(), 0);
                ILFree(pidl);
                if hr >= 0 {
                    return Ok(());
                }
            }
        }
        // Alternativa: abrir la carpeta (nunca el archivo en sí).
        let dir = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        if shell_open(dir.as_os_str()) {
            Ok(())
        } else {
            bail!("Windows no pudo abrir el Explorador en {}", dir.display())
        }
    }

    pub fn open_url(url: &str) {
        shell_open(url.as_ref());
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use anyhow::{Result, bail};
    use std::path::Path;
    use std::process::Command;

    pub fn reveal(path: &Path) -> Result<()> {
        match Command::new("open").arg("-R").arg(path).status() {
            Ok(st) if st.success() => Ok(()),
            Ok(st) => bail!("open terminó con {st}"),
            Err(e) => bail!("no se pudo ejecutar open: {e}"),
        }
    }

    pub fn open_url(url: &str) {
        let _ = Command::new("open").arg(url).spawn();
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod imp {
    use anyhow::{Result, bail};
    use std::path::Path;

    pub fn reveal(_path: &Path) -> Result<()> {
        bail!("abrir el gestor de archivos no está soportado en este sistema")
    }

    pub fn open_url(_url: &str) {}
}
