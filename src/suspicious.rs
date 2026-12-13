//! Motor heurístico de archivos sospechosos / maliciosos.
//!
//! No es un antivirus por firmas: suma pesos de señales que, combinadas, son
//! típicas de malware (ejecutables en carpetas temporales, binarios ocultos, SUID
//! fuera de su sitio, shells inversas, mineros, persistencia...) en Linux y en
//! Windows. Cada señal lleva una explicación en lenguaje claro que se muestra en
//! el reporte.

use crate::model::{Reason, Severity, SuspiciousFile, to_local};
use crate::platform::{self, under_any};
use std::collections::HashSet;
use std::fs::{File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Codifica un texto en tiempo de compilación y lo decodifica al usarlo.
/// Los patrones son las mismas cadenas que delatan al malware ("vssadmin delete
/// shadows", "stratum+tcp"…): guardadas en claro, un antivirus que inspecciona
/// este ejecutable lo confundiría con malware. Así no aparecen en el binario.
macro_rules! o {
    ($s:literal) => {{
        const E: [u8; $s.len()] = crate::suspicious::encode::<{ $s.len() }>($s);
        // black_box impide que el optimizador decodifique en tiempo de compilación.
        crate::suspicious::decode(std::hint::black_box(&E))
    }};
}

const fn key(i: usize) -> u8 {
    0xA7 ^ (i as u8).wrapping_mul(31)
}

pub(crate) const fn encode<const N: usize>(s: &str) -> [u8; N] {
    let b = s.as_bytes();
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = b[i] ^ key(i);
        i += 1;
    }
    out
}

pub(crate) fn decode(e: &[u8]) -> String {
    let bytes: Vec<u8> = e.iter().enumerate().map(|(i, b)| b ^ key(i)).collect();
    String::from_utf8(bytes).unwrap_or_default()
}

const SCRIPT_EXT: [&str; 8] = ["sh", "bash", "zsh", "py", "pl", "rb", "php", "desktop"];
/// Scripts que Windows ejecuta con doble clic.
const WIN_SCRIPT_EXT: [&str; 10] = [
    "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "ps1", "psm1",
];
/// Árboles de dependencias/cachés: miles de scripts de terceros que citan estos patrones
/// en documentación o instaladores; solo se inspeccionan si además son persistencia.
const DEPENDENCY_TREES: [&str; 12] = [
    "/node_modules/",
    "/site-packages/",
    "/.next/",
    "/.cache/",
    "/.oh-my-zsh/",
    "/.nvm/",
    "/.npm",
    "/.cargo/registry/",
    "/.rustup/",
    "/.claude/shell-snapshots/",
    "/npm-cache/",
    "/pip/cache/",
];
/// Carpetas ocultas estándar donde los programas legítimos instalan ejecutables.
const NORMAL_HIDDEN: [&str; 10] = [
    ".local",
    ".config",
    ".cargo",
    ".nvm",
    ".npm-global",
    ".bun",
    ".deno",
    ".rustup",
    ".pyenv",
    ".volta",
];
const WIN_EXT: [&str; 8] = ["exe", "scr", "bat", "cmd", "vbs", "ps1", "msi", "lnk"];
const DOC_EXT: [&str; 12] = [
    "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "mp3", "mp4", "txt", "zip",
];
/// Nombres de malware conocidos (codificados: ver `o!`).
fn known_bad_names() -> &'static [String] {
    static N: OnceLock<Vec<String>> = OnceLock::new();
    N.get_or_init(|| {
        vec![
            o!("xmrig"),
            o!("kinsing"),
            o!("kdevtmpfsi"),
            o!("dbused"),
            o!("kthreaddi"),
            o!("watchbog"),
            o!("sysupdate"),
            o!("networkservice"),
            o!("xmr-stak"),
            o!("minerd"),
            o!("cpuminer"),
            o!("tsunami"),
            o!("nheqminer"),
            o!("phoenixminer"),
        ]
    })
}

/// Patrón de contenido: texto en minúsculas que se busca, código, título,
/// explicación y peso.
struct Pattern {
    pat: String,
    code: &'static str,
    title: String,
    expl: String,
    weight: u32,
}

impl Pattern {
    fn new(pat: String, code: &'static str, title: String, expl: String, weight: u32) -> Pattern {
        Pattern {
            pat,
            code,
            title,
            expl,
            weight,
        }
    }
}

fn content_patterns() -> &'static [Pattern] {
    static P: OnceLock<Vec<Pattern>> = OnceLock::new();
    P.get_or_init(|| vec![
        Pattern::new(o!("/dev/tcp/"), "shell_inversa", o!("Posible shell inversa"),
            o!("El archivo usa /dev/tcp/, la forma de abrir una conexión de red directamente desde bash. Es la técnica más común de 'reverse shell': le da a un atacante remoto una terminal en tu equipo."), 55),
        Pattern::new(o!("bash -i >&"), "shell_inversa", o!("Posible shell inversa"),
            o!("Redirige una shell interactiva hacia un descriptor de red ('bash -i >&'), patrón clásico de reverse shell."), 55),
        Pattern::new(o!("nc -e "), "netcat_exec", o!("Netcat ejecutando una shell"),
            o!("'nc -e' conecta un programa (normalmente /bin/sh) a un socket de red, lo que da control remoto del equipo."), 50),
        Pattern::new(o!("ncat -e "), "netcat_exec", o!("Ncat ejecutando una shell"),
            o!("'ncat -e' expone un programa a través de la red; se usa para puertas traseras."), 50),
        Pattern::new(o!("socat exec:"), "socat_exec", o!("Socat ejecutando comandos"),
            o!("socat con EXEC: conecta la red a un proceso local; patrón típico de puertas traseras."), 45),
        Pattern::new(o!("base64 -d"), "ofuscacion", o!("Código ofuscado (base64)"),
            o!("Decodifica base64 en tiempo de ejecución. El malware lo usa para esconder su verdadero código de una inspección rápida."), 20),
        Pattern::new(o!("b64decode("), "ofuscacion", o!("Código ofuscado (base64)"),
            o!("Decodifica base64 dentro del programa; se usa para ocultar cargas maliciosas."), 20),
        Pattern::new(o!("eval(base64"), "ofuscacion", o!("eval de código ofuscado"),
            o!("Ejecuta con eval un bloque codificado en base64: el código real queda oculto. Muy característico de webshells y droppers."), 45),
        Pattern::new(o!("stratum+tcp://"), "minero", o!("Minero de criptomonedas"),
            o!("Contiene una dirección de pool de minería (stratum+tcp). Los mineros ocultos consumen tu CPU/GPU y electricidad para beneficio de un tercero."), 70),
        Pattern::new(o!("xmrig"), "minero", o!("Referencia a XMRig"),
            o!("XMRig es el minero de Monero más usado por el cryptojacking. Si no lo instalaste tú, es casi seguro malicioso."), 50),
        Pattern::new(o!("cryptonight"), "minero", o!("Algoritmo de minería"),
            o!("Menciona CryptoNight, algoritmo de minería de Monero usado por mineros ocultos."), 35),
        Pattern::new(o!("unset histfile"), "anti_forense", o!("Borra el historial de comandos"),
            o!("Desactiva el historial de la shell para que no quede registro de lo que se ejecutó; técnica anti-forense."), 35),
        Pattern::new(o!("histfile=/dev/null"), "anti_forense", o!("Historial enviado a /dev/null"),
            o!("Envía el historial de la shell a /dev/null para ocultar los comandos ejecutados."), 35),
        Pattern::new(o!("/etc/ld.so.preload"), "ld_preload", o!("Manipula /etc/ld.so.preload"),
            o!("Escribir en /etc/ld.so.preload fuerza a cargar una biblioteca en TODOS los procesos; es la técnica de los rootkits de usuario."), 55),
        Pattern::new(o!("chattr +i"), "inmutable", o!("Hace archivos inmutables"),
            o!("chattr +i impide borrar o modificar un archivo incluso como root; el malware lo usa para que no lo puedan eliminar."), 25),
        Pattern::new(o!("--no-preserve-root"), "destructivo", o!("Borrado de todo el sistema"),
            o!("rm con --no-preserve-root puede borrar el sistema completo."), 60),
        Pattern::new(o!("crontab -l"), "persistencia", o!("Modifica tareas programadas"),
            o!("Lee y reescribe el crontab: forma habitual de que un malware se vuelva a ejecutar periódicamente."), 15),
        // --- Windows ---
        Pattern::new(o!("-encodedcommand"), "powershell_codificado", o!("PowerShell con comando codificado"),
            o!("Lanza PowerShell con el código en base64 (-EncodedCommand) para que no se pueda leer a simple vista. Es la forma más común de esconder lo que hace un script malicioso en Windows."), 40),
        Pattern::new(o!("powershell -enc "), "powershell_codificado", o!("PowerShell con comando codificado"),
            o!("Lanza PowerShell con el código en base64 (-enc) para que no se pueda leer a simple vista. Es la forma más común de esconder lo que hace un script malicioso en Windows."), 40),
        Pattern::new(o!("powershell.exe -enc "), "powershell_codificado", o!("PowerShell con comando codificado"),
            o!("Lanza PowerShell con el código en base64 (-enc) para que no se pueda leer a simple vista. Es la forma más común de esconder lo que hace un script malicioso en Windows."), 40),
        Pattern::new(o!("frombase64string("), "ofuscacion", o!("Código ofuscado (base64)"),
            o!("Decodifica base64 en tiempo de ejecución ([Convert]::FromBase64String). El malware lo usa para esconder su verdadero código."), 20),
        Pattern::new(o!("downloadstring("), "descarga_ejecuta", o!("Descarga código de internet para ejecutarlo"),
            o!("Usa DownloadString para traer texto de un servidor remoto, casi siempre para ejecutarlo a continuación con Invoke-Expression. Si ese servidor es de un atacante, ejecutará lo que él quiera."), 35),
        Pattern::new(o!("| iex"), "descarga_ejecuta", o!("Ejecuta texto como código (iex)"),
            o!("Pasa texto directamente a Invoke-Expression (iex), que lo ejecuta como código. Combinado con una descarga es el equivalente en Windows de 'curl | sh'."), 30),
        Pattern::new(o!("certutil -urlcache"), "lolbin_descarga", o!("certutil usado para descargar archivos"),
            o!("certutil es una herramienta de certificados de Windows; usarla con -urlcache para descargar archivos es un truco clásico del malware para evitar al antivirus."), 40),
        Pattern::new(o!("bitsadmin /transfer"), "lolbin_descarga", o!("bitsadmin usado para descargar archivos"),
            o!("bitsadmin /transfer descarga archivos en segundo plano con un servicio de Windows; el malware lo usa para traer su carga sin levantar sospechas."), 35),
        Pattern::new(o!("mshta http"), "lolbin", o!("mshta ejecutando código de internet"),
            o!("mshta ejecuta aplicaciones HTML (.hta) con todos los permisos de tu usuario; abrir una dirección de internet con él es una técnica de infección muy conocida."), 45),
        Pattern::new(o!("/i:http"), "lolbin", o!("regsvr32 cargando código de internet"),
            o!("Patrón 'Squiblydoo': regsvr32 carga un script remoto y lo ejecuta saltándose las restricciones de Windows."), 45),
        Pattern::new(o!("-windowstyle hidden"), "ventana_oculta", o!("Ejecuta PowerShell en una ventana oculta"),
            o!("Abre PowerShell sin ventana visible para que no notes que se está ejecutando algo."), 20),
        Pattern::new(o!("vssadmin delete shadows"), "ransomware", o!("Borra las copias de seguridad de Windows"),
            o!("Elimina las instantáneas de volumen (copias de seguridad automáticas de Windows). Es lo primero que hace un ransomware antes de cifrar tus archivos, para que no puedas recuperarlos."), 60),
        Pattern::new(o!("shadowcopy delete"), "ransomware", o!("Borra las copias de seguridad de Windows"),
            o!("Elimina las instantáneas de volumen con WMIC. Es un paso típico del ransomware para impedir la recuperación de los archivos."), 60),
        Pattern::new(o!("recoveryenabled no"), "ransomware", o!("Desactiva la recuperación de Windows"),
            o!("Usa bcdedit para desactivar el entorno de recuperación de Windows; el ransomware lo hace para que no puedas restaurar el sistema."), 50),
        Pattern::new(o!("set-mppreference -disable"), "desactiva_defensa", o!("Desactiva Microsoft Defender"),
            o!("Apaga protecciones de Microsoft Defender. Un programa legítimo casi nunca necesita desactivar tu antivirus."), 50),
        Pattern::new(o!("add-mppreference -exclusionpath"), "desactiva_defensa", o!("Excluye carpetas del antivirus"),
            o!("Añade una carpeta a las exclusiones de Microsoft Defender para que no la analice: el malware lo usa para esconderse."), 40),
        Pattern::new(o!("\\currentversion\\run"), "persistencia", o!("Se añade al arranque de Windows"),
            o!("Escribe en la clave del registro ...\\CurrentVersion\\Run, que hace que un programa se ejecute en cada inicio de sesión. Es la forma de persistencia más común en Windows."), 20),
        Pattern::new(o!("schtasks /create"), "persistencia", o!("Crea una tarea programada"),
            o!("Crea una tarea programada de Windows: forma habitual de que un malware se vuelva a ejecutar periódicamente o al iniciar el equipo."), 15),
    ])
}

pub struct Context {
    /// Carpetas temporales que puede escribir cualquiera.
    temp_dirs: Vec<PathBuf>,
    /// Donde viven los binarios privilegiados legítimos (SUID).
    system_bin_dirs: Vec<PathBuf>,
    /// Archivos del sistema que no deberían ser escribibles por todos.
    system_dirs: Vec<PathBuf>,
    /// Directorios gestionados por paquetes cuyo contenido no se inspecciona por
    /// texto (miles de scripts legítimos que generarían ruido).
    no_content_scan: Vec<PathBuf>,
    /// Carpetas y archivos que hacen que algo se ejecute solo al arrancar.
    persistence_dirs: Vec<PathBuf>,
    persistence_files: Vec<PathBuf>,
    download_dirs: Vec<PathBuf>,
    /// Archivos de /usr/bin y /usr/sbin que pertenecen a algún paquete (pacman).
    pub owned: Option<HashSet<PathBuf>>,
    /// Hashes SHA-256 de malware conocido.
    pub bad_hashes: HashSet<String>,
}

impl Context {
    pub fn new(malware_hashes_file: Option<&Path>) -> Context {
        let bad_hashes = malware_hashes_file
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| {
                t.lines()
                    .map(|l| l.split_whitespace().next().unwrap_or("").to_lowercase())
                    .filter(|l| l.len() == 64)
                    .collect()
            })
            .unwrap_or_default();
        let home = dirs::home_dir().unwrap_or_default();
        let paths = |v: &[&str]| v.iter().map(PathBuf::from).collect::<Vec<_>>();
        #[cfg(not(windows))]
        let ctx = Context {
            temp_dirs: paths(&["/tmp", "/var/tmp", "/dev/shm"]),
            system_bin_dirs: paths(&["/usr/bin", "/usr/sbin", "/usr/lib"]),
            system_dirs: paths(&["/etc", "/usr", "/boot", "/bin", "/sbin", "/lib"]),
            no_content_scan: paths(&["/usr/share", "/usr/lib", "/usr/include", "/usr/src", "/opt"]),
            persistence_dirs: {
                let mut v = paths(&[
                    "/etc/systemd/system",
                    "/etc/cron.d",
                    "/etc/cron.hourly",
                    "/etc/cron.daily",
                    "/var/spool/cron",
                    "/etc/profile.d",
                    "/etc/xdg/autostart",
                ]);
                v.push(home.join(".config/autostart"));
                v.push(home.join(".config/systemd/user"));
                v
            },
            persistence_files: {
                let mut v = paths(&["/etc/ld.so.preload"]);
                v.extend(
                    [
                        ".bashrc",
                        ".zshrc",
                        ".profile",
                        ".bash_profile",
                        ".zprofile",
                        ".xprofile",
                    ]
                    .iter()
                    .map(|f| home.join(f)),
                );
                v
            },
            download_dirs: ["Downloads", "Descargas", "Desktop", "Escritorio"]
                .iter()
                .map(|d| home.join(d))
                .collect(),
            owned: crate::pacman::owned_binaries(),
            bad_hashes,
        };
        #[cfg(windows)]
        let ctx = {
            let d = platform::win_dirs();
            let _ = (&paths, &home);
            let mut no_content_scan = vec![d.windows.clone()];
            no_content_scan.extend(d.program_files.iter().cloned());
            Context {
                temp_dirs: vec![d.temp.clone(), d.windows.join("Temp")],
                system_bin_dirs: Vec::new(),
                system_dirs: Vec::new(),
                no_content_scan,
                persistence_dirs: vec![
                    d.appdata
                        .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                    d.program_data
                        .join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
                    d.windows.join(r"System32\Tasks"),
                    d.windows.join("Tasks"),
                ],
                persistence_files: dirs::document_dir()
                    .map(|docs| {
                        ["WindowsPowerShell", "PowerShell"]
                            .iter()
                            .flat_map(|ps| {
                                let dir = docs.join(ps);
                                ["profile.ps1", "Microsoft.PowerShell_profile.ps1"]
                                    .map(|f| dir.join(f))
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                download_dirs: [dirs::download_dir(), dirs::desktop_dir()]
                    .into_iter()
                    .flatten()
                    .collect(),
                owned: None,
                bad_hashes,
            }
        };
        ctx
    }

    fn persistence_location(&self, p: &Path) -> bool {
        under_any(p, &self.persistence_dirs)
            || self.persistence_files.iter().any(|f| {
                if cfg!(windows) {
                    platform::under(p, f)
                } else {
                    p == f
                }
            })
    }

    fn is_download_dir(&self, p: &Path) -> bool {
        under_any(p, &self.download_dirs)
    }

    #[cfg(not(windows))]
    fn is_windows_runtime(&self, p: &Path) -> bool {
        let s = p.to_string_lossy();
        s.contains("/.wine")
            || s.contains("steamapps")
            || s.contains("/Steam/")
            || s.contains("compatdata")
            || s.contains("lutris")
            || s.contains("/Games/")
            || s.contains("/.cache/")
            || s.contains("/proton")
    }
}

#[derive(PartialEq)]
enum Kind {
    Elf,
    WinExe,
    Script,
    Other,
}

fn ext_lower(p: &Path) -> String {
    p.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn read_head(path: &Path, n: usize) -> Option<Vec<u8>> {
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; n];
    let mut total = 0;
    while total < n {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(k) => total += k,
            Err(_) => return None,
        }
    }
    buf.truncate(total);
    Some(buf)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Analiza un archivo regular. Devuelve `Some` solo si alcanza `min_score`.
pub fn analyze(
    path: &Path,
    meta: &Metadata,
    ctx: &Context,
    min_score: u32,
) -> Option<SuspiciousFile> {
    let mut reasons: Vec<Reason> = Vec::new();
    macro_rules! add {
        ($code:expr, $title:expr, $expl:expr, $w:expr) => {
            push(&mut reasons, $code, $title, $expl, $w)
        };
    }

    if platform::self_exe().is_some_and(|e| platform::under(path, e)) {
        return None;
    }
    let perms = platform::perms(path, meta);
    let exec = perms.exec;
    let size = meta.len();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let name_l = name.to_lowercase();
    let stem_l = path
        .file_stem()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let ext = ext_lower(path);
    let in_temp = under_any(path, &ctx.temp_dirs);
    let persistence = ctx.persistence_location(path);
    let in_download = ctx.is_download_dir(path);
    let hidden = (name.starts_with('.') && name.len() > 1) || perms.hidden_attr;

    // --- Señales por permisos (no requieren leer el archivo) ---
    if perms.setuid || perms.setgid {
        let what = if perms.setuid { "SUID" } else { "SGID" };
        if !under_any(path, &ctx.system_bin_dirs) {
            add!(
                "suid_fuera_de_sistema",
                &format!("Binario {what} fuera de rutas del sistema"),
                format!(
                    "Tiene el bit {what}: se ejecuta con los privilegios de su dueño (uid {}) sin importar quién lo lance. Fuera de /usr/bin, /usr/sbin o /usr/lib no hay motivo legítimo habitual; es una puerta trasera clásica para escalar a root.",
                    perms.uid
                ),
                55
            );
        } else if let Some(owned) = &ctx.owned {
            if !owned.contains(path) && !path.starts_with("/usr/lib") {
                add!(
                    "suid_sin_paquete",
                    &format!("Binario {what} que no pertenece a ningún paquete"),
                    format!(
                        "Es {what} y está en una ruta del sistema, pero ningún paquete de pacman lo instaló. Un binario privilegiado 'huérfano' puede haber sido plantado manualmente."
                    ),
                    45
                );
            }
        }
    }
    if perms.world_writable && under_any(path, &ctx.system_dirs) {
        add!("escribible_por_todos", "Archivo del sistema escribible por cualquiera",
            "Cualquier usuario o proceso puede modificar este archivo del sistema. Un atacante sin privilegios podría alterarlo para ejecutar código como root o cambiar la configuración.".into(), 35);
    }

    // --- Señales por nombre ---
    if name.contains('\u{202E}') {
        add!("rtl_override", "Nombre con carácter de inversión (RTLO)",
            "El nombre contiene U+202E, que invierte visualmente el texto para que 'gpj.sh' parezca 'hs.jpg'. Solo se usa para engañar sobre el tipo real del archivo.".into(), 60);
    }
    if !name.is_empty()
        && name.trim_matches(|c| c == '.' || c == ' ').is_empty()
        && name != "."
        && name != ".."
    {
        add!(
            "nombre_camuflado",
            "Nombre formado solo por puntos o espacios",
            format!(
                "El nombre '{name}' está pensado para pasar desapercibido en un listado (parece '.' o '..'). El malware lo usa para esconder archivos."
            ),
            40
        );
    }
    if (exec || in_temp)
        && known_bad_names()
            .iter()
            .any(|b| name_l == *b || (cfg!(windows) && stem_l == *b))
    {
        add!(
            "nombre_malware_conocido",
            "Nombre de malware conocido",
            format!(
                "'{name}' coincide con el nombre de un malware/minero conocido ({}).",
                o!("familias Kinsing, XMRig, WatchBog...")
            ),
            60
        );
    }
    let parts: Vec<&str> = name_l.split('.').collect();
    if parts.len() >= 3 {
        let inner = parts[parts.len() - 2];
        let outer = parts[parts.len() - 1];
        if DOC_EXT.contains(&inner)
            && (WIN_EXT.contains(&outer)
                || (exec && ["sh", "py", "desktop", "run", "bin", "appimage"].contains(&outer)))
        {
            add!(
                "doble_extension",
                "Doble extensión engañosa",
                format!(
                    "Se llama '{name}': aparenta ser un .{inner} pero en realidad es un .{outer} ejecutable. Es el truco más usado en adjuntos maliciosos."
                ),
                40
            );
        }
    }

    // --- ¿Vale la pena leer el contenido? Solo candidatos, no millones de archivos ---
    let script_ext = SCRIPT_EXT.contains(&ext.as_str())
        || (cfg!(windows) && WIN_SCRIPT_EXT.contains(&ext.as_str()));
    let win_ext = WIN_EXT.contains(&ext.as_str());
    let interesting = exec
        || in_temp
        || persistence
        || in_download
        || script_ext
        || win_ext
        || !reasons.is_empty();
    if !interesting || size == 0 {
        return finish(path, meta, reasons, min_score);
    }

    let head = read_head(path, 4096).unwrap_or_default();
    let kind = if head.starts_with(b"\x7fELF") {
        Kind::Elf
    } else if head.starts_with(b"MZ") {
        Kind::WinExe
    } else if head.starts_with(b"#!") || script_ext {
        Kind::Script
    } else {
        Kind::Other
    };
    // Binario nativo del sistema en el que corremos: ELF en Linux, .exe en Windows.
    let native_bin = if cfg!(windows) {
        kind == Kind::WinExe
    } else {
        kind == Kind::Elf
    };
    let executable_content = native_bin || (kind == Kind::Script && exec);

    if in_temp && executable_content {
        // En Windows los instaladores se descomprimen en %TEMP% constantemente: la
        // señal sola no basta para reportar, solo suma a otras.
        let w = if !native_bin {
            25
        } else if cfg!(windows) {
            20
        } else {
            40
        };
        add!(
            "ejecutable_en_temporal",
            "Ejecutable en un directorio temporal",
            format!(
                "Es un {} ejecutable dentro de un directorio temporal. Los directorios temporales los puede escribir cualquiera y se vacían al reiniciar: el malware los usa para descargarse y ejecutarse sin dejar rastro permanente.",
                if !native_bin {
                    "script"
                } else if cfg!(windows) {
                    "programa (.exe)"
                } else {
                    "binario ELF"
                }
            ),
            w
        );
    }
    if hidden && native_bin && !platform::is_system(path) {
        add!(
            "binario_oculto",
            "Binario ejecutable oculto",
            if cfg!(windows) {
                "Es un programa (.exe) marcado como oculto o con nombre que empieza por '.'. Los programas legítimos casi nunca se esconden así; es una forma típica de camuflar malware.".to_string()
            } else {
                "Es un programa compilado (ELF) con nombre oculto (empieza por '.'). Los programas legítimos casi nunca se esconden así; es una forma típica de camuflar malware.".to_string()
            },
            35
        );
    }
    if cfg!(windows) && persistence && script_ext {
        add!("script_en_inicio", "Script que se ejecuta al iniciar Windows",
            "Es un script en una carpeta de inicio automático o de tareas programadas: se ejecuta solo cada vez que inicias sesión. Los programas legítimos suelen poner ahí un acceso directo (.lnk), no un script.".into(), 25);
    }
    if in_download && executable_content {
        add!("ejecutable_descargado", "Ejecutable descargado de internet",
            "Está en Descargas/Escritorio y es ejecutable. Comprueba que lo descargaste tú de una fuente confiable antes de ejecutarlo.".into(), 15);
    }
    #[cfg(not(windows))]
    if (kind == Kind::WinExe || win_ext) && !ctx.is_windows_runtime(path) {
        add!("ejecutable_windows", "Ejecutable de Windows en Linux",
            "Es un programa de Windows. No funciona en Linux sin Wine, así que si no usas Wine probablemente sobra; además los adjuntos .exe/.scr/.vbs son vector frecuente de malware.".into(), 20);
    }
    let _ = win_ext;
    if native_bin && contains(&head, b"UPX!") {
        add!("empaquetado_upx", "Binario comprimido con UPX",
            "Está empaquetado con UPX, lo que oculta su código real a la inspección. Algunos programas legítimos lo usan, pero es muy habitual en malware y mineros para Linux.".into(), 25);
    }
    if kind == Kind::Elf && (path.starts_with("/usr/bin") || path.starts_with("/usr/sbin")) {
        if let Some(owned) = &ctx.owned {
            if !owned.contains(path) {
                add!("binario_sin_paquete", "Binario del sistema sin paquete",
                    "Está en /usr/bin o /usr/sbin pero ningún paquete de pacman lo instaló. Puede ser algo compilado a mano (normalmente va en /usr/local/bin) o un binario plantado que suplanta a uno del sistema.".into(), 30);
            }
        }
    }

    // --- Inspección del contenido (scripts pequeños, persistencia, ELF en zonas de riesgo) ---
    let risky_zone = in_temp
        || in_download
        || persistence
        || hidden
        || path.starts_with("/usr/local")
        || !reasons.is_empty();
    let path_s = platform::norm(path);
    // En Windows hay decenas de miles de .js de navegadores y aplicaciones: solo
    // se leen si están en una zona de riesgo.
    let js_noise = cfg!(windows) && (ext == "js" || ext == "jse") && !risky_zone;
    let scan_text = (kind == Kind::Script || persistence)
        && size <= 1024 * 1024
        && !under_any(path, &ctx.no_content_scan)
        && !js_noise
        && (persistence || !DEPENDENCY_TREES.iter().any(|d| path_s.contains(d)));
    let scan_bin = native_bin && risky_zone && size <= 20 * 1024 * 1024;
    if scan_text || scan_bin {
        if let Ok(bytes) = std::fs::read(path) {
            let bytes = to_text_bytes(bytes);
            let lower = bytes.to_ascii_lowercase();
            for Pattern {
                pat,
                code,
                title,
                expl,
                weight: w,
            } in content_patterns()
            {
                // En un .exe solo cuentan los patrones fuertes: muchos programas
                // legítimos mencionan la clave Run o schtasks.
                if cfg!(windows) && kind == Kind::WinExe && *w < 35 {
                    continue;
                }
                if contains(&lower, pat.as_bytes()) {
                    add!(code, title, (*expl).to_string(), *w);
                }
            }
            let original = String::from_utf8_lossy(&bytes);
            let text = String::from_utf8_lossy(&lower);
            let pipe_line = text.lines().any(|l| {
                (l.contains("curl ") || l.contains("wget "))
                    && ["| sh", "| bash", "|sh", "|bash", "| sudo sh", "| sudo bash"]
                        .iter()
                        .any(|p| l.contains(p))
            });
            if pipe_line {
                add!("curl_pipe_shell", "Descarga código de internet y lo ejecuta",
                    "Combina curl/wget con una tubería a sh/bash: ejecuta lo que devuelva un servidor remoto sin revisarlo. Si ese servidor está comprometido, ejecutará lo que el atacante quiera.".into(), 30);
            }
            if persistence {
                for line in original.lines() {
                    let lower_line = line.trim().to_lowercase();
                    let l = lower_line.as_str();
                    let is_exec = l.starts_with("exec")
                        || l.starts_with("execstart")
                        || l.contains("@reboot")
                        || (l.contains('*') && path.to_string_lossy().contains("cron"));
                    let hidden_component = l.split(['/', ' ', '=', '"', '\'']).any(|c| {
                        c.len() > 1
                            && c.starts_with('.')
                            && c != ".."
                            && !NORMAL_HIDDEN.contains(&c)
                    });
                    let win_temp = cfg!(windows)
                        && [
                            "\\temp\\",
                            "%temp%",
                            "$env:temp",
                            "\\appdata\\local\\temp",
                            "\\users\\public\\",
                        ]
                        .iter()
                        .any(|t| l.contains(t));
                    if (is_exec
                        && (l.contains("/tmp/")
                            || l.contains("/dev/shm")
                            || l.contains("/var/tmp")
                            || hidden_component))
                        || win_temp
                    {
                        add!(
                            "persistencia_sospechosa",
                            "Arranque automático de algo oculto o temporal",
                            format!(
                                "Este archivo hace que se ejecute algo automáticamente al iniciar sesión/sistema, y apunta a una ruta temporal u oculta: «{}». Los programas legítimos no se instalan ahí; es el mecanismo de persistencia típico del malware.",
                                line.trim()
                            ),
                            45
                        );
                        break;
                    }
                }
                if path == Path::new("/etc/ld.so.preload") && !text.trim().is_empty() {
                    add!("ld_preload_activo", "/etc/ld.so.preload en uso",
                        "Este archivo obliga a cargar una biblioteca en todos los programas del sistema. Casi nunca se usa legítimamente; es la base de los rootkits en espacio de usuario (ocultan procesos y archivos).".into(), 60);
                }
            }
        }
    }

    if !ctx.bad_hashes.is_empty()
        && (executable_content || kind == Kind::WinExe)
        && size <= 200 * 1024 * 1024
    {
        if let Some(h) = crate::hashing::sha256_file(path) {
            if ctx.bad_hashes.contains(&h) {
                add!(
                    "hash_malware",
                    "Coincide con malware conocido",
                    format!("Su SHA-256 ({h}) aparece en tu lista de hashes de malware conocido."),
                    100
                );
            }
        }
    }

    finish(path, meta, reasons, min_score)
}

/// Los .lnk y las tareas programadas de Windows guardan el texto en UTF-16:
/// se pasa a bytes de un solo carácter para buscar los patrones.
fn to_text_bytes(bytes: Vec<u8>) -> Vec<u8> {
    let zeros = bytes.iter().take(4096).filter(|b| **b == 0).count();
    let utf16 =
        bytes.starts_with(&[0xFF, 0xFE]) || (cfg!(windows) && zeros * 4 > bytes.len().min(4096));
    if utf16 {
        bytes.into_iter().filter(|b| *b != 0).collect()
    } else {
        bytes
    }
}

fn push(reasons: &mut Vec<Reason>, code: &str, title: &str, explanation: String, weight: u32) {
    if !reasons.iter().any(|r| r.code == code) {
        reasons.push(Reason {
            code: code.into(),
            title: title.into(),
            explanation,
            weight,
        });
    }
}

fn finish(
    path: &Path,
    meta: &Metadata,
    reasons: Vec<Reason>,
    min_score: u32,
) -> Option<SuspiciousFile> {
    let score: u32 = reasons.iter().map(|r| r.weight).sum::<u32>().min(100);
    if reasons.is_empty() || score < min_score {
        return None;
    }
    let severity = Severity::from_score(score);
    #[cfg(windows)]
    let recommendation = match severity {
        Severity::Alta => {
            "Riesgo alto: no lo ejecutes. Abre el Administrador de tareas y comprueba si hay un proceso con ese nombre; analízalo con Microsoft Defender (clic derecho → Examinar con Microsoft Defender) o sube su hash a VirusTotal, y elimínalo o ponlo en cuarentena. Si estaba en una carpeta de Inicio o en una tarea programada, revisa también el Programador de tareas."
        }
        Severity::Media => {
            "Revísalo: si no reconoces el archivo ni recuerdas haberlo instalado, consulta su origen y elimínalo. Si es tuyo y lo conoces, puedes ignorarlo desde el dashboard."
        }
        Severity::Baja => {
            "Probablemente inofensivo, pero poco habitual. Confirma que sabes de dónde viene."
        }
    };
    #[cfg(not(windows))]
    let recommendation = match severity {
        Severity::Alta => {
            "Riesgo alto: no lo ejecutes. Revisa qué proceso lo creó (ls -la, stat, journalctl), comprueba si hay un proceso activo usándolo (lsof / ps) y elimínalo o ponlo en cuarentena. Considera escanearlo con ClamAV o subir su hash a VirusTotal."
        }
        Severity::Media => {
            "Revísalo: si no reconoces el archivo ni recuerdas haberlo instalado, consulta su origen y elimínalo. Si es tuyo y lo conoces, puedes ignorarlo desde el dashboard."
        }
        Severity::Baja => {
            "Probablemente inofensivo, pero poco habitual. Confirma que sabes de dónde viene."
        }
    };
    let mut reasons = reasons;
    reasons.sort_by(|a, b| b.weight.cmp(&a.weight));
    Some(SuspiciousFile {
        path: path.to_path_buf(),
        score,
        severity,
        size: meta.len(),
        modified: meta.modified().ok().map(to_local),
        reasons,
        recommendation: recommendation.into(),
    })
}
