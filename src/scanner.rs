//! Escaneo completo del sistema:
//! 1. Recorre el árbol (sin seguir enlaces) y registra archivos y carpetas.
//! 2. Duplicados: agrupa por tamaño → hash parcial → hash BLAKE3 completo.
//! 3. Carpetas duplicadas: hash Merkle de cada carpeta a partir del hash de su contenido.
//! 4. Sospechosos (heurística en paralelo), poco usados y espacio recuperable.

use crate::config::Config;
use crate::hashing::{HashCache, partial_hash};
use crate::model::*;
use crate::platform;
use crate::suspicious::{self, Context};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct FileRec {
    path: PathBuf,
    size: u64,
    mtime: i64,
    atime: i64,
    dev: u64,
    ino: u64,
    dir: u32,
    hash: Option<[u8; 32]>,
}

struct DirRec {
    path: PathBuf,
    parent: Option<u32>,
    files: Vec<u32>,
    subdirs: Vec<u32>,
}

/// Índice tamaño → archivos, que el demonio usa para detectar duplicados nuevos en vivo.
pub type SizeIndex = HashMap<u64, Vec<PathBuf>>;

pub struct ScanOutput {
    pub report: Report,
    pub size_index: SizeIndex,
}

struct Location {
    name: &'static str,
    path: PathBuf,
    explanation: &'static str,
    suggestion: &'static str,
    size: u64,
    files: u64,
}

#[cfg(windows)]
fn locations(home: &Path) -> Vec<Location> {
    let l = |name, path: PathBuf, explanation, suggestion| Location {
        name,
        path,
        explanation,
        suggestion,
        size: 0,
        files: 0,
    };
    let d = platform::win_dirs();
    let mut v = vec![
        l(
            "Archivos temporales de tu usuario (%TEMP%)",
            d.temp.clone(),
            "Los programas e instaladores dejan aquí archivos temporales que a menudo no borran al terminar. Lo que no esté en uso se puede eliminar sin riesgo.",
            "Configuración → Sistema → Almacenamiento → Archivos temporales (o Win+R, escribe %temp% y borra lo que no esté en uso)",
        ),
        l(
            "Archivos temporales de Windows",
            d.windows.join("Temp"),
            "Temporales de servicios del sistema e instalaciones. Se regeneran si hacen falta.",
            "Ejecuta 'cleanmgr' (Liberador de espacio en disco) como administrador",
        ),
        l(
            "Descargas de Windows Update",
            d.windows.join(r"SoftwareDistribution\Download"),
            "Paquetes de actualizaciones que ya se instalaron. Windows los vuelve a descargar si los necesita.",
            "Configuración → Sistema → Almacenamiento → Archivos temporales → 'Limpieza de Windows Update'",
        ),
        l(
            "Volcados de memoria",
            d.windows.join("Minidump"),
            "Copias de la memoria de cuando Windows se cerró con pantalla azul. Solo sirven para diagnosticar esos fallos.",
            "cleanmgr como administrador → 'Archivos de volcado de memoria de errores del sistema'",
        ),
        l(
            "Volcados de programas que fallaron",
            d.local_appdata.join("CrashDumps"),
            "Copias de la memoria de programas que se cerraron inesperadamente. Solo sirven para depurar esos fallos.",
            "Puedes borrar el contenido de la carpeta",
        ),
        l(
            "Caché de npm",
            d.local_appdata.join("npm-cache"),
            "Paquetes de npm descargados. Se vuelven a descargar si hacen falta.",
            "npm cache clean --force",
        ),
        l(
            "Caché de pip",
            d.local_appdata.join(r"pip\Cache"),
            "Paquetes de Python descargados por pip.",
            "pip cache purge",
        ),
        l(
            "Caché de Cargo (Rust)",
            home.join(r".cargo\registry"),
            "Código fuente descargado de crates. Cargo lo vuelve a descargar cuando lo necesita.",
            "cargo install cargo-cache && cargo cache --autoclean",
        ),
        l(
            "Caché de Go",
            home.join(r"go\pkg\mod\cache"),
            "Módulos de Go descargados.",
            "go clean -modcache",
        ),
    ];
    for drive in platform::fixed_drives() {
        v.push(l(
            "Papelera de reciclaje",
            drive.join("$Recycle.Bin"),
            "Archivos que ya enviaste a la papelera: siguen ocupando espacio hasta que la vacías.",
            "Clic derecho en la Papelera de reciclaje → Vaciar papelera de reciclaje",
        ));
    }
    v
}

#[cfg(not(windows))]
fn locations(home: &Path) -> Vec<Location> {
    let l = |name, path: PathBuf, explanation, suggestion| Location {
        name,
        path,
        explanation,
        suggestion,
        size: 0,
        files: 0,
    };
    vec![
        l(
            "Caché de paquetes de pacman",
            "/var/cache/pacman/pkg".into(),
            "pacman guarda aquí una copia de cada versión de paquete que has instalado. Solo sirven para hacer 'downgrade'; las versiones antiguas no son necesarias para que el sistema funcione.",
            "sudo paccache -rk1   (conserva solo la última versión; paquete pacman-contrib)",
        ),
        l(
            "Caché de usuario (~/.cache)",
            home.join(".cache"),
            "Las aplicaciones guardan aquí datos temporales (miniaturas, cachés de navegador, compilaciones de AUR...). Se regeneran solos si se borran.",
            "Revisa las subcarpetas más grandes con: du -sh ~/.cache/* | sort -h",
        ),
        l(
            "Papelera",
            home.join(".local/share/Trash"),
            "Archivos que ya enviaste a la papelera: siguen ocupando espacio hasta que la vacías.",
            "Vacía la papelera desde tu gestor de archivos o con: gio trash --empty",
        ),
        l(
            "Registros del sistema (journal)",
            "/var/log/journal".into(),
            "Historial de logs de systemd. Los registros antiguos rara vez se consultan.",
            "sudo journalctl --vacuum-size=200M",
        ),
        l(
            "Volcados de memoria (core dumps)",
            "/var/lib/systemd/coredump".into(),
            "Copias de la memoria de programas que se cerraron inesperadamente. Solo sirven para depurar esos fallos.",
            "sudo rm /var/lib/systemd/coredump/*   (o coredumpctl para revisarlos antes)",
        ),
        l(
            "Caché de Cargo (Rust)",
            home.join(".cargo/registry"),
            "Código fuente descargado de crates. Cargo lo vuelve a descargar cuando lo necesita.",
            "cargo install cargo-cache && cargo cache --autoclean",
        ),
        l(
            "Caché de npm",
            home.join(".npm"),
            "Paquetes de npm descargados. Se vuelven a descargar si hacen falta.",
            "npm cache clean --force",
        ),
        l(
            "Caché de pip",
            home.join(".cache/pip"),
            "Paquetes de Python descargados por pip.",
            "pip cache purge",
        ),
        l(
            "Caché de Go",
            home.join("go/pkg/mod/cache"),
            "Módulos de Go descargados.",
            "go clean -modcache",
        ),
    ]
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

use platform::is_system;

fn dev_hint(paths: &[PathBuf]) -> Option<&'static str> {
    let s: Vec<String> = paths.iter().map(|p| platform::norm(p)).collect();
    let all = |needle: &str| s.iter().all(|p| p.contains(needle));
    let any = |needle: &str| s.iter().any(|p| p.contains(needle));
    if any("/node_modules/") {
        Some(
            "Están dentro de node_modules: cada proyecto de Node descarga su propia copia de las dependencias. Se pueden regenerar con 'npm install'; borrar node_modules de proyectos que ya no usas libera espacio sin riesgo.",
        )
    } else if any("/target/") && any("/.rustup/") == false && all("/target/") {
        Some(
            "Son artefactos de compilación de proyectos Rust (carpeta target/). 'cargo clean' en proyectos inactivos los elimina; se regeneran al compilar.",
        )
    } else if any("/.venv/") || any("/site-packages/") {
        Some(
            "Son dependencias de entornos virtuales de Python: cada entorno guarda su propia copia.",
        )
    } else if any("/.git/") {
        Some(
            "Son objetos internos de repositorios git (clones del mismo proyecto). No los borres a mano: elimina el clon que sobre completo.",
        )
    } else if any("/steamapps/") || any("/Steam/") {
        Some(
            "Son archivos de juegos/Proton de Steam; Steam los gestiona y puede volver a descargarlos.",
        )
    } else {
        None
    }
}

fn choose_keep(paths: &[PathBuf]) -> PathBuf {
    let penalty = |p: &Path| {
        let s = platform::norm(p);
        let mut v = s.len() as i64;
        for bad in [
            "/Downloads/",
            "/Descargas/",
            "/.cache/",
            "/Trash/",
            "/tmp/",
            "/Temp/",
            "/$Recycle.Bin/",
            "copy",
            "copia",
            "(1)",
            "(2)",
            ".bak",
        ] {
            if s.contains(bad) {
                v += 1000;
            }
        }
        v
    };
    paths
        .iter()
        .min_by_key(|p| penalty(p))
        .cloned()
        .unwrap_or_default()
}

pub fn run_scan(
    cfg: &Config,
    ignored: &HashSet<PathBuf>,
    emit: &(dyn Fn(LiveEvent) + Sync),
) -> ScanOutput {
    let started = Instant::now();
    let home = dirs::home_dir().unwrap_or_default();
    let mut stats = Stats {
        running_as_root: platform::is_privileged(),
        platform: platform::OS.into(),
        ..Default::default()
    };
    let mut locs = locations(&home);
    let mut temp_backup = (0u64, 0u64);
    let now = now_secs();

    // ---------- 1. Recorrido ----------
    let mut files: Vec<FileRec> = Vec::new();
    let mut dirs: Vec<DirRec> = Vec::new();
    let mut last_emit = Instant::now();
    for root in &cfg.roots {
        let mut stack: Vec<u32> = Vec::new();
        let walker = walkdir::WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !cfg.is_excluded(e.path()));
        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    stats.unreadable += 1;
                    continue;
                }
            };
            let depth = entry.depth();
            stack.truncate(depth);
            let parent = if depth > 0 {
                stack.get(depth - 1).copied()
            } else {
                None
            };
            let ft = entry.file_type();
            if ft.is_dir() {
                let idx = dirs.len() as u32;
                dirs.push(DirRec {
                    path: entry.path().to_path_buf(),
                    parent,
                    files: vec![],
                    subdirs: vec![],
                });
                if let Some(p) = parent {
                    dirs[p as usize].subdirs.push(idx);
                }
                stack.push(idx);
                stats.dirs += 1;
            } else if ft.is_file() {
                let Some(dir) = parent else { continue };
                let Ok(meta) = entry.metadata() else {
                    stats.unreadable += 1;
                    continue;
                };
                let path = entry.path().to_path_buf();
                let size = meta.len();
                stats.files += 1;
                stats.bytes += size;
                for loc in locs.iter_mut() {
                    if platform::under(&path, &loc.path) {
                        loc.size += size;
                        loc.files += 1;
                        break;
                    }
                }
                let name = entry.file_name().to_string_lossy();
                if (name.ends_with('~')
                    || name.ends_with(".bak")
                    || name.ends_with(".old")
                    || name.ends_with(".swp")
                    || name.ends_with(".tmp"))
                    && now - platform::mtime(&meta) > 30 * 86400
                {
                    temp_backup.0 += size;
                    temp_backup.1 += 1;
                }
                let idx = files.len() as u32;
                // Sin identidad física (Windows) cada archivo cuenta como único:
                // dispositivo ficticio u64::MAX con su propio índice.
                let (dev, ino) = platform::file_id(&meta).unwrap_or((u64::MAX, idx as u64));
                files.push(FileRec {
                    path,
                    size,
                    mtime: platform::mtime(&meta),
                    atime: platform::atime(&meta),
                    dev,
                    ino,
                    dir,
                    hash: None,
                });
                dirs[dir as usize].files.push(idx);
                if last_emit.elapsed() > Duration::from_millis(500) {
                    last_emit = Instant::now();
                    emit(LiveEvent::ScanProgress {
                        phase: "Recorriendo el sistema".into(),
                        files: stats.files,
                        bytes: stats.bytes,
                        detail: entry
                            .path()
                            .parent()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    });
                }
            }
        }
    }

    // ---------- 2. Sospechosos (en paralelo) ----------
    emit(LiveEvent::ScanProgress {
        phase: "Analizando archivos sospechosos".into(),
        files: stats.files,
        bytes: stats.bytes,
        detail: String::new(),
    });
    let ctx = Context::new(cfg.malware_hashes_file.as_deref());
    let mut suspicious: Vec<SuspiciousFile> = files
        .par_iter()
        .filter_map(|f| {
            let meta = std::fs::symlink_metadata(&f.path).ok()?;
            suspicious::analyze(&f.path, &meta, &ctx, cfg.suspicious_min_score)
        })
        .filter(|s| !ignored.contains(&s.path))
        .collect();
    suspicious.sort_by(|a, b| b.score.cmp(&a.score).then(b.size.cmp(&a.size)));

    // ---------- 3. Hash de candidatos a duplicado ----------
    let cache = HashCache::load();
    let mut by_size: HashMap<u64, Vec<u32>> = HashMap::new();
    for (i, f) in files.iter().enumerate() {
        if f.size == 0 {
            continue;
        }
        by_size.entry(f.size).or_default().push(i as u32);
    }
    by_size.retain(|_, v| v.len() >= 2);
    // Un representante por inodo (los hardlinks no ocupan espacio extra).
    let mut reps: Vec<u32> = Vec::new();
    let mut inode_rep: HashMap<(u64, u64), u32> = HashMap::new();
    for idxs in by_size.values() {
        for &i in idxs {
            let f = &files[i as usize];
            inode_rep.entry((f.dev, f.ino)).or_insert_with(|| {
                reps.push(i);
                i
            });
        }
    }
    let total_candidates = reps.len() as u64;
    let done = AtomicU64::new(0);
    let progress = |phase: &str| {
        let d = done.fetch_add(1, Ordering::Relaxed) + 1;
        if d % 2000 == 0 {
            emit(LiveEvent::ScanProgress {
                phase: phase.into(),
                files: d,
                bytes: total_candidates,
                detail: format!("{d} de {total_candidates} candidatos"),
            });
        }
    };
    // Pre-filtro con hash parcial para archivos grandes.
    let partials: Vec<(u32, Option<[u8; 32]>)> = reps
        .par_iter()
        .map(|&i| {
            let f = &files[i as usize];
            progress("Comparando archivos del mismo tamaño");
            let p = if f.size > 32 * 1024 {
                partial_hash(&f.path, f.size)
            } else {
                Some([0; 32])
            };
            (i, p)
        })
        .collect();
    let mut by_partial: HashMap<(u64, [u8; 32]), Vec<u32>> = HashMap::new();
    for (i, p) in partials {
        if let Some(p) = p {
            by_partial
                .entry((files[i as usize].size, p))
                .or_default()
                .push(i);
        } else {
            stats.unreadable += 1;
        }
    }
    let to_full: Vec<u32> = by_partial
        .into_values()
        .filter(|v| v.len() >= 2)
        .flatten()
        .collect();
    done.store(0, Ordering::Relaxed);
    let full: Vec<(u32, Option<[u8; 32]>)> = to_full
        .par_iter()
        .map(|&i| {
            let f = &files[i as usize];
            progress("Calculando hash BLAKE3 de posibles duplicados");
            (i, cache.full_hash(&f.path, f.size, f.mtime))
        })
        .collect();
    for (i, h) in full {
        if let Some(h) = h {
            stats.hashed_files += 1;
            stats.hashed_bytes += files[i as usize].size;
            files[i as usize].hash = Some(h);
        }
    }
    // Propaga el hash a los hardlinks y asigna el hash vacío a los archivos de 0 bytes.
    let empty = *blake3::hash(b"").as_bytes();
    for i in 0..files.len() {
        if files[i].size == 0 {
            files[i].hash = Some(empty);
        } else if files[i].hash.is_none() {
            if let Some(&r) = inode_rep.get(&(files[i].dev, files[i].ino)) {
                files[i].hash = files[r as usize].hash;
            }
        }
    }
    {
        let alive: HashSet<&Path> = files.iter().map(|f| f.path.as_path()).collect();
        cache.retain(&alive);
        cache.save();
    }

    // ---------- 4. Carpetas duplicadas (hash Merkle, de hojas a raíz) ----------
    emit(LiveEvent::ScanProgress {
        phase: "Buscando carpetas duplicadas".into(),
        files: stats.files,
        bytes: stats.bytes,
        detail: String::new(),
    });
    // (hash, tamaño total, nº archivos) — None si contiene algún archivo único.
    let mut dir_sig: Vec<Option<([u8; 32], u64, u64)>> = vec![None; dirs.len()];
    for d in (0..dirs.len()).rev() {
        let dir = &dirs[d];
        let mut entries: Vec<(String, u8, [u8; 32])> = Vec::new();
        let mut total = 0u64;
        let mut count = 0u64;
        let mut ok = true;
        for &fi in &dir.files {
            let f = &files[fi as usize];
            match f.hash {
                Some(h) => {
                    entries.push((
                        f.path
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into(),
                        b'f',
                        h,
                    ));
                    total += f.size;
                    count += 1;
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            for &si in &dir.subdirs {
                match dir_sig[si as usize] {
                    Some((h, s, c)) => {
                        entries.push((
                            dirs[si as usize]
                                .path
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .into(),
                            b'd',
                            h,
                        ));
                        total += s;
                        count += c;
                    }
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
        }
        if ok && count > 0 {
            entries.sort();
            let mut hasher = blake3::Hasher::new();
            for (name, kind, h) in &entries {
                hasher.update(&[*kind]);
                hasher.update(name.as_bytes());
                hasher.update(&[0]);
                hasher.update(h);
            }
            dir_sig[d] = Some((*hasher.finalize().as_bytes(), total, count));
        }
    }
    let mut dir_groups: HashMap<[u8; 32], Vec<u32>> = HashMap::new();
    for (d, sig) in dir_sig.iter().enumerate() {
        if let Some((h, _, _)) = sig {
            dir_groups.entry(*h).or_default().push(d as u32);
        }
    }
    dir_groups.retain(|_, v| v.len() >= 2);
    let in_dup_group: HashSet<u32> = dir_groups.values().flatten().copied().collect();
    let mut reported_dirs: HashSet<u32> = HashSet::new();
    let mut duplicate_folders: Vec<DuplicateFolderGroup> = Vec::new();
    for (h, members) in &dir_groups {
        // Solo la carpeta más alta: si todos los padres también son duplicados, ya se reporta el padre.
        let top = members.iter().any(|&m| {
            dirs[m as usize]
                .parent
                .is_none_or(|p| !in_dup_group.contains(&p))
        });
        let (_, total, count) = dir_sig[members[0] as usize].unwrap();
        if !top || total < cfg.min_folder_size {
            continue;
        }
        let paths: Vec<PathBuf> = members
            .iter()
            .map(|&m| dirs[m as usize].path.clone())
            .filter(|p| !ignored.contains(p))
            .collect();
        if paths.len() < 2 {
            continue;
        }
        reported_dirs.extend(members.iter().copied());
        let system_managed = paths.iter().any(|p| is_system(p));
        let wasted = total * (paths.len() as u64 - 1);
        let mut explanation = format!(
            "Estas {} carpetas tienen exactamente el mismo contenido: los mismos {} archivos con los mismos nombres y bytes idénticos (verificado con hash BLAKE3 de cada archivo). Conservar solo una liberaría {}.",
            paths.len(),
            count,
            human_bytes(wasted)
        );
        if system_managed {
            explanation.push_str(" Atención: al menos una está en una ruta del sistema gestionada por paquetes; no la borres a mano.");
        } else if let Some(hint) = dev_hint(&paths) {
            explanation.push(' ');
            explanation.push_str(hint);
        }
        duplicate_folders.push(DuplicateFolderGroup {
            hash: hex::encode(&h[..8]),
            paths,
            total_size: total,
            file_count: count,
            wasted,
            system_managed,
            explanation,
        });
    }
    duplicate_folders.sort_by(|a, b| {
        a.system_managed
            .cmp(&b.system_managed)
            .then(b.wasted.cmp(&a.wasted))
    });

    // ---------- 5. Grupos de archivos duplicados ----------
    let inside_reported = |f: &FileRec| {
        let mut cur = Some(f.dir);
        while let Some(d) = cur {
            if reported_dirs.contains(&d) {
                return true;
            }
            cur = dirs[d as usize].parent;
        }
        false
    };
    let mut by_hash: HashMap<[u8; 32], Vec<u32>> = HashMap::new();
    for (i, f) in files.iter().enumerate() {
        if f.size >= cfg.min_duplicate_size.max(1) {
            if let Some(h) = f.hash {
                by_hash.entry(h).or_default().push(i as u32);
            }
        }
    }
    let mut duplicate_files: Vec<DuplicateGroup> = Vec::new();
    for (h, members) in by_hash {
        let inodes: HashSet<(u64, u64)> = members
            .iter()
            .map(|&i| (files[i as usize].dev, files[i as usize].ino))
            .collect();
        if inodes.len() < 2 {
            continue;
        }
        if members.iter().all(|&i| inside_reported(&files[i as usize])) {
            continue; // ya explicado por una carpeta duplicada
        }
        let paths: Vec<PathBuf> = members
            .iter()
            .map(|&i| files[i as usize].path.clone())
            .filter(|p| !ignored.contains(p))
            .collect();
        if paths.len() < 2 {
            continue;
        }
        let size = files[members[0] as usize].size;
        let wasted = size * (inodes.len() as u64 - 1);
        let system_managed = paths.iter().any(|p| is_system(p));
        let keep = choose_keep(&paths);
        let mut explanation = format!(
            "Estos {} archivos tienen contenido idéntico byte a byte (mismo tamaño, {}, y mismo hash BLAKE3 {}…). Solo hace falta una copia: borrar las demás libera {}. Se sugiere conservar «{}» por estar en la ubicación más estable.",
            paths.len(),
            human_bytes(size),
            hex::encode(&h[..6]),
            human_bytes(wasted),
            keep.display()
        );
        if system_managed {
            explanation.push_str(" Atención: hay copias en rutas del sistema instaladas por paquetes; los paquetes esperan encontrarlas ahí, así que no las borres a mano.");
        } else if let Some(hint) = dev_hint(&paths) {
            explanation.push(' ');
            explanation.push_str(hint);
        }
        duplicate_files.push(DuplicateGroup {
            hash: hex::encode(h),
            size,
            paths,
            keep,
            wasted,
            system_managed,
            explanation,
        });
    }
    duplicate_files.sort_by(|a, b| {
        a.system_managed
            .cmp(&b.system_managed)
            .then(b.wasted.cmp(&a.wasted))
    });

    // ---------- 6. Poco usados ----------
    let unused_secs = (cfg.unused_days * 86400) as i64;
    let mut unused: Vec<UnusedFile> = files
        .iter()
        .filter(|f| f.size >= cfg.unused_min_size && !is_system(&f.path))
        .filter(|f| !locs.iter().any(|l| platform::under(&f.path, &l.path)))
        .filter(|f| now - f.atime.max(f.mtime) > unused_secs)
        .filter(|f| !ignored.contains(&f.path))
        .map(|f| {
            let last = f.atime.max(f.mtime);
            let days = ((now - last) / 86400) as u64;
            let last_used = chrono::DateTime::from_timestamp(last, 0).map(|d| d.with_timezone(&chrono::Local));
            UnusedFile {
                path: f.path.clone(),
                size: f.size,
                last_used,
                days_idle: days,
                explanation: format!(
                    "Ocupa {} y nadie lo ha abierto ni modificado en {} días (~{:.1} años). Un archivo grande que no se usa en tanto tiempo probablemente ya no es necesario: puedes borrarlo o moverlo a un disco externo. {}",
                    human_bytes(f.size), days, days as f64 / 365.0,
                    if cfg!(windows) {
                        "(La fecha de último acceso proviene de NTFS, que la actualiza con retraso y en algunos equipos la tiene desactivada; en ese caso se usa la fecha de modificación.)"
                    } else {
                        "(La fecha de último acceso proviene del sistema de archivos; con la opción 'relatime' se actualiza como máximo una vez al día.)"
                    }
                ),
            }
        })
        .collect();
    unused.sort_by(|a, b| b.size.cmp(&a.size));

    // ---------- 7. Espacio recuperable ----------
    let mut reclaimable: Vec<ReclaimableLocation> = locs
        .into_iter()
        .filter(|l| l.size >= 50 * 1024 * 1024)
        .map(|l| ReclaimableLocation {
            name: l.name.into(),
            explanation: format!(
                "{} Ocupa {} en {} archivos.",
                l.explanation,
                human_bytes(l.size),
                l.files
            ),
            path: l.path,
            size: l.size,
            files: l.files,
            suggestion: l.suggestion.into(),
        })
        .collect();
    if temp_backup.0 >= 10 * 1024 * 1024 {
        reclaimable.push(ReclaimableLocation {
            name: "Archivos temporales y de respaldo antiguos".into(),
            path: PathBuf::from("(varias ubicaciones)"),
            size: temp_backup.0,
            files: temp_backup.1,
            explanation: format!("Archivos terminados en ~, .bak, .old, .swp o .tmp con más de 30 días. Los crean editores y programas como copia de seguridad momentánea y suelen quedarse olvidados. Ocupan {} en {} archivos.", human_bytes(temp_backup.0), temp_backup.1),
            suggestion: if cfg!(windows) {
                "Lista con PowerShell: Get-ChildItem $HOME -Recurse -File -Include *.bak,*.old,*.tmp,*~ | Where-Object LastWriteTime -lt (Get-Date).AddDays(-30)".into()
            } else {
                "Lista con: find ~ -mtime +30 \\( -name '*~' -o -name '*.bak' -o -name '*.old' -o -name '*.tmp' \\)".into()
            },
        });
    }
    reclaimable.sort_by(|a, b| b.size.cmp(&a.size));

    // ---------- Totales y recorte ----------
    let totals = Totals {
        duplicate_groups: duplicate_files.len(),
        duplicate_wasted: duplicate_files.iter().map(|g| g.wasted).sum(),
        folder_groups: duplicate_folders.len(),
        folder_wasted: duplicate_folders.iter().map(|g| g.wasted).sum(),
        suspicious: suspicious.len(),
        suspicious_high: suspicious
            .iter()
            .filter(|s| s.severity == Severity::Alta)
            .count(),
        unused: unused.len(),
        unused_bytes: unused.iter().map(|u| u.size).sum(),
        reclaimable_bytes: reclaimable.iter().map(|r| r.size).sum(),
    };
    duplicate_files.truncate(cfg.max_items);
    duplicate_folders.truncate(cfg.max_items);
    suspicious.truncate(cfg.max_items);
    unused.truncate(cfg.max_items);

    let mut size_index: SizeIndex = HashMap::new();
    for f in &files {
        if f.size >= cfg.min_duplicate_size.max(1) {
            size_index.entry(f.size).or_default().push(f.path.clone());
        }
    }

    let report = Report {
        generated_at: Some(chrono::Local::now()),
        scan_seconds: started.elapsed().as_secs_f64(),
        stats,
        duplicate_files,
        duplicate_folders,
        suspicious,
        unused,
        reclaimable,
        totals,
    };
    emit(LiveEvent::ScanFinished {
        seconds: report.scan_seconds,
    });
    ScanOutput { report, size_index }
}
