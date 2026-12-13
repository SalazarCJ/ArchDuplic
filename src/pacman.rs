//! Lee la base de datos local de pacman (Arch Linux) para saber qué binarios
//! de /usr/bin y /usr/sbin pertenecen a un paquete. Sin pacman devuelve None.

use std::collections::HashSet;
use std::path::PathBuf;

pub fn owned_binaries() -> Option<HashSet<PathBuf>> {
    let dir = std::fs::read_dir("/var/lib/pacman/local").ok()?;
    let mut set = HashSet::new();
    for entry in dir.flatten() {
        let Ok(text) = std::fs::read_to_string(entry.path().join("files")) else {
            continue;
        };
        let mut in_files = false;
        for line in text.lines() {
            if line.starts_with('%') {
                in_files = line == "%FILES%";
                continue;
            }
            if in_files && (line.starts_with("usr/bin/") || line.starts_with("usr/sbin/")) {
                set.insert(PathBuf::from("/").join(line));
            }
        }
    }
    if set.is_empty() { None } else { Some(set) }
}
