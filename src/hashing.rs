//! Hashing de contenido con BLAKE3 y caché persistente.
//! La caché guarda (tamaño, mtime) para no volver a leer archivos sin cambios.

use crate::config::data_dir;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Solo se cachean archivos de al menos este tamaño (los pequeños se releen rápido).
const CACHE_MIN: u64 = 64 * 1024;
/// Bloque leído al principio y al final para el pre-filtro parcial.
const PARTIAL: u64 = 16 * 1024;

#[derive(Serialize, Deserialize, Clone, Copy)]
struct Entry {
    size: u64,
    mtime: i64,
    hash: [u8; 32],
}

#[derive(Default)]
pub struct HashCache {
    map: Mutex<HashMap<PathBuf, Entry>>,
}

fn cache_path() -> PathBuf {
    data_dir().join("hash-cache.json")
}

impl HashCache {
    pub fn load() -> HashCache {
        let map = std::fs::read(cache_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<HashMap<PathBuf, Entry>>(&b).ok())
            .unwrap_or_default();
        HashCache {
            map: Mutex::new(map),
        }
    }

    pub fn save(&self) {
        let map = self.map.lock().unwrap();
        let _ = std::fs::create_dir_all(data_dir());
        if let Ok(bytes) = serde_json::to_vec(&*map) {
            let tmp = cache_path().with_extension("tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(tmp, cache_path());
            }
        }
    }

    /// Elimina entradas de archivos que ya no existen en `alive`.
    pub fn retain(&self, alive: &std::collections::HashSet<&Path>) {
        self.map
            .lock()
            .unwrap()
            .retain(|p, _| alive.contains(p.as_path()));
    }

    pub fn full_hash(&self, path: &Path, size: u64, mtime: i64) -> Option<[u8; 32]> {
        if size >= CACHE_MIN {
            if let Some(e) = self.map.lock().unwrap().get(path) {
                if e.size == size && e.mtime == mtime {
                    return Some(e.hash);
                }
            }
        }
        let h = hash_file(path)?;
        if size >= CACHE_MIN {
            self.map.lock().unwrap().insert(
                path.to_path_buf(),
                Entry {
                    size,
                    mtime,
                    hash: h,
                },
            );
        }
        Some(h)
    }
}

pub fn hash_file(path: &Path) -> Option<[u8; 32]> {
    let mut f = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(*hasher.finalize().as_bytes())
}

/// Hash rápido de los primeros y últimos 16 KiB: descarta la mayoría de
/// coincidencias de tamaño sin leer el archivo completo.
pub fn partial_hash(path: &Path, size: u64) -> Option<[u8; 32]> {
    let mut f = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; PARTIAL as usize];
    let n = read_full(&mut f, &mut buf)?;
    hasher.update(&buf[..n]);
    if size > PARTIAL * 2 {
        f.seek(SeekFrom::End(-(PARTIAL as i64))).ok()?;
        let n = read_full(&mut f, &mut buf)?;
        hasher.update(&buf[..n]);
    }
    Some(*hasher.finalize().as_bytes())
}

fn read_full(f: &mut File, buf: &mut [u8]) -> Option<usize> {
    let mut total = 0;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(total)
}

pub fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(hex::encode(h.finalize()))
}
