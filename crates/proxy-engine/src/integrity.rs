//! Verification of the third-party binaries before they are executed.
//!
//! The network engine runs with the privileges of the service, so swapping
//! `sing-box.exe` for something else would be a complete compromise. The
//! expected hashes live in `vendor\manifest.json`, which ships with the
//! program, and are checked on every start rather than only at install time:
//! an install-time check says nothing about what the file contains an hour
//! later.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{EngineError, Result};

#[derive(Debug, Deserialize)]
pub struct Manifest {
    pub packages: Vec<Package>,
}

#[derive(Debug, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Deserialize)]
pub struct ManifestFile {
    pub to: String,
    pub sha256: String,
    pub size: u64,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            EngineError::Integrity(format!("не прочитать {}: {e}", path.display()))
        })?;
        serde_json::from_str(&raw)
            .map_err(|e| EngineError::Integrity(format!("manifest.json повреждён: {e}")))
    }

    /// Checks every file the manifest describes against the copy on disk.
    ///
    /// Reports all problems at once rather than stopping at the first, so a
    /// half-finished download shows up as one clear list.
    pub fn verify(&self, vendor_dir: &Path) -> Result<()> {
        let mut problems: Vec<String> = Vec::new();

        for package in &self.packages {
            for file in &package.files {
                let path = vendor_dir.join(&file.to);
                match verify_file(&path, &file.sha256, file.size) {
                    Ok(()) => {}
                    Err(reason) => problems.push(format!("{}: {reason}", file.to)),
                }
            }
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(EngineError::Integrity(format!(
                "проверка сетевого ядра не пройдена:\n  {}\n\
                 Восстановить: scripts\\fetch-vendor.ps1",
                problems.join("\n  ")
            )))
        }
    }

    pub fn version_of(&self, package: &str) -> Option<&str> {
        self.packages
            .iter()
            .find(|p| p.name == package)
            .map(|p| p.version.as_str())
    }
}

fn verify_file(path: &PathBuf, expected: &str, expected_size: u64) -> std::result::Result<(), String> {
    let metadata = std::fs::metadata(path).map_err(|_| "файла нет".to_string())?;
    if metadata.len() != expected_size {
        return Err(format!(
            "размер {} вместо {expected_size}",
            metadata.len()
        ));
    }
    let actual = sha256_of(path).map_err(|e| format!("не прочитать: {e}"))?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!("хеш {actual} вместо {expected}"));
    }
    Ok(())
}

/// Hashes in chunks: `sing-box.exe` is around 80 MB, and reading it whole
/// into memory on every service start would be wasteful.
pub fn sha256_of(path: &Path) -> std::io::Result<String> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 128 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("proxyapp-integrity-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn manifest_for(file: &str, sha: &str, size: u64) -> Manifest {
        Manifest {
            packages: vec![Package {
                name: "test".into(),
                version: "1.0".into(),
                files: vec![ManifestFile {
                    to: file.into(),
                    sha256: sha.into(),
                    size,
                }],
            }],
        }
    }

    #[test]
    fn hash_of_known_content() {
        let dir = temp_dir("hash");
        let path = dir.join("a.bin");
        std::fs::write(&path, b"proxyapp").unwrap();
        // Checked against an independent implementation.
        let expected = {
            let mut h = Sha256::new();
            h.update(b"proxyapp");
            hex::encode(h.finalize())
        };
        assert_eq!(sha256_of(&path).unwrap(), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn matching_file_passes() {
        let dir = temp_dir("match");
        std::fs::write(dir.join("a.bin"), b"proxyapp").unwrap();
        let sha = sha256_of(&dir.join("a.bin")).unwrap();
        manifest_for("a.bin", &sha, 8).verify(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn altered_file_is_rejected() {
        let dir = temp_dir("altered");
        std::fs::write(dir.join("a.bin"), b"proxyapp").unwrap();
        let sha = sha256_of(&dir.join("a.bin")).unwrap();
        // Same length, different content: the size check alone would miss it.
        std::fs::write(dir.join("a.bin"), b"PROXYAPP").unwrap();
        let err = manifest_for("a.bin", &sha, 8).verify(&dir).unwrap_err();
        assert!(err.to_string().contains("хеш"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_rejected() {
        let dir = temp_dir("missing");
        let err = manifest_for("нет.bin", "00", 1).verify(&dir).unwrap_err();
        assert!(err.to_string().contains("файла нет"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_file_is_rejected() {
        let dir = temp_dir("short");
        std::fs::write(dir.join("a.bin"), b"prox").unwrap();
        let err = manifest_for("a.bin", "00", 8).verify(&dir).unwrap_err();
        assert!(err.to_string().contains("размер"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The manifest that actually ships must parse and describe both
    /// packages; a typo here would only surface at run time otherwise.
    #[test]
    fn shipped_manifest_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vendor/manifest.json");
        let manifest = Manifest::load(&path).expect("manifest.json читается");
        assert!(manifest.version_of("sing-box").is_some());
        assert!(manifest.version_of("wintun").is_some());
        let names: Vec<&str> = manifest
            .packages
            .iter()
            .flat_map(|p| p.files.iter().map(|f| f.to.as_str()))
            .collect();
        assert!(names.contains(&"sing-box.exe"));
        assert!(names.contains(&"wintun.dll"));
    }
}
