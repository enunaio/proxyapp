//! Storage for proxy passwords.
//!
//! The requirement is narrow and strict: the password must never sit on disk
//! in a form that a file copy would reveal, and the only thing that may read
//! it back is this machine's privileged service.
//!
//! On Windows that means DPAPI with the machine scope. Machine scope rather
//! than user scope because the reader is a service running as LocalSystem,
//! while the writer may be the interactive user; a user-scoped blob would be
//! undecryptable by the very process that needs it. The entropy parameter is
//! filled with a per-install random value, so a blob lifted from this machine
//! still cannot be decrypted by another program on it without also stealing
//! that value from a SYSTEM-only directory.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use proxy_core::Secret;

use crate::{PlatformError, Result};

/// Where secrets live, keyed by profile id.
pub struct SecretStore {
    path: PathBuf,
    entropy: Vec<u8>,
}

impl SecretStore {
    /// `dir` must be a directory only SYSTEM and administrators can read; the
    /// installer is what makes that true.
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let entropy = load_or_create_entropy(&dir.join("entropy.bin"))?;
        Ok(Self {
            path: dir.join("secrets.dat"),
            entropy,
        })
    }

    pub fn put(&self, id: &str, secret: &Secret) -> Result<()> {
        let mut all = self.read_all()?;
        all.insert(id.to_string(), encrypt(secret.expose().as_bytes(), &self.entropy)?);
        self.write_all(&all)
    }

    pub fn get(&self, id: &str) -> Result<Option<Secret>> {
        let all = self.read_all()?;
        match all.get(id) {
            None => Ok(None),
            Some(blob) => {
                let plain = decrypt(blob, &self.entropy)?;
                let text = String::from_utf8(plain).map_err(|_| PlatformError::Os {
                    operation: "чтение пароля",
                    code: 0,
                    message: "сохранённые данные повреждены".into(),
                })?;
                Ok(Some(Secret::new(text)))
            }
        }
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let mut all = self.read_all()?;
        if all.remove(id).is_some() {
            self.write_all(&all)?;
        }
        Ok(())
    }

    pub fn contains(&self, id: &str) -> Result<bool> {
        Ok(self.read_all()?.contains_key(id))
    }

    fn read_all(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        if !self.path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let hex_map: BTreeMap<String, String> =
            serde_json::from_str(&raw).unwrap_or_default();
        Ok(hex_map
            .into_iter()
            .filter_map(|(k, v)| from_hex(&v).map(|b| (k, b)))
            .collect())
    }

    fn write_all(&self, all: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        let hex_map: BTreeMap<&String, String> =
            all.iter().map(|(k, v)| (k, to_hex(v))).collect();
        let json = serde_json::to_string_pretty(&hex_map).map_err(|e| PlatformError::Os {
            operation: "запись хранилища паролей",
            code: 0,
            message: e.to_string(),
        })?;
        // Write to a sibling file and rename, so an interrupted write cannot
        // leave the store truncated and lose every saved password.
        let temp = self.path.with_extension("tmp");
        std::fs::write(&temp, json)?;
        std::fs::rename(&temp, &self.path)?;
        Ok(())
    }
}

fn load_or_create_entropy(path: &Path) -> Result<Vec<u8>> {
    if let Ok(existing) = std::fs::read(path) {
        if existing.len() == 32 {
            return Ok(existing);
        }
    }
    let fresh = random_bytes(32)?;
    std::fs::write(path, &fresh)?;
    Ok(fresh)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        }
    }

    unsafe fn take(out: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
        let slice = std::slice::from_raw_parts(out.pbData, out.cbData as usize);
        let owned = slice.to_vec();
        LocalFree(out.pbData as *mut c_void);
        owned
    }

    pub fn encrypt(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>> {
        unsafe {
            let input = blob(plain);
            let salt = blob(entropy);
            let mut output = std::mem::zeroed::<CRYPT_INTEGER_BLOB>();
            let ok = CryptProtectData(
                &input,
                std::ptr::null(),
                &salt,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            );
            if ok == 0 {
                return Err(PlatformError::Os {
                    operation: "шифрование пароля",
                    code: windows_sys::Win32::Foundation::GetLastError(),
                    message: "DPAPI отказал".into(),
                });
            }
            Ok(take(&output))
        }
    }

    pub fn decrypt(cipher: &[u8], entropy: &[u8]) -> Result<Vec<u8>> {
        unsafe {
            let input = blob(cipher);
            let salt = blob(entropy);
            let mut output = std::mem::zeroed::<CRYPT_INTEGER_BLOB>();
            let ok = CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &salt,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            );
            if ok == 0 {
                return Err(PlatformError::Os {
                    operation: "расшифровка пароля",
                    code: windows_sys::Win32::Foundation::GetLastError(),
                    message: "DPAPI отказал: данные принадлежат другой машине?".into(),
                });
            }
            Ok(take(&output))
        }
    }

    pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let mut buffer = vec![0u8; len];
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
                len as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(PlatformError::Os {
                operation: "получение случайных данных",
                code: status as u32,
                message: "BCryptGenRandom отказал".into(),
            });
        }
        Ok(buffer)
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub fn encrypt(_plain: &[u8], _entropy: &[u8]) -> Result<Vec<u8>> {
        Err(PlatformError::Unsupported("хранение паролей"))
    }
    pub fn decrypt(_cipher: &[u8], _entropy: &[u8]) -> Result<Vec<u8>> {
        Err(PlatformError::Unsupported("хранение паролей"))
    }
    pub fn random_bytes(_len: usize) -> Result<Vec<u8>> {
        Err(PlatformError::Unsupported("хранение паролей"))
    }
}

use platform::{decrypt, encrypt, random_bytes};

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("proxyapp-secret-test-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn round_trip() {
        let dir = temp_dir("roundtrip");
        let store = SecretStore::open(&dir).unwrap();
        store.put("p1", &Secret::new("пароль-123")).unwrap();
        assert_eq!(store.get("p1").unwrap().unwrap().expose(), "пароль-123");
        assert!(store.contains("p1").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_key_is_none() {
        let dir = temp_dir("missing");
        let store = SecretStore::open(&dir).unwrap();
        assert!(store.get("нет-такого").unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn removal_works() {
        let dir = temp_dir("removal");
        let store = SecretStore::open(&dir).unwrap();
        store.put("p1", &Secret::new("x")).unwrap();
        store.remove("p1").unwrap();
        assert!(!store.contains("p1").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The point of the whole module: the password must not be legible in the
    /// file that holds it.
    #[test]
    fn password_is_not_stored_in_the_clear() {
        let dir = temp_dir("cleartext");
        let store = SecretStore::open(&dir).unwrap();
        store.put("p1", &Secret::new("OchenSekretniy123")).unwrap();
        let raw = std::fs::read(dir.join("secrets.dat")).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("OchenSekretniy123"));
        assert!(!raw
            .windows("OchenSekretniy123".len())
            .any(|w| w == b"OchenSekretniy123"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn several_profiles_coexist() {
        let dir = temp_dir("multi");
        let store = SecretStore::open(&dir).unwrap();
        store.put("a", &Secret::new("one")).unwrap();
        store.put("b", &Secret::new("two")).unwrap();
        assert_eq!(store.get("a").unwrap().unwrap().expose(), "one");
        assert_eq!(store.get("b").unwrap().unwrap().expose(), "two");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
