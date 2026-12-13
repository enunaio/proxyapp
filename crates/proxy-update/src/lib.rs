//! Finding, checking and unpacking a new version of the program.
//!
//! An update is code that will run as SYSTEM on every installed copy, so the
//! rules here are strict and in this order:
//!
//! 1. nothing is unpacked before its signature has been checked against the
//!    public key compiled into this program. A checksum published next to the
//!    file would protect nothing: whoever can replace one can replace both;
//! 2. the version is read from inside the signed package, never from the
//!    release's name, and must be higher than the running one, so that an old
//!    signed package cannot be played back;
//! 3. no entry of the archive may land outside the folder it is unpacked into.
//!
//! The signing key never leaves the owner's computer, which is what keeps a
//! taken-over GitHub account from being able to ship code.

use std::io::{Read, Seek};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;

/// Where releases are published.
pub const REPOSITORY: &str = "enunaio/proxyapp";

/// The public half of the signing key, as 64 hexadecimal characters.
pub const PUBLIC_KEY_HEX: &str = include_str!("../release.pub");

/// Largest package accepted. The real one is about 35 MB.
const MAX_PACKAGE_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    /// Accepts `1.2.3` and `v1.2.3`; anything else is refused.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().trim_start_matches('\u{feff}');
        let mut parts = text.strip_prefix('v').unwrap_or(text).split('.');
        let version = Version(
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        );
        parts.next().is_none().then_some(version)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// Checks `signature_hex` over `package` against `public_key_hex`.
pub fn verify(package: &[u8], signature_hex: &str, public_key_hex: &str) -> Result<()> {
    let key: [u8; 32] = hex::decode(public_key_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("открытый ключ выпуска не задан или повреждён"))?;
    let key = VerifyingKey::from_bytes(&key).context("открытый ключ выпуска неверен")?;
    let signature = hex::decode(signature_hex.trim())
        .ok()
        .and_then(|b| Signature::from_slice(&b).ok())
        .ok_or_else(|| anyhow!("подпись пакета повреждена"))?;
    key.verify(package, &signature)
        .map_err(|_| anyhow!("подпись пакета не сходится: пакет отвергнут"))
}

/// The path an archive entry may be written to, relative to the target folder.
fn safe_relative(name: &str) -> Option<PathBuf> {
    // PowerShell's Compress-Archive writes backslashes.
    let name = name.replace('\\', "/");
    if name.starts_with('/') || name.contains(':') {
        return None;
    }
    let path = PathBuf::from(name);
    path.components()
        .all(|c| matches!(c, Component::Normal(_)))
        .then_some(path)
}

/// Unpacks `archive` into `target`, refusing the whole archive on the first
/// entry that would escape it.
pub fn extract<R: Read + Seek>(archive: R, target: &Path) -> Result<()> {
    let mut zip = zip::ZipArchive::new(archive).context("это не zip-архив")?;
    let mut total = 0u64;
    for index in 0..zip.len() {
        let mut entry = zip.by_index(index)?;
        let name = entry.name().to_string();
        let Some(relative) = safe_relative(name.trim_end_matches(['/', '\\'])) else {
            bail!("в архиве недопустимый путь: {name}");
        };
        let path = target.join(relative);
        if entry.is_dir() || name.ends_with('\\') {
            std::fs::create_dir_all(&path)?;
            continue;
        }
        total += entry.size();
        if total > MAX_PACKAGE_BYTES * 3 {
            bail!("распакованный архив неправдоподобно велик");
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::io::copy(&mut entry, &mut std::fs::File::create(&path)?)?;
    }
    Ok(())
}

/// The folder inside an unpacked package that holds `VERSION`: the root itself
/// or its single subfolder.
pub fn package_root(unpacked: &Path) -> Result<PathBuf> {
    if unpacked.join("VERSION").is_file() {
        return Ok(unpacked.to_path_buf());
    }
    std::fs::read_dir(unpacked)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.join("VERSION").is_file())
        .ok_or_else(|| anyhow!("в пакете нет файла VERSION"))
}

/// A verified, unpacked update waiting to be installed.
#[derive(Clone, Debug)]
pub struct Staged {
    pub version: Version,
    pub root: PathBuf,
}

/// Verifies `package`, unpacks it into `target` and makes sure it really is
/// newer than `current`. `target` is emptied first.
pub fn stage(
    package: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
    current: Version,
    target: &Path,
) -> Result<Staged> {
    verify(package, signature_hex, public_key_hex)?;
    if target.exists() {
        std::fs::remove_dir_all(target)?;
    }
    std::fs::create_dir_all(target)?;
    extract(std::io::Cursor::new(package), target)?;
    let root = package_root(target)?;
    let text = std::fs::read_to_string(root.join("VERSION"))?;
    let version = Version::parse(&text).ok_or_else(|| anyhow!("непонятная версия: {text}"))?;
    if version <= current {
        bail!("пакет версии {version} не новее установленной {current}");
    }
    Ok(Staged { version, root })
}

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Debug, Deserialize)]
struct Asset {
    name: String,
    size: u64,
    browser_download_url: String,
}

/// A release newer than the running program.
#[derive(Clone, Debug)]
pub struct Available {
    pub version: Version,
    package_url: String,
    signature_url: String,
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent("proxyapp-updater")
        .https_only(true)
        .connect_timeout(Duration::from_secs(30))
        // Limits silence, not the whole transfer: 35 MB over a slow line takes
        // many minutes, and a fixed total would cut it off every time.
        .read_timeout(Duration::from_secs(90))
        .timeout(Duration::from_secs(60 * 60))
        .build()
        .context("не создать HTTP-клиент")
}

/// Asks GitHub for the latest release. `None` when there is nothing newer.
pub async fn check(current: Version) -> Result<Option<Available>> {
    let url = format!("https://api.github.com/repos/{REPOSITORY}/releases/latest");
    let response = client()?.get(url).send().await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        // No releases yet, or a private repository seen from outside.
        return Ok(None);
    }
    let release: Release = response.error_for_status()?.json().await?;
    Ok(newer(release, current))
}

fn newer(release: Release, current: Version) -> Option<Available> {
    let version = Version::parse(&release.tag_name)?;
    if version <= current {
        return None;
    }
    let package = release.assets.iter().find(|a| {
        a.name.ends_with("-win-x64.zip") && a.size <= MAX_PACKAGE_BYTES
    })?;
    let signature = release
        .assets
        .iter()
        .find(|a| a.name == format!("{}.sig", package.name))?;
    Some(Available {
        version,
        package_url: package.browser_download_url.clone(),
        signature_url: signature.browser_download_url.clone(),
    })
}

/// Downloads a release and stages it under `target`.
pub async fn download(available: &Available, current: Version, target: &Path) -> Result<Staged> {
    let http = client()?;
    let signature = http
        .get(&available.signature_url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let package = http
        .get(&available.package_url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    if package.len() as u64 > MAX_PACKAGE_BYTES {
        bail!("пакет слишком велик");
    }
    stage(&package, &signature, PUBLIC_KEY_HEX, current, target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::io::Write;

    fn key() -> (SigningKey, String) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        (key, public)
    }

    fn zip_with(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, body) in entries {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(body.as_bytes()).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("proxyapp-update-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn signed(package: &[u8]) -> String {
        hex::encode(key().0.sign(package).to_bytes())
    }

    const NOW: Version = Version(0, 2, 0);

    #[test]
    fn a_signed_newer_package_is_staged() {
        let package = zip_with(&[("p\\VERSION", "0.3.0\n"), ("p\\bin\\a.exe", "x")]);
        let dir = temp("ok");
        let staged = stage(&package, &signed(&package), &key().1, NOW, &dir).unwrap();
        assert_eq!(staged.version, Version(0, 3, 0));
        assert!(staged.root.join("bin").join("a.exe").is_file());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_changed_package_is_not_even_unpacked() {
        let mut package = zip_with(&[("VERSION", "0.3.0")]);
        let signature = signed(&package);
        let last = package.len() - 1;
        package[last] ^= 1;
        let dir = temp("changed");
        assert!(stage(&package, &signature, &key().1, NOW, &dir).is_err());
        assert!(!dir.exists(), "распаковано до проверки подписи");
    }

    #[test]
    fn another_key_is_refused() {
        let package = zip_with(&[("VERSION", "0.3.0")]);
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let signature = hex::encode(other.sign(&package).to_bytes());
        assert!(verify(&package, &signature, &key().1).is_err());
        assert!(verify(&package, "мусор", &key().1).is_err());
        assert!(verify(&package, &signed(&package), "").is_err());
    }

    #[test]
    fn an_old_or_equal_version_is_refused() {
        for old in ["0.2.0", "0.1.9"] {
            let package = zip_with(&[("VERSION", old)]);
            let dir = temp("old");
            assert!(stage(&package, &signed(&package), &key().1, NOW, &dir).is_err());
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn paths_that_escape_are_refused() {
        for bad in ["..\\x", "a/../../x", "/x", "C:\\x"] {
            assert!(safe_relative(bad).is_none(), "{bad}");
        }
        assert!(safe_relative("p\\bin\\a.exe").is_some());
    }

    #[test]
    fn versions_compare_by_number() {
        assert!(Version::parse("v0.10.0") > Version::parse("0.9.9"));
        for bad in ["1.2", "1.2.3.4", "abc", ""] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_release_needs_both_the_package_and_its_signature() {
        let asset = |name: &str| Asset {
            name: name.into(),
            size: 1,
            browser_download_url: format!("https://example.invalid/{name}"),
        };
        let release = |assets| Release {
            tag_name: "v0.3.0".into(),
            assets,
        };
        let name = "proxyapp-0.3.0-win-x64.zip";
        assert!(newer(release(vec![asset(name)]), NOW).is_none());
        assert!(newer(release(vec![asset(name), asset(&format!("{name}.sig"))]), NOW).is_some());
    }
}
