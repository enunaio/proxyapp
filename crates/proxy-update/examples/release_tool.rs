//! The owner's side of updates: the signing key.
//!
//!   release_tool keygen            create the key; writes crates/proxy-update/release.pub
//!   release_tool sign <file>       write <file>.sig
//!   release_tool check <file>      verify <file> against <file>.sig and release.pub
//!   release_tool export <path>     copy the secret key out, for a backup
//!   release_tool import <path>     restore it on another computer
//!
//! The secret key is kept in the owner's profile, encrypted with DPAPI, and
//! never inside the project.

use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use proxy_core::Secret;
use proxy_platform::secrets::SecretStore;

const ID: &str = "release-signing-key";

fn key_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("USERPROFILE").expect("USERPROFILE")).join(".proxyapp-release")
}

fn load() -> SigningKey {
    let store = SecretStore::open(&key_dir()).expect("хранилище ключа");
    let text = store
        .get(ID)
        .expect("чтение ключа")
        .unwrap_or_else(|| fail("ключа подписи нет: сначала keygen или import"));
    from_hex(text.expose())
}

fn from_hex(text: &str) -> SigningKey {
    let bytes: [u8; 32] = hex::decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| fail("ключ повреждён"));
    SigningKey::from_bytes(&bytes)
}

fn save(key: &SigningKey) {
    let store = SecretStore::open(&key_dir()).expect("хранилище ключа");
    store
        .put(ID, &Secret::new(hex::encode(key.to_bytes())))
        .expect("запись ключа");
}

fn fail(message: &str) -> ! {
    eprintln!("ОШИБКА: {message}");
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).cloned().unwrap_or_else(|| fail("не хватает аргумента"));
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let store = SecretStore::open(&key_dir()).expect("хранилище ключа");
            if store.contains(ID).expect("чтение") {
                fail("ключ уже есть; новый ключ оставил бы установленные копии без обновлений");
            }
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).expect("случайные числа");
            let key = SigningKey::from_bytes(&seed);
            save(&key);
            let public = hex::encode(key.verifying_key().to_bytes());
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("release.pub");
            std::fs::write(&path, &public).expect("запись release.pub");
            println!("Ключ создан. Открытая часть: {public}");
        }
        Some("sign") => {
            let file = arg(1);
            let data = std::fs::read(&file).unwrap_or_else(|e| fail(&e.to_string()));
            let signature = hex::encode(load().sign(&data).to_bytes());
            std::fs::write(format!("{file}.sig"), signature).expect("запись подписи");
            println!("Подписано: {file}.sig");
        }
        Some("check") => {
            let file = arg(1);
            let data = std::fs::read(&file).unwrap_or_else(|e| fail(&e.to_string()));
            let signature = std::fs::read_to_string(format!("{file}.sig"))
                .unwrap_or_else(|e| fail(&e.to_string()));
            // The key built into the programs, not the one that just signed.
            match proxy_update::verify(&data, &signature, proxy_update::PUBLIC_KEY_HEX) {
                Ok(()) => println!("Подпись сходится с ключом, вшитым в программу."),
                Err(e) => fail(&e.to_string()),
            }
        }
        Some("export") => {
            let path = arg(1);
            std::fs::write(&path, hex::encode(load().to_bytes())).expect("запись копии");
            println!("Секретный ключ записан в {path}. Уберите его в надёжное место.");
        }
        Some("import") => {
            let text = std::fs::read_to_string(arg(1)).unwrap_or_else(|e| fail(&e.to_string()));
            save(&from_hex(&text));
            println!("Ключ восстановлен.");
        }
        _ => fail("команды: keygen, sign <файл>, check <файл>, export <путь>, import <путь>"),
    }
}
