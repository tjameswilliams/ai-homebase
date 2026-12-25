//! What the window keeps between runs: where the gateway was, in a small
//! file, and, when the reader asks for it, the client key for that address
//! in the system's keychain. A key is never written to the file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use homebase_app_state::SecretText;
use homebase_client::locate;
use serde::{Deserialize, Serialize};

/// The gateway the window was last connected to through its own form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Remembered {
    /// A gateway on this machine, by its admin socket.
    Socket { path: PathBuf },
    /// A gateway reached over HTTP(S), and whether the reader had its key
    /// kept in the keychain, so that the form asks the same way next time.
    Address {
        url: String,
        #[serde(default = "yes")]
        keep_key: bool,
    },
}

fn yes() -> bool {
    true
}

/// The file it is kept in: under `~/Library/Application Support` on macOS,
/// under `$XDG_CONFIG_HOME` or `~/.config` elsewhere. Nothing when there is
/// no `HOME` to put it under.
pub fn file(env: locate::Env<'_>) -> Option<PathBuf> {
    let home = || env("HOME").filter(|h| !h.is_empty()).map(PathBuf::from);
    let folder = if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support")
    } else {
        match env("XDG_CONFIG_HOME") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => home()?.join(".config"),
        }
    };
    Some(folder.join("homebase-desktop").join("gateway.json"))
}

/// What the file holds. A file that is missing, or that this version cannot
/// read, is the same as nothing remembered.
pub fn load(file: &Path) -> Option<Remembered> {
    serde_json::from_slice(&std::fs::read(file).ok()?).ok()
}

pub fn save(file: &Path, remembered: &Remembered) -> Result<(), String> {
    let write = || -> std::io::Result<()> {
        if let Some(folder) = file.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let mut text = serde_json::to_vec_pretty(remembered).map_err(std::io::Error::other)?;
        text.push(b'\n');
        // Written beside the file and moved over it, so that a crash leaves
        // the old one or the new one.
        let beside = file.with_extension("json.new");
        std::fs::write(&beside, text)?;
        std::fs::rename(&beside, file)
    };
    write().map_err(|e| format!("could not write {}: {e}", file.display()))
}

/// Somewhere client keys are kept, one for each gateway address.
pub trait Keys: Send + Sync {
    /// The key kept for this address, if there is one.
    fn get(&self, url: &str) -> Result<Option<SecretText>, String>;
    fn keep(&self, url: &str, key: &str) -> Result<(), String>;
    /// Not an error when none is kept.
    fn forget(&self, url: &str) -> Result<(), String>;
}

/// The system's keychain: the login keychain on macOS, the Secret Service
/// (GNOME Keyring, KWallet) elsewhere.
pub struct Keychain;

impl Keychain {
    /// What the entries are filed under, beside the gateway's address.
    const SERVICE: &str = "homebase-desktop";

    fn entry(url: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(Self::SERVICE, url).map_err(|error| {
            // The library reaches for the system's store once, and says only
            // that it has none when that failed; this is why it failed.
            match (&error, keyring::Entry::store_status()) {
                (keyring::Error::NoDefaultStore, Err(why)) => {
                    format!("this system's keychain could not be reached ({why})")
                }
                _ => error.to_string(),
            }
        })
    }
}

impl Keys for Keychain {
    fn get(&self, url: &str) -> Result<Option<SecretText>, String> {
        match Self::entry(url)?.get_password() {
            Ok(key) => Ok(Some(SecretText::new(key))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn keep(&self, url: &str, key: &str) -> Result<(), String> {
        Self::entry(url)?
            .set_password(key)
            .map_err(|e| e.to_string())
    }

    fn forget(&self, url: &str) -> Result<(), String> {
        match Self::entry(url)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Keys kept only as long as the program runs: for tests, and for a window
/// that was given its gateway and has nothing to keep.
#[derive(Default)]
pub struct MemoryKeys(Mutex<HashMap<String, SecretText>>);

impl Keys for MemoryKeys {
    fn get(&self, url: &str) -> Result<Option<SecretText>, String> {
        Ok(self.0.lock().unwrap().get(url).cloned())
    }

    fn keep(&self, url: &str, key: &str) -> Result<(), String> {
        let mut kept = self.0.lock().unwrap();
        kept.insert(url.to_owned(), SecretText::new(key));
        Ok(())
    }

    fn forget(&self, url: &str) -> Result<(), String> {
        self.0.lock().unwrap().remove(url);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn the_last_gateway_is_kept_in_a_file_without_its_key() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("deep/er/gateway.json");
        assert_eq!(load(&file), None);

        let address = Remembered::Address {
            url: "https://gateway.example.ts.net".into(),
            keep_key: false,
        };
        save(&file, &address).unwrap();
        assert_eq!(load(&file), Some(address));
        // All there is about the key is whether it is kept elsewhere.
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(
            text,
            "{\n  \"kind\": \"address\",\n  \"url\": \"https://gateway.example.ts.net\",\n  \"keep_key\": false\n}\n"
        );
        std::fs::write(
            &file,
            "{\"kind\": \"address\", \"url\": \"https://a.example\"}",
        )
        .unwrap();
        assert_eq!(
            load(&file),
            Some(Remembered::Address {
                url: "https://a.example".into(),
                keep_key: true
            })
        );

        // The next one replaces it, and nothing is left beside the file.
        let socket = Remembered::Socket {
            path: "/run/homebase/homebase.sock".into(),
        };
        save(&file, &socket).unwrap();
        assert_eq!(load(&file), Some(socket));
        assert_eq!(
            std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
            1
        );

        // A file from some other version is nothing remembered, not an error.
        std::fs::write(&file, "{\"kind\": \"carrier pigeon\"}").unwrap();
        assert_eq!(load(&file), None);
    }

    #[test]
    fn the_file_is_where_the_system_keeps_settings() {
        let pairs = [("HOME", "/home/tester")];
        let found = file(&env(&pairs)).unwrap();
        if cfg!(target_os = "macos") {
            assert_eq!(
                found,
                Path::new("/home/tester/Library/Application Support/homebase-desktop/gateway.json")
            );
        } else {
            assert_eq!(
                found,
                Path::new("/home/tester/.config/homebase-desktop/gateway.json")
            );
            let pairs = [("HOME", "/home/tester"), ("XDG_CONFIG_HOME", "/cfg")];
            assert_eq!(
                file(&env(&pairs)).unwrap(),
                Path::new("/cfg/homebase-desktop/gateway.json")
            );
        }
        assert_eq!(file(&env(&[])), None);
    }

    #[test]
    fn keys_are_kept_for_each_address() {
        let keys = MemoryKeys::default();
        assert!(keys.get("https://a.example").unwrap().is_none());
        keys.keep("https://a.example", "hb_one").unwrap();
        keys.keep("https://a.example", "hb_two").unwrap();
        assert_eq!(
            keys.get("https://a.example").unwrap().unwrap().expose(),
            "hb_two"
        );
        assert!(keys.get("https://b.example").unwrap().is_none());
        keys.forget("https://a.example").unwrap();
        keys.forget("https://a.example").unwrap();
        assert!(keys.get("https://a.example").unwrap().is_none());
    }

    /// The real keychain, with a made-up key under a name of its own that
    /// is taken away again. Not run by default: it writes to the keychain
    /// of whoever runs it, and the system may ask them about it.
    #[test]
    #[ignore = "writes a made-up entry to the system keychain and removes it"]
    fn the_system_keychain_keeps_and_forgets_a_key() {
        const ADDRESS: &str = "https://homebase-desktop-test.invalid";
        let keys = Keychain;
        keys.forget(ADDRESS).unwrap();
        assert!(keys.get(ADDRESS).unwrap().is_none());
        keys.keep(ADDRESS, "made-up-key-for-a-test").unwrap();
        assert_eq!(
            keys.get(ADDRESS).unwrap().unwrap().expose(),
            "made-up-key-for-a-test"
        );
        keys.forget(ADDRESS).unwrap();
        assert!(keys.get(ADDRESS).unwrap().is_none());
    }
}
