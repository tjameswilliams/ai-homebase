//! The master key, where it comes from, and what is done with it.
//!
//! Provider keys are stored as AES-256-GCM ciphertext. The 32-byte master key
//! that protects them never lives in the database; it arrives from a
//! [`MasterKeyProvider`] when the daemon starts.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::{digest, hkdf, hmac, rand};

/// The name of the systemd credential that carries the master key.
pub const CREDENTIAL_NAME: &str = "homebase-master-key";

pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 32];
        rand::fill(&mut bytes).map_err(|_| anyhow!("the system random generator failed"))?;
        Ok(Self(bytes))
    }

    /// Accepts 64 hexadecimal characters, with surrounding whitespace ignored.
    pub fn from_hex(text: &str) -> Result<Self> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(text.trim(), &mut bytes)
            .map_err(|_| anyhow!("a master key is 64 hexadecimal characters"))?;
        Ok(Self(bytes))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// The key as the 32 bytes it is.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes = <[u8; 32]>::try_from(bytes)
            .map_err(|_| anyhow!("a master key is 32 bytes, and this is {}", bytes.len()))?;
        Ok(Self(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([redacted])")
    }
}

// ---------------------------------------------------------------------------
// Where the master key comes from
// ---------------------------------------------------------------------------

pub trait MasterKeyProvider: Send + Sync {
    /// A short description for status output. Never includes the key.
    fn describe(&self) -> String;
    fn load(&self) -> Result<MasterKey>;
    /// What to do to be rid of this copy of the key, once another source
    /// holds it.
    fn how_to_remove(&self) -> String {
        "remove it from where it is kept".into()
    }
}

/// A credential delivered by systemd (`LoadCredentialEncrypted=` or
/// `LoadCredential=`). systemd decrypts it before the service starts and
/// exposes it to the service's user only.
pub struct SystemdCredential {
    pub path: PathBuf,
}

impl MasterKeyProvider for SystemdCredential {
    fn describe(&self) -> String {
        "systemd credential".into()
    }
    fn how_to_remove(&self) -> String {
        "run `sudo homebase service remove-key`".into()
    }
    fn load(&self) -> Result<MasterKey> {
        let text = std::fs::read_to_string(&self.path)
            .with_context(|| format!("reading the systemd credential {}", self.path.display()))?;
        MasterKey::from_hex(&text).context("the systemd credential is not a valid master key")
    }
}

/// A key file readable only by its owner. With `create`, a missing file is
/// generated on first use.
pub struct KeyFile {
    pub path: PathBuf,
    pub create: bool,
}

impl MasterKeyProvider for KeyFile {
    fn describe(&self) -> String {
        format!("key file {}", self.path.display())
    }
    fn how_to_remove(&self) -> String {
        format!("delete {}", self.path.display())
    }

    fn load(&self) -> Result<MasterKey> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => {
                check_private(&self.path)?;
                MasterKey::from_hex(&text)
                    .with_context(|| format!("in key file {}", self.path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && self.create => {
                let key = MasterKey::generate()?;
                write_private(&self.path, key.to_hex().as_bytes())
                    .with_context(|| format!("creating key file {}", self.path.display()))?;
                tracing::warn!(
                    path = %self.path.display(),
                    "generated a new master key file; back it up, since provider keys cannot be recovered without it"
                );
                Ok(key)
            }
            Err(e) => Err(e).with_context(|| format!("reading key file {}", self.path.display())),
        }
    }
}

/// A key that exists only in this process. Used when the registry itself is
/// in memory.
pub struct Ephemeral;

impl MasterKeyProvider for Ephemeral {
    fn describe(&self) -> String {
        "in memory (not persistent)".into()
    }
    fn load(&self) -> Result<MasterKey> {
        MasterKey::generate()
    }
}

/// The master key this environment already holds, if it holds one: a
/// systemd credential when one was delivered, then an explicitly named key
/// file, then a key file beside the database.
fn held(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<Box<dyn MasterKeyProvider>> {
    if let Some(dir) = env("CREDENTIALS_DIRECTORY") {
        let path = Path::new(&dir).join(CREDENTIAL_NAME);
        if path.exists() {
            return Some(Box::new(SystemdCredential { path }));
        }
    }
    if let Some(path) = env("HOMEBASE_MASTER_KEY_FILE") {
        return Some(Box::new(KeyFile {
            path: path.into(),
            create: false,
        }));
    }
    let path = state_dir.join("master.key");
    path.exists().then(|| {
        Box::new(KeyFile {
            path,
            create: false,
        }) as Box<dyn MasterKeyProvider>
    })
}

/// Pick the key provider for this environment: a key in AWS KMS when one is
/// named, then whichever of a systemd credential, an explicitly named key
/// file and a key file beside the database is there, and failing all of
/// them a new key file beside the database.
pub fn default_provider(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> Box<dyn MasterKeyProvider> {
    let held = held(state_dir, env);
    if let Some(key_id) = env(crate::kms::KEY_ENV)
        .map(|key_id| key_id.trim().to_owned())
        .filter(|key_id| !key_id.is_empty())
    {
        return Box::new(crate::kms::KmsWrapped {
            key_id,
            path: state_dir.join(crate::kms::WRAPPED_NAME),
            existing: held,
        });
    }
    held.unwrap_or_else(|| {
        Box::new(KeyFile {
            path: state_dir.join("master.key"),
            create: true,
        })
    })
}

#[cfg(unix)]
fn check_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "key file {} is readable by other users (mode {:o}); run: chmod 600 {}",
            path.display(),
            mode & 0o777,
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_path: &Path) -> Result<()> {
    Ok(())
}

/// Create a new file that only its owner can read. Fails if it exists.
pub fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Sealing
// ---------------------------------------------------------------------------

pub struct Sealed {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// Encrypts and fingerprints secrets under keys derived from the master key.
pub struct Sealer {
    seal: LessSafeKey,
    mac: hmac::Key,
}

impl Sealer {
    pub fn new(master: &MasterKey) -> Result<Self> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"homebase/v1").extract(&master.0);
        let derive = |info: &'static [u8]| -> Result<[u8; 32]> {
            let mut out = [0u8; 32];
            prk.expand(&[info], Len(32))
                .and_then(|okm| okm.fill(&mut out))
                .map_err(|_| anyhow!("key derivation failed"))?;
            Ok(out)
        };
        let mut seal_key = derive(b"provider-keys")?;
        let mut mac_key = derive(b"fingerprints")?;
        let sealer = Self {
            seal: LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, &seal_key)
                    .map_err(|_| anyhow!("could not set up encryption"))?,
            ),
            mac: hmac::Key::new(hmac::HMAC_SHA256, &mac_key),
        };
        seal_key.fill(0);
        mac_key.fill(0);
        Ok(sealer)
    }

    /// Encrypt `plaintext`. `context` is authenticated but not stored: the
    /// same value must be supplied to [`Sealer::open`].
    pub fn seal(&self, context: &[u8], plaintext: &[u8]) -> Result<Sealed> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce).map_err(|_| anyhow!("the system random generator failed"))?;
        let mut buf = plaintext.to_vec();
        self.seal
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context),
                &mut buf,
            )
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok(Sealed {
            nonce,
            ciphertext: buf,
        })
    }

    pub fn open(&self, context: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce: [u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| anyhow!("stored nonce has the wrong length"))?;
        let mut buf = ciphertext.to_vec();
        let len = self
            .seal
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context),
                &mut buf,
            )
            .map_err(|_| anyhow!("decryption failed: wrong master key, or the record was altered"))?
            .len();
        buf.truncate(len);
        Ok(buf)
    }

    /// A short keyed fingerprint. Without the master key it cannot be used to
    /// test guesses at the secret.
    pub fn fingerprint(&self, secret: &[u8]) -> String {
        hex::encode(&hmac::sign(&self.mac, secret).as_ref()[..6])
    }

    /// A value stored in the database to recognise the master key it was
    /// created with.
    pub fn check_value(&self) -> String {
        hex::encode(&hmac::sign(&self.mac, b"homebase master key check").as_ref()[..16])
    }
}

// ---------------------------------------------------------------------------
// Client keys
// ---------------------------------------------------------------------------

/// A new client key: `hb_` and 48 hexadecimal characters (192 random bits).
pub fn new_client_key() -> Result<String> {
    let mut bytes = [0u8; 24];
    rand::fill(&mut bytes).map_err(|_| anyhow!("the system random generator failed"))?;
    Ok(format!("hb_{}", hex::encode(bytes)))
}

/// Client keys are high-entropy random strings, so a plain hash is enough to
/// store them safely.
pub fn hash_client_key(key: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, key.as_bytes()).as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_master_key_comes_from_kms_when_a_key_there_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let chosen = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            default_provider(dir.path(), &move |name| {
                pairs
                    .iter()
                    .find(|(known, _)| known == name)
                    .map(|(_, value)| value.clone())
            })
            .describe()
        };
        let beside = format!("key file {}", dir.path().join("master.key").display());
        assert_eq!(chosen(&[]), beside);
        assert_eq!(
            chosen(&[("HOMEBASE_MASTER_KEY_FILE", "/etc/homebase/key")]),
            "key file /etc/homebase/key"
        );
        // A KMS key comes first, whatever else is set.
        let wrapped = format!(
            "AWS KMS key alias/homebase, wrapped in {}",
            dir.path().join("master.key.kms").display()
        );
        assert_eq!(
            chosen(&[(crate::kms::KEY_ENV, " alias/homebase ")]),
            wrapped
        );
        assert_eq!(
            chosen(&[
                (crate::kms::KEY_ENV, "alias/homebase"),
                ("HOMEBASE_MASTER_KEY_FILE", "/etc/homebase/key"),
            ]),
            wrapped
        );
        // One that names nothing is not one.
        assert_eq!(chosen(&[(crate::kms::KEY_ENV, "  ")]), beside);
    }

    #[test]
    fn a_master_key_is_32_bytes() {
        let key = MasterKey::generate().unwrap();
        let same = MasterKey::from_bytes(key.bytes()).unwrap();
        assert_eq!(same.to_hex(), key.to_hex());
        assert!(MasterKey::from_bytes(&[0; 31]).is_err());
        assert!(MasterKey::from_bytes(&[0; 64]).is_err());
    }

    #[test]
    fn seals_and_opens_only_with_the_same_key_and_context() {
        let key = MasterKey::generate().unwrap();
        let sealer = Sealer::new(&key).unwrap();
        let sealed = sealer.seal(b"provider:x", b"sk-secret").unwrap();
        assert!(!sealed.ciphertext.windows(9).any(|w| w == b"sk-secret"));
        assert_eq!(
            sealer
                .open(b"provider:x", &sealed.nonce, &sealed.ciphertext)
                .unwrap(),
            b"sk-secret"
        );

        // A different context (for example another origin list) fails.
        assert!(
            sealer
                .open(b"provider:y", &sealed.nonce, &sealed.ciphertext)
                .is_err()
        );
        // So does a different master key.
        let other = Sealer::new(&MasterKey::generate().unwrap()).unwrap();
        assert!(
            other
                .open(b"provider:x", &sealed.nonce, &sealed.ciphertext)
                .is_err()
        );
        assert_ne!(sealer.check_value(), other.check_value());
        // And a flipped bit.
        let mut tampered = sealed.ciphertext.clone();
        tampered[0] ^= 1;
        assert!(
            sealer
                .open(b"provider:x", &sealed.nonce, &tampered)
                .is_err()
        );
    }

    #[test]
    fn the_same_master_key_gives_the_same_sealer() {
        let key = MasterKey::generate().unwrap();
        let again = MasterKey::from_hex(&key.to_hex()).unwrap();
        let a = Sealer::new(&key).unwrap();
        let b = Sealer::new(&again).unwrap();
        let sealed = a.seal(b"c", b"value").unwrap();
        assert_eq!(
            b.open(b"c", &sealed.nonce, &sealed.ciphertext).unwrap(),
            b"value"
        );
        assert_eq!(a.fingerprint(b"value"), b.fingerprint(b"value"));
        assert_ne!(a.fingerprint(b"value"), a.fingerprint(b"other"));
        assert_eq!(a.fingerprint(b"value").len(), 12);
    }

    #[test]
    fn master_keys_parse_strictly_and_never_print() {
        assert!(MasterKey::from_hex("abc").is_err());
        assert!(MasterKey::from_hex(&"g".repeat(64)).is_err());
        let key = MasterKey::from_hex(&format!("  {}\n", "ab".repeat(32))).unwrap();
        assert_eq!(key.to_hex(), "ab".repeat(32));
        assert!(!format!("{key:?}").contains("abab"));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_is_created_private_and_refused_when_exposed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("master.key");
        let provider = KeyFile {
            path: path.clone(),
            create: true,
        };
        let first = provider.load().unwrap().to_hex();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Loading again returns the same key and does not regenerate it.
        assert_eq!(provider.load().unwrap().to_hex(), first);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = provider.load().unwrap_err();
        assert!(format!("{err:#}").contains("readable by other users"));

        // Without `create`, a missing file is an error.
        let missing = KeyFile {
            path: dir.path().join("nope.key"),
            create: false,
        };
        assert!(missing.load().is_err());
    }

    #[test]
    fn the_provider_follows_the_environment() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CREDENTIAL_NAME), "ab".repeat(32)).unwrap();
        let creds = dir.path().to_str().unwrap().to_owned();

        let with_credential = default_provider(dir.path(), &|name| {
            (name == "CREDENTIALS_DIRECTORY").then(|| creds.clone())
        });
        assert_eq!(with_credential.describe(), "systemd credential");
        assert_eq!(with_credential.load().unwrap().to_hex(), "ab".repeat(32));

        let with_file = default_provider(dir.path(), &|name| {
            (name == "HOMEBASE_MASTER_KEY_FILE").then(|| "/somewhere/key".to_owned())
        });
        assert_eq!(with_file.describe(), "key file /somewhere/key");

        let fallback = default_provider(dir.path(), &|_| None);
        assert!(fallback.describe().ends_with("master.key"));
    }

    #[test]
    fn client_keys_are_random_and_hash_stably() {
        let a = new_client_key().unwrap();
        let b = new_client_key().unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with("hb_") && a.len() == 51);
        assert_eq!(hash_client_key(&a), hash_client_key(&a));
        assert_ne!(hash_client_key(&a), hash_client_key(&b));
    }
}
