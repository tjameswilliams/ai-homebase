//! A master key kept wrapped by a key in AWS KMS.
//!
//! The master key itself is then nowhere on disk. What is on disk is the
//! key as KMS encrypted it, which only KMS can turn back, and only for a
//! caller the KMS key's policy allows: the role of the instance or the task
//! the gateway runs as. Each start is one call to KMS, which CloudTrail
//! records.
//!
//! Credentials and the region come from where the AWS SDK finds them: the
//! environment, the role of an ECS task or an EKS pod, the instance's role,
//! or a profile. The gateway stores none.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use aws_config::timeout::TimeoutConfig;
use aws_config::{BehaviorVersion, Region};
use aws_sdk_kms::error::DisplayErrorContext;
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::DataKeySpec;

use crate::crypto::{self, MasterKey, MasterKeyProvider};

/// Names the KMS key that wraps the master key: a key id, an alias such as
/// `alias/homebase`, or an ARN.
pub const KEY_ENV: &str = "HOMEBASE_MASTER_KEY_KMS_KEY";

/// How [`KmsWrapped`] describes itself begins, for a reader that needs to
/// know the running gateway's key came from here.
pub const SOURCE_PREFIX: &str = "AWS KMS key ";

/// The wrapped master key, in the state directory.
pub const WRAPPED_NAME: &str = "master.key.kms";

/// Sent with every call, and so part of what the wrapped key is bound to:
/// KMS will not unwrap it without the same pair. A key policy can ask for
/// it with the condition key `kms:EncryptionContext:homebase`.
const CONTEXT: (&str, &str) = ("homebase", "master-key");

/// How long one start may spend on KMS, retries included.
const PATIENCE: Duration = Duration::from_secs(30);

pub struct KmsWrapped {
    pub key_id: String,
    /// Where the wrapped key is kept.
    pub path: PathBuf,
    /// The master key this gateway used until now, when there is one: it is
    /// wrapped as it is, so that what is stored under it stays readable.
    pub existing: Option<Box<dyn MasterKeyProvider>>,
}

/// The region in a key's ARN, `arn:aws:kms:<region>:<account>:key/<id>`. A
/// key lives in one region, so this one is right whatever else is set.
fn region_of(key_id: &str) -> Option<&str> {
    let mut parts = key_id.split(':');
    let (arn, _partition, service, region) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    (arn == "arn" && service == "kms" && !region.is_empty()).then_some(region)
}

impl KmsWrapped {
    async fn client(&self) -> Result<aws_sdk_kms::Client> {
        let mut settings = aws_config::defaults(BehaviorVersion::latest())
            .timeout_config(TimeoutConfig::builder().operation_timeout(PATIENCE).build());
        if let Some(region) = region_of(&self.key_id) {
            settings = settings.region(Region::new(region.to_owned()));
        }
        let settings = settings.load().await;
        if settings.region().is_none() {
            bail!("no AWS region is set: set AWS_REGION, or name the key by its ARN in {KEY_ENV}");
        }
        Ok(aws_sdk_kms::Client::new(&settings))
    }

    fn store(&self, wrapped: &Blob) -> Result<()> {
        crypto::write_private(&self.path, hex::encode(wrapped.as_ref()).as_bytes())
            .with_context(|| format!("writing the wrapped master key {}", self.path.display()))
    }

    async fn fetch(&self) -> Result<MasterKey> {
        let wrapped = match std::fs::read_to_string(&self.path) {
            Ok(text) => Some(hex::decode(text.trim()).map_err(|_| {
                anyhow!("{} does not hold a wrapped master key", self.path.display())
            })?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(e).with_context(|| format!("reading {}", self.path.display()));
            }
        };
        let kms = self.client().await?;
        let refused = |what: &str, why: String| {
            anyhow!(
                "AWS KMS did not {what} the master key with {}: {why}",
                self.key_id
            )
        };

        if let Some(wrapped) = wrapped {
            // The key is named as well, so that a file wrapped under some
            // other key is refused and not quietly accepted.
            let answer = kms
                .decrypt()
                .key_id(&self.key_id)
                .ciphertext_blob(Blob::new(wrapped))
                .encryption_context(CONTEXT.0, CONTEXT.1)
                .send()
                .await
                .map_err(|e| refused("unwrap", DisplayErrorContext(&e).to_string()))?;
            let plain = answer
                .plaintext()
                .ok_or_else(|| refused("unwrap", "its answer held no key".into()))?;
            if let Some(existing) = &self.existing {
                tracing::warn!(
                    also_in = %existing.describe(),
                    to_remove_it = %existing.how_to_remove(),
                    "the master key is wrapped by AWS KMS and is also still readable from where it was before; remove that copy now that the gateway starts without it"
                );
            }
            return MasterKey::from_bytes(plain.as_ref())
                .context("what AWS KMS unwrapped is not a master key");
        }

        match &self.existing {
            // A gateway that has a master key keeps it: what is stored was
            // sealed under it.
            Some(existing) => {
                let key = existing
                    .load()
                    .with_context(|| format!("loading the master key ({})", existing.describe()))?;
                let answer = kms
                    .encrypt()
                    .key_id(&self.key_id)
                    .plaintext(Blob::new(key.bytes().to_vec()))
                    .encryption_context(CONTEXT.0, CONTEXT.1)
                    .send()
                    .await
                    .map_err(|e| refused("wrap", DisplayErrorContext(&e).to_string()))?;
                let wrapped = answer
                    .ciphertext_blob()
                    .ok_or_else(|| refused("wrap", "its answer held nothing".into()))?;
                self.store(wrapped)?;
                tracing::warn!(
                    wrapped = %self.path.display(),
                    still_in = %existing.describe(),
                    to_remove_it = %existing.how_to_remove(),
                    "wrapped the master key with AWS KMS; it is still readable from where it was before, so remove that copy once the gateway has started without it"
                );
                Ok(key)
            }
            // A new gateway: KMS makes the key, and hands it over both
            // plain, to use now, and wrapped, to keep.
            None => {
                let answer = kms
                    .generate_data_key()
                    .key_id(&self.key_id)
                    .key_spec(DataKeySpec::Aes256)
                    .encryption_context(CONTEXT.0, CONTEXT.1)
                    .send()
                    .await
                    .map_err(|e| refused("make", DisplayErrorContext(&e).to_string()))?;
                let (Some(plain), Some(wrapped)) = (answer.plaintext(), answer.ciphertext_blob())
                else {
                    return Err(refused("make", "its answer held no key".into()));
                };
                let key = MasterKey::from_bytes(plain.as_ref())
                    .context("what AWS KMS made is not a master key")?;
                self.store(wrapped)?;
                tracing::info!(
                    wrapped = %self.path.display(),
                    "AWS KMS made a new master key; only its wrapped form is kept, so the provider keys can be recovered wherever that file and the KMS key are"
                );
                Ok(key)
            }
        }
    }
}

impl MasterKeyProvider for KmsWrapped {
    fn describe(&self) -> String {
        format!(
            "{SOURCE_PREFIX}{}, wrapped in {}",
            self.key_id,
            self.path.display()
        )
    }

    /// Asks KMS, on a thread of its own: this is called while the gateway
    /// starts, from inside its runtime, where nothing may wait.
    fn load(&self) -> Result<MasterKey> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .context("starting a runtime to ask AWS KMS")?
                        .block_on(self.fetch())
                })
                .join()
                .unwrap_or_else(|_| bail!("asking AWS KMS for the master key failed unexpectedly"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_region_is_read_from_a_keys_arn_and_from_nothing_else() {
        assert_eq!(
            region_of(
                "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
            ),
            Some("eu-west-1")
        );
        assert_eq!(
            region_of("arn:aws-us-gov:kms:us-gov-west-1:111122223333:alias/homebase"),
            Some("us-gov-west-1")
        );
        for other in [
            "alias/homebase",
            "1234abcd-12ab-34cd-56ef-1234567890ab",
            "arn:aws:s3:::bucket",
            "arn:aws:kms::111122223333:key/x",
            "",
        ] {
            assert_eq!(region_of(other), None, "{other:?}");
        }
    }
}
