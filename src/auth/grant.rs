//! A provider's refresh grant is only opened for a renewal. Its authenticated
//! context ties it to the original browser session and compiled site binding.
use super::session::Key;
use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
use anyhow::{Context, Result};
use hkdf::Hkdf;
use openidconnect::RefreshToken;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
pub(super) struct Grant {
    pub token: RefreshToken,
    pub nonce: String,
    pub auth_time: Option<i64>,
    pub azp: bool,
}

pub(super) struct GrantKey(Aes256Gcm);

// Keep the v1 record layout across provider changes: ciphertext || tag || nonce.
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

impl GrantKey {
    pub fn derive(secret: &str) -> Result<Self> {
        let hkdf = Hkdf::<Sha256>::new(Some(b"gate/oidc"), secret.as_bytes());
        let mut key = Zeroizing::new([0; 32]);
        hkdf.expand(b"refresh-grant/v1", &mut *key)
            .map_err(|_| anyhow::anyhow!("cannot derive grant key"))?;
        Ok(Self(Aes256Gcm::new((&*key).into())))
    }

    fn context(key: &Key) -> String {
        format!("{}:{}", key.site, key.id)
    }

    pub fn seal(&self, key: &Key, grant: &Grant) -> Result<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .context("cannot generate grant nonce")?;
        let mut data = serde_json::to_vec(grant)?;
        let tag = self
            .0
            .encrypt_inout_detached(
                (&nonce).into(),
                Self::context(key).as_bytes(),
                data.as_mut_slice().into(),
            )
            .map_err(|_| anyhow::anyhow!("cannot seal grant"))?;
        data.extend_from_slice(&tag);
        data.extend_from_slice(&nonce);
        Ok(data)
    }

    pub fn open(&self, key: &Key, data: &mut [u8]) -> Result<Grant> {
        let (sealed, nonce) = data
            .split_last_chunk_mut::<NONCE_LEN>()
            .context("missing grant nonce")?;
        let (plaintext, tag) = sealed
            .split_last_chunk_mut::<TAG_LEN>()
            .context("missing grant tag")?;
        self.0
            .decrypt_inout_detached(
                (&*nonce).into(),
                Self::context(key).as_bytes(),
                (&mut *plaintext).into(),
                (&*tag).into(),
            )
            .map_err(|_| anyhow::anyhow!("cannot open grant"))?;
        Ok(serde_json::from_slice(plaintext)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SessionPolicy;

    fn fixture() -> (Key, Grant) {
        let key = Key {
            site: "site".into(),
            id: "session".into(),
            policy: SessionPolicy {
                max_age: 3600,
                idle: 1800,
                refresh_before: Some(60),
            },
        };
        let grant = Grant {
            token: RefreshToken::new("test-token".into()),
            nonce: "nonce".into(),
            auth_time: Some(42),
            azp: true,
        };
        (key, grant)
    }

    #[test]
    fn reads_aws_lc_v1_grant() -> Result<()> {
        use base64::{engine::general_purpose::STANDARD, Engine};

        let (key, grant) = fixture();
        let cipher = GrantKey::derive("test-client")?;
        // Synthetic record sealed by Gate's original AWS-LC implementation.
        let mut legacy = STANDARD.decode(concat!(
            "YP1sLqtXttbLTlI+3nrE4J6k8bolDD7idOcqV9TNGmMhyeOZq/fAH8pdCscgctU/",
            "C7VHOVBvGWBJu5OrogjwQ3ELtefX4ZvF7V8dwD99wRUI+VzgWl6n7TuRibM=",
        ))?;
        assert_eq!(
            serde_json::to_vec(&cipher.open(&key, &mut legacy)?)?,
            serde_json::to_vec(&grant)?
        );
        Ok(())
    }

    #[test]
    fn grant_requires_same_key_host_and_session() -> Result<()> {
        let (key, grant) = fixture();
        let cipher = GrantKey::derive("test-client")?;
        let sealed = cipher.seal(&key, &grant)?;
        for len in [0, NONCE_LEN, NONCE_LEN + TAG_LEN - 1] {
            assert!(cipher.open(&key, &mut sealed[..len].to_vec()).is_err());
        }
        assert_ne!(sealed, cipher.seal(&key, &grant)?);
        let restored = GrantKey::derive("test-client")?.open(&key, &mut sealed.clone())?;
        assert_eq!(restored.token.secret(), grant.token.secret());
        assert_eq!(restored.auth_time, Some(42));
        assert!(GrantKey::derive("other")?
            .open(&key, &mut sealed.clone())
            .is_err());
        for other in [
            Key {
                site: "other".into(),
                ..key.clone()
            },
            Key {
                id: "other".into(),
                ..key.clone()
            },
        ] {
            assert!(cipher.open(&other, &mut sealed.clone()).is_err());
        }
        Ok(())
    }
}
