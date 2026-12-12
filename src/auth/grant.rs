//! A provider's refresh grant is only opened for a renewal. Its authenticated
//! context ties it to the original browser session and compiled site binding.
use super::session::Key;
use anyhow::{ensure, Result};
use aws_lc_rs::{
    aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM, NONCE_LEN},
    hkdf::{Salt, HKDF_SHA256},
};
use openidconnect::RefreshToken;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(super) struct Grant {
    pub token: RefreshToken,
    pub nonce: String,
    pub auth_time: Option<i64>,
    pub azp: bool,
}

pub(super) struct GrantKey(RandomizedNonceKey);

impl GrantKey {
    pub fn derive(secret: &str) -> Result<Self> {
        let prk = Salt::new(HKDF_SHA256, b"gate/oidc").extract(secret.as_bytes());
        let mut key = [0; 32];
        prk.expand(&[b"refresh-grant/v1"], &AES_256_GCM)
            .and_then(|okm| okm.fill(&mut key))
            .map_err(|_| anyhow::anyhow!("cannot derive grant key"))?;
        let aead = RandomizedNonceKey::new(&AES_256_GCM, &key)
            .map_err(|_| anyhow::anyhow!("cannot initialize grant key"))?;
        Ok(Self(aead))
    }

    fn context(key: &Key) -> Aad<String> {
        Aad::from(format!("{}:{}", key.site, key.id))
    }

    pub fn seal(&self, key: &Key, grant: &Grant) -> Result<Vec<u8>> {
        let mut data = serde_json::to_vec(grant)?;
        let nonce = self
            .0
            .seal_in_place_append_tag(Self::context(key), &mut data)
            .map_err(|_| anyhow::anyhow!("cannot seal grant"))?;
        data.extend_from_slice(nonce.as_ref());
        Ok(data)
    }

    pub fn open(&self, key: &Key, data: &mut [u8]) -> Result<Grant> {
        ensure!(data.len() >= NONCE_LEN, "missing grant nonce");
        let (sealed, nonce) = data.split_at_mut(data.len() - NONCE_LEN);
        let plaintext = Nonce::try_assume_unique_for_key(nonce)
            .and_then(|nonce| self.0.open_in_place(nonce, Self::context(key), sealed))
            .map_err(|_| anyhow::anyhow!("cannot open grant"))?;
        Ok(serde_json::from_slice(plaintext)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SessionPolicy;

    #[test]
    fn grant_requires_same_key_host_and_session() -> Result<()> {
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
        let cipher = GrantKey::derive("test-client")?;
        let sealed = cipher.seal(&key, &grant)?;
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
