use crate::{model::*, site::SITE};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use openidconnect::{
    core::*, AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, Nonce, NonceVerifier,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
};
use rand::{rngs::OsRng, RngCore};
mod grant;
mod refresh;
mod session;
mod store;
use grant::{Grant, GrantKey};
use serde::{Deserialize, Serialize};
use session::{Key, Session};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use store::Store;
use tokio::sync::Mutex;

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

pub const SID: &str = "__Host-gate-session";
pub const BROWSER: &str = "__Host-gate-browser";
pub const CALLBACK: &str = "/_gate/oidc/callback";
pub fn cookie(key: &str, value: &str, age: i64) -> String {
    format!("{key}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}")
}
fn random() -> String {
    let mut b = [0; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
fn hash(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(s.as_bytes()))
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
// Do not forward library error chains, which can contain callback URLs.
fn provider_failure(provider: &Provider, stage: Text, message: Text) -> anyhow::Error {
    log::warn!(target: "gate::auth", "provider={} stage={stage} outcome=failed", provider.name);
    anyhow::anyhow!(message)
}

fn binding(h: &Host, p: &Provider) -> String {
    let (origin, path) = p.callback.map_or(("", ""), |c| (c.origin, c.path));
    hash(&format!(
        "{}\n{}\n{}\n{}\n{:?}\n{}\n{}{}",
        h.origin,
        p.issuer,
        p.client,
        p.groups_claim,
        p.scopes,
        p.signing_algorithm.name(),
        origin,
        path
    ))
}
fn redirect_uri(h: &Host, p: &Provider) -> Result<RedirectUrl> {
    Ok(RedirectUrl::new(match p.callback {
        None => format!("{}{CALLBACK}", h.origin),
        Some(c) => format!("{}{}", c.origin, c.path),
    })?)
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub groups: Vec<String>,
    pub csrf: String,
}
#[derive(Serialize, Deserialize)]
struct Pending {
    nonce: String,
    verifier: String,
    target: String,
    browser: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
}
struct Discovery {
    valid_until: Instant,
    // A failed discovery is shared briefly by all waiters for this issuer.
    metadata: Option<CoreProviderMetadata>,
}

struct Issuer {
    grants: GrantKey,
    secret: ClientSecret,
    metadata: Mutex<Option<Discovery>>,
}

pub struct Auth {
    db: Arc<Store>,
    http: reqwest::Client,
    issuers: HashMap<Text, Issuer>,
    renewals: refresh::Flights,
}
impl Auth {
    pub fn open() -> Result<Option<Arc<Self>>> {
        if !SITE
            .policies
            .iter()
            .any(|p| matches!(p.backend, AuthBackend::Oidc(_)))
        {
            return Ok(None);
        }
        let db =
            PathBuf::from(std::env::var_os("STATE_DIRECTORY").context("STATE_DIRECTORY required")?)
                .join("sessions.redb");
        let db = Store::open(&db)?;
        let dir = PathBuf::from(
            std::env::var_os("CREDENTIALS_DIRECTORY").context("credentials directory missing")?,
        );
        let mut issuers = HashMap::new();
        for p in SITE.providers {
            let s = fs::read_to_string(dir.join(p.credential))?;
            let s = s.trim_end();
            ensure!(!s.is_empty(), "empty credential");
            issuers.insert(
                p.name,
                Issuer {
                    grants: GrantKey::derive(s)?,
                    secret: ClientSecret::new(s.into()),
                    metadata: Mutex::new(None),
                },
            );
        }
        Ok(Some(Arc::new(Self {
            db,
            issuers,
            renewals: Default::default(),
            http: reqwest::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()?,
        })))
    }
    async fn storage<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db)).await?
    }
    async fn metadata(&self, p: &Provider) -> Result<CoreProviderMetadata> {
        use tokio::time::{timeout_at, Instant as Clock};

        // Bound the whole wait, including discovery and the JWKS request.
        let deadline = Clock::now() + Duration::from_secs(10);
        let mut cache = timeout_at(deadline, self.issuers[p.name].metadata.lock())
            .await
            .context("issuer discovery busy")?;
        if let Some(entry) = cache.as_ref().filter(|c| Instant::now() < c.valid_until) {
            return entry
                .metadata
                .clone()
                .context("issuer discovery unavailable");
        }
        let metadata = timeout_at(deadline, self.discover(p))
            .await
            .ok()
            .and_then(Result::ok);
        let ttl = if metadata.is_some() { 300 } else { 3 };
        *cache = Some(Discovery {
            valid_until: Instant::now() + Duration::from_secs(ttl),
            metadata: metadata.clone(),
        });
        metadata.ok_or_else(|| provider_failure(p, "discovery", "issuer discovery unavailable"))
    }

    async fn discover(&self, p: &Provider) -> Result<CoreProviderMetadata> {
        let m = CoreProviderMetadata::discover_async(IssuerUrl::new(p.issuer.into())?, &self.http)
            .await?;
        ensure!(
            m.authorization_endpoint().url().scheme() == "https"
                && m.token_endpoint()
                    .is_some_and(|e| e.url().scheme() == "https"),
            "invalid issuer endpoints"
        );
        Ok(m)
    }
    async fn client(&self, p: &Provider) -> Result<Client> {
        Ok(CoreClient::from_provider_metadata(
            self.metadata(p).await?,
            ClientId::new(p.client.into()),
            Some(self.issuers[p.name].secret.clone()),
        ))
    }

    pub async fn start(
        &self,
        h: &Host,
        p: &Provider,
        target: String,
        browser: Option<&str>,
    ) -> Result<(String, String)> {
        ensure!(
            target.starts_with('/') && !target.starts_with("//") && !target.contains('\\'),
            "invalid target"
        );
        let client = self.client(p).await?.set_redirect_uri(redirect_uri(h, p)?);
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = client
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge);
        for scope in p.scopes.iter().filter(|s| **s != "openid") {
            request = request.add_scope(Scope::new((*scope).into()));
        }
        let (url, state, nonce) = request.url();
        let browser = browser
            .filter(|b| b.len() == 43 && URL_SAFE_NO_PAD.decode(b).is_ok())
            .map(str::to_owned)
            .unwrap_or_else(random);
        let data = Pending {
            nonce: nonce.secret().clone(),
            verifier: verifier.secret().clone(),
            browser: hash(&browser),
            code: None,
            target,
        };
        let site = binding(h, p);
        self.storage(move |db| db.start(state.secret().clone(), site, data))
            .await?;
        Ok((url.into(), cookie(BROWSER, &browser, 300)))
    }
    // Keep the authorization code server-side across the return to the application's origin.
    pub async fn handoff(
        &self,
        p: &'static Provider,
        state: String,
        code: String,
    ) -> Result<String> {
        self.storage(move |db| db.handoff(p, &state, code)).await
    }
    pub async fn callback(
        &self,
        h: &Host,
        p: &Provider,
        state: String,
        direct_code: Option<String>,
        browser: &str,
    ) -> Result<(String, String)> {
        let site = binding(h, p);
        let shared = p.callback.is_some();
        let browser = browser.to_owned();
        let tx = self
            .storage(move |db| db.consume(&state, &site, &browser, shared))
            .await?;
        let code = direct_code
            .or(tx.code)
            .context("missing authorization code")?;
        let client = self.client(p).await?.set_redirect_uri(redirect_uri(h, p)?);
        let tokens = client
            .exchange_code(AuthorizationCode::new(code))?
            .set_pkce_verifier(PkceCodeVerifier::new(tx.verifier))
            .request_async(&self.http)
            .await
            .map_err(|_| provider_failure(p, "exchange", "code exchange failed"))?;
        let verified = verify(&client, p, &tokens, &Nonce::new(tx.nonce.clone()))?;
        let identity = Identity {
            subject: verified.subject,
            issuer: p.issuer.into(),
            groups: verified.groups,
            csrf: random(),
        };
        let sid = random();
        let key = Key::new(h, p, &sid);
        let started = now();
        let hard = started + p.session.max_age;
        let grant = tokens
            .refresh_token()
            .filter(|rt| {
                p.session.refresh_before.is_some()
                    && !rt.secret().is_empty()
                    && verified.expires < hard
            })
            .map(|rt| {
                self.issuers[p.name].grants.seal(
                    &key,
                    &Grant {
                        token: rt.clone(),
                        nonce: tx.nonce,
                        auth_time: verified.auth_time,
                        azp: verified.azp,
                    },
                )
            })
            .transpose()?;
        let expires = if grant.is_some() {
            hard
        } else {
            hard.min(verified.expires)
        };
        ensure!(expires > started, "expired");
        let before = p.session.refresh_before.filter(|_| grant.is_some());
        let session = Session::new(identity, started, verified.expires, before);
        self.storage(move |db| db.create_session(&key, &session, expires, grant.as_deref()))
            .await?;
        Ok((tx.target, cookie(SID, &sid, expires - now())))
    }

    pub async fn logout_csrf(&self, h: &Host, p: &Provider, sid: &str) -> Result<Option<String>> {
        let key = Key::new(h, p, sid);
        self.storage(move |db| db.logout_csrf(&key)).await
    }

    pub async fn logout(&self, sid: &str) -> Result<()> {
        let id = hash(sid);
        self.storage(move |db| db.logout(&id)).await
    }
}

struct Verified {
    subject: String,
    groups: Vec<String>,
    expires: i64,
    auth_time: Option<i64>,
    azp: bool,
}

// Initial and renewed identities go through the same signature, issuer,
// audience, authorized-party and expiration checks. Only the nonce rules differ.
fn verify(
    client: &Client,
    p: &Provider,
    tokens: &CoreTokenResponse,
    nonce: impl NonceVerifier,
) -> Result<Verified> {
    let token = tokens
        .extra_fields()
        .id_token()
        .context("missing ID token")?;
    let verifier = client
        .id_token_verifier()
        .set_allowed_algs([match p.signing_algorithm {
            SigningAlgorithm::ES256 => CoreJwsSigningAlgorithm::EcdsaP256Sha256,
            SigningAlgorithm::RS256 => CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        }]);
    let claims = token.claims(&verifier, nonce)?;
    ensure!(
        claims
            .authorized_party()
            .is_none_or(|v| v.as_str() == p.client),
        "incorrect authorized party"
    );
    let groups = if p.groups_claim.is_empty() {
        Vec::new()
    } else {
        let raw = token.to_string();
        let payload = raw.split('.').nth(1).context("missing claims")?;
        let mut obj: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?;
        obj.get_mut(p.groups_claim)
            .and_then(|v| serde_json::from_value(v.take()).ok())
            .unwrap_or_default()
    };
    Ok(Verified {
        subject: claims.subject().to_string(),
        groups,
        expires: claims.expiration().timestamp(),
        auth_time: claims.auth_time().map(|t| t.timestamp()),
        azp: claims.authorized_party().is_some(),
    })
}
