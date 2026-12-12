//! On-demand refresh. Only requests that are due for renewal enter the
//! in-flight map. The exchange outlives the initiating HTTP request so a
//! disconnected client cannot drop a rotated token before it is committed.
use super::{
    grant::Grant,
    now,
    session::{Key, Lookup, Session},
    verify, Auth, Identity, Verified,
};
use crate::model::{Host, Provider};
use anyhow::{bail, Context, Result};
use openidconnect::{
    core::CoreErrorResponseType, Nonce, NonceVerifier, OAuth2TokenResponse, RefreshToken,
    RequestTokenError,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::watch;

#[derive(Default)]
pub(super) struct Flights(Mutex<HashMap<String, watch::Receiver<()>>>);

// Remove the entry even if a worker shuts down or the exchange panics.
struct Flight {
    auth: Arc<Auth>,
    id: String,
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.auth.renewals.0.lock().unwrap().remove(&self.id);
    }
}

enum Exchange {
    Renewed(Verified, Option<RefreshToken>),
    Rejected,
    Unavailable,
}

impl Auth {
    pub async fn identity(
        self: &Arc<Self>,
        h: &Host,
        p: &'static Provider,
        sid: Option<&str>,
    ) -> Result<Option<Identity>> {
        let Some(sid) = sid else { return Ok(None) };
        let key = Key::new(h, p, sid);
        let (state, key) = self.storage(move |db| Ok((db.lookup(&key)?, key))).await?;
        let state = if matches!(state, Lookup::Refresh) {
            let mut finished = self.join_refresh(p, key.clone());
            finished.changed().await.context("session renewal failed")?;
            // Read the committed record even for the leader. A concurrent
            // logout, idle expiry or policy change must win over this request.
            self.storage(move |db| db.lookup(&key)).await?
        } else {
            state
        };
        match state {
            Lookup::Missing => Ok(None),
            Lookup::Ready(identity) => Ok(Some(identity)),
            Lookup::Unavailable | Lookup::Refresh => bail!("renewal unavailable"),
        }
    }

    fn join_refresh(self: &Arc<Self>, p: &'static Provider, key: Key) -> watch::Receiver<()> {
        let mut flights = self.renewals.0.lock().unwrap();
        if let Some(rx) = flights.get(&key.id) {
            return rx.clone();
        }
        let (tx, rx) = watch::channel(());
        flights.insert(key.id.clone(), rx.clone());
        drop(flights);
        let flight = Flight {
            auth: self.clone(),
            id: key.id.clone(),
        };
        tokio::spawn(async move {
            let result = flight.auth.refresh(p, key).await;
            drop(flight);
            if result.is_ok() {
                let _ = tx.send(());
            } else {
                log::warn!(target: "gate::auth", "provider={} stage=renewal outcome=failed", p.name);
            }
        });
        rx
    }

    async fn refresh(&self, p: &Provider, key: Key) -> Result<()> {
        let (candidate, key) = self.storage(move |db| Ok((db.renewal(&key)?, key))).await?;
        let Some((mut session, mut sealed)) = candidate else {
            return Ok(());
        };
        let cipher = &self.issuers[p.name].grants;
        let Ok(mut grant) = cipher.open(&key, &mut sealed) else {
            // A changed client secret makes the previous grant unreadable.
            return self.end_session(p, key).await;
        };
        let response =
            tokio::time::timeout(Duration::from_secs(10), self.exchange(p, &grant, &session))
                .await
                .unwrap_or(Exchange::Unavailable);
        let rotated = match response {
            Exchange::Renewed(claims, replacement) => {
                session.identity.groups = claims.groups;
                session.renew(now(), claims.expires, p.session.refresh_before);
                // OAuth allows the issuer to omit a replacement refresh token.
                if let Some(token) = replacement {
                    grant.token = token;
                    Some(cipher.seal(&key, &grant)?)
                } else {
                    None
                }
            }
            Exchange::Rejected => return self.end_session(p, key).await,
            Exchange::Unavailable => {
                // Do not fan out retries when discovery or the issuer is down.
                // Only a still-valid identity can be served during this interval.
                log::warn!(target: "gate::auth", "provider={} stage=renewal outcome=unavailable", p.name);
                session.refresh_at = Some(now() + 3);
                None
            }
        };
        self.storage(move |db| db.finish_refresh(&key, &session, rotated.as_deref()))
            .await
    }

    async fn end_session(&self, p: &Provider, key: Key) -> Result<()> {
        log::info!(target: "gate::auth", "provider={} stage=renewal outcome=rejected", p.name);
        self.storage(move |db| db.logout(&key.id)).await
    }

    async fn exchange(&self, p: &Provider, grant: &Grant, session: &Session) -> Exchange {
        let Ok(client) = self.client(p).await else {
            return Exchange::Unavailable;
        };
        let Ok(request) = client.exchange_refresh_token(&grant.token) else {
            return Exchange::Unavailable;
        };
        let tokens = match request.request_async(&self.http).await {
            Ok(tokens) => tokens,
            Err(RequestTokenError::ServerResponse(err))
                if matches!(err.error(), CoreErrorResponseType::InvalidGrant) =>
            {
                return Exchange::Rejected;
            }
            Err(_) => return Exchange::Unavailable,
        };
        // OIDC Core 12.2 permits omission of the nonce on refresh. If present
        // it must still refer to the original login.
        let check_nonce = |nonce: Option<&Nonce>| match nonce {
            Some(n) => (&Nonce::new(grant.nonce.clone())).verify(Some(n)),
            None => Ok(()),
        };
        let Ok(claims) = verify(&client, p, &tokens, check_nonce) else {
            return Exchange::Rejected;
        };
        if tokens
            .refresh_token()
            .is_some_and(|token| token.secret().is_empty())
            || claims.subject != session.identity.subject
            || claims.azp != grant.azp
            || claims
                .auth_time
                .zip(grant.auth_time)
                .is_some_and(|(new, old)| new != old)
            || claims.expires <= now()
        {
            return Exchange::Rejected;
        }
        Exchange::Renewed(claims, tokens.refresh_token().cloned())
    }
}
