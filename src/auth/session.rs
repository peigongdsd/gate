//! Lifetime decisions for one browser session. Only a verified ID token can
//! advance valid_until. Activity and token rotation never move the hard limit.
use super::{binding, hash, Identity};
use crate::model::{Host, Provider, SessionPolicy};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub(super) struct Key {
    pub id: String,
    pub site: String,
    pub policy: SessionPolicy,
}

impl Key {
    pub fn new(h: &Host, p: &Provider, sid: &str) -> Self {
        Self {
            id: hash(sid),
            site: binding(h, p),
            policy: p.session,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Session {
    pub identity: Identity,
    pub started: i64,
    pub valid_until: i64,
    pub refresh_at: Option<i64>,
}

pub(super) enum Lookup {
    Missing,
    Ready(Identity),
    Refresh,
    Unavailable,
}

impl Session {
    pub fn new(identity: Identity, started: i64, valid_until: i64, before: Option<i64>) -> Self {
        let mut session = Self {
            identity,
            started,
            valid_until,
            refresh_at: None,
        };
        session.renew(started, valid_until, before);
        session
    }

    pub fn renew(&mut self, now: i64, valid_until: i64, before: Option<i64>) {
        self.valid_until = valid_until;
        // A provider can issue tokens shorter than the configured lead time.
        // Never schedule an immediate refresh loop.
        self.refresh_at = before.map(|lead| valid_until - lead.min((valid_until - now) / 2));
    }

    pub fn due(&self, policy: SessionPolicy, now: i64) -> bool {
        policy.refresh_before.is_some() && self.refresh_at.is_some_and(|at| now >= at)
    }

    pub fn lookup(self, policy: SessionPolicy, now: i64) -> Lookup {
        if self.due(policy, now) {
            Lookup::Refresh
        } else if now < self.valid_until {
            Lookup::Ready(self.identity)
        } else if policy.refresh_before.is_some() && self.refresh_at.is_some() {
            // Still in the short retry interval after an issuer outage.
            Lookup::Unavailable
        } else {
            Lookup::Missing
        }
    }
}
