use super::session::{Key, Lookup, Session};
use super::{binding, hash, now, random, Pending, CALLBACK};
use crate::{model::Provider, site::SITE};
use anyhow::{ensure, Context, Result};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

// Keys are hashes of high-entropy browser tokens. Payloads are private to Gate.
const LOGINS: TableDefinition<&str, (&str, i64, &[u8])> = TableDefinition::new("logins_v1");
const LEGACY: TableDefinition<&str, (&str, i64, i64, &[u8])> = TableDefinition::new("sessions_v1");
const LEGACY_IDLE: i64 = 1800;
// Binding, absolute expiry, last seen, idle limit, serialized identity and deadlines.
const SESSIONS: TableDefinition<&str, (&str, i64, i64, i64, &[u8])> =
    TableDefinition::new("sessions_v2");
// Keep encrypted grants off the hot read and activity-flush paths.
const GRANTS: TableDefinition<&str, &[u8]> = TableDefinition::new("oidc_grants_v1");
const MAX_TOUCHES: usize = 256;
const MAX_LOGINS: u64 = 4096;

enum Flush<'a> {
    Periodic,
    Prune,
    Pressure { id: &'a str, seen: i64 },
}

pub(super) struct Store {
    db: Database,
    touches: RwLock<HashMap<String, i64>>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        let db = Database::create(path)?;
        Self::initialize(&db)?;
        let store = Arc::new(Self {
            db,
            touches: Default::default(),
        });
        let weak = Arc::downgrade(&store);
        std::thread::Builder::new()
            .name("gate-session-flush".into())
            .spawn(move || {
                let mut last_prune = Instant::now();
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let Some(store) = weak.upgrade() else { break };
                    let prune = last_prune.elapsed() >= Duration::from_secs(300);
                    let reason = if prune { Flush::Prune } else { Flush::Periodic };
                    match store.flush(reason) {
                        Ok(()) if prune => last_prune = Instant::now(),
                        Err(err) => log::error!("session store maintenance: {err}"),
                        _ => (),
                    }
                }
            })?;
        Ok(store)
    }

    fn initialize(db: &Database) -> Result<()> {
        let tx = db.begin_write()?;
        tx.open_table(LOGINS)?;
        tx.open_table(GRANTS)?;
        {
            let mut sessions = tx.open_table(SESSIONS)?;
            let mut legacy = tx.open_table(LEGACY)?;
            let t = now();
            // Move live v0.3 sessions once, preserving their original limits.
            // They cannot acquire a refresh token until the next login.
            for row in legacy.extract_if(.., |_, _| true)? {
                let (key, row) = row?;
                let (owner, exp, seen, data) = row.value();
                if exp > t && seen > t - LEGACY_IDLE {
                    let identity = serde_json::from_slice(data)?;
                    let session = Session::new(identity, seen, exp, None);
                    let data = serde_json::to_vec(&session)?;
                    sessions.insert(
                        key.value(),
                        (owner, exp, seen, LEGACY_IDLE, data.as_slice()),
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn try_touch(&self, id: &str, seen: i64) -> bool {
        let mut pending = self.touches.write().unwrap();
        if let Some(latest) = pending.get_mut(id) {
            *latest = (*latest).max(seen);
        } else if pending.len() < MAX_TOUCHES {
            pending.insert(id.to_owned(), seen);
        } else {
            return false;
        }
        true
    }

    fn flush(&self, reason: Flush<'_>) -> Result<()> {
        if matches!(reason, Flush::Periodic) && self.touches.read().unwrap().is_empty() {
            return Ok(());
        }
        // Serialize flushes with redb's writer. A previous commit may have made
        // room while the request was waiting, so check the bound again.
        let tx = self.db.begin_write()?;
        let overflow = match reason {
            Flush::Pressure { id, seen } => {
                if self.try_touch(id, seen) {
                    return Ok(());
                }
                Some((id, seen))
            }
            _ => None,
        };
        self.with_batch(|batch, cutoff| {
            {
                let mut sessions = tx.open_table(SESSIONS)?;
                let updates = batch.iter().map(|(id, &seen)| (id.as_str(), seen));
                for (id, seen) in updates.chain(overflow) {
                    // Only update an existing record. A concurrent logout always wins.
                    if let Some(mut entry) = sessions.get_mut(id)? {
                        let (site, expires, old_seen, idle, identity) = entry.value();
                        let site = site.to_owned();
                        let identity = identity.to_vec();
                        entry.insert((
                            site.as_str(),
                            expires,
                            old_seen.max(seen),
                            idle,
                            identity.as_slice(),
                        ))?;
                    }
                }
                if matches!(reason, Flush::Prune) {
                    // Use the snapshot time even when writing the batch took a long time.
                    let mut grants = tx.open_table(GRANTS)?;
                    for row in sessions.extract_if(.., |_, (_, exp, seen, idle, _)| {
                        exp <= cutoff || seen <= cutoff - idle
                    })? {
                        grants.remove(row?.0.value())?;
                    }
                    tx.open_table(LOGINS)?
                        .retain(|_, (_, exp, _)| exp > cutoff)?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    fn with_batch(
        &self,
        persist: impl FnOnce(&HashMap<String, i64>, i64) -> Result<()>,
    ) -> Result<()> {
        let (cutoff, batch) = {
            let pending = self.touches.read().unwrap();
            (now(), pending.clone())
        };
        // Keep the snapshot visible until it is durable. A failed write leaves
        // it pending, and newer timestamps belong to the next batch.
        persist(&batch, cutoff)?;
        self.touches
            .write()
            .unwrap()
            .retain(|id, seen| batch.get(id) != Some(seen));
        Ok(())
    }

    pub fn start(&self, state: String, site: String, pending: Pending) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut logins = tx.open_table(LOGINS)?;
            let t = now();
            if logins.len()? >= MAX_LOGINS {
                logins.retain(|_, (_, exp, _)| exp > t)?;
                ensure!(logins.len()? < MAX_LOGINS, "login transaction limit");
            }
            let data = serde_json::to_vec(&pending)?;
            let old = logins.insert(
                hash(&state).as_str(),
                (site.as_str(), t + 300, data.as_slice()),
            )?;
            ensure!(old.is_none(), "duplicate login token");
        }
        tx.commit()?;
        Ok(())
    }

    pub fn handoff(&self, p: &Provider, state: &str, code: String) -> Result<String> {
        let ticket = random();
        let tx = self.db.begin_write()?;
        let origin = {
            let mut logins = tx.open_table(LOGINS)?;
            let record = logins
                .remove(hash(state).as_str())?
                .context("unknown state")?;
            let (site, exp, data) = record.value();
            ensure!(exp > now(), "expired state");
            let host = SITE
                .hosts
                .iter()
                .find(|h| binding(h, p) == site)
                .context("unknown login origin")?;
            let mut pending: Pending = serde_json::from_slice(data)?;
            ensure!(pending.code.is_none(), "expected original login state");
            pending.code = Some(code);
            let data = serde_json::to_vec(&pending)?;
            let site = site.to_owned();
            drop(record);
            let old = logins.insert(
                hash(&ticket).as_str(),
                (site.as_str(), exp, data.as_slice()),
            )?;
            ensure!(old.is_none(), "duplicate ticket");
            host.origin
        };
        tx.commit()?;
        Ok(format!("{origin}{CALLBACK}?ticket={ticket}"))
    }

    pub fn consume(&self, token: &str, site: &str, browser: &str, shared: bool) -> Result<Pending> {
        let tx = self.db.begin_write()?;
        let pending = {
            let mut logins = tx.open_table(LOGINS)?;
            let record = logins
                .remove(hash(token).as_str())?
                .context("unknown login")?;
            let (owner, exp, data) = record.value();
            ensure!(site == owner && exp > now(), "invalid login");
            let pending: Pending = serde_json::from_slice(data)?;
            ensure!(
                pending.code.is_some() == shared && pending.browser == hash(browser),
                "invalid browser or callback"
            );
            pending
        };
        tx.commit()?;
        Ok(pending)
    }

    pub fn create_session(
        &self,
        key: &Key,
        session: &Session,
        expires: i64,
        grant: Option<&[u8]>,
    ) -> Result<()> {
        let tx = self.db.begin_write()?;
        let data = serde_json::to_vec(session)?;
        ensure!(
            tx.open_table(SESSIONS)?
                .insert(
                    key.id.as_str(),
                    (
                        key.site.as_str(),
                        expires,
                        session.started,
                        key.policy.idle,
                        data.as_slice()
                    )
                )?
                .is_none(),
            "duplicate session"
        );
        if let Some(grant) = grant {
            tx.open_table(GRANTS)?.insert(key.id.as_str(), grant)?;
        }
        tx.commit()?;
        Ok(())
    }

    // Sample pending activity before opening the database snapshot. A
    // timestamp already removed from the map is visible in the next read.
    fn active(&self, key: &Key) -> Result<Option<(Session, i64)>> {
        let pending = self.touches.read().unwrap().get(&key.id).copied();
        let tx = self.db.begin_read()?;
        let sessions = tx.open_table(SESSIONS)?;
        let Some(record) = sessions.get(key.id.as_str())? else {
            return Ok(None);
        };
        let (owner, expires, seen, idle, data) = record.value();
        let t = now();
        let seen = pending.unwrap_or(seen).max(seen);
        if owner != key.site || expires <= t || seen <= t - idle.min(key.policy.idle) {
            return Ok(None);
        }
        let session: Session = serde_json::from_slice(data)?;
        if session.started <= t - key.policy.max_age {
            return Ok(None);
        }
        Ok(Some((session, seen)))
    }

    pub fn lookup(&self, key: &Key) -> Result<Lookup> {
        let Some((session, seen)) = self.active(key)? else {
            return Ok(Lookup::Missing);
        };
        let t = now();
        let result = session.lookup(key.policy, t);
        if matches!(result, Lookup::Ready(_)) && seen < t && !self.try_touch(&key.id, t) {
            self.flush(Flush::Pressure {
                id: &key.id,
                seen: t,
            })?;
        }
        Ok(result)
    }

    // Local sign-out must work even when the issuer is unavailable. Never
    // use this path to authorize an application request.
    pub fn logout_csrf(&self, key: &Key) -> Result<Option<String>> {
        Ok(self.active(key)?.map(|(s, _)| s.identity.csrf))
    }

    pub fn renewal(&self, key: &Key) -> Result<Option<(Session, Vec<u8>)>> {
        // A concurrent refresh may have finished since the first lookup.
        let Some((session, _)) = self.active(key)? else {
            return Ok(None);
        };
        if !session.due(key.policy, now()) {
            return Ok(None);
        }
        let tx = self.db.begin_read()?;
        let grants = tx.open_table(GRANTS)?;
        let Some(grant) = grants.get(key.id.as_str())? else {
            return Ok(None);
        };
        Ok(Some((session, grant.value().to_vec())))
    }

    // The session and a rotated grant commit together. Never insert a session
    // that was logged out or pruned while the token request was in flight.
    pub fn finish_refresh(
        &self,
        key: &Key,
        session: &Session,
        rotated: Option<&[u8]>,
    ) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut sessions = tx.open_table(SESSIONS)?;
            let Some(mut entry) = sessions.get_mut(key.id.as_str())? else {
                return Ok(());
            };
            let (owner, expires, seen, idle, _) = entry.value();
            let t = now();
            let seen = self
                .touches
                .read()
                .unwrap()
                .get(&key.id)
                .copied()
                .unwrap_or(seen)
                .max(seen);
            if owner != key.site
                || expires <= t
                || seen <= t - idle.min(key.policy.idle)
                || session.started <= t - key.policy.max_age
            {
                return Ok(());
            }
            let data = serde_json::to_vec(session)?;
            entry.insert((key.site.as_str(), expires, seen, idle, data.as_slice()))?;
            if let Some(grant) = rotated {
                tx.open_table(GRANTS)?.insert(key.id.as_str(), grant)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn logout(&self, id: &str) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(SESSIONS)?.remove(id)?;
        tx.open_table(GRANTS)?.remove(id)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Identity;
    use crate::model::SessionPolicy;
    use redb::backends::InMemoryBackend;

    fn key(token: &str, site: &str) -> Key {
        Key {
            id: hash(token),
            site: site.into(),
            policy: SessionPolicy {
                max_age: 3600,
                idle: LEGACY_IDLE,
                refresh_before: Some(120),
            },
        }
    }
    impl Store {
        fn identity(&self, token: &str, site: &str) -> Result<Option<Identity>> {
            Ok(match self.lookup(&key(token, site))? {
                Lookup::Ready(identity) => Some(identity),
                Lookup::Missing => None,
                _ => panic!("unexpected renewal"),
            })
        }
    }

    fn user() -> Identity {
        Identity {
            subject: "operator".into(),
            issuer: "demo".into(),
            groups: vec![],
            csrf: "fixture".into(),
        }
    }

    #[test]
    fn legacy_sessions_keep_their_limits_and_move_once() -> Result<()> {
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let t = now();
        let data = serde_json::to_vec(&user())?;
        let tx = db.begin_write()?;
        {
            let mut rows = tx.open_table(LEGACY)?;
            for (id, expiry, seen) in [
                ("current", t + 600, t - 10),
                ("stale", t + 600, t - LEGACY_IDLE),
                ("old", t - 1, t),
            ] {
                rows.insert(hash(id).as_str(), ("app", expiry, seen, data.as_slice()))?;
            }
        }
        tx.commit()?;
        Store::initialize(&db)?;
        Store::initialize(&db)?;
        let store = Store {
            db,
            touches: Default::default(),
        };
        let tx = store.db.begin_read()?;
        assert!(tx.open_table(LEGACY)?.is_empty()?);
        assert!(tx.open_table(GRANTS)?.is_empty()?);
        let rows = tx.open_table(SESSIONS)?;
        assert_eq!(rows.len()?, 1);
        let row = rows.get(hash("current").as_str())?.unwrap();
        let (_, exp, seen, idle, _) = row.value();
        assert_eq!((exp, seen, idle), (t + 600, t - 10, LEGACY_IDLE));
        assert!(store.identity("current", "app")?.is_some());
        Ok(())
    }

    #[test]
    fn session_renewal_obeys_idle_absolute_and_logout_limits() -> Result<()> {
        let (store, t) = fixture()?;
        let mut session = Session::new(user(), t - 60, t - 1, Some(120));
        let active = key("renew", "app");
        store.create_session(&active, &session, t + 30, Some(b"first"))?;
        assert!(matches!(store.lookup(&active)?, Lookup::Refresh));
        assert!(store.renewal(&key("renew", "other"))?.is_none());
        assert_eq!(store.renewal(&active)?.unwrap().1, b"first");
        let mut shorter = active.clone();
        shorter.policy.max_age = 60;
        assert!(matches!(store.lookup(&shorter)?, Lookup::Missing));
        shorter.policy = SessionPolicy {
            idle: 60,
            ..active.policy
        };
        assert!(matches!(store.lookup(&shorter)?, Lookup::Missing));
        // The deadline cannot move even if the replacement token lasts longer.
        session.renew(t, t + 3600, Some(120));
        store.finish_refresh(&active, &session, Some(b"next"))?;
        assert!(matches!(store.lookup(&active)?, Lookup::Ready(_)));
        store.flush(Flush::Prune)?;
        let tx = store.db.begin_read()?;
        let id = active.id.as_str();
        assert_eq!(tx.open_table(SESSIONS)?.get(id)?.unwrap().value().1, t + 30);
        assert_eq!(tx.open_table(GRANTS)?.get(id)?.unwrap().value(), b"next");
        store.logout(id)?;
        store.finish_refresh(&active, &session, Some(b"late"))?;
        assert!(matches!(store.lookup(&active)?, Lookup::Missing));
        assert!(store.db.begin_read()?.open_table(GRANTS)?.is_empty()?);
        Ok(())
    }

    #[test]
    fn idle_and_expired_sessions_prune_their_grants() -> Result<()> {
        let (store, t) = fixture()?;
        for (id, hard, idle) in [("short", t + 600, 30), ("ended", t, 3600)] {
            let mut key = key(id, "app");
            key.policy.idle = idle;
            let session = Session::new(user(), t - 30, t - 1, Some(60));
            store.create_session(&key, &session, hard, Some(b"grant"))?;
            assert!(store.renewal(&key)?.is_none());
            assert!(matches!(store.lookup(&key)?, Lookup::Missing));
        }
        store.flush(Flush::Prune)?;
        assert!(store.db.begin_read()?.open_table(GRANTS)?.is_empty()?);
        Ok(())
    }

    #[test]
    fn renewal_windows_and_retry_deadlines() {
        let policy = key("a", "app").policy;
        let status = |before, t| Session::new(user(), 0, 900, before).lookup(policy, t);
        assert!(matches!(status(Some(120), 779), Lookup::Ready(_)));
        assert!(matches!(status(Some(120), 780), Lookup::Refresh));
        assert!(matches!(status(Some(120), 915), Lookup::Refresh));
        assert!(matches!(status(None, 900), Lookup::Missing));
        let short = || Session::new(user(), 0, 10, Some(120));
        assert!(matches!(short().lookup(policy, 4), Lookup::Ready(_)));
        assert!(matches!(short().lookup(policy, 5), Lookup::Refresh));
        let disabled = SessionPolicy {
            refresh_before: None,
            ..policy
        };
        assert!(matches!(short().lookup(disabled, 10), Lookup::Missing));
        let retry = |t| {
            let mut s = short();
            s.refresh_at = Some(12);
            s.lookup(policy, t)
        };
        assert!(matches!(retry(9), Lookup::Ready(_)));
        assert!(matches!(retry(10), Lookup::Unavailable));
        assert!(matches!(retry(12), Lookup::Refresh));
    }

    fn fixture() -> Result<(Store, i64)> {
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let store = Store {
            db,
            touches: Default::default(),
        };
        let t = now();
        let data = serde_json::to_vec(&Session::new(user(), t - 30, t + 600, None))?;
        let tx = store.db.begin_write()?;
        tx.open_table(LOGINS)?;
        tx.open_table(GRANTS)?;
        {
            let mut rows = tx.open_table(SESSIONS)?;
            for (id, expires, seen) in [
                ("live", t + 600, t - 10),
                ("logout", t + 600, t - 10),
                ("idle", t + 600, t - LEGACY_IDLE),
                ("expired", t, t),
            ] {
                rows.insert(
                    hash(id).as_str(),
                    ("app", expires, seen, LEGACY_IDLE, data.as_slice()),
                )?;
            }
        }
        tx.commit()?;
        Ok((store, t))
    }

    #[test]
    fn activity_flush_preserves_logout_and_expiry() -> Result<()> {
        let (store, t) = fixture()?;
        assert!(store.identity("live", "other")?.is_none());
        assert!(store.identity("idle", "app")?.is_none());
        assert!(store.identity("expired", "app")?.is_none());
        for id in ["live", "live", "logout"] {
            assert!(store.identity(id, "app")?.is_some());
        }
        store.logout(&hash("logout"))?;
        assert_eq!(store.touches.read().unwrap().len(), 2);
        store.flush(Flush::Prune)?;
        assert!(store.touches.read().unwrap().is_empty());
        let tx = store.db.begin_read()?;
        let sessions = tx.open_table(SESSIONS)?;
        assert_eq!(sessions.len()?, 1);
        assert!(sessions.get(hash("live").as_str())?.unwrap().value().2 >= t);
        Ok(())
    }

    #[test]
    fn reads_and_newer_activity_survive_an_in_flight_batch() -> Result<()> {
        let (store, t) = fixture()?;
        let id = hash("idle");
        // The database timestamp alone would expire this session.
        assert!(store.try_touch(&id, t - 1));
        assert!(store.try_touch(&hash("live"), t));
        let writer = store.db.begin_write()?;
        store.with_batch(|batch, _| {
            assert_eq!(batch[&id], t - 1);
            assert!(store.touches.try_write().is_ok());
            std::thread::scope(|scope| {
                scope
                    .spawn(|| -> Result<()> {
                        assert!(store.identity("idle", "app")?.is_some());
                        assert!(store.try_touch(&id, t - 2));
                        Ok(())
                    })
                    .join()
                    .unwrap()
            })?;
            writer.commit()?;
            Ok(())
        })?;
        {
            let pending = store.touches.read().unwrap();
            assert_eq!(pending.len(), 1);
            assert!(pending[&id] >= t);
        }
        store.flush(Flush::Prune)?;
        assert!(store.identity("idle", "app")?.is_some());
        Ok(())
    }

    #[test]
    fn failed_batch_is_retried() -> Result<()> {
        let (store, t) = fixture()?;
        let id = hash("idle");
        assert!(store.try_touch(&id, t));
        assert!(store
            .with_batch(|_, _| anyhow::bail!("write failed"))
            .is_err());
        assert_eq!(store.touches.read().unwrap()[&id], t);
        store.flush(Flush::Periodic)?;
        assert!(store.touches.read().unwrap().is_empty());
        assert!(store.identity("idle", "app")?.is_some());
        Ok(())
    }

    #[test]
    fn full_batch_accepts_updates_and_persists_the_overflow() -> Result<()> {
        let (store, t) = fixture()?;
        for i in 0..MAX_TOUCHES {
            assert!(store.try_touch(&i.to_string(), t - 1));
        }
        assert!(store.try_touch("0", t));
        assert!(!store.try_touch("extra", t));
        assert_eq!(store.touches.read().unwrap().len(), MAX_TOUCHES);
        assert!(store.identity("live", "app")?.is_some());
        assert!(store.touches.read().unwrap().is_empty());
        let tx = store.db.begin_read()?;
        let sessions = tx.open_table(SESSIONS)?;
        assert!(sessions.get(hash("live").as_str())?.unwrap().value().2 >= t);
        assert_eq!(sessions.len()?, 4);
        Ok(())
    }
}
