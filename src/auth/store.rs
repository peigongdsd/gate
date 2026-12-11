use super::{binding, hash, now, random, Identity, Pending, CALLBACK};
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
const SESSIONS: TableDefinition<&str, (&str, i64, i64, &[u8])> =
    TableDefinition::new("sessions_v1");
const IDLE: i64 = 1800;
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
        let tx = db.begin_write()?;
        tx.open_table(LOGINS)?;
        tx.open_table(SESSIONS)?;
        tx.commit()?;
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
                        let (site, expires, old_seen, identity) = entry.value();
                        let site = site.to_owned();
                        let identity = identity.to_vec();
                        entry.insert((
                            site.as_str(),
                            expires,
                            old_seen.max(seen),
                            identity.as_slice(),
                        ))?;
                    }
                }
                if matches!(reason, Flush::Prune) {
                    // Use the snapshot time even when writing the batch took a long time.
                    sessions.retain(|_, (_, exp, seen, _)| exp > cutoff && seen > cutoff - IDLE)?;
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
        id: &str,
        site: &str,
        identity: &Identity,
        expires: i64,
    ) -> Result<()> {
        let tx = self.db.begin_write()?;
        let data = serde_json::to_vec(identity)?;
        ensure!(
            tx.open_table(SESSIONS)?
                .insert(hash(id).as_str(), (site, expires, now(), data.as_slice()))?
                .is_none(),
            "duplicate session"
        );
        tx.commit()?;
        Ok(())
    }

    pub fn identity(&self, token: &str, site: &str) -> Result<Option<Identity>> {
        let id = hash(token);
        // Sample pending activity before opening the database snapshot. A
        // timestamp already removed from the map is visible in the next read.
        let pending = self.touches.read().unwrap().get(&id).copied();
        let (identity, seen, t) = {
            let tx = self.db.begin_read()?;
            let sessions = tx.open_table(SESSIONS)?;
            let Some(record) = sessions.get(id.as_str())? else {
                return Ok(None);
            };
            let (owner, expires, seen, data) = record.value();
            let t = now();
            let seen = pending.unwrap_or(seen).max(seen);
            if owner != site || expires <= t || seen <= t - IDLE {
                return Ok(None);
            }
            (serde_json::from_slice(data)?, seen, t)
        };
        if seen < t && !self.try_touch(&id, t) {
            self.flush(Flush::Pressure { id: &id, seen: t })?;
        }
        Ok(Some(identity))
    }

    pub fn logout(&self, token: &str) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(SESSIONS)?.remove(hash(token).as_str())?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::backends::InMemoryBackend;

    fn fixture() -> Result<(Store, i64)> {
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let store = Store {
            db,
            touches: Default::default(),
        };
        let user = Identity {
            subject: "operator".into(),
            issuer: "demo".into(),
            groups: vec![],
            csrf: "fixture".into(),
        };
        let data = serde_json::to_vec(&user)?;
        let t = now();
        let tx = store.db.begin_write()?;
        tx.open_table(LOGINS)?;
        {
            let mut rows = tx.open_table(SESSIONS)?;
            for (id, expires, seen) in [
                ("live", t + 600, t - 10),
                ("logout", t + 600, t - 10),
                ("idle", t + 600, t - IDLE),
                ("expired", t, t),
            ] {
                rows.insert(hash(id).as_str(), ("app", expires, seen, data.as_slice()))?;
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
        store.logout("logout")?;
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
