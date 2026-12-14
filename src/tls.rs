use crate::{
    model::*,
    routing::{BoundHost, ListenerHosts},
    site::SITE,
};
use anyhow::{ensure, Result};
use async_trait::async_trait;
use pingora::{listeners::TlsAccept, protocols::tls::TlsRef};
use rustls::{
    client::{verify_server_cert_signed_by_trust_anchor, verify_server_name},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::ParsedCertificate,
    sign::CertifiedKey,
    RootCertStore,
};
use std::{
    any::Any,
    collections::HashMap,
    fs,
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};
use x509_parser::prelude::{FromDer, X509Certificate};

fn crypto_provider() -> rustls::crypto::CryptoProvider {
    #[expect(
        deprecated,
        reason = "ring alone lacks PQ support, supplied by noq-proto below"
    )]
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .kx_groups
        .insert(0, noq_proto::crypto::rustls::X25519MLKEM768);
    provider
}

pub fn install_provider() -> Result<()> {
    crypto_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("rustls provider already installed"))
}

pub fn provider() -> Result<&'static Arc<rustls::crypto::CryptoProvider>> {
    rustls::crypto::CryptoProvider::get_default()
        .ok_or_else(|| anyhow::anyhow!("rustls provider not initialized"))
}

struct Pair {
    key: Arc<CertifiedKey>,
    valid_from: i64,
    valid_until: i64,
}

pub fn read_chain(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    ensure!(!chain.is_empty(), "empty certificate file: {path}");
    Ok(chain)
}

impl Pair {
    fn load(c: &Certificate, names: impl Iterator<Item = Text>) -> Result<Self> {
        let chain = read_chain(c.chain)?;
        let key = PrivateKeyDer::from_pem_file(c.key)?;
        let provider = provider()?;
        let mut roots = RootCertStore::empty();
        if let Some(bundle) = c.roots {
            for cert in read_chain(bundle)? {
                roots.add(cert)?;
            }
        } else {
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        }
        ensure!(!roots.is_empty(), "empty trust store");
        let leaf = ParsedCertificate::try_from(&chain[0])?;
        verify_server_cert_signed_by_trust_anchor(
            &leaf,
            &roots,
            &chain[1..],
            UnixTime::now(),
            provider.signature_verification_algorithms.all,
        )?;
        for name in names {
            verify_server_name(&leaf, &ServerName::try_from(name)?)?;
        }
        let mut valid_from = i64::MIN;
        let mut valid_until = i64::MAX;
        for cert in &chain {
            let (_, parsed) = X509Certificate::from_der(cert.as_ref())
                .map_err(|_| anyhow::anyhow!("invalid X.509 certificate"))?;
            valid_from = valid_from.max(parsed.validity.not_before.timestamp());
            valid_until = valid_until.min(parsed.validity.not_after.timestamp());
        }
        let key = CertifiedKey::from_der(chain, key, provider)?;
        key.keys_match()?;
        Ok(Self {
            key: Arc::new(key),
            valid_from,
            valid_until,
        })
    }
}
#[derive(Default)]
pub struct Certificates {
    refresh_lock: std::sync::Mutex<()>,
    pairs: RwLock<HashMap<Text, Arc<Pair>>>,
}
impl Certificates {
    pub fn refresh(&self) -> Result<()> {
        let mut errors = Vec::new();
        let mut changes = Vec::new();
        let _guard = self.refresh_lock.lock().unwrap();
        let mut groups = HashMap::new();
        for h in SITE.hosts {
            if let Some(c) = &h.certificate {
                groups
                    .entry((c.chain, c.key, c.roots))
                    .or_insert_with(Vec::new)
                    .push(h);
            }
        }
        for hosts in groups.values() {
            let names = hosts
                .iter()
                .flat_map(|h| std::iter::once(h.name).chain(h.aliases.iter().copied()));
            match Pair::load(hosts[0].certificate.as_ref().unwrap(), names) {
                Ok(pair) => {
                    let pair = Arc::new(pair);
                    changes.extend(hosts.iter().map(|h| (h.name, pair.clone())));
                }
                Err(e) => errors.push(format!("{}: {e}", hosts[0].name)),
            }
        }
        self.pairs.write().unwrap().extend(changes);
        ensure!(errors.is_empty(), "{}", errors.join(", "));
        Ok(())
    }
    pub fn control(self: &Arc<Self>) -> Result<()> {
        let path = control_path();
        if path.exists() {
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(path)?;
        let cache = self.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut cmd = [0];
                if stream.read_exact(&mut cmd).is_ok() {
                    let msg = match cmd[0] {
                        b'R' => match cache.refresh() {
                            Ok(()) => "ok".into(),
                            Err(e) => format!("error {e}"),
                        },
                        b'S' => format!(
                            "loaded TLS hosts: {:?}{}",
                            cache.pairs.read().unwrap().keys().collect::<Vec<_>>(),
                            crate::device::status()
                        ),
                        _ => "error unknown command".into(),
                    };
                    let _ = stream.write_all(msg.as_bytes());
                }
            }
        });
        let cache = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            if let Err(e) = cache.refresh() {
                log::warn!("{e}")
            }
        });
        Ok(())
    }
}
fn control_path() -> PathBuf {
    PathBuf::from(std::env::var_os("RUNTIME_DIRECTORY").unwrap_or_else(|| "/run/gate".into()))
        .join("control.sock")
}
pub fn command(cmd: u8) -> Result<()> {
    let mut c = UnixStream::connect(control_path())?;
    c.set_read_timeout(Some(Duration::from_secs(30)))?;
    c.write_all(&[cmd])?;
    let mut reply = String::new();
    c.read_to_string(&mut reply)?;
    println!("{reply}");
    ensure!(
        !reply.is_empty() && !reply.starts_with("error"),
        "control command failed"
    );
    Ok(())
}
pub fn negotiated(s: &pingora::proxy::Session) -> Option<&BoundHost> {
    if s.is_custom() {
        return s.req_header().extensions.get::<BoundHost>();
    }
    s.digest()?
        .ssl_digest
        .as_ref()?
        .extension
        .get::<BoundHost>()
}

pub struct Handshake(pub Arc<ListenerHosts>);
#[async_trait]
impl TlsAccept for Handshake {
    async fn handshake_complete_callback(
        &self,
        tls: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        Some(Arc::new(self.0.find(tls.server_name()?)?.clone()))
    }
}

pub struct Resolver(pub Arc<Certificates>, pub Arc<ListenerHosts>);
impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate SNI resolver")
    }
}
impl rustls::server::ResolvesServerCert for Resolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let h = self.1.find(hello.server_name()?)?.host;
        let pairs = self.0.pairs.read().ok()?;
        let p = pairs.get(h.name)?;
        let now = UnixTime::now().as_secs() as i64;
        (p.valid_from <= now && now < p.valid_until).then(|| p.key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn prefer_hybrid_and_keep_classical_fallbacks() {
        let provider = crypto_provider();
        let groups: Vec<_> = provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        for group in rustls::crypto::ring::DEFAULT_KX_GROUPS {
            assert!(groups.contains(&group.name()));
        }
    }
}
