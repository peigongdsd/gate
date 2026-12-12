//! HTTP/3 uses the same listener policy and proxy pipeline as TCP. An
//! endpoint belongs to one binding generation, the proxy to the listener.
mod session;
mod transport;

use crate::{device, ingress::Plan, proxy::Gateway, routing::ListenerHosts, tls};
use anyhow::{Context, Result};
use pingora::{proxy::HttpProxy, server::ShutdownWatch};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    task::JoinSet,
    time::{sleep, timeout},
};

// h3 0.0.8 can retain a stream ID if its resolver is dropped, and Quinn
// 0.11.12 can retain a stopped() waiter after a local reset. Bound both
// by retiring the connection, never by sending FIN on a truncated reply.
const RESET_BUDGET: usize = 64;
const DRAIN_LIMIT: Duration = Duration::from_secs(60);
const IDLE: Duration = Duration::from_secs(30);
const KEEP_ALIVE: Duration = Duration::from_secs(5);

pub struct Endpoints(Vec<quinn::Endpoint>);

impl Drop for Endpoints {
    fn drop(&mut self) {
        for ep in &self.0 {
            ep.close(0u32.into(), b"listener stopped");
        }
    }
}

pub fn bind(plan: &Plan, interface: Option<&str>) -> Result<Endpoints> {
    if !plan.listener.http3 {
        return Ok(Endpoints(Vec::new()));
    }
    let provider = tls::provider()?.clone();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(tls::Resolver(
            plan.cache.clone(),
            plan.hosts.clone(),
        )));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    // Transport silence can be normal during a long poll. Enforce actual
    // application idleness separately in serve(), independent of QUIC PINGs.
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    cfg.transport_config(Arc::new(transport));
    plan.listener
        .binds
        .iter()
        .map(|addr| {
            let sock = device::bind(addr, socket2::Type::DGRAM, interface)?;
            Ok(quinn::Endpoint::new(
                Default::default(),
                Some(cfg.clone()),
                sock.into(),
                Arc::new(quinn::TokioRuntime),
            )?)
        })
        .collect::<Result<_>>()
        .map(Endpoints)
}

impl Endpoints {
    pub async fn accept(&self, plan: &Plan, shutdown: ShutdownWatch) {
        let app = plan.http3.as_ref().expect("HTTP/3 proxy");
        // Unexpected termination of any endpoint retires the entire binding.
        let mut accepting = futures_util::stream::FuturesUnordered::new();
        for ep in &self.0 {
            accepting.push(accept_endpoint(ep, app, &plan.hosts, &shutdown));
        }
        futures_util::StreamExt::next(&mut accepting).await;
    }
}

fn completed(task: std::result::Result<Result<()>, tokio::task::JoinError>) {
    match task {
        Ok(Ok(())) => (),
        Ok(Err(err)) => log::debug!("HTTP/3 stream or connection closed: {err}"),
        Err(err) => log::error!("HTTP/3 task failed: {err}"),
    }
}

async fn accept_endpoint(
    ep: &quinn::Endpoint,
    app: &Arc<HttpProxy<Gateway>>,
    hosts: &Arc<ListenerHosts>,
    shutdown: &ShutdownWatch,
) {
    let mut connections = JoinSet::new();
    let Ok(local) = ep.local_addr() else { return };
    loop {
        tokio::select! {
            Some(result) = connections.join_next(), if !connections.is_empty() => completed(result),
            next = ep.accept() => {
                let Some(incoming) = next else { return };
                let app = app.clone();
                let hosts = hosts.clone();
                let shutdown = shutdown.clone();
                connections.spawn(async move {
                    serve(incoming.await?, local, app, hosts, shutdown).await
                });
            }
        }
    }
}

async fn serve(
    conn: quinn::Connection,
    local: SocketAddr,
    app: Arc<HttpProxy<Gateway>>,
    hosts: Arc<ListenerHosts>,
    shutdown: ShutdownWatch,
) -> Result<()> {
    let sni = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.server_name)
        .context("missing SNI")?;
    let host = hosts.find(&sni).context("unrecognized SNI")?;
    let state = Arc::new(transport::StreamState::default());
    let mut h3 = timeout(
        IDLE,
        h3::server::builder()
            .max_field_section_size(crate::MAX_HEADER_BYTES as u64)
            .build(transport::Transport::new(conn.clone(), state.clone())),
    )
    .await??;
    let mut streams = JoinSet::new();
    while state.resets() < RESET_BUDGET {
        tokio::select! {
            Some(result) = streams.join_next(), if !streams.is_empty() => completed(result),
            _ = conn.closed() => return Ok(()),
            _ = sleep(IDLE), if streams.is_empty() => return Ok(()),
            req = h3.accept() => {
                let Some(req) = req? else { return Ok(()) };
                let stopped = state.take();
                let host = host.clone();
                let app = app.clone();
                let shutdown = shutdown.clone();
                let peer = conn.remote_address();
                streams.spawn(async move {
                    let process = async {
                        let (request, stream) = timeout(IDLE, req.resolve_request()).await??;
                        session::process(&app, &shutdown, request, stream, host, peer, local).await
                    };
                    tokio::pin!(process);
                    tokio::select! {
                        result = &mut process => result,
                        // A clean acknowledgement can race with pool cleanup.
                        result = stopped => match result {
                            Ok(None) => process.await,
                            _ => Ok(()),
                        },
                    }
                });
            }
        }
    }
    // h3 adds this offset to the last accepted ID. GOAWAY identifies
    // the first *unprocessed* request, so use the next stream ID.
    // Only Gate's tasks determine completion: h3 may still hold stale IDs.
    timeout(DRAIN_LIMIT, async {
        h3.shutdown(1).await?;
        while let Some(result) = streams.join_next().await {
            completed(result);
        }
        // Returning drops h3, which immediately closes Quinn. Allow queued
        // FINs and the GOAWAY to reach the peer before that happens.
        let grace = (conn.rtt() * 3).max(Duration::from_secs(1));
        let _ = timeout(grace, conn.closed()).await;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("HTTP/3 drain timed out")?
}
