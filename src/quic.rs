//! HTTP/3 uses the same listener policy and proxy pipeline as TCP. An
//! endpoint belongs to one binding generation, the proxy to the listener.
mod session;
mod transport;

use crate::{device, ingress::Plan, proxy::Gateway, routing::ListenerHosts, tls};
use anyhow::{Context, Result};
use pingora::{proxy::HttpProxy, server::ShutdownWatch};
use std::{net::SocketAddr, sync::Arc};
use tokio::task::JoinSet;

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
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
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
    let cancel = transport::Cancellation::default();
    let mut h3 = h3::server::builder()
        .max_field_section_size(crate::MAX_HEADER_BYTES as u64)
        .build(transport::Transport::new(conn.clone(), cancel.clone()))
        .await?;
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = streams.join_next(), if !streams.is_empty() => completed(result),
            _ = conn.closed() => break,
            req = h3.accept() => {
                let Some(req) = req? else { break };
                let stopped = cancel.take();
                let host = host.clone();
                let app = app.clone();
                let shutdown = shutdown.clone();
                let peer = conn.remote_address();
                streams.spawn(async move {
                    let process = async {
                        let (request, stream) = req.resolve_request().await?;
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
    Ok(())
}
