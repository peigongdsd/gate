// HTTP/3 terminates on the public UDP port. A private per-listener Unix socket
// sends every accepted request through exactly the same Pingora policy hooks.
use crate::{device, ingress::Plan, model::Listener, tls};
use anyhow::{Context, Result};
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
pub fn socket(l: &Listener) -> PathBuf {
    let index = crate::site::SITE
        .listeners
        .iter()
        .position(|v| v.name == l.name)
        .unwrap();
    PathBuf::from(std::env::var_os("RUNTIME_DIRECTORY").unwrap_or_else(|| "/run/gate".into()))
        .join(format!("h3-{index}.sock"))
}
pub fn bind(plan: &Plan, interface: Option<&str>) -> Result<Vec<quinn::Endpoint>> {
    if !plan.listener.http3 {
        return Ok(Vec::new());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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
        .collect()
}

pub async fn accept(ends: &[quinn::Endpoint], bridge: PathBuf) {
    let bridge: Arc<Path> = bridge.into();
    futures_util::future::join_all(ends.iter().map(|ep| async {
        while let Some(incoming) = ep.accept().await {
            let bridge = bridge.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = serve(conn, bridge).await;
                }
            });
        }
    }))
    .await;
}

pub fn start(plan: &Plan) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let ends = {
        let _guard = rt.enter();
        bind(plan, None)?
    };
    let path = socket(plan.listener);
    std::thread::spawn(move || rt.block_on(accept(&ends, path)));
    Ok(())
}
async fn serve(conn: quinn::Connection, bridge: Arc<Path>) -> Result<()> {
    let sni: Arc<str> = conn
        .handshake_data()
        .context("missing TLS handshake")?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()
        .and_then(|d| d.server_name)
        .context("missing SNI")?
        .into();
    let mut h3 = h3::server::builder()
        .max_field_section_size(32768)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    while let Some(req) = h3.accept().await? {
        let name = sni.clone();
        let bridge = bridge.clone();
        let peer = conn.remote_address().ip();
        tokio::spawn(async move {
            if let Ok((req, stream)) = req.resolve_request().await {
                let _ = forward(req, stream, &bridge, &name, peer).await;
            }
        });
    }
    Ok(())
}
async fn forward(
    req: http::Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    bridge: &Path,
    sni: &str,
    peer: std::net::IpAddr,
) -> Result<()> {
    let Some(authority) = req.uri().authority().cloned() else {
        stream
            .send_response(http::Response::builder().status(400).body(())?)
            .await?;
        stream.finish().await?;
        return Ok(());
    };
    if !authority.host().eq_ignore_ascii_case(sni)
        || req.headers().get("host").is_some_and(|v| {
            !v.as_bytes()
                .eq_ignore_ascii_case(authority.as_str().as_bytes())
        })
        || req.uri().scheme_str() != Some("https")
    {
        stream
            .send_response(http::Response::builder().status(421).body(())?)
            .await?;
        stream.finish().await?;
        return Ok(());
    }
    let (mut send, mut recv) = stream.split();
    let (mut parts, _) = req.into_parts();
    parts.headers.insert("host", authority.as_str().parse()?);
    parts
        .headers
        .insert("x-gate-peer", peer.to_string().parse()?);
    parts.uri = parts
        .uri
        .path_and_query()
        .context("missing request path")?
        .as_str()
        .parse()?;
    parts.version = http::Version::HTTP_11;
    let input = async_stream::try_stream! {
       while let Some(mut b)=recv.recv_data().await?{yield hyper::body::Frame::data(b.copy_to_bytes(b.remaining()));}
       if let Some(t)=recv.recv_trailers().await?{yield hyper::body::Frame::trailers(t);}
    };
    let input = http_body_util::StreamBody::new(input);
    let (mut client, connection) = hyper::client::conn::http1::handshake(
        hyper_util::rt::TokioIo::new(tokio::net::UnixStream::connect(bridge).await?),
    )
    .await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let res = client
        .send_request(http::Request::from_parts(
            parts,
            http_body_util::BodyExt::map_err(input, |e: h3::error::StreamError| e),
        ))
        .await?;
    let (mut parts, mut body) = res.into_parts();
    for name in [
        "connection",
        "keep-alive",
        "upgrade",
        "transfer-encoding",
        "proxy-connection",
    ] {
        parts.headers.remove(name);
    }
    parts.version = http::Version::HTTP_3;
    send.send_response(http::Response::from_parts(parts, ()))
        .await?;
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        match frame.into_data() {
            Ok(b) => send.send_data(b).await?,
            Err(f) => {
                if let Ok(t) = f.into_trailers() {
                    send.send_trailers(t).await?
                }
            }
        }
    }
    send.finish().await?;
    Ok(())
}
