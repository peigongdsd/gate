//! The only dependency on Pingora 0.9.1's custom downstream session API.
//! Each request owns one QUIC stream. Reads and writes are driven directly by
//! the proxy, so HTTP/3 flow control applies without an intermediate body pipe.
use super::transport::Bidi;
use crate::{proxy::Gateway, routing::BoundHost};
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use futures_util::{FutureExt, Stream};
use h3::{error::Code, server::RequestStream};
use http::{header, HeaderMap, Version};
use pingora::{
    apps::HttpServerApp,
    http::{RequestHeader, ResponseHeader},
    protocols::{
        http::{
            custom::{server::Session, CustomMessageWrite},
            HttpTask, ServerSession,
        },
        l4::socket::SocketAddr,
        Digest,
    },
    proxy::HttpProxy,
    server::ShutdownWatch,
    Error, ErrorType, Result,
};
use std::{
    future::{pending, Future},
    sync::Arc,
    time::Duration,
};

type Stream3 = RequestStream<Bidi, Bytes>;
type Messages = Box<dyn Stream<Item = Result<Bytes>> + Unpin + Send + Sync>;
const CONNECTION_FIELDS: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

fn strip_connection_fields(headers: &mut HeaderMap) {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in CONNECTION_FIELDS {
        headers.remove(name);
    }
    headers.remove(header::TE);
}

fn content_length(headers: &HeaderMap) -> std::result::Result<Option<u64>, ()> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(value) = lengths.next() else {
        return Ok(None);
    };
    if lengths.next().is_some() || !value.as_bytes().iter().all(u8::is_ascii_digit) {
        return Err(());
    }
    value
        .to_str()
        .map_err(|_| ())?
        .parse()
        .map(Some)
        .map_err(|_| ())
}

pub(super) async fn process(
    app: &Arc<HttpProxy<Gateway>>,
    shutdown: &ShutdownWatch,
    req: http::Request<()>,
    mut stream: Stream3,
    host: BoundHost,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
) -> anyhow::Result<()> {
    let (mut parts, _) = req.into_parts();
    let length = content_length(&parts.headers);
    if parts.uri.scheme_str() != Some("https")
        || parts.uri.authority().is_none()
        || parts.method == http::Method::CONNECT
        || length.is_err()
        || CONNECTION_FIELDS
            .iter()
            .any(|name| parts.headers.contains_key(*name))
        || parts
            .headers
            .get_all(header::TE)
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"trailers"))
    {
        stream.stop_stream(Code::H3_MESSAGE_ERROR);
        stream.stop_sending(Code::H3_MESSAGE_ERROR);
        return Ok(());
    }
    parts.version = Version::HTTP_3;
    parts.extensions.insert(host);
    let mut session = Downstream {
        request: parts.into(),
        response: None,
        stream,
        peer: SocketAddr::Inet(peer),
        local: SocketAddr::Inet(local),
        length: length.unwrap(),
        phase: Phase::Data,
        buffered: None,
        read: 0,
        sent: 0,
        finished: false,
        // A transport keepalive must not let a stalled body or blocked
        // response keep this request alive indefinitely.
        read_timeout: Some(Duration::from_secs(60)),
        write_timeout: Some(Duration::from_secs(60)),
        drain_timeout: Some(Duration::from_secs(60)),
    };
    // FIN often arrives with HEADERS. Detect an empty body without waiting
    // for DATA (e.g. a client may be waiting for 100 Continue). Only a
    // confirmed FIN allows Pingora to omit H1 chunked framing without a length.
    if session.length.unwrap_or(0) == 0 {
        if let Some(first) = session.receive().now_or_never() {
            session.buffered = first?;
        }
    }
    session
        .request
        .set_send_end_stream(session.phase == Phase::Done);
    let downstream = ServerSession::new_custom(Box::new(session));
    app.process_new_http(downstream, shutdown).await;
    Ok(())
}

#[derive(PartialEq)]
enum Phase {
    Data,
    Trailers,
    Done,
}

struct Downstream {
    request: RequestHeader,
    response: Option<Box<ResponseHeader>>,
    stream: Stream3,
    peer: SocketAddr,
    local: SocketAddr,
    length: Option<u64>,
    phase: Phase,
    buffered: Option<Bytes>,
    read: usize,
    sent: usize,
    finished: bool,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    drain_timeout: Option<Duration>,
}

async fn timed<T>(
    limit: Option<Duration>,
    error: ErrorType,
    f: impl Future<Output = Result<T>>,
) -> Result<T> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, f)
            .await
            .map_err(|_| Error::new(error).into_down())?,
        None => f.await,
    }
}

async fn write(
    limit: Option<Duration>,
    f: impl Future<Output = std::result::Result<(), h3::error::StreamError>>,
) -> Result<()> {
    timed(limit, ErrorType::WriteTimedout, async {
        f.await
            .map_err(|e| Error::because(ErrorType::WriteError, "HTTP/3 response", e).into_down())
    })
    .await
}

impl Downstream {
    async fn receive(&mut self) -> Result<Option<Bytes>> {
        let read_error = |e| Error::because(ErrorType::ReadError, "HTTP/3 request", e).into_down();
        if self.phase == Phase::Data {
            if let Some(mut data) = self.stream.recv_data().await.map_err(read_error)? {
                return Ok(Some(data.copy_to_bytes(data.remaining())));
            }
            self.phase = Phase::Trailers;
        }
        if self.phase == Phase::Trailers {
            // Pingora has no request-trailer hook. Consume and discard them,
            // never merge trailing fields into routing or upstream headers.
            self.stream.recv_trailers().await.map_err(read_error)?;
            self.phase = Phase::Done;
        }
        Ok(None)
    }
}

#[async_trait]
impl Session for Downstream {
    fn req_header(&self) -> &RequestHeader {
        &self.request
    }
    fn req_header_mut(&mut self) -> &mut RequestHeader {
        &mut self.request
    }

    async fn read_body_bytes(&mut self) -> Result<Option<Bytes>> {
        let data = match self.buffered.take() {
            Some(data) => Some(data),
            None => timed(self.read_timeout, ErrorType::ReadTimedout, self.receive()).await?,
        };
        self.read += data.as_ref().map_or(0, Bytes::len);
        if self
            .length
            .is_some_and(|n| self.read as u64 > n || (data.is_none() && self.read as u64 != n))
        {
            self.stream.stop_stream(Code::H3_MESSAGE_ERROR);
            return Err(
                Error::explain(ErrorType::ReadError, "HTTP/3 content-length mismatch").into_down(),
            );
        }
        Ok(data)
    }

    async fn read_body_or_idle(&mut self, no_body_expected: bool) -> Result<Option<Bytes>> {
        if no_body_expected || self.is_body_done() {
            // The enclosing task monitors STOP_SENDING and connection loss.
            pending().await
        } else {
            self.read_body_bytes().await
        }
    }

    async fn drain_request_body(&mut self) -> Result<()> {
        timed(self.drain_timeout, ErrorType::ReadTimedout, async {
            while self.read_body_bytes().await?.is_some() {}
            Ok(())
        })
        .await
    }

    fn is_body_done(&mut self) -> bool {
        self.phase == Phase::Done
    }
    fn is_body_empty(&mut self) -> bool {
        self.is_body_done() && self.read == 0
    }
    fn body_bytes_sent(&self) -> usize {
        self.sent
    }
    fn body_bytes_read(&self) -> usize {
        self.read
    }

    async fn write_response_header(
        &mut self,
        mut resp: Box<ResponseHeader>,
        end: bool,
    ) -> Result<()> {
        if resp.status == 101 || self.response.is_some() {
            return Err(Error::explain(
                ErrorType::InvalidHTTPHeader,
                "unexpected HTTP/3 response",
            ));
        }
        resp.set_version(Version::HTTP_3);
        let mut parts = resp.as_owned_parts();
        strip_connection_fields(&mut parts.headers);
        write(
            self.write_timeout,
            self.stream
                .send_response(http::Response::from_parts(parts, ())),
        )
        .await?;
        if !resp.status.is_informational() {
            self.response = Some(resp);
            if end {
                self.finish().await?;
            }
        }
        Ok(())
    }

    async fn write_response_header_ref(&mut self, resp: &ResponseHeader, end: bool) -> Result<()> {
        self.write_response_header(Box::new(resp.clone()), end)
            .await
    }

    async fn write_body(&mut self, data: Bytes, end: bool) -> Result<()> {
        if !data.is_empty() {
            let size = data.len();
            write(self.write_timeout, self.stream.send_data(data)).await?;
            self.sent += size;
        }
        if end {
            self.finish().await?;
        }
        Ok(())
    }

    async fn write_trailers(&mut self, mut trailers: HeaderMap) -> Result<()> {
        strip_connection_fields(&mut trailers);
        trailers.remove(header::CONTENT_LENGTH);
        write(self.write_timeout, self.stream.send_trailers(trailers)).await?;
        self.finish().await
    }

    async fn response_duplex_vec(&mut self, tasks: Vec<HttpTask>) -> Result<bool> {
        for task in tasks {
            match task {
                HttpTask::Header(h, end) => self.write_response_header(h, end).await?,
                HttpTask::Body(data, end) => self.write_body(data.unwrap_or_default(), end).await?,
                HttpTask::Trailer(Some(h)) => self.write_trailers(*h).await?,
                HttpTask::Trailer(None) | HttpTask::Done => self.finish().await?,
                HttpTask::Failed(err) => return Err(err),
                HttpTask::UpgradedBody(..) => {
                    return Err(Error::explain(
                        ErrorType::InternalError,
                        "H1 upgrade on HTTP/3",
                    ))
                }
            }
        }
        Ok(self.finished)
    }

    async fn finish(&mut self) -> Result<()> {
        if !self.finished {
            let Some(response) = &self.response else {
                return Err(Error::explain(
                    ErrorType::WriteError,
                    "missing final HTTP/3 headers",
                ));
            };
            if self.request.method != http::Method::HEAD
                && !matches!(response.status.as_u16(), 204 | 304)
                && content_length(&response.headers)
                    .is_ok_and(|n| n.is_some_and(|n| n != self.sent as u64))
            {
                return Err(Error::explain(
                    ErrorType::WriteError,
                    "incomplete HTTP/3 response",
                ));
            }
            write(self.write_timeout, self.stream.finish()).await?;
            self.finished = true;
        }
        Ok(())
    }

    async fn shutdown(&mut self, _: u32, _: &str) {
        if !self.finished {
            self.stream.stop_stream(Code::H3_INTERNAL_ERROR);
        }
    }

    fn set_read_timeout(&mut self, t: Option<Duration>) {
        self.read_timeout = t;
    }
    fn get_read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }
    fn set_write_timeout(&mut self, t: Option<Duration>) {
        self.write_timeout = t;
    }
    fn get_write_timeout(&self) -> Option<Duration> {
        self.write_timeout
    }
    fn set_total_drain_timeout(&mut self, t: Option<Duration>) {
        self.drain_timeout = t;
    }
    fn get_total_drain_timeout(&self) -> Option<Duration> {
        self.drain_timeout
    }

    fn response_written(&self) -> Option<&ResponseHeader> {
        self.response.as_deref()
    }
    fn request_summary(&self) -> String {
        format!("{} HTTP/3", self.request.method)
    }
    fn client_addr(&self) -> Option<&SocketAddr> {
        Some(&self.peer)
    }
    fn server_addr(&self) -> Option<&SocketAddr> {
        Some(&self.local)
    }
    fn digest(&self) -> Option<&Digest> {
        None
    }
    fn digest_mut(&mut self) -> Option<&mut Digest> {
        None
    }
    fn pseudo_raw_h1_request_header(&self) -> Bytes {
        Bytes::new()
    }

    // Gate only retries connection establishment. A consumed body cannot be replayed.
    fn enable_retry_buffering(&mut self) {}
    fn retry_buffer_truncated(&self) -> bool {
        self.read != 0
    }
    fn get_retry_buffer(&self) -> Option<Bytes> {
        None
    }

    // No out-of-band messages on a standard HTTP request stream.
    async fn finish_custom(&mut self) -> Result<()> {
        Ok(())
    }
    fn take_custom_message_reader(&mut self) -> Option<Messages> {
        None
    }
    fn take_custom_message_writer(&mut self) -> Option<Box<dyn CustomMessageWrite>> {
        None
    }
    fn restore_custom_message_reader(&mut self, _: Messages) -> Result<()> {
        Err(Error::new(ErrorType::InternalError))
    }
    fn restore_custom_message_writer(&mut self, _: Box<dyn CustomMessageWrite>) -> Result<()> {
        Err(Error::new(ErrorType::InternalError))
    }
}
