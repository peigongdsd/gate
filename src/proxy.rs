pub(crate) mod prepared;
mod request;
pub(crate) mod transform;
mod variables;
use crate::{
    auth::{self, Auth},
    model::*,
    routing::{canon, CanonicalPath, Captures, ListenerHosts},
    site::SITE,
};
use async_trait::async_trait;
use http::{header, uri::Authority, HeaderMap, Uri};
use pingora::{
    http::{RequestHeader, ResponseHeader},
    prelude::*,
    proxy::{ProxyHttp, Session},
};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
pub struct Gateway {
    rules: Arc<crate::routes::Rules>,
    listener: &'static Listener,
    hosts: Arc<ListenerHosts>,
    auth: Option<Arc<Auth>>,
    listener_id: usize,
    balancers: Vec<Balancer>,
}

enum Balancer {
    Single(&'static Endpoint),
    RoundRobin {
        endpoints: &'static [Endpoint],
        next: AtomicUsize,
    },
}

impl Balancer {
    fn new(endpoints: &'static [Endpoint]) -> Self {
        match endpoints {
            [] => unreachable!("upstream pools must have at least one endpoint"),
            [only] => Self::Single(only),
            _ => Self::RoundRobin {
                endpoints,
                next: AtomicUsize::new(0),
            },
        }
    }

    fn select(&self) -> &'static Endpoint {
        match self {
            Self::Single(only) => only,
            Self::RoundRobin { endpoints, next } => {
                &endpoints[next.fetch_add(1, Ordering::Relaxed) % endpoints.len()]
            }
        }
    }
}
// Upgraded connections can outlive the session. Retain only the two
// strings used to construct upstream headers.
struct ForwardedIdentity {
    issuer: Text,
    subject: String,
}

/// Credential-free upstream target state stored on `Context` across retries.
/// Secret query assignments live exclusively in `PreparedRoute.query_suffix`
/// and are combined in `upstream_request_filter` on every attempt.
enum TargetBase {
    /// Mode 1 fast path: unchanged path already equal to canonical path; O(1) refcounted reuse.
    Reuse(http::uri::PathAndQuery),
    /// Mode 1 (`QueryPlan::Preserve`): transformed or canonicalized path plus untouched raw query.
    Transparent { path: String, query: Option<String> },
    /// Mode 2 or 3 (`QueryPlan::Edit`): transformed path plus retained incoming query bytes.
    Edited { path: String, retained: Vec<u8> },
}

#[derive(Default)]
pub struct Context {
    metrics: crate::metrics::Observation,
    host: Option<HostId>,
    route: Option<RouteId>,
    pool: Option<PoolId>,
    endpoint: Option<&'static Endpoint>,
    addresses: Option<VecDeque<SocketAddr>>,
    authority: String,
    port: u16,
    target: Option<TargetBase>,
    dynamic: Option<prepared::DynamicValues>,
    user: Option<ForwardedIdentity>,
    auth_cookies: Vec<http::HeaderValue>,
    body: u64,
    protected: bool,
    ws: bool,
}
impl Drop for Context {
    fn drop(&mut self) {
        if crate::metrics::ENABLED {
            self.metrics.outcome = crate::metrics::Outcome::Cancelled;
            self.metrics.finish(self.host, self.route, self.pool, 0);
        }
    }
}
impl Context {
    fn route(&self) -> Option<&'static Route> {
        Some(SITE.hosts[self.host?.0].route(self.route?))
    }
}

fn invalid() -> Box<pingora::Error> {
    pingora::Error::new(ErrorType::HTTPStatus(400))
}

// Check the expanded path before appending the untouched request query.
// Absolute destinations have a separately validated, constant origin.
fn redirect_location(origin: &str, path: &str, query: Option<&str>) -> Option<String> {
    let bare_origin = !origin.is_empty() && path.is_empty();
    if (!bare_origin && !path.starts_with('/'))
        || path.starts_with("//")
        || path.contains(['?', '#', '\\'])
        || path.bytes().any(|b| b <= 32 || b == 127)
        || query.is_some_and(|q| q.contains(['\\', '#']))
    {
        return None;
    }
    match query {
        Some(q) => Some(format!("{origin}{path}?{q}")),
        None => Some(format!("{origin}{path}")),
    }
}

fn assemble_upstream_uri(base: &TargetBase, query_suffix: &[u8]) -> std::result::Result<Uri, u16> {
    match base {
        TargetBase::Reuse(pq) => Ok(Uri::from(pq.clone())),
        TargetBase::Transparent { path, query } => match query {
            None => Uri::try_from(path.as_bytes()).map_err(|_| 400),
            Some(q) => {
                let mut buf = Vec::with_capacity(path.len() + 1 + q.len());
                buf.extend_from_slice(path.as_bytes());
                buf.push(b'?');
                buf.extend_from_slice(q.as_bytes());
                Uri::try_from(buf).map_err(|_| 400)
            }
        },
        TargetBase::Edited { path, retained } => {
            let bytes = transform::assemble_target(
                path.as_bytes(),
                retained,
                query_suffix,
                transform::MAX_TARGET_BYTES,
            )
            .map_err(|e| match e {
                transform::TargetError::InvalidInput => 400u16,
                transform::TargetError::TooLong => 414u16,
            })?;
            // Never echo target bytes (which may contain query credentials) in errors.
            Uri::try_from(bytes).map_err(|_| 400)
        }
    }
}

fn apply_prepared_headers(
    req: &mut RequestHeader,
    prepared: &prepared::PreparedRoute,
    dynamic: Option<&prepared::DynamicValues>,
) -> Result<()> {
    for name in &prepared.remove {
        req.remove_header(name);
    }
    if let Some(origin) = &prepared.origin {
        if req.headers.contains_key(header::ORIGIN) {
            req.insert_header(header::ORIGIN, origin.clone())?;
        }
    }
    for assign in &prepared.set {
        match &assign.value {
            prepared::PreparedHeaderValue::Static(val) => {
                req.insert_header(assign.name.clone(), val.clone())?;
            }
            prepared::PreparedHeaderValue::Dynamic { slot } => {
                let val = dynamic
                    .and_then(|values| values.headers.get(*slot))
                    .ok_or_else(|| pingora::Error::new(ErrorType::InternalError))?;
                req.insert_header(assign.name.clone(), val.clone())?;
            }
        }
    }
    Ok(())
}

fn assemble_prepared_target(
    base: &TargetBase,
    prepared: Option<&prepared::PreparedRoute>,
    dynamic: Option<&prepared::DynamicValues>,
) -> std::result::Result<Uri, u16> {
    let Some(prepared) = prepared else {
        return assemble_upstream_uri(base, b"");
    };
    match &prepared.query {
        prepared::PreparedQuery::Static(suffix) => assemble_upstream_uri(base, suffix),
        prepared::PreparedQuery::Mixed(_) => {
            let dynamic_query = dynamic.map(|values| values.query.as_slice());
            let len = prepared.query_suffix_len(dynamic_query);
            if len > transform::MAX_TARGET_BYTES {
                return Err(if len == usize::MAX { 500 } else { 414 });
            }
            let mut suffix = Vec::with_capacity(len);
            if !prepared.assemble_query_suffix(dynamic_query, &mut suffix) {
                return Err(500);
            }
            assemble_upstream_uri(base, &suffix)
        }
    }
}

fn cookies(h: &HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|x| x.to_str().ok())
        .flat_map(|x| x.split(';'))
        .filter_map(|x| x.trim().split_once('='))
}
fn one_cookie(h: &HeaderMap, key: &str) -> Option<String> {
    let mut vals = cookies(h).filter(|(k, _)| *k == key);
    let v = vals.next()?.1;
    vals.next().is_none().then(|| v.to_owned())
}
pub(crate) fn param(q: &str, key: &str) -> Option<String> {
    let mut pairs = form_urlencoded::parse(q.as_bytes()).filter(|(k, _)| k == key);
    let v = pairs.next()?.1;
    pairs.next().is_none().then(|| v.into_owned())
}
pub(crate) fn advertise(session: &Session, h: &mut ResponseHeader) -> Result<()> {
    if let Some(value) = crate::tls::negotiated(session).and_then(|h| h.alt_svc.as_ref()) {
        h.insert_header("alt-svc", value.clone())?;
    }
    Ok(())
}
pub(crate) async fn reply(
    s: &mut Session,
    status: u16,
    headers: &[(&'static str, &str)],
    body: &str,
) -> Result<bool> {
    let mut h = ResponseHeader::build(status, None)?;
    for &(name, value) in headers {
        h.append_header(name, value)?;
    }
    h.insert_header("cache-control", "no-store")?;
    h.insert_header("referrer-policy", "no-referrer")?;
    if status != 204 && status != 304 {
        h.insert_header("content-length", body.len().to_string())?
    }
    advertise(s, &mut h)?;
    let empty = body.is_empty() || s.req_header().method == "HEAD";
    s.write_response_header(Box::new(h), empty).await?;
    if !empty {
        s.write_response_body(Some(bytes::Bytes::copy_from_slice(body.as_bytes())), true)
            .await?
    }
    Ok(true)
}

async fn unavailable(s: &mut Session, h: &Host, stage: &'static str) -> Result<bool> {
    log::warn!(target: "gate::auth", "host={} stage={stage} outcome=unavailable", h.name);
    reply(s, 503, &[], "").await
}

async fn rejected(s: &mut Session, h: &Host, stage: &'static str) -> Result<bool> {
    log::info!(target: "gate::auth", "host={} stage={stage} outcome=rejected", h.name);
    reply(s, 401, &[], "").await
}

fn application_cookies(headers: &HeaderMap) -> String {
    cookies(headers)
        .filter(|(k, _)| !k.starts_with("__Host-gate-"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

fn application_cookie(v: &&http::HeaderValue) -> bool {
    v.to_str()
        .is_ok_and(|s| !s.trim_start().starts_with("__Host-gate-"))
}

impl Gateway {
    pub fn new(
        listener: &'static Listener,
        hosts: Arc<ListenerHosts>,
        auth: Option<Arc<Auth>>,
        rules: Arc<crate::routes::Rules>,
    ) -> Self {
        Self {
            rules,
            listener,
            hosts,
            auth,
            listener_id: crate::metrics::listener_id(listener),
            balancers: SITE
                .pools
                .iter()
                .map(|p| Balancer::new(p.endpoints))
                .collect(),
        }
    }
    async fn login(&self, s: &mut Session, h: &Host, p: &Provider, target: String) -> Result<bool> {
        let b = one_cookie(&s.req_header().headers, auth::BROWSER);
        let Some(auth) = self.auth.as_ref() else {
            return unavailable(s, h, "missing_auth").await;
        };
        match auth.start(h, p, target, b.as_deref()).await {
            Ok((url, cookie)) => {
                reply(s, 302, &[("location", &url), ("set-cookie", &cookie)], "").await
            }
            Err(_) => unavailable(s, h, "login_start").await,
        }
    }
    async fn auth_endpoint(
        &self,
        s: &mut Session,
        h: &Host,
        p: &Provider,
        path: &str,
    ) -> Result<bool> {
        let Some(a) = self.auth.as_ref() else {
            return unavailable(s, h, "missing_auth").await;
        };
        let req = s.req_header();
        let q = req.uri.query().unwrap_or("");
        match (req.method.as_str(), path) {
            ("GET", "/_gate/oidc/start") => self.login(s, h, p, "/".into()).await,
            ("GET", auth::CALLBACK) => {
                let Some(b) = one_cookie(&req.headers, auth::BROWSER) else {
                    return reply(s, 400, &[], "").await;
                };
                let (state, code) = if p.callback.is_none() {
                    let (Some(state), Some(code)) = (param(q, "state"), param(q, "code")) else {
                        return reply(s, 400, &[], "").await;
                    };
                    (state, Some(code))
                } else {
                    let Some(ticket) = param(q, "ticket") else {
                        return reply(s, 400, &[], "").await;
                    };
                    (ticket, None)
                };
                match a.callback(h, p, state, code, &b).await {
                    Ok((url, cookie)) => {
                        reply(s, 303, &[("location", &url), ("set-cookie", &cookie)], "").await
                    }
                    Err(e)
                        if matches!(
                            e.downcast_ref::<auth::Failure>(),
                            Some(auth::Failure::Unavailable)
                        ) =>
                    {
                        unavailable(s, h, "callback").await
                    }
                    Err(_) => rejected(s, h, "callback").await,
                }
            }
            ("GET" | "POST", "/_gate/oidc/logout") => {
                let sid = one_cookie(&req.headers, auth::SID).unwrap_or_default();
                let expected = match a.logout_csrf(h, p, &sid).await {
                    Ok(Some(i)) => i,
                    Ok(None) => return reply(s, 401, &[], "").await,
                    Err(_) => return unavailable(s, h, "session_read").await,
                };
                if req.method == "GET" {
                    let html = format!(
                        "<form method=post><input type=hidden name=csrf value='{}'>\
                         <button>Sign out</button></form>",
                        expected
                    );
                    let headers = [
                        ("content-type", "text/html; charset=utf-8"),
                        (
                            "content-security-policy",
                            "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
                        ),
                    ];
                    return reply(s, 200, &headers, &html).await;
                }
                if req.headers.get("origin").and_then(|v| v.to_str().ok()) != Some(h.origin) {
                    return reply(s, 403, &[], "").await;
                }
                let mut data = Vec::new();
                while let Some(chunk) = s.read_request_body().await? {
                    if data.len() + chunk.len() > 1024 {
                        return reply(s, 413, &[], "").await;
                    }
                    data.extend_from_slice(&chunk)
                }
                let csrf =
                    param(std::str::from_utf8(&data).unwrap_or(""), "csrf").unwrap_or_default();
                if csrf != expected {
                    return reply(s, 403, &[], "").await;
                }
                if a.logout(&sid).await.is_err() {
                    return unavailable(s, h, "logout").await;
                }
                reply(
                    s,
                    204,
                    &[("set-cookie", &auth::cookie(auth::SID, "", 0))],
                    "",
                )
                .await
            }
            _ => reply(s, 404, &[], "").await,
        }
    }
    fn peer(&self, s: &Session) -> Option<std::net::IpAddr> {
        s.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip())
    }
    pub(super) fn peer_socket(&self, s: &Session) -> Option<std::net::SocketAddr> {
        s.client_addr().and_then(|a| a.as_inet()).copied()
    }
}
// Pingora re-evaluates HTTP/1 persistence when it parses each request.
// None disables reuse, while Some(0) permits an unlimited wait.
fn needs_idle_cap(keepalive: Option<u64>, limit: u64) -> bool {
    keepalive.is_some_and(|seconds| seconds == 0 || seconds > limit)
}

fn apply_websocket_timeout(session: &mut Session, response: &ResponseHeader, timeout: Duration) {
    // was_upgraded() becomes true only after Pingora writes the 101.
    if session.is_upgrade(response) == Some(true) {
        session.set_read_timeout(Some(timeout));
        session.set_write_timeout(Some(timeout));
    }
}

#[async_trait]
impl ProxyHttp for Gateway {
    type CTX = Context;
    fn init_downstream_modules(&self, modules: &mut pingora::modules::http::HttpModules) {
        modules.add_module(
            pingora::modules::http::compression::ResponseCompressionBuilder::enable(
                self.listener.compression,
            ),
        );
    }
    fn new_ctx(&self) -> Context {
        Context::default()
    }
    async fn early_request_filter(&self, s: &mut Session, ctx: &mut Context) -> Result<()> {
        ctx.metrics.begin(self.listener_id);
        // Apply before any local response. Pingora carries the limit to the
        // next request on this socket, independently of the active response.
        let limit = self.listener.http1_idle_seconds;
        if needs_idle_cap(s.get_keepalive(), limit) {
            s.set_keepalive(Some(limit));
        }
        Ok(())
    }
    // Keep callback codes, signed query strings, and user-supplied paths out of the journal.
    fn request_summary(&self, _: &Session, ctx: &Context) -> String {
        format!(
            "listener={} host={} route={}",
            self.listener.name,
            ctx.host.map_or("-", |id| SITE.hosts[id.0].name),
            ctx.route().map_or("-", |r| r.path)
        )
    }
    async fn logging(
        &self,
        session: &mut Session,
        error: Option<&pingora::Error>,
        ctx: &mut Context,
    ) {
        let status = session
            .response_written()
            .map(|h| h.status.as_u16())
            .unwrap_or(0);
        if crate::metrics::ENABLED {
            ctx.metrics.finish(ctx.host, ctx.route, ctx.pool, status);
        }
        if !SITE.access_log {
            return;
        }
        let summary = self.request_summary(session, ctx);
        if let Some(e) = error.filter(|_| ctx.ws && session.was_upgraded()) {
            // The status records the handshake. Never log raw error context or frame data.
            log::info!(target: "gate::access", "{summary} status={status} tunnel_error={} tunnel_source={}", e.reason_str(), e.source_str());
        } else {
            log::info!(target: "gate::access", "{summary} status={status}");
        }
    }
    async fn request_filter(&self, s: &mut Session, ctx: &mut Context) -> Result<bool> {
        self.filter_request(s, ctx).await
    }
    async fn request_body_filter(
        &self,
        session: &mut Session,
        chunk: &mut Option<bytes::Bytes>,
        _: bool,
        ctx: &mut Context,
    ) -> Result<()> {
        // Pingora routes tunnel bytes through this hook after switching protocols.
        if session.was_upgraded() {
            return Ok(());
        }
        let Some(limit) = ctx.route().map(|r| r.max_body).filter(|&n| n != 0) else {
            return Ok(());
        };
        ctx.body = ctx
            .body
            .saturating_add(chunk.as_ref().map_or(0, |b| b.len() as u64));
        if ctx.body > limit {
            return Err(pingora::Error::new(ErrorType::HTTPStatus(413)));
        }
        Ok(())
    }
    async fn upstream_peer(&self, _: &mut Session, ctx: &mut Context) -> Result<Box<HttpPeer>> {
        let pool = ctx.pool.ok_or_else(invalid)?;
        ctx.metrics.resolving(pool);
        let index = pool.0;
        let u = &SITE.pools[index];
        let endpoint = ctx
            .endpoint
            .get_or_insert_with(|| self.balancers[index].select());
        let mut peer = match *endpoint {
            Endpoint::Unix(path) => HttpPeer::new_uds(path, false, String::new())?,
            Endpoint::Tcp(host, port) => {
                let unavailable = || pingora::Error::new(ErrorType::HTTPStatus(503));
                if ctx.addresses.is_none() {
                    let resolved = tokio::time::timeout(
                        Duration::from_secs(u.connect),
                        tokio::net::lookup_host((*host, *port)),
                    )
                    .await
                    .map_err(|_| {
                        ctx.metrics.failed(None);
                        unavailable()
                    })?
                    .map_err(|_| unavailable())?;
                    ctx.addresses = Some(resolved.collect());
                }
                let addr = ctx
                    .addresses
                    .as_mut()
                    .and_then(VecDeque::pop_front)
                    .ok_or_else(unavailable)?;
                HttpPeer::new(addr, u.sni.is_some(), u.sni.unwrap_or_default().into())
            }
        };
        peer.group_key = index as u64 + 1;
        peer.options.ca = self.rules.cas.get(u.name).cloned();
        peer.options.connection_timeout = Some(Duration::from_secs(u.connect));
        peer.options.idle_timeout = Some(Duration::from_secs(u.keepalive));
        peer.options.read_timeout = Some(u.timeout(ctx.ws));
        peer.options.write_timeout = Some(u.timeout(ctx.ws));
        ctx.metrics.connecting();
        Ok(Box::new(peer))
    }
    async fn connected_to_upstream(
        &self,
        _: &mut Session,
        reused: bool,
        _: &HttpPeer,
        _: std::os::fd::RawFd,
        _: Option<&pingora::protocols::Digest>,
        ctx: &mut Context,
    ) -> Result<()> {
        ctx.metrics.connected(reused);
        Ok(())
    }
    fn fail_to_connect(
        &self,
        _: &mut Session,
        _: &HttpPeer,
        ctx: &mut Context,
        mut e: Box<pingora::Error>,
    ) -> Box<pingora::Error> {
        ctx.metrics.failed(Some(&e));
        let more = ctx.addresses.as_ref().is_some_and(|a| !a.is_empty());
        e.set_retry(
            more && matches!(
                e.etype(),
                ErrorType::ConnectRefused
                    | ErrorType::ConnectNoRoute
                    | ErrorType::ConnectTimedout
                    | ErrorType::ConnectError
            ),
        );
        e
    }
    fn error_while_proxy(
        &self,
        _: &HttpPeer,
        _: &mut Session,
        mut e: Box<pingora::Error>,
        ctx: &mut Context,
        _: bool,
    ) -> Box<pingora::Error> {
        ctx.metrics.failed(Some(&e));
        // Once connected, the backend may already have received the request.
        e.set_retry(false);
        e
    }
    async fn upstream_request_filter(
        &self,
        s: &mut Session,
        req: &mut RequestHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        let nominated: Vec<_> = req
            .headers
            .get_all("connection")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        for name in nominated {
            if matches!(
                name.as_str(),
                "content-length" | "transfer-encoding" | "host"
            ) {
                return Err(invalid());
            }
            req.remove_header(&name);
        }
        let reserved: Vec<_> = req
            .headers
            .keys()
            .filter(|k| {
                let n = k.as_str();
                n.starts_with("x-forwarded-")
                    || n.starts_with("x-auth-request-")
                    || n.starts_with("x-gate-")
                    || matches!(
                        n,
                        "forwarded"
                            | "x-real-ip"
                            | "x-user"
                            | "x-email"
                            | "proxy-authorization"
                            | "proxy-connection"
                            | "connection"
                            | "keep-alive"
                            | "upgrade"
                    )
            })
            .cloned()
            .collect();
        for k in reserved {
            req.remove_header(&k);
        }
        let app_cookies = application_cookies(&req.headers);
        req.remove_header("cookie");
        if !app_cookies.is_empty() {
            req.insert_header("cookie", app_cookies)?
        }
        if ctx.protected && !ctx.route().is_some_and(|r| r.pass_authorization) {
            req.remove_header("authorization");
        }
        if let Some(user) = &ctx.user {
            req.insert_header("x-gate-subject", user.subject.as_str())?;
            req.insert_header("x-gate-issuer", user.issuer)?
        }
        if ctx.ws {
            req.insert_header("connection", "upgrade")?;
            req.insert_header("upgrade", "websocket")?
        }
        let ip = self.peer(s);
        if let Some(ip) = ip {
            req.insert_header("x-real-ip", ip.to_string())?;
            req.insert_header("x-forwarded-for", ip.to_string())?
        }
        req.insert_header(
            "x-forwarded-proto",
            if self.listener.https { "https" } else { "http" },
        )?;
        req.insert_header("x-forwarded-host", ctx.authority.as_str())?;
        req.insert_header("x-forwarded-port", ctx.port.to_string())?;
        req.insert_header("x-forwarded-server", self.rules.hostname.clone())?;
        let authority = SITE.pools[ctx.pool.ok_or_else(invalid)?.0].authority;
        req.insert_header("host", authority.unwrap_or(&ctx.authority))?;
        let prepared = ctx
            .host
            .zip(ctx.route)
            .and_then(|(h, r)| self.rules.rewrites.route(h, r));
        if let Some(prepared) = prepared {
            apply_prepared_headers(req, prepared, ctx.dynamic.as_ref())?;
        }
        let base = ctx.target.as_ref().ok_or_else(invalid)?;
        let uri = assemble_prepared_target(base, prepared, ctx.dynamic.as_ref())
            .map_err(|status| pingora::Error::new(ErrorType::HTTPStatus(status)))?;
        req.set_uri(uri);
        Ok(())
    }
    async fn upstream_response_filter(
        &self,
        s: &mut Session,
        h: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        ctx.metrics.header(h.status.as_u16());
        if ctx.ws {
            let pool = ctx.pool.ok_or_else(invalid)?;
            apply_websocket_timeout(s, h, SITE.pools[pool.0].timeout(true));
        }
        advertise(s, h)?;
        let cookies: Vec<_> = h
            .headers
            .get_all("set-cookie")
            .iter()
            .filter(application_cookie)
            .cloned()
            .collect();
        h.remove_header("set-cookie");
        for v in cookies {
            if ctx.route().is_some_and(|r| r.strict_cookies) {
                let v = v.to_str().map_err(|_| invalid())?;
                let mut fields = v.split(';');
                let mut out = fields.next().unwrap_or("").to_string();
                for field in fields {
                    let key = field
                        .trim()
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !matches!(key.as_str(), "secure" | "httponly" | "samesite") {
                        out.push_str("; ");
                        out.push_str(field.trim());
                    }
                }
                h.append_header(
                    "set-cookie",
                    format!("{out}; Secure; HttpOnly; SameSite=Strict"),
                )?;
            } else {
                h.append_header("set-cookie", v)?;
            }
        }
        for cookie in &ctx.auth_cookies {
            h.append_header("set-cookie", cookie.clone())?;
        }
        if let Some(r) = ctx.route() {
            for &(k, v) in r.res_headers {
                h.insert_header(k, v)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn downstream_timeout_changes_only_on_accepted_upgrade() {
        use pingora::protocols::l4::stream::Stream;
        use tokio::io::AsyncWriteExt;

        let (server, mut client) = tokio::net::UnixStream::pair().unwrap();
        let mut session = Session::new_h1(Box::new(Stream::from(server)));
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
        session.read_request().await.unwrap();
        let timeouts = |s: &Session| (s.get_read_timeout(), s.get_write_timeout());
        let initial = timeouts(&session);
        let timeout = Duration::from_secs(123);
        let rejected = ResponseHeader::build(403, None).unwrap();
        apply_websocket_timeout(&mut session, &rejected, timeout);
        assert_eq!(timeouts(&session), initial);

        let mut accepted = ResponseHeader::build(101, None).unwrap();
        accepted.insert_header("Connection", "Upgrade").unwrap();
        accepted.insert_header("Upgrade", "websocket").unwrap();
        apply_websocket_timeout(&mut session, &accepted, timeout);
        assert_eq!(timeouts(&session), (Some(timeout), Some(timeout)));
    }

    #[test]
    fn idle_cap_only_shortens_reusable_connections() {
        assert!(!needs_idle_cap(None, 60));
        assert!(!needs_idle_cap(Some(15), 60));
        assert!(!needs_idle_cap(Some(60), 60));
        assert!(needs_idle_cap(Some(61), 60));
        assert!(needs_idle_cap(Some(0), 60));
    }

    #[test]
    fn targets_keep_query_and_path_separate() {
        let query = "tag=one&tag=two&empty=&q=a%26b?x";
        assert_eq!(
            redirect_location("", "/docs", Some(query)).unwrap(),
            format!("/docs?{query}")
        );
        assert_eq!(
            redirect_location("https://docs.test", "", Some(query)).unwrap(),
            format!("https://docs.test?{query}")
        );
        assert_eq!(redirect_location("", "/docs", Some("")).unwrap(), "/docs?");
        assert_eq!(redirect_location("", "/docs", None).unwrap(), "/docs");
        assert_eq!(canon("/file%3F%23").as_deref(), Some("/file%3F%23"));
        // Routing only ever sees ASCII. Raw and encoded spellings agree.
        assert_eq!(canon("/café").as_deref(), Some("/caf%C3%A9"));
        assert_eq!(canon("/caf%C3%A9").as_deref(), Some("/caf%C3%A9"));
        assert_eq!(canon("/caf%c3%a9").as_deref(), Some("/caf%C3%A9"));
        assert_eq!(canon("/%7Euser").as_deref(), Some("/~user"));
        for path in ["/", "/a/b", "/café/ü", "/%E2%82%AC", "/x%20y", "/a:b@c"] {
            assert!(canon(path).unwrap().is_ascii(), "{path}");
        }
        for invalid in [
            "", "relative", "//other", "/a?b", "/a#b", "/a\\b", "/a b", "/a\nb",
        ] {
            assert!(canon(invalid).is_none());
            assert!(redirect_location("", invalid, Some(query)).is_none());
        }
    }

    #[test]
    fn single_endpoint_needs_no_counter() {
        let pool = Balancer::new(&[Endpoint::Unix("/run/example.sock")]);
        assert!(matches!(pool, Balancer::Single(_)));
        assert!(matches!(pool.select(), Endpoint::Unix("/run/example.sock")));
    }

    #[test]
    fn workers_share_round_robin_order() {
        let pool = Balancer::new(&[Endpoint::Tcp("a", 80), Endpoint::Tcp("b", 80)]);
        assert!(matches!(pool.select(), Endpoint::Tcp("a", 80)));
        assert!(matches!(pool.select(), Endpoint::Tcp("b", 80)));
        let first = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        (0..101)
                            .filter(|_| matches!(pool.select(), Endpoint::Tcp("a", 80)))
                            .count()
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum::<usize>()
        });
        assert_eq!(first, 202);
    }

    #[test]
    fn prepared_headers_remove_replace_origin_and_are_retry_idempotent() {
        let mut sensitive = http::HeaderValue::from_static("Bearer topsecret");
        sensitive.set_sensitive(true);
        let prepared = prepared::PreparedRoute {
            query: prepared::PreparedQuery::Static(b"key=secret".to_vec()),
            query_slots: Vec::new(),
            remove: vec![header::COOKIE, header::HeaderName::from_static("x-strip")],
            set: vec![
                prepared::PreparedHeader {
                    name: header::AUTHORIZATION,
                    value: prepared::PreparedHeaderValue::Static(sensitive),
                },
                prepared::PreparedHeader {
                    name: header::HeaderName::from_static("x-tenant"),
                    value: prepared::PreparedHeaderValue::Static(http::HeaderValue::from_static(
                        "acme",
                    )),
                },
            ],
            header_slots: Vec::new(),
            origin: Some(http::HeaderValue::from_static("https://upstream.internal")),
        };

        // Case 1: Origin absent -> must NOT fabricate Origin.
        let mut req1 = RequestHeader::build("GET", b"/api", None).unwrap();
        req1.insert_header("cookie", "sid=1").unwrap();
        req1.insert_header("x-strip", "bye").unwrap();
        req1.insert_header("x-tenant", "client-spoof").unwrap();
        req1.insert_header("authorization", "Basic spoof").unwrap();
        apply_prepared_headers(&mut req1, &prepared, None).unwrap();
        assert!(req1.headers.get(header::COOKIE).is_none());
        assert!(req1.headers.get("x-strip").is_none());
        assert!(req1.headers.get(header::ORIGIN).is_none());
        assert_eq!(req1.headers.get("x-tenant").unwrap(), "acme");
        let auth = req1.headers.get(header::AUTHORIZATION).unwrap();
        assert_eq!(auth, "Bearer topsecret");
        assert!(auth.is_sensitive());

        // Case 2: Origin present -> replaced in place; repeated application is idempotent.
        let mut req2 = RequestHeader::build("POST", b"/api", None).unwrap();
        req2.insert_header("origin", "https://public.example")
            .unwrap();
        req2.insert_header("x-keep", "1").unwrap();
        apply_prepared_headers(&mut req2, &prepared, None).unwrap();
        let snapshot: Vec<_> = req2
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
            .collect();
        apply_prepared_headers(&mut req2, &prepared, None).unwrap();
        let after_retry: Vec<_> = req2
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
            .collect();
        assert_eq!(
            req2.headers.get(header::ORIGIN).unwrap(),
            "https://upstream.internal"
        );
        assert_eq!(req2.headers.get("x-keep").unwrap(), "1");
        assert_eq!(snapshot, after_retry);
    }
}
