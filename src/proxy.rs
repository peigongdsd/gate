use crate::{
    auth::{self, Auth, Identity},
    model::*,
    routing::ListenerHosts,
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
    bridge: bool,
    listener: &'static Listener,
    hosts: Arc<ListenerHosts>,
    auth: Option<Arc<Auth>>,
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
#[derive(Default)]
pub struct Context {
    host: Option<HostId>,
    route: Option<RouteId>,
    pool: Option<PoolId>,
    endpoint: Option<&'static Endpoint>,
    addresses: Option<VecDeque<SocketAddr>>,
    authority: String,
    port: u16,
    target: String,
    user: Option<Identity>,
    auth_cookies: Vec<http::HeaderValue>,
    legacy: Option<&'static Policy>,
    body: u64,
    protected: bool,
    ws: bool,
}
impl Context {
    fn route(&self) -> Option<&'static Route> {
        Some(SITE.hosts[self.host?.0].route(self.route?))
    }
}

fn invalid() -> Box<pingora::Error> {
    pingora::Error::new(ErrorType::HTTPStatus(400))
}
fn canon(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.contains("//") {
        return None;
    }
    let mut out = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(c) = bytes.next() {
        if c == b'%' {
            let h = (bytes.next()? as char).to_digit(16)?;
            let l = (bytes.next()? as char).to_digit(16)?;
            let v = (h * 16 + l) as u8;
            if v < 32 || v == 127 || matches!(v, b'%' | b'/' | b'\\') {
                return None;
            }
            if v.is_ascii_alphanumeric() || b"-._~".contains(&v) {
                out.push(v)
            } else {
                out.extend(format!("%{v:02X}").bytes())
            }
        } else if c >= 128 {
            // Clients should percent-encode non-ASCII bytes. Encode raw ones
            // here so that routing and upstreams only ever see ASCII paths.
            out.extend(format!("%{c:02X}").bytes())
        } else {
            if matches!(c, b'\\' | b'?' | b'#') || c <= 32 || c == 127 {
                return None;
            }
            out.push(c)
        }
    }
    let s = String::from_utf8(out).ok()?;
    debug_assert!(s.is_ascii());
    (!s.split('/').any(|x| x == "." || x == "..")).then_some(s)
}

// Check the expanded path before appending the untouched request query.
// Absolute destinations have a separately validated, constant origin.
fn redirect_location(origin: &str, path: &str, suffix: &str) -> Option<String> {
    let bare_origin = !origin.is_empty() && path.is_empty();
    if (!bare_origin && !path.starts_with('/'))
        || path.starts_with("//")
        || path.contains(['?', '#', '\\'])
        || path.bytes().any(|b| b <= 32 || b == 127)
        || suffix.contains(['\\', '#'])
    {
        return None;
    }
    Some(format!("{origin}{path}{suffix}"))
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
impl Gateway {
    pub fn new(
        listener: &'static Listener,
        hosts: Arc<ListenerHosts>,
        auth: Option<Arc<Auth>>,
        bridge: bool,
        rules: Arc<crate::routes::Rules>,
    ) -> Self {
        Self {
            rules,
            listener,
            hosts,
            auth,
            bridge,
            balancers: SITE
                .pools
                .iter()
                .map(|p| Balancer::new(p.endpoints))
                .collect(),
        }
    }
    async fn login(&self, s: &mut Session, h: &Host, p: &Provider, target: String) -> Result<bool> {
        let b = one_cookie(&s.req_header().headers, auth::BROWSER);
        match self
            .auth
            .as_ref()
            .unwrap()
            .start(h, p, target, b.as_deref())
            .await
        {
            Ok((url, cookie)) => {
                reply(s, 302, &[("location", &url), ("set-cookie", &cookie)], "").await
            }
            Err(_) => reply(s, 503, &[], "").await,
        }
    }
    async fn auth_endpoint(
        &self,
        s: &mut Session,
        h: &Host,
        p: &Provider,
        path: &str,
    ) -> Result<bool> {
        let a = self.auth.as_ref().unwrap();
        let req = s.req_header();
        let q = req.uri.query().unwrap_or("");
        match (req.method.as_str(), path) {
            ("GET", "/_gate/oidc/start") => self.login(s, h, p, "/".into()).await,
            ("GET", auth::CALLBACK) => {
                let Some(b) = one_cookie(&req.headers, auth::BROWSER) else {
                    return reply(s, 400, &[], "").await;
                };
                let (state, code) = if p.callback_origin.is_empty() {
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
                    Err(_) => reply(s, 401, &[], "").await,
                }
            }
            ("GET" | "POST", "/_gate/oidc/logout") => {
                let sid = one_cookie(&req.headers, auth::SID).unwrap_or_default();
                let me = match a.identity(h, p, Some(&sid)).await {
                    Ok(Some(i)) => i,
                    Ok(None) => return reply(s, 401, &[], "").await,
                    Err(_) => return reply(s, 503, &[], "").await,
                };
                if req.method == "GET" {
                    return reply(s,200,&[("content-type","text/html; charset=utf-8"),("content-security-policy","default-src 'none'; form-action 'self'; frame-ancestors 'none'")],&format!("<form method=post><input type=hidden name=csrf value='{}'><button>Sign out</button></form>",me.csrf)).await;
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
                if csrf != me.csrf {
                    return reply(s, 403, &[], "").await;
                }
                if a.logout(&sid, &me, &csrf).await.is_err() {
                    return reply(s, 503, &[], "").await;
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
    // Keep callback codes, signed query strings, and user-supplied paths out of the journal.
    fn request_summary(&self, _: &Session, ctx: &Context) -> String {
        format!(
            "listener={} host={} route={}",
            self.listener.name,
            ctx.host.map_or("-", |id| SITE.hosts[id.0].name),
            ctx.route().map_or("-", |r| r.path)
        )
    }
    async fn logging(&self, session: &mut Session, _: Option<&pingora::Error>, ctx: &mut Context) {
        let status = session
            .response_written()
            .map(|h| h.status.as_u16())
            .unwrap_or(0);
        log::info!(target: "gate::access", "{} status={status}", self.request_summary(session,ctx));
    }
    async fn request_filter(&self, s: &mut Session, ctx: &mut Context) -> Result<bool> {
        let req = s.req_header();
        let headers = &req.headers;
        if headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len())
            .sum::<usize>()
            > 32768
            || headers.len() > 100
        {
            return reply(s, 431, &[], "").await;
        }
        let host_header = headers.get("host").and_then(|x| x.to_str().ok());
        let pseudo = req.uri.authority().map(|x| x.as_str());
        if headers.get_all("host").iter().count() > 1
            || pseudo
                .zip(host_header)
                .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
        {
            return reply(s, 400, &[], "").await;
        }
        let Some(authority) = pseudo
            .or(host_header)
            .and_then(|x| x.parse::<Authority>().ok())
            .filter(|a| !a.as_str().contains('@'))
        else {
            return reply(s, 400, &[], "").await;
        };
        let bound = if self.listener.https && !self.bridge {
            crate::tls::negotiated(s).filter(|h| h.name.eq_ignore_ascii_case(authority.host()))
        } else {
            self.hosts.find(authority.host())
        };
        let Some(bound) = bound else {
            return reply(s, 421, &[], "").await;
        };
        let h = bound.host;
        ctx.host = Some(bound.id);
        let redirect_http = !self.listener.https && h.redirect_http;
        let port = match authority.port_u16() {
            Some(port) => port,
            None if authority.as_str() == authority.host() => {
                if self.listener.https {
                    443
                } else {
                    80
                }
            }
            None => return reply(s, 400, &[], "").await,
        };
        if redirect_http {
            if s.server_addr()
                .and_then(|x| x.as_inet())
                .is_none_or(|a| a.port() != port)
            {
                return reply(s, 421, &[], "").await;
            }
        } else if port != bound.public_port {
            return reply(s, 421, &[], "").await;
        }
        let Some(path) = canon(req.uri.path()) else {
            return reply(s, 400, &[], "").await;
        };
        let suffix = req.uri.query().map(|q| format!("?{q}")).unwrap_or_default();
        let safe = matches!(req.method.as_str(), "GET" | "HEAD");
        if redirect_http || h.name != bound.name {
            return if safe || h.redirect_unsafe {
                reply(
                    s,
                    h.redirect_status,
                    &[("location", &format!("{}{path}{suffix}", h.origin))],
                    "",
                )
                .await
            } else {
                reply(s, 403, &[], "").await
            };
        }
        let routes = &self.rules.routing.hosts[bound.id.0];
        if let Some(provider) = h.callback(&path) {
            let p = &SITE.providers[provider.0];
            if req.method != "GET" {
                return reply(s, 405, &[("allow", "GET")], "").await;
            }
            let q = req.uri.query().unwrap_or("");
            let (Some(state), Some(code), Some(auth)) =
                (param(q, "state"), param(q, "code"), self.auth.as_ref())
            else {
                return reply(s, 400, &[], "").await;
            };
            return match auth.handoff(p, state, code).await {
                Ok(target) => reply(s, 303, &[("location", &target)], "").await,
                Err(_) => reply(s, 401, &[], "").await,
            };
        }
        if path == "/_gate" || path.starts_with("/_gate/") {
            return match routes.login_provider {
                Some(p) => self.auth_endpoint(s, h, p, &path).await,
                None => reply(s, 404, &[], "").await,
            };
        }
        let Some((route, caps)) = routes.select(&path).map_err(|e| {
            log::error!("route selection for {}: {e}", h.name);
            pingora::Error::new(ErrorType::InternalError)
        })?
        else {
            return reply(s, 404, &[], "").await;
        };
        ctx.route = Some(route);
        let r = h.route(route);
        let peer = if self.bridge {
            headers
                .get("x-gate-peer")
                .and_then(|v| v.to_str().ok()?.parse().ok())
        } else {
            s.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip())
        };
        if !self.rules.routing.allowed(r, peer) {
            return reply(s, 403, &[], "").await;
        }
        let origin = headers.get("origin").and_then(|v| v.to_str().ok());
        if (r.cross
            && headers
                .get("sec-fetch-site")
                .is_some_and(|v| v == "cross-site"))
            || (r.origin_policy == "same-origin" && origin != Some(h.origin))
            || (r.origin_policy == "same-origin-or-absent"
                && origin.is_some()
                && origin != Some(h.origin))
        {
            return reply(s, 403, &[], "").await;
        }
        if r.max_body > 0
            && headers
                .get("content-length")
                .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                .is_some_and(|n| n > r.max_body)
        {
            return reply(s, 413, &[], "").await;
        }
        let signed = self.rules.signed(r, &path, req.uri.query().unwrap_or(""));
        if signed != 200 {
            return reply(s, signed, &[], "").await;
        }
        ctx.ws = headers.contains_key("upgrade");
        if ctx.ws
            && !(r.websocket
                && headers
                    .get("upgrade")
                    .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket")))
        {
            return reply(s, 400, &[], "").await;
        }
        if let Some(id) = r.policy {
            ctx.protected = true;
            let policy = &SITE.policies[id.0];
            match policy.backend {
                AuthBackend::Forward { login, .. } => {
                    let url = format!("{}{path}{suffix}", h.origin);
                    let (client, endpoint) = &self.rules.external[policy.name];
                    let mut check = client
                        .get(endpoint.clone())
                        .header("x-original-url", &url)
                        .header("x-forwarded-uri", format!("{path}{suffix}"))
                        .header("x-forwarded-host", authority.as_str())
                        .header("x-forwarded-proto", "https")
                        .header("x-auth-request-redirect", &url);
                    if let Some(ip) = peer {
                        check = check
                            .header("x-real-ip", ip.to_string())
                            .header("x-forwarded-for", ip.to_string())
                    }
                    let values = cookies(headers)
                        .filter(|(k, _)| !k.starts_with("__Host-gate-"))
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    if !values.is_empty() {
                        check = check.header("cookie", values);
                    }
                    let Ok(answer) = check.send().await else {
                        return reply(s, 503, &[], "").await;
                    };
                    if answer.status() == 401 {
                        if !r.api && safe && !ctx.ws {
                            let query = form_urlencoded::Serializer::new(String::new())
                                .append_pair("rd", &url)
                                .finish();
                            return reply(s, 302, &[("location", &format!("{login}?{query}"))], "")
                                .await;
                        }
                        return reply(s, 401, &[], "").await;
                    }
                    if answer.status() == 403 {
                        return reply(s, 403, &[], "").await;
                    }
                    if !answer.status().is_success() {
                        return reply(s, 503, &[], "").await;
                    }
                    ctx.auth_cookies = answer
                        .headers()
                        .get_all("set-cookie")
                        .iter()
                        .filter(|v| {
                            v.to_str()
                                .is_ok_and(|s| !s.trim_start().starts_with("__Host-gate-"))
                        })
                        .cloned()
                        .collect();
                    ctx.legacy = policy.legacy.then_some(policy);
                    if policy.identity || policy.legacy {
                        let user = answer
                            .headers()
                            .get("x-auth-request-user")
                            .and_then(|v| v.to_str().ok())
                            .filter(|v| !v.is_empty());
                        let Some(user) = user else {
                            return reply(s, 403, &[], "").await;
                        };
                        ctx.user = Some(Identity {
                            issuer: policy.name.to_string(),
                            subject: user.to_string(),
                            username: Some(user.into()),
                            email: answer
                                .headers()
                                .get("x-auth-request-email")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned),
                            groups: vec![],
                            csrf: String::new(),
                        });
                    }
                }
                AuthBackend::Oidc(provider) => {
                    let p = &SITE.providers[provider.0];
                    let sid = one_cookie(headers, auth::SID);
                    let me = match self
                        .auth
                        .as_ref()
                        .unwrap()
                        .identity(h, p, sid.as_deref())
                        .await
                    {
                        Ok(Some(me)) => me,
                        Err(_) => return reply(s, 503, &[], "").await,
                        Ok(None) => {
                            if !r.api
                                && !ctx.ws
                                && safe
                                && headers
                                    .get("accept")
                                    .and_then(|v| v.to_str().ok())
                                    .is_some_and(|s| s.contains("text/html"))
                            {
                                return self.login(s, h, p, format!("{path}{suffix}")).await;
                            }
                            return reply(s, 401, &[], "").await;
                        }
                    };
                    if !policy.groups.is_empty()
                        && !me
                            .groups
                            .iter()
                            .any(|g| policy.groups.contains(&g.as_str()))
                    {
                        return reply(s, 403, &[], "").await;
                    }
                    if r.origin_policy == "default"
                        && (ctx.ws || (!safe && req.method != "OPTIONS"))
                        && headers.get("origin").and_then(|v| v.to_str().ok()) != Some(h.origin)
                    {
                        return reply(s, 403, &[], "").await;
                    }
                    ctx.legacy = policy.legacy.then_some(policy);
                    if policy.identity || policy.legacy {
                        ctx.user = Some(me)
                    }
                }
            }
        }
        let (pool, strip, rewrite) = match &r.action {
            Action::File(file) => {
                let relative = crate::routes::expand(file.relative, &caps, &path);
                return crate::routes::file(s, file, r.res_headers, relative).await;
            }
            Action::Redirect {
                origin,
                target,
                status,
            } => {
                let expanded = crate::routes::expand(target, &caps, &path);
                let Some(url) = redirect_location(origin, &expanded, &suffix) else {
                    return reply(s, 400, &[], "").await;
                };
                return reply(s, *status, &[("location", &url)], "").await;
            }
            Action::Return(status) => return reply(s, *status, r.res_headers, "").await,
            Action::Proxy {
                pool,
                strip,
                rewrite,
            } => (*pool, *strip, *rewrite),
        };
        let mut forward = path.as_str();
        if strip && r.path != "/" {
            // The DFA matches the percent-encoded spelling of literal paths.
            let prefix: std::borrow::Cow<'_, str> =
                percent_encoding::utf8_percent_encode(r.path, percent_encoding::CONTROLS).into();
            forward = forward.strip_prefix(prefix.as_ref()).unwrap_or(forward);
            if forward.is_empty() {
                forward = "/"
            }
        }
        let rewritten = if rewrite.is_empty() {
            if forward.starts_with('/') {
                forward.to_owned()
            } else {
                format!("/{forward}")
            }
        } else {
            crate::routes::expand(rewrite, &caps, &path)
        };
        let Some(rewritten) = canon(&rewritten) else {
            return reply(s, 400, &[], "").await;
        };
        ctx.target = format!("{rewritten}{suffix}");
        ctx.authority = authority.to_string();
        ctx.port = port;
        ctx.pool = Some(pool);
        Ok(false)
    }
    async fn request_body_filter(
        &self,
        _: &mut Session,
        chunk: &mut Option<bytes::Bytes>,
        _: bool,
        ctx: &mut Context,
    ) -> Result<()> {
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
        let index = ctx.pool.ok_or_else(invalid)?.0;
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
                    .map_err(|_| unavailable())?
                    .map_err(|_| unavailable())?;
                    ctx.addresses = Some(resolved.collect());
                }
                let addr = ctx
                    .addresses
                    .as_mut()
                    .and_then(VecDeque::pop_front)
                    .ok_or_else(unavailable)?;
                HttpPeer::new(addr, !u.sni.is_empty(), u.sni.into())
            }
        };
        peer.group_key = index as u64 + 1;
        peer.options.ca = self.rules.cas.get(u.name).cloned();
        peer.options.connection_timeout = Some(Duration::from_secs(u.connect));
        peer.options.read_timeout = Some(u.timeout(ctx.ws));
        peer.options.write_timeout = Some(u.timeout(ctx.ws));
        Ok(Box::new(peer))
    }
    fn fail_to_connect(
        &self,
        _: &mut Session,
        _: &HttpPeer,
        ctx: &mut Context,
        mut e: Box<pingora::Error>,
    ) -> Box<pingora::Error> {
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
        _: &mut Context,
        _: bool,
    ) -> Box<pingora::Error> {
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
        let app_cookies = cookies(&req.headers)
            .filter(|(k, _)| !k.starts_with("__Host-gate-"))
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        req.remove_header("cookie");
        if !app_cookies.is_empty() {
            req.insert_header("cookie", app_cookies)?
        }
        if ctx.protected && !ctx.route().is_some_and(|r| r.pass_authorization) {
            req.remove_header("authorization");
        }
        if let Some(user) = &ctx.user {
            req.insert_header("x-gate-subject", user.subject.as_str())?;
            req.insert_header("x-gate-issuer", user.issuer.as_str())?
        }
        if let (Some(policy), Some(me)) = (ctx.legacy, &ctx.user) {
            let email = if policy.email_from_username {
                &me.username
            } else {
                &me.email
            };
            if let Some(v) = email {
                req.insert_header("x-email", v.as_str())?;
                req.insert_header("x-forwarded-email", v.as_str())?;
            }
            let user = if policy.user_from_subject {
                &me.subject
            } else {
                me.username.as_deref().unwrap_or(&me.subject)
            };
            req.insert_header("x-user", user)?;
            req.insert_header("x-forwarded-user", user)?;
        }
        if ctx.ws {
            req.insert_header("connection", "upgrade")?;
            req.insert_header("upgrade", "websocket")?
        }
        let ip = if self.bridge {
            s.req_header()
                .headers
                .get("x-gate-peer")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
        } else {
            s.client_addr().and_then(|a| a.as_inet()).map(|v| v.ip())
        };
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
        req.insert_header(
            "host",
            if authority.is_empty() {
                &ctx.authority
            } else {
                authority
            },
        )?;
        if let Some(r) = ctx.route() {
            for &k in r.drop_headers {
                req.remove_header(k);
            }
            if !r.origin_up.is_empty() && req.headers.contains_key("origin") {
                req.insert_header("origin", r.origin_up)?;
            }
            for &(k, v) in r.req_headers {
                if v.is_empty() {
                    req.remove_header(k);
                } else {
                    req.insert_header(k, v)?;
                }
            }
        }
        req.set_uri(ctx.target.parse::<Uri>().map_err(|_| invalid())?);
        Ok(())
    }
    async fn upstream_response_filter(
        &self,
        s: &mut Session,
        h: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        advertise(s, h)?;
        let cookies: Vec<_> = h
            .headers
            .get_all("set-cookie")
            .iter()
            .filter(|v| {
                v.to_str()
                    .is_ok_and(|s| !s.trim_start().starts_with("__Host-gate-"))
            })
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

    #[test]
    fn targets_keep_query_and_path_separate() {
        let query = "?tag=one&tag=two&empty=&q=a%26b?x";
        assert_eq!(
            redirect_location("", "/docs", query).unwrap(),
            format!("/docs{query}")
        );
        assert_eq!(
            redirect_location("https://docs.test", "", query).unwrap(),
            format!("https://docs.test{query}")
        );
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
            assert!(redirect_location("", invalid, query).is_none());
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
}
