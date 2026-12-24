//! Ingress decisions before Pingora selects an upstream.
use super::*;
use crate::proxy::transform::{self, SelectionMode, TargetError, MAX_TARGET_BYTES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RawQuery<'a>(&'a str);

impl<'a> RawQuery<'a> {
    pub(super) fn as_str(self) -> &'a str {
        self.0
    }

    pub(super) fn as_bytes(self) -> &'a [u8] {
        self.0.as_bytes()
    }
}

pub(super) struct RequestTarget {
    path: CanonicalPath,
    path_and_query: Option<http::uri::PathAndQuery>,
}

impl RequestTarget {
    fn from_uri(uri: &Uri) -> Option<Self> {
        let path = canon(uri.path())?;
        Some(Self {
            path,
            path_and_query: uri.path_and_query().cloned(),
        })
    }

    pub(super) fn path(&self) -> &CanonicalPath {
        &self.path
    }

    pub(super) fn query(&self) -> Option<RawQuery<'_>> {
        self.path_and_query
            .as_ref()
            .and_then(|pq| pq.query())
            .map(RawQuery)
    }

    pub(super) fn reusable_path_and_query(&self) -> Option<&http::uri::PathAndQuery> {
        self.path_and_query
            .as_ref()
            .filter(|pq| pq.path() == &*self.path)
    }

    pub(super) fn original_target(&self) -> String {
        match self.query() {
            Some(q) => format!("{}?{}", &*self.path, q.as_str()),
            None => (*self.path).to_owned(),
        }
    }

    pub(super) fn with_origin(&self, origin: &str) -> String {
        match self.query() {
            Some(q) => format!("{origin}{}?{}", &*self.path, q.as_str()),
            None => format!("{origin}{}", &*self.path),
        }
    }
}

struct BoundRequest {
    host: &'static Host,
    id: HostId,
    authority: Authority,
    port: u16,
    target: RequestTarget,
    safe: bool,
    redirect: bool,
}

struct RoutedRequest<'a> {
    request: &'a BoundRequest,
    route: &'static Route,
    caps: Captures<'a>,
    peer: Option<std::net::IpAddr>,
}

struct Authorized<'a>(RoutedRequest<'a>);

enum Denial {
    Status(u16),
    Redirect(String),
    Login(&'static Provider),
    Unavailable(&'static str),
}

fn request_authority(headers: &HeaderMap, uri: &Uri) -> std::result::Result<Authority, u16> {
    if headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len())
        .sum::<usize>()
        > crate::MAX_HEADER_BYTES
        || headers.len() > 100
    {
        return Err(431);
    }
    let host_header = headers.get("host").and_then(|x| x.to_str().ok());
    let pseudo = uri.authority().map(|x| x.as_str());
    if headers.get_all("host").iter().count() > 1
        || pseudo
            .zip(host_header)
            .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
    {
        return Err(400);
    }
    let Some(authority) = pseudo
        .or(host_header)
        .and_then(|x| x.parse::<Authority>().ok())
        .filter(|a| !a.as_str().contains('@'))
    else {
        return Err(400);
    };
    Ok(authority)
}

fn check_headers(r: &Route, expected: &str, headers: &HeaderMap) -> std::result::Result<(), u16> {
    let origin = headers.get("origin").and_then(|v| v.to_str().ok());
    if (r.cross
        && headers
            .get("sec-fetch-site")
            .is_some_and(|v| v == "cross-site"))
        || (r.origin_policy == OriginPolicy::SameOrigin && origin != Some(expected))
        || (r.origin_policy == OriginPolicy::SameOriginOrAbsent
            && origin.is_some()
            && origin != Some(expected))
    {
        return Err(403);
    }
    if r.max_body > 0
        && headers
            .get("content-length")
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .is_some_and(|n| n > r.max_body)
    {
        return Err(413);
    }
    Ok(())
}

// The selected literal has already matched the canonical path. Only a
// user-supplied rewrite can introduce new path syntax to canonicalize.
fn upstream_path(transform: ProxyPath, caps: &Captures<'_>) -> Option<String> {
    let path = caps.path();
    match transform {
        ProxyPath::Preserve => Some(path.to_owned()),
        ProxyPath::Strip(len) => {
            let rest = path.get(len..)?;
            if rest.starts_with('/') {
                Some(rest.to_owned())
            } else {
                Some(format!("/{rest}"))
            }
        }
        ProxyPath::Rewrite(template) => Some(canon(&caps.expand(template))?.into_string()),
    }
}

fn plan_target(
    rewrite: &Rewrite,
    target: &RequestTarget,
    caps: &Captures<'_>,
    suffix_len: usize,
) -> std::result::Result<TargetBase, u16> {
    if matches!(rewrite.path, ProxyPath::Preserve) && matches!(rewrite.query, QueryPlan::Preserve) {
        if let Some(pq) = target.reusable_path_and_query() {
            return Ok(TargetBase::Reuse(pq.clone()));
        }
    }
    plan_target_base(rewrite, target.query(), caps, suffix_len)
}

/// Remaining encoded bytes available to mixed-query values after the path,
/// retained query, separators and fixed suffix parts are charged.
fn dynamic_query_limit(prepared: &prepared::PreparedRoute, base: &TargetBase) -> Option<usize> {
    match &prepared.query {
        prepared::PreparedQuery::Mixed(_) => {
            let TargetBase::Edited { path, retained } = base else {
                return Some(MAX_TARGET_BYTES);
            };
            let fixed = transform::checked_target_len(
                path.len(),
                retained.len(),
                prepared.query_fixed_len(),
                MAX_TARGET_BYTES,
            )?;
            Some(MAX_TARGET_BYTES - fixed)
        }
        prepared::PreparedQuery::Static(_) => Some(MAX_TARGET_BYTES),
    }
}

fn plan_target_base(
    rewrite: &Rewrite,
    raw_query: Option<RawQuery<'_>>,
    caps: &Captures<'_>,
    suffix_len: usize,
) -> std::result::Result<TargetBase, u16> {
    let path = upstream_path(rewrite.path, caps).ok_or(400u16)?;
    match rewrite.query {
        QueryPlan::Preserve => {
            if rewrite.is_edited() {
                let query_extra = match raw_query {
                    None => 0usize,
                    Some(q) => q.as_bytes().len().checked_add(1).ok_or(414u16)?,
                };
                let total = path.len().checked_add(query_extra).ok_or(414u16)?;
                if total > MAX_TARGET_BYTES {
                    return Err(414);
                }
            }
            Ok(TargetBase::Transparent {
                path,
                query: raw_query.map(|q| q.as_str().to_owned()),
            })
        }
        QueryPlan::Edit {
            selection,
            assigned_packed,
            ..
        } => {
            let retained = match selection {
                Selection::Only("") => Vec::new(),
                Selection::All => transform::retain_query(
                    raw_query.map_or(b"", RawQuery::as_bytes),
                    SelectionMode::All,
                    b"",
                    assigned_packed.as_bytes(),
                )
                .map_err(|e| match e {
                    TargetError::InvalidInput => 400u16,
                    TargetError::TooLong => 414u16,
                })?,
                Selection::Only(sel) => transform::retain_query(
                    raw_query.map_or(b"", RawQuery::as_bytes),
                    SelectionMode::Only,
                    sel.as_bytes(),
                    assigned_packed.as_bytes(),
                )
                .map_err(|e| match e {
                    TargetError::InvalidInput => 400u16,
                    TargetError::TooLong => 414u16,
                })?,
                Selection::Except(sel) => transform::retain_query(
                    raw_query.map_or(b"", RawQuery::as_bytes),
                    SelectionMode::Except,
                    sel.as_bytes(),
                    assigned_packed.as_bytes(),
                )
                .map_err(|e| match e {
                    TargetError::InvalidInput => 400u16,
                    TargetError::TooLong => 414u16,
                })?,
            };
            if transform::checked_target_len(
                path.len(),
                retained.len(),
                suffix_len,
                MAX_TARGET_BYTES,
            )
            .is_none()
            {
                return Err(414);
            }
            Ok(TargetBase::Edited { path, retained })
        }
    }
}

impl Gateway {
    pub(super) async fn filter_request(&self, s: &mut Session, ctx: &mut Context) -> Result<bool> {
        let bound = match self.bind_host(s) {
            Ok(bound) => bound,
            Err(status) => return reply(s, status, &[], "").await,
        };
        ctx.host = Some(bound.id);
        let h = bound.host;
        let path: &str = bound.target.path();
        // HTTP-01 must work before the first certificate exists. Host/alias
        // and the actual redirect port have already been checked by bind_host.
        if !self.listener.https && bound.port == 80 && bound.safe {
            if let (Some(root), Some(token)) = (
                h.acme_webroot,
                path.strip_prefix("/.well-known/acme-challenge/"),
            ) {
                return crate::routes::challenge(s, root, token).await;
            }
        }
        if bound.redirect {
            if !bound.safe && !h.redirect_unsafe {
                return reply(s, 403, &[], "").await;
            }
            let url = bound.target.with_origin(h.origin);
            return reply(s, h.redirect_status, &[("location", &url)], "").await;
        }
        let req = s.req_header();
        let routes = &self.rules.routing.hosts[bound.id.0];
        if let Some(provider) = h.callback(path) {
            let p = &SITE.providers[provider.0];
            if req.method != "GET" {
                return reply(s, 405, &[("allow", "GET")], "").await;
            }
            let q = req.uri.query().unwrap_or("");
            let (Some(state), Some(code)) = (param(q, "state"), param(q, "code")) else {
                return reply(s, 400, &[], "").await;
            };
            let Some(auth) = self.auth.as_ref() else {
                return unavailable(s, h, "missing_auth").await;
            };
            return match auth.handoff(p, state, code).await {
                Ok(target) => reply(s, 303, &[("location", &target)], "").await,
                Err(_) => rejected(s, h, "handoff").await,
            };
        }
        if path == "/_gate" || path.starts_with("/_gate/") {
            return match routes.login_provider {
                Some(p) => self.auth_endpoint(s, h, p, path).await,
                None => reply(s, 404, &[], "").await,
            };
        }
        let Some((route, caps)) = routes.select(bound.target.path()).map_err(|e| {
            log::error!("route selection for {}: {e}", h.name);
            pingora::Error::new(ErrorType::InternalError)
        })?
        else {
            return reply(s, 404, &[], "").await;
        };
        ctx.route = Some(route);
        let routed = RoutedRequest {
            request: &bound,
            route: h.route(route),
            caps,
            peer: self.peer(s),
        };
        ctx.ws = match self.check_request(req, &routed) {
            Ok(ws) => ws,
            Err(status) => return reply(s, status, &[], "").await,
        };
        let policy = routed.route.policy;
        let result = self.authorize(req, ctx, routed).await;
        if let Some(id) = policy {
            use crate::metrics::Decision::*;
            crate::metrics::decision(
                id,
                match &result {
                    Ok(_) => Allowed,
                    Err(Denial::Unavailable(_)) => Unavailable,
                    Err(Denial::Login(_) | Denial::Status(401) | Denial::Redirect(_)) => {
                        Unauthenticated
                    }
                    Err(Denial::Status(_)) => Denied,
                },
            );
        }
        match result {
            Ok(authorized) => self.dispatch(s, ctx, authorized).await,
            Err(Denial::Status(status)) => reply(s, status, &[], "").await,
            Err(Denial::Redirect(url)) => reply(s, 302, &[("location", &url)], "").await,
            Err(Denial::Login(provider)) => {
                self.login(s, h, provider, bound.target.original_target())
                    .await
            }
            Err(Denial::Unavailable(stage)) => unavailable(s, h, stage).await,
        }
    }

    fn bind_host(&self, s: &Session) -> std::result::Result<BoundRequest, u16> {
        let req = s.req_header();
        let authority = request_authority(&req.headers, &req.uri)?;
        let bound = if self.listener.https {
            crate::tls::negotiated(s).filter(|h| h.name.eq_ignore_ascii_case(authority.host()))
        } else {
            self.hosts.find(authority.host())
        };
        let Some(bound) = bound else {
            return Err(421);
        };
        let h = bound.host;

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
            None => return Err(400),
        };
        if redirect_http {
            if s.server_addr()
                .and_then(|x| x.as_inet())
                .is_none_or(|a| a.port() != port)
            {
                return Err(421);
            }
        } else if port != bound.public_port {
            return Err(421);
        }
        let Some(target) = RequestTarget::from_uri(&req.uri) else {
            return Err(400);
        };
        let safe = matches!(req.method.as_str(), "GET" | "HEAD");
        Ok(BoundRequest {
            host: h,
            id: bound.id,
            authority,
            port,
            target,
            safe,
            redirect: redirect_http || h.name != bound.name,
        })
    }

    fn check_request(
        &self,
        req: &RequestHeader,
        routed: &RoutedRequest<'_>,
    ) -> std::result::Result<bool, u16> {
        let headers = &req.headers;
        let r = routed.route;
        let h = routed.request.host;
        let path = routed.request.target.path();
        let peer = routed.peer;
        if !self.rules.routing.allowed(r, peer) {
            return Err(403);
        }
        check_headers(r, h.origin, headers)?;
        let raw_query = routed.request.target.query().map_or("", RawQuery::as_str);
        let signed = self.rules.signed(r, path, raw_query);
        if let Err(reason) = signed {
            let status = match reason {
                crate::routes::SignedLinkError::Invalid => 403,
                crate::routes::SignedLinkError::Expired => 410,
            };
            return Err(status);
        }
        let ws = headers.contains_key("upgrade");
        if ws
            && !(r.websocket
                && headers
                    .get("upgrade")
                    .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket")))
        {
            return Err(400);
        }
        Ok(ws)
    }

    async fn authorize<'a>(
        &self,
        req: &RequestHeader,
        ctx: &mut Context,
        routed: RoutedRequest<'a>,
    ) -> std::result::Result<Authorized<'a>, Denial> {
        if let Some(id) = routed.route.policy {
            ctx.protected = true;
            let policy = &SITE.policies[id.0];
            match policy.backend {
                AuthBackend::Forward { login, .. } => {
                    self.forward_auth(req, ctx, &routed, policy, login).await?
                }
                AuthBackend::Oidc { provider } => {
                    self.native_auth(req, ctx, &routed, policy, provider, id)
                        .await?
                }
            }
        }
        Ok(Authorized(routed))
    }

    async fn forward_auth(
        &self,
        req: &RequestHeader,
        ctx: &mut Context,
        routed: &RoutedRequest<'_>,
        policy: &Policy,
        login: Text,
    ) -> std::result::Result<(), Denial> {
        let headers = &req.headers;
        let r = routed.route;
        let peer = routed.peer;
        let BoundRequest {
            host: h,
            ref authority,
            ref target,
            safe,
            ..
        } = *routed.request;
        let url = target.with_origin(h.origin);
        let original = target.original_target();
        let (client, endpoint) = &self.rules.external[policy.name];
        let mut check = client
            .get(endpoint.clone())
            .header("x-original-url", &url)
            .header("x-forwarded-uri", &original)
            .header("x-forwarded-host", authority.as_str())
            .header("x-forwarded-proto", "https")
            .header("x-auth-request-redirect", &url);
        if let Some(ip) = peer {
            check = check
                .header("x-real-ip", ip.to_string())
                .header("x-forwarded-for", ip.to_string())
        }
        let values = application_cookies(headers);
        if !values.is_empty() {
            check = check.header("cookie", values);
        }
        let Ok(answer) = check.send().await else {
            return Err(Denial::Unavailable("forward_auth_transport"));
        };
        if answer.status() == 401 {
            if !r.api && safe && !ctx.ws {
                let query = form_urlencoded::Serializer::new(String::new())
                    .append_pair("rd", &url)
                    .finish();
                return Err(Denial::Redirect(format!("{login}?{query}")));
            }
            return Err(Denial::Status(401));
        }
        if answer.status() == 403 {
            return Err(Denial::Status(403));
        }
        if !answer.status().is_success() {
            return Err(Denial::Unavailable("forward_auth_response"));
        }
        ctx.auth_cookies = answer
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter(application_cookie)
            .cloned()
            .collect();
        if policy.identity {
            let user = answer
                .headers()
                .get("x-auth-request-user")
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty());
            let Some(user) = user else {
                return Err(Denial::Status(403));
            };
            ctx.user = Some(ForwardedIdentity {
                issuer: policy.name,
                subject: user.to_string(),
            });
        }

        Ok(())
    }

    async fn native_auth(
        &self,
        req: &RequestHeader,
        ctx: &mut Context,
        routed: &RoutedRequest<'_>,
        policy: &Policy,
        provider: ProviderId,
        id: PolicyId,
    ) -> std::result::Result<(), Denial> {
        let headers = &req.headers;
        let r = routed.route;
        let BoundRequest { host: h, safe, .. } = *routed.request;
        let p = &SITE.providers[provider.0];
        let sid = one_cookie(headers, auth::SID);
        let Some(auth) = self.auth.as_ref() else {
            return Err(Denial::Unavailable("missing_auth"));
        };
        let me = match auth.identity(h, p, sid.as_deref()).await {
            Ok(Some(me)) => me,
            Err(_) => return Err(Denial::Unavailable("session_read")),
            Ok(None) => {
                if !r.api
                    && !ctx.ws
                    && safe
                    && headers
                        .get("accept")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|s| s.contains("text/html"))
                {
                    return Err(Denial::Login(p));
                }
                return Err(Denial::Status(401));
            }
        };
        if !crate::policy::allow(id.0, provider.0, &me.subject, me.claims.slots()) {
            return Err(Denial::Status(403));
        }
        if r.origin_policy == OriginPolicy::Default
            && (ctx.ws || (!safe && req.method != "OPTIONS"))
            && headers.get("origin").and_then(|v| v.to_str().ok()) != Some(h.origin)
        {
            return Err(Denial::Status(403));
        }
        if policy.identity {
            ctx.user = Some(ForwardedIdentity {
                issuer: p.issuer,
                subject: me.subject,
            })
        }

        Ok(())
    }

    async fn dispatch(
        &self,
        s: &mut Session,
        ctx: &mut Context,
        Authorized(routed): Authorized<'_>,
    ) -> Result<bool> {
        let RoutedRequest {
            request,
            route: r,
            caps,
            ..
        } = routed;
        let BoundRequest {
            id: host_id,
            host,
            ref target,
            ref authority,
            port,
            ..
        } = *request;
        let (pool, rewrite) = match &r.action {
            Action::Metrics(view) => return crate::metrics::serve(s, view, r.res_headers).await,
            Action::File(file) => {
                return self.rules.file(s, file, r, &caps).await;
            }
            Action::Redirect {
                origin,
                target: redirect_target,
                status,
            } => {
                let expanded = caps.expand(redirect_target);
                let Some(url) =
                    redirect_location(origin, &expanded, target.query().map(RawQuery::as_str))
                else {
                    return reply(s, 400, &[], "").await;
                };
                return reply(s, *status, &[("location", &url)], "").await;
            }
            Action::Return(status) => return reply(s, *status, r.res_headers, "").await,
            Action::Proxy { pool, rewrite } => (*pool, rewrite),
        };
        let route_id = ctx
            .route
            .ok_or_else(|| pingora::Error::new(ErrorType::InternalError))?;
        let prepared = self
            .rules
            .rewrites
            .route(host_id, route_id)
            .ok_or_else(|| pingora::Error::new(ErrorType::InternalError))?;
        let planned_base = if prepared.has_dynamic_query() {
            match plan_target(rewrite, target, &caps, 0) {
                Ok(base) => Some(base),
                Err(status) => return reply(s, status, &[], "").await,
            }
        } else {
            None
        };
        let query_limit = match &planned_base {
            Some(base) => match dynamic_query_limit(prepared, base) {
                Some(limit) => limit,
                None => return reply(s, 414, &[], "").await,
            },
            None => MAX_TARGET_BYTES,
        };
        let resolved = if prepared.has_dynamic() {
            let outcome = {
                let req = s.req_header();
                let path: &str = target.path();
                let snapshot = variables::Snapshot {
                    peer: self.peer_socket(s),
                    method: req.method.as_str(),
                    scheme: if self.listener.https { "https" } else { "http" },
                    authority,
                    port,
                    version: variables::version_label(req.version),
                    path,
                    host_name: host.name,
                    host_origin: host.origin,
                    listener_name: self.listener.name,
                };
                prepared.resolve_dynamic(&snapshot, query_limit)
            };
            match outcome {
                Ok(values) => values,
                Err(error) => return reply(s, error.status(), &[], "").await,
            }
        } else {
            None
        };
        let suffix_len = prepared.query_suffix_len(resolved.as_ref().map(|v| v.query.as_slice()));
        let base = match planned_base {
            Some(base) => {
                if let TargetBase::Edited { path, retained } = &base {
                    if transform::checked_target_len(
                        path.len(),
                        retained.len(),
                        suffix_len,
                        MAX_TARGET_BYTES,
                    )
                    .is_none()
                    {
                        return reply(s, 414, &[], "").await;
                    }
                }
                base
            }
            None => match plan_target(rewrite, target, &caps, suffix_len) {
                Ok(base) => base,
                Err(status) => return reply(s, status, &[], "").await,
            },
        };
        ctx.dynamic = resolved;
        ctx.target = Some(base);
        ctx.authority = authority.to_string();
        ctx.port = port;
        ctx.pool = Some(pool);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_and_header_budget() {
        let uri: Uri = "https://example.test:8443/a".parse().unwrap();
        let mut headers = HeaderMap::new();
        assert_eq!(
            request_authority(&headers, &uri).unwrap().port_u16(),
            Some(8443)
        );
        headers.insert("host", "EXAMPLE.TEST:8443".parse().unwrap());
        assert!(request_authority(&headers, &uri).is_ok());
        headers.append("host", "example.test:8443".parse().unwrap());
        assert_eq!(request_authority(&headers, &uri), Err(400));
        headers.clear();
        headers.insert("x", "a".repeat(32767).parse().unwrap());
        assert!(request_authority(&headers, &uri).is_ok());
        headers.insert("x", "a".repeat(crate::MAX_HEADER_BYTES).parse().unwrap());
        assert_eq!(request_authority(&headers, &uri), Err(431));
    }

    #[test]
    fn origin_and_body_decisions() {
        let expected = "https://fixture.test";
        let mut headers = HeaderMap::new();
        let mut r = crate::routing::fixture::route("/", RouteMatch::Prefix, Action::Return(204));
        r.origin_policy = OriginPolicy::SameOrigin;
        assert_eq!(check_headers(&r, expected, &headers), Err(403));
        r.origin_policy = OriginPolicy::SameOriginOrAbsent;
        assert_eq!(check_headers(&r, expected, &headers), Ok(()));
        headers.insert("origin", expected.parse().unwrap());
        r.max_body = 8;
        headers.insert("content-length", "8".parse().unwrap());
        assert_eq!(check_headers(&r, expected, &headers), Ok(()));
        headers.insert("content-length", "9".parse().unwrap());
        assert_eq!(check_headers(&r, expected, &headers), Err(413));
    }

    #[test]
    fn upstream_paths_preserve_the_original_query_once() {
        let raw = RawQuery("a=1&a=2&empty=&b=%26");
        for (path_op, path, expected) in [
            (ProxyPath::Preserve, "/a", "/a"),
            (ProxyPath::strip("/café"), "/caf%C3%A9", "/"),
            (ProxyPath::strip("/café"), "/caf%C3%A9/x", "/x"),
            (ProxyPath::strip("/api/"), "/api/sub", "/sub"),
            (ProxyPath::Rewrite("/item/{path}"), "/a", ""),
        ] {
            let rewrite = Rewrite {
                path: path_op,
                ..Rewrite::IDENTITY
            };
            let planned = plan_target_base(&rewrite, Some(raw), &Captures::literal(path), 0);
            if expected.is_empty() {
                assert_eq!(planned.err(), Some(400));
            } else {
                let uri = assemble_upstream_uri(&planned.unwrap(), b"").unwrap();
                assert_eq!(uri.to_string(), format!("{expected}?{}", raw.as_str()));
            }
        }
    }

    #[test]
    fn request_target_distinguishes_bare_question_mark_from_absent_query() {
        let bare: Uri = "/search?".parse().unwrap();
        let t_bare = RequestTarget::from_uri(&bare).unwrap();
        assert_eq!(t_bare.query().map(RawQuery::as_str), Some(""));
        assert_eq!(t_bare.original_target(), "/search?");
        assert_eq!(
            t_bare.with_origin("https://a.test"),
            "https://a.test/search?"
        );

        let none: Uri = "/search".parse().unwrap();
        let t_none = RequestTarget::from_uri(&none).unwrap();
        assert_eq!(t_none.query(), None);
        assert_eq!(t_none.original_target(), "/search");
        assert_eq!(
            t_none.with_origin("https://a.test"),
            "https://a.test/search"
        );
    }

    #[test]
    fn transparent_identity_reuses_canonical_path_and_query_without_reassembly() {
        for raw in ["/items?id=7&id=8", "/search?", "/plain"] {
            let uri: Uri = raw.parse().unwrap();
            let target = RequestTarget::from_uri(&uri).unwrap();
            let base = plan_target(
                &Rewrite::IDENTITY,
                &target,
                &Captures::literal(target.path()),
                0,
            )
            .unwrap();
            assert!(matches!(base, TargetBase::Reuse(_)), "{raw}");
            assert_eq!(assemble_upstream_uri(&base, b"").unwrap().to_string(), raw);
        }
        // Lowercase percent-encoding differs from canonical path -> falls back to canonical Transparent.
        let non_canon: Uri = "/caf%c3%a9?a=1".parse().unwrap();
        let target = RequestTarget::from_uri(&non_canon).unwrap();
        let base = plan_target(
            &Rewrite::IDENTITY,
            &target,
            &Captures::literal(target.path()),
            0,
        )
        .unwrap();
        assert!(matches!(base, TargetBase::Transparent { .. }));
        assert_eq!(
            assemble_upstream_uri(&base, b"").unwrap().to_string(),
            "/caf%C3%A9?a=1"
        );
    }

    #[test]
    fn query_modes_and_target_budget_semantics() {
        // Mode 1 (Preserve + Preserve): untouched byte-for-byte even when > 16 KiB or bare '?'.
        let huge_q = format!("q={}", "a".repeat(MAX_TARGET_BYTES));
        let base = plan_target_base(
            &Rewrite::IDENTITY,
            Some(RawQuery(&huge_q)),
            &Captures::literal("/p"),
            0,
        )
        .unwrap();
        let uri = assemble_upstream_uri(&base, b"").unwrap();
        assert_eq!(uri.to_string(), format!("/p?{huge_q}"));

        let bare = plan_target_base(
            &Rewrite::IDENTITY,
            Some(RawQuery("")),
            &Captures::literal("/p"),
            0,
        )
        .unwrap();
        assert_eq!(
            assemble_upstream_uri(&bare, b"").unwrap().to_string(),
            "/p?"
        );

        // Path edited + Query Preserve enforces 16 KiB ceiling (414).
        let path_edited = Rewrite {
            path: ProxyPath::Strip(4),
            ..Rewrite::IDENTITY
        };
        assert_eq!(
            plan_target_base(
                &path_edited,
                Some(RawQuery(&huge_q)),
                &Captures::literal("/api/p"),
                0,
            )
            .err(),
            Some(414)
        );

        // Mode 2 (Discard & assign): ignores malformed incoming query completely.
        let mode2 = Rewrite {
            query: QueryPlan::Edit {
                selection: Selection::Only(""),
                set: &[],
                assigned_packed: "key",
            },
            ..Rewrite::IDENTITY
        };
        let planned = plan_target_base(
            &mode2,
            Some(RawQuery("=bad&%ZZ&a=1")),
            &Captures::literal("/p"),
            7,
        )
        .unwrap();
        assert_eq!(
            assemble_upstream_uri(&planned, b"key=val")
                .unwrap()
                .to_string(),
            "/p?key=val"
        );
        // Empty suffix omits '?'.
        let planned_empty = plan_target_base(
            &mode2,
            Some(RawQuery("=bad&%ZZ")),
            &Captures::literal("/p"),
            0,
        )
        .unwrap();
        assert_eq!(
            assemble_upstream_uri(&planned_empty, b"")
                .unwrap()
                .to_string(),
            "/p"
        );

        // Mode 3 (Select & assign): rejects malformed incoming names with 400,
        // retains matching fields verbatim, and appends suffix.
        let mode3 = Rewrite {
            query: QueryPlan::Edit {
                selection: Selection::Only("q"),
                set: &[],
                assigned_packed: "key",
            },
            ..Rewrite::IDENTITY
        };
        assert_eq!(
            plan_target_base(&mode3, Some(RawQuery("=bad")), &Captures::literal("/p"), 7,).err(),
            Some(400)
        );
        let ok3 = plan_target_base(
            &mode3,
            Some(RawQuery("q=a+b%26c&drop=1&key=client")),
            &Captures::literal("/p"),
            7,
        )
        .unwrap();
        assert_eq!(
            assemble_upstream_uri(&ok3, b"key=val").unwrap().to_string(),
            "/p?q=a+b%26c&key=val"
        );
        // Exceeding 16 KiB in Mode 3 fails with 414.
        assert_eq!(
            plan_target_base(&mode3, Some(RawQuery(&huge_q)), &Captures::literal("/p"), 7,).err(),
            Some(414)
        );
    }

    #[test]
    fn dynamic_query_budget_includes_path_retained_query_and_separators() {
        use crate::proxy::prepared::{PreparedQuery, PreparedRoute, QueryPart};
        use crate::proxy::variables::{ResolveError, Snapshot};

        // "/p" (2) + "?" (1) + "q=12345678" (10) + "&" (1) + "a=&b=" (5)
        // leaves 16,365 bytes for the two encoded dynamic values.
        const FILL: usize = 12_365;
        const REPEATS: usize = 1_000;
        let uri: Uri = "/p?q=12345678".parse().unwrap();
        let target = RequestTarget::from_uri(&uri).unwrap();
        let path: &str = target.path();
        let caps = Captures::literal(path);
        let rewrite = Rewrite {
            query: QueryPlan::Edit {
                selection: Selection::Only("q"),
                set: &[],
                assigned_packed: "a&b",
            },
            ..Rewrite::IDENTITY
        };
        let base = plan_target(&rewrite, &target, &caps, 0).unwrap();
        let route = |fill_len: usize| {
            let fill: &'static str = Box::leak("x".repeat(fill_len).into_boxed_str());
            let slot0: &'static [Segment] =
                Box::leak(vec![Segment::Literal(fill)].into_boxed_slice());
            let repeated = vec![Segment::Variable(Variable::RequestPath); REPEATS];
            let slot1: &'static [Segment] = Box::leak(repeated.into_boxed_slice());
            PreparedRoute {
                query: PreparedQuery::Mixed(vec![
                    QueryPart::Dynamic { key: "a", slot: 0 },
                    QueryPart::Dynamic { key: "b", slot: 1 },
                ]),
                query_slots: vec![slot0, slot1],
                remove: Vec::new(),
                set: Vec::new(),
                header_slots: Vec::new(),
                origin: None,
            }
        };
        let authority: Authority = "app.test".parse().unwrap();
        let snapshot = Snapshot {
            peer: None,
            method: "GET",
            scheme: "https",
            authority: &authority,
            port: 443,
            version: Some("HTTP/1.1"),
            path,
            host_name: "app.test",
            host_origin: "https://app.test",
            listener_name: "edge",
        };

        let exact = route(FILL);
        assert_eq!(dynamic_query_limit(&exact, &base), Some(16_365));
        let dynamic = exact.resolve_dynamic(&snapshot, 16_365).unwrap().unwrap();
        assert_eq!(dynamic.query[0].len(), FILL);
        // RequestPath "/p" encodes '/' as %2F, so each repeated segment is 4 bytes.
        assert_eq!(dynamic.query[1].len(), 4 * REPEATS);
        let mut suffix = Vec::new();
        assert!(exact.assemble_query_suffix(Some(&dynamic.query), &mut suffix));
        let base = plan_target(&rewrite, &target, &caps, suffix.len()).unwrap();
        let upstream = assemble_upstream_uri(&base, &suffix).unwrap();
        assert_eq!(upstream.to_string().len(), MAX_TARGET_BYTES);

        let over = route(FILL + 1);
        assert_eq!(
            over.resolve_dynamic(&snapshot, 16_365).err(),
            Some(ResolveError::TargetTooLong)
        );
        assert_eq!(ResolveError::TargetTooLong.status(), 414);
    }
}
