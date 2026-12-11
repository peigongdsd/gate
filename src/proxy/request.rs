//! Ingress decisions before Pingora selects an upstream.
use super::*;

struct BoundRequest {
    host: &'static Host,
    id: HostId,
    authority: Authority,
    port: u16,
    path: String,
    suffix: String,
    safe: bool,
    redirect: bool,
}

struct RoutedRequest<'a> {
    request: &'a BoundRequest,
    route: &'static Route,
    caps: Option<regex::Captures<'a>>,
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
fn upstream_target(
    transform: ProxyPath,
    path: &str,
    suffix: &str,
    caps: &Option<regex::Captures<'_>>,
) -> Option<String> {
    let mut target = match transform {
        ProxyPath::Preserve => path.to_owned(),
        ProxyPath::Strip(len) => {
            let rest = path.get(len..)?;
            if rest.starts_with('/') {
                rest.to_owned()
            } else {
                format!("/{rest}")
            }
        }
        ProxyPath::Rewrite(template) => canon(&crate::routes::expand(template, caps, path))?,
    };
    target.push_str(suffix);
    Some(target)
}

impl Gateway {
    pub(super) async fn filter_request(&self, s: &mut Session, ctx: &mut Context) -> Result<bool> {
        let bound = match self.bind_host(s) {
            Ok(bound) => bound,
            Err(status) => return reply(s, status, &[], "").await,
        };
        ctx.host = Some(bound.id);
        let h = bound.host;
        let path = bound.path.as_str();
        if bound.redirect {
            if !bound.safe && !h.redirect_unsafe {
                return reply(s, 403, &[], "").await;
            }
            let url = format!("{}{path}{}", h.origin, bound.suffix);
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
        let Some((route, caps)) = routes.select(path).map_err(|e| {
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
        match self.authorize(req, ctx, routed).await {
            Ok(authorized) => self.dispatch(s, ctx, authorized).await,
            Err(Denial::Status(status)) => reply(s, status, &[], "").await,
            Err(Denial::Redirect(url)) => reply(s, 302, &[("location", &url)], "").await,
            Err(Denial::Login(provider)) => {
                self.login(s, h, provider, format!("{path}{}", bound.suffix))
                    .await
            }
            Err(Denial::Unavailable(stage)) => unavailable(s, h, stage).await,
        }
    }

    fn bind_host(&self, s: &Session) -> std::result::Result<BoundRequest, u16> {
        let req = s.req_header();
        let authority = request_authority(&req.headers, &req.uri)?;
        let bound = if self.listener.https && !self.bridge {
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
        let Some(path) = canon(req.uri.path()) else {
            return Err(400);
        };
        let suffix = req.uri.query().map(|q| format!("?{q}")).unwrap_or_default();
        let safe = matches!(req.method.as_str(), "GET" | "HEAD");
        Ok(BoundRequest {
            host: h,
            id: bound.id,
            authority,
            port,
            path,
            suffix,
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
        let path = &routed.request.path;
        let peer = routed.peer;
        if !self.rules.routing.allowed(r, peer) {
            return Err(403);
        }
        check_headers(r, h.origin, headers)?;
        let signed = self.rules.signed(r, path, req.uri.query().unwrap_or(""));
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
                AuthBackend::Oidc(provider) => {
                    self.native_auth(req, ctx, &routed, policy, provider)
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
            ref path,
            ref suffix,
            safe,
            ..
        } = *routed.request;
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
            ctx.user = Some(Identity {
                issuer: policy.name.to_string(),
                subject: user.to_string(),
                groups: vec![],
                csrf: String::new(),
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
        if !policy.groups.is_empty()
            && !me
                .groups
                .iter()
                .any(|g| policy.groups.contains(&g.as_str()))
        {
            return Err(Denial::Status(403));
        }
        if r.origin_policy == OriginPolicy::Default
            && (ctx.ws || (!safe && req.method != "OPTIONS"))
            && headers.get("origin").and_then(|v| v.to_str().ok()) != Some(h.origin)
        {
            return Err(Denial::Status(403));
        }
        if policy.identity {
            ctx.user = Some(me)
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
            ref path,
            ref suffix,
            ref authority,
            port,
            ..
        } = *request;
        let (pool, transform) = match &r.action {
            Action::File(file) => {
                let relative = crate::routes::expand(file.relative, &caps, path);
                return self.rules.file(s, file, r.res_headers, relative).await;
            }
            Action::Redirect {
                origin,
                target,
                status,
            } => {
                let expanded = crate::routes::expand(target, &caps, path);
                let Some(url) = redirect_location(origin, &expanded, suffix) else {
                    return reply(s, 400, &[], "").await;
                };
                return reply(s, *status, &[("location", &url)], "").await;
            }
            Action::Return(status) => return reply(s, *status, r.res_headers, "").await,
            Action::Proxy { pool, path } => (*pool, *path),
        };
        let Some(target) = upstream_target(transform, path, suffix, &caps) else {
            return reply(s, 400, &[], "").await;
        };
        ctx.target = target;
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
        let suffix = "?a=1&a=2&empty=&b=%26";
        for (transform, path, expected) in [
            (ProxyPath::Preserve, "/a", "/a"),
            (ProxyPath::strip("/café"), "/caf%C3%A9", "/"),
            (ProxyPath::strip("/café"), "/caf%C3%A9/x", "/x"),
            (ProxyPath::strip("/api/"), "/api/sub", "/sub"),
            (ProxyPath::Rewrite("/item/{path}"), "/a", ""),
        ] {
            let target = upstream_target(transform, path, suffix, &None);
            if expected.is_empty() {
                assert!(target.is_none());
            } else {
                assert_eq!(target.unwrap(), format!("{expected}{suffix}"));
            }
        }
    }
}
