use std::time::Duration;
pub type Text = &'static str;

// Positions in the corresponding Site slices. Names remain available for
// diagnostics, but the proxy never has to resolve a configuration reference.
/// A route's position in its host's `routes`. Compiled selectors return it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteId(pub u32);
#[derive(Debug, Clone, Copy)]
pub struct HostId(pub usize);
#[derive(Debug, Clone, Copy)]
pub struct PoolId(pub usize);
#[derive(Debug, Clone, Copy)]
pub struct ProviderId(pub usize);
#[derive(Debug, Clone, Copy)]
pub struct PolicyId(pub usize);
#[derive(Debug, Clone, Copy)]
pub struct NetworkId(pub usize);

#[derive(Debug)]
pub enum Scope {
    Any,
    Devices {
        names: &'static [Text],
        required_for_readiness: bool,
    },
}
#[derive(Debug)]
pub struct Listener {
    pub scope: Scope,
    pub name: Text,
    pub names: &'static [(Text, HostId)],
    pub binds: &'static [Text],
    pub https: bool,
    pub http3: bool,
    pub http2_idle_seconds: u64,
    pub redirect_plain: bool,
    pub compression: u32,
}
#[derive(Debug)]
pub struct Certificate {
    pub chain: Text,
    pub key: Text,
    pub roots: Option<Text>,
}
#[derive(Debug)]
pub struct Host {
    pub name: Text,
    pub origin: Text,
    pub aliases: &'static [Text],
    pub certificate: Option<Certificate>,
    pub redirect_http: bool,
    pub redirect_unsafe: bool,
    pub redirect_status: u16,
    pub routes: &'static [Route],
    pub table_prefixes: &'static [Text],
    pub callbacks: &'static [(Text, ProviderId)],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteMatch {
    Exact,
    Regex,
    Prefix,
}

#[derive(Debug)]
pub struct FileAction {
    pub root: Text,
    pub relative: Text,
    pub download_name: Option<Text>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginPolicy {
    Default,
    SameOrigin,
    SameOriginOrAbsent,
}
#[derive(Debug, Clone, Copy)]
pub enum SigningAlgorithm {
    RS256,
    ES256,
}
impl SigningAlgorithm {
    // Part of the persisted session binding. Keep independent of Rust debug output.
    pub fn name(self) -> Text {
        match self {
            Self::RS256 => "RS256",
            Self::ES256 => "ES256",
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub struct SharedCallback {
    pub origin: Text,
    pub path: Text,
}

#[derive(Debug, Clone, Copy)]
pub enum ProxyPath {
    Preserve,
    Strip(usize),
    Rewrite(Text),
}
impl ProxyPath {
    // The DFA has matched the whole literal. Each non-ASCII byte occupies
    // three bytes in the canonical path. Evaluate this in the static site.
    pub const fn strip(prefix: Text) -> Self {
        let bytes = prefix.as_bytes();
        let mut len = bytes.len();
        let mut i = 0;
        while i < bytes.len() {
            if !bytes[i].is_ascii() {
                len += 2;
            }
            i += 1;
        }
        Self::Strip(len)
    }
}

#[derive(Debug)]
pub enum Action {
    Proxy {
        pool: PoolId,
        path: ProxyPath,
    },
    Return(u16),
    Redirect {
        origin: Text,
        target: Text,
        status: u16,
    },
    File(FileAction),
}

#[derive(Debug)]
pub struct Route {
    pub matcher: RouteMatch,
    pub action: Action,
    pub signed: Option<Text>,
    pub nginx_key: bool,
    pub pass_authorization: bool,
    pub drop_headers: &'static [Text],
    pub origin_up: Option<Text>,
    pub networks: &'static [NetworkId],
    pub exclude: &'static [Text],
    pub req_headers: &'static [(Text, Text)],
    pub res_headers: &'static [(Text, Text)],
    pub cross: bool,
    pub origin_policy: OriginPolicy,
    pub max_body: u64,
    pub strict_cookies: bool,
    pub path: Text,
    pub websocket: bool,
    pub policy: Option<PolicyId>,
    pub api: bool,
}
impl Host {
    pub fn route(&self, id: RouteId) -> &Route {
        &self.routes[id.0 as usize]
    }
    pub fn callback(&self, path: &str) -> Option<ProviderId> {
        let i = self
            .callbacks
            .binary_search_by_key(&path, |&(key, _)| key)
            .ok()?;
        Some(self.callbacks[i].1)
    }
}

#[derive(Debug)]
pub enum Endpoint {
    Tcp(Text, u16),
    Unix(Text),
}
#[derive(Debug)]
pub struct Pool {
    pub name: Text,
    pub endpoints: &'static [Endpoint],
    pub sni: Option<Text>,
    pub ca: Option<Text>,
    pub authority: Option<Text>,
    pub connect: u64,
    pub idle: u64,
    pub keepalive: u64,
    pub ws_idle: u64,
}
#[derive(Debug, Clone, Copy)]
pub struct SessionPolicy {
    pub max_age: i64,
    pub idle: i64,
    pub refresh_before: Option<i64>,
}
#[derive(Debug)]
pub struct Provider {
    pub session: SessionPolicy,
    pub name: Text,
    pub issuer: Text,
    pub client: Text,
    pub credential: Text,
    pub scopes: &'static [Text],
    pub groups_claim: Text,
    pub signing_algorithm: SigningAlgorithm,
    pub callback: Option<SharedCallback>,
}
#[derive(Debug, Clone, Copy)]
pub enum AuthBackend {
    Oidc(ProviderId),
    Forward {
        check: Text,
        socket: Option<Text>,
        login: Text,
    },
}

#[derive(Debug)]
pub struct Policy {
    pub name: Text,
    pub backend: AuthBackend,
    pub groups: &'static [Text],
    pub identity: bool,
}
pub struct Site {
    pub access_log: bool,
    pub listeners: &'static [Listener],
    pub hosts: &'static [Host],
    pub pools: &'static [Pool],
    pub providers: &'static [Provider],
    pub policies: &'static [Policy],
    pub networks: &'static [Text],
}
impl Pool {
    pub fn timeout(&self, ws: bool) -> Duration {
        Duration::from_secs(if ws { self.ws_idle } else { self.idle })
    }
}
