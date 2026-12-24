use std::time::Duration;
pub type Text = &'static str;

// Positions in the corresponding Site slices. Names remain available for
// diagnostics, but the proxy never has to resolve a configuration reference.
/// A route's position in its host's `routes`. Compiled selectors return it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostId(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolId(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialId(pub usize);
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
    pub http1_idle_seconds: u64,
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
    pub acme_webroot: Option<Text>,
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
pub struct Bundle {
    pub directory: Text,
    pub manifest: &'static [u8],
    pub mount: Option<usize>,
    pub index: Option<Text>,
    pub fallback: Option<Text>,
}

#[derive(Debug)]
pub struct FileAction {
    pub bundle: Option<Bundle>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyPath {
    Preserve,
    Strip(usize),
    Rewrite(Text),
}
impl ProxyPath {
    // The DFA has matched the whole literal. Each non-ASCII byte occupies
    // three bytes in the canonical path. Evaluate this in the static site.
    pub const fn strip(prefix: Text) -> Self {
        Self::Strip(encoded_len(prefix))
    }
}

/// Typed request facts available to configured rewrite expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variable {
    ClientIp,
    ClientPort,
    PeerIp,
    PeerPort,
    RequestMethod,
    RequestScheme,
    RequestHost,
    RequestAuthority,
    RequestPort,
    RequestVersion,
    RequestPath,
    HostName,
    HostPublicOrigin,
    ListenerName,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    Literal(Text),
    Variable(Variable),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Literal(Text),
    Credential(CredentialId),
    Template(&'static [Segment]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderValueSpec {
    Literal(Text),
    Credential { id: CredentialId, prefix: Text },
    Template(&'static [Segment]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    All,
    /// Pre-packed `&`-delimited sorted unique query parameter names.
    /// An empty slice denotes Mode 2 (discard all incoming query fields).
    Only(Text),
    /// Pre-packed `&`-delimited sorted unique query parameter names to exclude.
    Except(Text),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryAssignment {
    pub key: Text,
    pub value: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryPlan {
    Preserve,
    Edit {
        selection: Selection,
        set: &'static [QueryAssignment],
        /// Pre-packed `&`-delimited sorted unique keys assigned in `set`.
        assigned_packed: Text,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderAssignment {
    pub name: Text,
    pub value: HeaderValueSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderPlan {
    pub remove: &'static [Text],
    pub set: &'static [HeaderAssignment],
    pub origin: Option<Text>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rewrite {
    pub path: ProxyPath,
    pub query: QueryPlan,
    pub headers: HeaderPlan,
}

#[allow(dead_code)]
impl Rewrite {
    pub const IDENTITY: Self = Self {
        path: ProxyPath::Preserve,
        query: QueryPlan::Preserve,
        headers: HeaderPlan {
            remove: &[],
            set: &[],
            origin: None,
        },
    };

    pub const fn is_edited(&self) -> bool {
        !matches!(self.path, ProxyPath::Preserve) || matches!(self.query, QueryPlan::Edit { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyRoutePlan {
    pub pool: PoolId,
    pub rewrite: Rewrite,
}
pub const fn encoded_len(prefix: Text) -> usize {
    let bytes = prefix.as_bytes();
    let mut len = bytes.len();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii() {
            len += 2;
        }
        i += 1;
    }
    len
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Off,
    Global,
    Listener,
    Host,
    Route,
}

#[derive(Debug, PartialEq, Eq)]
pub struct View {
    pub hosts: &'static [HostId],
    pub requests: Level,
    pub latency: Level,
    pub certificates: bool,
    pub activity: bool,
    pub upstreams: bool,
    pub authentication: bool,
    pub devices: bool,
    pub http3: bool,
}

#[derive(Debug)]
pub enum Action {
    Metrics(View),
    Proxy {
        pool: PoolId,
        rewrite: Rewrite,
    },
    Return(u16),
    Redirect {
        origin: Text,
        target: Text,
        status: u16,
    },
    File(FileAction),
}

#[allow(dead_code)]
impl Action {
    pub const fn proxy(plan: Option<ProxyRoutePlan>) -> Self {
        match plan {
            Some(ProxyRoutePlan { pool, rewrite }) => Self::Proxy { pool, rewrite },
            None => panic!("Proxy action missing entry in ROUTE_REWRITES"),
        }
    }
}

#[derive(Debug)]
pub struct Route {
    pub matcher: RouteMatch,
    pub action: Action,
    pub signed: Option<Text>,
    pub nginx_key: bool,
    pub pass_authorization: bool,
    pub networks: &'static [NetworkId],
    pub exclude: &'static [Text],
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
#[derive(Debug, Clone, Copy)]
pub struct PoolCredential {
    pub name: Text,
    pub credential: Text,
}
#[derive(Debug)]
pub struct Pool {
    pub name: Text,
    pub endpoints: &'static [Endpoint],
    pub credentials: &'static [PoolCredential],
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
pub use crate::policy_input::{Claim, ClaimSource, ClaimType};
/// Decision-bearing provider schema shared between `SITE` and the verified
/// `site.rs` metadata header.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct ProviderSchema {
    pub name: Text,
    pub scopes: &'static [Text],
    pub claims: &'static [Claim],
}
#[derive(Debug)]
pub struct ClaimsRequest {
    pub json: Text,
    pub always: bool,
}
#[derive(Debug)]
pub struct Provider {
    pub group: Option<Text>,
    pub session: SessionPolicy,
    pub name: Text,
    pub issuer: Text,
    pub client: Text,
    pub credential: Text,
    pub scopes: &'static [Text],
    pub claims: &'static [Claim],
    pub schema_hash: Text,
    pub claims_request: Option<ClaimsRequest>,
    pub signing_algorithm: SigningAlgorithm,
    pub callback: Option<SharedCallback>,
}
#[derive(Debug, Clone, Copy)]
pub enum AuthBackend {
    Oidc {
        provider: ProviderId,
    },
    Forward {
        check: Text,
        socket: Option<Text>,
        login: Text,
    },
}

#[allow(dead_code)]
impl AuthBackend {
    pub const fn oidc(provider: Option<ProviderId>) -> Self {
        match provider {
            Some(provider) => Self::Oidc { provider },
            None => panic!("OIDC policy missing provider in POLICY_PROVIDERS"),
        }
    }

    pub const fn forward(
        provider: Option<ProviderId>,
        check: Text,
        socket: Option<Text>,
        login: Text,
    ) -> Self {
        assert!(
            provider.is_none(),
            "forwardAuth policy unexpectedly had provider in POLICY_PROVIDERS"
        );
        Self::Forward {
            check,
            socket,
            login,
        }
    }
}

#[derive(Debug)]
pub struct Policy {
    pub name: Text,
    pub backend: AuthBackend,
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
