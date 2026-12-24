//! Startup credential loading, validation, and pre-encoding for upstream
//! request transformations (Issue #42).
//!
//! Secret material lives exclusively in `PreparedRoute` (`query_suffix` and
//! `HeaderValue`s marked `set_sensitive(true)`). Diagnostics identify only the
//! host, route, pool, credential name, or field name — never secret bytes.

use crate::model::*;
use crate::proxy::transform::{
    self, HeaderClass, MAX_CREDENTIAL_BYTES, MAX_QUERY_NAME_BYTES, MAX_TARGET_BYTES,
};
use crate::proxy::variables::{self, ResolveError, Snapshot, TemplateSink};
use anyhow::{bail, ensure, Result};
use http::{header::HeaderName, HeaderValue};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

pub(crate) const MAX_DYNAMIC_HEADER_BYTES: usize = 32 * 1024;

pub(crate) enum PreparedQuery {
    Static(Vec<u8>),
    Mixed(Vec<QueryPart>),
}

pub(crate) enum QueryPart {
    Static(Vec<u8>),
    Dynamic { key: Text, slot: usize },
}

pub(crate) enum PreparedHeaderValue {
    Static(HeaderValue),
    Dynamic { slot: usize },
}

pub(crate) struct PreparedHeader {
    pub(crate) name: HeaderName,
    pub(crate) value: PreparedHeaderValue,
}

pub(crate) struct PreparedRoute {
    pub(crate) query: PreparedQuery,
    pub(crate) query_slots: Vec<&'static [Segment]>,
    pub(crate) remove: Vec<HeaderName>,
    pub(crate) set: Vec<PreparedHeader>,
    pub(crate) header_slots: Vec<&'static [Segment]>,
    pub(crate) origin: Option<HeaderValue>,
}

pub(crate) struct DynamicValues {
    pub(crate) query: Vec<Vec<u8>>,
    pub(crate) headers: Vec<HeaderValue>,
}

fn query_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn hex_upper(nibble: u8) -> u8 {
    if nibble < 10 {
        nibble + b'0'
    } else {
        nibble + 55
    }
}

struct QuerySink<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}

impl TemplateSink for QuerySink<'_> {
    fn push(&mut self, bytes: &[u8]) -> Result<(), ResolveError> {
        let available = self.limit.saturating_sub(self.out.len());
        let mut needed = 0usize;
        for &byte in bytes {
            let width = if query_unreserved(byte) { 1 } else { 3 };
            needed = needed
                .checked_add(width)
                .ok_or(ResolveError::TargetTooLong)?;
            if needed > available {
                return Err(ResolveError::TargetTooLong);
            }
        }
        self.out.reserve(needed);
        for &byte in bytes {
            if query_unreserved(byte) {
                self.out.push(byte);
            } else {
                self.out.push(b'%');
                self.out.push(hex_upper(byte >> 4));
                self.out.push(hex_upper(byte & 0x0f));
            }
        }
        Ok(())
    }
}

struct HeaderSink<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}

impl TemplateSink for HeaderSink<'_> {
    fn push(&mut self, bytes: &[u8]) -> Result<(), ResolveError> {
        let remaining = self.limit.saturating_sub(self.out.len());
        if bytes.len() > remaining {
            return Err(ResolveError::TooLarge);
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }
}

fn fixed_query_suffix_len(parts: &[QueryPart]) -> usize {
    let mut total = 0usize;
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            total = total.saturating_add(1);
        }
        match part {
            QueryPart::Static(bytes) => total = total.saturating_add(bytes.len()),
            QueryPart::Dynamic { key, .. } => {
                total = total.saturating_add(key.len()).saturating_add(1);
            }
        }
    }
    total
}

impl PreparedRoute {
    pub(crate) fn has_dynamic(&self) -> bool {
        !self.query_slots.is_empty() || !self.header_slots.is_empty()
    }

    pub(crate) fn has_dynamic_query(&self) -> bool {
        !self.query_slots.is_empty()
    }

    /// Length of the mixed suffix with every dynamic value empty. Static query
    /// routes return their complete suffix length.
    pub(crate) fn query_fixed_len(&self) -> usize {
        match &self.query {
            PreparedQuery::Static(suffix) => suffix.len(),
            PreparedQuery::Mixed(parts) => fixed_query_suffix_len(parts),
        }
    }

    pub(crate) fn query_suffix_len(&self, dynamic_query: Option<&[Vec<u8>]>) -> usize {
        match &self.query {
            PreparedQuery::Static(suffix) => suffix.len(),
            PreparedQuery::Mixed(parts) => {
                let mut total = 0usize;
                for (index, part) in parts.iter().enumerate() {
                    if index > 0 {
                        total = total.saturating_add(1);
                    }
                    match part {
                        QueryPart::Static(bytes) => total = total.saturating_add(bytes.len()),
                        QueryPart::Dynamic { key, slot } => {
                            let Some(value) = dynamic_query.and_then(|q| q.get(*slot)) else {
                                return usize::MAX;
                            };
                            total = total
                                .saturating_add(key.len())
                                .saturating_add(1)
                                .saturating_add(value.len());
                        }
                    }
                }
                total
            }
        }
    }

    pub(crate) fn assemble_query_suffix(
        &self,
        dynamic_query: Option<&[Vec<u8>]>,
        out: &mut Vec<u8>,
    ) -> bool {
        let PreparedQuery::Mixed(parts) = &self.query else {
            return false;
        };
        out.clear();
        for (index, part) in parts.iter().enumerate() {
            if index > 0 {
                out.push(b'&');
            }
            match part {
                QueryPart::Static(bytes) => out.extend_from_slice(bytes),
                QueryPart::Dynamic { key, slot } => {
                    let Some(value) = dynamic_query.and_then(|q| q.get(*slot)) else {
                        return false;
                    };
                    out.extend_from_slice(key.as_bytes());
                    out.push(b'=');
                    out.extend_from_slice(value);
                }
            }
        }
        true
    }

    pub(crate) fn resolve_dynamic(
        &self,
        snapshot: &Snapshot<'_>,
        query_limit: usize,
    ) -> std::result::Result<Option<DynamicValues>, ResolveError> {
        if !self.has_dynamic() {
            return Ok(None);
        }
        let mut query = Vec::with_capacity(self.query_slots.len());
        let mut query_used = 0usize;
        for template in &self.query_slots {
            let remaining = query_limit
                .checked_sub(query_used)
                .ok_or(ResolveError::TargetTooLong)?;
            let mut encoded = Vec::new();
            let mut sink = QuerySink {
                out: &mut encoded,
                limit: remaining,
            };
            variables::append_template(template, snapshot, &mut sink)?;
            query_used = query_used
                .checked_add(encoded.len())
                .ok_or(ResolveError::TargetTooLong)?;
            query.push(encoded);
        }
        let mut headers = Vec::with_capacity(self.header_slots.len());
        let mut header_used = 0usize;
        for template in &self.header_slots {
            let remaining = MAX_DYNAMIC_HEADER_BYTES
                .checked_sub(header_used)
                .ok_or(ResolveError::TooLarge)?;
            let mut raw = Vec::new();
            let mut sink = HeaderSink {
                out: &mut raw,
                limit: remaining,
            };
            variables::append_template(template, snapshot, &mut sink)?;
            if !transform::valid_header_value(&raw) {
                return Err(ResolveError::BadRequest);
            }
            let value = HeaderValue::from_bytes(&raw).map_err(|_| ResolveError::BadRequest)?;
            header_used = header_used
                .checked_add(raw.len())
                .ok_or(ResolveError::TooLarge)?;
            headers.push(value);
        }
        Ok(Some(DynamicValues { query, headers }))
    }
}

impl std::fmt::Debug for PreparedRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let query_len = match &self.query {
            PreparedQuery::Static(suffix) => suffix.len(),
            PreparedQuery::Mixed(parts) => parts.len(),
        };
        f.debug_struct("PreparedRoute")
            .field("query_len", &query_len)
            .field("query_slots", &self.query_slots.len())
            .field("remove", &self.remove)
            .field("set_len", &self.set.len())
            .field("header_slots", &self.header_slots.len())
            .field("has_origin", &self.origin.is_some())
            .finish()
    }
}

#[derive(Debug, Default)]
pub(crate) struct PreparedRewrites {
    hosts: Vec<Vec<Option<PreparedRoute>>>,
}

impl PreparedRewrites {
    pub(crate) fn load() -> Result<Self> {
        let dir = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
        Self::load_site(&crate::site::SITE, dir.as_deref())
    }

    pub(crate) fn load_site(site: &Site, cred_dir: Option<&Path>) -> Result<Self> {
        let mut raw_cache: HashMap<(usize, usize), Vec<u8>> = HashMap::new();
        let mut hosts = Vec::with_capacity(site.hosts.len());
        for host in site.hosts {
            let mut routes = Vec::with_capacity(host.routes.len());
            for route in host.routes {
                let prepared = match &route.action {
                    Action::Proxy { pool, rewrite } => Some(prepare_route(
                        site,
                        host.name,
                        route,
                        *pool,
                        rewrite,
                        cred_dir,
                        &mut raw_cache,
                    )?),
                    _ => None,
                };
                routes.push(prepared);
            }
            hosts.push(routes);
        }
        Ok(Self { hosts })
    }

    pub(crate) fn route(&self, host: HostId, route: RouteId) -> Option<&PreparedRoute> {
        self.hosts
            .get(host.0)
            .and_then(|r| r.get(route.0 as usize))
            .and_then(Option::as_ref)
    }
}

fn valid_query_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_QUERY_NAME_BYTES
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Offline static checks on a proxy route's `Rewrite` (usable without runtime
/// credential files in `configured_routing_tables_compile`).
pub(crate) fn validate_static_rewrite(
    site: &Site,
    host: &str,
    route: &Route,
    pool: PoolId,
    rewrite: &Rewrite,
) -> Result<()> {
    ensure!(
        pool.0 < site.pools.len(),
        "host {host} route {}: upstream pool index out of range",
        route.path
    );
    let pool_def = &site.pools[pool.0];
    let mut removed_lower: HashSet<String> = HashSet::new();
    for &name in rewrite.headers.remove {
        ensure!(
            transform::classify_header(name.as_bytes()) != HeaderClass::Reserved,
            "host {host} route {}: reserved header cannot be removed ({name})",
            route.path
        );
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            anyhow::anyhow!(
                "host {host} route {}: invalid header name in remove ({name})",
                route.path
            )
        })?;
        let lower = name.to_ascii_lowercase();
        ensure!(
            removed_lower.insert(lower),
            "host {host} route {}: duplicate header removal ({name})",
            route.path
        );
    }

    if let Some(origin) = rewrite.headers.origin {
        ensure!(
            transform::valid_header_value(origin.as_bytes()),
            "host {host} route {}: invalid upstream origin header value",
            route.path
        );
        HeaderValue::from_str(origin).map_err(|_| {
            anyhow::anyhow!(
                "host {host} route {}: invalid upstream origin header value",
                route.path
            )
        })?;
    }

    let mut set_lower: HashSet<String> = HashSet::new();
    for assign in rewrite.headers.set {
        let class = transform::classify_header(assign.name.as_bytes());
        match (class, assign.value) {
            (HeaderClass::Application, _) => {}
            (HeaderClass::AuthOnly, HeaderValueSpec::Credential { .. }) => {
                ensure!(
                    !route.pass_authorization,
                    "host {host} route {}: Authorization assignment conflicts with passAuthorization",
                    route.path
                );
            }
            (HeaderClass::AuthOnly, HeaderValueSpec::Literal(_) | HeaderValueSpec::Template(_)) => {
                bail!(
                    "host {host} route {}: Authorization header requires an upstream credential",
                    route.path
                );
            }
            (HeaderClass::RemoveOnly, _) | (HeaderClass::Reserved, _) => {
                bail!(
                    "host {host} route {}: header cannot be assigned ({})",
                    route.path,
                    assign.name
                );
            }
        }
        HeaderName::from_bytes(assign.name.as_bytes()).map_err(|_| {
            anyhow::anyhow!(
                "host {host} route {}: invalid header name ({})",
                route.path,
                assign.name
            )
        })?;
        let lower = assign.name.to_ascii_lowercase();
        ensure!(
            !removed_lower.contains(&lower),
            "host {host} route {}: header both removed and assigned ({})",
            route.path,
            assign.name
        );
        ensure!(
            set_lower.insert(lower),
            "host {host} route {}: duplicate header assignment ({})",
            route.path,
            assign.name
        );
        match assign.value {
            HeaderValueSpec::Literal(v) => {
                ensure!(
                    transform::valid_header_value(v.as_bytes()),
                    "host {host} route {}: invalid header value for {}",
                    route.path,
                    assign.name
                );
                HeaderValue::from_str(v).map_err(|_| {
                    anyhow::anyhow!(
                        "host {host} route {}: invalid header value for {}",
                        route.path,
                        assign.name
                    )
                })?;
            }
            HeaderValueSpec::Credential { id, prefix } => {
                ensure!(
                    id.0 < pool_def.credentials.len(),
                    "host {host} route {}: header {} references unknown credential",
                    route.path,
                    assign.name
                );
                ensure!(
                    route.policy.is_some(),
                    "host {host} route {}: header credential {} requires a non-public access policy",
                    route.path,
                    assign.name
                );
                ensure!(
                    transform::valid_header_prefix(prefix.as_bytes()),
                    "host {host} route {}: invalid prefix on header credential {}",
                    route.path,
                    assign.name
                );
            }
            HeaderValueSpec::Template(segments) => {
                ensure!(
                    !segments.is_empty(),
                    "host {host} route {}: empty header template for {}",
                    route.path,
                    assign.name
                );
            }
        }
    }

    if let QueryPlan::Edit {
        selection,
        set,
        assigned_packed,
    } = rewrite.query
    {
        let sel_packed = match selection {
            Selection::All => "",
            Selection::Only(s) | Selection::Except(s) => s,
        };
        let mut sel_set: HashSet<&str> = HashSet::new();
        if !sel_packed.is_empty() {
            for k in sel_packed.split('&') {
                ensure!(
                    valid_query_name(k) && sel_set.insert(k),
                    "host {host} route {}: invalid or duplicate query selection name",
                    route.path
                );
            }
        }
        let mut assigned_keys: Vec<&str> = Vec::with_capacity(set.len());
        let mut assigned_set: HashSet<&str> = HashSet::new();
        for assign in set {
            ensure!(
                valid_query_name(assign.key) && assigned_set.insert(assign.key),
                "host {host} route {}: invalid or duplicate query assignment ({})",
                route.path,
                assign.key
            );
            ensure!(
                !sel_set.contains(assign.key),
                "host {host} route {}: query parameter {} cannot overlap with pass/remove",
                route.path,
                assign.key
            );
            assigned_keys.push(assign.key);
            match assign.value {
                Value::Credential(id) => {
                    ensure!(
                        id.0 < pool_def.credentials.len(),
                        "host {host} route {}: query {} references unknown credential",
                        route.path,
                        assign.key
                    );
                    ensure!(
                        route.policy.is_some(),
                        "host {host} route {}: query credential {} requires a non-public access policy",
                        route.path,
                        assign.key
                    );
                    ensure!(
                        matches!(selection, Selection::Only(_)),
                        "host {host} route {}: query credential {} requires explicit query.pass",
                        route.path,
                        assign.key
                    );
                }
                Value::Template(segments) => {
                    ensure!(
                        !segments.is_empty(),
                        "host {host} route {}: empty query template for {}",
                        route.path,
                        assign.key
                    );
                }
                Value::Literal(_) => {}
            }
        }
        ensure!(
            assigned_packed == assigned_keys.join("&"),
            "host {host} route {}: assigned_packed does not match query set keys",
            route.path
        );
    }

    Ok(())
}

fn load_raw_credential<'a>(
    pool: &Pool,
    pool_idx: usize,
    cred_id: CredentialId,
    cred_dir: Option<&Path>,
    cache: &'a mut HashMap<(usize, usize), Vec<u8>>,
) -> Result<&'a [u8]> {
    let key = (pool_idx, cred_id.0);
    if let std::collections::hash_map::Entry::Vacant(slot) = cache.entry(key) {
        let cred = &pool.credentials[cred_id.0];
        let dir = cred_dir.ok_or_else(|| {
            anyhow::anyhow!(
                "missing CREDENTIALS_DIRECTORY for upstream {} credential {}",
                pool.name,
                cred.name
            )
        })?;
        // Ensure cred.credential is a single path segment without traversal.
        let file_name = Path::new(cred.credential);
        ensure!(
            file_name.file_name() == Some(OsStr::new(cred.credential))
                && !cred.credential.is_empty(),
            "invalid credential identifier for upstream {} credential {}",
            pool.name,
            cred.name
        );
        let path = dir.join(file_name);
        let file = File::open(&path).map_err(|e| {
            anyhow::anyhow!(
                "failed to open credential {} for upstream {}: {}",
                cred.name,
                pool.name,
                e.kind()
            )
        })?;
        let mut raw = Vec::new();
        // Read at most MAX_CREDENTIAL_BYTES + 3 bytes (+2 for trailing CRLF, +1 to detect overflow).
        let cap = (MAX_CREDENTIAL_BYTES + 3) as u64;
        file.take(cap).read_to_end(&mut raw).map_err(|e| {
            anyhow::anyhow!(
                "failed to read credential {} for upstream {}: {}",
                cred.name,
                pool.name,
                e.kind()
            )
        })?;
        ensure!(
            raw.len() <= MAX_CREDENTIAL_BYTES + 2,
            "credential {} for upstream {} exceeds {} bytes",
            cred.name,
            pool.name,
            MAX_CREDENTIAL_BYTES
        );
        // Credential files must be valid UTF-8 (redacted error — never echo content).
        ensure!(
            std::str::from_utf8(&raw).is_ok(),
            "credential {} for upstream {} is not valid UTF-8",
            cred.name,
            pool.name
        );
        slot.insert(raw);
    }
    Ok(cache[&key].as_slice())
}

fn validated_credential<'a>(
    raw: &'a [u8],
    for_header: bool,
    pool_name: &str,
    cred_name: &str,
) -> Result<&'a [u8]> {
    let Some(len) = transform::validate_credential_len(raw, for_header) else {
        let kind = if for_header { "header" } else { "query" };
        bail!(
            "credential {cred_name} for upstream {pool_name} failed {kind} validation (empty, >{MAX_CREDENTIAL_BYTES} bytes, or invalid bytes/whitespace)"
        );
    };
    Ok(&raw[..len])
}

fn min_path_len(path: ProxyPath) -> usize {
    match path {
        ProxyPath::Preserve | ProxyPath::Strip(_) => 1,
        ProxyPath::Rewrite(template) => {
            if !template.contains('$') && !template.contains("{path}") {
                crate::routing::canon(template)
                    .map(|p| p.len())
                    .unwrap_or(1)
            } else {
                1
            }
        }
    }
}

fn prepare_route(
    site: &Site,
    host: &str,
    route: &Route,
    pool_id: PoolId,
    rewrite: &Rewrite,
    cred_dir: Option<&Path>,
    cache: &mut HashMap<(usize, usize), Vec<u8>>,
) -> Result<PreparedRoute> {
    validate_static_rewrite(site, host, route, pool_id, rewrite)?;
    let pool = &site.pools[pool_id.0];

    let mut remove = Vec::with_capacity(rewrite.headers.remove.len());
    for &name in rewrite.headers.remove {
        remove.push(HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            anyhow::anyhow!(
                "host {host} route {}: invalid header name ({name})",
                route.path
            )
        })?);
    }

    let origin = match rewrite.headers.origin {
        Some(o) => Some(HeaderValue::from_str(o).map_err(|_| {
            anyhow::anyhow!(
                "host {host} route {}: invalid upstream origin value",
                route.path
            )
        })?),
        None => None,
    };

    let mut set = Vec::with_capacity(rewrite.headers.set.len());
    let mut header_slots = Vec::new();
    for assign in rewrite.headers.set {
        let name = HeaderName::from_bytes(assign.name.as_bytes()).map_err(|_| {
            anyhow::anyhow!(
                "host {host} route {}: invalid header name ({})",
                route.path,
                assign.name
            )
        })?;
        let value = match assign.value {
            HeaderValueSpec::Literal(v) => {
                PreparedHeaderValue::Static(HeaderValue::from_str(v).map_err(|_| {
                    anyhow::anyhow!(
                        "host {host} route {}: invalid header value for {}",
                        route.path,
                        assign.name
                    )
                })?)
            }
            HeaderValueSpec::Credential { id, prefix } => {
                let raw = load_raw_credential(pool, pool_id.0, id, cred_dir, cache)?;
                let cred_name = pool.credentials[id.0].name;
                let trimmed = validated_credential(raw, true, pool.name, cred_name)?;
                let mut combined = Vec::with_capacity(prefix.len() + trimmed.len());
                combined.extend_from_slice(prefix.as_bytes());
                combined.extend_from_slice(trimmed);
                ensure!(
                    transform::valid_header_value(&combined),
                    "host {host} route {}: assembled header value for {} is invalid",
                    route.path,
                    assign.name
                );
                let mut hv = HeaderValue::from_bytes(&combined).map_err(|_| {
                    anyhow::anyhow!(
                        "host {host} route {}: assembled header value for {} is invalid",
                        route.path,
                        assign.name
                    )
                })?;
                hv.set_sensitive(true);
                PreparedHeaderValue::Static(hv)
            }
            HeaderValueSpec::Template(segments) => {
                let slot = header_slots.len();
                header_slots.push(segments);
                PreparedHeaderValue::Dynamic { slot }
            }
        };
        set.push(PreparedHeader { name, value });
    }

    let mut query_slots = Vec::new();
    let mut parts: Vec<QueryPart> = Vec::new();
    let mut all_static = true;
    if let QueryPlan::Edit { set: qset, .. } = rewrite.query {
        for assign in qset {
            let part = match assign.value {
                Value::Literal(v) => {
                    let mut chunk = Vec::with_capacity(assign.key.len() + 1 + v.len());
                    chunk.extend_from_slice(assign.key.as_bytes());
                    chunk.push(b'=');
                    chunk.extend_from_slice(&transform::percent_encode_component(v.as_bytes()));
                    QueryPart::Static(chunk)
                }
                Value::Credential(id) => {
                    let raw = load_raw_credential(pool, pool_id.0, id, cred_dir, cache)?;
                    let cred_name = pool.credentials[id.0].name;
                    let trimmed = validated_credential(raw, false, pool.name, cred_name)?;
                    let encoded = transform::percent_encode_component(trimmed);
                    let mut chunk = Vec::with_capacity(assign.key.len() + 1 + encoded.len());
                    chunk.extend_from_slice(assign.key.as_bytes());
                    chunk.push(b'=');
                    chunk.extend_from_slice(&encoded);
                    QueryPart::Static(chunk)
                }
                Value::Template(segments) => {
                    all_static = false;
                    let slot = query_slots.len();
                    query_slots.push(segments);
                    QueryPart::Dynamic {
                        key: assign.key,
                        slot,
                    }
                }
            };
            parts.push(part);
        }
    }
    let (query, min_suffix_len) = if all_static {
        let mut suffix = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            if index > 0 {
                suffix.push(b'&');
            }
            let QueryPart::Static(bytes) = part else {
                unreachable!("mixed query part in static suffix");
            };
            suffix.extend_from_slice(bytes);
        }
        let len = suffix.len();
        (PreparedQuery::Static(suffix), len)
    } else {
        let len = fixed_query_suffix_len(&parts);
        (PreparedQuery::Mixed(parts), len)
    };

    if rewrite.is_edited() {
        let min_path = min_path_len(rewrite.path);
        ensure!(
            transform::checked_target_len(min_path, 0, min_suffix_len, MAX_TARGET_BYTES).is_some(),
            "host {host} route {}: configured target exceeds {} bytes",
            route.path,
            MAX_TARGET_BYTES
        );
    }

    Ok(PreparedRoute {
        query,
        query_slots,
        remove,
        set,
        header_slots,
        origin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::transform::{SelectionMode, TargetError};

    struct TempCredDir(PathBuf);

    impl TempCredDir {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "gate-prepared-test-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, name: &str, bytes: &[u8]) {
            std::fs::write(self.0.join(name), bytes).unwrap();
        }
    }

    impl Drop for TempCredDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn leak_site(pool: Pool, route: Route) -> &'static Site {
        let pools: &'static [Pool] = Box::leak(vec![pool].into_boxed_slice());
        let routes: &'static [Route] = Box::leak(vec![route].into_boxed_slice());
        let host = Host {
            name: "test.example",
            origin: "https://test.example",
            callbacks: &[],
            aliases: &[],
            redirect_http: false,
            redirect_unsafe: false,
            redirect_status: 308,
            certificate: None,
            acme_webroot: None,
            table_prefixes: &[],
            routes,
        };
        let hosts: &'static [Host] = Box::leak(vec![host].into_boxed_slice());
        let policies: &'static [Policy] = Box::leak(
            vec![Policy {
                name: "staff",
                backend: AuthBackend::Forward {
                    check: "http://127.0.0.1:9000/check",
                    socket: None,
                    login: "/login",
                },
                identity: false,
            }]
            .into_boxed_slice(),
        );
        Box::leak(Box::new(Site {
            access_log: false,
            listeners: &[],
            hosts,
            pools,
            providers: &[],
            policies,
            networks: &[],
        }))
    }

    fn base_pool(creds: &'static [PoolCredential]) -> Pool {
        Pool {
            name: "api",
            endpoints: &[Endpoint::Tcp("127.0.0.1", 8080)],
            credentials: creds,
            sni: None,
            ca: None,
            authority: None,
            connect: 5,
            idle: 60,
            keepalive: 60,
            ws_idle: 3600,
        }
    }

    fn proxy_route(policy: Option<PolicyId>, rewrite: Rewrite) -> Route {
        let mut r = crate::routing::fixture::route(
            "/api",
            RouteMatch::Prefix,
            Action::Proxy {
                pool: PoolId(0),
                rewrite,
            },
        );
        r.policy = policy;
        r
    }

    #[test]
    fn header_classification_covers_all_classes_and_invalid_tokens() {
        for name in [
            "Host",
            "content-length",
            "Transfer-Encoding",
            "Connection",
            "Keep-Alive",
            "Upgrade",
            "TE",
            "Trailer",
            "Expect",
            "Forwarded",
            "X-Real-IP",
            "X-User",
            "X-Email",
            "Origin",
            "Proxy-Authorization",
            "Sec-WebSocket-Key",
            "X-Forwarded-For",
            "X-Auth-Request-User",
            "X-Gate-Internal",
        ] {
            assert_eq!(
                transform::classify_header(name.as_bytes()),
                HeaderClass::Reserved,
                "{name}"
            );
        }
        assert_eq!(
            transform::classify_header(b"Cookie"),
            HeaderClass::RemoveOnly
        );
        assert_eq!(
            transform::classify_header(b"cookie"),
            HeaderClass::RemoveOnly
        );
        assert_eq!(
            transform::classify_header(b"Authorization"),
            HeaderClass::AuthOnly
        );
        assert_eq!(
            transform::classify_header(b"AUTHORIZATION"),
            HeaderClass::AuthOnly
        );
        for app in ["X-Api-Key", "Accept", "X-Custom-123"] {
            assert_eq!(
                transform::classify_header(app.as_bytes()),
                HeaderClass::Application,
                "{app}"
            );
        }
        for bad in [b"".as_slice(), b"X_Bad", b"X Bad", b"X\r\n", b"caf\xc3\xa9"] {
            assert_eq!(transform::classify_header(bad), HeaderClass::Reserved);
        }
    }

    #[test]
    fn header_value_prefix_and_credential_validation_edges() {
        assert!(transform::valid_header_value(b"abc"));
        assert!(transform::valid_header_value(b"Bearer tok\ten"));
        assert!(!transform::valid_header_value(b""));
        assert!(!transform::valid_header_value(b" abc"));
        assert!(!transform::valid_header_value(b"abc "));
        assert!(!transform::valid_header_value(b"\tabc"));
        assert!(!transform::valid_header_value(b"abc\t"));
        assert!(!transform::valid_header_value(b"a\nb"));
        assert!(!transform::valid_header_value(b"a\x7fb"));
        assert!(!transform::valid_header_value("café".as_bytes()));

        assert!(transform::valid_header_prefix(b""));
        assert!(transform::valid_header_prefix(b"Bearer "));
        assert!(transform::valid_header_prefix(b"Token\t"));
        assert!(!transform::valid_header_prefix(b" Bearer "));
        assert!(!transform::valid_header_prefix(b"\tBearer "));
        assert!(!transform::valid_header_prefix(b"Bad\r\n"));

        // Single trailing \n or \r\n stripped; second newline fails.
        assert_eq!(
            transform::validate_credential_len(b"secret\n", true),
            Some(6)
        );
        assert_eq!(
            transform::validate_credential_len(b"secret\r\n", true),
            Some(6)
        );
        assert_eq!(
            transform::validate_credential_len(b"secret\n\n", true),
            None
        );
        assert_eq!(transform::validate_credential_len(b"\n", true), None);
        assert_eq!(transform::validate_credential_len(b" secret\n", true), None);
        assert_eq!(transform::validate_credential_len(b"secret \n", true), None);
        // Query credentials allow UTF-8 bytes >= 0x80 and internal spaces, reject C0/DEL.
        assert_eq!(
            transform::validate_credential_len("café key\n".as_bytes(), false),
            Some("café key".len())
        );
        assert_eq!(
            transform::validate_credential_len(b"bad\x00key", false),
            None
        );
        assert_eq!(
            transform::validate_credential_len(b"bad\x7fkey", false),
            None
        );
        // 4096-byte ceiling after newline trim.
        let mut exact = vec![b'a'; MAX_CREDENTIAL_BYTES];
        exact.extend_from_slice(b"\r\n");
        assert_eq!(
            transform::validate_credential_len(&exact, true),
            Some(MAX_CREDENTIAL_BYTES)
        );
        let too_big = vec![b'a'; MAX_CREDENTIAL_BYTES + 1];
        assert_eq!(transform::validate_credential_len(&too_big, true), None);
        assert_eq!(transform::validate_credential_len(&too_big, false), None);
    }

    #[test]
    fn percent_encoding_query_retention_and_target_assembly() {
        assert_eq!(
            transform::percent_encode_component(b"AZaz09-._~"),
            b"AZaz09-._~"
        );
        assert_eq!(
            transform::percent_encode_component("a&b=c+d %é".as_bytes()),
            b"a%26b%3Dc%2Bd%20%25%C3%A9"
        );

        // Mode 3: preserves order, duplicates, raw values, decodes name once, keeps '+' as '+'.
        let retained = transform::retain_query(
            b"&&%61=1+2%2f3&b=keep&a=dup&flag&secret=override&&a+b=plus",
            SelectionMode::Only,
            b"a&a+b&flag&secret",
            b"secret",
        )
        .unwrap();
        assert_eq!(retained, b"%61=1+2%2f3&a=dup&flag&a+b=plus");

        // Except mode drops listed keys and assigned keys.
        let excepted = transform::retain_query(
            b"keep=1&drop=2&%64rop=3&api_key=client",
            SelectionMode::Except,
            b"drop",
            b"api_key",
        )
        .unwrap();
        assert_eq!(excepted, b"keep=1");

        // Malformed query names fail with InvalidInput.
        for bad in [
            b"=foo".as_slice(),
            b"ok=1&=bad",
            b"%2=1",
            b"%ZZ=1",
            b"bad%2g=1",
        ] {
            assert_eq!(
                transform::retain_query(bad, SelectionMode::All, b"", b""),
                Err(TargetError::InvalidInput),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Bounded target length and assembly.
        assert_eq!(
            transform::checked_target_len(usize::MAX, 1, 0, MAX_TARGET_BYTES),
            None
        );
        assert_eq!(
            transform::assemble_target(b"/p", b"", b"", MAX_TARGET_BYTES).unwrap(),
            b"/p"
        );
        assert_eq!(
            transform::assemble_target(b"/p", b"a=1", b"", MAX_TARGET_BYTES).unwrap(),
            b"/p?a=1"
        );
        assert_eq!(
            transform::assemble_target(b"/p", b"", b"k=v", MAX_TARGET_BYTES).unwrap(),
            b"/p?k=v"
        );
        assert_eq!(
            transform::assemble_target(b"/p", b"a=1", b"k=v", MAX_TARGET_BYTES).unwrap(),
            b"/p?a=1&k=v"
        );
        let max_path = vec![b'a'; MAX_TARGET_BYTES];
        assert_eq!(
            transform::assemble_target(&max_path, b"", b"", MAX_TARGET_BYTES)
                .unwrap()
                .len(),
            MAX_TARGET_BYTES
        );
        assert_eq!(
            transform::assemble_target(&max_path, b"", b"k=1", MAX_TARGET_BYTES),
            Err(TargetError::TooLong)
        );
    }

    #[test]
    fn prepared_rewrites_loads_sensitive_credentials_and_redacts_secrets() {
        let dir = TempCredDir::new("ok");
        let secret_hdr = "SUPER_SECRET_HDR_TOKEN_991";
        let secret_q = "SUPER_SECRET_Q&VAL=42+";
        dir.write("upcred-0-0", format!("{secret_hdr}\r\n").as_bytes());
        dir.write("upcred-0-1", format!("{secret_q}\n").as_bytes());

        let creds: &'static [PoolCredential] = Box::leak(
            vec![
                PoolCredential {
                    name: "bearer",
                    credential: "upcred-0-0",
                },
                PoolCredential {
                    name: "apiKey",
                    credential: "upcred-0-1",
                },
            ]
            .into_boxed_slice(),
        );
        let qset: &'static [QueryAssignment] = Box::leak(
            vec![
                QueryAssignment {
                    key: "key",
                    value: Value::Credential(CredentialId(1)),
                },
                QueryAssignment {
                    key: "mode",
                    value: Value::Literal("v1"),
                },
            ]
            .into_boxed_slice(),
        );
        let hset: &'static [HeaderAssignment] = Box::leak(
            vec![
                HeaderAssignment {
                    name: "Authorization",
                    value: HeaderValueSpec::Credential {
                        id: CredentialId(0),
                        prefix: "Bearer ",
                    },
                },
                HeaderAssignment {
                    name: "X-Static",
                    value: HeaderValueSpec::Literal("ok"),
                },
            ]
            .into_boxed_slice(),
        );
        let site = leak_site(
            base_pool(creds),
            proxy_route(
                Some(PolicyId(0)),
                Rewrite {
                    path: ProxyPath::Preserve,
                    query: QueryPlan::Edit {
                        selection: Selection::Only("q"),
                        set: qset,
                        assigned_packed: "key&mode",
                    },
                    headers: HeaderPlan {
                        remove: &["Cookie"],
                        set: hset,
                        origin: Some("https://upstream.internal"),
                    },
                },
            ),
        );

        let prepared = PreparedRewrites::load_site(site, Some(&dir.0)).unwrap();
        let route = prepared.route(HostId(0), RouteId(0)).unwrap();
        let PreparedQuery::Static(suffix) = &route.query else {
            panic!("expected static query suffix");
        };
        assert_eq!(suffix, b"key=SUPER_SECRET_Q%26VAL%3D42%2B&mode=v1");
        assert_eq!(route.set.len(), 2);
        assert_eq!(route.set[0].name, HeaderName::from_static("authorization"));
        let PreparedHeaderValue::Static(value) = &route.set[0].value else {
            panic!("expected static header");
        };
        assert_eq!(value.to_str().unwrap(), format!("Bearer {secret_hdr}"));
        assert!(value.is_sensitive());
        let PreparedHeaderValue::Static(value) = &route.set[1].value else {
            panic!("expected static header");
        };
        assert!(!value.is_sensitive());

        // Redacted Debug never exposes secret material.
        let dbg = format!("{prepared:?} {route:?}");
        assert!(!dbg.contains(secret_hdr), "secret leaked in debug: {dbg}");
        assert!(
            !dbg.contains("SUPER_SECRET_Q"),
            "secret leaked in debug: {dbg}"
        );
    }

    #[test]
    fn prepared_rewrites_rejects_bad_credentials_without_leaking_values() {
        let creds: &'static [PoolCredential] = Box::leak(
            vec![PoolCredential {
                name: "tok",
                credential: "upcred-0-0",
            }]
            .into_boxed_slice(),
        );
        let hset: &'static [HeaderAssignment] = Box::leak(
            vec![HeaderAssignment {
                name: "Authorization",
                value: HeaderValueSpec::Credential {
                    id: CredentialId(0),
                    prefix: "Bearer ",
                },
            }]
            .into_boxed_slice(),
        );
        let site = leak_site(
            base_pool(creds),
            proxy_route(
                Some(PolicyId(0)),
                Rewrite {
                    headers: HeaderPlan {
                        remove: &[],
                        set: hset,
                        origin: None,
                    },
                    ..Rewrite::IDENTITY
                },
            ),
        );

        // Missing file
        let empty_dir = TempCredDir::new("missing");
        assert!(PreparedRewrites::load_site(site, Some(&empty_dir.0)).is_err());

        // Non-UTF-8
        let bad_utf8 = TempCredDir::new("utf8");
        bad_utf8.write("upcred-0-0", b"\xff\xfeSECRET_DO_NOT_LEAK");
        let err = PreparedRewrites::load_site(site, Some(&bad_utf8.0))
            .unwrap_err()
            .to_string();
        assert!(!err.contains("SECRET_DO_NOT_LEAK"), "{err}");

        // Leading whitespace / control byte / >4096 bytes
        for (tag, payload) in [
            ("ows", b" SECRET_OWS_LEAK\n".to_vec()),
            ("ctrl", b"SECRET\x07CTRL\n".to_vec()),
            ("big", {
                let mut v = b"SECRET_BIG_".to_vec();
                v.resize(MAX_CREDENTIAL_BYTES + 2, b'x');
                v
            }),
        ] {
            let dir = TempCredDir::new(tag);
            dir.write("upcred-0-0", &payload);
            let err = PreparedRewrites::load_site(site, Some(&dir.0))
                .unwrap_err()
                .to_string();
            assert!(!err.contains("SECRET"), "leaked secret in {tag}: {err}");
        }
    }

    #[test]
    fn prepared_rewrites_rejects_impossible_target_and_static_violations() {
        let dir = TempCredDir::new("cap");
        // Constant query suffix exceeding 16384 bytes fails at startup.
        let big_val: &'static str = Box::leak("x".repeat(MAX_TARGET_BYTES).into_boxed_str());
        let qset: &'static [QueryAssignment] = Box::leak(
            vec![QueryAssignment {
                key: "k",
                value: Value::Literal(big_val),
            }]
            .into_boxed_slice(),
        );
        let site = leak_site(
            base_pool(&[]),
            proxy_route(
                None,
                Rewrite {
                    query: QueryPlan::Edit {
                        selection: Selection::Only(""),
                        set: qset,
                        assigned_packed: "k",
                    },
                    ..Rewrite::IDENTITY
                },
            ),
        );
        assert!(PreparedRewrites::load_site(site, Some(&dir.0)).is_err());

        // Static policy & ownership checks: query credential on public route or without Selection::Only.
        let creds: &'static [PoolCredential] = Box::leak(
            vec![PoolCredential {
                name: "k",
                credential: "upcred-0-0",
            }]
            .into_boxed_slice(),
        );
        let cred_qset: &'static [QueryAssignment] = Box::leak(
            vec![QueryAssignment {
                key: "k",
                value: Value::Credential(CredentialId(0)),
            }]
            .into_boxed_slice(),
        );
        let public_q = leak_site(
            base_pool(creds),
            proxy_route(
                None,
                Rewrite {
                    query: QueryPlan::Edit {
                        selection: Selection::Only(""),
                        set: cred_qset,
                        assigned_packed: "k",
                    },
                    ..Rewrite::IDENTITY
                },
            ),
        );
        assert!(PreparedRewrites::load_site(public_q, Some(&dir.0)).is_err());

        let non_only_q = leak_site(
            base_pool(creds),
            proxy_route(
                Some(PolicyId(0)),
                Rewrite {
                    query: QueryPlan::Edit {
                        selection: Selection::All,
                        set: cred_qset,
                        assigned_packed: "k",
                    },
                    ..Rewrite::IDENTITY
                },
            ),
        );
        assert!(PreparedRewrites::load_site(non_only_q, Some(&dir.0)).is_err());
    }

    fn leak_segments(segments: Vec<Segment>) -> &'static [Segment] {
        Box::leak(segments.into_boxed_slice())
    }

    #[test]
    fn mixed_plan_matches_equivalent_concrete_plan_and_encodes_once() {
        let dir = TempCredDir::new("mixed");
        let mixed_qset: &'static [QueryAssignment] = Box::leak(
            vec![
                QueryAssignment {
                    key: "a",
                    value: Value::Literal("one"),
                },
                QueryAssignment {
                    key: "b",
                    value: Value::Template(leak_segments(vec![
                        Segment::Literal("pre-"),
                        Segment::Variable(Variable::RequestPath),
                    ])),
                },
            ]
            .into_boxed_slice(),
        );
        let mixed_hset: &'static [HeaderAssignment] = Box::leak(
            vec![
                HeaderAssignment {
                    name: "X-Dynamic",
                    value: HeaderValueSpec::Template(leak_segments(vec![
                        Segment::Variable(Variable::ClientIp),
                        Segment::Literal(":"),
                        Segment::Variable(Variable::ClientPort),
                    ])),
                },
                HeaderAssignment {
                    name: "X-Static",
                    value: HeaderValueSpec::Literal("ok"),
                },
            ]
            .into_boxed_slice(),
        );
        let mixed_site = leak_site(
            base_pool(&[]),
            proxy_route(
                None,
                Rewrite {
                    query: QueryPlan::Edit {
                        selection: Selection::Only(""),
                        set: mixed_qset,
                        assigned_packed: "a&b",
                    },
                    headers: HeaderPlan {
                        remove: &[],
                        set: mixed_hset,
                        origin: None,
                    },
                    ..Rewrite::IDENTITY
                },
            ),
        );
        let concrete_hset: &'static [HeaderAssignment] = Box::leak(
            vec![
                HeaderAssignment {
                    name: "X-Dynamic",
                    value: HeaderValueSpec::Literal("192.0.2.1:1234"),
                },
                HeaderAssignment {
                    name: "X-Static",
                    value: HeaderValueSpec::Literal("ok"),
                },
            ]
            .into_boxed_slice(),
        );
        let concrete_qset: &'static [QueryAssignment] = Box::leak(
            vec![
                QueryAssignment {
                    key: "a",
                    value: Value::Literal("one"),
                },
                QueryAssignment {
                    key: "b",
                    value: Value::Literal("pre-/a%2Fb"),
                },
            ]
            .into_boxed_slice(),
        );
        let concrete_site = leak_site(
            base_pool(&[]),
            proxy_route(
                None,
                Rewrite {
                    query: QueryPlan::Edit {
                        selection: Selection::Only(""),
                        set: concrete_qset,
                        assigned_packed: "a&b",
                    },
                    headers: HeaderPlan {
                        remove: &[],
                        set: concrete_hset,
                        origin: None,
                    },
                    ..Rewrite::IDENTITY
                },
            ),
        );

        let authority: http::uri::Authority = "app.test:8443".parse().unwrap();
        let snapshot = Snapshot {
            peer: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                1234,
            )),
            method: "GET",
            scheme: "https",
            authority: &authority,
            port: 8443,
            version: Some("HTTP/1.1"),
            path: "/a%2Fb",
            host_name: "app.test",
            host_origin: "https://app.test:8443",
            listener_name: "edge",
        };
        let mixed = PreparedRewrites::load_site(mixed_site, Some(&dir.0)).unwrap();
        let mixed = mixed.route(HostId(0), RouteId(0)).unwrap();
        assert!(mixed.has_dynamic());
        let dynamic = mixed
            .resolve_dynamic(&snapshot, MAX_TARGET_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!(dynamic.query, vec![b"pre-%2Fa%252Fb".to_vec()]);
        assert_eq!(dynamic.headers[0].as_bytes(), b"192.0.2.1:1234");

        let mut suffix = Vec::new();
        assert!(mixed.assemble_query_suffix(Some(&dynamic.query), &mut suffix));
        assert_eq!(suffix, b"a=one&b=pre-%2Fa%252Fb");
        assert_eq!(mixed.query_suffix_len(Some(&dynamic.query)), suffix.len());

        let concrete = PreparedRewrites::load_site(concrete_site, Some(&dir.0)).unwrap();
        let concrete = concrete.route(HostId(0), RouteId(0)).unwrap();
        assert!(!concrete.has_dynamic());
        let PreparedQuery::Static(expected_suffix) = &concrete.query else {
            panic!("expected static concrete query");
        };
        assert_eq!(&suffix, expected_suffix);
        for (mixed_header, concrete_header) in mixed.set.iter().zip(&concrete.set) {
            assert_eq!(mixed_header.name, concrete_header.name);
            match (&mixed_header.value, &concrete_header.value) {
                (PreparedHeaderValue::Dynamic { slot }, PreparedHeaderValue::Static(value)) => {
                    assert_eq!(dynamic.headers[*slot].as_bytes(), value.as_bytes());
                }
                (PreparedHeaderValue::Static(left), PreparedHeaderValue::Static(right)) => {
                    assert_eq!(left.as_bytes(), right.as_bytes());
                }
                _ => panic!("mixed and concrete header kinds differ"),
            }
        }
    }

    #[test]
    fn dynamic_header_output_is_bounded_and_validated() {
        let template = leak_segments(vec![Segment::Variable(Variable::RequestPath)]);
        let prepared = PreparedRoute {
            query: PreparedQuery::Static(Vec::new()),
            query_slots: Vec::new(),
            remove: Vec::new(),
            set: Vec::new(),
            header_slots: vec![template, template],
            origin: None,
        };
        let authority: http::uri::Authority = "app.test".parse().unwrap();
        let long_path = "x".repeat(20_000);
        let snapshot = Snapshot {
            peer: None,
            method: "GET",
            scheme: "https",
            authority: &authority,
            port: 443,
            version: Some("HTTP/1.1"),
            path: &long_path,
            host_name: "app.test",
            host_origin: "https://app.test",
            listener_name: "edge",
        };
        assert_eq!(
            prepared.resolve_dynamic(&snapshot, MAX_TARGET_BYTES).err(),
            Some(ResolveError::TooLarge)
        );
        assert_eq!(ResolveError::TooLarge.status(), 431);

        let empty_template = leak_segments(vec![Segment::Literal(" ")]);
        let invalid = PreparedRoute {
            query: PreparedQuery::Static(Vec::new()),
            query_slots: Vec::new(),
            remove: Vec::new(),
            set: Vec::new(),
            header_slots: vec![empty_template],
            origin: None,
        };
        assert_eq!(
            invalid.resolve_dynamic(&snapshot, MAX_TARGET_BYTES).err(),
            Some(ResolveError::BadRequest)
        );
        assert_eq!(ResolveError::BadRequest.status(), 400);

        let client_template = leak_segments(vec![Segment::Variable(Variable::ClientIp)]);
        let missing_peer = PreparedRoute {
            query: PreparedQuery::Static(Vec::new()),
            query_slots: Vec::new(),
            remove: Vec::new(),
            set: Vec::new(),
            header_slots: vec![client_template],
            origin: None,
        };
        assert_eq!(
            missing_peer
                .resolve_dynamic(&snapshot, MAX_TARGET_BYTES)
                .err(),
            Some(ResolveError::Unavailable)
        );
        assert_eq!(ResolveError::Unavailable.status(), 500);
    }

    fn edge_snapshot<'a>(authority: &'a http::uri::Authority, path: &'a str) -> Snapshot<'a> {
        Snapshot {
            peer: None,
            method: "GET",
            scheme: "https",
            authority,
            port: 443,
            version: Some("HTTP/1.1"),
            path,
            host_name: "app.test",
            host_origin: "https://app.test",
            listener_name: "edge",
        }
    }

    #[test]
    fn query_expansion_budget_counts_encoded_bytes_across_repeated_segments_and_slots() {
        let authority: http::uri::Authority = "app.test".parse().unwrap();
        // "/é" encodes to "%2F%C3%A9" (9 bytes).
        let snapshot = edge_snapshot(&authority, "/é");
        let repeated = leak_segments(vec![
            Segment::Variable(Variable::RequestPath),
            Segment::Variable(Variable::RequestPath),
        ]);
        let one = leak_segments(vec![Segment::Variable(Variable::RequestPath)]);
        let route = |slots: Vec<&'static [Segment]>| PreparedRoute {
            query: PreparedQuery::Static(Vec::new()),
            query_slots: slots,
            remove: Vec::new(),
            set: Vec::new(),
            header_slots: Vec::new(),
            origin: None,
        };

        let repeated_route = route(vec![repeated]);
        let dynamic = repeated_route
            .resolve_dynamic(&snapshot, 18)
            .unwrap()
            .unwrap();
        assert_eq!(dynamic.query, vec![b"%2F%C3%A9%2F%C3%A9".to_vec()]);
        assert_eq!(
            repeated_route.resolve_dynamic(&snapshot, 17).err(),
            Some(ResolveError::TargetTooLong)
        );

        let shared_route = route(vec![one, one]);
        let dynamic = shared_route
            .resolve_dynamic(&snapshot, 18)
            .unwrap()
            .unwrap();
        assert_eq!(
            dynamic.query,
            vec![b"%2F%C3%A9".to_vec(), b"%2F%C3%A9".to_vec()]
        );
        assert_eq!(
            shared_route.resolve_dynamic(&snapshot, 17).err(),
            Some(ResolveError::TargetTooLong)
        );
        assert_eq!(ResolveError::TargetTooLong.status(), 414);
    }

    #[test]
    fn dynamic_header_budget_is_shared_at_exact_limit_across_slots() {
        let first_text: &'static str = Box::leak("x".repeat(10_000).into_boxed_str());
        let first = leak_segments(vec![
            Segment::Literal(first_text),
            Segment::Literal(first_text),
        ]);
        let second_ok_text: &'static str = Box::leak("y".repeat(12_768).into_boxed_str());
        let second_ok = leak_segments(vec![Segment::Literal(second_ok_text)]);
        let second_over_text: &'static str = Box::leak("y".repeat(12_769).into_boxed_str());
        let second_over = leak_segments(vec![Segment::Literal(second_over_text)]);
        let authority: http::uri::Authority = "app.test".parse().unwrap();
        let snapshot = edge_snapshot(&authority, "/");
        let route = |second: &'static [Segment]| PreparedRoute {
            query: PreparedQuery::Static(Vec::new()),
            query_slots: Vec::new(),
            remove: Vec::new(),
            set: Vec::new(),
            header_slots: vec![first, second],
            origin: None,
        };

        let dynamic = route(second_ok)
            .resolve_dynamic(&snapshot, MAX_TARGET_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!(dynamic.headers[0].len(), 20_000);
        assert_eq!(dynamic.headers[1].len(), 12_768);
        assert_eq!(
            route(second_over)
                .resolve_dynamic(&snapshot, MAX_TARGET_BYTES)
                .err(),
            Some(ResolveError::TooLarge)
        );
        assert_eq!(ResolveError::TooLarge.status(), 431);
    }
}
