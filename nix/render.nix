{
  lib,
  pkgs,
  cfg,
  certs,
  tailscaleCertDirectory,
  routes,
  claimsPolicy,
  seconds,
}:
let
  rust = import ./rust.nix { inherit lib; };
  assets = import ./assets { inherit pkgs lib; };
  inherit (rust) array struct;
  quote = rust.string;
  inherit (lib) boolToString;
  strings = values: array (map quote values);
  optionalString = value: if value == null || value == "" then "None" else "Some(${quote value})";
  table = render: attrs: array (lib.mapAttrsToList render attrs);
  headers = attrs: array (lib.mapAttrsToList (name: value: "(${quote name}, ${quote value})") attrs);
  variableExpr = import ./variables.nix;
  segmentExpr =
    s:
    if s.kind == "literal" then
      "Segment::Literal(${quote s.value})"
    else
      "Segment::Variable(${variableExpr.${s.name}})";
  templateExpr = segments: "&[${lib.concatStringsSep ", " (map segmentExpr segments)}]";

  # mapAttrsToList emits tables in attrNames order. Assign references in the
  # same order and keep user-supplied names out of Rust identifiers.
  ids =
    type: attrs:
    builtins.listToAttrs (
      lib.imap0 (i: name: lib.nameValuePair name "${type}(${toString i})") (builtins.attrNames attrs)
    );
  hostIds = ids "HostId" cfg.virtualHosts;
  poolIds = ids "PoolId" cfg.upstreams;
  poolIndexMap = builtins.listToAttrs (
    lib.imap0 (i: name: lib.nameValuePair name i) (builtins.attrNames cfg.upstreams)
  );
  credIndexMap = lib.mapAttrs (_: u:
    builtins.listToAttrs (lib.imap0 (i: name: lib.nameValuePair name i) (builtins.attrNames u.credentials))
  ) cfg.upstreams;
  providerIds = ids "ProviderId" cfg.oidc.providers;
  policyIds = ids "PolicyId" cfg.accessPolicies;
  networkIds = ids "NetworkId" (
    builtins.groupBy lib.id (
      lib.concatMap (
        h: lib.concatMap (r: r.clientNetworks) (builtins.attrValues h.locations ++ h.patterns)
      ) (builtins.attrValues cfg.virtualHosts)
    )
  );
  bindings = entries: table (name: id: "(${quote name}, ${id})") (builtins.listToAttrs entries);
  listenerNames =
    listenerName:
    bindings (
      lib.concatLists (
        lib.mapAttrsToList (
          name: h:
          lib.optionals (builtins.elem listenerName h.listeners) (
            map (alias: lib.nameValuePair alias hostIds.${name}) ([ name ] ++ h.serverAliases)
          )
        ) cfg.virtualHosts
      )
    );
  callbacks =
    hostName:
    bindings (
      lib.concatLists (
        lib.mapAttrsToList (
          name: p:
          lib.optional (p.sharedCallback != null && p.sharedCallback.host == hostName) (
            lib.nameValuePair p.sharedCallback.path providerIds.${name}
          )
        ) cfg.oidc.providers
      )
    );
  listener =
    name: l:
    struct "Listener" {
      name = quote name;
      names = listenerNames name;
      https = boolToString (l.protocol == "https");
      http1_idle_seconds = seconds l.http1IdleTimeout;
      http2_idle_seconds = seconds l.http2IdleTimeout;
      http3 = boolToString l.http3;
      compression = toString l.compressionLevel;
      redirect_plain = boolToString l.redirectPlainHTTP;
      scope =
        if l.interfaces == [ ] then "Scope::Any"
        else struct "Scope::Devices" {
          names = strings l.interfaces;
          required_for_readiness = boolToString l.requiredForReadiness;
        };
      binds = strings (
        map (
          addr: (if lib.hasInfix ":" addr then "[${addr}]" else addr) + ":${toString l.port}"
        ) l.addresses
      );
    };
  endpoint =
    e:
    if e.unix != null then
      "Endpoint::Unix(${quote e.unix})"
    else
      "Endpoint::Tcp(${quote e.address}, ${toString e.port})";
  pool =
    poolIdx: name: u:
    let
      creds = array (
        lib.imap0 (credIdx: credName:
          struct "PoolCredential" {
            name = quote credName;
            credential = quote "upcred-${toString poolIdx}-${toString credIdx}";
          }
        ) (builtins.attrNames u.credentials)
      );
    in
    struct "Pool" {
      name = quote name;
      sni = optionalString u.tls.serverName;
      ca = optionalString u.tls.caFile;
      authority = optionalString u.hostHeader;
      connect = seconds u.connectTimeout;
      idle = seconds u.ioTimeout;
      keepalive = seconds u.keepaliveTimeout;
      ws_idle = seconds u.websocketIoTimeout;
      endpoints = array (map endpoint u.endpoints);
      credentials = creds;
    };
  certificate =
    name: tls:
    let
      directory = dir: {
        fullchainFile = "${dir}/fullchain.pem";
        keyFile = "${dir}/key.pem";
      };
      source =
        if tls.useACMEHost != null then
          directory certs.${tls.useACMEHost}.directory
        else if tls.tailscale then
          directory (tailscaleCertDirectory name)
        else
          tls.files;
      fields = {
        chain = quote source.fullchainFile;
        key = quote source.keyFile;
        roots = optionalString tls.trustBundleFile;
      };
    in
    if source == null then "None" else "Some(${struct "Certificate" fields})";
  inlineRewrite =
    path: r:
    let
      eff = routes.effectiveRewrite r;
      q = eff.query;
      h = eff.headers;
      pathExpr =
        if eff.path != null then "ProxyPath::Rewrite(${quote eff.path})"
        else if eff.stripPrefix && path != "/" then "ProxyPath::strip(${quote path})"
        else "ProxyPath::Preserve";
      credIdOf = credName: "CredentialId(${toString credIndexMap.${r.proxyTo}.${credName}})";
      queryExpr =
        if q.pass == null && q.remove == [ ] && q.set == { } then
          "QueryPlan::Preserve"
        else
          let
            selExpr =
              if q.pass != null then
                let packed = lib.concatStringsSep "&" (lib.sort builtins.lessThan (lib.unique q.pass)); in
                "Selection::Only(${quote packed})"
              else if q.remove != [ ] then
                let packed = lib.concatStringsSep "&" (lib.sort builtins.lessThan (lib.unique q.remove)); in
                "Selection::Except(${quote packed})"
              else
                "Selection::All";
            setKeys = builtins.attrNames q.set;
            assignedPacked = lib.concatStringsSep "&" setKeys;
            setItems = map (k:
              let
                v = q.set.${k};
                valExpr =
                  if v.kind == "literal" then "Value::Literal(${quote v.value})"
                  else if v.kind == "credential" then "Value::Credential(${credIdOf v.name})"
                  else if v.kind == "variable" then
                    "Value::Template(${templateExpr [ { kind = "variable"; name = v.name; } ]})"
                  else "Value::Template(${templateExpr v.segments})";
              in
              "QueryAssignment { key: ${quote k}, value: ${valExpr} }"
            ) setKeys;
          in
          "QueryPlan::Edit { selection: ${selExpr}, set: &[${lib.concatStringsSep ", " setItems}], assigned_packed: ${quote assignedPacked} }";
      effSetItems =
        map (k:
          let
            v = h.set.${k};
            valExpr =
              if v.kind == "literal" then "HeaderValueSpec::Literal(${quote v.value})"
              else if v.kind == "credential" then
                "HeaderValueSpec::Credential { id: ${credIdOf v.name}, prefix: ${quote v.prefix} }"
              else if v.kind == "variable" then
                "HeaderValueSpec::Template(${templateExpr [ { kind = "variable"; name = v.name; } ]})"
              else
                "HeaderValueSpec::Template(${templateExpr v.segments})";
          in
          "HeaderAssignment { name: ${quote k}, value: ${valExpr} }"
        ) (builtins.attrNames h.set);
      effOrigin =
        if eff.origin != null then "Some(${quote eff.origin})"
        else "None";
      headersExpr =
        "HeaderPlan { remove: ${inlineStrings h.remove}, set: &[${lib.concatStringsSep ", " effSetItems}], origin: ${effOrigin} }";
    in
    "Some(ProxyRoutePlan { pool: ${poolIds.${r.proxyTo}}, rewrite: Rewrite { path: ${pathExpr}, query: ${queryExpr}, headers: ${headersExpr} } })";
  action =
    hostIdx: routeIdx: path: r:
    if (r.metrics or null) != null then routes.renderMetrics hostIds r.metrics
    else if r.proxyTo != null then
      "Action::proxy(ROUTE_REWRITES[${toString hostIdx}][${toString routeIdx}])"
    else if r.returnStatus != null then
      "Action::Return(${toString r.returnStatus})"
    else if r.redirect != null then
      let
        # Only the path is a template. Keep the configured authority out of expansion.
        origin = routes.redirectOrigin r.redirect.target;
      in
      struct "Action::Redirect" {
        origin = quote origin;
        target = quote (lib.removePrefix origin r.redirect.target);
        status = toString r.redirect.status;
      }
    else let
      prepared = assets.mkAssets { src = r.file.root; inherit (r.file) encodings; };
      manifest = assets.checkedManifest prepared r.file.fallback;
    in
      "Action::File(${
        struct "FileAction" {
          root = quote (if r.file.preprocess then "${prepared}/identity" else r.file.root);
          relative = quote (lib.defaultTo "" r.file.relative);
          bundle = if !r.file.preprocess then "None" else
            "Some(" + struct "Bundle" {
              directory = quote "${prepared}/encoded";
              manifest = "include_bytes!(" + quote (toString manifest) + ")";
              mount = if r.file.relative == null then "Some(encoded_len(${quote path}))" else "None";
              index = optionalString r.file.index;
              fallback = optionalString r.file.fallback;
            } + ")";
          download_name = optionalString r.file.downloadNameParameter;
        }
      })";
  inlineStrings = values: "&[${lib.concatMapStringsSep ", " quote values}]";
  inlineClaim =
    key: c:
    "Claim { name: ${quote key}, source: ClaimSource::${if c.source == "idToken" then "IdToken" else "UserInfo"}, kind: ClaimType::${if c.type == "string" then "String" else "StringList"}, requires: ${inlineStrings c.requiresScopes} }";
  hostRouteList =
    h:
    lib.mapAttrsToList (
      p: r: {
        path = p;
        matcher = if r.match == "exact" then "RouteMatch::Exact" else "RouteMatch::Prefix";
        route = r;
      }
    ) h.locations
    ++ map (r: {
      path = r.regex;
      matcher = "RouteMatch::Regex";
      route = r;
    }) h.patterns;
  routeAccessExpr =
    host: r:
    let
      p = routes.access host r;
    in
    if p == "public" then "None" else "Some(${policyIds.${p}})";
  routePolicies =
    lib.concatMapStrings (
      name:
      let
        h = cfg.virtualHosts.${name};
        entries = map (entry: routeAccessExpr h entry.route) (hostRouteList h);
      in
      "&[${lib.concatStringsSep ", " entries}],\n"
    ) (builtins.attrNames cfg.virtualHosts);
  policyProviders =
    lib.concatMapStrings (
      name:
      let
        p = cfg.accessPolicies.${name};
      in
      "${if p.forwardAuth != null then "None" else "Some(${providerIds.${p.oidc.provider}})"},\n"
    ) (builtins.attrNames cfg.accessPolicies);
  providerSchemas =
    lib.concatMapStrings (
      name:
      let
        p = cfg.oidc.providers.${name};
        plan = claimsPolicy.plan p;
        claims = lib.concatStringsSep ", " (lib.mapAttrsToList inlineClaim plan.fields);
      in
      "ProviderSchema { name: ${quote name}, scopes: ${inlineStrings p.scopes}, claims: &[${claims}] },\n"
    ) (builtins.attrNames cfg.oidc.providers);
  routeRewrites =
    lib.concatMapStrings (
      name:
      let
        h = cfg.virtualHosts.${name};
        entries = map (entry:
          if entry.route.proxyTo != null then inlineRewrite entry.path entry.route
          else "None"
        ) (hostRouteList h);
      in
      "&[${lib.concatStringsSep ", " entries}],\n"
    ) (builtins.attrNames cfg.virtualHosts);

  route =
    hostIdx: routeIdx: host: path: matcher: r:
    struct "Route" {
      inherit matcher;
      path = quote path;
      action = action hostIdx routeIdx path r;
      websocket = boolToString r.websocket;
      policy = "ROUTE_POLICIES[${toString hostIdx}][${toString routeIdx}]";
      signed = optionalString r.signedLink;
      nginx_key = boolToString (
        r.signedLink != null && cfg.signedLinks.${r.signedLink}.format == "nginx-set"
      );
      pass_authorization = boolToString r.passAuthorization;
      networks = array (map (n: networkIds.${n}) r.clientNetworks);
      exclude = strings r.excludePrefix;
      # The direct reader has no manifest from which to infer a cache policy.
      res_headers = headers (r.responseHeaders // lib.optionalAttrs
        (routes.directStore r && routes.restricted host r) {
          "Cache-Control" = "private, no-store";
        });
      cross = boolToString r.rejectCrossSite;
      origin_policy = {
        default = "OriginPolicy::Default";
        same-origin = "OriginPolicy::SameOrigin";
        same-origin-or-absent = "OriginPolicy::SameOriginOrAbsent";
      }.${r.originPolicy};
      max_body = toString r.maxBodyBytes;
      strict_cookies = boolToString r.strictCookies;
      api = boolToString (r.unauthenticated == "status401");
    };
  host =
    hostIdx: name: h:
    let
      routes = array (
        lib.imap0 (
          routeIdx: entry: route hostIdx routeIdx h entry.path entry.matcher entry.route
        ) (hostRouteList h)
      );
    in
    struct "Host" {
      name = quote name;
      origin = quote h.publicOrigin;
      callbacks = callbacks name;
      aliases = strings h.serverAliases;
      redirect_http = boolToString h.forceSSL;
      redirect_unsafe = boolToString h.redirectUnsafeMethods;
      redirect_status = toString h.httpRedirectStatus;
      certificate = certificate name h.tls;
      acme_webroot = optionalString (if h.tls.enableACME then certs.${name}.webroot else null);
      table_prefixes = strings (lib.unique h.routing.tablePrefixes);
      inherit routes;
    };
  provider =
    provIdx: name: p:
    let
      plan = claimsPolicy.plan p;
      schemaRef = "PROVIDER_SCHEMAS[${toString provIdx}]";
    in struct "Provider" {
      group = optionalString p.groupsClaim;
      name = "${schemaRef}.name";
      issuer = quote p.issuer;
      client = quote p.clientId;
      credential = quote ("oidc-" + name);
      scopes = "${schemaRef}.scopes";
      schema_hash = quote plan.hash;
      claims = "${schemaRef}.claims";
      claims_request = if plan.requestJSON == null then "None" else
        "Some(${struct "ClaimsRequest" {
          json = quote plan.requestJSON;
          always = boolToString (p.claimsRequest == "always");
        }})";
      session = struct "SessionPolicy" {
        max_age = seconds p.session.maxAge;
        idle = seconds p.session.idleTimeout;
        refresh_before = if p.session.refresh.enable then
          "Some(${seconds p.session.refresh.beforeExpiry})"
        else
          "None";
      };
      signing_algorithm = "SigningAlgorithm::${p.signingAlgorithm}";
      callback = if p.sharedCallback == null then "None" else
        "Some(${struct "SharedCallback" {
          origin = quote cfg.virtualHosts.${p.sharedCallback.host}.publicOrigin;
          path = quote p.sharedCallback.path;
        }})";
    };
  policyInputs = table (name: p:
    let client = cfg.oidc.providers.${p.oidc.provider};
    in struct "NativeV1" {
      id = "${policyIds.${name}}.0";
      name = quote name;
      provider = quote p.oidc.provider;
      group = optionalString client.groupsClaim;
      condition = claimsPolicy.condition p.oidc.allow;
    }
  ) (lib.filterAttrs (_: p: p.oidc != null) cfg.accessPolicies);
  policy =
    policyIdx: name: p:
    struct "Policy" {
      name = quote name;
      backend =
        if p.forwardAuth == null then
          "AuthBackend::oidc(POLICY_PROVIDERS[${toString policyIdx}])"
        else
          "AuthBackend::forward(POLICY_PROVIDERS[${toString policyIdx}], ${quote p.forwardAuth.checkUrl}, ${optionalString p.forwardAuth.unixSocket}, ${quote p.forwardAuth.loginPath})";
      identity = boolToString p.passIdentity;
    };
  indexedTable =
    render: attrs:
    array (lib.imap0 (i: name: render i name attrs.${name}) (builtins.attrNames attrs));
  site = struct "Site" {
    access_log = boolToString cfg.accessLog;
    listeners = table listener cfg.listeners;
    hosts = indexedTable host cfg.virtualHosts;
    pools = indexedTable pool cfg.upstreams;
    providers = indexedTable provider cfg.oidc.providers;
    policies = indexedTable policy cfg.accessPolicies;
    networks = strings (builtins.attrNames networkIds);
  };
  # Validate only the directory itself for opt-outs. Never inspect runtime paths.
  directRoots = lib.unique (lib.concatMap (h:
    map (r: r.file.root) (lib.filter routes.directStore (builtins.attrValues h.locations ++ h.patterns))
  ) (builtins.attrValues cfg.virtualHosts));
  tableBlock = body: if body == "" then "&[];" else "&[\n${body}];";
in
pkgs.writeTextFile {
  name = "gate-site.rs";
  text = ''
    use crate::model::*;
    #[allow(unused_imports)]
    use crate::policy_input::{Condition, Expr, NativeV1};
    #[allow(dead_code)]
    const ROUTE_POLICIES: &[&[Option<PolicyId>]] = ${tableBlock routePolicies}
    #[allow(dead_code)]
    const POLICY_PROVIDERS: &[Option<ProviderId>] = ${tableBlock policyProviders}
    #[allow(dead_code)]
    const PROVIDER_SCHEMAS: &[ProviderSchema] = ${tableBlock providerSchemas}
    #[allow(dead_code)]
    const ROUTE_REWRITES: &[&[Option<ProxyRoutePlan>]] = ${tableBlock routeRewrites}
    #[allow(dead_code)]
    pub static POLICY_INPUTS: &[NativeV1] = ${policyInputs};
    pub static SITE: Site = ${site};
  '';
  checkPhase = lib.concatMapStrings (root: ''
    root=${lib.escapeShellArg root}
    if ! test -d "$root" || [[ $(realpath -e "$root") != "$(realpath -ms "$root")" ]]; then
      echo "Gate file.preprocess = false requires a directory without symlink components: $root" >&2
      exit 1
    fi
  '') directRoots;
}
