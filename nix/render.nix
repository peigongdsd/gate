{
  lib,
  pkgs,
  cfg,
  certs,
  tailscaleCertDirectory,
  redirectOrigin,
}:
let
  rust = import ./rust.nix { inherit lib; };
  inherit (rust) array struct;
  quote = rust.string;
  inherit (lib) boolToString;
  strings = values: array (map quote values);
  optionalString = value: if value == null || value == "" then "None" else "Some(${quote value})";
  table = render: attrs: array (lib.mapAttrsToList render attrs);
  headers = attrs: array (lib.mapAttrsToList (name: value: "(${quote name}, ${quote value})") attrs);

  # mapAttrsToList emits tables in attrNames order. Assign references in the
  # same order and keep user-supplied names out of Rust identifiers.
  ids =
    type: attrs:
    builtins.listToAttrs (
      lib.imap0 (i: name: lib.nameValuePair name "${type}(${toString i})") (builtins.attrNames attrs)
    );
  hostIds = ids "HostId" cfg.virtualHosts;
  poolIds = ids "PoolId" cfg.upstreams;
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
      http2_idle_seconds = toString l.http2IdleTimeoutSeconds;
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
    name: u:
    struct "Pool" {
      name = quote name;
      sni = optionalString u.tls.serverName;
      ca = optionalString u.tls.caFile;
      authority = optionalString u.hostHeader;
      connect = toString u.connectTimeoutSeconds;
      idle = toString u.idleTimeoutSeconds;
      keepalive = toString u.keepaliveTimeoutSeconds;
      ws_idle = toString u.websocketIdleTimeoutSeconds;
      endpoints = array (map endpoint u.endpoints);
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
  action =
    path: matcher: r:
    if r.proxyTo != null then
      struct "Action::Proxy" {
        pool = poolIds.${r.proxyTo};
        path =
          if r.rewritePath != null && r.rewritePath != "" then "ProxyPath::Rewrite(${quote r.rewritePath})"
          else if r.stripPrefix && path != "/" && matcher != "RouteMatch::Regex" then "ProxyPath::strip(${quote path})"
          else "ProxyPath::Preserve";
      }
    else if r.returnStatus != null then
      "Action::Return(${toString r.returnStatus})"
    else if r.redirect != null then
      let
        # Only the path is a template. Keep the configured authority out of expansion.
        origin = redirectOrigin r.redirect.target;
      in
      struct "Action::Redirect" {
        origin = quote origin;
        target = quote (lib.removePrefix origin r.redirect.target);
        status = toString r.redirect.status;
      }
    else
      "Action::File(${
        struct "FileAction" {
          root = quote r.file.root;
          relative = quote r.file.relative;
          download_name = optionalString r.file.downloadNameParameter;
        }
      })";
  route =
    host: path: matcher: r:
    struct "Route" {
      inherit matcher;
      path = quote path;
      action = action path matcher r;
      websocket = boolToString r.websocket;
      policy =
        let
          p = if r.access == null then host.access else r.access;
        in
        if p == "public" then "None" else "Some(${policyIds.${p}})";
      signed = optionalString r.signedLink;
      nginx_key = boolToString (
        r.signedLink != null && cfg.signedLinks.${r.signedLink}.format == "nginx-set"
      );
      pass_authorization = boolToString r.passAuthorization;
      drop_headers = strings r.dropRequestHeaders;
      origin_up = optionalString r.upstreamOrigin;
      networks = array (map (n: networkIds.${n}) r.clientNetworks);
      exclude = strings r.excludePrefix;
      req_headers = headers r.requestHeaders;
      res_headers = headers r.responseHeaders;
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
    name: h:
    let
      routes = array (
        lib.mapAttrsToList (
          p: r: route h p (if r.match == "exact" then "RouteMatch::Exact" else "RouteMatch::Prefix") r
        ) h.locations
        ++ map (r: route h r.regex "RouteMatch::Regex" r) h.patterns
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
      table_prefixes = strings (lib.unique h.routing.tablePrefixes);
      inherit routes;
    };
  seconds =
    duration:
    let
      parts = builtins.match "([0-9]+)([smhd])" duration;
      scale = { s = 1; m = 60; h = 3600; d = 86400; };
    in
    toString (lib.toInt (builtins.head parts) * scale.${builtins.elemAt parts 1});
  provider =
    name: p:
    struct "Provider" {
      name = quote name;
      issuer = quote p.issuer;
      client = quote p.clientId;
      credential = quote ("oidc-" + name);
      scopes = strings p.scopes;
      groups_claim = quote p.groupsClaim;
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
  policy =
    name: p:
    struct "Policy" {
      name = quote name;
      backend =
        if p.forwardAuth == null then
          "AuthBackend::Oidc(${providerIds.${p.provider}})"
        else
          struct "AuthBackend::Forward" {
            check = quote p.forwardAuth.checkUrl;
            socket = optionalString p.forwardAuth.unixSocket;
            login = quote p.forwardAuth.loginPath;
          };
      groups = strings p.requireAnyGroup;
      identity = boolToString p.passIdentity;
    };
  site = struct "Site" {
    access_log = boolToString cfg.accessLog;
    listeners = table listener cfg.listeners;
    hosts = table host cfg.virtualHosts;
    pools = table pool cfg.upstreams;
    providers = table provider cfg.oidc.providers;
    policies = table policy cfg.accessPolicies;
    networks = strings (builtins.attrNames networkIds);
  };
in
pkgs.writeText "gate-site.rs" ''
  use crate::model::*;
  pub static SITE: Site = ${site};
''
