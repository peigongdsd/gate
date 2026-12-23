{
  lib, cfg, opt, req, sub, flag, text, list, optionalText, rule, allowedPolicy, metrics,
}:
let
  inherit (lib) types;
  access = host: route: if route.access == null then host.access else route.access;
  restricted = host: r: access host r != "public" || r.signedLink != null || r.clientNetworks != [ ];
  stored = root: lib.hasPrefix "${builtins.storeDir}/" root;
  relativePath = s: s != "" && !lib.hasPrefix "/" s
    && builtins.all (x: !builtins.elem x [ "" "." ".." ]) (lib.splitString "/" s)
    && !(lib.hasInfix "\\" s);
  # Literal locations and ordered regex patterns share the same actions and policy overrides.
  common = {
    access = optionalText "Access policy for this route. Null inherits the host policy. Use `public` to allow anonymous requests.";
    proxyTo = optionalText "Name of the upstream pool to receive matching requests. Choose exactly one of proxyTo, returnStatus, redirect or file.";
    returnStatus = opt (types.nullOr (
      types.addCheck types.int (s: s == 204 || (s >= 400 && s <= 599))
    )) null "Send an empty response with status 204 or a status from 400 through 599.";
    unauthenticated =
      opt
        (types.enum [
          "redirect"
          "status401"
        ])
        "redirect"
        "Start login for eligible browser requests or always return 401 when the session is missing.";
    websocket = flag "Allow HTTP/1.1 WebSocket upgrades on this route.";
    stripPrefix = flag "Remove the matched literal prefix before proxying. The upstream path always starts with a slash.";
    rewritePath = optionalText "Replace the upstream path. Cannot be combined with stripPrefix. Use `{path}` or a regex capture such as `$1`. Omit the query and fragment. Gate preserves the original query verbatim.";
    redirect = opt (types.nullOr (sub {
      status = opt (types.enum [
        301
        302
        303
        307
        308
      ]) 302 "HTTP status for this redirect. Use 307 or 308 to preserve the request method.";
      target = req types.nonEmptyStr "Local path or absolute HTTP(S) URL with a fixed origin. Use `{path}` and regex captures only in the path. Omit the query and fragment. Gate preserves the original query verbatim.";
    })) null "Redirect the client to another URL and preserve the request query string.";
    file = opt (types.nullOr (types.submodule ({ config, ... }: {
      options = {
        root = req (types.coercedTo (types.either types.package types.path) (x: "${x}") types.nonEmptyStr)
          "Nix-built web directory or single file, or an absolute runtime directory. Choose only files intended for this site.";
        preprocess = (opt types.bool (stored config.root)
          "Build a self-contained asset tree, manifest and optional compressed variants. Follows links within the source output's Nix closure. Disable to read a directory directly using `relative`. Runtime directories cannot enable this.") // {
            defaultText = lib.literalExpression ''true for Nix store inputs, false for runtime directories'';
          };
        relative = optionalText "Template below the root. Use `{path}` or regex captures such as `$1`. Required for direct reads and regex routes. Omit to mount a preprocessed input directly.";
        index = (opt (types.nullOr types.nonEmptyStr) (if config.preprocess && config.relative == null then "index.html" else null)
          "Directory index filename for a store mount. Null disables it.") // { defaultText = lib.literalExpression ''"index.html" for mounts, null for templates''; };
        fallback = optionalText "HTML file relative to a store mount for missing extensionless HTML navigations.";
        encodings = (opt (types.listOf (types.enum [ "br" "gzip" "zstd" ]))
          (if config.preprocess then [ "br" "gzip" ] else [ ])
          "Precompression preference. Keep only smaller variants. An empty list skips compression while retaining the manifest when preprocessing is enabled.") // {
            defaultText = lib.literalExpression ''[ "br" "gzip" ] when preprocessing, [ ] otherwise'';
          };
        downloadNameParameter = text "Query parameter supplying an attachment filename. Leave empty to serve the file inline.";
      };
    }))) null "Serve a store input or a file below a fixed runtime directory for GET and HEAD requests.";
    signedLink = optionalText "Name of the signing key used to verify the `md5` and `expires` query parameters.";
    clientNetworks = list "Allowed client IP networks in CIDR notation. An empty list allows any peer address.";
    excludePrefix = list "Skip this route when the path starts with any listed string and continue matching other routes.";
    requestHeaders =
      opt (types.attrsOf types.str) { }
        "Headers to set on the upstream request. An empty value removes the header.";
    responseHeaders =
      opt (types.attrsOf types.str) { }
        "Headers to set on proxied responses, local status replies and file responses.";
    rejectCrossSite = flag "Reject requests marked `cross-site` by the Sec-Fetch-Site header.";
    originPolicy =
      opt
        (types.enum [
          "default"
          "same-origin"
          "same-origin-or-absent"
        ])
        "default"
        "Check Origin against the public origin. The default checks native OIDC WebSockets and methods other than GET, HEAD and OPTIONS. The explicit modes check every request and differ on missing Origin.";
    maxBodyBytes =
      opt types.ints.unsigned 0
        "Maximum HTTP request body size in bytes. Zero disables the route limit. WebSocket frames after an upgrade are excluded.";
    strictCookies = flag "Set Secure, HttpOnly and SameSite=Strict on cookies returned by the upstream.";
    passAuthorization = flag "Preserve the client's Authorization header on a protected route when the backend also authenticates requests.";
    dropRequestHeaders = list "Header names to remove before applying upstreamOrigin and requestHeaders.";
    upstreamOrigin = optionalText "Replace an existing Origin header when forwarding to the backend. Empty leaves it unchanged.";
    rewrite = opt (sub {
      path = optionalText "Replace the upstream path. Cannot be combined with stripPrefix. Use `{path}` or a regex capture such as `$1`. Omit the query and fragment.";
      stripPrefix = flag "Remove the matched literal prefix before proxying. The upstream path always starts with a slash.";
      query = opt (sub {
        pass = opt (types.nullOr (types.listOf types.str)) null "Incoming query parameter names to keep (case-sensitive after one percent-decode). Null keeps all parameters except those in remove or set. An empty list discards the incoming query without parsing.";
        remove = list "Incoming query parameter names to drop. Cannot be combined with pass.";
        set = opt (types.attrsOf (types.either types.str (sub {
          credential = req types.nonEmptyStr "Name of a credential declared on the route's upstream pool.";
        }))) { } "Query parameters to assign in sorted key order with RFC 3986 percent-encoding. Values may be strings or `{ credential = \"name\"; }` on protected routes with explicit `pass`.";
      }) { } "Query transformation rules. Leaving pass null, remove empty, and set empty preserves the original query byte-for-byte.";
      headers = opt (sub {
        remove = list "Header names to remove before forwarding (case-insensitive). Reserved headers cannot be removed.";
        set = opt (types.attrsOf (types.either types.str (sub {
          credential = req types.nonEmptyStr "Name of a credential declared on the route's upstream pool.";
          prefix = text "Optional constant prefix prepended to the credential value, such as `\"Bearer \"`. Leading whitespace is rejected; trailing space is allowed.";
        }))) { } "Headers to set on the upstream request. Values may be non-empty strings or `{ credential = \"name\"; prefix = \"...\"; }`. `Authorization` requires a credential; `Cookie` is remove-only.";
      }) { } "Upstream request header removals and assignments.";
      origin = optionalText "Replace an existing `Origin` header when forwarding to the backend. Never fabricates `Origin` when absent.";
    }) { } "Compiled upstream request transformation (path, query, and headers) for `proxyTo` routes.";
  };
  validTarget =
    s:
    builtins.match "[^[:space:][:cntrl:]?#]*" s != null
    && !(lib.hasInfix "\\" s);
  pathTemplate =
    s:
    (lib.hasPrefix "/" s && !(lib.hasPrefix "//" s))
    || lib.hasPrefix "{path}" s
    || lib.hasPrefix "$" s;
  # {path} includes its leading slash and can directly follow the origin.
  redirectOrigin =
    s:
    let
      parts = builtins.match "(https?://[^/@%{}$]+)(/.*|[{]path[}].*)?" s;
    in
    if parts == null then "" else builtins.head parts;
  validRedirect = s: validTarget s && (pathTemplate s || redirectOrigin s != "");
  validPath =
    p:
      lib.hasPrefix "/" p
      && !(lib.hasInfix "?" p)
      && !(lib.hasInfix "%" p)
      && !(lib.hasInfix "//" p)
      && !(lib.hasInfix "\\" p)
      && !(builtins.any (
        s:
        builtins.elem s [
          "."
          ".."
          "_gate"
        ]
      ) (lib.splitString "/" p));
  # Unified header ownership table matching Spec.Transform.classifyHeader and
  # src/proxy/transform.rs::classify_header 1-to-1.
  isHeaderToken = k: k != "" && builtins.match "[A-Za-z0-9-]+" k != null;
  reservedExact = [
    "host"
    "content-length"
    "transfer-encoding"
    "connection"
    "keep-alive"
    "upgrade"
    "te"
    "trailer"
    "expect"
    "forwarded"
    "x-real-ip"
    "x-user"
    "x-email"
    "origin"
  ];
  reservedPrefixes = [
    "proxy-"
    "sec-websocket-"
    "x-forwarded-"
    "x-auth-request-"
    "x-gate-"
  ];
  classifyHeader =
    k:
    let
      lo = lib.toLower k;
    in
    if !(isHeaderToken k) then "reserved"
    else if lo == "cookie" then "removeOnly"
    else if lo == "authorization" then "authOnly"
    else if builtins.elem lo reservedExact || builtins.any (p: lib.hasPrefix p lo) reservedPrefixes then "reserved"
    else "application";
  # Visible ASCII + internal space, no leading/trailing space or control bytes.
  validHeaderValue =
    v:
    v != ""
    && builtins.match "[ -~]+" v != null
    && builtins.match " .*" v == null
    && builtins.match ".* " v == null;
  validHeaderPrefix =
    p:
    p == ""
    || (builtins.match "[ -~]+" p != null && builtins.match " .*" p == null);
  validQueryName =
    k:
    k != ""
    && builtins.stringLength k <= 256
    && builtins.match "[A-Za-z0-9._~-]+" k != null;
  validQueryLiteral = v: builtins.match "[^[:cntrl:]]*" v != null;
  rewriteIsDefault =
    r:
    r.rewrite.path == null
    && !r.rewrite.stripPrefix
    && r.rewrite.query.pass == null
    && r.rewrite.query.remove == [ ]
    && r.rewrite.query.set == { }
    && r.rewrite.headers.remove == [ ]
    && r.rewrite.headers.set == { }
    && r.rewrite.origin == null;
  hasLegacyTransform =
    r:
    r.stripPrefix
    || r.rewritePath != null
    || r.dropRequestHeaders != [ ]
    || r.requestHeaders != { }
    || (r.upstreamOrigin != null && r.upstreamOrigin != "");
  dedupLower =
    names:
    (builtins.foldl' (acc: k:
      let lo = lib.toLower k; in
      if builtins.elem lo acc.seen then acc
      else { seen = acc.seen ++ [ lo ]; list = acc.list ++ [ k ]; }
    ) { seen = [ ]; list = [ ]; } names).list;
  # Normalize each route's effective rewrite plan once after Nix module merging.
  # Both validation (here) and Rust code generation (nix/render.nix) consume this record.
  effectiveRewrite =
    r:
    let
      rw = r.rewrite;
      legacySetAttrs = lib.filterAttrs (_: v: v != "") r.requestHeaders;
      legacySetLower = map lib.toLower (builtins.attrNames legacySetAttrs);
      legacyDropRaw =
        r.dropRequestHeaders
        ++ builtins.attrNames (lib.filterAttrs (_: v: v == "") r.requestHeaders);
    in
    if !rewriteIsDefault r then {
      stripPrefix = rw.stripPrefix;
      path = rw.path;
      query = rw.query;
      headers = {
        remove = rw.headers.remove;
        set = rw.headers.set;
      };
      origin = rw.origin;
    } else {
      stripPrefix = r.stripPrefix;
      path = r.rewritePath;
      query = { pass = null; remove = [ ]; set = { }; };
      headers = {
        remove = lib.filter (k: !(builtins.elem (lib.toLower k) legacySetLower)) (dedupLower legacyDropRaw);
        set = legacySetAttrs;
      };
      origin = if r.upstreamOrigin != null && r.upstreamOrigin != "" then r.upstreamOrigin else null;
    };
  hasCredential =
    poolName: credName:
    poolName != null
    && builtins.hasAttr poolName cfg.upstreams
    && builtins.hasAttr credName cfg.upstreams.${poolName}.credentials;
  distinctLower =
    names:
    builtins.length (lib.unique (map lib.toLower names)) == builtins.length names;
  routeCredentials =
    r:
    if r.proxyTo == null then [ ]
    else
      let
        qCreds = lib.concatLists (
          lib.mapAttrsToList (_: v: lib.optional (builtins.isAttrs v) { pool = r.proxyTo; name = v.credential; })
            r.rewrite.query.set
        );
        hCreds = lib.concatLists (
          lib.mapAttrsToList (_: v: lib.optional (builtins.isAttrs v) { pool = r.proxyTo; name = v.credential; })
            r.rewrite.headers.set
        );
      in
      qCreds ++ hCreds;
  check = host: path: pattern: r:
    let
      f = r.file;
      mount = f.preprocess && f.relative == null && !pattern;
      eff = effectiveRewrite r;
      q = eff.query;
      h = eff.headers;
      effStrip = eff.stripPrefix;
      effPath = eff.path;
      qSetNames = builtins.attrNames q.set;
      hSetNames = builtins.attrNames h.set;
      hRemoveLower = map lib.toLower h.remove;
      hSetLower = map lib.toLower hSetNames;
      legacyDropKeys = r.dropRequestHeaders ++ builtins.attrNames (lib.filterAttrs (_: v: v == "") r.requestHeaders);
      effAccess = access host r;
    in lib.optionals (f != null) [
      (rule (lib.hasPrefix "/" f.root && !(builtins.elem ".." (lib.splitString "/" f.root)))
        "${path}.file.root needs an absolute path without parent traversal")
      (rule (!stored f.root || builtins.hasContext f.root)
        "${path}.file.root must retain a Nix store reference")
      (rule (!f.preprocess || stored f.root)
        "${path}.file.preprocess requires an immutable Nix store input")
      (rule (f.relative != null || mount)
        "${path}.file.relative is required for direct reads and regex patterns")
      (rule (f.index == null || (mount && relativePath f.index && !(lib.hasInfix "/" f.index)))
        "${path}.file.index requires a single filename on a preprocessed mount")
      (rule (f.fallback == null || (mount && relativePath f.fallback))
        "${path}.file.fallback requires a relative HTML path on a preprocessed mount")
      (rule ((f.preprocess || f.encodings == [ ]) && f.encodings == lib.unique f.encodings)
        "${path}.file.encodings requires distinct encodings and file.preprocess")
      (rule (!stored f.root || (!r.websocket && builtins.all (k:
        !(builtins.elem (lib.toLower k) ([ "content-type" "content-length" "vary" "content-encoding" "accept-ranges" "content-range" "etag" ]
          ++ lib.optional (restricted host r) "cache-control")))
        (builtins.attrNames r.responseHeaders)))
        "${path}.file store assets control representation headers and protected caching, and cannot upgrade")
    ] ++ [
      (rule (
        (builtins.length (
          lib.filter (v: v != null) [
            r.proxyTo
            r.returnStatus
            r.redirect
            r.file
            (r.metrics or null)
          ]
        )) == 1
        && (r.proxyTo == null || builtins.hasAttr r.proxyTo cfg.upstreams)
      ) "${path} route needs one valid action")
      (rule (r.proxyTo != null || rewriteIsDefault r)
        "${path} rewrite requires proxyTo")
      (rule (!(hasLegacyTransform r && !rewriteIsDefault r))
        "${path} cannot mix legacy rewrite options (stripPrefix, rewritePath, requestHeaders, dropRequestHeaders, upstreamOrigin) with rewrite.*")
      (rule (!pattern || !effStrip)
        "${path} stripPrefix requires a literal location")
      (rule (r.proxyTo != null || (!r.stripPrefix && r.rewritePath == null))
        "${path} stripPrefix and rewritePath require proxyTo")
      (rule (!effStrip || effPath == null)
        "${path} remove stripPrefix when using rewritePath or rewrite.path")
      (rule (
        effPath == null
        || (validTarget effPath && pathTemplate effPath)
      ) "${path} rewritePath/rewrite.path requires a proxy path without query, fragment, whitespace or backslash")
      (rule (
        r.redirect == null || validRedirect r.redirect.target
      ) "${path} redirect.target requires a local path or fixed HTTP(S) origin without query or fragment")
      # Raw legacy header removal check (rejects reserved names even if also in requestHeaders)
      (rule (builtins.all (k: classifyHeader k != "reserved") legacyDropKeys)
        "${path} invalid request header removal")
      # Unified effective query checks
      (rule (!(q.pass != null && q.remove != [ ]))
        "${path}.rewrite.query cannot combine pass and remove")
      (rule (q.pass == null || builtins.all validQueryName q.pass)
        "${path}.rewrite.query.pass names must match [A-Za-z0-9._~-]+ and be at most 256 bytes")
      (rule (builtins.all validQueryName q.remove)
        "${path}.rewrite.query.remove names must match [A-Za-z0-9._~-]+ and be at most 256 bytes")
      (rule (builtins.all validQueryName qSetNames)
        "${path}.rewrite.query.set names must match [A-Za-z0-9._~-]+ and be at most 256 bytes")
      (rule (q.pass == null || builtins.all (k: !(builtins.elem k qSetNames)) q.pass)
        "${path}.rewrite.query.pass and rewrite.query.set must not overlap")
      (rule (builtins.all (k: !(builtins.elem k qSetNames)) q.remove)
        "${path}.rewrite.query.remove and rewrite.query.set must not overlap")
      (rule (builtins.all (k:
        let v = q.set.${k}; in
        if builtins.isString v then validQueryLiteral v
        else hasCredential r.proxyTo v.credential
      ) qSetNames)
        "${path}.rewrite.query.set requires valid literal strings or declared upstream credentials")
      (rule (builtins.all (k:
        let v = q.set.${k}; in
        !(builtins.isAttrs v) || effAccess != "public"
      ) qSetNames)
        "${path}.rewrite.query.set credential requires a non-public access policy")
      (rule (builtins.all (k:
        let v = q.set.${k}; in
        !(builtins.isAttrs v) || q.pass != null
      ) qSetNames)
        "${path}.rewrite.query.set credential requires explicit rewrite.query.pass")
      # Unified effective header checks (shared by both legacy options and rewrite.headers)
      (rule (builtins.all (k: classifyHeader k != "reserved") h.remove)
        "${path}.rewrite.headers.remove cannot remove reserved or invalid headers")
      (rule (distinctLower h.remove)
        "${path}.rewrite.headers.remove has case-insensitive duplicate header names")
      (rule (distinctLower hSetNames)
        "${path}.rewrite.headers.set has case-insensitive duplicate header names")
      (rule (builtins.all (k: !(builtins.elem k hSetLower)) hRemoveLower)
        "${path}.rewrite.headers.remove and rewrite.headers.set must not overlap")
      (rule (builtins.all (k:
        let
          v = h.set.${k};
          cls = classifyHeader k;
        in
        if builtins.isString v then
          cls == "application" && validHeaderValue v
        else
          (cls == "application" || cls == "authOnly")
          && (cls != "authOnly" || !r.passAuthorization)
          && hasCredential r.proxyTo v.credential
          && effAccess != "public"
          && validHeaderPrefix v.prefix
      ) hSetNames)
        "${path}.rewrite.headers.set has invalid header ownership, empty/invalid value, literal Authorization, passAuthorization conflict, public credential, invalid prefix, or unknown credential")
      (rule (eff.origin == null || validHeaderValue eff.origin)
        "${path}.rewrite.origin requires a valid non-empty header value without leading/trailing whitespace or control bytes")
      (rule (
        allowedPolicy effAccess && (r.signedLink == null || builtins.hasAttr r.signedLink cfg.signedLinks)
      ) "${path} unknown access policy or signed-link secret")
    ];
in
{
  inherit stored access validPath redirectOrigin routeCredentials effectiveRewrite;
  directStore = r: r.file != null && !r.file.preprocess && stored r.file.root;
  inherit restricted;
  renderMetrics = metrics.render;
  location = { config, ... }: { options = common // {
    metrics = metrics.option;
    match =
      (opt
        (types.enum [
          "prefix"
          "exact"
        ])
        (if config.metrics != null then "exact" else "prefix")
        "Match a literal location exactly or as a path segment prefix.") // {
          defaultText = lib.literalExpression ''"exact" for metrics, "prefix" otherwise'';
        };
  }; };
  pattern = common // {
    regex = req types.str "Rust regular expression matched against the normalized path. Anchor it with ^ to match from the start.";
  };
  checks = name: host:
    let
      base = lib.showOption [ "virtualHosts" name ];
    in
    lib.concatLists (lib.mapAttrsToList (key: r:
      let path = "${base}.locations.${lib.showOption [ key ]}";
      in [ (rule (validPath key) "${path} invalid path") ] ++ check host path false r ++ metrics.checks host path r
    ) host.locations)
    ++ lib.concatLists (lib.imap0 (i: r:
      check host "${base}.patterns[${toString i}]" true r
    ) host.patterns);
}
