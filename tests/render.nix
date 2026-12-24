{ pkgs, module }:
let
  inherit (pkgs) lib;
  rust = import ../nix/rust.nix { inherit lib; };
  asset = pkgs.writeTextDir "example.txt" "rendered file root";
  literal = ''München "report" #\share $1 {path}'' + builtins.fromJSON ''"\u2067RTL\u2069"'';
  host = {
    publicOrigin = "https://render.test:8443";
    listeners = [ "edge" ];
    serverAliases = [ "z.test" "alias.test" ];
    access = "native";
    routing.tablePrefixes = [ "/ap" "/ap" "/a/b" "/café" ];
    tls.files = {
      fullchainFile = "/run/example/chain";
      keyFile = "/run/example/key";
    };
    locations."/file".file = {
      root = toString asset;
      relative = literal;
    };
    locations."/proxy" = {
      stripPrefix = true;
      originPolicy = "same-origin";
      proxyTo = ''pool "A"'';
      clientNetworks = [ "::1/128" "127.0.0.0/8" ];
    };
    locations."/status" = {
      match = "exact";
      access = "public";
      returnStatus = 204;
    };
    patterns = [
      {
        regex = ''^/a/(\d+)$'';
        redirect.target = "/one/$1";
      }
      {
        regex = "^/a/";
        redirect.target = "https://docs.test:8443{path}";
      }
    ];
  };
  evaluate =
    extra:
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = pkgs.stdenv.hostPlatform.system;
      modules = [
        module
        {
          services.gate = {
            enable = true;
            listeners.edge = {
              protocol = "https";
              port = 8443;
              addresses = [ "127.0.0.1" ];
            };
            virtualHosts."render.test" = host;
            upstreams."pool \"A\"".endpoints = [ { unix = "/run/example/socket"; } ];
            upstreams.first.endpoints = [ { unix = "/run/example/other"; } ];
            oidc.providers.external = {
              issuer = "https://issuer.test";
              clientId = "gate";
              clientSecretFile = "/run/example/client-secret";
              sharedCallback = { host = "render.test"; path = "/login"; };
            };
            accessPolicies.native.oidc.provider = "external";
            accessPolicies.other.forwardAuth.checkUrl = "http://127.0.0.1:8080/check";
          };
        }
        extra
      ];
    };
  # Credential options are consumed by systemd and evaluated separately from site.rs.
  valid = extra:
    let
      cfg = (evaluate extra).config;
    in
    (builtins.tryEval (
      builtins.deepSeq cfg.systemd.services.gate.serviceConfig.LoadCredential cfg.system.build.gateSource.drvPath
    )).success;
  options = lib.optionAttrSetToDocList { services.gate = (evaluate { }).options.services.gate; };
  undocumented = map (o: o.name) (
    builtins.filter (o: (o.description or null) == null || o.description == "") options
  );
  node = "node.tailnet.ts.net";
  tailnet = {
    services.tailscale = { enable = true; interfaceName = "ts-alt"; };
    services.gate = {
      listeners.edge.interfaces = [ "wan0" "lan0" ];
      listeners.private = {
        transport = "tailscale";
        protocol = "https";
        port = 8443;
        http3 = true;
        openFirewall = true;
      };
      virtualHosts.${node} = {
        publicOrigin = "https://${node}:8443";
        listeners = [ "private" ];
        access = "public";
        tls.tailscale = true;
        locations."/".returnStatus = 204;
      };
    };
  };
  certOnly = {
    services.gate.virtualHosts.${node} = tailnet.services.gate.virtualHosts.${node} // {
      listeners = [ "edge" ];
    };
  };
  tailConfig = (evaluate tailnet).config;
  change = lib.recursiveUpdate tailnet;
  namedTail = change {
    services.gate.transports.home.type = "tailscale";
    services.gate.listeners.private.transport = "home";
  };
  # No certificates or services are provisioned by device-only transports.
  binding = {
    interfaces = [ "office0" ];
    addresses = [ "0.0.0.0" "::" ];
  };
  scoped = transport: {
    services.gate.listeners.edge = {
      inherit transport;
      addresses = lib.mkForce [ ];
      http3 = true;
      openFirewall = true;
    };
  };
  office = lib.recursiveUpdate (scoped "office") {
    services.gate.transports.office = binding;
  };
  direct = lib.recursiveUpdate (scoped "ip") {
    services.gate.listeners.edge = binding // { addresses = lib.mkForce binding.addresses; };
  };
  namedConfig = (evaluate office).config;
  directConfig = (evaluate direct).config;
  lab = { type = "nebula"; network = "lab"; };
  nebula = lib.recursiveUpdate (scoped "research") {
    services.gate.transports.research = lab;
    services.nebula.networks.lab.enable = true;
  };
  withNet = extra: lib.recursiveUpdate nebula { services.nebula.networks.lab = extra; };
  override = withNet { tun.disable = true; settings.tun = { disabled = false; dev = "mesh0"; }; };
  # Two names for the same network on different ports, and a second network on 8443.
  networks = lib.recursiveUpdate nebula {
    services.nebula.networks.office.enable = true;
    services.gate = {
      transports.alias = lab;
      transports.office.type = "nebula";
      listeners.reports = {
        transport = "alias";
        protocol = "https";
        port = 9443;
        openFirewall = true;
      };
      listeners.work = {
        transport = "office";
        protocol = "https";
        port = 8443;
        openFirewall = true;
      };
      virtualHosts."render.test".listeners = [ "reports" "work" ];
    };
  };
  networksConfig = (evaluate networks).config;
  networkRules = networksConfig.networking.firewall.interfaces;
  ygg = lib.recursiveUpdate (scoped "yggdrasil") {
    services.yggdrasil = { enable = true; settings.IfName = "ygg0"; };
  };
  namedYgg = lib.recursiveUpdate ygg {
    services.gate.transports.mesh.type = "yggdrasil";
    services.gate.listeners.edge.transport = "mesh";
  };
  # Check the actual diagnostic, so an unrelated evaluation exception cannot pass.
  rejectsAt = path: extra: option:
    let rules = (evaluate extra).config.assertions;
    in lib.assertMsg (builtins.any (r:
      !r.assertion && lib.hasPrefix "services.gate.${path} " r.message && lib.hasInfix option r.message
    ) rules) "Missing Gate assertion for ${option}";
  rejects = rejectsAt "listeners.edge";
  rejectsResearch = rejectsAt "transports.research";
  socketPath = "/run/reports.sock";
  reports = { systemdSocket = "reports"; };
  socketSite = {
    systemd.sockets.reports = {
      listenStreams = [ socketPath ];
      socketConfig = {
        SocketMode = "0660";
        SocketGroup = "report-clients";
        Service = "report-web.service";
      };
    };
    services.gate.upstreams.reports.endpoints = [ reports ];
  };
  activated = (evaluate (lib.recursiveUpdate socketSite {
    services.gate.supplementaryGroups = [ "report-clients" ];
    services.gate.upstreams.copy.endpoints = [ reports { address = "localhost"; port = 8001; } ];
  })).config;
  plain = (evaluate {
    services.gate.upstreams.reports.endpoints = [ { unix = socketPath; } ];
    services.gate.upstreams.copy.endpoints = [ { unix = socketPath; } { address = "localhost"; port = 8001; } ];
  }).config;
  rejectsSocket = rejectsAt "upstreams.reports.endpoints[0]";
  socketWith = unit: {
    systemd.sockets.reports = unit;
    services.gate.upstreams.reports.endpoints = [ reports ];
  };
  overrides = {
    services.gate = {
      defaults.listener.http1IdleTimeout = "30s";
      defaults.upstream = {
        connectTimeout = "3s";
        ioTimeout = "3m";
        websocketIoTimeout = "2h";
      };
      listeners.edge.http2IdleTimeout = "5m";
      virtualHosts."render.test".locations = {
        "/direct".file = {
          # Opting out must avoid walking unrelated entries.
          root = pkgs.runCommand "gate-direct-root" { } ''
            mkdir "$out"
            echo hello > "$out/readme"
            ln -s missing "$out/unused"
          '';
          preprocess = false;
          relative = "readme";
        };
        "/dynamic".file = { root = "/srv/runtime"; relative = "readme"; };
      };
      oidc.providers.external = {
        claimsRequest = "always";
        claims."org.roles" = { source = "userInfo"; type = "stringList"; };
      };
      oidc.providers.silent = {
        issuer = "https://issuer.test";
        clientId = "silent";
        clientSecretFile = "/run/example/silent";
        claimsRequest = "never";
        claims."org.roles" = { source = "idToken"; type = "stringList"; };
      };
      upstreams.first = {
        ioTimeout = "15s";
        keepaliveTimeout = "2m";
      };
    };
  };
  customized = (evaluate overrides).config.system.build.gateSource;
  invalid = [
    { services.gate.virtualHosts."render.test".locations."/a".file = { root = "/srv"; preprocess = true; relative = "home"; }; }
    { services.gate.virtualHosts."render.test".locations."/a".file = { root = asset; preprocess = false; }; }
    { services.gate.virtualHosts."render.test".locations."/a".file = { root = asset; preprocess = false; relative = "home"; encodings = [ "br" ]; }; }
    { services.gate.virtualHosts."render.test".locations."/a".file = { root = asset; preprocess = false; relative = "home"; index = "index.html"; }; }
    { services.gate.virtualHosts."render.test".locations."/a".file = { root = asset; preprocess = false; relative = "home"; fallback = "index.html"; }; }
    { services.gate.virtualHosts."render.test".locations."/a".file.root = "/srv/assets"; }
    { services.gate.virtualHosts."render.test".locations."/a".file.root = "/nix/store/untracked"; }
    { services.gate.virtualHosts."render.test".locations."/a".file = { root = asset; index = "../up"; }; }
    { services.gate.virtualHosts."render.test".locations."/a".file = { root = asset; encodings = [ "br" "br" ]; }; }
    { services.gate.virtualHosts."render.test".locations."/a".file = { root = asset; relative = "a"; fallback = "index.html"; }; }
    { services.gate.virtualHosts."render.test".locations."/a" = { file.root = asset; responseHeaders.ETag = "oops"; }; }
    { services.gate.virtualHosts."render.test".patterns = [ { regex = "^/site"; file.root = asset; } ]; }
    { services.gate.listeners.edge.http1IdleTimeout = 60; }
    { services.gate.defaults.listener.http1IdleTimeout = "0s"; }
    { services.gate.upstreams.first.connectTimeout = "0.5s"; }
    { services.gate.upstreams.first.keepaliveTimeout = "1h30m"; }
    { services.gate.defaults.upstream.ioTimeout = "100000000d"; }
    { services.gate.upstreams.first.websocketIoTimeout = "60"; }
    { services.gate.listeners.edge.http2IdleTimeoutSeconds = 60; }
    { services.gate.upstreams.first = { idleTimeoutSeconds = 60; ioTimeout = "1m"; }; }
    (scoped "no-such-transport")
    (lib.recursiveUpdate nebula { services.gate.transports.research.network = "missing"; })
    (lib.recursiveUpdate nebula { services.gate.transports.research.network = ""; })
    (lib.recursiveUpdate nebula { services.gate.transports.research.interfaces = [ "wg0" ]; })
    (lib.recursiveUpdate nebula { services.gate.listeners.edge.addresses = lib.mkForce [ "::" ]; })
    (lib.recursiveUpdate nebula { services.gate.transports.research.addresses = [ "invalid" ]; })
    (lib.recursiveUpdate namedTail { services.gate.transports.home.addresses = [ "::" ]; })
    (lib.recursiveUpdate namedYgg { services.gate.transports.mesh.interfaces = [ "other" ]; })
    (lib.recursiveUpdate office { services.gate.transports.office.type = "unknown"; })
    (lib.recursiveUpdate office { services.gate.transports.office.network = "lab"; })
    (lib.recursiveUpdate office { services.gate.transports.office.addresses = [ "00000::1" ]; })
    (lib.recursiveUpdate office { services.gate.transports.office.addresses = [ "::ffff:c000:201" "::ffff:192.0.2.1" ]; })
    (withNet { enable = false; })
    (withNet { tun.disable = true; })
    (withNet { settings.tun.disabled = true; })
    (withNet { settings.tun.dev = "interface-too-long"; })
    (withNet { settings.tun.dev = null; })
    (lib.recursiveUpdate office { services.gate.listeners.edge.interfaces = [ "eth0" ]; })
    (lib.recursiveUpdate office { services.gate.listeners.edge.addresses = lib.mkForce [ "::" ]; })
    (lib.recursiveUpdate office { services.gate.listeners.edge.requiredForReadiness = true; })
    (lib.recursiveUpdate office { services.gate.transports.office.interfaces = [ ]; })
    (lib.recursiveUpdate office { services.gate.transports.office.interfaces = [ "lo" "lo" ]; })
    (lib.recursiveUpdate office { services.gate.transports.office.addresses = [ ]; })
    (lib.recursiveUpdate office { services.gate.transports.office.addresses = [ "::" "0::" ]; })
    (lib.recursiveUpdate office { services.gate.transports.office.addresses = [ "bad" ]; })
    (lib.recursiveUpdate office { services.gate.transports.office.addresses = [ "192.0.2.256" ]; })
    { services.gate.listeners.edge.nebula.network = "lab"; }
    (change {
      services.gate.transports.office = binding // { interfaces = [ "ts-alt" ]; };
      services.gate.listeners.private.transport = "office";
      services.gate.listeners.edge.interfaces = [ "ts-alt" ];
    })

    certOnly
    (change { services.tailscale.enable = false; })
    (change { services.tailscale.interfaceName = "userspace-networking"; })
    (change { services.tailscale.interfaceName = "ts0,ts1"; })
    (change { services.tailscale.extraDaemonFlags = [ "--tun=ts0" ]; })
    (change { services.gate.listeners.private.interfaces = [ "wan0" ]; })
    (change { services.gate.listeners.private.addresses = [ "127.0.0.1" ]; })
    (change { services.gate.listeners.edge.interfaces = [ ]; })
    (change { services.gate.listeners.edge.interfaces = [ "wan0" "ts-alt" ]; })
    (change { services.gate.listeners.edge.interfaces = [ "wan0" "wan0" ]; })
    (change { services.gate.listeners.edge.interfaces = [ "" ]; })
    (change { services.gate.virtualHosts.${node}.serverAliases = [ "other.tailnet.ts.net" ]; })
    (change { services.gate.virtualHosts.${node}.tls.files = host.tls.files; })
    (change { services.gate.virtualHosts.${node}.tls.tailscale = false; })
    (change {
      services.gate.virtualHosts."node.example.test" = tailnet.services.gate.virtualHosts.${node} // {
        publicOrigin = "https://node.example.test:8443";
      };
    })
    { services.gate.listeners.edge.addresses = [ "0.0.0.0" ]; }
    { services.gate.virtualHosts."render.test".serverAliases = [ "alias.test" ]; }
    { services.gate.virtualHosts."render.test".listeners = [ "missing" ]; }
    { services.gate.virtualHosts."render.test".tls.useACMEHost = "render.test"; }
    { services.gate.virtualHosts."render.test".patterns = [
        { regex = "^/api"; match = "exact"; returnStatus = 204; }
      ];
    }
    { services.gate.virtualHosts."render.test".locations."/status".regex = "abc"; }
    { services.gate.virtualHosts."render.test".locations."/status".proxyTo = "first"; }
    { services.gate.virtualHosts."render.test".locations."/missing".proxyTo = "unknown"; }
    { services.gate.virtualHosts."render.test".locations."/bad//path".returnStatus = 204; }
    { services.gate.virtualHosts."render.test".routing.tablePrefixes = [ "relative" ]; }
    { services.gate.virtualHosts."render.test".routing.tablePrefixes = [ "/a/" ]; }
    { services.gate.virtualHosts."render.test".routing.tablePrefixes = [ "/a/../b" ]; }
    { services.gate.virtualHosts."render.test".routing.tablePrefixes = [ "/a%2Fb" ]; }
    { services.gate.virtualHosts."render.test".routing.tablePrefixes = [ "/a b" ]; }
    { services.gate.virtualHosts."render.test".locations."/proxy".dropRequestHeaders = [ "Host" ]; }
    { services.gate.upstreams.first.endpoints = [ { address = "localhost"; } ]; }
    { services.gate.upstreams.first.tls.serverName = "upstream.test"; }
    { services.gate.oidc.providers.external.session.maxAge = "7"; }
    { services.gate.oidc.providers.external.session.idleTimeout = "0s"; }
    { services.gate.oidc.providers.external.session.refresh.beforeExpiry = "-1m"; }
    { services.gate.oidc.providers.external.scopes = [ "profile" ]; }
    { services.gate.signedLinks.invalid.secretFile = "/nix/store/example/signing-key"; }
    { services.gate.accessPolicies.native.oidc.allow = "staff"; }
    { services.gate.accessPolicies.native.forwardAuth.checkUrl = "http://127.0.0.1/check"; }
    { services.gate.accessPolicies.empty = { }; }
    { services.gate.accessPolicies.absent.oidc.provider = "missing"; }
    { services.gate.accessPolicies.public.oidc.provider = "external"; }
    { services.gate.accessPolicies.native.oidc.allow.all = [ { any = [ "" ]; } ]; }
    { services.gate.virtualHosts."render.test".locations."/proxy".access = "other"; }
    { services.gate.virtualHosts."render.test".locations."/empty".redirect.target = ""; }
    { services.gate.virtualHosts."render.test".locations."/rewrite" = { proxyTo = "first"; rewritePath = "/other?foo=bar"; }; }
    { services.gate.virtualHosts."render.test".locations."/rewrite" = { proxyTo = "first"; rewritePath = "/other#notes"; }; }
    { services.gate.virtualHosts."render.test".locations."/rewrite" = { proxyTo = "first"; rewritePath = "https://docs.test/"; }; }
    { services.gate.virtualHosts."render.test".locations."/go".redirect.target = "/other?foo=bar"; }
    { services.gate.virtualHosts."render.test".locations."/go".redirect.target = "https://docs.test/#notes"; }
    { services.gate.virtualHosts."render.test".locations."/go".redirect.target = "//docs.test/"; }
    {
      services.gate.virtualHosts."render.test".patterns = [
        { regex = "^/go/(.*)$"; redirect.target = "https://$1/"; }
      ];
    }
    {
      services.gate.virtualHosts."render.test".locations."/empty".file = {
        root = "";
        relative = "a";
      };
    }
    { services.gate.accessPolicies.empty.forwardAuth.checkUrl = ""; }
    # Request transformation & upstream credential rejections (Issue #42).
    { services.gate.upstreams.first.credentials.bad.file = "/nix/store/example/secret"; }
    { services.gate.virtualHosts."render.test".locations."/status".rewrite.headers.set."X-A" = "1"; }
    { services.gate.virtualHosts."render.test".locations."/file".rewrite.query.set.v = "1"; }
    { services.gate.virtualHosts."render.test".locations."/proxy".rewrite.stripPrefix = true; }
    { services.gate.virtualHosts."render.test".locations."/proxy".rewrite.path = "/other"; }
    {
      services.gate.virtualHosts."render.test".locations."/c1" = {
        proxyTo = "first";
        rewritePath = "/a";
        rewrite.path = "/b";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/c2" = {
        proxyTo = "first";
        dropRequestHeaders = [ "X-A" ];
        rewrite.headers.remove = [ "X-B" ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/c2b" = {
        proxyTo = "first";
        requestHeaders."X-A" = "";
        rewrite.headers.remove = [ "X-B" ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/c3" = {
        proxyTo = "first";
        requestHeaders."X-A" = "1";
        rewrite.headers.set."X-B" = "2";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/c4" = {
        proxyTo = "first";
        upstreamOrigin = "https://a.test";
        rewrite.origin = "https://b.test";
      };
    }
    # Audit Case A & Case B: mixed legacy + rewrite.headers (same or distinct names).
    {
      services.gate.virtualHosts."render.test".locations."/mix-a" = {
        proxyTo = "first";
        dropRequestHeaders = [ "X-Test" ];
        rewrite.headers.set."x-test" = "a";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/mix-b" = {
        proxyTo = "first";
        requestHeaders."X-Test" = "a";
        rewrite.headers.remove = [ "x-test" ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/mix-c" = {
        proxyTo = "first";
        stripPrefix = true;
        rewrite.query.set.v = "1";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/c5" = {
        proxyTo = "first";
        rewrite = { stripPrefix = true; path = "/other"; };
      };
    }
    {
      services.gate.virtualHosts."render.test".patterns = lib.mkForce [
        { regex = "^/p"; proxyTo = "first"; rewrite.stripPrefix = true; }
      ];
    }
    {
      services.gate.virtualHosts."render.test".locations."/q1" = {
        proxyTo = "first";
        rewrite.query = { pass = [ "a" ]; remove = [ "b" ]; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/q2" = {
        proxyTo = "first";
        rewrite.query = { pass = [ "a" ]; set.a = "1"; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/q3" = {
        proxyTo = "first";
        rewrite.query = { remove = [ "a" ]; set.a = "1"; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/q4" = {
        proxyTo = "first";
        rewrite.query.pass = [ "bad name" ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/q5" = {
        proxyTo = "first";
        rewrite.query.pass = [ (lib.concatStrings (lib.replicate 257 "a")) ];
      };
    }
    {
      services.gate.upstreams.first.credentials.k.file = "/run/example/k";
      services.gate.virtualHosts."render.test".locations."/q6" = {
        proxyTo = "first";
        access = "public";
        rewrite.query = { pass = [ ]; set.k.credential = "k"; };
      };
    }
    {
      services.gate.upstreams.first.credentials.k.file = "/run/example/k";
      services.gate.virtualHosts."render.test".locations."/q7" = {
        proxyTo = "first";
        rewrite.query.set.k.credential = "k";
      };
    }
    {
      services.gate.upstreams.first.credentials.k.file = "/run/example/k";
      services.gate.virtualHosts."render.test".locations."/h1" = {
        proxyTo = "first";
        access = "public";
        rewrite.headers.set."X-Api-Key" = { credential = "k"; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h2" = {
        proxyTo = "first";
        rewrite.headers.set."X-Api-Key" = { credential = "missing"; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h3" = {
        proxyTo = "first";
        rewrite.headers.set.Authorization = "Bearer hardcoded";
      };
    }
    {
      services.gate.upstreams.first.credentials.k.file = "/run/example/k";
      services.gate.virtualHosts."render.test".locations."/h4" = {
        proxyTo = "first";
        passAuthorization = true;
        rewrite.headers.set.Authorization = { credential = "k"; prefix = "Bearer "; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h5" = {
        proxyTo = "first";
        rewrite.headers.set.Cookie = "a=1";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h6" = {
        proxyTo = "first";
        rewrite.headers.remove = [ "Host" ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h7" = {
        proxyTo = "first";
        rewrite.headers.remove = [ "X-Gate-Secret" ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h8" = {
        proxyTo = "first";
        rewrite.headers.set."X-Forwarded-For" = "1.2.3.4";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h9" = {
        proxyTo = "first";
        rewrite.headers.set."X-Empty" = "";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h10" = {
        proxyTo = "first";
        rewrite.headers.remove = [ "X-Foo" "x-foo" ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h11" = {
        proxyTo = "first";
        rewrite.headers.set = { "X-Foo" = "1"; "x-foo" = "2"; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h12" = {
        proxyTo = "first";
        rewrite.headers = { remove = [ "X-Foo" ]; set."x-foo" = "1"; };
      };
    }
    {
      services.gate.upstreams.first.credentials.k.file = "/run/example/k";
      services.gate.virtualHosts."render.test".locations."/h13" = {
        proxyTo = "first";
        rewrite.headers.set.Authorization = { credential = "k"; prefix = " Bearer "; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h14" = {
        proxyTo = "first";
        rewrite.headers.set."X-Space" = " leading";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h15" = {
        proxyTo = "first";
        rewrite.headers.set."X-Space" = "trailing ";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/h16" = {
        proxyTo = "first";
        rewrite.origin = " https://upstream.internal";
      };
    }
    # Typed request variable rejections.
    {
      services.gate.virtualHosts."render.test".locations."/v1" = {
        proxyTo = "first";
        access = "public";
        rewrite.query.set.v.variable = "unknown.name";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/v2" = {
        proxyTo = "first";
        access = "public";
        rewrite.query.set.v = { variable = "client.ip"; credential = "x"; };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/v3" = {
        proxyTo = "first";
        access = "public";
        rewrite.query.set.v = [ "a" [ "nested" ] ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/v4" = {
        proxyTo = "first";
        access = "public";
        rewrite.query.set.v = [ { credential = "x"; } ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/v5" = {
        proxyTo = "first";
        access = "public";
        rewrite.query.set.v = [ ];
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/v6" = {
        proxyTo = "first";
        access = "public";
        rewrite.query.set.v = { };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/v7" = {
        proxyTo = "first";
        access = "public";
        rewrite.query.set.v = { variable = "client.ip"; prefix = "Bearer "; };
      };
    }
    {
      services.gate.upstreams.first.credentials.k.file = "/run/example/k";
      services.gate.virtualHosts."render.test".locations."/v9" = {
        proxyTo = "first";
        rewrite.query = {
          pass = [ ];
          set.k = { credential = "k"; prefix = "Bearer "; };
        };
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/v10" = {
        proxyTo = "first";
        access = "public";
        rewrite.headers.set.Authorization.variable = "client.ip";
      };
    }
    {
      services.gate.virtualHosts."render.test".locations."/v11" = {
        proxyTo = "first";
        access = "public";
        rewrite.headers.set."X-Bad" = [ "bad\n" { variable = "client.ip"; } ];
      };
    }
  ]
  ++ map (name: { services.gate.transports.${name} = binding; }) [ "ip" "yggdrasil" "nebula" "tailscale" ]
  ++ map (name: lib.recursiveUpdate ygg { services.yggdrasil.settings.IfName = name; }) [ null "" "none" "auto" ];
  metricsSite = {
    services.gate = {
      defaults.metrics.granularity.requests = "listener";
      virtualHosts."render.test".locations = {
        "/metrics".metrics = { };
        "/full".metrics.inheritDefaults = false;
        "/limited".metrics.virtualHosts = [ "render.test" ];
      };
    };
  };
  views = (evaluate metricsSite).config.services.gate.virtualHosts."render.test".locations;
  managed = {
    services.gate.virtualHosts."render.test".tls = {
      files = lib.mkForce null;
      enableACME = true;
    };
  };
  acmeSite = lib.recursiveUpdate managed {
    security.acme = {
      defaults.dnsProvider = "exec";
      defaults.reloadServices = [ "existing.service" ];
      certs."render.test" = {
        group = "private-tls";
        extraDomainNames = [ "extra.test" ];
      };
      certs."unrelated.test" = { };
      certs."shared.test".reloadServices = [ "other.service" "gate.service" ];
    };
    services.gate.virtualHosts."client.test" = {
      publicOrigin = "https://client.test:8443";
      listeners = [ "edge" ];
      access = "public";
      tls.useACMEHost = "shared.test";
      locations."/".returnStatus = 204;
    };
  };
  acmeCfg = (evaluate acmeSite).config;
  certs = acmeCfg.security.acme.certs;
  rewriteSite = {
    services.gate = {
      upstreams = {
        "a-b" = {
          endpoints = [ { unix = "/run/example/ab"; } ];
          credentials = {
            c.file = "/run/example/ab-c";
            unused.file = "/run/example/unused";
          };
        };
        "a" = {
          endpoints = [ { unix = "/run/example/a"; } ];
          credentials = {
            "b-c".file = "/run/example/a-bc";
            api.file = "/run/example/a-api";
          };
        };
      };
      virtualHosts."render.test" = {
        locations = {
          "/rw-mode2" = {
            proxyTo = "a";
            rewrite = {
              stripPrefix = true;
              query = {
                pass = [ ];
                set = {
                  key.credential = "api";
                  mode = "v2";
                };
              };
              headers = {
                remove = [ "Cookie" "X-Drop" ];
                set = {
                  Authorization = { credential = "b-c"; prefix = "Bearer "; };
                  "X-Tenant" = "acme";
                };
              };
              origin = "https://upstream.internal";
            };
          };
          "/rw-mode3-pass" = {
            proxyTo = "a-b";
            rewrite = {
              query = {
                pass = [ "q" "page" ];
                set.token.credential = "c";
              };
              headers.set."X-A" = "1";
            };
          };
          "/rw-mode3-remove" = {
            proxyTo = "first";
            access = "public";
            rewrite.query = {
              remove = [ "utm_source" ];
              set.v = "1";
            };
          };
          "/rw-mode3-all" = {
            proxyTo = "first";
            access = "public";
            rewrite = {
              query.set.v = "1";
              headers = {
                remove = [ "X-Old" ];
                set."X-New" = "ok";
              };
            };
          };
          "/rw-vars" = {
            proxyTo = "a";
            rewrite = {
              query = {
                set = {
                  folded = [ "a" "b" ];
                  format = "json";
                  joined = [
                    { variable = "request.scheme"; }
                    "://"
                    { variable = "request.host"; }
                  ];
                  literal = "keep-$CLIENT_IP";
                  mixed = [ "" { variable = "request.path"; } "" ];
                  source.variable = "client.ip";
                };
              };
              headers.set = {
                "X-API-Key".credential = "api";
                "X-Client-IP".variable = "client.ip";
                "X-Folded" = [ "a" "b" ];
                "X-Mixed" = [ "" { variable = "client.ip"; } "" ];
                "X-Original-Host" = { variable = "request.host"; };
                "X-Original-URL" = [
                  { variable = "request.scheme"; }
                  "://"
                  { variable = "request.authority"; }
                  { variable = "request.path"; }
                ];
              };
            };
          };
          "/rw-all-vars" = {
            proxyTo = "first";
            access = "public";
            rewrite.query.set = {
              "client.ip".variable = "client.ip";
              "client.port".variable = "client.port";
              "host.name".variable = "host.name";
              "host.publicOrigin".variable = "host.publicOrigin";
              "listener.name".variable = "listener.name";
              "peer.ip".variable = "peer.ip";
              "peer.port".variable = "peer.port";
              "request.authority".variable = "request.authority";
              "request.host".variable = "request.host";
              "request.method".variable = "request.method";
              "request.path".variable = "request.path";
              "request.port".variable = "request.port";
              "request.scheme".variable = "request.scheme";
              "request.version".variable = "request.version";
            };
          };
        };
        patterns = [
          {
            regex = ''^/v1/([a-z]+)$'';
            proxyTo = "first";
            rewrite.path = "/v2/$1";
          }
        ];
      };
    };
  };
  rewriteMerged = import (pkgs.path + "/nixos/lib/eval-config.nix") {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      module
      {
        services.gate = {
          enable = true;
          listeners.edge = { protocol = "https"; port = 8443; addresses = [ "127.0.0.1" ]; };
          virtualHosts."render.test" = host;
          upstreams."pool \"A\"".endpoints = [ { unix = "/run/example/socket"; } ];
          upstreams.first.endpoints = [ { unix = "/run/example/other"; } ];
          oidc.providers.external = {
            issuer = "https://issuer.test";
            clientId = "gate";
            clientSecretFile = "/run/example/client-secret";
            sharedCallback = { host = "render.test"; path = "/login"; };
          };
          accessPolicies.native.oidc.provider = "external";
          accessPolicies.other.forwardAuth.checkUrl = "http://127.0.0.1:8080/check";
        };
      }
      rewriteSite
      {
        # Second NixOS module contributes an additional header to the same route.
        services.gate.virtualHosts."render.test".locations."/rw-mode3-pass".rewrite.headers.set."X-B" = "2";
      }
    ];
  };
  rewriteCfg = rewriteMerged.config;
  rewriteSource = rewriteCfg.system.build.gateSource;
  indexOf =
    xs: x:
    let
      index = lib.lists.findFirstIndex (y: y == x) null xs;
    in
    if index == null then throw "render fixture missing ${x}" else index;
  rewriteFixture = {
    hostIndex = indexOf (builtins.attrNames rewriteCfg.services.gate.virtualHosts) "render.test";
    routeIndex = indexOf (builtins.attrNames rewriteCfg.services.gate.virtualHosts."render.test".locations) "/rw-vars";
    poolIndex = indexOf (builtins.attrNames rewriteCfg.services.gate.upstreams) "a";
    credentialIndex = indexOf (builtins.attrNames rewriteCfg.services.gate.upstreams."a".credentials) "api";
  };
  mkConflictEval = m1: m2: import (pkgs.path + "/nixos/lib/eval-config.nix") {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      module
      {
        services.gate = {
          enable = true;
          listeners.edge = { protocol = "https"; port = 8443; addresses = [ "127.0.0.1" ]; };
          virtualHosts."render.test" = host;
          upstreams."pool \"A\"".endpoints = [ { unix = "/run/example/socket"; } ];
          upstreams.first.endpoints = [ { unix = "/run/example/other"; } ];
          oidc.providers.external = {
            issuer = "https://issuer.test";
            clientId = "gate";
            clientSecretFile = "/run/example/client-secret";
            sharedCallback = { host = "render.test"; path = "/login"; };
          };
          accessPolicies.native.oidc.provider = "external";
          accessPolicies.other.forwardAuth.checkUrl = "http://127.0.0.1:8080/check";
        };
      }
      m1
      m2
    ];
  };
  rewriteConflictMerged = mkConflictEval
    { services.gate.virtualHosts."render.test".locations."/merge-bad" = { proxyTo = "first"; stripPrefix = true; }; }
    { services.gate.virtualHosts."render.test".locations."/merge-bad".rewrite.stripPrefix = true; };
  rewriteMixAMerged = mkConflictEval
    { services.gate.virtualHosts."render.test".locations."/merge-mix-a" = { proxyTo = "first"; dropRequestHeaders = [ "X-Test" ]; }; }
    { services.gate.virtualHosts."render.test".locations."/merge-mix-a".rewrite.headers.set."x-test" = "a"; };
  rewriteMixBMerged = mkConflictEval
    { services.gate.virtualHosts."render.test".locations."/merge-mix-b" = { proxyTo = "first"; requestHeaders."X-Test" = "a"; }; }
    { services.gate.virtualHosts."render.test".locations."/merge-mix-b".rewrite.headers.remove = [ "x-test" ]; };
  rewriteListConflict = mkConflictEval
    { services.gate.virtualHosts."render.test".locations."/merge-list" = { proxyTo = "first"; rewrite.query.set.v = [ { variable = "client.ip"; } "a" ]; }; }
    { services.gate.virtualHosts."render.test".locations."/merge-list".rewrite.query.set.v = [ "b" { variable = "request.host"; } ]; };
  rewriteCredentialMerged = mkConflictEval
    {
      services.gate.upstreams.first.credentials.k.file = "/run/example/merge-k";
      services.gate.virtualHosts."render.test".locations."/merge-cred" = {
        proxyTo = "first";
        rewrite.headers.set.Authorization.credential = "k";
      };
    }
    { services.gate.virtualHosts."render.test".locations."/merge-cred".rewrite.headers.set.Authorization.prefix = "Bearer "; };
  fixture = (evaluate { }).config;
  generated = fixture.system.build.gateSource;
  service = fixture.systemd.services.gate.serviceConfig;
  test = pkgs.writeText "render-test.rs" ''
    #[allow(dead_code)]
    #[path = "${../gate-codegen/src/policy/input.rs}"]
    mod policy_input;
    #[allow(dead_code)]
    #[path = "${../src/model.rs}"]
    mod model;
    #[path = "${generated}"]
    mod site;
    #[path = "${customized}"]
    mod customized;
    #[path = "${rewriteSource}"]
    mod rewritten;
    use model::{Action, AuthBackend, RouteMatch};
    fn main() {
        let site = &site::SITE;
        let listener = &site.listeners[0];
        assert_eq!((listener.http1_idle_seconds, listener.http2_idle_seconds), (60, 60));
        let pool = &site.pools[0];
        assert_eq!((pool.connect, pool.idle, pool.keepalive, pool.ws_idle), (5, 60, 60, 3600));
        let edge = &customized::SITE.listeners[0];
        let providers = customized::SITE.providers;
        let request = providers[0].claims_request.as_ref().unwrap();
        assert!(request.always);
        assert_eq!(request.json, r#"{"userinfo":{"org.roles":null}}"#);
        assert!(providers[1].claims_request.is_none());
        assert_eq!(providers[1].claims[0].name, "org.roles");
        assert_ne!(providers[0].schema_hash, providers[1].schema_hash);
        assert!(site.providers[0].claims_request.is_none());
        assert_eq!((edge.http1_idle_seconds, edge.http2_idle_seconds), (30, 300));
        let first = &customized::SITE.pools[0];
        let other = &customized::SITE.pools[1];
        assert_eq!(first.name, "first");
        assert_eq!((first.connect, first.idle, first.keepalive, first.ws_idle), (3, 15, 120, 7200));
        assert_eq!((other.connect, other.idle, other.keepalive, other.ws_idle), (3, 180, 60, 7200));
        let host = &site.hosts[0];
        assert_eq!(host.table_prefixes, ["/ap", "/a/b", "/café"]);
        let routes = host.routes;
        let names = site.listeners[0].names;
        assert_eq!(names.iter().map(|p| p.0).collect::<Vec<_>>(), ["alias.test", "render.test", "z.test"]);
        assert!(names.iter().all(|(_, id)| site.hosts[id.0].name == host.name));
        let (callback, provider) = host.callbacks[0];
        assert_eq!(callback, "/login");
        assert_eq!(site.providers[provider.0].name, "external");
        let policy = site.providers[provider.0].session;
        assert_eq!((policy.max_age, policy.idle, policy.refresh_before), (604800, 86400, Some(120)));
        let Action::File(ref file) = routes[0].action else { panic!("file action") };
        assert!(file.root.ends_with("/identity"));
        assert!(file.bundle.as_ref().unwrap().directory.ends_with("/encoded"));
        for path in ["/direct", "/dynamic"] {
            let route = customized::SITE.hosts[0].routes.iter().find(|r| r.path == path).unwrap();
            let Action::File(ref direct) = route.action else { panic!("file action") };
            assert!(direct.bundle.is_none());
            assert_eq!(direct.relative, "readme");
        }
        assert_eq!(file.relative.as_bytes(), include_bytes!("${pkgs.writeText "value" literal}"));
        assert_eq!(std::fs::read_to_string(std::path::Path::new(file.root).join("example.txt")).unwrap(), "rendered file root");
        assert!(matches!(routes[1].action, Action::Proxy { pool, .. } if site.pools[pool.0].name == r#"pool "A""#));
        assert_eq!(site.networks[routes[1].networks[0].0], "::1/128");
        assert_eq!(site.networks[routes[1].networks[1].0], "127.0.0.0/8");
        assert_eq!(site.policies[routes[1].policy.unwrap().0].name, "native");
        assert!(routes[2].policy.is_none());
        assert_eq!(routes.iter().map(|r| r.path).take(3).collect::<Vec<_>>(), ["/file", "/proxy", "/status"]);
        assert_eq!(host.route(model::RouteId(1)).path, "/proxy");
        assert_eq!(routes[1].matcher, RouteMatch::Prefix);
        assert_eq!(routes[1].origin_policy, model::OriginPolicy::SameOrigin);
        assert!(routes[1].signed.is_none());
        assert!(matches!(
            routes[1].action,
            Action::Proxy {
                rewrite: model::Rewrite {
                    path: model::ProxyPath::Strip(6),
                    query: model::QueryPlan::Preserve,
                    headers: model::HeaderPlan { origin: None, .. },
                },
                ..
            }
        ));
        assert!(matches!(model::ProxyPath::strip("/café"), model::ProxyPath::Strip(10)));
        assert_eq!(site.providers[provider.0].callback.unwrap().path, "/login");
        assert!(matches!(routes[2].action, Action::Return(204)));
        assert_eq!(routes[2].matcher, RouteMatch::Exact);
        assert_eq!(routes[3].matcher, RouteMatch::Regex);
        assert_eq!(routes[3].path, r"^/a/(\d+)$");
        assert!(matches!(routes[3].action, Action::Redirect { origin: "", target: "/one/$1", .. }));
        assert!(matches!(routes[4].action, Action::Redirect { origin: "https://docs.test:8443", target: "{path}", .. }));
        assert!(matches!(site.policies[0].backend, AuthBackend::Oidc { provider } if site.providers[provider.0].name == "external"));
        assert!(matches!(site::POLICY_INPUTS[0].condition, policy_input::Condition::LoginOnly));
        assert!(matches!(site.policies[1].backend, AuthBackend::Forward { .. }));

        // Verify compiled rewrite routes, packed query tables, headers, and pool credentials.
        let rw_site = &rewritten::SITE;
        let rw_routes = rw_site.hosts[0].routes;
        let mode2 = rw_routes.iter().find(|r| r.path == "/rw-mode2").unwrap();
        let Action::Proxy { pool: p2, rewrite: rw2 } = &mode2.action else { panic!("mode2 proxy") };
        assert_eq!(rw_site.pools[p2.0].name, "a");
        assert!(matches!(rw2.path, model::ProxyPath::Strip(9)));
        let model::QueryPlan::Edit { selection: model::Selection::Only(""), set: qset2, assigned_packed: "key&mode" } = rw2.query else {
            panic!("unexpected mode2 query: {:?}", rw2.query);
        };
        assert_eq!(qset2.len(), 2);
        assert_eq!(qset2[0].key, "key");
        assert!(matches!(qset2[0].value, model::Value::Credential(_)));
        assert_eq!(qset2[1].key, "mode");
        assert!(matches!(qset2[1].value, model::Value::Literal("v2")));
        assert_eq!(rw2.headers.remove, ["Cookie", "X-Drop"]);
        assert_eq!(rw2.headers.origin, Some("https://upstream.internal"));
        assert_eq!(rw2.headers.set.len(), 2);
        assert_eq!(rw2.headers.set[0].name, "Authorization");
        assert!(matches!(rw2.headers.set[0].value, model::HeaderValueSpec::Credential { prefix: "Bearer ", .. }));
        assert_eq!(rw2.headers.set[1].name, "X-Tenant");
        assert!(matches!(rw2.headers.set[1].value, model::HeaderValueSpec::Literal("acme")));

        let mode3_pass = rw_routes.iter().find(|r| r.path == "/rw-mode3-pass").unwrap();
        let Action::Proxy { rewrite: rw3p, .. } = &mode3_pass.action else { panic!("mode3 pass") };
        assert!(matches!(rw3p.query, model::QueryPlan::Edit { selection: model::Selection::Only("page&q"), assigned_packed: "token", .. }));
        // Merged across two NixOS modules: both X-A and X-B present.
        assert_eq!(rw3p.headers.set.iter().map(|h| h.name).collect::<Vec<_>>(), ["X-A", "X-B"]);

        let mode3_rem = rw_routes.iter().find(|r| r.path == "/rw-mode3-remove").unwrap();
        let Action::Proxy { rewrite: rw3r, .. } = &mode3_rem.action else { panic!("mode3 rem") };
        assert!(matches!(rw3r.query, model::QueryPlan::Edit { selection: model::Selection::Except("utm_source"), assigned_packed: "v", .. }));

        let mode3_all = rw_routes.iter().find(|r| r.path == "/rw-mode3-all").unwrap();
        let Action::Proxy { rewrite: rw3a, .. } = &mode3_all.action else { panic!("mode3 all") };
        assert!(matches!(rw3a.query, model::QueryPlan::Edit { selection: model::Selection::All, assigned_packed: "v", .. }));
        assert_eq!(rw3a.headers.remove, ["X-Old"]);
        assert_eq!(rw3a.headers.set.len(), 1);
        assert_eq!(rw3a.headers.set[0].name, "X-New");
        assert!(matches!(rw3a.headers.set[0].value, model::HeaderValueSpec::Literal("ok")));

        let vars = rw_routes.iter().find(|r| r.path == "/rw-vars").unwrap();
        let Action::Proxy { rewrite: rwv, .. } = &vars.action else { panic!("vars proxy") };
        let model::QueryPlan::Edit { selection: model::Selection::All, set: vq, assigned_packed: "folded&format&joined&literal&mixed&source" } = rwv.query else {
            panic!("unexpected vars query: {:?}", rwv.query);
        };
        assert_eq!(vq.len(), 6);
        assert!(matches!(vq[0].value, model::Value::Literal("ab")));
        assert!(matches!(vq[1].value, model::Value::Literal("json")));
        assert!(matches!(vq[2].value, model::Value::Template([
            model::Segment::Variable(model::Variable::RequestScheme),
            model::Segment::Literal("://"),
            model::Segment::Variable(model::Variable::RequestHost),
        ])));
        assert!(matches!(vq[3].value, model::Value::Literal("keep-$CLIENT_IP")));
        assert!(matches!(vq[4].value, model::Value::Template([
            model::Segment::Variable(model::Variable::RequestPath),
        ])));
        assert!(matches!(vq[5].value, model::Value::Template([
            model::Segment::Variable(model::Variable::ClientIp),
        ])));
        assert!(rwv.headers.remove.is_empty());
        assert!(rwv.headers.origin.is_none());
        assert_eq!(rwv.headers.set.len(), 6);
        assert_eq!(rwv.headers.set[0].name, "X-API-Key");
        let model::HeaderValueSpec::Credential { id: api_id, prefix: "" } = rwv.headers.set[0].value else {
            panic!("credential header");
        };
        assert_eq!(rw_site.pools[0].credentials[api_id.0].name, "api");
        assert_eq!(rwv.headers.set[1].name, "X-Client-IP");
        assert!(matches!(rwv.headers.set[1].value, model::HeaderValueSpec::Template([
            model::Segment::Variable(model::Variable::ClientIp),
        ])));
        assert_eq!(rwv.headers.set[2].name, "X-Folded");
        assert!(matches!(rwv.headers.set[2].value, model::HeaderValueSpec::Literal("ab")));
        assert_eq!(rwv.headers.set[3].name, "X-Mixed");
        assert!(matches!(rwv.headers.set[3].value, model::HeaderValueSpec::Template([
            model::Segment::Variable(model::Variable::ClientIp),
        ])));
        assert_eq!(rwv.headers.set[4].name, "X-Original-Host");
        assert!(matches!(rwv.headers.set[4].value, model::HeaderValueSpec::Template([
            model::Segment::Variable(model::Variable::RequestHost),
        ])));
        assert_eq!(rwv.headers.set[5].name, "X-Original-URL");
        assert!(matches!(rwv.headers.set[5].value, model::HeaderValueSpec::Template([
            model::Segment::Variable(model::Variable::RequestScheme),
            model::Segment::Literal("://"),
            model::Segment::Variable(model::Variable::RequestAuthority),
            model::Segment::Variable(model::Variable::RequestPath),
        ])));

        let all_vars = rw_routes.iter().find(|r| r.path == "/rw-all-vars").unwrap();
        let Action::Proxy { rewrite: rw_all, .. } = &all_vars.action else { panic!("all vars proxy") };
        let model::QueryPlan::Edit {
            selection: model::Selection::All,
            set: all_set,
            assigned_packed: "client.ip&client.port&host.name&host.publicOrigin&listener.name&peer.ip&peer.port&request.authority&request.host&request.method&request.path&request.port&request.scheme&request.version",
        } = rw_all.query else {
            panic!("unexpected all vars query: {:?}", rw_all.query);
        };
        assert_eq!(all_set.len(), 14);
        for (key, variable) in [
            ("client.ip", model::Variable::ClientIp),
            ("client.port", model::Variable::ClientPort),
            ("host.name", model::Variable::HostName),
            ("host.publicOrigin", model::Variable::HostPublicOrigin),
            ("listener.name", model::Variable::ListenerName),
            ("peer.ip", model::Variable::PeerIp),
            ("peer.port", model::Variable::PeerPort),
            ("request.authority", model::Variable::RequestAuthority),
            ("request.host", model::Variable::RequestHost),
            ("request.method", model::Variable::RequestMethod),
            ("request.path", model::Variable::RequestPath),
            ("request.port", model::Variable::RequestPort),
            ("request.scheme", model::Variable::RequestScheme),
            ("request.version", model::Variable::RequestVersion),
        ] {
            let assign = all_set.iter().find(|a| a.key == key).unwrap();
            assert!(matches!(assign.value, model::Value::Template([model::Segment::Variable(v)]) if *v == variable), "{key}");
        }

        let pat_rw = rw_routes.iter().find(|r| r.path == r"^/v1/([a-z]+)$").unwrap();
        assert!(matches!(pat_rw.action, Action::Proxy { rewrite: model::Rewrite { path: model::ProxyPath::Rewrite("/v2/$1"), .. }, .. }));
    }
  '';
in
assert valid (lib.recursiveUpdate managed {
  services.gate = {
    listeners.web = { addresses = [ "0.0.0.0" ]; port = 80; protocol = "http"; };
    virtualHosts."render.test" = { listeners = [ "web" ]; forceSSL = true; };
  };
});
assert valid metricsSite;
assert !valid {
  services.gate.defaults.metrics.include = [ "activity" ];
  services.gate.virtualHosts."render.test".locations."/filtered".metrics.virtualHosts = [ "render.test" ];
};
# Socket activation changes only systemd wiring. It must preserve the generated pools.
assert activated.system.build.gateSource.drvPath == plain.system.build.gateSource.drvPath;
assert activated.systemd.services.gate.wants == [ "reports.socket" ];
assert activated.systemd.services.gate.after == [ "network.target" "reports.socket" ];
assert activated.systemd.services.gate.serviceConfig.SupplementaryGroups == [ "report-clients" ];
assert valid (socketWith {
  socketConfig.ListenStream = [ "/run/old.sock" "" ];
  listenStreams = [ socketPath ];
});
assert valid (socketWith {
  socketConfig = { ListenStream = socketPath; SocketUser = "gate"; SocketMode = "0600"; };
});
assert valid (socketSite // { users.groups.report-clients.members = [ "gate" ]; });
assert rejectsSocket { services.gate.upstreams.reports.endpoints = [ reports ]; } "enabled systemd.sockets";
assert rejectsSocket (socketWith { enable = false; listenStreams = [ socketPath ]; }) "enabled systemd.sockets";
assert rejectsSocket (socketWith { }) "exactly one ListenStream";
assert rejectsSocket (socketWith {
  listenStreams = [ socketPath ];
  socketConfig.ListenStream = "/run/other.sock";
}) "exactly one ListenStream";
assert builtins.all (path: rejectsSocket (socketWith { listenStreams = [ path ]; }) "literal absolute") [
  "127.0.0.1:8080" "@reports" "relative.sock" "/run/%i.sock" "/run/a\\x20b.sock"
  ("/" + lib.concatStrings (lib.replicate 107 "x"))
];
assert rejectsSocket socketSite "write access";
assert rejectsSocket (socketWith {
  socketConfig = { ListenStream = socketPath; SocketMode = "0466"; SocketUser = "gate"; };
}) "write access";
assert rejectsSocket (socketWith {
  socketConfig = { ListenStream = socketPath; SocketMode = "0888"; };
}) "octal SocketMode";
assert builtins.all (extra: rejectsSocket {
  services.gate.upstreams.reports.endpoints = [ (reports // extra) ];
} "excludes") [ { unix = socketPath; } { address = "localhost"; } { port = 8001; } ];
assert rejectsSocket {
  services.gate.upstreams.reports = { endpoints = [ reports ]; protocol = "https"; tls.serverName = "example.org"; };
} "plain HTTP";
assert views."/metrics".match == "exact";
assert views."/metrics".metrics.granularity.requests == "listener";
assert views."/full".metrics.granularity.requests == "route";
assert !valid { services.gate.virtualHosts."render.test".locations."/bad".metrics.virtualHosts = [ "typo.test" ]; };
assert !valid { services.gate.virtualHosts."render.test".locations."/bad" = { match = "prefix"; metrics = {}; }; };
assert !valid { services.gate.virtualHosts."render.test".locations."/bad".metrics = { virtualHosts = [ "render.test" ]; include = [ "devices" ]; }; };
assert !valid {
  services.gate.listeners.edge.addresses = [ "::" ];
  services.gate.virtualHosts."render.test".locations."/bad" = { access = "public"; metrics = {}; };
};
assert valid acmeSite;
assert certs."render.test".reloadServices == [ "existing.service" "gate.service" ];
assert lib.sort builtins.lessThan certs."render.test".extraDomainNames == [ "alias.test" "extra.test" "z.test" ];
assert certs."shared.test".reloadServices == [ "other.service" "gate.service" ];
assert certs."unrelated.test".reloadServices == [ "existing.service" ];
assert builtins.elem "private-tls" acmeCfg.systemd.services.gate.serviceConfig.SupplementaryGroups;
assert rejectsAt "virtualHosts.render.test.tls.enableACME" managed "dnsProvider";
assert rejectsAt "virtualHosts.render.test.tls" {
  services.gate.virtualHosts."render.test".tls.enableACME = true;
} "one source";
assert rejectsAt "virtualHosts.render.test.tls.useACMEHost" {
  services.gate.virtualHosts."render.test".tls = {
    files = lib.mkForce null;
    useACMEHost = "typo.test";
  };
} "unknown certificate";
assert (evaluate {
  services.gate = {
    defaults.listener.http2IdleTimeout = "60s";
    listeners.edge.http1IdleTimeout = "60s";
    upstreams.first.ioTimeout = "60s";
    oidc.providers.external.session.maxAge = "168h";
  };
}).config.system.build.gateSource == generated;
assert rejectsAt "accessPolicies.native.provider" {
  services.gate.accessPolicies.native.provider = "external";
} "oidc.provider";
assert rejectsAt "accessPolicies.native.requireAnyGroup" {
  services.gate.accessPolicies.native.requireAnyGroup = [ ];
} "oidc.allow.any";
assert rejectsAt "accessPolicies.native.oidc.allow" {
  services.gate.accessPolicies.native.oidc.allow = "staff";
} "groupsClaim";
assert rejectsAt "accessPolicies.native.oidc.allow.all[1].claim" {
  services.gate.accessPolicies.native.oidc.allow.all = [
    { claim.sub = "owner"; } { claim.unlisted = "x"; }
  ];
} "undeclared claim unlisted";
assert rejectsAt "oidc.providers.external.claims.roles.requiresScopes" {
  services.gate.oidc.providers.external.claims.roles = {
    source = "userInfo"; type = "stringList"; requiresScopes = [ "roles" ];
  };
} "missing from scopes: roles";
assert rejectsAt "oidc.providers.external.claims.sub" {
  services.gate.oidc.providers.external.claims.sub = { source = "userInfo"; type = "string"; };
} "reserved sub";
assert rejectsAt "oidc.providers.external.groupsClaim" {
  services.gate.oidc.providers.external = {
    groupsClaim = "roles";
    claims.roles = { source = "userInfo"; type = "stringList"; };
  };
} "conflicts";
assert rejectsAt "oidc.providers.external.scopes" {
  services.gate.oidc.providers.external.scopes = [ "openid" "two scopes" ];
} "scope tokens";
assert valid {
  services.gate = {
    oidc.providers.external.groupsClaim = "groups";
    accessPolicies.native.oidc.allow.all = [ "staff" { any = [ "ops" "admins" ]; } ];
  };
};
assert rejects { services.gate.listeners.edge.http2IdleTimeoutSeconds = 5; } "http2IdleTimeout =";
assert rejectsAt "upstreams.first" { services.gate.upstreams.first.idleTimeoutSeconds = null; } "ioTimeout =";
assert builtins.all (pair: rejectsAt "upstreams.first" {
  services.gate.upstreams.first.${pair.old} = 15;
} "${pair.new} =") [
  { old = "connectTimeoutSeconds"; new = "connectTimeout"; }
  { old = "idleTimeoutSeconds"; new = "ioTimeout"; }
  { old = "keepaliveTimeoutSeconds"; new = "keepaliveTimeout"; }
  { old = "websocketIdleTimeoutSeconds"; new = "websocketIoTimeout"; }
];
assert rejectsAt ''virtualHosts."render.test".locations."/proxy"'' {
  services.gate.virtualHosts."render.test".locations."/proxy".rewritePath = "/other";
} "remove stripPrefix";
assert rejectsAt ''virtualHosts."render.test".locations."/status"'' {
  services.gate.virtualHosts."render.test".locations."/status".stripPrefix = true;
} "require proxyTo";
assert rejectsAt ''virtualHosts."render.test".locations."/rewrite"'' {
  services.gate.virtualHosts."render.test".locations."/rewrite" = { proxyTo = "first"; rewritePath = ""; };
} "rewritePath";
assert rejectsAt ''virtualHosts."render.test".patterns[0]'' {
  services.gate.virtualHosts."render.test".patterns = lib.mkForce [
    { regex = "^/prefix"; proxyTo = "first"; stripPrefix = true; }
  ];
} "stripPrefix";
assert rejectsAt ''virtualHosts."render.test".patterns[0]'' {
  services.gate.virtualHosts."render.test".patterns = lib.mkForce [
    { regex = "^/redirect"; redirect.target = "/"; rewritePath = "/other"; }
  ];
} "require proxyTo";
# Certificate acquisition and transport can each be used on their own.
assert valid (lib.recursiveUpdate certOnly { services.tailscale.enable = true; });
assert valid (change {
  services.gate.virtualHosts.${node}.tls = { tailscale = false; files = host.tls.files; };
});
assert valid tailnet;
assert (evaluate namedTail).config.system.build.gateSource == tailConfig.system.build.gateSource;
assert (evaluate namedYgg).config.system.build.gateSource == (evaluate ygg).config.system.build.gateSource;
assert namedConfig.system.build.gateSource == directConfig.system.build.gateSource;
assert namedConfig.networking.firewall.interfaces.office0.allowedTCPPorts == [ 8443 ];
assert namedConfig.networking.firewall.interfaces.office0.allowedUDPPorts == [ 8443 ];
assert directConfig.networking.firewall.interfaces.office0.allowedUDPPorts == [ 8443 ];
assert !(builtins.elem 8443 namedConfig.networking.firewall.allowedTCPPorts);
assert !(builtins.elem 8443 namedConfig.networking.firewall.allowedUDPPorts);
assert rejects (scoped "tailscale") "services.tailscale.enable";
assert rejects (scoped "yggdrasil") "services.yggdrasil.enable";
assert rejects (lib.recursiveUpdate (scoped "yggdrasil") {
  services.yggdrasil.enable = true;
}) "services.yggdrasil.settings.IfName";
assert rejects (scoped "nebula") "named services.gate.transports";
assert rejectsResearch (lib.recursiveUpdate nebula {
  services.gate.transports.research.network = null;
}) "services.nebula.networks.research.enable";
assert (evaluate (lib.recursiveUpdate networks {
  services.gate.transports.office.network = "office";
})).config.system.build.gateSource == networksConfig.system.build.gateSource;
assert rejectsResearch (withNet { settings.tun.disabled = true; }) "services.nebula.networks.lab.settings.tun.disabled";
assert rejectsResearch (withNet { tun.device = ""; }) "services.nebula.networks.lab.tun.device";
assert networkRules."nebula.lab".allowedTCPPorts == [ 8443 9443 ];
assert networkRules."nebula.lab".allowedUDPPorts == [ 8443 ];
assert networkRules."nebula.office".allowedTCPPorts == [ 8443 ];
assert networkRules."nebula.office".allowedUDPPorts == [ ];
assert rejectsAt "listeners" (lib.recursiveUpdate networks {
  services.gate.listeners.reports.port = 8443;
}) "overlap";
assert tailConfig.services.tailscale.permitCertUid == "gate";
assert tailConfig.networking.firewall.interfaces.ts-alt.allowedTCPPorts == [ 8443 ];
assert tailConfig.networking.firewall.interfaces.ts-alt.allowedUDPPorts == [ 8443 ];
assert !(builtins.elem 8443 tailConfig.networking.firewall.allowedTCPPorts);
assert !(builtins.elem 8443 tailConfig.networking.firewall.allowedUDPPorts);
assert tailConfig.systemd.timers ? "gate-tailscale-certs@${node}";
assert tailConfig.systemd.services."gate-tailscale-certs@${node}".serviceConfig.User == "gate";
assert !(fixture.systemd.services ? "gate-tailscale-certs@${node}");
assert fixture.services.tailscale.permitCertUid == null;
# The fixture only listens on 8443. It needs no privileged port capability.
assert service.User == "gate" && service.Group == "gate";
assert service.NoNewPrivileges && service.PrivateTmp && service.ProtectHome;
assert service.ProtectSystem == "strict" && service.UMask == "0077";
assert service.CapabilityBoundingSet == [ ] && service.AmbientCapabilities == [ ];
assert service.LoadCredential == [ "oidc-external:/run/example/client-secret" ];
# Collision-free indexed LoadCredential names for referenced credentials only (unused omitted).
assert (
  let
    creds = rewriteCfg.systemd.services.gate.serviceConfig.LoadCredential;
    poolNames = builtins.attrNames rewriteCfg.services.gate.upstreams;
    idxOf = xs: x: lib.lists.findFirstIndex (y: y == x) null xs;
    aIdx = idxOf poolNames "a";
    abIdx = idxOf poolNames "a-b";
    aCreds = builtins.attrNames rewriteCfg.services.gate.upstreams."a".credentials;
    abCreds = builtins.attrNames rewriteCfg.services.gate.upstreams."a-b".credentials;
  in
  creds == [
    "oidc-external:/run/example/client-secret"
    "upcred-${toString aIdx}-${toString (idxOf aCreds "api")}:/run/example/a-api"
    "upcred-${toString aIdx}-${toString (idxOf aCreds "b-c")}:/run/example/a-bc"
    "upcred-${toString abIdx}-${toString (idxOf abCreds "c")}:/run/example/ab-c"
  ]
);
# Multi-module merge conflicts between legacy options and rewrite.* fail validation in both directions.
assert !(builtins.tryEval rewriteConflictMerged.config.system.build.gateSource.drvPath).success;
assert !(builtins.tryEval rewriteMixAMerged.config.system.build.gateSource.drvPath).success;
assert !(builtins.tryEval rewriteMixBMerged.config.system.build.gateSource.drvPath).success;
assert !(builtins.tryEval rewriteListConflict.config.system.build.gateSource.drvPath).success;
assert (
  let
    h = rewriteCredentialMerged.config.services.gate.virtualHosts."render.test".locations."/merge-cred".rewrite.headers.set.Authorization;
  in h.credential == "k" && h.prefix == "Bearer "
);
assert (builtins.tryEval rewriteCredentialMerged.config.system.build.gateSource.drvPath).success;
assert lib.assertMsg (
  undocumented == [ ]
) "Missing Gate option descriptions for ${lib.concatStringsSep ", " undocumented}";
assert builtins.all (
  extra:
  lib.assertMsg (!(valid extra))
    "Gate accepted an invalid declaration: ${builtins.toJSON extra}"
) invalid;
assert !(builtins.tryEval (rust.string "line\nbreak")).success;
assert builtins.getContext (rust.string (toString asset)) == builtins.getContext (toString asset);
let
  result = pkgs.runCommandCC "gate-render" { nativeBuildInputs = [ pkgs.rustc ]; } ''
    grep -F 'refresh_before: None' ${(evaluate {
      services.gate.oidc.providers.external.session.refresh.enable = false;
    }).config.system.build.gateSource}
    grep -F 'access_log: true' ${fixture.system.build.gateSource}
    grep -F 'access_log: false' ${(evaluate { services.gate.accessLog = false; }).config.system.build.gateSource}
    grep -F '"ts-alt"' ${tailConfig.system.build.gateSource}
    grep -F 'required_for_readiness: false' ${namedConfig.system.build.gateSource}
    grep -F 'required_for_readiness: true' ${(evaluate (lib.recursiveUpdate office {
      services.gate.transports.office.requiredForReadiness = true;
    })).config.system.build.gateSource}
    grep -F '"nebula.lab"' ${(evaluate nebula).config.system.build.gateSource}
    grep -F '"0.0.0.0:8443"' ${(evaluate nebula).config.system.build.gateSource}
    grep -F '"nebula.office"' ${networksConfig.system.build.gateSource}
    grep -F '"[::]:8443"' ${(evaluate (lib.recursiveUpdate nebula {
      services.gate.transports.research.addresses = [ "::" ];
    })).config.system.build.gateSource}
    grep -F '"mesh0"' ${(evaluate override).config.system.build.gateSource}
    grep -F '"ygg0"' ${(evaluate ygg).config.system.build.gateSource}
    grep -F '"[::]:8443"' ${(evaluate ygg).config.system.build.gateSource}
    grep -F '/var/lib/gate-tailscale/${node}/fullchain.pem' ${tailConfig.system.build.gateSource}
    rustc --edition=2021 --crate-name render_test ${test} -o render-test
    ./render-test
    touch "$out"
  '';
in
result // {
  passthru = {
    inherit rewriteSource rewriteFixture;
  };
}
