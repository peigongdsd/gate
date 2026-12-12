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
            accessPolicies.native.provider = "external";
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
  invalid = [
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
    { services.gate.accessPolicies.native.requireAnyGroup = [ "staff" ]; }
    { services.gate.virtualHosts."render.test".locations."/proxy".access = "other"; }
    { services.gate.virtualHosts."render.test".locations."/empty".redirect.target = ""; }
    { services.gate.virtualHosts."render.test".locations."/proxy".rewritePath = "/other?foo=bar"; }
    { services.gate.virtualHosts."render.test".locations."/proxy".rewritePath = "/other#notes"; }
    { services.gate.virtualHosts."render.test".locations."/proxy".rewritePath = "https://docs.test/"; }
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
  ]
  ++ map (name: { services.gate.transports.${name} = binding; }) [ "ip" "yggdrasil" "nebula" "tailscale" ]
  ++ map (name: lib.recursiveUpdate ygg { services.yggdrasil.settings.IfName = name; }) [ null "" "none" "auto" ];
  fixture = (evaluate { }).config;
  generated = fixture.system.build.gateSource;
  service = fixture.systemd.services.gate.serviceConfig;
  test = pkgs.writeText "render-test.rs" ''
    #[allow(dead_code)]
    #[path = "${../src/model.rs}"]
    mod model;
    #[path = "${generated}"]
    mod site;
    use model::{Action, AuthBackend, RouteMatch};
    fn main() {
        let site = &site::SITE;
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
        assert!(routes[1].signed.is_none() && routes[1].origin_up.is_none());
        assert!(matches!(routes[1].action, Action::Proxy { path: model::ProxyPath::Strip(6), .. }));
        assert!(matches!(model::ProxyPath::strip("/café"), model::ProxyPath::Strip(10)));
        assert_eq!(site.providers[provider.0].callback.unwrap().path, "/login");
        assert!(matches!(routes[2].action, Action::Return(204)));
        assert_eq!(routes[2].matcher, RouteMatch::Exact);
        assert_eq!(routes[3].matcher, RouteMatch::Regex);
        assert_eq!(routes[3].path, r"^/a/(\d+)$");
        assert!(matches!(routes[3].action, Action::Redirect { origin: "", target: "/one/$1", .. }));
        assert!(matches!(routes[4].action, Action::Redirect { origin: "https://docs.test:8443", target: "{path}", .. }));
        assert!(matches!(site.policies[0].backend, AuthBackend::Oidc(id) if site.providers[id.0].name == "external"));
        assert!(matches!(site.policies[1].backend, AuthBackend::Forward { .. }));
    }
  '';
in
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
pkgs.runCommandCC "gate-render" { nativeBuildInputs = [ pkgs.rustc ]; } ''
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
''
