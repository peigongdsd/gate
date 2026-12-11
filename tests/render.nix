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
  invalid = [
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
  ];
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
  grep -F 'Scope::Overlay("ts-alt")' ${tailConfig.system.build.gateSource}
  grep -F '/var/lib/gate-tailscale/${node}/fullchain.pem' ${tailConfig.system.build.gateSource}
  rustc --edition=2021 --crate-name render_test ${test} -o render-test
  ./render-test
  touch "$out"
''
