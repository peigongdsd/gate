{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "gate-service";
  nodes.edge = { lib, ... }: {
    imports = [ module ];
    virtualisation.memorySize = 1024;
    virtualisation.cores = 2;
    # Remove the second address later to exercise a failed listener startup.
    networking.interfaces.lo.ipv4.addresses = [ { address = "192.0.2.10"; prefixLength = 32; } ];
    systemd.services.gate.serviceConfig.Restart = lib.mkForce "no";
    systemd.services.gate.serviceConfig.LimitNOFILE = 128;
    services.gate = {
      enable = true;
      listeners.test = {
        addresses = [ "127.0.0.1" ];
        port = 8099;
        protocol = "http";
      };
      listeners.other = {
        addresses = [ "192.0.2.10" ];
        port = 8101;
        protocol = "http";
      };
      virtualHosts."other.test" = {
        publicOrigin = "http://other.test:8101";
        listeners = [ "other" ];
        access = "public";
        locations."/".returnStatus = 204;
      };
      upstreams.app.keepaliveTimeoutSeconds = 2;
      upstreams.long = {
        endpoints = [ { address = "127.0.0.1"; port = 8100; } ];
        keepaliveTimeoutSeconds = 2;
      };
      upstreams.burst.endpoints = [ { address = "127.0.0.1"; port = 8100; } ];
      upstreams.app.idleTimeoutSeconds = 2;
      upstreams.app.endpoints = [
        {
          address = "localhost";
          port = 8100;
        }
      ];
      virtualHosts."edge.test" = {
        publicOrigin = "http://edge.test:8099";
        listeners = [ "test" ];
        access = "public";
        # Neither /ap nor /ap/... needs a corresponding literal location.
        routing.tablePrefixes = [ "/docs/special" "/ap" "/docs" ];
        locations."/".proxyTo = "app";
        locations."/burst".proxyTo = "burst";
        locations."/active".proxyTo = "long";
        locations."/café" = { proxyTo = "app"; stripPrefix = true; };
        locations."/api".returnStatus = 410;
        locations."/docs" = { returnStatus = 410; };
        locations."/docs/api" = { returnStatus = 400; };
        locations."/docs/api/" = { returnStatus = 409; };
        locations."/docs/pages/" = {
          returnStatus = 418;
          excludePrefix = [ "/docs/pages/raw" ];
        };
        locations."/docs/special/fixed" = { match = "exact"; returnStatus = 204; };
        locations."/docs/special/pass" = {
          match = "exact";
          returnStatus = 410;
          excludePrefix = [ "/docs/special/pass" ];
        };
        patterns = [
          { regex = "^/docs/special/([a-z]+)$"; redirect.target = "/first/$1"; }
          { regex = "^/docs/special/"; returnStatus = 409; }
          { regex = "^/(ap|api)(/item)?$"; redirect.target = "/picked/$1$2"; }
        ];
        locations."/health" = {
          match = "exact";
          returnStatus = 204;
          clientNetworks = [ "127.0.0.0/8" ];
        };
        locations."/other-network" = {
          clientNetworks = [ "192.0.2.0/24" ];
          returnStatus = 204;
        };
      };
      virtualHosts."patterns.test" = {
        publicOrigin = "http://patterns.test:8099";
        listeners = [ "test" ];
        access = "public";
        routing.tablePrefixes = [ "/" ];
        patterns = [ { regex = "^/only$"; returnStatus = 204; } ];
      };
      virtualHosts."words.test" = {
        publicOrigin = "http://words.test:8099";
        listeners = [ "test" ];
        access = "public";
        # A spelled-out word boundary; \b itself fails the build.
        patterns = [
          { regex = "^/word(?:[^A-Za-z0-9_]|$)"; returnStatus = 204; }
          { regex = "^/word"; returnStatus = 410; }
        ];
        # Non-ASCII literals match the percent-encoded request path.
        locations."/café" = { match = "exact"; returnStatus = 418; };
      };
    };
    systemd.services.backend = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.python3}/bin/python ${./backend.py}";
    };
  };
  testScript = ''
    edge.start()
    edge.wait_for_unit("gate.service")
    # Count workers before any requests can start blocking helper threads.
    pid = edge.succeed("systemctl show gate -p MainPID --value").strip()
    workers = edge.succeed(f"grep -hx 'Gate ingress' /proc/{pid}/task/*/comm")
    assert len(workers.splitlines()) == 2, workers
    inventory = edge.succeed(f"/proc/{pid}/exe describe")
    for host, mode in [("edge", "table /ap /docs /docs/special"), ("other", "native"), ("patterns", "table /"), ("words", "native")]:
        assert f"host {host}.test http://{host}.test:" in inventory
        assert inventory.split(f"host {host}.test ", 1)[1].splitlines()[1] == f"  routing {mode}", inventory
    edge.wait_for_open_port(8099)
    edge.wait_for_open_port(8100)
    base = "curl -sS --resolve edge.test:8099:127.0.0.1 http://edge.test:8099"
    assert edge.succeed(base + "/") == "from backend"
    assert edge.succeed(base + "/caf%C3%A9") == "from backend"
    assert edge.succeed(base + "/caf%c3%a9/unavailable -o /dev/null -w '%{http_code}'") == "503"
    assert edge.succeed(base + "/health -o /dev/null -w '%{http_code}'") == "204"
    assert edge.succeed("curl -s http://127.0.0.1:8099/ -o /dev/null -w '%{http_code}'") == "421"
    for path, expected in [
        ("/docs", "410"), ("/docs/pages/item", "418"), ("/docs/pages", "410"),
        ("/docs/pages/raw/item", "410"), ("/docs-extra", "404"),
        ("/docs/api", "400"), ("/docs/api/", "409"), ("/docs/api/item", "409"),
        ("/docs/apiary", "410"), ("/other-network", "403"),
        ("/docs/special/fixed", "204"), ("/docs/special/123", "409"),
    ]:
        assert edge.succeed(base + path + " -o /dev/null -w '%{http_code}'") == expected, path
    assert edge.succeed(base + "/docs/special/pass -o /dev/null -w '%{redirect_url}'") == "http://edge.test:8099/first/pass"
    for path in ["/ap", "/ap/item", "/api", "/api/item"]:
        redirect = edge.succeed(base + path + " -o /dev/null -w '%{redirect_url}'")
        assert redirect == "http://edge.test:8099/picked" + path, redirect
    query = "?tag=one&tag=two&empty=&q=a%26b"
    location = edge.succeed(base + "/ap/item'" + query + "' -o /dev/null -w '%header{location}'")
    assert location == "/picked/ap/item" + query, location
    assert edge.succeed(base + "/api/other -o /dev/null -w '%{http_code}'") == "410"
    assert edge.succeed(base + "/ap/other -o /dev/null -w '%{http_code}'") == "404"
    words = "curl -sS -H 'Host: words.test:8099' -o /dev/null -w '%{http_code}' http://127.0.0.1:8099"
    assert edge.succeed(words + "/word/one") == "204"
    assert edge.succeed(words + "/word") == "204"
    assert edge.succeed(words + "/words") == "410"
    assert edge.succeed(words + "/caf%C3%A9") == "418"
    assert edge.succeed(words + "/caf%c3%a9") == "418"
    assert edge.succeed(words + "/caf%C3%A9x") == "404"
    patterns = "curl -sS -H 'Host: PATTERNS.test:8099' -o /dev/null -w '%{http_code}' http://127.0.0.1:8099"
    assert edge.succeed(patterns + "/only") == "204"
    assert edge.succeed(patterns + "/health") == "404"
    other = "curl -sS -o /dev/null -w '%{http_code}' http://192.0.2.10:8101/"
    assert edge.succeed(other + " -H 'Host: other.test:8101'") == "204"
    assert edge.succeed(other + " -H 'Host: edge.test:8099'") == "421"
    assert edge.succeed("curl -sS -H 'Host: other.test:8101' -o /dev/null -w '%{http_code}' http://127.0.0.1:8099/") == "421"
    with subtest("upstream keepalive expires only between requests"):
        sockets = "ss -Hnt state established 'sport = :8100'"
        peer = edge.succeed(base + "/peer")
        assert peer.isdigit() and edge.succeed(base + "/peer") == peer
        # Count the backend side specifically so a fresh request cannot hide a retained socket.
        assert edge.succeed(sockets).strip()
        edge.wait_until_succeeds(f'test -z "$({sockets})"', timeout=10)
        assert edge.succeed(base + "/active --max-time 10").isdigit()
    with subtest("concurrent requests share the upstream idle socket budget"):
        # The backend barrier requires all 20 requests to be active before any finishes.
        edge.succeed("seq 20 | xargs -P20 -I@ " + base + "/burst --fail --max-time 40 -o /tmp/burst-@")
        replies = edge.succeed("awk '1' /tmp/burst-*").split()
        assert len(set(replies)) == 20 and all(p.isdigit() for p in replies), replies
        # 128 descriptors / 4 / 2 listener connectors = 16 retained per connector.
        edge.wait_until_succeeds(f'test "$({sockets} | wc -l)" -le 16', timeout=5)
        assert edge.succeed(sockets).strip()
    def backend_status(path, args=""):
        return edge.succeed(base + path + " --max-time 10 -o /dev/null -w '%{http_code}' " + args)

    with subtest("upstream failure and recovery without restarting Gate"):
        assert backend_status("/unavailable") == "503"
        edge.succeed("systemctl stop backend")
        edge.wait_for_closed_port(8100)
        assert backend_status("/") == "502"
        assert edge.succeed(base + "/health -o /dev/null -w '%{http_code}'") == "204"
        edge.succeed("systemctl start backend")
        edge.wait_for_open_port(8100)
        assert edge.succeed(base + "/") == "from backend"

    with subtest("stalled upstream times out while unrelated requests succeed"):
        edge.succeed(
            "systemd-run --unit=stall --property=StandardOutput=file:/tmp/result "
            + base + "/stall --max-time 10 -o /dev/null -w '%{http_code} %{time_total}'"
        )
        edge.wait_for_file("/run/stalled")
        assert edge.succeed(base + "/ --max-time 5") == "from backend"
        edge.succeed("test ! -s /tmp/result")
        edge.wait_until_succeeds("test -s /tmp/result", timeout=15)
        status_code, elapsed = edge.succeed("cat /tmp/result").split()
        assert status_code == "502" and 1.8 <= float(elapsed) < 10, (status_code, elapsed)
        assert edge.succeed(base + "/") == "from backend"

    with subtest("no replay after backend accepted a POST"):
        assert backend_status("/submit", "-d once") == "502"
        assert edge.succeed("cat /run/deliveries") == "once\n"
        assert edge.succeed(base + "/") == "from backend"
        assert edge.succeed("systemctl show gate -p MainPID --value").strip() == pid

    edge.succeed("systemctl reload gate")
    edge.succeed("systemctl stop gate")
    assert edge.succeed("systemctl show gate -p Result --value").strip() == "success"
    edge.wait_for_closed_port(8099)
    edge.wait_for_closed_port(8101, addr="192.0.2.10")

    # Fail before the readiness timeout even when the other socket can bind.
    edge.succeed("ip addr del 192.0.2.10/32 dev lo")
    edge.fail("systemctl start gate", timeout=15)
    edge.succeed("journalctl -u gate --no-pager | grep -F 'listener task failed'")
    edge.wait_for_closed_port(8099)
    edge.succeed("ip addr add 192.0.2.10/32 dev lo", "systemctl start gate")
    assert edge.succeed(base + "/") == "from backend"
    assert edge.succeed(other + " -H 'Host: other.test:8101'") == "204"
  '';
}
