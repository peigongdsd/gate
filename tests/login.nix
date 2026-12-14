{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "gate-login";
  nodes.edge = { extendModules, lib, ... }:
    let
      strict = extendModules {
        modules = [ {
          services.gate.accessPolicies.staff.oidc.allow = lib.mkForce {
            all = [ "employees" "admins" ];
          };
        } ];
      };
    in {
      imports = [ (import ./login-node.nix { inherit pkgs module; }) ];
      environment.etc."gate-test/strict".source = "${strict.config.system.build.gate}/bin/gate";
    };
  testScript = ''
    import re
    edge.start()
    edge.wait_for_unit("gate.service")
    with subtest("private Gate runtime and session directories"):
        for directory in ["/run/gate", "/var/lib/gate"]:
            owner = edge.succeed(f"stat -c '%a:%U:%G' {directory}").strip()
            assert owner == "700:gate:gate", (directory, owner)
    edge.wait_for_open_port(9443)
    with subtest("TLS 1.3 hybrid and classical key exchange"):
        def handshake(groups):
            return edge.succeed(
                "openssl s_client -connect 127.0.0.1:9443 -servername app.test "
                "-verify_hostname app.test -CAfile /run/fixture/ca.pem -verify_return_error "
                f"-tls1_3 -groups '{groups}' -brief </dev/null 2>&1"
            )

        handshake("X25519")
        # Asterisks tell OpenSSL to send both shares, regardless of client preference.
        for offer in ["X25519MLKEM768", "*X25519MLKEM768:*X25519", "*X25519:*X25519MLKEM768"]:
            result = handshake(offer)
            assert "Negotiated TLS1.3 group: X25519MLKEM768" in result.splitlines(), (offer, result)
    edge.wait_for_open_port(9444)
    c = "curl -sS --cacert /run/fixture/ca.pem -c /tmp/jar -b /tmp/jar "
    base = "https://app.test:9443"
    def status(path):
        return edge.succeed(c + " -o /dev/null -w '%{http_code}' " + base + path)
    assert status("/api") == "401"
    edge.wait_for_open_port(9445)
    edge.succeed("touch /run/fixture/hold-shared-discovery")
    edge.succeed("systemd-run --unit=held-login --remain-after-exit curl -fsS --cacert /run/fixture/ca.pem -o /dev/null https://shared.test:9443/_gate/oidc/start")
    edge.wait_for_file("/run/fixture/discovery-started")
    assert edge.succeed(c + " --max-time 5 -o /dev/null -w '%{http_code}' " + base + "/_gate/oidc/start") == "302"
    edge.succeed("touch /run/fixture/release-discovery")
    edge.wait_until_succeeds("test \"$(systemctl show held-login -p SubState --value)\" = exited")
    assert edge.succeed(c + " -L -H 'Accept: text/html' " + base + "/work?q=1") == "verified-operator"
    calls = edge.succeed("wc -c < /run/fixture/issuer-requests")
    with subtest("the same OIDC session works over HTTP/3"):
        assert edge.succeed(c + " --http3-only " + base + "/api") == "verified-operator"
        assert edge.succeed(c + " --http3-only -o /dev/null -w '%{http_code}' " + base + "/admin") == "403"
    assert status("/admin") == "403"
    assert status("/admin-view/report") == "403"
    assert status("/signed-in") == "200"
    assert edge.succeed("wc -c < /run/fixture/issuer-requests") == calls
    edge.wait_for_open_port(9445)
    # Step through the shared callback and verify the ticket's host, browser and single-use binding.
    import shlex
    def location(url):
        return edge.succeed(c + " -H 'Accept: text/html' -o /dev/null -w '%{redirect_url}' " + shlex.quote(url)).strip()
    shared = "https://shared.test:9443"
    original = shared + "/work?q=one%26two"
    authorize = location(original)
    central = location(authorize)
    assert central.startswith("https://central.test:9443/oauth2/callback?"), central
    ticket = location(central)
    assert ticket.startswith(shared + "/_gate/oidc/callback?ticket=") and "&" not in ticket, ticket
    def code(url, extra=""):
        return edge.succeed("curl -sS --cacert /run/fixture/ca.pem -o /dev/null -w '%{http_code}' " + extra + " " + shlex.quote(url))
    assert code(central) == "401"
    assert code(ticket, "-b __Host-gate-browser=other") == "401"
    assert location(ticket) == original
    assert code(ticket, "-b /tmp/jar") == "401"
    assert edge.succeed(c + shlex.quote(original)) == "verified-operator"
    import json
    identity = json.loads(edge.succeed(c + shared + "/inspect"))
    assert identity["subject"] == "verified-operator"
    assert identity["issuer"] == "https://id.test:9445/oauth2/openid/gate"
    assert identity["user"] is None and identity["email"] is None
    # Finish boot-time network changes before Chromium follows the OIDC redirects.
    edge.wait_for_unit("multi-user.target")
    # Pin only the test leaf for the browser's local fixture PKI.
    pin = edge.succeed("openssl x509 -in /run/fixture/server.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64 -w0").strip()
    page = edge.succeed("chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --disable-background-networking --user-data-dir=/tmp/gate-browser --ignore-certificate-errors-spki-list=" + pin + " --dump-dom " + base + "/ 2>/tmp/browser.log", timeout=90)
    assert "verified-operator" in page, page
    shared_page = edge.succeed("chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --disable-background-networking --user-data-dir=/tmp/gate-browser --ignore-certificate-errors-spki-list=" + pin + " --dump-dom " + shared + "/ 2>/tmp/shared-browser.log", timeout=90)
    assert "verified-operator" in shared_page, shared_page
    sessions = "${pkgs.python3}/bin/python ${./sessions.py}"
    with subtest("concurrent OIDC callbacks, session reads and logout"):
        edge.succeed(sessions + " login")
    with subtest("eight browsers each finish two shared-callback logins out of order"):
        edge.succeed(sessions + " shared")
    edge.succeed("systemctl restart gate")
    edge.wait_for_open_port(9443)
    with subtest("a failed discovery is shared and the issuer can recover"):
        edge.succeed("touch /run/fixture/fail-discovery")
        edge.succeed(sessions + " outage")
        assert edge.succeed("cat /run/fixture/discovery-attempts") == "x"
        edge.succeed("rm /run/fixture/fail-discovery")
        edge.wait_until_succeeds("curl -fsS --cacert /run/fixture/ca.pem -o /dev/null " + base + "/_gate/oidc/start", timeout=15)
    with subtest("independent session state after restart"):
        edge.succeed(sessions + " verify")
    with subtest("renew expired identities, rotate grants, enforce refreshed groups and handle outages"):
        edge.succeed(sessions + " refresh", timeout=90)
    with subtest("rotated and reusable grants still work after restart"):
        edge.succeed("systemctl restart gate")
        edge.wait_for_open_port(9443)
        edge.succeed(sessions + " rotated")
        edge.succeed("test -s /var/lib/gate/sessions.redb")
        edge.fail("grep -aq 'fixture-grant-' /var/lib/gate/sessions.redb")
        edge.fail("journalctl -u gate --no-pager | grep -q 'fixture-grant-'")
    assert edge.succeed(c + base + "/api") == "verified-operator"
    with subtest("a policy rebuild and rollback re-evaluate the same persisted identity"):
        before = edge.succeed("wc -c < /run/fixture/issuer-requests")
        override = "/run/systemd/system/gate.service.d/policy.conf"
        edge.succeed("mkdir -p /run/systemd/system/gate.service.d")
        edge.succeed("printf '%s\\n' '[Service]' 'ExecStart=' 'ExecStart=/etc/gate-test/strict serve' > " + override)
        for expected in ["403", "200"]:
            if expected == "200":
                edge.succeed("rm " + override)
            edge.succeed("systemctl daemon-reload && systemctl restart gate")
            edge.wait_for_open_port(9443)
            assert edge.succeed(c + base + "/signed-in") == "verified-operator"
            assert status("/api") == expected
            assert edge.succeed("wc -c < /run/fixture/issuer-requests") == before
    page = edge.succeed(c + base + "/_gate/oidc/logout")
    match = re.search("value='([^']+)'", page)
    assert match is not None
    csrf = match.group(1)
    edge.succeed(c + " -X POST -H 'Origin: " + base + "' -d csrf=" + csrf + " " + base + "/_gate/oidc/logout")
    assert status("/api") == "401"
    edge.succeed("test -z \"$(find /run/gate -name 'h3-*.sock')\"")
    edge.succeed("PATH=${pkgs.curl}/bin:$PATH ${pkgs.python3.withPackages (p: [ p.h2 ])}/bin/python ${./traffic.py}")
    with subtest("multiplexed HTTP/3 cancellation, forwarding and shutdown"):
        edge.succeed("${pkgs.python3.withPackages (p: [ p.aioquic ])}/bin/python ${./http3.py}", timeout=90)
        edge.succeed("journalctl -u gate --no-pager | grep -F 'binding HTTP/3 listener edge'")
        edge.succeed("systemctl start gate")
        edge.wait_for_unit("gate.service")
  '';
}
