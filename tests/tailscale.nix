{ pkgs, module }:
let
  domain = "gate.tailnet-test.ts.net";
  pending = "another.tailnet-test.ts.net";
  # Exercise the real Tailscale CLI against a local certificate authority.
  issue = pkgs.writeShellScript "issue-tailnet-cert" ''
    set -eu
    export PATH=${pkgs.openssl}/bin:$PATH
    cd /run/fake-tailnet
    if [ ! -f ca.pem ]; then
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
        -subj /CN=tailnet-test -keyout ca.key -out ca.pem
    fi
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
      -keyout "$1.key" -out leaf.csr
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial "0x$(openssl rand -hex 16)" \
      -days 30 -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$1") \
      -out "$1.crt"
    if [[ "$1" = *.test ]]; then chown gate "$1.key"; fi
  '';
  prepare = pkgs.writeShellScript "prepare-tailnet" ''
    set -eu
    mkdir -p /run/fake-tailnet
    ${issue} public.test
    ${issue} office.test
    ${issue} records.test
    ${issue} ${domain}
  '';
  officeHost = name: listener: port: {
    publicOrigin = "https://${name}:${toString port}";
    listeners = [ listener ];
    access = "public";
    tls.files = {
      fullchainFile = "/run/fake-tailnet/${name}.crt";
      keyFile = "/run/fake-tailnet/${name}.key";
    };
    tls.trustBundleFile = "/run/fake-tailnet/ca.pem";
    locations."/".returnStatus = 204;
  };
  tailHost = name: {
    publicOrigin = "https://${name}:443";
    listeners = [ "tailnet" ];
    access = "public";
    tls.tailscale = true;
    tls.trustBundleFile = "/run/fake-tailnet/ca.pem";
    locations."/".returnStatus = 204;
  };
in
pkgs.testers.runNixOSTest (
  { lib, ... }: {
    name = "gate-tailscale";
    nodes.machine = { config, ... }: {
      imports = [ module ];
      services.tailscale = { enable = true; interfaceName = "ts-test"; };
      systemd.services.tailscaled.serviceConfig = {
        Type = lib.mkForce "simple";
        ExecStartPre = [ "${prepare}" ];
        ExecStart = lib.mkForce [ "" "${pkgs.python3}/bin/python ${./tailscaled.py}" ];
        ExecStopPost = lib.mkForce [ "" ];
      };
      environment.systemPackages = [ config.system.build.gate pkgs.iproute2 pkgs.openssl ];
      services.gate = {
        enable = true;
        transports.home.type = "tailscale";
        transports.office = {
          type = "device";
          interfaces = [ "office0" ];
          addresses = [ "0.0.0.0" ];
        };
        listeners = {
          office = {
            transport = "office";
            port = 443;
            protocol = "https";
            http3 = true;
            openFirewall = true;
          };
          records = {
            transport = "office";
            port = 9443;
            protocol = "https";
            openFirewall = true;
          };
          public = {
            interfaces = [ "lo" "required0" ];
            requiredForReadiness = true;
            addresses = [ "0.0.0.0" "::" ];
            port = 443;
            protocol = "https";
            http3 = true;
          };
          tailnet = {
            transport = "home";
            port = 443;
            protocol = "https";
            http3 = true;
            openFirewall = true;
          };
        };
        virtualHosts = {
          "office.test" = officeHost "office.test" "office" 443;
          "records.test" = officeHost "records.test" "records" 9443;
          "${domain}" = tailHost domain;
          "${pending}" = tailHost pending;
          "public.test" = {
            publicOrigin = "https://public.test:443";
            listeners = [ "public" ];
            access = "public";
            tls.files = {
              fullchainFile = "/run/fake-tailnet/public.test.crt";
              keyFile = "/run/fake-tailnet/public.test.key";
            };
            tls.trustBundleFile = "/run/fake-tailnet/ca.pem";
            locations."/".returnStatus = 404;
          };
        };
      };
    };
    testScript = ''
      start_all()
      machine.wait_until_succeeds("gate status | grep -F 'public on required0: waiting'")
      assert machine.succeed("systemctl show gate -p ActiveState --value").strip() == "activating"
      machine.succeed("ip link add required0 type dummy", "ip link set required0 up")
      machine.wait_for_unit("gate.service")
      machine.succeed("gate status | grep -F 'office on office0: waiting'")
      pid = machine.succeed("systemctl show gate -p MainPID --value")
      root = "/run/fake-tailnet"
      unit = "gate-tailscale-certs@${domain}"
      other = "gate-tailscale-certs@${pending}"
      def get(name, address, proto, port=443):
          via = "" if address == "127.0.0.1" else "ip netns exec peer "
          return (f"{via}${pkgs.curl}/bin/curl -sS --max-time 4 --cacert {root}/ca.pem "
                  f"--resolve {name}:{port}:{address} https://{name}:{port}/ "
                  "-o /dev/null -w '%{http_version}:%{http_code}' " + proto)

      def attach():
          machine.succeed(
              "ip link add ts-test type veth peer name client netns peer",
              "ip link set ts-test up", "ip -n peer link set client up",
              "ip addr add 192.0.2.1/24 dev ts-test", "ip -n peer addr add 192.0.2.2/24 dev client",
              "ip -6 addr add fd42::1/64 dev ts-test nodad", "ip -n peer -6 addr add fd42::2/64 dev client nodad",
          )
          machine.wait_until_succeeds("gate status | grep -F 'tailnet on ts-test: active'")

      # The first name alphabetically is deliberately unavailable at boot.
      machine.wait_until_succeeds(f"systemctl show {other}.service -p Result | grep exit-code")
      machine.wait_until_succeeds("gate status | grep -F '${domain}'", timeout=100)
      machine.succeed("gate status | grep -F 'tailnet on ts-test: waiting'")
      for name in (unit, other):
          machine.succeed(f"systemctl is-active {name}.timer")
      uid = machine.succeed("id -u gate").strip()
      assert uid in machine.succeed(f"cat {root}/peers").split()
      assert machine.succeed("stat -c %U:%a /var/lib/gate-tailscale/${domain}/key.pem").strip() == "gate:600"
      assert machine.succeed(get("public.test", "127.0.0.1", "--http2")) == "2:404"

      machine.succeed("ip netns add peer", "ip -n peer link set lo up")
      attach()
      for proto, version in [("--http1.1", "1.1"), ("--http2", "2"), ("--http3-only", "3")]:
          assert machine.succeed(get("public.test", "127.0.0.1", proto)) == version + ":404"
          for addr in ("192.0.2.1", "[fd42::1]"):
              assert machine.succeed(get("${domain}", addr, proto)) == version + ":204"
          machine.fail(get("${domain}", "127.0.0.1", proto))
          machine.fail(get("public.test", "192.0.2.1", proto))

      # Rebind both ports repeatedly while tailnet and public hosts remain live.
      # Allow retired Quinn endpoints to drain before counting descriptors.
      count = f"ls /proc/{pid.strip()}/fd | wc -l"
      initial = int(machine.succeed(count))
      for cycle in range(3):
          machine.succeed(
              "ip link add office0 type veth peer name office-peer netns peer",
              "ip link set office0 up", "ip -n peer link set office-peer up",
              "ip addr add 198.51.100.1/24 dev office0", "ip -n peer addr add 198.51.100.2/24 dev office-peer",
          )
          for listener in ("office", "records"):
              machine.wait_until_succeeds(f"gate status | grep -F '{listener} on office0: active'")
          assert machine.succeed(get("office.test", "198.51.100.1", "--http3-only")) == "3:204"
          assert machine.succeed(get("office.test", "198.51.100.1", "--http2")) == "2:204"
          assert machine.succeed(get("records.test", "198.51.100.1", "--http2", 9443)) == "2:204"
          machine.fail(get("public.test", "198.51.100.1", "--http2"))
          machine.fail(get("office.test", "192.0.2.1", "--http3-only"))
          machine.succeed("ip link del office0")
          for listener in ("office", "records"):
              machine.wait_until_succeeds(f"gate status | grep -F '{listener} on office0: waiting'")
          machine.wait_until_succeeds(f"test $({count}) -le {initial}")
          assert machine.succeed(get("${domain}", "192.0.2.1", "--http3-only")) == "3:204"
          assert machine.succeed(get("public.test", "127.0.0.1", "--http2")) == "2:404"

      serial = "ip netns exec peer openssl s_client -connect 192.0.2.1:443 -servername ${domain} </dev/null 2>/dev/null | openssl x509 -noout -serial"
      first = machine.succeed(serial)
      machine.succeed("${issue} ${domain}", f"systemctl start {unit}.service")
      assert machine.succeed(serial) != first
      machine.succeed("${issue} ${pending}", f"systemctl restart {other}.service")
      assert machine.succeed(get("${pending}", "192.0.2.1", "--http2")) == "2:204"
      # This name had no certificate when the QUIC endpoint was created.
      assert machine.succeed(get("${pending}", "192.0.2.1", "--http3-only")) == "3:204"

      machine.succeed("ip link del ts-test")
      machine.wait_until_succeeds("gate status | grep -F 'tailnet on ts-test: waiting'")
      assert machine.succeed(get("public.test", "127.0.0.1", "--http3-only")) == "3:404"
      attach()
      assert machine.succeed(get("${domain}", "192.0.2.1", "--http2")) == "2:204"
      assert machine.succeed(get("${domain}", "[fd42::1]", "--http3-only")) == "3:204"
      assert machine.succeed("systemctl show gate -p MainPID --value") == pid
    '';
  }
)
