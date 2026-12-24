{ pkgs, module }:
{ lib, ... }:
let
  sharedHost = host: {
    access = "shared";
    publicOrigin = "https://${host}:9443";
    listeners = [ "edge" ];
    tls.files = { fullchainFile = "/run/fixture/server.pem"; keyFile = "/run/fixture/server.key"; };
    locations."/".proxyTo = "app";
  };
in {
  imports = [ module ];
  virtualisation.memorySize = 2400;
  environment.systemPackages = [
    pkgs.chromium
    pkgs.openssl
  ];
  networking.hosts = {
    "::1" = [ "failover.test" ];
    "127.0.0.1" = [
      "app.test"
      "id.test"
      "central.test"
      "shared.test"
      "second.test"
      "legacy.test"
      "alternate.test"
      "alias.test"
      "failover.test"
    ];
  };
  systemd.services.fixture = {
    wantedBy = [ "multi-user.target" ];
    path = [ pkgs.openssl ];
    preStart = ''
      mkdir -p /run/fixture
      cd /run/fixture
      if [ ! -e server.pem ]; then
        openssl req -x509 -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -newkey rsa:2048 -nodes -subj /CN=Gate-Test-CA -days 2 -keyout ca.key -out ca.pem
        openssl req -new -newkey rsa:2048 -nodes -subj /CN=app.test -keyout server.key -out leaf.csr
        echo 'subjectAltName=DNS:app.test,DNS:id.test,DNS:legacy.test,DNS:central.test,DNS:shared.test,DNS:second.test,DNS:alternate.test,DNS:alias.test' >ext
        openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out server.pem
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=Unrelated-CA -days 2 -keyout other.key -out other.pem
        printf fixture-pass >client-secret
        printf 'set $secure_link_secret "fixture-signing-key";' >signed
        printf 'alpha-tok&1=2\n' >cred-alpha
        printf 'beta-tok\r\n' >cred-beta
        chmod 0600 cred-alpha cred-beta
        printf 'abcdefghij' >sample.txt
        head -c 150000 /dev/urandom >large.bin
        chgrp gate server.key
        chmod 0640 server.key
      fi
    '';
    serviceConfig.ExecStart = "${
      pkgs.python3.withPackages (p: [ p.cryptography ])
    }/bin/python ${./issuer.py}";
  };
  systemd.services.shared-issuer = {
    after = [ "fixture.service" ];
    requires = [ "fixture.service" ];
    wantedBy = [ "multi-user.target" ];
    environment = {
      ISSUER = "https://id.test:9445/oauth2/openid/gate";
      CALLBACK_URI = "https://central.test:9443/oauth2/callback";
      SIGNING_ALGORITHM = "ES256";
      ISSUER_PORT = "9445";
    };
    serviceConfig.ExecStart = "${pkgs.python3.withPackages (p: [ p.cryptography ])}/bin/python ${./issuer.py}";
  };
  systemd.services.gate = {
    after = [ "fixture.service" ];
    requires = [ "fixture.service" ];
    environment.SSL_CERT_FILE = lib.mkForce "/run/fixture/ca.pem";
  };
  services.gate = {
    enable = true;
    listeners.edge = {
      addresses = [ "127.0.0.1" "::1" ];
      port = 9443;
      protocol = "https";
      http3 = true;
      http1IdleTimeout = "2s";
      http2IdleTimeout = "2s";
      redirectPlainHTTP = true;
    };
    listeners.tcp = {
      addresses = [ "127.0.0.1" ];
      port = 9446;
      protocol = "https";
    };
    virtualHosts."alternate.test" = {
      publicOrigin = "https://alternate.test:9446";
      listeners = [ "tcp" ];
      serverAliases = [ "alias.test" ];
      access = "public";
      tls.files = { fullchainFile = "/run/fixture/server.pem"; keyFile = "/run/fixture/server.key"; };
      tls.trustBundleFile = "/run/fixture/ca.pem";
      locations."/".returnStatus = 204;
    };
    oidc.providers.demo = {
      issuer = "https://id.test:9444";
      clientId = "gate";
      clientSecretFile = "/run/fixture/client-secret";
      groupsClaim = "groups";
      scopes = [ "openid" "profile" "teams" ];
      claims = {
        department = { source = "idToken"; type = "string"; requiresScopes = [ "profile" ]; };
        teams = { source = "userInfo"; type = "stringList"; requiresScopes = [ "teams" ]; };
        office = { source = "userInfo"; type = "string"; };
      };
      session = {
        maxAge = "1h";
        idleTimeout = "10m";
        refresh.beforeExpiry = "1s";
      };
    };
    oidc.providers.shared = {
      issuer = "https://id.test:9445/oauth2/openid/gate";
      clientId = "gate";
      clientSecretFile = "/run/fixture/client-secret";
      signingAlgorithm = "ES256";
      sharedCallback = { host = "central.test"; path = "/oauth2/callback"; };
    };
    accessPolicies.shared = {
      oidc.provider = "shared";
      passIdentity = true;
    };
    virtualHosts."central.test" = {
      access = "public";
      publicOrigin = "https://central.test:9443";
      listeners = [ "edge" ];
      tls.files = { fullchainFile = "/run/fixture/server.pem"; keyFile = "/run/fixture/server.key"; };
      locations."/".returnStatus = 404;
    };
    virtualHosts."shared.test" = sharedHost "shared.test";
    virtualHosts."second.test" = sharedHost "second.test";
    accessPolicies.login = {
      oidc.provider = "demo";
      passIdentity = true;
    };
    accessPolicies.staff = {
      oidc.provider = "demo";
      oidc.allow.all = [
        "employees"
        { any = [ "operators" "managers" ]; }
      ];
      passIdentity = true;
    };
    accessPolicies.finance = {
      oidc.provider = "demo";
      oidc.allow.any = [
        { claim.sub = "owner"; }
        { all = [
          "employees"
          { claim.department = "finance"; }
          { claim.teams = "auditors"; }
          { claim.office = "HQ"; }
        ]; }
      ];
      passIdentity = true;
    };
    accessPolicies.admin = {
      oidc.provider = "demo";
      oidc.allow = "admins";
    };
    signedLinks.files = {
      secretFile = "/run/fixture/signed";
      format = "nginx-set";
    };
    accessPolicies.legacy = {
      forwardAuth.checkUrl = "http://127.0.0.1:8100/oauth2/auth";
      passIdentity = true;
    };
    virtualHosts."legacy.test" = {
      serverAliases = [ "alias.test" ];
      publicOrigin = "https://legacy.test:9443";
      listeners = [ "edge" ];
      access = "legacy";
      locations."/".passAuthorization = true;
      tls.files = {
        fullchainFile = "/run/fixture/server.pem";
        keyFile = "/run/fixture/server.key";
      };
      tls.trustBundleFile = "/run/fixture/ca.pem";
      locations."/".proxyTo = "app";
      locations."/cred-alpha" = {
        proxyTo = "alpha";
        unauthenticated = "status401";
        rewrite = {
          path = "/inspect/alpha";
          query = {
            pass = [ "q" ];
            set.api_key.credential = "tok";
          };
          headers.set.Authorization = {
            credential = "tok";
            prefix = "Bearer ";
          };
        };
      };
      locations."/cred-beta" = {
        proxyTo = "beta";
        unauthenticated = "status401";
        rewrite = {
          path = "/inspect/beta";
          query = {
            pass = [ ];
            set.api_key.credential = "tok";
          };
          headers.set.Authorization = {
            credential = "tok";
            prefix = "Token ";
          };
        };
      };
      locations."/vars-alpha" = {
        proxyTo = "alpha";
        unauthenticated = "status401";
        rewrite = {
          path = "/inspect/vars-alpha";
          query = {
            pass = [ "q" ];
            set = {
              api_key.credential = "tok";
              literal = "keep-$CLIENT_IP";
              source.variable = "client.ip";
            };
          };
          headers.set = {
            Authorization = { credential = "tok"; prefix = "Bearer "; };
            "X-Original-URL" = [
              { variable = "request.scheme"; }
              "://"
              { variable = "request.authority"; }
              { variable = "request.path"; }
            ];
            "X-Client-IP".variable = "client.ip";
            "X-Client-Port".variable = "client.port";
            "X-Peer-IP".variable = "peer.ip";
            "X-Peer-Port".variable = "peer.port";
            "X-Request-Method".variable = "request.method";
            "X-Request-Version".variable = "request.version";
            "X-Host-Name".variable = "host.name";
            "X-Public-Origin".variable = "host.publicOrigin";
            "X-Listener".variable = "listener.name";
            "X-Request-Port".variable = "request.port";
            "X-Request-Host".variable = "request.host";
            "X-Literal-Header" = [ "pre-$CLIENT_IP-" { variable = "request.host"; } ];
          };
        };
      };
      locations."/vars-beta" = {
        proxyTo = "beta";
        unauthenticated = "status401";
        rewrite = {
          path = "/inspect/vars-beta";
          query = {
            pass = [ "q" ];
            set = {
              api_key.credential = "tok";
              source.variable = "client.ip";
            };
          };
          headers.set = {
            Authorization = { credential = "tok"; prefix = "Token "; };
            "X-Client-IP".variable = "client.ip";
          };
        };
      };
      locations."/tx-invalid" = {
        proxyTo = "app";
        rewrite = {
          path = "/inspect/tx-invalid";
          headers.set."X-Bad" = [ " " { variable = "client.ip"; } ];
        };
      };
    };
    upstreams = lib.genAttrs [ "trusted" "wrong-name" "wrong-ca" ] (name: {
      endpoints = [ { address = "127.0.0.1"; port = 9444; } ];
      protocol = "https";
      tls.serverName = if name == "wrong-name" then "unknown.test" else "id.test";
      tls.caFile = if name == "wrong-ca" then "/run/fixture/other.pem" else "/run/fixture/ca.pem";
    }) // {
      probe.endpoints = [ { address = "127.0.0.1"; port = 8101; } ];
      app.endpoints = [ { address = "127.0.0.1"; port = 8100; } ];
      alpha = {
        endpoints = [ { address = "127.0.0.1"; port = 8100; } ];
        credentials.tok.file = "/run/fixture/cred-alpha";
      };
      beta = {
        endpoints = [ { address = "127.0.0.1"; port = 8100; } ];
        credentials.tok.file = "/run/fixture/cred-beta";
      };
      failover.endpoints = [ { address = "failover.test"; port = 8100; } ];
      vars-failover.endpoints = [ { address = "failover.test"; port = 8100; } ];
    };
    virtualHosts."app.test" = {
      listeners = [ "edge" "tcp" ];
      publicOrigin = "https://app.test:9443";
      access = "staff";
      locations."/metrics" = { access = "public"; metrics = { }; };
      tls.files = {
        fullchainFile = "/run/fixture/server.pem";
        keyFile = "/run/fixture/server.key";
      };
      tls.trustBundleFile = "/run/fixture/ca.pem";
      locations."/".proxyTo = "app";
      locations."/trusted/" = { access = "public"; proxyTo = "trusted"; stripPrefix = true; };
      locations."/wrong-name/" = { access = "public"; proxyTo = "wrong-name"; stripPrefix = true; };
      locations."/wrong-ca/" = { access = "public"; proxyTo = "wrong-ca"; stripPrefix = true; };
      locations."/finance" = { access = "finance"; proxyTo = "app"; };
      locations."/signed-in" = { access = "login"; proxyTo = "app"; };
      locations."/admin" = {
        access = "admin";
        proxyTo = "app";
      };
      locations."/probe" = {
        proxyTo = "probe";
        access = "public";
        clientNetworks = [ "127.0.0.0/8" ];
      };
      locations."/offsite" = {
        returnStatus = 204;
        access = "public";
        clientNetworks = [ "192.0.2.0/24" ];
      };
      locations."/inspect".access = "public";
      locations."/inspect".proxyTo = "app";
      patterns = [
        {
          regex = "^/admin-view/([a-z]+)$";
          access = "admin";
          redirect.target = "/inspect/$1";
        }
        {
          regex = "^/rewrite/([a-z]+)$";
          access = "public";
          proxyTo = "app";
          rewritePath = "/inspect/$1";
        }
        {
          regex = "^/move/([a-z]+)$";
          access = "public";
          redirect.target = "https://docs.test:8443/guide/$1";
        }
        {
          regex = "^/files/([a-z.]+)$";
          access = "public";
          signedLink = "files";
          responseHeaders = {
            Cache-Control = "private, max-age=60";
            Vary = "Accept-Encoding";
          };
          file = {
            root = "/run/fixture";
            relative = "$1";
            downloadNameParameter = "filename";
          };
        }
      ];
      locations."/protected-ws" = {
        proxyTo = "app";
        websocket = true;
        rewritePath = "/ws";
      };
      locations."/ws" = {
        access = "public";
        maxBodyBytes = 120;
        proxyTo = "app";
        websocket = true;
      };
      locations."/events" = {
        access = "public";
        proxyTo = "app";
      };
      locations."/echo" = {
        access = "public";
        proxyTo = "app";
        maxBodyBytes = 4096;
      };
      locations."/strip/" = {
        access = "public";
        proxyTo = "app";
        stripPrefix = true;
      };
      locations."/tx-edit/" = {
        access = "public";
        proxyTo = "app";
        rewrite = {
          stripPrefix = true;
          query = {
            remove = [ "utm_source" ];
            set.format = "json";
          };
          headers = {
            remove = [ "Cookie" "X-Drop" ];
            set."X-Tenant" = "docs";
          };
          origin = "https://upstream.internal";
        };
      };
      locations."/tx-discard" = {
        access = "public";
        proxyTo = "app";
        rewrite = {
          path = "/inspect/discard";
          query = {
            pass = [ ];
            set.mode = "fixed";
          };
        };
      };
      locations."/tx-failover" = {
        access = "public";
        proxyTo = "failover";
        rewrite.path = "/inspect/v2{path}";
      };
      locations."/vars-failover" = {
        access = "public";
        proxyTo = "vars-failover";
        rewrite = {
          path = "/inspect/vars{path}";
          query.set.source.variable = "client.ip";
          headers.set = {
            "X-Original-URL" = [
              { variable = "request.scheme"; }
              "://"
              { variable = "request.authority"; }
              { variable = "request.path"; }
            ];
            "X-Literal-Header" = [ "pre-$CLIENT_IP-" { variable = "request.host"; } ];
          };
        };
      };
      locations."/inspect/tx-dyn-long" = {
        access = "public";
        proxyTo = "app";
        rewrite.query.set.source.variable = "request.path";
      };
      locations."/tx-dyn-header" = {
        access = "public";
        proxyTo = "app";
        rewrite = {
          path = "/inspect/tx-dyn-header";
          headers.set = {
            "X-Dyn-1".variable = "request.path";
            "X-Dyn-2".variable = "request.path";
            "X-Dyn-3".variable = "request.path";
            "X-Dyn-4".variable = "request.path";
          };
        };
      };
      locations."/api" = {
        unauthenticated = "status401";
        proxyTo = "app";
      };
    };
  };
}
