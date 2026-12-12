# Native OIDC for the dashboard in the README. Use this module in place of proxy.nix.
# Replace the domain, email, issuer and client ID. Register this callback with
# your provider, substituting your own hostname:
# https://app.example.net/_gate/oidc/callback
#
# Provision the DNS token and OIDC client secret at the paths below, outside
# the Nix store. The dashboard should accept X-Gate-Issuer and X-Gate-Subject
# only from Gate. Restrict direct access to port 3000 to trusted processes.
{ ... }:
{
  security.acme = {
    acceptTerms = true;
    defaults.email = "ops@example.net";
    certs."app.example.net" = {
      dnsProvider = "cloudflare";
      credentialFiles.CF_DNS_API_TOKEN_FILE = "/run/secrets/cloudflare-dns";
      reloadServices = [ "gate.service" ];
    };
  };

  services.gate = {
    enable = true;

    listeners = {
      http = {
        addresses = [ "0.0.0.0" "::" ];
        port = 80;
        protocol = "http";
        openFirewall = true;
      };
      https = {
        addresses = [ "0.0.0.0" "::" ];
        port = 443;
        protocol = "https";
        http3 = true;
        openFirewall = true;
      };
    };

    upstreams.dashboard.endpoints = [
      { address = "127.0.0.1"; port = 3000; }
    ];

    # This provider signs ID tokens with RS256 and includes a list of group
    # names in the groups claim. Adjust signingAlgorithm, scopes and groupsClaim
    # to match your provider.
    oidc.providers.company = {
      issuer = "https://id.example.net/realms/company";
      clientId = "dashboard";
      clientSecretFile = "/run/secrets/dashboard-oidc";
      scopes = [ "openid" "profile" "groups" ];
      groupsClaim = "groups";
      # A protected request can renew the identity before or after ID token expiry.
      session = {
        maxAge = "7d";
        idleTimeout = "24h";
        refresh = {
          enable = true;
          beforeExpiry = "2m";
        };
      };
    };

    accessPolicies = {
      login = {
        provider = "company";
        passIdentity = true;
      };
      operators = {
        provider = "company";
        requireAnyGroup = [ "operators" "admins" ];
        passIdentity = true;
      };
    };

    virtualHosts."app.example.net" = {
      publicOrigin = "https://app.example.net";
      listeners = [ "http" "https" ];
      forceSSL = true;
      tls.useACMEHost = "app.example.net";
      access = "login";

      locations = {
        "/" = {
          proxyTo = "dashboard";
          websocket = true;
        };
        # Return 401 to signed-out API clients instead of starting a browser login.
        "/api" = {
          proxyTo = "dashboard";
          unauthenticated = "status401";
        };
        # Signed-in users outside the operators and admins groups receive 403.
        "/admin" = {
          proxyTo = "dashboard";
          access = "operators";
        };
        # Only this exact path is public. Gate answers without contacting the app.
        "/healthz" = {
          match = "exact";
          access = "public";
          returnStatus = 204;
        };
      };
    };
  };
}
