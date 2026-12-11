# Gate

Gate is a [Pingora](https://github.com/cloudflare/pingora) reverse proxy for NixOS
with built-in OpenID Connect (OIDC). It can take the place of nginx or
httpd as the reverse proxy on your NixOS host. Declare listeners, upstreams,
access policies and virtual hosts under `services.gate`.
Gate runs under systemd and serves HTTP/1.1, HTTP/2 and optional HTTP/3.

## Why Gate?

On a NixOS host, the module that runs a service can already say how it should
be reached. For example, we can specify

```nix
services.nginx = {
  enable = true;
  virtualHosts.localhost = {
    locations."/" = {
      return = "200 '<html><body>It works</body></html>'";
      extraConfig = ''
        default_type text/html;
      '';
    };
  };
};
```

We can also let an application declare its own routes. For example, the
Paperless module in nixpkgs can configure nginx for us.

```nix
services.paperless = {
  enable = true;
  domain = "docs.example.net";
  configureNginx = true;
};

# Use the host's existing ACME settings for this virtual host.
services.nginx.virtualHosts."docs.example.net".enableACME = true;
```

Paperless adds an nginx upstream for its own address and port, proxies
`/` to it, serves `/static/` directly and enables WebSockets on `/ws/status`.
Our certificate setting merges into the same virtual host. By the time Nix
has combined these declarations, it knows how to route requests for the
whole machine.

Why stop at generating a configuration file?

Cloudflare built Pingora as a Rust library, so we can build the proxy itself.
Gate's Nix templates turn familiar options like `virtualHosts` and `locations`
into typed Rust tables. When a host mixes literal paths and regular expressions,
Gate can compile them into one Rust function that picks the winning route.
Nix builds the result into a Pingora proxy tailored to your host.

That puts your routes and access policies in the same NixOS generation as
the services they belong to. Roll back the system and the previous proxy
comes with it. Certificates, secrets and OIDC sessions stay outside the binary.

## Example

This example publishes a public dashboard at `https://app.example.net`.
Gate redirects HTTP to HTTPS and forwards requests to `127.0.0.1:3000` with
WebSocket support. It answers `/healthz` itself, so a 204 there tells you
Gate is up even if the dashboard is down.

Add Gate to an existing flake and import `gate.nixosModules.gate` alongside
your host modules.

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.gate = {
    url = "github:peigongdsd/gate";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nixpkgs, gate, ... }: {
    nixosConfigurations.web = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        gate.nixosModules.gate
        ./proxy.nix
      ];
    };
  };
}
```

Save the following module as `proxy.nix`. Replace the domain and email,
point the domain at your host and have the dashboard listen on
`127.0.0.1:3000`. For DNS-01 validation, put your Cloudflare DNS API token
in `/run/secrets/cloudflare-dns` outside the Nix store.

```nix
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

    virtualHosts."app.example.net" = {
      publicOrigin = "https://app.example.net";
      listeners = [ "http" "https" ];
      forceSSL = true;
      tls.useACMEHost = "app.example.net";
      access = "public";

      locations = {
        "/" = {
          proxyTo = "dashboard";
          websocket = true;
        };
        "/healthz" = {
          match = "exact";
          returnStatus = 204;
        };
      };
    };
  };
}
```

If your application doesn't support OpenID Connect, Gate can handle sign-in
for it without a separate [OAuth2 Proxy](https://github.com/oauth2-proxy/oauth2-proxy)
service. The [native OIDC example](example-proxy.nix) shows how to redirect
signed-out visitors to your identity provider, return 401 to unauthenticated
API clients and restrict `/admin` to members of `operators` or `admins`.
To try it, save that example as `proxy.nix` in place of the module above.

Build the host's proxy binary and inspect its compiled routing table and source
digest before switching.

```sh
nix build .#nixosConfigurations.web.config.system.build.gate
./result/bin/gate describe
```

To read the generated Rust tables directly, build
`config.system.build.gateSource`. Every host's routes compile to one verified
DFA. A host that cannot compile fails the build with a message that names the
fix. The [routing design](DESIGN.md#compiling-paths) explains the output of
`gate describe` and how to use `routing.tablePrefixes` for selected subtrees.

NixOS handles DNS-01 issuance and renewal through `security.acme`. Once
the first certificate is ready, Gate can serve HTTPS. On renewal, the
`reloadServices` hook asks Gate to verify the new certificate and key and
load them for both TCP and QUIC. Existing connections stay open.

Changing routes or policies restarts `gate.service` with the new binary on
the next system switch.

See the [module options](nix/module.nix), [operations guide](docs/operations.md),
[design notes](DESIGN.md) and [testing guide](CONTRIBUTING.md) for shared OIDC
callbacks, forward authentication, routing rules, certificate rotation and VM
checks.

## Special listeners

### Tailscale

Suppose the dashboard above should stay public, but its companion metrics
service should be reachable only over Tailscale. Both can use port 443.
Gate binds each listener to its own network interface, so each has its own
set of virtual hosts.

Join the machine to your tailnet and [enable HTTPS certificates](https://tailscale.com/kb/1153/enabling-https).
Add this module alongside `proxy.nix`. Replace `enp3s0` with your public
interface and `web.example-tailnet.ts.net` with the machine's full MagicDNS
name. The metrics service in this example listens on `127.0.0.1:9090`.

```nix
{ ... }:
{
  services.tailscale.enable = true;

  services.gate = {
    listeners.https.interfaces = [ "enp3s0" ];

    listeners.tailnet = {
      transport = "tailscale";
      port = 443;
      protocol = "https";
      http3 = true;
      openFirewall = true;
    };

    upstreams.metrics.endpoints = [
      { address = "127.0.0.1"; port = 9090; }
    ];

    virtualHosts."web.example-tailnet.ts.net" = {
      publicOrigin = "https://web.example-tailnet.ts.net";
      listeners = [ "tailnet" ];
      tls.tailscale = true;
      access = "public";
      locations."/".proxyTo = "metrics";
    };
  };
}
```

`transport = "tailscale"` binds TCP and, with HTTP/3, UDP to
`services.tailscale.interfaceName` (normally `tailscale0`). Gate waits for
the interface and reopens the sockets if Tailscale recreates it. Other sites
keep running. This requires Tailscale's kernel networking mode.
The optional `openFirewall` setting defaults to `false`. Here it opens
port 443 on the Tailscale interface for TCP and UDP.

`tls.tailscale = true` asks the local Tailscale daemon for a certificate.
You can also use your own certificate on a Tailscale listener. The certificate
alone says nothing about which networks can reach the site.

With `access = "public"`, Gate accepts anonymous requests on this listener.
Use tailnet grants to choose which peers may connect, or add a Gate access
policy for user sign-in. Processes on the host may also reach its own
Tailscale address.

## License

Gate is licensed under the [GNU General Public License, version 3 only](LICENSE)
(`GPL-3.0-only`). Dependencies retain their own licenses.
