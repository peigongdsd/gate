# Gate

[![Gate CI](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fpeigongdsd%2Fgate%2Fci-badge%2Fstatus.json)](https://github.com/peigongdsd/gate/actions/workflows/ci.yml)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)
[![Built on Pingora](https://img.shields.io/badge/built%20on-Pingora-orange.svg)](https://github.com/cloudflare/pingora)
[![NixOS module](https://img.shields.io/badge/NixOS-module-5277C3.svg?logo=nixos&logoColor=white)](nix/module.nix)

> A reverse proxy compiled from your NixOS config. Pingora speed, built-in
> OIDC, routes checked at build time, rollbacks included.

Gate replaces nginx or httpd as the reverse proxy on a NixOS host. You declare
listeners, upstreams, access policies and virtual hosts under `services.gate`,
and Nix builds a [Pingora](https://github.com/cloudflare/pingora) proxy made
for that host.

- 🦀 **One binary per host.** Your `services.gate` options become typed Rust tables compiled into the proxy.
- ⚡ **Compiled routing.** Each virtual host's locations and patterns compile to one verified DFA that picks a route in a single pass over the path.
- 🧪 **Mistakes fail the build.** Bad regexes, unknown upstreams or policies, and invalid origins stop `nixos-rebuild`, not production traffic.
- 🔐 **OIDC sign-in and group policies built in.** Protect apps that have no login of their own.
- ⏪ **Rolls back with the system.** The proxy, its routes and its policies live in the same NixOS generation as the services behind them.
- 🌐 **Modern transport.** HTTP/1.1, HTTP/2 and experimental HTTP/3, ACME certificates reloaded without dropping connections, and per-interface listeners for Tailscale, Nebula and Yggdrasil.

## Contents

- [Quick start](#quick-start)
- [Sign-in with OpenID Connect](#sign-in-with-openid-connect)
- [Public and Tailscale sites on one port](#public-and-tailscale-sites-on-one-port)
- [How it works](#how-it-works)
- [Is Gate for you?](#is-gate-for-you)
- [Documentation](#documentation)
- [License](#license)

## Quick start

This example publishes a dashboard at `https://app.example.net`. Gate
redirects HTTP to HTTPS, forwards requests to `127.0.0.1:3000` with WebSocket
support, and answers `/healthz` itself. A 204 there tells you Gate is up even
if the dashboard is down.

**1. Add Gate to your flake** and import its module alongside your host modules.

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

**2. Declare the site** in `proxy.nix`.

```nix
{ ... }:
{
  services.gate = {
    enable = true;

    listeners = {
      http  = { addresses = [ "0.0.0.0" "::" ]; port = 80;  protocol = "http";  openFirewall = true; };
      https = { addresses = [ "0.0.0.0" "::" ]; port = 443; protocol = "https"; http3 = true; openFirewall = true; };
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
        "/" = { proxyTo = "dashboard"; websocket = true; };
        "/healthz" = { match = "exact"; returnStatus = 204; };
      };
    };
  };
}
```

<details>
<summary><b>3. Get a certificate</b> for <code>tls.useACMEHost</code> with the standard NixOS ACME module (DNS-01 via Cloudflare shown)</summary>

Put your Cloudflare DNS API token in `/run/secrets/cloudflare-dns`, outside the
Nix store, and add this to `proxy.nix`.

```nix
security.acme = {
  acceptTerms = true;
  defaults.email = "ops@example.net";
  certs."app.example.net" = {
    dnsProvider = "cloudflare";
    credentialFiles.CF_DNS_API_TOKEN_FILE = "/run/secrets/cloudflare-dns";
    reloadServices = [ "gate.service" ];
  };
};
```

Gate starts serving HTTPS as soon as the first certificate is ready. On
renewal, `reloadServices` asks Gate to verify the new certificate and key and
load them for both TCP and QUIC. Existing connections stay open.

</details>

**4. Inspect the compiled proxy before switching.**

```sh
nix build .#nixosConfigurations.web.config.system.build.gate
./result/bin/gate describe
```

```text
site sha256 3f1c…
listener http ["0.0.0.0:80", "[::]:80"] Any
listener https ["0.0.0.0:443", "[::]:443"] Any
host app.example.net https://app.example.net
  routing native
  prefix / -> proxy dashboard [public]
  exact /healthz -> return 204 [public]
```

Then run `nixos-rebuild switch` as usual. Changing routes or policies builds a
new binary and restarts `gate.service` on the next switch. To read the
generated Rust tables, build `config.system.build.gateSource`.

## Sign-in with OpenID Connect

Gate can put any application behind your identity provider. It redirects
signed-out visitors to the provider, validates the ID token and keeps the
session itself. Each route can require sign-in, a group, or nothing.

To extend the quick start, remove the host’s `access = "public";` from
`proxy.nix` and add the following settings in a separate NixOS module.
Register `https://app.example.net/_gate/oidc/callback` with your provider.

```nix
services.gate = {
  oidc.providers.company = {
    issuer = "https://id.example.net/realms/company";
    clientId = "dashboard";
    clientSecretFile = "/run/secrets/dashboard-oidc";
    scopes = [ "openid" "profile" "groups" ];
    groupsClaim = "groups";
  };

  accessPolicies = {
    login     = { provider = "company"; passIdentity = true; };
    operators = { provider = "company"; requireAnyGroup = [ "operators" "admins" ]; passIdentity = true; };
  };

  # Extends the virtual host from the quick start.
  virtualHosts."app.example.net" = {
    access = "login";                          # sign-in for the whole site
    locations."/api" = {
      proxyTo = "dashboard";
      unauthenticated = "status401";           # API clients get 401, not a redirect
    };
    locations."/admin" = {
      proxyTo = "dashboard";
      access = "operators";                    # group members only, others get 403
    };
    locations."/healthz".access = "public";    # no sign-in
  };
};
```

If the provider issues refresh tokens, Gate renews the identity on demand
and checks group membership again. The default session lasts up to seven
days and expires after 24 hours of inactivity. See [session renewal](docs/operations.md#session-renewal)
for provider requirements and timeout settings.

The [complete OIDC example](example-proxy.nix) is a drop-in replacement for
`proxy.nix`. Already running OAuth2 Proxy? Gate can keep using it through a
forward-auth policy. See [Browser access](docs/operations.md#browser-access)
for shared callback hosts and forward authentication.

## Public and Tailscale sites on one port

Gate binds each listener to its own network interface, so a public site and a
tailnet-only site can both use port 443, each with its own virtual hosts. A
listener with `transport = "tailscale"` binds both IPv4 and IPv6 on the
kernel interface selected by the Tailscale module.

```nix
services.tailscale.enable = true;

services.gate = {
  listeners.https.interfaces = [ "enp3s0" ];   # the public listener stays on the public NIC

  listeners.tailnet = {
    transport = "tailscale";                   # binds to services.tailscale.interfaceName
    port = 443;
    protocol = "https";
    http3 = true;
    openFirewall = true;                       # opens 443 on the Tailscale interface only
  };

  upstreams.metrics.endpoints = [ { address = "127.0.0.1"; port = 9090; } ];

  virtualHosts."web.example-tailnet.ts.net" = {
    publicOrigin = "https://web.example-tailnet.ts.net";
    listeners = [ "tailnet" ];
    tls.tailscale = true;                      # certificate from the local Tailscale daemon
    access = "public";
    locations."/".proxyTo = "metrics";
  };
};
```

The Tailscale transport binds TCP and, with HTTP/3, UDP to
`services.tailscale.interfaceName` (normally `tailscale0`). Gate waits for the
interface and reopens its sockets if Tailscale recreates it, while other sites
keep running. This needs Tailscale's kernel
networking mode and [HTTPS certificates enabled](https://tailscale.com/kb/1153/enabling-https)
on your tailnet.

With `access = "public"`, any peer that can reach the listener is accepted.
Use tailnet grants to choose who can connect, or add a Gate access policy for
user sign-in. See
[Tailscale listeners and certificates](docs/operations.md#tailscale-listeners-and-certificates)
for firewall details and certificate renewal.

## Named transports

A transport selects a network. A listener adds a port and protocol, and
each virtual host selects the listeners that serve it.

For example, suppose NixOS already runs two Nebula networks, `lab` and
`office`. Both can serve HTTPS on port 443 because each has its own
interface. A second service on the lab network can reuse the same transport
on port 8443. Gate uses the transport name to select the Nebula network
unless you set `network` explicitly.

```nix
services.gate = {
  transports = {
    research = { type = "nebula"; network = "lab"; };
    office.type = "nebula";
  };

  listeners = {
    dashboard = {
      transport = "research";
      protocol = "https";
      port = 443;
      openFirewall = true;
    };
    reports = {
      transport = "research";
      protocol = "https";
      port = 8443;
      openFirewall = true;
    };
    intranet = {
      transport = "office";
      protocol = "https";
      port = 443;
      openFirewall = true;
    };
  };
};
```

A virtual host with `listeners = [ "dashboard" "intranet" ];` serves both
networks. Set `listeners = [ "reports" ];` on a host that should use only
the lab's port 8443.

You can also name a Tailscale, Yggdrasil or custom device binding. Gate
waits for missing interfaces in the background and reopens sockets when
a device returns. See [device bindings](docs/operations.md#device-bindings)
for the available types, startup behavior and migration from Gate 0.3.0.

## How it works

NixOS modules can already describe how a service should be reached. The
nixpkgs Paperless module, for example, can add its own nginx upstream, static
files and WebSocket route. Once Nix has merged these declarations, it knows how
to route every request for the machine. Gate goes one step further: instead of
generating a config file for a general-purpose proxy, it builds the proxy.

```mermaid
flowchart TD
    subgraph build ["nixos-rebuild"]
        A["services.gate"] --> B["Nix validation"]
        B --> C["Typed site tables"]
        C -->|"routes"| D["Route compiler builds a DFA"]
        D --> N["Native Rust branches"]
        D -->|"tablePrefixes"| T["Transition table"]
        C -->|"config data"| P["Cargo build with Pingora"]
        N --> P
        T --> P
    end
    P -->|"gate binary"| G["gate.service"]
```

- **Nix evaluation** merges declarations from every module, resolves references
  to upstreams, policies and certificates, and rejects invalid values.
- **The route compiler** turns each host's locations, patterns and exclusions
  into a deterministic automaton and checks it against the original rules. It
  emits the automaton as native Rust branches, or as a transition table for the
  subtrees listed in `routing.tablePrefixes`. A host that cannot compile fails
  the build with a message naming the fix.
- **Cargo** compiles the site tables and the selectors together with Pingora
  into one `gate` binary.
- **At runtime** workers share the compiled tables. Certificates, secrets and
  OIDC sessions stay outside the binary, in their usual NixOS locations.

The [design notes](DESIGN.md) cover the Nix-to-Rust boundary, path compilation,
concurrency, identity and performance.

## Is Gate for you?

Gate is a good fit if you run NixOS and want your proxy, routes and sign-in
rules to be built, checked and rolled back together with your services.

Things to know first:

- **NixOS on Linux only.** Gate is configured through its NixOS module.
- **Single host.** OIDC sessions are stored locally in redb. One native OIDC provider per virtual host.
- **Restarts on route changes.** A new route or policy means a new binary and a service restart. Certificate renewals reload without one.
- **HTTP/3 is experimental.** Gate accepts QUIC connections with Quinn and passes each request stream directly to the same Pingora proxy hooks used for TCP. The adapter uses a version-specific Pingora interface while [native HTTP/3 support](https://github.com/cloudflare/pingora/issues/95) is pending. See [HTTP/3 behavior](docs/operations.md#http3-behavior) for limitations.
- **WebSockets use HTTP/1.1.** HTTP/3 carries ordinary request/response streaming.
- **A typed routing model, not nginx syntax.** Port each application's routes deliberately, including auth callbacks, static aliases, WebSockets and custom headers.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Operations guide](docs/operations.md) | Rewrites and redirects, Tailscale, browser access and forward auth, routing, build errors, operational settings, security responsibilities |
| [Design notes](DESIGN.md) | Build and activation, the Nix-to-Rust boundary, path compilation, concurrency, identity, performance |
| [Module options](docs/options.md) | Every `services.gate` option, with descriptions |
| [OIDC example](example-proxy.nix) | A complete `proxy.nix` with sign-in and group policies |
| [Contributing and testing](CONTRIBUTING.md) | `nix flake check`, the NixOS VM tests and the benchmark |

## License

Gate is licensed under the [GNU General Public License, version 3 only](LICENSE)
(`GPL-3.0-only`). Dependencies retain their own licenses.
