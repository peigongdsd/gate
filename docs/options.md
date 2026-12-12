# Gate module options

Generated from [the NixOS module](../nix/module.nix). See the [quick start](../README.md#quick-start) for a complete site.

## services\.gate\.enable

Whether to enable Gate compiled reverse proxy\.

*Type:*
boolean

*Default:*

```nix
false
```

*Example:*

```nix
true
```

## services\.gate\.accessLog

Log one access record per request\. Disable to reduce journal traffic on busy sites\. Operational warnings and errors remain enabled\.

*Type:*
boolean

*Default:*

```nix
true
```

## services\.gate\.accessPolicies

Named rules referenced by host or route access\. The name ` public ` is reserved for anonymous access\.

*Type:*
attribute set of (submodule)

*Default:*

```nix
{ }
```

## services\.gate\.accessPolicies\.\<name>\.forwardAuth

Delegate authentication to an external HTTP service\. A successful 2xx check admits the request\.

*Type:*
null or (submodule)

*Default:*

```nix
null
```

## services\.gate\.accessPolicies\.\<name>\.forwardAuth\.checkUrl

Absolute URL of the authentication check endpoint, including its path\.

*Type:*
non-empty string

## services\.gate\.accessPolicies\.\<name>\.forwardAuth\.loginPath

Local sign-in path for eligible requests when the external check returns 401\.

*Type:*
string

*Default:*

```nix
"/oauth2/start"
```

## services\.gate\.accessPolicies\.\<name>\.forwardAuth\.unixSocket

Optional Unix socket for reaching the authentication service instead of TCP\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.accessPolicies\.\<name>\.passIdentity

Send X-Gate-Issuer and X-Gate-Subject to the upstream\. With forwardAuth these identify the policy and the returned user\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.accessPolicies\.\<name>\.provider

Name of the native OIDC provider\. Leave empty when using forwardAuth\.

*Type:*
string

*Default:*

```nix
""
```

## services\.gate\.accessPolicies\.\<name>\.requireAnyGroup

Allow a native OIDC user who belongs to at least one listed group\. Empty accepts any authenticated user\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.listeners

Named sockets shared by virtual hosts\. Overlapping addresses and ports require disjoint interfaces\.

*Type:*
attribute set of (submodule)

*Default:*

```nix
{ }
```

## services\.gate\.listeners\.\<name>\.addresses

IPv4 or IPv6 addresses without brackets\. Required for ip\. Other transports supply their own addresses\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.listeners\.\<name>\.compressionLevel

Response compression level from 0 to 9\. Zero disables compression\.

*Type:*
integer between 0 and 9 (both inclusive)

*Default:*

```nix
0
```

## services\.gate\.listeners\.\<name>\.http2IdleTimeoutSeconds

Seconds to keep a downstream HTTP/2 connection open with no active request streams\. Each accepted stream starts a fresh idle interval after all streams finish\.

*Type:*
positive integer, meaning >0

*Default:*

```nix
60
```

## services\.gate\.listeners\.\<name>\.http3

Accept HTTP/3 over QUIC and advertise it to clients of this HTTPS listener\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.listeners\.\<name>\.interfaces

Limit IP sockets to these Linux interfaces\. An empty list accepts all interfaces\. Omit for other transports\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.listeners\.\<name>\.openFirewall

Open TCP and, for HTTP/3, UDP in the NixOS firewall\. Scoped listeners open ports only on their interfaces\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.listeners\.\<name>\.port

TCP port to listen on\. HTTP/3 also uses this port over UDP\.

*Type:*
16 bit unsigned integer; between 0 and 65535 (both inclusive)

## services\.gate\.listeners\.\<name>\.protocol

Accept plain HTTP or serve HTTPS with certificates supplied by the virtual hosts\.

*Type:*
one of “http”, “https”

## services\.gate\.listeners\.\<name>\.redirectPlainHTTP

Redirect plain HTTP requests arriving on this HTTPS port to the canonical origin with status 307\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.listeners\.\<name>\.requiredForReadiness

Wait for all interfaces on a device-bound IP listener or preset before notifying systemd\. By default retry in the background\. For named transports set this on the transport instead\. Unscoped IP listeners are always required\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.listeners\.\<name>\.transport

Use ip, tailscale, yggdrasil or the name of a services\.gate\.transports entry\. For Nebula, define a named transport with type nebula\.

*Type:*
string

*Default:*

```nix
"ip"
```

## services\.gate\.oidc\.providers

Named OpenID Connect clients\. A protected host uses one provider across its native policies\.

*Type:*
attribute set of (submodule)

*Default:*

```nix
{ }
```

## services\.gate\.oidc\.providers\.\<name>\.clientId

Client identifier registered with the identity provider\.

*Type:*
string

## services\.gate\.oidc\.providers\.\<name>\.clientSecretFile

Absolute path outside the Nix store to the client secret\. systemd loads the file as a service credential\.

*Type:*
string

## services\.gate\.oidc\.providers\.\<name>\.groupsClaim

Name of the ID token claim containing an array of group names\. Required for requireAnyGroup\.

*Type:*
string

*Default:*

```nix
""
```

## services\.gate\.oidc\.providers\.\<name>\.issuer

HTTPS issuer URL used for discovery and ID token validation\.

*Type:*
string

## services\.gate\.oidc\.providers\.\<name>\.scopes

Scopes requested at login\. Include ` openid ` and any scopes needed for identity or group claims\.

*Type:*
list of string

*Default:*

```nix
[
  "openid"
]
```

## services\.gate\.oidc\.providers\.\<name>\.session\.idleTimeout

Expire a session after this much time without an authenticated request\. WebSocket frames do not count as requests\. Use a positive duration in s, m, h or d\.

*Type:*
string matching the pattern \[1-9]\[0-9]{0,7}\[smhd]

*Default:*

```nix
"24h"
```

## services\.gate\.oidc\.providers\.\<name>\.session\.maxAge

Maximum session age since login\. Refresh never extends this deadline\. Use a positive duration such as 30m, 8h or 7d\. Without refresh the ID token can expire sooner\.

*Type:*
string matching the pattern \[1-9]\[0-9]{0,7}\[smhd]

*Default:*

```nix
"7d"
```

## services\.gate\.oidc\.providers\.\<name>\.session\.refresh\.enable

Refresh identity on demand when the provider issues a refresh token\. Gate stores the token encrypted and requires a fresh signed ID token to renew access\.

*Type:*
boolean

*Default:*

```nix
true
```

## services\.gate\.oidc\.providers\.\<name>\.session\.refresh\.beforeExpiry

Start refreshing on the first request within this interval of ID token expiry\. Gate limits the interval to half the token lifetime\. Use a positive duration in s, m, h or d\.

*Type:*
string matching the pattern \[1-9]\[0-9]{0,7}\[smhd]

*Default:*

```nix
"2m"
```

## services\.gate\.oidc\.providers\.\<name>\.sharedCallback

Register one callback for several hosts\. By default each host receives its own callback at ` /_gate/oidc/callback `\.

*Type:*
null or (submodule)

*Default:*

```nix
null
```

## services\.gate\.oidc\.providers\.\<name>\.sharedCallback\.host

Configured HTTPS virtual host that receives the shared callback\.

*Type:*
string

## services\.gate\.oidc\.providers\.\<name>\.sharedCallback\.path

Unique callback path on that host, outside the reserved ` /_gate/ ` prefix\.

*Type:*
string

## services\.gate\.oidc\.providers\.\<name>\.signingAlgorithm

Accepted signing algorithm for ID tokens from this provider\.

*Type:*
one of “RS256”, “ES256”

*Default:*

```nix
"RS256"
```

## services\.gate\.signedLinks

Named secrets for expiring download links\. Select a key with the route’s signedLink option\.

*Type:*
attribute set of (submodule)

*Default:*

```nix
{ }
```

## services\.gate\.signedLinks\.\<name>\.format

Read a raw secret or extract the secure link secret from an nginx set directive\.

*Type:*
one of “raw”, “nginx-set”

*Default:*

```nix
"raw"
```

## services\.gate\.signedLinks\.\<name>\.secretFile

Absolute path outside the Nix store to a signing secret loaded by systemd\.

*Type:*
string

## services\.gate\.supplementaryGroups

Extra groups for the Gate service, for example to reach an upstream Unix socket\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.transports

Reusable network bindings for listeners\. The names ip, tailscale, nebula and yggdrasil are reserved\.

*Type:*
attribute set of (submodule)

*Default:*

```nix
{ }
```

## services\.gate\.transports\.\<name>\.addresses

IPv4 or IPv6 addresses to bind on each interface, without brackets\. Required for device, optional for nebula (defaults to 0\.0\.0\.0)\. Omit for tailscale (dual stack) and yggdrasil (IPv6)\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.transports\.\<name>\.interfaces

Distinct Linux interfaces to bind\. Required for type device\. Other types derive their interface from NixOS\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.transports\.\<name>\.network

Override the Nebula network name\. By default Gate looks up the transport name in services\.nebula\.networks\. The network must be enabled with a fixed TUN device\. Only valid for type nebula\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.transports\.\<name>\.requiredForReadiness

Wait for every device and socket of listeners using this transport before notifying systemd\. By default missing devices retry in the background\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.transports\.\<name>\.type

Bind to explicit devices or use the kernel interface of an enabled NixOS network service\. Gate leaves network management to that service\.

*Type:*
one of “device”, “tailscale”, “nebula”, “yggdrasil”

*Default:*

```nix
"device"
```

## services\.gate\.upstreams

Named backend pools referenced by proxyTo\.

*Type:*
attribute set of (submodule)

*Default:*

```nix
{ }
```

## services\.gate\.upstreams\.\<name>\.connectTimeoutSeconds

Timeout in seconds for address resolution and for establishing a backend connection\.

*Type:*
positive integer, meaning >0

*Default:*

```nix
5
```

## services\.gate\.upstreams\.\<name>\.endpoints

Backend addresses in round-robin order\. Specify either address and port or a Unix socket\.

*Type:*
list of (submodule)

## services\.gate\.upstreams\.\<name>\.endpoints\.\*\.address

Backend hostname or IP address, without a scheme or port\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.upstreams\.\<name>\.endpoints\.\*\.port

TCP port of this backend\.

*Type:*
null or 16 bit unsigned integer; between 0 and 65535 (both inclusive)

*Default:*

```nix
null
```

## services\.gate\.upstreams\.\<name>\.endpoints\.\*\.unix

Absolute path to a Unix socket serving plain HTTP\. Omit address and port\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.upstreams\.\<name>\.hostHeader

Host header sent to the backend\. Empty preserves the client request authority\.

*Type:*
string

*Default:*

```nix
""
```

## services\.gate\.upstreams\.\<name>\.idleTimeoutSeconds

Read and write timeouts in seconds for ordinary upstream requests\.

*Type:*
positive integer, meaning >0

*Default:*

```nix
60
```

## services\.gate\.upstreams\.\<name>\.keepaliveTimeoutSeconds

Seconds to retain an unused backend connection for reuse after a request completes\.

*Type:*
positive integer, meaning >0

*Default:*

```nix
60
```

## services\.gate\.upstreams\.\<name>\.protocol

Protocol for connections from Gate to this pool, independent of the public listener\.

*Type:*
one of “http”, “https”

*Default:*

```nix
"http"
```

## services\.gate\.upstreams\.\<name>\.tls\.caFile

PEM trust bundle for the upstream\. Empty uses the default trust roots\.

*Type:*
string

*Default:*

```nix
""
```

## services\.gate\.upstreams\.\<name>\.tls\.serverName

Name used for TLS SNI and certificate verification\. Required for HTTPS and empty for HTTP\.

*Type:*
string

*Default:*

```nix
""
```

## services\.gate\.upstreams\.\<name>\.websocketIdleTimeoutSeconds

Read and write timeouts in seconds for upgraded WebSocket connections\.

*Type:*
positive integer, meaning >0

*Default:*

```nix
3600
```

## services\.gate\.virtualHosts

Sites keyed by lowercase canonical hostname\. Each host selects listeners, an access policy and routes\.

*Type:*
attribute set of (submodule)

*Default:*

```nix
{ }
```

## services\.gate\.virtualHosts\.\<name>\.access

Default policy for all routes on this host\. Use ` public ` or the name of an access policy\.

*Type:*
string

## services\.gate\.virtualHosts\.\<name>\.forceSSL

Redirect requests on the host’s HTTP listeners to its HTTPS origin\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.httpRedirectStatus

Status code for canonical host and HTTP-to-HTTPS redirects\.

*Type:*
one of 301, 302, 307, 308

*Default:*

```nix
308
```

## services\.gate\.virtualHosts\.\<name>\.listeners

Names of the listeners that serve this host\. Combining HTTP and HTTPS requires forceSSL\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.locations

Routes keyed by literal path\. Gate tries exact matches, then patterns, then the longest matching segment prefix\.

*Type:*
attribute set of (submodule)

*Default:*

```nix
{ }
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.access

Access policy for this route\. Null inherits the host policy\. Use ` public ` to allow anonymous requests\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.clientNetworks

Allowed client IP networks in CIDR notation\. An empty list allows any peer address\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.dropRequestHeaders

Header names to remove before applying upstreamOrigin and requestHeaders\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.excludePrefix

Skip this route when the path starts with any listed string and continue matching other routes\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.file

Serve a file below a fixed directory for GET and HEAD requests\.

*Type:*
null or (submodule)

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.file\.downloadNameParameter

Query parameter supplying an attachment filename\. Leave empty to serve the file inline\.

*Type:*
string

*Default:*

```nix
""
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.file\.relative

Path below the root\. Use ` {path} ` or regex captures such as ` $1 ` to select a file\.

*Type:*
string

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.file\.root

Directory containing the files\. The Gate service must be able to read it\.

*Type:*
non-empty string

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.match

Match a literal location exactly or as a path segment prefix\. Patterns always use their regex\.

*Type:*
one of “prefix”, “exact”

*Default:*

```nix
"prefix"
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.maxBodyBytes

Maximum request body size in bytes\. Zero disables the route limit\.

*Type:*
unsigned integer, meaning >=0

*Default:*

```nix
0
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.originPolicy

Check Origin against the public origin\. The default checks native OIDC WebSockets and methods other than GET, HEAD and OPTIONS\. The explicit modes check every request and differ on missing Origin\.

*Type:*
one of “default”, “same-origin”, “same-origin-or-absent”

*Default:*

```nix
"default"
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.passAuthorization

Preserve the client’s Authorization header on a protected route when the backend also authenticates requests\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.proxyTo

Name of the upstream pool to receive matching requests\. Choose exactly one of proxyTo, returnStatus, redirect or file\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.redirect

Redirect the client to another URL and preserve the request query string\.

*Type:*
null or (submodule)

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.redirect\.status

HTTP status for this redirect\. Use 307 or 308 to preserve the request method\.

*Type:*
one of 301, 302, 303, 307, 308

*Default:*

```nix
302
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.redirect\.target

Local path or absolute HTTP(S) URL with a fixed origin\. Use ` {path} ` and regex captures only in the path\. Omit the query and fragment\. Gate preserves the original query verbatim\.

*Type:*
non-empty string

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.rejectCrossSite

Reject requests marked ` cross-site ` by the Sec-Fetch-Site header\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.requestHeaders

Headers to set on the upstream request\. An empty value removes the header\.

*Type:*
attribute set of string

*Default:*

```nix
{ }
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.responseHeaders

Headers to set on proxied responses, local status replies and file responses\.

*Type:*
attribute set of string

*Default:*

```nix
{ }
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.returnStatus

Send an empty response with status 204 or a status from 400 through 599\.

*Type:*
null or signed integer

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.rewritePath

Replace the upstream path, overriding stripPrefix\. Use ` {path} ` or a regex capture such as ` $1 `\. Omit the query and fragment\. Gate preserves the original query verbatim\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.signedLink

Name of the signing key used to verify the ` md5 ` and ` expires ` query parameters\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.strictCookies

Set Secure, HttpOnly and SameSite=Strict on cookies returned by the upstream\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.stripPrefix

Remove the matched literal prefix before proxying\. The upstream path always starts with a slash\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.unauthenticated

Start login for eligible browser requests or always return 401 when the session is missing\.

*Type:*
one of “redirect”, “status401”

*Default:*

```nix
"redirect"
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.upstreamOrigin

Replace an existing Origin header when forwarding to the backend\. Empty leaves it unchanged\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.locations\.\<name>\.websocket

Allow HTTP/1\.1 WebSocket upgrades on this route\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.patterns

Regex routes tested in list order\. The first eligible match wins\. Each pattern supports the same actions as a location\.

*Type:*
list of (submodule)

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.access

Access policy for this route\. Null inherits the host policy\. Use ` public ` to allow anonymous requests\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.clientNetworks

Allowed client IP networks in CIDR notation\. An empty list allows any peer address\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.dropRequestHeaders

Header names to remove before applying upstreamOrigin and requestHeaders\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.excludePrefix

Skip this route when the path starts with any listed string and continue matching other routes\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.file

Serve a file below a fixed directory for GET and HEAD requests\.

*Type:*
null or (submodule)

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.file\.downloadNameParameter

Query parameter supplying an attachment filename\. Leave empty to serve the file inline\.

*Type:*
string

*Default:*

```nix
""
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.file\.relative

Path below the root\. Use ` {path} ` or regex captures such as ` $1 ` to select a file\.

*Type:*
string

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.file\.root

Directory containing the files\. The Gate service must be able to read it\.

*Type:*
non-empty string

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.match

Match a literal location exactly or as a path segment prefix\. Patterns always use their regex\.

*Type:*
one of “prefix”, “exact”

*Default:*

```nix
"prefix"
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.maxBodyBytes

Maximum request body size in bytes\. Zero disables the route limit\.

*Type:*
unsigned integer, meaning >=0

*Default:*

```nix
0
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.originPolicy

Check Origin against the public origin\. The default checks native OIDC WebSockets and methods other than GET, HEAD and OPTIONS\. The explicit modes check every request and differ on missing Origin\.

*Type:*
one of “default”, “same-origin”, “same-origin-or-absent”

*Default:*

```nix
"default"
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.passAuthorization

Preserve the client’s Authorization header on a protected route when the backend also authenticates requests\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.proxyTo

Name of the upstream pool to receive matching requests\. Choose exactly one of proxyTo, returnStatus, redirect or file\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.redirect

Redirect the client to another URL and preserve the request query string\.

*Type:*
null or (submodule)

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.redirect\.status

HTTP status for this redirect\. Use 307 or 308 to preserve the request method\.

*Type:*
one of 301, 302, 303, 307, 308

*Default:*

```nix
302
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.redirect\.target

Local path or absolute HTTP(S) URL with a fixed origin\. Use ` {path} ` and regex captures only in the path\. Omit the query and fragment\. Gate preserves the original query verbatim\.

*Type:*
non-empty string

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.regex

Rust regular expression matched against the normalized path\. Anchor it with ^ to match from the start\.

*Type:*
string

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.rejectCrossSite

Reject requests marked ` cross-site ` by the Sec-Fetch-Site header\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.requestHeaders

Headers to set on the upstream request\. An empty value removes the header\.

*Type:*
attribute set of string

*Default:*

```nix
{ }
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.responseHeaders

Headers to set on proxied responses, local status replies and file responses\.

*Type:*
attribute set of string

*Default:*

```nix
{ }
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.returnStatus

Send an empty response with status 204 or a status from 400 through 599\.

*Type:*
null or signed integer

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.rewritePath

Replace the upstream path, overriding stripPrefix\. Use ` {path} ` or a regex capture such as ` $1 `\. Omit the query and fragment\. Gate preserves the original query verbatim\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.signedLink

Name of the signing key used to verify the ` md5 ` and ` expires ` query parameters\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.strictCookies

Set Secure, HttpOnly and SameSite=Strict on cookies returned by the upstream\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.stripPrefix

Remove the matched literal prefix before proxying\. The upstream path always starts with a slash\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.unauthenticated

Start login for eligible browser requests or always return 401 when the session is missing\.

*Type:*
one of “redirect”, “status401”

*Default:*

```nix
"redirect"
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.upstreamOrigin

Replace an existing Origin header when forwarding to the backend\. Empty leaves it unchanged\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.patterns\.\*\.websocket

Allow HTTP/1\.1 WebSocket upgrades on this route\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.publicOrigin

Canonical scheme and hostname, including any nonstandard public port, without a trailing slash\. Used for redirects, origin checks and OIDC callbacks\.

*Type:*
string

## services\.gate\.virtualHosts\.\<name>\.redirectUnsafeMethods

Also redirect methods other than GET and HEAD for aliases and HTTP upgrades\. Otherwise Gate rejects them with 403\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.routing\.tablePrefixes

Compile these path subtrees as DFA tables instead of native Rust branches\. / selects the whole host\. /api covers /api and its descendants, never /apiary\. No location declaration is required\. If a host’s native selector exceeds the size limit, the build fails and suggests this option\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.serverAliases

Alternate hostnames that redirect to the canonical origin\. The TLS certificate must cover these names too\.

*Type:*
list of string

*Default:*

```nix
[ ]
```

## services\.gate\.virtualHosts\.\<name>\.tls\.files

Explicit certificate and key files for HTTPS when using an external certificate manager\.

*Type:*
null or (submodule)

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.tls\.files\.fullchainFile

PEM file containing the leaf certificate followed by its intermediate certificates\.

*Type:*
string

## services\.gate\.virtualHosts\.\<name>\.tls\.files\.keyFile

Absolute path outside the Nix store to the matching PEM private key\.

*Type:*
string

## services\.gate\.virtualHosts\.\<name>\.tls\.files\.readGroup

Group that grants the Gate service read access to the certificate and private key\.

*Type:*
null or string

*Default:*

```nix
null
```

## services\.gate\.virtualHosts\.\<name>\.tls\.tailscale

Fetch a certificate for this node’s MagicDNS name from tailscaled\. Enable Tailscale HTTPS certificates first\. Listener selection is independent\.

*Type:*
boolean

*Default:*

```nix
false
```

## services\.gate\.virtualHosts\.\<name>\.tls\.trustBundleFile

PEM trust roots for validating this host’s certificate at load time\. Empty uses system roots\.

*Type:*
string

*Default:*

```nix
""
```

## services\.gate\.virtualHosts\.\<name>\.tls\.useACMEHost

Name of a certificate in security\.acme\.certs\. Choose one of tls\.useACMEHost, tls\.files or tls\.tailscale for HTTPS\.

*Type:*
null or string

*Default:*

```nix
null
```
