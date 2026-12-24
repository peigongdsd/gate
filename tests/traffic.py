"""Exercise the host-facing transports and application contracts inside the VM."""

import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

from h2.connection import H2Connection
from h2.events import DataReceived, StreamEnded

ctx = ssl.create_default_context(cafile="/run/fixture/ca.pem")


def get(path, headers=None, host="app.test"):
    c = http.client.HTTPSConnection(host, 9443, context=ctx, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    return c, r


# The same alias names different canonical hosts on two disjoint listeners.
def check_alias(port, canonical, advertisement):
    with closing(
        http.client.HTTPSConnection("alias.test", port, context=ctx, timeout=10)
    ) as c:
        c.connect()
        ready.wait(timeout=10)
        for i in range(16):
            path = f"/x?q={i}%26y"
            c.request("GET", path)
            response = c.getresponse()
            assert response.status == 308, (port, response.status)
            assert response.getheader("Location") == f"https://{canonical}{path}"
            assert response.getheader("Alt-Svc") == advertisement
            assert response.read() == b""


# Keep both listeners busy in the same pool, reusing connections on each.
ready = Barrier(4)
with ThreadPoolExecutor(max_workers=4) as pool:
    jobs = [
        pool.submit(check_alias, *case)
        for case in [
            (9443, "legacy.test:9443", 'h3=":9443"; ma=86400'),
            (9446, "alternate.test:9446", None),
        ]
        * 2
    ]
    for job in jobs:
        job.result()

# The canonical authority can use a different port than the TCP socket.
# Exercise both a local reply and an upstream response on that listener.
for path, status in [("/api", 401), ("/strip/inspect", 200)]:
    c = http.client.HTTPSConnection("app.test", 9446, context=ctx, timeout=5)
    c.request("GET", path, headers={"Host": "APP.TEST:9443"})
    r = c.getresponse()
    assert r.status == status and r.getheader("Alt-Svc") is None
    c.close()

# A resumed connection must still reach the same host and enforce its policy.
for version in [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3]:
    client = ssl.create_default_context(cafile="/run/fixture/ca.pem")
    client.minimum_version = client.maximum_version = version
    previous = None
    for _ in range(2):
        with (
            socket.create_connection(("app.test", 9443), timeout=5) as tcp,
            client.wrap_socket(
                tcp, server_hostname="app.test", session=previous
            ) as tls,
        ):
            tls.sendall(
                b"GET /api HTTP/1.1\r\nHost: app.test:9443\r\nConnection: close\r\n\r\n"
            )
            response = http.client.HTTPResponse(tls)
            response.begin()
            assert response.status == 401
            response.read()
            assert tls.session_reused == (previous is not None), version
            previous = tls.session

c, r = get("/api", {"Host": "legacy.test:9443"})
assert r.status == 421
c.close()

for pool in ["trusted", "wrong-name", "wrong-ca"]:
    c, r = get("/" + pool + "/.well-known/openid-configuration")
    if pool == "trusted":
        assert r.status == 200 and json.load(r)["issuer"] == "https://id.test:9444"
    else:
        assert 500 <= r.status < 600, (pool, r.status)
    c.close()

expires = str(int(time.time()) + 120)


def signed_file(name):
    path = f"/files/{name}"
    digest = hashlib.md5((expires + path + "fixture-signing-key").encode()).digest()
    sig = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return f"{path}?filename=report.pdf&expires={expires}&md5={sig}"


sample = signed_file("sample.txt")
c, r = get(sample, {"Range": "bytes=2-5"})
assert (r.status, r.read()) == (206, b"cdef")
assert r.getheader("Content-Disposition") == "attachment; filename*=UTF-8''report%2Epdf"
assert "h3=" in r.getheader("Alt-Svc", "")
etag = r.getheader("ETag")
assert etag and r.getheader("Content-Range") == "bytes 2-5/10"
c.close()
for interval, expected, body, content_range in [
    ("-3", 206, b"hij", "bytes 7-9/10"),
    ("7-", 206, b"hij", "bytes 7-9/10"),
    ("8-99", 206, b"ij", "bytes 8-9/10"),
    ("0-1,5-6", 200, b"abcdefghij", None),
    ("10-", 416, b"", "bytes */10"),
    ("5-3", 416, b"", "bytes */10"),
]:
    c, r = get(sample, {"Range": "bytes=" + interval})
    assert (r.status, r.read(), r.getheader("Content-Range")) == (
        expected,
        body,
        content_range,
    ), interval
    c.close()
for validator in [etag, f'"old,tag", W/{etag}', "*"]:
    c, r = get(sample, {"If-None-Match": validator, "Range": "bytes=2-5"})
    assert (r.status, r.read(), r.getheader("ETag")) == (304, b"", etag)
    assert r.getheader("Cache-Control") == "private, max-age=60"
    assert r.getheader("Vary") == "Accept-Encoding"
    assert r.getheader("Content-Range") is None
    c.close()

for validator, status, body in [
    (etag, 206, b"cdef"),
    ("W/" + etag, 200, b"abcdefghij"),
    ('"old"', 200, b"abcdefghij"),
    ("Wed, 21 Oct 2015 07:28:00 GMT", 200, b"abcdefghij"),
]:
    c, r = get(sample, {"Range": "bytes=2-5", "If-Range": validator})
    assert (r.status, r.read()) == (status, body)
    c.close()

# Replace a same-size file, preserving its mtime. A stale resume must
# never combine the old prefix with the new suffix.
file = Path("/run/fixture/resume.txt")
file.write_bytes(b"first")
url = signed_file(file.name)
c, r = get(url)
old = r.getheader("ETag")
assert old and r.read() == b"first"
c.close()
replacement = file.with_suffix(".new")
replacement.write_bytes(b"other")
os.utime(replacement, ns=(file.stat().st_atime_ns, file.stat().st_mtime_ns))
replacement.replace(file)
for interval in ("2-", "99-"):
    c, r = get(url, {"Range": f"bytes={interval}", "If-Range": old})
    assert r.status == 200 and r.read() == b"other"
    assert r.getheader("ETag") != old and r.getheader("Content-Range") is None
    c.close()

with closing(
    http.client.HTTPSConnection("app.test", 9443, context=ctx, timeout=5)
) as c:
    c.request("HEAD", sample, headers={"Range": "bytes=2-5"})
    r = c.getresponse()
    assert (r.status, r.getheader("Content-Length"), r.read()) == (200, "10", b"")
    c.request("GET", sample)
    r = c.getresponse()
    assert (r.status, r.read()) == (200, b"abcdefghij")

with open("/run/fixture/large.bin", "rb") as fixture:
    payload = fixture.read()
for headers, status, expected in [
    ({}, 200, payload),
    ({"Range": "bytes=177-139999"}, 206, payload[177:140000]),
]:
    c, r = get(signed_file("large.bin"), headers)
    assert r.status == status and r.read() == expected
    c.close()

c, r = get("/files/sample.txt")
assert r.status == 403
c.close()
c, r = get("/strip/inspect?x=1")
assert json.load(r)["path"] == "/inspect?x=1"
c.close()
c, r = get("/inspect", host="legacy.test")
assert r.status == 302
c.close()
c, r = get(
    "/inspect",
    {
        "Cookie": "fixture-session=valid",
        "X-User": "unverified",
        "Authorization": "App fixture",
    },
    host="legacy.test",
)
legacy = json.load(r)
assert (
    r.status == 200
    and legacy["subject"] == "test-user"
    and legacy["issuer"] == "legacy"
    and legacy["user"] is None and legacy["email"] is None
    and legacy["authorization"] == "App fixture"
    and "renewed=yes" in r.getheader("Set-Cookie")
)
c.close()


def activity():
    # Observe edge over the second listener, keeping app.test's public port.
    with closing(http.client.HTTPSConnection("app.test", 9446, context=ctx, timeout=5)) as c:
        c.request("GET", "/metrics", headers={"Host": "app.test:9443"})
        r = c.getresponse()
        assert r.status == 200, r.status
        return {line.split()[0]: float(line.split()[1]) for line in r.read().decode().splitlines()
                if line and not line.startswith("#")}


def check_http2_idle_timeout():
    clients = 'gate_downstream_connections_active{listener="edge",transport="tcp"}'
    pending = 'gate_requests_in_flight{listener="edge"}'
    tls = ssl.create_default_context(cafile="/run/fixture/ca.pem")
    tls.set_alpn_protocols(["h2"])
    with socket.create_connection(("app.test", 9443), timeout=8) as tcp:
        with tls.wrap_socket(tcp, server_hostname="app.test") as sock:
            assert sock.selected_alpn_protocol() == "h2"
            h2 = H2Connection()
            h2.initiate_connection()

            def request(stream, path):
                h2.send_headers(stream, [
                    (":method", "GET"), (":scheme", "https"),
                    (":authority", "app.test:9443"), (":path", path),
                ], end_stream=True)

            # /inspect completes while /events stays silent for three seconds.
            request(1, "/events")
            request(3, "/inspect")
            request(5, "/events")
            sock.sendall(h2.data_to_send())
            ended = set()
            body = bytearray()
            streaming = set()
            sampled = False
            while chunk := sock.recv(65536):
                for event in h2.receive_data(chunk):
                    if isinstance(event, DataReceived) and event.stream_id in (1, 5):
                        if event.stream_id == 1:
                            body.extend(event.data)
                        if event.data:
                            streaming.add(event.stream_id)
                    if isinstance(event, StreamEnded):
                        ended.add(event.stream_id)
                        if ended == {1, 3, 5}:
                            # Reuse the socket after the quiet stream completes.
                            request(7, "/inspect")
                if not sampled and streaming == {1, 5} and ended == {3}:
                    sample = activity()
                    assert sample[clients] == 1 and sample[pending] == 2, sample
                    sampled = True
                if outgoing := h2.data_to_send():
                    sock.sendall(outgoing)
            # recv observes closure on the original socket. A missing idle
            # timeout would leave it open and fail the test with socket.timeout.
            assert ended == {1, 3, 5, 7} and b"data: last" in body, (ended, body)
            assert sampled


check_http2_idle_timeout()

# The listener has a 2s HTTP/1 idle timeout too. Reuse the original TLS
# socket across an auth denial and a proxied response, then wait for EOF.
with closing(http.client.HTTPSConnection("app.test", 9443, context=ctx, timeout=6)) as c:
    c.connect()
    original = c.sock
    for path, status in [("/api", 401), ("/inspect", 200)]:
        c.request("GET", path)
        r = c.getresponse()
        assert r.status == status
        r.read()
        assert c.sock is original
    sample = activity()
    assert sample['gate_downstream_connections_active{listener="edge",transport="tcp"}'] == 1
    assert sample['gate_requests_in_flight{listener="edge"}'] == 0
    assert original.recv(1) == b""

# A quiet active response can outlast the idle timeout.
t = time.monotonic()
c, r = get("/events")
assert r.readline() == b"data: first\n" and time.monotonic() - t < 2
assert b"data: last" in r.read()
c.close()
header_count = 'gate_upstream_response_header_duration_seconds_count{pool="app"}'
before_upgrade = activity()[header_count]
c, r = get(
    "/ws?frames",
    {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
        "Sec-WebSocket-Version": "13",
    },
)
assert r.status == 101 and r.fp.read(4) == bytes([0x81, 2]) + b"ok"
# Four masked 26-byte binary messages total 128 wire bytes, over the HTTP limit.
for _ in range(4):
    c.send(b"\x82\x9a" + os.urandom(30))
    assert r.fp.read(4) == b"\x81\x02ok"
assert activity()[header_count] == before_upgrade + 1
r.close()
c.close()

# Enabling WebSockets must preserve the HTTP body limit on this same route.
for size, status in ((120, 200), (121, 413)):
    with closing(http.client.HTTPSConnection("app.test", 9443, context=ctx, timeout=5)) as c:
        c.request("POST", "/ws", body=b"x" * size)
        assert c.getresponse().status == status

c = http.client.HTTPConnection("app.test", 9443, timeout=5)
c.request("GET", "/hello?q=2")
r = c.getresponse()
assert (r.status, r.getheader("Location")) == (307, "https://app.test:9443/hello?q=2")
c.close()
# Check query preservation and the inclusive body limit over TCP and HTTP/3.
for flag, version in [("--http1.1", "1.1"), ("--http2", "2"), ("--http3-only", "3")]:
    query = "?tag=one&tag=two&empty=&q=a%26b%3Fc%23d+e&next=/x?y"
    curl = ["curl", flag, "--cacert", "/run/fixture/ca.pem", "-sS", "--max-time", "10"]
    for source, target in [
        ("/inspect", "/inspect"),
        ("/strip/inspect", "/inspect"),
        ("/rewrite/item", "/inspect/item"),
    ]:
        reply = subprocess.check_output(
            curl
            + [
                "-w",
                "\n%{http_version} %{response_code}",
                "https://app.test:9443" + source + query,
            ]
        )
        body, result = reply.rsplit(b"\n", 1)
        assert result == f"{version} 200".encode(), (flag, source, result)
        assert json.loads(body)["path"] == target + query, (flag, source, body)
    location = subprocess.check_output(
        curl
        + [
            "-o",
            "/dev/null",
            "-w",
            "%{http_version} %{response_code} %header{location}",
            "https://app.test:9443/move/item" + query,
        ],
        text=True,
    )
    expected = f"{version} 302 https://docs.test:8443/guide/item{query}"
    assert location == expected, (location, expected)

    for size in (0, 4095, 4096, 4097):
        data = (bytes(range(256)) * 17)[:size]
        reply = subprocess.check_output(
            curl
            + [
                "--data-binary",
                "@-",
                "-w",
                "\n%{http_version} %{response_code}",
                "https://app.test:9443/echo",
            ],
            input=data,
        )
        body, result = reply.rsplit(b"\n", 1)
        status = 200 if size <= 4096 else 413
        assert result == f"{version} {status}".encode(), (flag, size, result)
        if status == 200:
            assert body == hashlib.sha256(data).hexdigest().encode(), (flag, size)

    # Combined request transform (path strip, query remove/set, header remove/set,
    # existing-Origin rewrite, and non-fabrication when Origin is absent) across H1/H2/H3.
    tx_url = "https://app.test:9443/tx-edit/inspect/items?id=7&utm_source=demo&%66ormat=xml&id=8"
    reply = subprocess.check_output(
        curl
        + [
            "-H", "X-Drop: bye",
            "-H", "X-Tenant: spoof-one",
            "-H", "X-Tenant: spoof-two",
            "-H", "Cookie: a=1",
            "-H", "Origin: https://app.test:9443",
            "-w", "\n%{http_version} %{response_code}",
            tx_url,
        ]
    )
    body, result = reply.rsplit(b"\n", 1)
    assert result == f"{version} 200".encode(), (flag, result)
    seen = json.loads(body)
    assert seen["path"] == "/inspect/items?id=7&id=8&format=json", (flag, seen)
    assert seen["headers"]["x-tenant"] == ["docs"], (flag, seen["headers"])
    assert "x-drop" not in seen["headers"], (flag, seen["headers"])
    assert "cookie" not in seen["headers"], (flag, seen["headers"])
    assert seen["headers"]["origin"] == ["https://upstream.internal"], (flag, seen["headers"])

    reply_no_origin = subprocess.check_output(
        curl
        + [
            "-H", "X-Drop: bye",
            "-w", "\n%{http_version} %{response_code}",
            tx_url,
        ]
    )
    body, result = reply_no_origin.rsplit(b"\n", 1)
    assert result == f"{version} 200".encode(), (flag, result)
    seen = json.loads(body)
    assert seen["path"] == "/inspect/items?id=7&id=8&format=json", (flag, seen)
    assert seen["headers"]["x-tenant"] == ["docs"], (flag, seen["headers"])
    assert "x-drop" not in seen["headers"], (flag, seen["headers"])
    assert "origin" not in seen["headers"], (flag, seen["headers"])


def inspect_hit_count():
    hits = Path("/run/fixture/inspect-hits")
    if not hits.exists():
        return 0
    return len(hits.read_text(encoding="utf-8").splitlines())


# Pool-scoped credentials at the same local CredentialId(0), with denial isolation.
before = inspect_hit_count()
for path in ("/cred-alpha?q=hi", "/cred-beta?q=hi"):
    c, r = get(path, host="legacy.test")
    assert r.status == 401, (path, r.status)
    r.read()
    c.close()
assert inspect_hit_count() == before, (before, inspect_hit_count())

c, r = get(
    "/cred-alpha?q=hi&drop=1",
    {"Cookie": "fixture-session=valid", "Authorization": "Basic spoof"},
    host="legacy.test",
)
assert r.status == 200, r.status
alpha = json.load(r)
c.close()
assert alpha["path"] == "/inspect/alpha?q=hi&api_key=alpha-tok%261%3D2", alpha
assert alpha["headers"]["authorization"] == ["Bearer alpha-tok&1=2"], alpha["headers"]

c, r = get(
    "/cred-beta?q=hi&%ZZ=bad",
    {"Cookie": "fixture-session=valid", "Authorization": "Basic spoof"},
    host="legacy.test",
)
assert r.status == 200, r.status
beta = json.load(r)
c.close()
assert beta["path"] == "/inspect/beta?api_key=beta-tok", beta
assert beta["headers"]["authorization"] == ["Token beta-tok"], beta["headers"]

# Malformed edited queries -> 400, oversized edited target -> 414 (zero upstream hits),
# and discard mode (pass = []) ignores malformed incoming names.
before = inspect_hit_count()
for bad in (
    "/tx-edit/inspect/items?=bad",
    "/tx-edit/inspect/items?%ZZ=1",
    "/tx-edit/inspect/items?a=1&%2=2",
):
    c, r = get(bad)
    assert r.status == 400, (bad, r.status)
    r.read()
    c.close()
# Incoming target is 16,383 bytes (< 16,384); after stripPrefix (-8) + "&format=json" (+12)
# the edited target is 16,387 bytes (> 16,384 -> 414 URI Too Long).
c, r = get("/tx-edit/inspect/items?a=" + ("x" * 16358))
assert r.status == 414, r.status
r.read()
c.close()
assert inspect_hit_count() == before, (before, inspect_hit_count())

c, r = get("/tx-discard?=bad&%ZZ&a=1")
assert r.status == 200, r.status
discarded = json.load(r)
c.close()
assert discarded["path"] == "/inspect/discard?mode=fixed", discarded

# Connection failover on a non-idempotent path rewrite: first resolved address ([::1]:8100)
# refuses connection, second (127.0.0.1:8100) succeeds; path is transformed exactly once.
before_hits = inspect_hit_count()
before_metrics = activity()
c, r = get("/tx-failover?k=1")
assert r.status == 200, r.status
failover = json.load(r)
c.close()
assert failover["path"] == "/inspect/v2/tx-failover?k=1", failover
assert inspect_hit_count() == before_hits + 1, (before_hits, inspect_hit_count())
after_metrics = activity()
connect_count = 'gate_upstream_connect_duration_seconds_count{pool="failover"}'
fresh_checkouts = 'gate_upstream_checkouts_total{pool="failover",kind="fresh"}'
assert after_metrics[connect_count] == before_metrics[connect_count] + 2, (
    before_metrics[connect_count],
    after_metrics[connect_count],
)
assert after_metrics[fresh_checkouts] == before_metrics[fresh_checkouts] + 1, (
    before_metrics[fresh_checkouts],
    after_metrics[fresh_checkouts],
)

# Combined typed request variable case across HTTP/1.1, HTTP/2 and HTTP/3.
curl_base = ["curl", "--cacert", "/run/fixture/ca.pem", "-sS", "--max-time", "10"]
protocols = [
    ("--http1.1", "1.1", "HTTP/1.1"),
    ("--http2", "2", "HTTP/2"),
    ("--http3-only", "3", "HTTP/3"),
]
before_vars = inspect_hit_count()
for flag, short, label in protocols:
    for route, expected_auth, expected_suffix in [
        (
            "vars-alpha",
            "Bearer alpha-tok&1=2",
            "api_key=alpha-tok%261%3D2&literal=keep-%24CLIENT_IP&source=127.0.0.1",
        ),
        (
            "vars-beta",
            "Token beta-tok",
            "api_key=beta-tok&source=127.0.0.1",
        ),
    ]:
        reply = subprocess.check_output(
            curl_base
            + [
                flag,
                "-H",
                "Cookie: fixture-session=valid",
                "-w",
                "\n%{http_version} %{response_code}",
                f"https://legacy.test:9443/{route}?q=$CLIENT_IP",
            ]
        )
        body, result = reply.rsplit(b"\n", 1)
        assert result == f"{short} 200".encode(), (flag, route, result)
        seen = json.loads(body)
        assert (
            seen["path"] == f"/inspect/{route}?q=$CLIENT_IP&{expected_suffix}"
        ), (flag, route, seen["path"])
        headers = seen["headers"]
        assert headers["authorization"] == [expected_auth], (flag, route, headers)
        assert headers["x-client-ip"] == ["127.0.0.1"], (flag, route, headers)
        if route == "vars-alpha":
            assert headers["x-peer-ip"] == ["127.0.0.1"], (flag, headers)
            assert (
                headers["x-client-port"] == headers["x-peer-port"]
                and headers["x-client-port"][0].isdigit()
            ), (flag, headers)
            assert headers["x-request-method"] == ["GET"], (flag, headers)
            assert headers["x-request-version"] == [label], (flag, headers)
            assert headers["x-host-name"] == ["legacy.test"], (flag, headers)
            assert headers["x-public-origin"] == ["https://legacy.test:9443"], (
                flag,
                headers,
            )
            assert headers["x-listener"] == ["edge"], (flag, headers)
            assert headers["x-request-port"] == ["9443"], (flag, headers)
            assert headers["x-request-host"] == ["legacy.test"], (flag, headers)
            assert headers["x-original-url"] == ["https://legacy.test:9443/vars-alpha"], (
                flag,
                headers,
            )
            assert headers["x-literal-header"] == [
                "pre-$CLIENT_IP-legacy.test"
            ], (flag, headers)
assert inspect_hit_count() == before_vars + 6, (
    before_vars,
    inspect_hit_count(),
)

# Denial and invalid request-derived headers must not reach the backend.
before_denied = inspect_hit_count()
reply = subprocess.check_output(
    curl_base
    + [
        "--http1.1",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "https://legacy.test:9443/vars-alpha?q=hi",
    ],
    text=True,
)
assert reply == "401", reply
reply = subprocess.check_output(
    curl_base
    + [
        "--http1.1",
        "-H",
        "Cookie: fixture-session=valid",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "https://legacy.test:9443/tx-invalid",
    ],
    text=True,
)
assert reply == "400", reply
assert inspect_hit_count() == before_denied, (before_denied, inspect_hit_count())

# IPv6 client and peer metadata use plain IP text without brackets.
before_v6 = inspect_hit_count()
reply = subprocess.check_output(
    curl_base
    + [
        "--http1.1",
        "--resolve",
        "legacy.test:9443:[::1]",
        "-H",
        "Cookie: fixture-session=valid",
        "-w",
        "\n%{http_version} %{response_code}",
        "https://legacy.test:9443/vars-alpha?q=$CLIENT_IP",
    ]
)
body, result = reply.rsplit(b"\n", 1)
assert result == b"1.1 200", result
seen = json.loads(body)
assert (
    seen["path"]
    == "/inspect/vars-alpha?q=$CLIENT_IP&api_key=alpha-tok%261%3D2&literal=keep-%24CLIENT_IP&source=%3A%3A1"
), seen["path"]
assert seen["headers"]["x-client-ip"] == ["::1"], seen["headers"]
assert seen["headers"]["x-peer-ip"] == ["::1"], seen["headers"]
assert inspect_hit_count() == before_v6 + 1, (before_v6, inspect_hit_count())

# Dynamic target and header output limit failures are local and hit-free.
before_limits = inspect_hit_count()
long_path = "a" * 9000
reply = subprocess.check_output(
    curl_base
    + [
        "--http1.1",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "https://app.test:9443/inspect/tx-dyn-long/" + long_path,
    ],
    text=True,
)
assert reply == "414", reply
reply = subprocess.check_output(
    curl_base
    + [
        "--http1.1",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "https://app.test:9443/tx-dyn-header/" + ("b" * 8500),
    ],
    text=True,
)
assert reply == "431", reply
assert inspect_hit_count() == before_limits, (before_limits, inspect_hit_count())

# Failover resolves variables and applies each edit once on the successful attempt.
before_vars_failover = inspect_hit_count()
before_vars_metrics = activity()
reply = subprocess.check_output(
    curl_base
    + [
        "--http1.1",
        "-w",
        "\n%{http_version} %{response_code}",
        "https://app.test:9443/vars-failover?k=1",
    ]
)
body, result = reply.rsplit(b"\n", 1)
assert result == b"1.1 200", result
seen = json.loads(body)
assert (
    seen["path"] == "/inspect/vars/vars-failover?k=1&source=127.0.0.1"
), seen["path"]
assert seen["headers"]["x-original-url"] == [
    "https://app.test:9443/vars-failover"
], seen["headers"]
assert seen["headers"]["x-literal-header"] == [
    "pre-$CLIENT_IP-app.test"
], seen["headers"]
assert inspect_hit_count() == before_vars_failover + 1, (
    before_vars_failover,
    inspect_hit_count(),
)
after_vars_metrics = activity()
vars_connect = 'gate_upstream_connect_duration_seconds_count{pool="vars-failover"}'
vars_checkouts = (
    'gate_upstream_checkouts_total{pool="vars-failover",kind="fresh"}'
)
assert after_vars_metrics.get(vars_connect, 0) == before_vars_metrics.get(
    vars_connect, 0
) + 2, (before_vars_metrics.get(vars_connect, 0), after_vars_metrics.get(vars_connect, 0))
assert after_vars_metrics.get(vars_checkouts, 0) == before_vars_metrics.get(
    vars_checkouts, 0
) + 1, (before_vars_metrics.get(vars_checkouts, 0), after_vars_metrics.get(vars_checkouts, 0))
