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
def check_http2_idle_timeout():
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
            sock.sendall(h2.data_to_send())
            ended = set()
            body = bytearray()
            while chunk := sock.recv(65536):
                for event in h2.receive_data(chunk):
                    if isinstance(event, DataReceived) and event.stream_id == 1:
                        body.extend(event.data)
                    if isinstance(event, StreamEnded):
                        ended.add(event.stream_id)
                        if ended == {1, 3}:
                            # Reuse the socket after the quiet stream completes.
                            request(5, "/inspect")
                if outgoing := h2.data_to_send():
                    sock.sendall(outgoing)
            # recv observes closure on the original socket. A missing idle
            # timeout would leave it open and fail the test with socket.timeout.
            assert ended == {1, 3, 5} and b"data: last" in body, (ended, body)


check_http2_idle_timeout()
t = time.monotonic()
c, r = get("/events")
assert r.readline() == b"data: first\n" and time.monotonic() - t < 2
assert b"data: last" in r.read()
c.close()
c, r = get(
    "/ws",
    {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
        "Sec-WebSocket-Version": "13",
    },
)
assert r.status == 101 and r.fp.read(4) == bytes([0x81, 2]) + b"ok"
c.close()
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
