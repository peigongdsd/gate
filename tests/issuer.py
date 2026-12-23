"""Loopback-only OIDC fixture. Signs ID tokens and verifies PKCE and client authentication."""

import base64
import hashlib
import json
import os
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, utils

ISS = os.environ.get("ISSUER", "https://id.test:9444")
CLIENT = os.environ.get("CLIENT_ID", "gate")
ALG = os.environ.get("SIGNING_ALGORITHM", "RS256")
PORT = int(os.environ.get("ISSUER_PORT", "9444"))
CALLBACK = os.environ.get("CALLBACK_URI", "https://app.test:9443/_gate/oidc/callback")
root = Path("/run/fixture")
key = serialization.load_pem_private_key((root / "server.key").read_bytes(), None)
if ALG == "ES256":
    key = ec.generate_private_key(ec.SECP256R1())
transactions = {}
grants = {}
access_tokens = {}
grant_lock = threading.Lock()
# Only the renewal tests opt into short-lived tokens and controlled responses.
renewals = {
    "lost-team", "wrong-info", "narrowed", "reduced", "info-outage",
    "malformed-id", "null-scope",
    "rotate", "reuse", "groups", "revoked", "unavailable", "race",
    "other-subject", "bad-nonce", "missing-id", "shared", "disconnect", "socket",
    "changed-auth-time", "missing-azp", "no-groups", "bad-groups", "empty-groups",
}


def enc(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def integer(n):
    return enc(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def segment(obj):
    return enc(json.dumps(obj).encode())


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def answer(self, status, body, mime="application/json", headers=()):
        body = body.encode()
        self.send_response(status)
        self.send_header("content-type", mime)
        self.send_header("content-length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def parse_request(self):
        if not super().parse_request():
            return False
        if self.server.server_port == 9444:
            with (root / "issuer-requests").open("ab") as marker:
                marker.write(b"x")
        return True

    def do_GET(self):
        path = urlparse(self.path)
        q = parse_qs(path.query)
        if self.server.server_port == 8100 and path.path == "/oauth2/auth":
            if "fixture-session=valid" in self.headers.get("cookie", ""):
                self.answer(
                    202,
                    "",
                    headers=[
                        ("X-Auth-Request-User", "test-user"),
                        ("X-Auth-Request-Email", "tester@example.test"),
                        ("Set-Cookie", "renewed=yes; Path=/"),
                    ],
                )
            else:
                self.answer(401, "")
        elif self.server.server_port == 8100 and path.path.startswith("/inspect"):
            with grant_lock:
                with (root / "inspect-hits").open("a", encoding="utf-8") as hits:
                    hits.write(self.path + "\n")
            headers = {
                k.lower(): self.headers.get_all(k)
                for k in self.headers.keys()
            }
            self.answer(
                200,
                json.dumps(
                    dict(
                        path=self.path,
                        subject=self.headers.get("X-Gate-Subject"),
                        issuer=self.headers.get("X-Gate-Issuer"),
                        user=self.headers.get("X-User"),
                        email=self.headers.get("X-Email"),
                        authorization=self.headers.get("Authorization"),
                        peer=self.headers.get("X-Forwarded-For"),
                        cookie=self.headers.get("Cookie"),
                        origin=self.headers.get("Origin"),
                        headers=headers,
                    )
                ),
            )
        elif self.server.server_port == 8100 and path.path == "/bulk":
            self.answer(200, "x" * 131072, "application/octet-stream")
        elif self.server.server_port == 8100 and path.path == "/ws":
            accept = base64.b64encode(
                hashlib.sha1(
                    (
                        self.headers["Sec-WebSocket-Key"]
                        + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                    ).encode()
                ).digest()
            ).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.write(bytes([0x81, 2]) + b"ok")
            self.wfile.flush()
            self.close_connection = True
            if path.query == "frames":
                self.connection.settimeout(5)
                for _ in range(4):
                    frame = self.rfile.read(32)
                    assert len(frame) == 32 and frame[:2] == b"\x82\x9a"
                    self.wfile.write(b"\x81\x02ok")
                    self.wfile.flush()
        elif self.server.server_port == 8100 and path.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"data: first\n\n")
            self.wfile.flush()
            time.sleep(3)
            self.wfile.write(b"data: last\n\n")
            self.close_connection = True
        elif self.server.server_port == 8100:
            self.answer(
                200, self.headers.get("X-Gate-Subject", "anonymous"), "text/plain"
            )
        elif path.path == urlparse(ISS).path + "/.well-known/openid-configuration":
            if PORT == 9444 and (root / "fail-discovery").exists():
                with (root / "discovery-attempts").open("ab") as f:
                    f.write(b"x")
                time.sleep(0.25)
                self.answer(503, "")
                return
            if PORT == 9445 and (root / "hold-shared-discovery").exists():
                (root / "discovery-started").touch()
                deadline = time.monotonic() + 15
                while not (root / "release-discovery").exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
            self.answer(
                200,
                json.dumps(
                    dict(
                        issuer=ISS,
                        authorization_endpoint=ISS + "/authorize",
                        token_endpoint=ISS + "/token",
                        userinfo_endpoint=ISS + "/userinfo",
                        claims_parameter_supported=PORT == 9444,
                        jwks_uri=ISS + "/keys",
                        response_types_supported=["code"],
                        subject_types_supported=["public"],
                        id_token_signing_alg_values_supported=[ALG],
                    )
                ),
            )
        elif path.path == urlparse(ISS).path + "/userinfo":
            with grant_lock:
                entry = access_tokens.pop(self.headers.get("Authorization"), None)
            if entry is None:
                self.answer(401, "{}")
                return
            subject, generation = entry
            with (root / f"info-{subject}").open("ab") as marker:
                marker.write(b"x")
            if subject == "info-outage" and generation == 1:
                # Exceed the renewal deadline after rotating the grant.
                time.sleep(11)
                return
            if subject == "info-busy":
                self.answer(503, "{}")
                return
            if subject == "info-large":
                self.answer(200, json.dumps(dict(sub=subject, padding="x" * 262144)))
                return
            data = dict(sub=subject, office="HQ", teams=["auditors"], department="finance")
            if subject == "bad-sub" or (subject == "wrong-info" and generation):
                data["sub"] = "different"
            if subject == "owner" or (subject == "lost-team" and generation):
                del data["teams"]
            if subject == "mixed-team":
                data["teams"].append(1)
            self.answer(200, json.dumps(data))
        elif path.path == urlparse(ISS).path + "/keys":
            nums = key.public_key().public_numbers()
            if ALG == "ES256":
                public = dict(
                    kty="EC",
                    crv="P-256",
                    x=enc(nums.x.to_bytes(32, "big")),
                    y=enc(nums.y.to_bytes(32, "big")),
                )
            else:
                public = dict(kty="RSA", n=integer(nums.n), e=integer(nums.e))
            self.answer(
                200,
                json.dumps({"keys": [dict(public, kid="test", use="sig", alg=ALG)]}),
            )
        elif (
            path.path == urlparse(ISS).path + "/authorize"
            and q.get("client_id") == [CLIENT]
            and q.get("redirect_uri") == [CALLBACK]
            and q.get("code_challenge_method") == ["S256"]
        ):
            if PORT == 9444:
                assert set(q["scope"][0].split()) == {"openid", "profile", "teams"}
                assert json.loads(q["claims"][0]) == {
                    "id_token": {"department": None, "groups": None},
                    "userinfo": {"office": None, "teams": None},
                }
            else:
                assert "claims" not in q
            code = secrets.token_urlsafe(24)
            # Only the fixture issuer selects the synthetic browser identity.
            transactions[code] = (q, self.headers.get("X-Fixture-User", "verified-operator"))
            self.answer(
                302,
                "",
                headers=[
                    (
                        "location",
                        CALLBACK
                        + "?"
                        + urlencode({"code": code, "state": q["state"][0]}),
                    )
                ],
            )
        else:
            self.answer(404, "")

    def do_POST(self):
        if self.server.server_port == 8100:
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                body = bytearray()
                while True:
                    n = int(self.rfile.readline().split(b";")[0], 16)
                    if not n:
                        self.rfile.readline()
                        break
                    body += self.rfile.read(n)
                    self.rfile.read(2)
            else:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            assert "X-Final" not in self.headers
            self.answer(200, hashlib.sha256(body).hexdigest(), "text/plain")
            return
        q = parse_qs(self.rfile.read(int(self.headers["content-length"])).decode())
        if (urlparse(self.path).path != urlparse(ISS).path + "/token"
                or self.headers.get("Authorization")
                != "Basic " + base64.b64encode(f"{CLIENT}:fixture-pass".encode()).decode()):
            self.answer(401, '{}')
            return
        if q.get("grant_type") == ["authorization_code"]:
            tx, subject = transactions.pop(q.get("code", [""])[0], (None, None))
            if (
                not tx
                or enc(hashlib.sha256(q["code_verifier"][0].encode()).digest())
                != tx["code_challenge"][0]
                or q.get("redirect_uri") != [CALLBACK]
            ):
                self.answer(400, "{}")
                return
            tx["login_time"] = int(time.time())
            generation = 0
        elif q.get("grant_type") == ["refresh_token"]:
            with grant_lock:
                old = q["refresh_token"][0]
                grant = grants.get(old)
                if not grant:
                    self.answer(400, '{"error":"invalid_grant"}')
                    return
                tx, subject, generation = grant
                with (root / f"renewed-{subject}").open("ab") as f:
                    f.write(b"x")
                if subject == "unavailable" and (root / "issuer-down").exists():
                    self.answer(503, '{"error":"temporarily_unavailable"}')
                    return
                if subject != "reuse":
                    del grants[old]
            if subject == "revoked":
                self.answer(400, '{"error":"invalid_grant"}')
                return
            if subject in {"race", "disconnect"}:
                deadline = time.monotonic() + 8
                while not (root / f"release-{subject}").exists() and time.monotonic() < deadline:
                    time.sleep(0.025)
            if subject == "rotate":
                time.sleep(0.25)
        else:
            self.answer(400, "{}")
            return

        now = int(time.time())
        if subject == "token-busy":
            self.answer(503, "temporarily down", "text/plain")
            return
        response = dict(access_token="fixture", token_type="Bearer")
        if PORT == 9444:
            response["access_token"] = "fixture-access-" + secrets.token_urlsafe(20)
            with grant_lock:
                access_tokens["Bearer " + response["access_token"]] = (subject, generation)
            if (subject == "narrowed" and not generation) or (subject == "reduced" and generation):
                response["scope"] = "openid profile"
        ttl = 6 if subject == "no-grant" else 600
        if subject in renewals:
            if generation == 0 or subject in {"rotate", "reuse"}:
                ttl = 6
            grant = (tx, subject, generation + 1)
            with grant_lock:
                if generation and subject == "reuse":
                    grants[old] = grant
                else:
                    handle = "fixture-grant-" + secrets.token_urlsafe(32)
                    response["refresh_token"] = handle
                    grants[handle] = grant
        payload = dict(
            iss=ISS,
            sub=subject,
            aud=CLIENT,
            preferred_username="fixture-user",
            email="fixture@example.test",
            email_verified=True,
            iat=now,
            exp=now + ttl,
            nonce=tx["nonce"][0],
            groups=["employees", "operators"],
            department=["finance"] if subject == "bad-department" else "finance",
            teams=["auditors"],
        )
        if subject in {"shared", "changed-auth-time", "missing-azp"}:
            payload.update(azp=CLIENT, auth_time=tx["login_time"])
        if generation:
            if subject == "changed-auth-time":
                payload["auth_time"] += 1
            if subject == "missing-azp":
                del payload["azp"]
            if subject != "shared":
                del payload["nonce"]
            if subject == "other-subject":
                payload["sub"] = "different"
            if subject == "bad-nonce":
                payload["nonce"] = "wrong"
            if subject == "groups":
                payload["groups"] = ["admins"]
            elif subject == "no-groups":
                del payload["groups"]
            elif subject == "bad-groups":
                payload["groups"] = ["employees", "operators", 42]
            elif subject == "empty-groups":
                payload["groups"] = []
        msg = segment(dict(alg=ALG, kid="test")) + "." + segment(payload)
        if ALG == "ES256":
            r, s = utils.decode_dss_signature(
                key.sign(msg.encode(), ec.ECDSA(hashes.SHA256()))
            )
            signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            signature = key.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256())
        token = msg + "." + enc(signature)
        if not generation or subject != "missing-id":
            response["id_token"] = token
        if subject == "malformed-id" and generation:
            response["id_token"] = "invalid.invalid.invalid"
        if subject == "null-scope" and generation:
            response["scope"] = None
        if subject == "token-large":
            response["padding"] = "x" * (1024 * 1024)
        self.answer(200, json.dumps(response))


if PORT == 9444:
    ThreadingHTTPServer.request_queue_size = 128
    httpd = ThreadingHTTPServer(("127.0.0.1", 8100), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(root / "server.pem", root / "server.key")
server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
