# Stands in for tailscaled's LocalAPI certificate endpoint, which needs a real tailnet.
import http.server
import os
import pathlib
import pwd
import re
import socket
import socketserver
import struct

store = pathlib.Path("/run/fake-tailnet")
path = "/run/tailscale/tailscaled.sock"
permitted = {0}
if os.environ.get("TS_PERMIT_CERT_UID"):
    permitted.add(pwd.getpwnam(os.environ["TS_PERMIT_CERT_UID"]).pw_uid)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        uid = struct.unpack("3i", creds)[1]
        with open(store / "peers", "a") as log:
            log.write(f"{uid}\n")
        m = re.fullmatch(r"/localapi/v0/cert/([a-z0-9.-]+)\?type=pair(&.*)?", self.path)
        if m is None:
            return self.send_error(404)
        if uid not in permitted:
            return self.send_error(403)
        if not (store / f"{m[1]}.crt").exists():
            return self.send_error(503, "certificate pending")
        body = (store / f"{m[1]}.key").read_bytes() + (store / f"{m[1]}.crt").read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def address_string(self):
        return "local"


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    pass


if os.path.exists(path):
    os.unlink(path)
server = Server(path, Handler)
os.chmod(path, 0o666)
server.serve_forever()
