"""Service VM upstream with deterministic failures after accepting a request."""

import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Barrier


burst = Barrier(20)


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path in ("/peer", "/active", "/burst"):
            if self.path == "/active":
                time.sleep(4)
            elif self.path == "/burst":
                burst.wait(timeout=30)
            body = str(self.client_address[1]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/stall":
            Path("/run/stalled").touch()
            time.sleep(30)  # Outlast both Gate's read timeout and curl's deadline.
            return
        if self.path == "/unavailable":
            self.send_error(503)
        elif self.path == "/":
            self.send_response(200)
            body = b"from backend"
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)

    def do_POST(self):
        # Record a completed side effect and disconnect before sending headers.
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with open("/run/deliveries", "ab") as deliveries:
            deliveries.write(body + b"\n")
        self.close_connection = True


ThreadingHTTPServer(("127.0.0.1", 8100), Backend).serve_forever()
