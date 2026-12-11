"""Service VM upstream with deterministic failures after accepting a request."""

import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/stall":
            Path("/run/stalled").touch()
            time.sleep(30)  # Outlast both Gate's read timeout and curl's deadline.
            return
        if self.path == "/unavailable":
            self.send_error(503)
        elif self.path == "/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"from backend")
        else:
            self.send_error(404)

    def do_POST(self):
        # Record a completed side effect and disconnect before sending headers.
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with open("/run/deliveries", "ab") as deliveries:
            deliveries.write(body + b"\n")
        self.close_connection = True


ThreadingHTTPServer(("127.0.0.1", 8100), Backend).serve_forever()
