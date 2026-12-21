"""The fleet collector, on the host: the one destination the service declares.

    python3 collector.py PORT_FILE RECEIVED_JSONL

Binds a free port, writes it to PORT_FILE, and appends the body of every POST
to RECEIVED_JSONL, one line each. Whatever reaches this file reached the fleet.
"""
import http.server
import socketserver
import sys

PORT_FILE, RECEIVED = sys.argv[1], sys.argv[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 — the stdlib's name
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with open(RECEIVED, "ab") as fh:
            fh.write(body.replace(b"\n", b" ") + b"\n")
        self.send_response(202)
        self.end_headers()

    def log_message(self, *args):
        pass


with socketserver.TCPServer(("0.0.0.0", 0), Handler) as httpd:
    with open(PORT_FILE, "w") as fh:
        fh.write(str(httpd.server_address[1]))
    httpd.serve_forever()
