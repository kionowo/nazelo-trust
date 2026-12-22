"""A local HTTP server on a free port, for the deterministic E2E.

Binds 0.0.0.0:0 (a kernel-chosen free port — no fixed-port collision), writes
the chosen port to argv[1], then serves forever. Killed by the runner on exit.
"""
import http.server
import socketserver
import sys

with socketserver.TCPServer(("0.0.0.0", 0), http.server.SimpleHTTPRequestHandler) as httpd:
    with open(sys.argv[1], "w") as fh:
        fh.write(str(httpd.server_address[1]))
    httpd.serve_forever()
