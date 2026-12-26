#!/usr/bin/env python3
"""A web site for the end-to-end test: TLS on port 443, plain HTTP on 80.

GET /ip          the address the request came from
GET /blob/<n>    n bytes of a fixed pattern
POST /count      the number of bytes received, and their SHA-256
"""
import hashlib
import http.server
import ssl
import subprocess
import threading


def pattern(n):
    block = bytes((i * 7) % 253 for i in range(253 * 64))
    return (block * (n // len(block) + 1))[:n]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ip":
            self.answer(self.client_address[0].encode())
        elif self.path.startswith("/blob/"):
            self.answer(pattern(int(self.path[6:])))
        else:
            self.send_error(404)

    def do_POST(self):
        left = int(self.headers["Content-Length"])
        digest = hashlib.sha256()
        count = 0
        while left:
            piece = self.rfile.read(min(left, 65536))
            if not piece:
                break
            digest.update(piece)
            count += len(piece)
            left -= len(piece)
        self.answer(f"{count} {digest.hexdigest()}".encode())

    def log_message(self, *args):
        pass


subprocess.run(
    ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
     "-nodes", "-keyout", "/tmp/key.pem", "-out", "/tmp/cert.pem", "-days", "2",
     "-subj", "/CN=site.test", "-addext", "subjectAltName=DNS:site.test"],
    check=True, capture_output=True)
plain = http.server.ThreadingHTTPServer(("0.0.0.0", 80), Handler)
threading.Thread(target=plain.serve_forever, daemon=True).start()
secure = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/tmp/cert.pem", "/tmp/key.pem")
secure.socket = context.wrap_socket(secure.socket, server_side=True)
print("site ready", flush=True)
secure.serve_forever()
