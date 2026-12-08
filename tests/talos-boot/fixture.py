"""Expose only this test's machine config and local Tang fixture to QEMU slirp."""

import http.client
import http.server
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
upstream_port = int(sys.argv[2])


class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/worker.yaml" and (directory / "worker.yaml").is_file():
            self.reply(200, (directory / "worker.yaml").read_bytes(), "application/yaml")
        elif self.path.startswith("/adv/"):
            self.tang(b"")
        else:
            self.send_error(404)

    def do_POST(self):
        if not self.path.startswith("/rec/"):
            return self.send_error(404)
        if (directory / "tang-unavailable").exists():
            return self.send_error(503)
        size = int(self.headers["Content-Length"])
        if not 0 < size <= 8192:
            return self.send_error(400)
        self.tang(self.rfile.read(size))

    def tang(self, body):
        client = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=10)
        try:
            client.request(self.command, self.path, body, {"Content-Type": "application/jwk+json"})
            result = client.getresponse()
            self.reply(result.status, result.read(), result.getheader("Content-Type", "application/json"))
        finally:
            client.close()

    def reply(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body)


with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
    (directory / "fixture-port").write_text(str(server.server_port))
    server.serve_forever()
