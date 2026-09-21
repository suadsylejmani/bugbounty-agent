"""A tiny, self-contained web app for local testing.

Serves on 127.0.0.1 on an ephemeral port, in a background thread. It exists
only so the harness has something safe and local to point at — no external
traffic, ever. It deliberately contains one obvious access-control flaw (the
orders endpoint returns any order regardless of who asks) so the demo has a
real hypothesis to confirm.
"""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from collections.abc import Iterator

# Fake data. None of this is real; the "emails" are documentation-style.
_ORDERS = {
    "1001": {"order_id": 1001, "owner": "user-a", "item": "Jersey", "total": "$120"},
    "1002": {"order_id": 1002, "owner": "user-b", "item": "Cap", "total": "$35"},
}
_USERS = {
    "1001": {"id": 1001, "handle": "user-a", "email": "user-a@example.test"},
}


class _Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        self.send_header("server", "local-fixture/1.0")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, b"<html><body>local fixture app</body></html>", "text/html")
        elif path.startswith("/api/orders/"):
            oid = path.rsplit("/", 1)[-1]
            order = _ORDERS.get(oid)
            # The flaw: no ownership check. Any known id returns its data.
            if order is None:
                self._send(404, json.dumps({"error": "not found"}).encode())
            else:
                self._send(200, json.dumps(order).encode())
        elif path.startswith("/api/users/"):
            uid = path.rsplit("/", 1)[-1]
            user = _USERS.get(uid)
            self._send(200 if user else 404, json.dumps(user or {"error": "not found"}).encode())
        else:
            self._send(404, json.dumps({"error": "not found"}).encode())

    def log_message(self, *args: object) -> None:  # silence
        return


@contextmanager
def serve() -> Iterator[tuple[str, int]]:
    """Run the fixture app on an ephemeral loopback port for the block."""
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield host, port
    finally:
        server.shutdown()
        thread.join(timeout=2)


def demo_program_yaml(port: int) -> str:
    """A closed-scope program pinned to the fixture app's loopback origin."""
    return f"""
slug: demo-local
name: Local Demo App
platform: other
scope_model: closed
scope:
  defaults: {{schemes: [http], ports: [{port}]}}
  in_scope: ["127.0.0.1"]
policy:
  allowed_methods: [GET, HEAD, OPTIONS]
  allowed_schemes: [http]
  allowed_ports: [{port}]
  block_private_networks: false
  max_response_bytes: 1048576
  sensitive_path_patterns: ["/api/users/"]
rate_limit:
  requests_per_second: 50
  burst: 50
  hard_max_requests_per_second: 60
  max_concurrent_requests: 4
rules:
  summary: Local demo — read-only, loopback only.
  halt_conditions: [sensitive_data, compromised_account, command_execution]
  rules:
    - id: closed-scope
      title: Closed scope
      enforcement: automatic
      enforced_by: [scope_engine.default_deny]
"""
