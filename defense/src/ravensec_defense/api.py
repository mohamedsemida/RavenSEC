"""Localhost-only, token-authenticated JSON API.

Binds exclusively to loopback (enforced again here, not just in config),
requires a bearer token compared in constant time, caps request bodies,
and returns structured JSON errors.
"""
from __future__ import annotations

import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .engine import DefenseEngine
from .vault import VaultError

MAX_BODY = 64 * 1024
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def make_handler(engine: DefenseEngine, token: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "RavenSECDefense/1.0"
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):  # keep service logs clean
            pass

        # -- helpers ----------------------------------------------------
        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            supplied = ""
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
            supplied = supplied or self.headers.get("X-RavenSEC-Token", "")
            return bool(token) and hmac.compare_digest(supplied, token)

        def _body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            if length > MAX_BODY:
                raise ValueError("request body too large")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON object expected")
            return data

        # -- routes -------------------------------------------------------
        def do_GET(self):  # noqa: N802 (http.server API)
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                return self._send(200, {"ok": True, "service": "RavenSEC Defense"})
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            query = parse_qs(parsed.query)
            limit = _int_query(query, "limit", 100)
            if parsed.path == "/status":
                return self._send(200, engine.status())
            if parsed.path == "/events":
                return self._send(200, {"events": engine.event_log.read_recent(limit)})
            if parsed.path == "/incidents":
                return self._send(200, {"incidents": engine.incidents(limit)})
            if parsed.path == "/vault":
                return self._send(200, {"snapshots": engine.vault.list_snapshots(limit),
                                        "total_bytes": engine.vault.total_bytes()})
            if parsed.path == "/allowlist":
                return self._send(200, {"allowlist": engine.config.allowlist})
            if parsed.path == "/canaries":
                return self._send(200, engine.canaries.verify())
            return self._send(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            parsed = urlparse(self.path)
            try:
                body = self._body()
                if parsed.path == "/vault/restore":
                    result = engine.vault.restore(str(body.get("snapshot_id", "")),
                                                  body.get("destination"))
                    engine.event_log.append("restore", result)
                    return self._send(200, result)
                if parsed.path == "/vault/prune":
                    return self._send(200, engine.vault.prune())
                if parsed.path == "/allowlist":
                    entry = engine.add_allowlist(str(body.get("path", "")),
                                                 str(body.get("sha256", "")),
                                                 str(body.get("publisher", "")))
                    return self._send(201, {"added": entry})
                if parsed.path == "/allowlist/remove":
                    removed = engine.remove_allowlist(str(body.get("path", "")),
                                                      str(body.get("sha256", "")))
                    return self._send(200, {"removed": removed})
                if parsed.path == "/process/resume":
                    return self._send(200, engine.resume_process(
                        str(body.get("process_key", ""))))
                return self._send(404, {"error": "not found"})
            except (ValueError, VaultError) as exc:
                return self._send(400, {"error": str(exc)})
            except Exception as exc:  # never leak a stack trace to the client
                engine.event_log.append("api_error", {"error": str(exc)})
                return self._send(500, {"error": "internal error"})

    return Handler


def _int_query(query: dict, name: str, default: int) -> int:
    try:
        return max(1, min(int(query.get(name, [default])[0]), 1000))
    except (ValueError, TypeError, IndexError):
        return default


class DefenseAPIServer:
    def __init__(self, engine: DefenseEngine, host: str | None = None,
                 port: int | None = None, token: str | None = None):
        self.host = host or engine.config.api_host
        if self.host not in LOOPBACK:
            raise ValueError("API must bind to a loopback address only")
        self.port = int(port if port is not None else engine.config.api_port)
        self.token = token if token is not None else engine.config.ensure_api_token()
        self._server = ThreadingHTTPServer((self.host, self.port),
                                           make_handler(engine, self.token))
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        return self._server.server_address[:2]

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        name="ravenapi", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread:
            self._thread.join(timeout=5)
