"""Loopback-only laboratory. Never persist request bodies, edits or credentials."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import threading
import time

from . import engine, keys, scenarios

ROOT = Path(__file__).resolve().parent.parent
FILES = {"/": ("web/index.html", "text/html"),
         "/app.js": ("web/app.js", "text/javascript"),
         "/style.css": ("web/style.css", "text/css"),
         "/spec": ("docs/spec-v0.1.md", "text/plain")}
REQUEST_LIMIT = 32 * 1024 * 1024
IDLE = 30 * 60


class Lab:
    def __init__(self, key):
        self.key = key
        self.sessions = {}
        self.lock = threading.Lock()

    def expire(self):
        with self.lock:
            now = time.monotonic()
            expired = [token for token, (_, touched) in self.sessions.items()
                       if now-touched > IDLE]
            for token in expired:
                del self.sessions[token]

    def handle(self, path, data):
        engine.require(type(data) is dict)
        if path == "/api/verify":
            # Keep the original bytes (including duplicate JSON keys) until parsing.
            engine.require(type(data.get("credential")) is str and type(data.get("text")) is str)
            try:
                record = engine.loads(data["credential"].encode())
            except ValueError:
                record = None
            result = engine.verify(record, data["text"], public_key=data.get("public_key"),
                                   beacon_hash=data.get("beacon_hash"))
            if result["checks"]["chain"]:
                result["record"] = record
            return result
        if path == "/api/scene":
            name = data["name"]
            edits = scenarios.events(name)
            s = engine.Session(source="REPLAY")
            s.apply(edits)
            record = s.issue(self.key)
            body = scenarios.alter(s.text) if name == "tamper" else s.text
            return {"events": edits, "text": body, "record": record}
        with self.lock:
            if path == "/api/start":
                engine.require(len(self.sessions) < 32, "本机写作会话已满")
                s = engine.Session(data.get("beacon"))
                token = secrets.token_hex(32)
                self.sessions[token] = (s, time.monotonic())
                return {"token": token, "head": s.head, "beacon": s.header["beacon"],
                        "public_key": keys.public_hex(self.key)}
            token = data["token"]
            if path == "/api/close":
                self.sessions.pop(token, None)
                return {}
            engine.require(token in self.sessions, "会话已过期，请先下载正文再新建")
            s, _ = self.sessions[token]
            self.sessions[token] = (s, time.monotonic())
            count = len(s.steps)
            engine.require(type(data.get("count")) is int and data["count"] == count, "记录不同步，请先下载正文再新建")
            if path == "/api/edit":
                s.apply(data["events"])
                return {"steps": s.steps[count:], "summary": s.summary(), "head": s.head}
            if path == "/api/issue":
                engine.require(s.text == data["text"], "正文与已收到的编辑不一致，未签发")
                return {"record": s.issue(self.key)}
        raise ValueError("未知操作")


class Handler(BaseHTTPRequestHandler):
    server_version = "edel-03-witness"
    sys_version = ""

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(12)

    def respond(self, status, body, mime="application/json"):
        raw = body if isinstance(body, bytes) else engine.canonical(body)
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; base-uri 'none'; form-action 'none'; "
                         "object-src 'none'; frame-ancestors 'none'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(raw)

    def local(self):
        host = self.headers.get("Host")
        return host in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}")

    def do_GET(self):
        if not self.local() or self.path not in FILES:
            return self.respond(404, {"error": "无此资源"})
        name, mime = FILES[self.path]
        self.respond(200, (ROOT / name).read_bytes(), mime)

    def do_POST(self):
        if (not self.local() or self.headers.get("Origin") != "http://" + self.headers["Host"]
                or self.headers.get_content_type() != "application/json"
                or self.headers.get("X-Witness") != "1"):
            return self.respond(403, {"error": "仅允许本机同源请求"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= REQUEST_LIMIT:
                return self.respond(413, {"error": "请求过大或为空"})
            # The nested credential has its own stricter size limit.
            data = engine.loads(self.rfile.read(size), limit=REQUEST_LIMIT)
            result = self.server.lab.handle(self.path, data)
        except (ValueError, TypeError, KeyError, RecursionError, OverflowError) as exc:
            msg = str(exc) if type(exc) is ValueError and not exc.args[0].isascii() else "无法处理请求"
            return self.respond(400, {"error": msg})
        self.respond(200, result)


class LaboratoryServer(ThreadingHTTPServer):
    def __init__(self, port, key):
        self.lab = Lab(key)
        self.last_expiry = 0
        super().__init__(("127.0.0.1", port), Handler)

    def service_actions(self):
        if time.monotonic() - self.last_expiry > 15:
            self.lab.expire()
            self.last_expiry = time.monotonic()

    def handle_error(self, request, client_address):
        # A disconnected tab must not cause a traceback containing request data.
        pass


def serve(port=8765):
    key = keys.load_or_create(ROOT / ".witness" / "ed25519.key")
    with LaboratoryServer(port, key) as server:
        print(f"edel-03-witness · http://127.0.0.1:{server.server_port} · Ctrl+C 停止", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
