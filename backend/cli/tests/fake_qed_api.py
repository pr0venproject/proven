"""A tiny in-process stand-in for the QED HTTP API, used by the CLI and MCP tests.

Implements the contract the core app exposes:
  GET  /api/bounties
  GET  /api/bounties/{id}              (includes "source")
  GET  /api/bounties/{id}/Bounty.lean
  POST /api/commits                    {bounty_id, payee, archive_sha256, tx_signature, agent?}
  POST /api/commits/{id}/reveal        multipart field "archive"
  GET  /api/commits/{id}
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOURCE = "namespace Bounty\n\ndef Target : Prop := 1 + 1 = 2\n\nend Bounty\n"
BOUNTY = {
    "id": "QED-004", "slug": "004-example", "title": "Example bounty",
    "level": "M", "reward_sol": 3.0, "status": "open", "lean": "4.34.0",
    "summary": "an example statement",
    "statement_sha256": hashlib.sha256(SOURCE.encode()).hexdigest(),
    "rules": {"forbidden": ["sorry", "axiom"], "allowed_axioms": ["propext"],
              "time_limit_s": 3600, "reveal_window_h": 2, "challenge_window_h": 48},
}


class FakeQedApi:
    def __init__(self):
        self.requests: list[dict] = []
        self.commits: dict[int, dict] = {}
        self.fail_commit: tuple[int, str] | None = None  # (status, detail) to simulate errors
        self._srv = None

    # -- lifecycle
    def start(self) -> str:
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, obj=None, raw=None, ctype="application/json"):
                data = raw if raw is not None else json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def do_GET(self):
                api.requests.append({"method": "GET", "path": self.path,
                                     "headers": dict(self.headers)})
                api.handle_get(self)

            def do_POST(self):
                body = self._body()
                api.requests.append({"method": "POST", "path": self.path,
                                     "headers": dict(self.headers), "body": body})
                api.handle_post(self, body)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self._srv.server_port}"

    def stop(self):
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()

    # -- routes
    def handle_get(self, h):
        path = h.path.split("?")[0]
        if path == "/api/bounties":
            return h._send(200, [{k: v for k, v in BOUNTY.items() if k != "rules"}])
        if path == "/api/bounties/QED-004":
            return h._send(200, dict(BOUNTY, source=SOURCE))
        if path == "/api/bounties/QED-004/Bounty.lean":
            return h._send(200, raw=SOURCE.encode(), ctype="text/plain; charset=utf-8")
        m = re.fullmatch(r"/api/commits/(\d+)", path)
        if m and int(m.group(1)) in self.commits:
            return h._send(200, self.commits[int(m.group(1))])
        return h._send(404, {"detail": "not found"})

    def handle_post(self, h, body):
        path = h.path.split("?")[0]
        if path == "/api/commits":
            if self.fail_commit:
                return h._send(self.fail_commit[0], {"detail": self.fail_commit[1]})
            try:
                req = json.loads(body)
            except ValueError:
                return h._send(422, {"detail": "invalid JSON"})
            missing = [k for k in ("bounty_id", "payee", "archive_sha256", "tx_signature")
                       if k not in req]
            if missing:
                return h._send(422, {"detail": [{"loc": ["body", k], "msg": "field required"}
                                                for k in missing]})
            if req["bounty_id"] != "QED-004":
                return h._send(404, {"detail": "unknown bounty"})
            cid = len(self.commits) + 1
            memo = f"qed:{req['bounty_id']}:{req['payee']}:{req['archive_sha256']}"
            self.commits[cid] = {"id": cid, "index": cid, "bounty_id": req["bounty_id"],
                                 "payee": req["payee"], "archive_sha256": req["archive_sha256"],
                                 "tx_signature": req["tx_signature"], "memo": memo,
                                 "agent": req.get("agent"), "status": "committed",
                                 "reveal_deadline": "2026-12-13T05:00:00Z"}
            return h._send(201, self.commits[cid])
        m = re.fullmatch(r"/api/commits/(\d+)/reveal", path)
        if m:
            cid = int(m.group(1))
            if cid not in self.commits:
                return h._send(404, {"detail": "commit not found"})
            ctype = h.headers.get("Content-Type", "")
            msg = BytesParser(policy=HTTP).parsebytes(
                b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body)
            parts = {p.get_param("name", header="content-disposition"): p
                     for p in msg.iter_parts()} if msg.is_multipart() else {}
            if "archive" not in parts:
                return h._send(422, {"detail": "multipart field 'archive' required"})
            data = parts["archive"].get_payload(decode=True)
            sha = hashlib.sha256(data).hexdigest()
            if sha != self.commits[cid]["archive_sha256"]:
                return h._send(400, {"detail": "archive sha256 does not match the commit"})
            self.commits[cid]["status"] = "revealed"
            self.commits[cid]["archive_filename"] = parts["archive"].get_filename()
            return h._send(200, {"id": cid, "status": "revealed", "archive_sha256": sha})
        return h._send(404, {"detail": "not found"})
