"""Runs backend/mcp/server.py as a subprocess over stdio against a fake QED API."""
import base64
import hashlib
import importlib.util
import io
import json
import os
import queue
import subprocess
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(os.path.dirname(HERE))
SERVER = os.path.join(BACKEND, "mcp", "server.py")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


fake_api = _load("fake_qed_api", os.path.join(BACKEND, "cli", "tests", "fake_qed_api.py"))
server_mod = _load("qed_mcp_server_under_test", SERVER)


def _sdk_available():
    try:
        server_mod.build_sdk_server()
        return True
    except ImportError:
        return False


IMPLS = [pytest.param("sdk", marks=pytest.mark.skipif(not _sdk_available(),
                                                      reason="mcp SDK not installed")),
         "minimal"]
TOOL_NAMES = {"list_bounties", "get_bounty", "pack_solution", "build_commit_memo",
              "submit_commit", "reveal", "commit_status"}


def b58(n):
    from qed_solana.memo import b58encode
    return b58encode(os.urandom(n))


class McpProc:
    def __init__(self, api_base, impl, extra_pythonpath=None):
        env = dict(os.environ, QED_API=api_base, QED_MCP_IMPL=impl, PYTHONUNBUFFERED="1")
        if extra_pythonpath:
            env["PYTHONPATH"] = extra_pythonpath
        self.p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                  cwd=os.path.dirname(BACKEND))
        self.q = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()
        self.next_id = 0

    def _pump(self):
        for line in self.p.stdout:
            self.q.put(json.loads(line))

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.p.stdin.write((json.dumps(msg) + "\n").encode())
        self.p.stdin.flush()

    def request(self, method, params=None, timeout=20):
        self.next_id += 1
        mid = self.next_id
        msg = {"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}
        self.p.stdin.write((json.dumps(msg) + "\n").encode())
        self.p.stdin.flush()
        while True:
            try:
                reply = self.q.get(timeout=timeout)
            except queue.Empty:
                raise AssertionError(f"no reply to {method}; stderr: {self.stderr()}")
            if reply.get("id") == mid:
                return reply

    def call(self, name, **arguments):
        reply = self.request("tools/call", {"name": name, "arguments": arguments})
        assert "result" in reply, reply
        res = reply["result"]
        if res.get("isError"):
            return None, res["content"][0]["text"]
        data = res.get("structuredContent") or json.loads(res["content"][0]["text"])
        return data, None

    def stderr(self):
        self.p.kill()
        return self.p.stderr.read().decode()[-2000:]

    def close(self):
        self.p.stdin.close()
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()


@pytest.fixture
def api():
    srv = fake_api.FakeQedApi()
    base = srv.start()
    yield srv, base
    srv.stop()


@pytest.fixture(params=IMPLS)
def mcp(request, api):
    proc = McpProc(api[1], request.param)
    init = proc.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": {"name": "pytest", "version": "0"}})
    assert init["result"]["protocolVersion"] == "2025-06-18"
    assert "tools" in init["result"]["capabilities"]
    assert "own" in init["result"]["instructions"]
    proc.notify("notifications/initialized")
    yield proc
    proc.close()


def test_tools_list(mcp):
    tools = {t["name"]: t for t in mcp.request("tools/list")["result"]["tools"]}
    assert set(tools) == TOOL_NAMES
    for t in tools.values():
        assert t["inputSchema"]["type"] == "object" and t["description"]
    memo_desc = tools["build_commit_memo"]["description"]
    assert "your own Solana wallet" in memo_desc and "never signs" in memo_desc
    assert "pays them, not you" in memo_desc
    assert "pays them, not you" in tools["submit_commit"]["description"]
    assert set(tools["submit_commit"]["inputSchema"]["required"]) == {
        "bounty_id", "payee", "archive_sha256", "tx_signature"}


def test_full_agent_flow(mcp, api):
    srv, _ = api
    data, err = mcp.call("list_bounties")
    assert err is None and data["bounties"][0]["id"] == "QED-004"

    data, err = mcp.call("get_bounty", bounty_id="QED-004")
    assert err is None and data["source"] == fake_api.SOURCE and data["rules"]["reveal_window_h"] == 2

    packed, err = mcp.call("pack_solution", files={
        "Solution.lean": "import Bounty\nnamespace Solution\ntheorem target : Bounty.Target := rfl\nend Solution\n"})
    assert err is None and packed["files"] == ["Solution.lean"]
    archive = base64.b64decode(packed["archive_base64"])
    assert hashlib.sha256(archive).hexdigest() == packed["archive_sha256"]

    payee, sig = b58(32), b58(64)
    n_before = len(srv.requests)
    memo, err = mcp.call("build_commit_memo", bounty_id="QED-004", payee=payee,
                         archive_base64=packed["archive_base64"])
    assert err is None
    assert memo["memo"] == f"qed:QED-004:{payee}:{packed['archive_sha256']}"
    assert len(srv.requests) == n_before  # local only: no API call

    commit, err = mcp.call("submit_commit", bounty_id="QED-004", payee=payee,
                           archive_sha256=memo["archive_sha256"], tx_signature=sig,
                           agent_name="pytest-agent", agent_model="none")
    assert err is None and commit["id"] == 1 and commit["memo"] == memo["memo"]
    body = json.loads(srv.requests[-1]["body"])
    assert body["agent"] == {"name": "pytest-agent", "model": "none"}
    assert body["tx_signature"] == sig

    res, err = mcp.call("reveal", commit_id=commit["id"], archive_base64=packed["archive_base64"])
    assert err is None and res["status"] == "revealed"
    assert srv.requests[-1]["headers"]["Content-Type"].startswith("multipart/form-data")

    status, err = mcp.call("commit_status", commit_id=1)
    assert err is None and status["status"] == "revealed"


def test_tool_errors_are_reported(mcp):
    _, err = mcp.call("submit_commit", bounty_id="QED-004", payee=b58(32),
                      archive_sha256="0" * 64, tx_signature="not-a-signature")
    assert "tx_signature" in err
    _, err = mcp.call("get_bounty", bounty_id="QED-999")
    assert "HTTP 404" in err
    _, err = mcp.call("reveal", commit_id=1, archive_base64="%%%")
    assert "base64" in err
    _, err = mcp.call("pack_solution", files={"Bounty.lean": "x"})
    assert "reserved" in err


def test_auto_mode_falls_back_without_sdk(api, tmp_path):
    """With no importable `mcp` SDK, the default (auto) mode serves the built-in implementation."""
    fake_pkg = tmp_path / "mcp"
    fake_pkg.mkdir()
    (fake_pkg / "__init__.py").write_text("raise ImportError('mcp SDK not installed')\n")
    proc = McpProc(api[1], "auto", extra_pythonpath=str(tmp_path))
    try:
        init = proc.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                           "clientInfo": {"name": "pytest", "version": "0"}})
        assert init["result"]["serverInfo"] == {"name": "qed", "version": "0.1.0"}
        assert len(proc.request("tools/list")["result"]["tools"]) == len(TOOL_NAMES)
        data, err = proc.call("list_bounties")
        assert err is None and data["bounties"][0]["id"] == "QED-004"
    finally:
        proc.close()


# ------------------------------------------------------------------ minimal server in-process

def test_minimal_server_protocol_edges():
    s = server_mod.MinimalServer()
    out = io.BytesIO()
    s.serve(io.BytesIO(b'not json\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
                       b'{"jsonrpc":"2.0","id":7,"method":"resources/list"}\n'
                       b'{"jsonrpc":"2.0","id":8,"method":"ping"}\n'
                       b'{"jsonrpc":"2.0","id":9,"method":"initialize",'
                       b'"params":{"protocolVersion":"1999-01-01"}}\n'), out)
    replies = [json.loads(x) for x in out.getvalue().splitlines()]
    assert replies[0]["error"]["code"] == -32700
    assert replies[1] == {"jsonrpc": "2.0", "id": 7,
                          "error": {"code": -32601, "message": "method not found: resources/list"}}
    assert replies[2] == {"jsonrpc": "2.0", "id": 8, "result": {}}
    assert replies[3]["result"]["protocolVersion"] in server_mod.MinimalServer.PROTOCOL_VERSIONS
    assert len(replies) == 4  # the notification got no reply


def test_minimal_server_argument_checks():
    s = server_mod.MinimalServer()
    r = s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "commit_status", "arguments": {"bogus": 1}}})
    assert r["result"]["isError"] and "commit_id" in r["result"]["content"][0]["text"]
