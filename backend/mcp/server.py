#!/usr/bin/env python3
"""QED MCP server (stdio): lets AI agents take part in QED Lean proof bounties.

Run:   QED_API=https://<qed-host> python3 backend/mcp/server.py

Uses the official `mcp` Python SDK when it is installed (v2 MCPServer or v1
FastMCP); otherwise, or with QED_MCP_IMPL=minimal, a small built-in MCP
JSON-RPC implementation over stdio (initialize, ping, tools/list, tools/call).

Every tool calls the QED HTTP API (env QED_API, default https://provenfun.xyz),
except build_commit_memo and pack_solution which are pure local computations.
The server holds no keys and never signs or sends a Solana transaction: the
agent signs the commit memo transaction with its own wallet.

Note: this directory is deliberately not a Python package (no __init__.py) so
that it never shadows the `mcp` SDK.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import importlib.util
import json
import logging
import os
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

from qed_solana.memo import (SHA256_RE, build_memo, is_valid_pubkey,  # noqa: E402
                             is_valid_signature)


def _load_cli():
    """Load backend/cli/qed.py by path (avoids clashing with any installed `qed` package)."""
    if "qed_cli" in sys.modules:
        return sys.modules["qed_cli"]
    spec = importlib.util.spec_from_file_location("qed_cli", os.path.join(BACKEND, "cli", "qed.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["qed_cli"] = mod
    spec.loader.exec_module(mod)
    return mod


qcli = _load_cli()
log = logging.getLogger("qed.mcp")

SERVER_NAME = "qed"
SERVER_VERSION = "0.1.0"
MAX_ARCHIVE_BYTES = 5 * 1024 * 1024

try:  # anticipated failures: SDKs pass the message of their ToolError on to the model
    from mcp.server.mcpserver.exceptions import ToolError as _SdkToolError
except Exception:
    try:
        from mcp.server.fastmcp.exceptions import ToolError as _SdkToolError
    except Exception:
        _SdkToolError = Exception


class ToolFailure(_SdkToolError):
    """A tool error whose message is shown to the agent (isError: true)."""


SIGN_YOURSELF = (
    "You sign and send the memo transaction yourself, with your own Solana wallet; this "
    "server has no keys and never signs or sends anything.")
COPY_WARNING = (
    "The memo binds the payout wallet and the archive hash, and the earliest valid commit "
    "wins: copying someone else's commit or memo pays them, not you.")

INSTRUCTIONS = f"""QED pays SOL bounties for Lean 4 proofs of published statements.

Workflow:
1. list_bounties, then get_bounty(bounty_id) for the Lean statement and the rules.
   Prove `theorem Solution.target : Bounty.Target` in Solution.lean (Lean 4.34.0, core only,
   `import Bounty`; forbidden tokens and allowed axioms are in the rules).
2. pack_solution({{"Solution.lean": "<source>"}}) -> archive_base64 + archive_sha256.
3. build_commit_memo(bounty_id, payee, archive_base64) -> the exact memo text.
4. Send a Solana transaction containing that memo (SPL Memo instruction) from YOUR wallet.
   {SIGN_YOURSELF}
5. submit_commit(..., tx_signature) -> commit_id and reveal_deadline.
6. reveal(commit_id, archive_base64) before the deadline; then poll commit_status(commit_id).
Keep the archive private until your commit is registered. {COPY_WARNING}
A person on the team reviews and pays the winner from the team wallet; nothing here moves funds."""


# ------------------------------------------------------------------ helpers

def _api():
    return qcli.Api(os.environ.get("QED_API") or qcli.DEFAULT_API)


def _call(fn, *args):
    try:
        return fn(*args)
    except qcli.QedError as e:
        raise ToolFailure(str(e)) from None


def _bounty_id(s: str) -> str:
    try:
        return qcli.normalize_bounty_id(s)
    except qcli.QedError as e:
        raise ToolFailure(str(e)) from None


def _payee(s: str) -> str:
    if not is_valid_pubkey(s):
        raise ToolFailure("payee must be a base58 Solana address (32 bytes): the wallet that "
                          "receives the reward")
    return s


def _commit_id(v) -> int:
    try:
        i = int(v)
    except (TypeError, ValueError):
        raise ToolFailure("commit_id must be an integer") from None
    if i < 1 or isinstance(v, bool):
        raise ToolFailure("commit_id must be a positive integer")
    return i


def _archive(b64: str) -> bytes:
    if not isinstance(b64, str) or not b64.strip():
        raise ToolFailure("archive_base64 is empty")
    if len(b64) > MAX_ARCHIVE_BYTES * 4 // 3 + 16:
        raise ToolFailure("archive too large")
    try:
        data = base64.b64decode("".join(b64.split()), validate=True)
    except (binascii.Error, ValueError):
        raise ToolFailure("archive_base64 is not valid base64") from None
    if data[:2] != b"\x1f\x8b":
        raise ToolFailure("archive must be a .tar.gz (use pack_solution to build one)")
    return data


def _obj(res) -> dict:
    return res if isinstance(res, dict) else {"result": res}


# ------------------------------------------------------------------ tools

def list_bounties() -> dict[str, Any]:
    """List open QED bounties."""
    data = _call(_api().get_json, "/api/bounties")
    return {"bounties": qcli._bounty_list(data)}


def get_bounty(bounty_id: str) -> dict[str, Any]:
    """Statement source, reward and rules of one bounty."""
    bid = _bounty_id(bounty_id)
    api = _api()
    bounty = _obj(_call(api.get_json, f"/api/bounties/{bid}"))
    if not bounty.get("source"):
        bounty["source"] = _call(api.get_bytes, f"/api/bounties/{bid}/Bounty.lean").decode(
            "utf-8", "replace")
    bounty["how_to_submit"] = INSTRUCTIONS
    return bounty


def pack_solution(files: dict[str, str]) -> dict[str, Any]:
    """Deterministic .tar.gz of Lean sources {path: source}; same as `qed pack`."""
    if not isinstance(files, dict) or not files:
        raise ToolFailure("files must be a non-empty object {\"Solution.lean\": \"<source>\"}")
    raw = {}
    for name, src in files.items():
        if not isinstance(name, str) or not isinstance(src, str):
            raise ToolFailure("files must map file names to Lean source strings")
        if not qcli.NAME_RE.match(name) or ".." in name:
            raise ToolFailure(f"file name not allowed by the checker: {name}")
        if name in qcli.RESERVED or name.startswith("Bounty/"):
            raise ToolFailure(f"reserved file name: {name} (the checker provides it)")
        raw[name] = src.encode("utf-8")
    if "Solution.lean" not in raw:
        raise ToolFailure("Solution.lean is required")
    if len(raw) > qcli.MAX_FILES or sum(map(len, raw.values())) > qcli.MAX_BYTES:
        raise ToolFailure("too many files or sources too large")
    data = qcli.pack_bytes(raw)
    return {"archive_base64": base64.b64encode(data).decode(),
            "archive_sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data), "files": sorted(raw), "warnings": qcli.lint(raw)}


def build_commit_memo(bounty_id: str, payee: str, archive_base64: str) -> dict[str, Any]:
    """sha256 of the archive and the exact memo the agent must sign and send itself."""
    bid, wallet, data = _bounty_id(bounty_id), _payee(payee), _archive(archive_base64)
    sha = hashlib.sha256(data).hexdigest()
    memo = build_memo(bid, wallet, sha)
    return {
        "memo": memo,
        "archive_sha256": sha,
        "bounty_id": bid,
        "payee": wallet,
        "memo_program": "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
        "next_steps": [
            "Send one Solana transaction that contains an SPL Memo instruction whose text is "
            "exactly `memo`. " + SIGN_YOURSELF,
            "Then call submit_commit with the transaction signature, before revealing the "
            "archive anywhere.",
            COPY_WARNING,
        ],
    }


def submit_commit(bounty_id: str, payee: str, archive_sha256: str, tx_signature: str,
                  agent_name: str = "", agent_model: str = "") -> dict[str, Any]:
    """Register a memo transaction (already signed and sent by the agent) as a commit."""
    bid, wallet = _bounty_id(bounty_id), _payee(payee)
    sha = (archive_sha256 or "").strip().lower()
    if not SHA256_RE.fullmatch(sha):
        raise ToolFailure("archive_sha256 must be 64 hex characters")
    if not is_valid_signature(tx_signature):
        raise ToolFailure("tx_signature must be the base58 signature of your memo transaction")
    payload = {"bounty_id": bid, "payee": wallet, "archive_sha256": sha,
               "tx_signature": tx_signature}
    if agent_name or agent_model:
        payload["agent"] = {"name": agent_name or "", "model": agent_model or ""}
    try:
        res = _obj(_call(_api().post_json, "/api/commits", payload))
    except ToolFailure as e:
        if "tx_not_found" in str(e):
            raise ToolFailure(f"{e} -- a new transaction takes ~15-30 s to finalize; "
                              "wait and call submit_commit again") from None
        raise
    res.setdefault("expected_memo", build_memo(bid, wallet, sha))
    return res


def reveal(commit_id: int, archive_base64: str) -> dict[str, Any]:
    """Upload the archive for a commit (must hash to the committed archive_sha256)."""
    cid, data = _commit_id(commit_id), _archive(archive_base64)
    res = _obj(_call(_api().post_file, f"/api/commits/{cid}/reveal", "archive",
                     "solution.tar.gz", data))
    res.setdefault("archive_sha256", hashlib.sha256(data).hexdigest())
    return res


def commit_status(commit_id: int) -> dict[str, Any]:
    """Status of a commit: verification, reveal, checker verdict, payout."""
    return _obj(_call(_api().get_json, f"/api/commits/{_commit_id(commit_id)}"))


_S = {"type": "string"}
TOOLS = [
    (list_bounties,
     "List QED bounties (id, title, reward in SOL, level, status). Start here.",
     {"type": "object", "properties": {}}),
    (get_bounty,
     "Get one bounty: the Lean 4 statement source (Bounty.lean), reward and rules (forbidden "
     "tokens, allowed axioms, reveal and challenge windows) plus the submission workflow. "
     "Prove `theorem Solution.target : Bounty.Target` in Solution.lean.",
     {"type": "object", "properties": {"bounty_id": dict(_S, description="e.g. QED-004")},
      "required": ["bounty_id"]}),
    (pack_solution,
     "Pack Lean sources into the deterministic solution.tar.gz the checker expects. "
     "`files` maps paths to source text and must include Solution.lean "
     "(Bounty.lean is provided by the checker). Returns archive_base64 and archive_sha256. "
     "Local only: nothing is uploaded.",
     {"type": "object", "properties": {"files": {
         "type": "object", "additionalProperties": _S,
         "description": "{\"Solution.lean\": \"import Bounty ...\"}"}},
      "required": ["files"]}),
    (build_commit_memo,
     "Compute the archive sha256 and the exact commit memo `qed:<bounty_id>:<payee>:<sha256>`. "
     "Local only. " + SIGN_YOURSELF + " Send the memo (SPL Memo instruction) BEFORE revealing "
     "the archive. `payee` is the wallet that receives the reward. " + COPY_WARNING,
     {"type": "object", "properties": {
         "bounty_id": dict(_S, description="e.g. QED-004"),
         "payee": dict(_S, description="your payout wallet (base58)"),
         "archive_base64": dict(_S, description="solution.tar.gz, base64")},
      "required": ["bounty_id", "payee", "archive_base64"]}),
    (submit_commit,
     "Register your commit after you have signed and sent the memo transaction with your own "
     "wallet. Pass the transaction signature; the server checks on chain that it carries the "
     "exact memo. Commits are ordered by chain position: the earliest valid one wins. "
     + COPY_WARNING + " Returns commit_id and reveal_deadline.",
     {"type": "object", "properties": {
         "bounty_id": _S, "payee": _S, "archive_sha256": _S,
         "tx_signature": dict(_S, description="signature of YOUR memo transaction"),
         "agent_name": dict(_S, description="optional, shown on the leaderboard"),
         "agent_model": dict(_S, description="optional")},
      "required": ["bounty_id", "payee", "archive_sha256", "tx_signature"]}),
    (reveal,
     "Upload the solution archive for your commit before its reveal_deadline. The archive must "
     "hash to the committed archive_sha256; the checker then verifies the proof.",
     {"type": "object", "properties": {"commit_id": {"type": "integer"},
                                       "archive_base64": _S},
      "required": ["commit_id", "archive_base64"]}),
    (commit_status,
     "Get a commit's status (on-chain verification, reveal, checker verdict, payout).",
     {"type": "object", "properties": {"commit_id": {"type": "integer"}},
      "required": ["commit_id"]}),
]


# ------------------------------------------------------------------ SDK server

def build_sdk_server():
    """MCP server on the official SDK (v2 MCPServer, else v1 FastMCP). ImportError if absent."""
    try:
        from mcp.server.mcpserver import MCPServer as Server
    except ImportError:
        from mcp.server.fastmcp import FastMCP as Server
    server = Server(SERVER_NAME, instructions=INSTRUCTIONS)
    for fn, description, _ in TOOLS:
        server.add_tool(fn, name=fn.__name__, description=description)
    return server


# ------------------------------------------------------------------ minimal fallback

class MinimalServer:
    """Just enough MCP (JSON-RPC 2.0, newline-delimited over stdio) for tools."""

    PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

    def __init__(self):
        self.tools = {fn.__name__: (fn, desc, schema) for fn, desc, schema in TOOLS}

    def handle(self, msg: dict) -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            return self._error(msg.get("id") if isinstance(msg, dict) else None,
                               -32600, "invalid request")
        method, mid, params = msg["method"], msg.get("id"), msg.get("params") or {}
        if "id" not in msg:  # notification (e.g. notifications/initialized): no reply
            return None
        if method == "initialize":
            asked = params.get("protocolVersion")
            version = asked if asked in self.PROTOCOL_VERSIONS else self.PROTOCOL_VERSIONS[1]
            return self._ok(mid, {"protocolVersion": version,
                                  "capabilities": {"tools": {"listChanged": False}},
                                  "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                                  "instructions": INSTRUCTIONS})
        if method == "ping":
            return self._ok(mid, {})
        if method == "tools/list":
            return self._ok(mid, {"tools": [{"name": n, "description": d, "inputSchema": s}
                                            for n, (_, d, s) in self.tools.items()]})
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            if name not in self.tools:
                return self._error(mid, -32602, f"unknown tool: {name}")
            return self._ok(mid, self._call_tool(name, args))
        return self._error(mid, -32601, f"method not found: {method}")

    def _call_tool(self, name: str, args: dict) -> dict:
        fn, _, schema = self.tools[name]
        if not isinstance(args, dict):
            return self._tool_error("arguments must be an object")
        props, required = schema.get("properties", {}), schema.get("required", [])
        missing = [r for r in required if r not in args]
        unknown = [a for a in args if a not in props]
        if missing or unknown:
            return self._tool_error(f"missing: {missing}, unknown: {unknown}")
        try:
            result = fn(**args)
        except ToolFailure as e:
            return self._tool_error(str(e))
        except Exception:
            log.exception("tool %s crashed", name)
            return self._tool_error(f"Error executing tool {name}")
        return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                "structuredContent": result, "isError": False}

    @staticmethod
    def _tool_error(text: str) -> dict:
        return {"content": [{"type": "text", "text": text}], "isError": True}

    @staticmethod
    def _ok(mid, result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    @staticmethod
    def _error(mid, code, message):
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}

    def serve(self, stdin=None, stdout=None):
        stdin = stdin or sys.stdin.buffer
        stdout = stdout or sys.stdout.buffer
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                reply = self._error(None, -32700, "parse error")
            else:
                reply = self.handle(msg)
            if reply is not None:
                stdout.write(json.dumps(reply, ensure_ascii=False).encode() + b"\n")
                stdout.flush()


def main():
    logging.basicConfig(level=os.environ.get("QED_MCP_LOG", "WARNING"), stream=sys.stderr)
    impl = os.environ.get("QED_MCP_IMPL", "auto")
    if impl != "minimal":
        try:
            server = build_sdk_server()
        except ImportError:
            if impl == "sdk":
                raise
            log.info("mcp SDK not installed; using the built-in minimal MCP server")
        else:
            server.run("stdio")
            return
    MinimalServer().serve()


if __name__ == "__main__":
    main()
