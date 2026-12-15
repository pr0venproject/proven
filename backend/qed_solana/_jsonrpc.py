"""Minimal Solana JSON-RPC client with an injectable transport.

transport: callable(url: str, payload: dict) -> dict  (the decoded JSON-RPC response)
A transport signals HTTP-level failures by raising RpcError(status=..., transient=...);
any other exception it raises is treated as a transient network error.

Read-only by design: this module is only used for getTransaction and
getSignaturesForAddress. Nothing here signs or sends transactions.
"""
from __future__ import annotations

import itertools
import json
import os
import time
import urllib.error
import urllib.request

DEFAULT_RPC_URL = "https://api.mainnet-beta.solana.com"
DEFAULT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# JSON-RPC error codes worth retrying: block not available / node unhealthy /
# status not yet available / min context slot not reached / internal error,
# plus 429 that some providers put in the JSON body.
TRANSIENT_RPC_CODES = {-32004, -32005, -32014, -32016, -32603, 429}

_ids = itertools.count(1)


class RpcError(Exception):
    def __init__(self, message: str, *, status: int | None = None, code: int | None = None,
                 transient: bool = False):
        super().__init__(message)
        self.status = status
        self.code = code
        self.transient = transient


def default_rpc_url() -> str:
    return os.environ.get("QED_RPC_URL") or DEFAULT_RPC_URL


def urllib_transport(url: str, payload: dict, timeout: float = DEFAULT_TIMEOUT) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "User-Agent": "qed-solana/0.1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise RpcError(f"HTTP {e.code}", status=e.code, transient=e.code == 429 or e.code >= 500)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        reason = getattr(e, "reason", None) or e
        raise RpcError(f"network error: {type(reason).__name__}", transient=True)
    if len(body) > MAX_RESPONSE_BYTES:
        raise RpcError("RPC response too large")
    try:
        return json.loads(body)
    except ValueError:
        raise RpcError("RPC returned invalid JSON", transient=True)


def _redact(msg: str, rpc_url: str) -> str:
    # RPC URLs often carry an API key (?api-key=..., or in the path): never echo the URL or any secret in it.
    if not rpc_url:
        return msg
    msg = msg.replace(rpc_url, "<rpc_url>")
    from urllib.parse import parse_qsl, urlsplit
    try:
        u = urlsplit(rpc_url)
        secrets = [v for _, v in parse_qsl(u.query, keep_blank_values=False)]
        secrets += [seg for seg in u.path.split("/") if len(seg) >= 16]
        if u.password:
            secrets.append(u.password)
    except ValueError:
        secrets = []
    for sec in sorted({x for x in secrets if len(x) >= 8}, key=len, reverse=True):
        msg = msg.replace(sec, "<redacted>")
    return msg


def call(method: str, params: list, *, rpc_url: str | None = None, transport=None,
         retries: int = 2, backoff: float = 0.5, sleep=time.sleep):
    """Make one JSON-RPC call; return `result`. Retries transient failures, then raises RpcError."""
    url = rpc_url or default_rpc_url()
    send = transport or urllib_transport
    last: RpcError | None = None
    for attempt in range(max(0, retries) + 1):
        payload = {"jsonrpc": "2.0", "id": next(_ids), "method": method, "params": params}
        try:
            resp = send(url, payload)
            if not isinstance(resp, dict):
                raise RpcError("malformed RPC response")
            err = resp.get("error")
            if err is not None:
                code = err.get("code") if isinstance(err, dict) else None
                msg = err.get("message", "") if isinstance(err, dict) else str(err)
                raise RpcError(f"RPC error {code}: {_redact(str(msg), url)[:200]}",
                               code=code if isinstance(code, int) else None,
                               transient=code in TRANSIENT_RPC_CODES)
            if "result" not in resp:
                raise RpcError("malformed RPC response: no result")
            return resp["result"]
        except RpcError as e:
            e.args = (_redact(str(e), url),)
            last = e
            if not e.transient:
                raise
        except Exception as e:  # custom transports may raise anything (timeouts, resets, ...)
            last = RpcError(_redact(f"transport error: {type(e).__name__}: {e}", url)[:300],
                            transient=True)
        if attempt < retries:
            sleep(backoff * (2 ** attempt))
    assert last is not None
    raise last
