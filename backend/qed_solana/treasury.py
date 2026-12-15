"""Read-only index of SOL movements of the treasury (Squads vault) for the transparency page.

index_treasury() walks getSignaturesForAddress (newest first) and fetches each
transaction with getTransaction (jsonParsed). For every successful transaction
that changed the lamport balance of `address` it emits

    {"signature", "slot", "block_time", "direction": "in"|"out", "lamports",
     "counterparty", "memo"}

The amount is the net change of `address` from meta.preBalances/postBalances,
so it is exact even for transfers made by CPI from a Squads vault. Failed
transactions are skipped (a vault PDA never pays fees). Payouts carry a memo
starting with "qed-payout:".

Unlike verify_commit_memo, index_treasury raises RpcError when the RPC keeps
failing: a silently partial transparency report would be misleading.
"""
from __future__ import annotations

import logging
import re
import time
from collections import defaultdict
from datetime import datetime, timezone

from ._jsonrpc import DEFAULT_TIMEOUT, RpcError, call, urllib_transport
from .memo import is_valid_pubkey
from .rpc import _all_instructions, account_keys, extract_memos

__all__ = ["index_treasury", "transparency_report", "memo_kind", "PAYOUT_PREFIX",
           "LAMPORTS_PER_SOL", "RpcError"]

log = logging.getLogger("qed_solana")

PAYOUT_PREFIX = "qed-payout:"
LAMPORTS_PER_SOL = 1_000_000_000
PAGE_SIZE = 1000  # getSignaturesForAddress maximum
_KIND_RE = re.compile(r"qed-([a-z0-9_]+):", re.ASCII)
_SIGLIST_MEMO_RE = re.compile(rb"\[(\d+)\] ")


def _memos_from_siglist(field) -> list[str]:
    """getSignaturesForAddress formats memos as '[len] text; [len] text'."""
    if not isinstance(field, str) or not field:
        return []
    raw, pos, out = field.encode("utf-8"), 0, []
    while pos < len(raw):
        m = _SIGLIST_MEMO_RE.match(raw, pos)
        if not m:
            return [field]
        start = m.end()
        end = start + int(m.group(1))
        if end > len(raw):
            return [field]
        out.append(raw[start:end].decode("utf-8", errors="replace"))
        pos = end + 2 if raw[end:end + 2] == b"; " else end
    return out


def _pick_memo(memos: list[str]) -> str | None:
    for m in memos:
        if m.startswith(PAYOUT_PREFIX):
            return m
    return "; ".join(memos) if memos else None


def _system_transfers(tx: dict):
    """(source, destination, lamports) for parsed system-program transfers, top-level and inner."""
    for ix in _all_instructions(tx):
        if not isinstance(ix, dict) or ix.get("program") != "system":
            continue
        parsed = ix.get("parsed")
        if not isinstance(parsed, dict):
            continue
        info, kind = parsed.get("info") or {}, parsed.get("type")
        if kind in ("transfer", "transferWithSeed"):
            src, dst = info.get("source"), info.get("destination")
        elif kind in ("createAccount", "createAccountWithSeed"):
            src, dst = info.get("source"), info.get("newAccount")
        elif kind == "withdrawNonceAccount":
            src, dst = info.get("nonceAccount"), info.get("destination")
        else:
            continue
        lamports = info.get("lamports")
        if isinstance(lamports, int) and src and dst:
            yield src, dst, lamports


def _counterparty(tx, address, direction, keys, pre, post) -> str | None:
    totals = defaultdict(int)
    for src, dst, lamports in _system_transfers(tx):
        if direction == "in" and dst == address and src != address:
            totals[src] += lamports
        elif direction == "out" and src == address and dst != address:
            totals[dst] += lamports
    if totals:
        return max(totals.items(), key=lambda kv: kv[1])[0]
    # Fallback: the account whose balance moved most in the opposite direction.
    best, best_delta = None, 0
    for k, a, b in zip(keys, pre, post):
        if k == address or not isinstance(a, int) or not isinstance(b, int):
            continue
        d = b - a
        if (direction == "in" and d < best_delta) or (direction == "out" and d > best_delta):
            best, best_delta = k, d
    return best


def _classify(address: str, sig_info: dict, tx: dict) -> dict | None:
    meta = tx.get("meta") if isinstance(tx, dict) else None
    if not isinstance(meta, dict) or meta.get("err") is not None:
        return None
    keys = account_keys(tx)
    pre, post = meta.get("preBalances") or [], meta.get("postBalances") or []
    if address not in keys:
        return None
    i = keys.index(address)
    if i >= len(pre) or i >= len(post):
        return None
    delta = post[i] - pre[i]
    if delta == 0:
        return None
    direction = "in" if delta > 0 else "out"
    memos = extract_memos(tx) or _memos_from_siglist(sig_info.get("memo"))
    return {
        "signature": sig_info.get("signature"),
        "slot": tx.get("slot", sig_info.get("slot")),
        "block_time": tx.get("blockTime", sig_info.get("blockTime")),
        "direction": direction,
        "lamports": abs(delta),
        "counterparty": _counterparty(tx, address, direction, keys, pre, post),
        "memo": _pick_memo(memos),
    }


def index_treasury(address: str, rpc_url=None, transport=None, limit=1000, *,
                   commitment: str = "finalized", retries: int = 2, backoff: float = 0.5,
                   timeout: float = DEFAULT_TIMEOUT) -> list[dict]:
    """SOL movements of `address` over its last `limit` signatures, newest first."""
    if not is_valid_pubkey(address):
        raise ValueError(f"bad treasury address {address!r}")
    if not isinstance(limit, int) or limit <= 0:
        return []
    send = transport or (lambda url, payload: urllib_transport(url, payload, timeout))
    kw = dict(rpc_url=rpc_url, transport=send, retries=retries, backoff=backoff)

    sigs: list[dict] = []
    before = None
    while len(sigs) < limit:
        opts = {"limit": min(PAGE_SIZE, limit - len(sigs)), "commitment": commitment}
        if before:
            opts["before"] = before
        page = call("getSignaturesForAddress", [address, opts], **kw)
        if not isinstance(page, list):
            raise RpcError("malformed getSignaturesForAddress response")
        page = [p for p in page if isinstance(p, dict) and isinstance(p.get("signature"), str)]
        sigs.extend(page)
        if len(page) < opts["limit"]:
            break
        before = page[-1]["signature"]

    events = []
    for info in sigs:
        if info.get("err") is not None:
            continue
        tx = call("getTransaction", [info["signature"], {
            "encoding": "jsonParsed", "maxSupportedTransactionVersion": 0,
            "commitment": commitment}], **kw)
        if tx is None:
            log.warning("treasury: transaction %s not returned by RPC; skipped", info["signature"])
            continue
        ev = _classify(address, info, tx)
        if ev:
            events.append(ev)
    return events


def memo_kind(memo: str | None) -> str:
    """'payout' for qed-payout:..., '<word>' for other qed-<word>:..., 'other', or 'untagged'."""
    if not memo:
        return "untagged"
    if memo.startswith(PAYOUT_PREFIX):
        return "payout"
    m = _KIND_RE.match(memo)
    return m.group(1) if m else "other"


def _parse_payout_memo(memo: str) -> tuple[str | None, int | None]:
    parts = memo[len(PAYOUT_PREFIX):].split(":")
    bounty = parts[0] if len(parts) == 2 and re.fullmatch(r"QED-[0-9]{3}", parts[0]) else None
    commit = int(parts[1]) if bounty and parts[1].isascii() and parts[1].isdigit() else None
    return bounty, commit


def _sol(lamports: int) -> float:
    return lamports / LAMPORTS_PER_SOL


def transparency_report(events: list[dict]) -> dict:
    """Totals in/out, breakdown by memo kind, list of payouts and of untagged outflows."""
    total_in = total_out = 0
    count_in = count_out = 0
    by_kind: dict[str, dict] = {}
    payouts, untagged_out = [], []
    last_activity = None
    for ev in events:
        lamports = int(ev.get("lamports") or 0)
        kind = memo_kind(ev.get("memo"))
        k = by_kind.setdefault(kind, {"count": 0, "in_lamports": 0, "out_lamports": 0})
        k["count"] += 1
        if ev.get("direction") == "in":
            total_in += lamports
            count_in += 1
            k["in_lamports"] += lamports
        elif ev.get("direction") == "out":
            total_out += lamports
            count_out += 1
            k["out_lamports"] += lamports
            if kind == "payout":
                bounty, commit = _parse_payout_memo(ev["memo"])
                payouts.append({"bounty_id": bounty, "commit_id": commit,
                                "payee": ev.get("counterparty"), "lamports": lamports,
                                "sol": _sol(lamports), "signature": ev.get("signature"),
                                "block_time": ev.get("block_time")})
            else:
                untagged_out.append(ev.get("signature"))
        bt = ev.get("block_time")
        if isinstance(bt, int) and (last_activity is None or bt > last_activity):
            last_activity = bt
    return {
        "total_in_lamports": total_in,
        "total_out_lamports": total_out,
        "net_lamports": total_in - total_out,
        "total_in_sol": _sol(total_in),
        "total_out_sol": _sol(total_out),
        "net_sol": _sol(total_in - total_out),
        "count_in": count_in,
        "count_out": count_out,
        "by_kind": by_kind,
        "payouts": payouts,
        "outflows_without_payout_memo": untagged_out,
        "last_activity": last_activity,
        "last_updated": datetime.fromtimestamp(int(time.time()), timezone.utc)
                                .strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
