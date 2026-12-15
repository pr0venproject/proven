"""Append-only, hash-chained journal of everything QED-1 does, and its public mirror.

data/attempts.jsonl          private, full entries (including the code of every attempt)
data/public/attempts.jsonl   the same entries, redacted: code of a proof that is not revealed yet is removed
data/public/qed1.json        summary for the QED-1 page (status, counters, per-bounty table, latest entries)

Chain: hash = sha256(prev_hash + canonical JSON of the entry without `code`, `code_hidden` and `hash`).
Code is covered through `code_sha256`, so a redacted entry still verifies (`code_hidden` is only the
public marker that replaces the code until reveal), and once the code is published anyone can check
it against the hash that was public all along.

Several processes write it (the running agent, and the operator's `reveal` / `reset` commands), so
every write takes a file lock and first re-reads any lines another process appended.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
PUBLIC_RECENT = 80
# kept in the private journal only: never published, not part of the hash chain
PRIVATE = ("model", "provider")
# never part of the hash: the code itself (covered by code_sha256), the public "code_hidden" marker, the hash
UNHASHED = ("code", "code_hidden", "hash")


def canonical(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(prev: str, e: dict) -> str:
    body = {k: v for k, v in e.items() if k not in UNHASHED + PRIVATE}
    return hashlib.sha256(prev.encode() + canonical(body)).hexdigest()


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write(path: Path, data: bytes):
    """Write a whole file in one step. Each call has its own temp file, so two writers never collide."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def _ends_cleanly(path: Path) -> bool:
    """True if the file is missing, empty, or ends with a line feed."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            if f.tell() == 0:
                return True
            f.seek(-1, os.SEEK_END)
            return f.read(1) == b"\n"
    except FileNotFoundError:
        return True


def jsonl(e: dict) -> str:
    """One JSONL line. U+2028/U+2029 are escaped: they are valid inside JSON strings, but many line readers
    (Python's str.splitlines among them) treat them as line breaks."""
    return json.dumps(e, ensure_ascii=False).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029") + "\n"


class Journal:
    def __init__(self, data_dir: Path, clock=time.time):
        self.dir = Path(data_dir)
        self.pub = self.dir / "public"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.pub.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "attempts.jsonl"
        self.lock_path = self.dir / "attempts.lock"
        self.clock = clock
        self.entries: list[dict] = []
        self._read_bytes = 0
        self.head = GENESIS
        self.refresh()

    def refresh(self) -> None:
        """Pick up entries another process appended since we last read (complete lines only)."""
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return
        if size <= self._read_bytes:
            return
        with open(self.path, "rb") as f:
            f.seek(self._read_bytes)
            chunk = f.read(size - self._read_bytes)
        end = chunk.rfind(b"\n") + 1                     # a line still being written is read next time
        for line in chunk[:end].decode("utf-8").split("\n"):      # LF only: never splitlines()
            if line.strip():
                self.entries.append(json.loads(line))
        self._read_bytes += end
        self.head = self.entries[-1]["hash"] if self.entries else GENESIS

    def _locked(self):
        # read-only is enough for flock, so the lock works whichever user (agent or root operator) made the file
        fd = os.open(self.lock_path, os.O_RDONLY | os.O_CREAT, 0o644)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return os.fdopen(fd)

    # ----------------------------------------------------------- writing

    def append(self, e: dict) -> dict:
        lock = self._locked()
        try:
            self.refresh()
            self._set_aside_broken_tail()
            return self._append(e)
        finally:
            lock.close()                                  # closing releases the lock

    def _set_aside_broken_tail(self) -> None:
        """Under the lock nobody else is writing, so bytes after the last complete line are what is left of
        an interrupted write. Keep them in a side file and cut them off, so the next entry starts a clean line."""
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return
        if size <= self._read_bytes:
            return
        with open(self.path, "rb+") as f:
            f.seek(self._read_bytes)
            tail = f.read()
            side = self.dir / f"attempts.broken-{int(self.clock())}.bin"
            side.write_bytes(tail)
            f.truncate(self._read_bytes)
        logging.getLogger("qed1.journal").warning("journal ended with an unfinished line (%s bytes): moved to %s",
                                                  len(tail), side.name)

    def _append(self, e: dict) -> dict:
        e = dict(e)
        e["seq"] = len(self.entries) + 1
        e["ts"] = iso(self.clock())
        e["prev"] = self.head
        if "code" in e and e["code"] is not None:
            e["code_sha256"] = hashlib.sha256(e["code"].encode("utf-8")).hexdigest()
        e["hash"] = entry_hash(self.head, e)
        line = jsonl(e).encode("utf-8")
        with open(self.path, "ab") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        self._read_bytes += len(line)
        self.entries.append(e)
        self.head = e["hash"]
        pub = self.pub / "attempts.jsonl"
        if _ends_cleanly(pub):
            with open(pub, "a", encoding="utf-8") as f:
                f.write(jsonl(self.redact(e)))
        else:                                             # an interrupted write left a fragment: never append to it
            self._rebuild_public_log()
        return e

    def _rebuild_public_log(self) -> None:
        data = "".join(jsonl(self.redact(e)) for e in self.entries)
        _atomic_write(self.pub / "attempts.jsonl", data.encode("utf-8"))

    def rewrite_public_log(self):
        lock = self._locked()
        try:
            self.refresh()
            self._rebuild_public_log()
        finally:
            lock.close()

    # ----------------------------------------------------------- reading

    def revealed(self) -> set[str]:
        return {e["bounty"] for e in self.entries if e.get("type") == "revealed"}

    def redact(self, e: dict) -> dict:
        """The winning code stays private until the bounty is revealed; everything else is public."""
        out = {k: v for k, v in e.items() if k not in PRIVATE}
        if e.get("type") == "attempt" and e.get("outcome") == "proved" and e.get("bounty") not in self.revealed():
            out.pop("code", None)
            out["code_hidden"] = "until reveal"
        return out

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        for i, e in enumerate(self.entries, 1):
            if e.get("seq") != i or e.get("prev") != prev:
                return False, f"broken link at seq {i}"
            if "code" in e and e["code"] is not None and \
                    hashlib.sha256(e["code"].encode("utf-8")).hexdigest() != e.get("code_sha256"):
                return False, f"code does not match code_sha256 at seq {i}"
            if entry_hash(prev, e) != e.get("hash"):
                return False, f"bad hash at seq {i}"
            prev = e["hash"]
        return True, f"{len(self.entries)} entries, head {prev[:16]}"

    def attempts(self, bounty: str | None = None) -> list[dict]:
        self.refresh()                                    # entries the operator may have added
        return [e for e in self.entries if e.get("type") == "attempt" and (bounty is None or e["bounty"] == bounty)]

    def spent_since(self, since_ts: float) -> float:
        self.refresh()                                    # entries the operator may have added
        cut = iso(since_ts)
        return sum(e.get("cost_usd") or 0 for e in self.entries if e["ts"] >= cut and e.get("cost_usd"))

    def bounty_state(self, bounty: str) -> str:
        """waiting / trying / proved / gave-up / revealed"""
        self.refresh()                                    # entries the operator may have added
        st = "waiting"
        for e in self.entries:
            if e.get("bounty") != bounty:
                continue
            t = e.get("type")
            done = st in ("proved", "revealed")
            if t == "attempt":
                if e.get("outcome") == "proved":
                    st = "proved"
                elif not done:
                    st = "trying"
            elif t == "gave-up" and not done:
                st = "gave-up"
            elif t == "reset" and st == "gave-up":
                st = "trying"
            elif t == "revealed":
                st = "revealed"
        return st

    def attempts_since_reset(self, bounty: str) -> int:
        self.refresh()                                    # entries the operator may have added
        n = 0
        for e in self.entries:
            if e.get("bounty") == bounty:
                if e.get("type") == "reset":
                    n = 0
                elif e.get("type") == "attempt":
                    n += 1
        return n

    # ----------------------------------------------------------- public summary

    def write_summary(self, cfg, state: str | None, current: dict | None = None, note: str | None = None, titles=None,
                      keep_state: bool = False):
        """keep_state: the operator's commands add a note but leave the agent's own state and current task
        as the agent last wrote them, so a command never makes a working agent look idle."""
        lock = self._locked()                             # one writer at a time, always from the latest journal
        try:
            if keep_state:
                try:
                    prev = json.loads((self.pub / "qed1.json").read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    prev = {}
                state, current = prev.get("state") or state or "idle", prev.get("current")
            return self._write_summary(cfg, state or "idle", current, note, titles)
        finally:
            lock.close()

    def _write_summary(self, cfg, state: str, current, note, titles):
        self.refresh()                                    # entries the operator may have added
        titles = titles or {}
        att = self.attempts()
        real = [e for e in att if not e.get("practice")]
        per: dict[str, dict] = {}
        for e in self.entries:
            b = e.get("bounty")
            if not b:
                continue
            p = per.setdefault(b, {"id": b, "title": titles.get(b, {}).get("title") or e.get("title"),
                                   "level": titles.get(b, {}).get("level") or e.get("level"),
                                   "practice": bool(e.get("practice")), "attempts": 0, "spent_usd": 0.0,
                                   "first_ts": e["ts"], "last_ts": e["ts"], "last_category": None,
                                   "last_stuck_at": None, "archive_sha256": None, "categories": {}})
            p["last_ts"] = e["ts"]
            if e.get("type") == "attempt":
                p["attempts"] += 1
                p["spent_usd"] = round(p["spent_usd"] + (e.get("cost_usd") or 0), 6)
                c = e.get("category") or e.get("outcome")
                p["categories"][c] = p["categories"].get(c, 0) + 1
                p["last_category"], p["last_stuck_at"] = c, e.get("stuck_at")
                if e.get("outcome") == "proved":
                    p["archive_sha256"] = e.get("archive_sha256")
        for b, p in per.items():
            p["state"] = self.bounty_state(b)
        summary = {
            "agent": "QED-1",
            "state": state,
            "note": note,
            "heartbeat": iso(self.clock()),
            "rules": {"levels": list(cfg.levels), "head_start_h": cfg.head_start_h, "max_attempts": cfg.max_attempts,
                      "budget_day_usd": cfg.budget_day_usd, "winnings_to": "treasury",
                      "sees_reference_proofs": False},
            "totals": {"attempts": len(real), "practice_attempts": len(att) - len(real),
                       "bounties_tried": len({e["bounty"] for e in real}),
                       "proved": len({e["bounty"] for e in real if e.get("outcome") == "proved"}),
                       "gave_up": len({b for b, p in per.items() if p["state"] == "gave-up" and not p["practice"]}),
                       "spent_usd": round(sum(e.get("cost_usd") or 0 for e in att), 4),
                       "spent_24h_usd": round(self.spent_since(self.clock() - 86400), 4),
                       "tokens_in": sum(e.get("tokens_in") or 0 for e in att),
                       "tokens_out": sum(e.get("tokens_out") or 0 for e in att)},
            "current": current,
            "bounties": sorted(per.values(), key=lambda p: p["last_ts"], reverse=True),
            "recent": [self.redact(e) for e in self.entries[-PUBLIC_RECENT:]][::-1],
            "chain": {"length": len(self.entries), "head": self.head, "genesis": GENESIS,
                      "rule": "hash = sha256(prev + canonical(entry minus code, code_hidden and hash)); "
                              "canonical = json sort_keys, separators (',',':'), utf-8"},
        }
        _atomic_write(self.pub / "qed1.json", json.dumps(summary, ensure_ascii=False, indent=1).encode("utf-8"))
        return summary
