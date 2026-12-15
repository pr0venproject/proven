"""Read-only bounty catalog loaded from QED_BOUNTIES_DIR/<slug>/{bounty.json,Bounty.lean}.

Lookups are dictionary lookups by id or slug; no filesystem path is ever built
from user input.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from pathlib import Path

log = logging.getLogger("qed.catalog")

ID_RE = re.compile(r"QED-[0-9]{3}", re.ASCII)
SLUG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}", re.ASCII)
# bounty.json "status" values that close a bounty for new commits; anything else
# ("pre-launch", "open", "live", ...) is treated as open, except that with QED_PRELAUNCH_CLOSED=1
# (the setting for a public server before launch) "pre-launch" bounties are not loaded at all:
# no list entry, no statement, no commits. Only practice and opened bounties exist.
# Unpublished v2 statements ("awaiting-measurement": difficulty not measured yet; "review": a solver was
# too fast and the task waits for the owner's decision) must never take commits, even if their folder
# lands in the bounties dir by mistake, and a public pre-launch server does not load them at all.
# Arena tasks ("arena"): free, points only, grouped in rounds with a fixed start and end. They are loaded
# on every server, the pre-launch one included; the statement is served only once the round has opened.
# "arena-draft" is an Arena task whose schedule is not confirmed yet: treated like an unpublished statement.
ARENA_STATUS = "arena"
TEST_REWARD_CAP_SOL = Decimal("0.01")      # a hidden test bounty only ever moves a tiny amount
UNPUBLISHED_STATUSES = {"awaiting-measurement", "review", "arena-draft"}
CHECKER_TIME_LIMIT_S = 3600   # checker/check.py TIME_LIMIT: the only build limit the checker applies
CLOSED_CATALOG_STATUSES = {"closed", "retired", "withdrawn", "draft"} | UNPUBLISHED_STATUSES

PUBLIC_FIELDS = ("id", "slug", "title", "level", "reward_sol", "summary", "kind", "lean",
                 "statement_sha256", "rules")


def parse_utc(v) -> float:
    """An Arena time: an ISO 8601 string with a timezone ("2026-12-20T14:00:00Z") or Unix seconds."""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    if not isinstance(v, str):
        raise ValueError(f"bad time {v!r}")
    dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"time without a timezone: {v!r}")
    return dt.timestamp()


@dataclass(frozen=True)
class Bounty:
    id: str
    slug: str
    dir: Path
    meta: dict
    source: str
    statement_ok: bool
    prelaunch_closed: bool = False
    challenge_window_override_h: float | None = None   # QED_CHALLENGE_WINDOW_H: one value for every bounty
    arena_round: int | None = None                     # set only for a scheduled Arena task (status "arena")
    arena_test: bool = False                           # a hidden test round: real commits, kept out of every public list
    opens_at: float | None = None
    closes_at: float | None = None

    @property
    def prelaunch(self) -> bool:
        return self.catalog_status.lower() == "pre-launch"

    @property
    def practice(self) -> bool:
        """Practice bounty: no reward, public solution, commits verified on devnet, never a winner."""
        return bool(self.meta.get("practice"))

    @property
    def arena(self) -> bool:
        return self.arena_round is not None

    @property
    def test(self) -> bool:
        """A hidden test task: a test round, or a paid test bounty with a tiny reward (to try the payout path).
        Real commits, open by its id, kept out of every public list."""
        return self.arena_test or self.meta.get("test") is True

    @property
    def hidden(self) -> bool:
        """Kept out of public lists, the feed, the stats and the leaderboard (practice and test tasks)."""
        return self.practice or self.test

    def arena_phase(self, now: float) -> str | None:
        """upcoming → live → finished; None for a bounty that is not an Arena task."""
        if self.arena_round is None:
            return None
        if now < self.opens_at:
            return "upcoming"
        return "live" if now < self.closes_at else "finished"

    def statement_visible(self, now: float) -> bool:
        return self.arena_phase(now) != "upcoming"

    @property
    def reward_sol(self) -> float:
        return float(self.meta.get("reward_sol") or 0)

    @property
    def lamports(self) -> int:
        return int(Decimal(str(self.meta.get("reward_sol") or 0)) * 10**9)

    @property
    def rules(self) -> dict:
        return self.meta.get("rules") or {}

    @property
    def reveal_window_s(self) -> float:
        return float(self.rules.get("reveal_window_h", 2)) * 3600

    @property
    def challenge_window_s(self) -> float:
        if self.challenge_window_override_h is not None:
            return float(self.challenge_window_override_h) * 3600
        return float(self.rules.get("challenge_window_h", 48)) * 3600

    @property
    def time_limit_s(self) -> int:
        return int(self.rules.get("time_limit_s", 3600))

    @property
    def catalog_status(self) -> str:
        return str(self.meta.get("status") or "")

    @property
    def closed(self) -> bool:
        return self.catalog_status.lower() in CLOSED_CATALOG_STATUSES or (self.prelaunch_closed and self.prelaunch)

    def public(self) -> dict:
        d = {k: self.meta.get(k) for k in PUBLIC_FIELDS}
        if self.challenge_window_override_h is not None:      # show the rule actually in force
            d["rules"] = {**(d.get("rules") or {}), "challenge_window_h": self.challenge_window_override_h}
        d["catalog_status"] = self.catalog_status
        d["statement_ok"] = self.statement_ok
        if self.arena:
            d["reward_sol"] = 0
            d["arena"] = {"round": self.arena_round, "opens_at": self.opens_at, "closes_at": self.closes_at}
        return d


class Catalog:
    def __init__(self, bounties: list[Bounty]):
        self._by_id = {b.id: b for b in bounties}
        self._by_slug = {b.slug: b for b in bounties}

    @classmethod
    def load(cls, root: Path, prelaunch_closed: bool = False, challenge_window_h: float | None = None) -> "Catalog":
        out: list[Bounty] = []
        if not root.is_dir():
            log.warning("bounties dir %s does not exist", root)
            return cls(out)
        for d in sorted(p for p in root.iterdir() if p.is_dir()):
            meta_p, lean_p = d / "bounty.json", d / "Bounty.lean"
            if not meta_p.is_file() or not lean_p.is_file():
                continue
            try:
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
                raw = lean_p.read_bytes()
                bid, slug = meta.get("id"), meta.get("slug") or d.name
                if not isinstance(bid, str) or not ID_RE.fullmatch(bid):
                    raise ValueError(f"bad id {bid!r}")
                if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
                    raise ValueError(f"bad slug {slug!r}")
                if prelaunch_closed and str(meta.get("status") or "").lower() in {"pre-launch"} | UNPUBLISHED_STATUSES:
                    continue   # a public server before launch knows nothing about the real bounties
                arena_round = opens_at = closes_at = None
                arena_test = False
                if str(meta.get("status") or "").lower() == ARENA_STATUS:
                    a = meta.get("arena")
                    if not isinstance(a, dict):
                        raise ValueError("an Arena task needs an \"arena\" object")
                    arena_round, opens_at, closes_at = a.get("round"), parse_utc(a.get("opens_at")), parse_utc(a.get("closes_at"))
                    arena_test = a.get("test") is True
                    if not isinstance(arena_round, int) or isinstance(arena_round, bool) or arena_round < (0 if arena_test else 1):
                        raise ValueError(f"bad Arena round {arena_round!r}")
                    if not opens_at < closes_at:
                        raise ValueError("an Arena round must close after it opens")
                    if meta.get("reward_sol") or meta.get("practice"):
                        raise ValueError("an Arena task has no SOL reward and is not a practice bounty")
                elif meta.get("test") is True:
                    if meta.get("practice"):
                        raise ValueError("a test bounty is not a practice bounty")
                    if Decimal(str(meta.get("reward_sol") or 0)) > TEST_REWARD_CAP_SOL:
                        raise ValueError(f"a hidden test bounty pays at most {TEST_REWARD_CAP_SOL} SOL")
                tl = (meta.get("rules") or {}).get("time_limit_s", CHECKER_TIME_LIMIT_S)
                if tl != CHECKER_TIME_LIMIT_S:
                    raise ValueError(f"rules.time_limit_s must be {CHECKER_TIME_LIMIT_S}: the checker's build limit "
                                     f"is fixed (checker/check.py TIME_LIMIT), got {tl!r}")
                ok = hashlib.sha256(raw).hexdigest() == meta.get("statement_sha256")
                if not ok:
                    log.warning("%s: Bounty.lean does not match statement_sha256", bid)
                out.append(Bounty(id=bid, slug=slug, dir=d.resolve(), meta=meta,
                                  source=raw.decode("utf-8"), statement_ok=ok, prelaunch_closed=prelaunch_closed,
                                  challenge_window_override_h=challenge_window_h,
                                  arena_round=arena_round, opens_at=opens_at, closes_at=closes_at, arena_test=arena_test))
            except Exception as e:  # a broken bounty must not take the API down
                log.error("skipping bounty dir %s: %s", d, e)
        return cls(out)

    def get(self, key: str) -> Bounty | None:
        if not isinstance(key, str) or len(key) > 64:
            return None
        return self._by_id.get(key) or self._by_id.get(key.upper()) or self._by_slug.get(key)

    def all(self) -> list[Bounty]:
        return sorted(self._by_id.values(), key=lambda b: b.id)

    def __len__(self) -> int:
        return len(self._by_id)
