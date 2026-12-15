"""QED-1 settings, read from environment variables (see .env.example).

The API key is read from the environment only. It is never written to the
journal, the public files or any log line.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

AGENT_DIR = Path(__file__).resolve().parent.parent          # .../qed/agent
REPO_DIR = AGENT_DIR.parent                                  # .../qed


def _f(name, default):
    v = os.environ.get(name)
    return float(v) if v and v.strip() else default


def _i(name, default):
    v = os.environ.get(name)
    return int(v) if v and v.strip() else default


@dataclass
class Config:
    api_base: str = "https://openrouter.ai/api/v1"
    api_key: str | None = field(default=None, repr=False)
    model: str = "deepseek/deepseek-prover-v2"
    price_in: float = 0.7          # USD per 1M input tokens (used when the provider reports no cost)
    price_out: float = 2.5         # USD per 1M output tokens
    temperature: float = 0.6
    reasoning_effort: str | None = None   # DeepSeek V4: low / high / max (sent only when set)
    max_tokens: int = 8192
    request_timeout_s: float = 300
    max_attempts: int = 12         # per bounty
    budget_day_usd: float = 3.0    # all bounties, rolling 24 h
    head_start_h: float = 10 / 60  # humans get this long (10 minutes) before QED-1 touches a new bounty or Arena round
    levels: tuple[str, ...] = ("S", "M")
    cooldown_s: float = 5
    idle_sleep_s: float = 60
    compile_timeout_s: int = 300
    bounties_dir: Path = REPO_DIR / "bounties"
    checker: Path = REPO_DIR / "checker" / "check.py"
    data_dir: Path = AGENT_DIR / "data"
    status_api: str | None = None  # backend base URL; when set, only bounties it reports "open" are played
    payee: str | None = None       # treasury wallet: anything QED-1 wins is paid there

    @property
    def provider(self) -> str:
        return urlparse(self.api_base).hostname or self.api_base

    def worst_case_usd(self) -> float:
        """Most one attempt can cost: full output budget plus a long prompt."""
        return (self.max_tokens * self.price_out + 30_000 * self.price_in) / 1_000_000

    @property
    def public_dir(self) -> Path:
        return self.data_dir / "public"

    @property
    def out_dir(self) -> Path:
        return self.data_dir / "out"

    @classmethod
    def from_env(cls) -> "Config":
        c = cls()
        c.api_base = (os.environ.get("QED1_API_BASE") or c.api_base).rstrip("/")
        c.api_key = os.environ.get("QED1_API_KEY") or None
        c.model = os.environ.get("QED1_MODEL") or c.model
        c.price_in = _f("QED1_PRICE_IN", c.price_in)
        c.price_out = _f("QED1_PRICE_OUT", c.price_out)
        c.temperature = _f("QED1_TEMPERATURE", c.temperature)
        c.reasoning_effort = os.environ.get("QED1_REASONING_EFFORT") or None
        c.max_tokens = _i("QED1_MAX_TOKENS", c.max_tokens)
        # the answer is not streamed: the request waits for the whole generation, thinking included, so the
        # timeout must cover max_tokens even at a slow 80 tokens/s, or a long attempt is cut off (and still billed)
        c.request_timeout_s = _f("QED1_REQUEST_TIMEOUT_S", max(c.request_timeout_s, c.max_tokens / 80))
        c.max_attempts = _i("QED1_MAX_ATTEMPTS", c.max_attempts)
        c.budget_day_usd = _f("QED1_BUDGET_DAY_USD", c.budget_day_usd)
        c.head_start_h = _f("QED1_HEAD_START_H", c.head_start_h)
        if os.environ.get("QED1_HEAD_START_MIN"):
            c.head_start_h = _f("QED1_HEAD_START_MIN", c.head_start_h * 60) / 60
        if os.environ.get("QED1_LEVELS"):
            c.levels = tuple(x.strip().upper() for x in os.environ["QED1_LEVELS"].split(",") if x.strip())
        c.cooldown_s = _f("QED1_COOLDOWN_S", c.cooldown_s)
        c.idle_sleep_s = _f("QED1_IDLE_SLEEP_S", c.idle_sleep_s)
        if os.environ.get("QED1_BOUNTIES_DIR"):
            c.bounties_dir = Path(os.environ["QED1_BOUNTIES_DIR"]).resolve()
        if os.environ.get("QED1_CHECKER"):
            c.checker = Path(os.environ["QED1_CHECKER"]).resolve()
        if os.environ.get("QED1_DATA_DIR"):
            c.data_dir = Path(os.environ["QED1_DATA_DIR"]).resolve()
        c.status_api = (os.environ.get("QED1_STATUS_API") or "").rstrip("/") or None
        c.payee = os.environ.get("QED1_PAYEE") or None
        return c
