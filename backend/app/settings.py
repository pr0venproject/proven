"""Configuration from environment variables (see README.md)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent      # .../qed/backend
REPO_DIR = BACKEND_DIR.parent                              # .../qed


def _env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None or v.strip() == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    v = os.environ.get(name)
    return int(v) if v and v.strip() else default


def _env_float(name: str, default: float) -> float:
    v = os.environ.get(name)
    return float(v) if v and v.strip() else default


@dataclass
class Settings:
    bounties_dir: Path = REPO_DIR / "bounties"
    checker: Path = REPO_DIR / "checker" / "check.py"
    data_dir: Path = BACKEND_DIR / "data"
    rpc_url: str | None = None
    devnet_rpc_url: str = "https://api.devnet.solana.com"
    dev_skip_chain: bool = False
    admin_token: str | None = None
    max_archive_bytes: int = 2 * 1024 * 1024          # reveal upload limit (2 MB)
    max_json_bytes: int = 64 * 1024                   # any other request body
    commit_rate_per_hour: int = 10                    # per payee
    worker_enabled: bool = True                       # background thread inside the API process
    poll_interval_s: float = 1.0
    tick_interval_s: float = 30.0
    check_timeout_s: int | None = None                # default: bounty time_limit_s + 900
    check_max_attempts: int = 3                       # retries when the checker itself crashes
    stall_retry_s: float = 600.0                      # a stalled check (checker failed, no verdict) is retried this often
    cors_origins: list[str] = field(default_factory=list)
    agent_public_dir: Path | None = None              # QED-1 public files (qed1.json, attempts.jsonl)
    agent_stale_s: float = 900                        # no heartbeat for this long -> shown as offline
    prelaunch_closed: bool = False                    # public server before launch: "pre-launch" bounties take no commits
    challenge_window_h: float | None = None           # overrides every bounty's rules.challenge_window_h (0 = pay right after the checks)
    payout_require_squads: bool = True                # False: rewards are paid from a plain wallet (QED_TREASURY_VAULT), no Squads step
    treasury_vault: str | None = None                 # Squads v4 vault (base58): mark-paid verifies payouts on chain

    @property
    def db_path(self) -> Path:
        return self.data_dir / "qed.sqlite3"

    @property
    def archives_dir(self) -> Path:
        return self.data_dir / "archives"

    @property
    def key_path(self) -> Path:
        return self.data_dir / "checker_key.pem"

    @classmethod
    def from_env(cls) -> "Settings":
        s = cls()
        if os.environ.get("QED_BOUNTIES_DIR"):
            s.bounties_dir = Path(os.environ["QED_BOUNTIES_DIR"]).resolve()
        if os.environ.get("QED_CHECKER"):
            s.checker = Path(os.environ["QED_CHECKER"]).resolve()
        if os.environ.get("QED_DATA_DIR"):
            s.data_dir = Path(os.environ["QED_DATA_DIR"]).resolve()
        s.rpc_url = os.environ.get("QED_RPC_URL") or None
        s.devnet_rpc_url = os.environ.get("QED_DEVNET_RPC_URL") or s.devnet_rpc_url
        # same rule as qed_solana.rpc: only the exact value "1" skips the chain check
        s.dev_skip_chain = os.environ.get("QED_DEV_SKIP_CHAIN") == "1"
        s.admin_token = os.environ.get("QED_ADMIN_TOKEN") or None
        s.max_archive_bytes = _env_int("QED_MAX_ARCHIVE_BYTES", s.max_archive_bytes)
        s.commit_rate_per_hour = _env_int("QED_COMMIT_RATE_PER_HOUR", s.commit_rate_per_hour)
        s.worker_enabled = _env_bool("QED_WORKER", True)
        s.poll_interval_s = _env_float("QED_POLL_INTERVAL_S", s.poll_interval_s)
        s.tick_interval_s = _env_float("QED_TICK_INTERVAL_S", s.tick_interval_s)
        if os.environ.get("QED_STALL_RETRY_S"):
            s.stall_retry_s = float(os.environ["QED_STALL_RETRY_S"])
        if os.environ.get("QED_CHECK_TIMEOUT_S"):
            s.check_timeout_s = int(os.environ["QED_CHECK_TIMEOUT_S"])
        if os.environ.get("QED_AGENT_PUBLIC_DIR"):
            s.agent_public_dir = Path(os.environ["QED_AGENT_PUBLIC_DIR"]).resolve()
        s.agent_stale_s = _env_float("QED_AGENT_STALE_S", s.agent_stale_s)
        s.prelaunch_closed = _env_bool("QED_PRELAUNCH_CLOSED", False)
        s.payout_require_squads = _env_bool("QED_PAYOUT_SQUADS", True)
        if os.environ.get("QED_CHALLENGE_WINDOW_H", "").strip():
            s.challenge_window_h = float(os.environ["QED_CHALLENGE_WINDOW_H"])
        s.treasury_vault = (os.environ.get("QED_TREASURY_VAULT") or "").strip() or None
        s.cors_origins = [o.strip() for o in os.environ.get("QED_CORS_ORIGINS", "").split(",") if o.strip()]
        return s
