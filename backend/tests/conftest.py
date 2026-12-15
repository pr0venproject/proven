"""Test harness: temp data dir, injectable clock, QED_DEV_SKIP_CHAIN=1, worker run inline."""
from __future__ import annotations

import json

import hashlib
import io
import os
import sys
import tarfile
import time
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
PRACTICE_SOLUTION = REPO / "practice" / "Solution.lean"   # the public, accepted proof of QED-000
ADMIN = "test-admin-token-123"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


FIXTURES = [("001", "S", 0.1), ("002", "S", 0.1), ("003", "S", 0.1), ("004", "M", 0.2), ("005", "S", 0.1)]


def make_fixture_catalog(dst: Path) -> None:
    """QED-000 as published, plus QED-001..005: the same statement under fixture ids, levels and rewards.
    They keep the optional 48 h challenge window so the window logic stays tested."""
    import shutil
    src = REPO / "bounties" / "000-practice-transfer"
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst / src.name, ignore=shutil.ignore_patterns("*.olean", "*.ilean"))
    for n, level, sol in FIXTURES:
        d = dst / f"{n}-fixture"
        shutil.copytree(src, d, ignore=shutil.ignore_patterns("*.olean", "*.ilean"))
        j = json.loads((d / "bounty.json").read_text())
        j.update(id=f"QED-{n}", slug=f"{n}-fixture", title=f"Fixture {n}", level=level, reward_sol=sol,
                 summary="test fixture: the practice statement under another id", status="pre-launch", target="fixture")
        j.pop("practice", None)
        j["rules"]["challenge_window_h"] = 48
        (d / "bounty.json").write_text(json.dumps(j, indent=2))


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def _install_qed_solana_shim() -> None:
    """Throwaway stand-in, used ONLY if the real qed_solana package is not importable yet."""
    def is_valid_pubkey(s):
        if not isinstance(s, str) or not 1 <= len(s) <= 44 or any(ch not in B58 for ch in s):
            return False
        n = 0
        for ch in s:
            n = n * 58 + B58.index(ch)
        pad = len(s) - len(s.lstrip("1"))
        return pad + (n.bit_length() + 7) // 8 == 32

    memo = types.ModuleType("qed_solana.memo")
    memo.is_valid_pubkey = is_valid_pubkey
    memo.build_memo = lambda bid, payee, sha: f"qed:{bid}:{payee}:{sha.lower()}"
    memo.parse_memo = lambda s: None
    rpc = types.ModuleType("qed_solana.rpc")
    rpc.verify_commit_memo = lambda sig, memo, rpc_url=None, transport=None: {
        "ok": True, "reason": None, "signer": None, "slot": 0, "block_time": int(time.time())}
    payout = types.ModuleType("qed_solana.payout")
    payout.build_payout_proposal = lambda bid, cid, payee, lamports: {
        "bounty_id": bid, "commit_id": cid, "to": payee, "lamports": lamports, "signed": False}
    payout_verify = types.ModuleType("qed_solana.payout_verify")
    payout_verify.verify_payout = lambda sig, **kw: {
        "ok": False, "reason": "internal_error: test shim cannot verify payouts", "slot": None,
        "block_time": None, "payee_delta": None, "vault_delta": None}
    pkg = types.ModuleType("qed_solana")
    pkg.memo, pkg.rpc, pkg.payout, pkg.payout_verify = memo, rpc, payout, payout_verify
    sys.modules.update({"qed_solana": pkg, "qed_solana.memo": memo, "qed_solana.rpc": rpc,
                        "qed_solana.payout": payout, "qed_solana.payout_verify": payout_verify})


try:
    import qed_solana.memo, qed_solana.payout, qed_solana.payout_verify, qed_solana.rpc  # noqa: E401,F401
    QED_SOLANA = "real package"
except Exception:   # pragma: no cover - only while the other package is being written
    _install_qed_solana_shim()
    QED_SOLANA = "test shim (real qed_solana not importable)"


def pytest_report_header(config):
    return f"qed_solana: {QED_SOLANA}"


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, hours: float = 0, seconds: float = 0) -> None:
        self.now += hours * 3600 + seconds


class Harness:
    def __init__(self, client, app, clock: FakeClock):
        self.c = client
        self.app = app
        self.ctx = app.state.ctx
        self.clock = clock
        self.admin = {"Authorization": f"Bearer {ADMIN}"}

    # -- data helpers
    @staticmethod
    def pubkey() -> str:
        return b58encode(os.urandom(32))

    @staticmethod
    def txsig() -> str:
        return b58encode(os.urandom(64))

    @staticmethod
    def sha(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def archive(src: str | bytes, name: str = "Solution.lean") -> bytes:
        data = src.encode() if isinstance(src, str) else src
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), 0, 0o644
            tf.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    def ref(self, n: int = 4, extra: str = "") -> bytes:
        # every fixture bounty reuses the practice statement, so the practice proof is accepted on all of them
        return self.archive(PRACTICE_SOLUTION.read_text(encoding="utf-8") + extra)

    def sorry(self) -> bytes:
        return self.archive("import Bounty\n\ntheorem Solution.target : Bounty.Target := by\n  sorry\n")

    # -- API helpers
    def commit(self, data: bytes | None = None, *, sha: str | None = None, bounty: str = "QED-004",
               payee: str | None = None, tx: str | None = None, agent: dict | None = None, expect: int = 201):
        body = {"bounty_id": bounty, "payee": payee or self.pubkey(),
                "archive_sha256": sha or self.sha(data), "tx_signature": tx or self.txsig()}
        if agent is not None:
            body["agent"] = agent
        r = self.c.post("/api/commits", json=body)
        assert r.status_code == expect, r.text
        return r.json()

    def reveal(self, cid: int, data: bytes, expect: int = 202):
        r = self.c.post(f"/api/commits/{cid}/reveal",
                        files={"archive": ("solution.tar.gz", data, "application/gzip")})
        assert r.status_code == expect, r.text
        return r.json()

    def work(self) -> dict:
        from app.worker import run_once
        return run_once(self.ctx)

    def tick(self) -> dict:
        r = self.c.post("/api/admin/tick", headers=self.admin)
        assert r.status_code == 200, r.text
        return r.json()

    def bounty(self, bid: str = "QED-004") -> dict:
        r = self.c.get(f"/api/bounties/{bid}")
        assert r.status_code == 200, r.text
        return r.json()

    def get_commit(self, cid: int) -> dict:
        r = self.c.get(f"/api/commits/{cid}")
        assert r.status_code == 200, r.text
        return r.json()


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("QED_DEV_SKIP_CHAIN", "1")
    monkeypatch.setenv("QED_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("QED_ADMIN_TOKEN", ADMIN)
    monkeypatch.setenv("QED_WORKER", "0")            # tests drive the worker inline
    for k in ("QED_BOUNTIES_DIR", "QED_CHECKER", "QED_RPC_URL", "QED_CHECK_TIMEOUT_S",
              "QED_COMMIT_RATE_PER_HOUR", "QED_MAX_ARCHIVE_BYTES", "QED_TREASURY_VAULT"):
        monkeypatch.delenv(k, raising=False)
    # a fixed catalog: the practice bounty plus five fixture bounties built from its public statement
    fixed = tmp_path / "bounties"
    make_fixture_catalog(fixed)
    monkeypatch.setenv("QED_BOUNTIES_DIR", str(fixed))
    return tmp_path


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def make_harness(env, clock):
    from fastapi.testclient import TestClient
    from app.main import create_app

    clients = []

    def make(**settings_overrides) -> Harness:
        from app.settings import Settings
        s = Settings.from_env()
        for k, v in settings_overrides.items():
            setattr(s, k, v)
        app = create_app(settings=s, clock=clock)
        client = TestClient(app)
        client.__enter__()
        clients.append(client)
        return Harness(client, app, clock)

    yield make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def qed(make_harness) -> Harness:
    return make_harness()
