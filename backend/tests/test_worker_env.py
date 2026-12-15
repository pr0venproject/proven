"""The worker hands the checker a minimal environment, but it must include the server's sandbox binary
(QED_UNSHARE: on hosts where AppArmor blocks /usr/bin/unshare only that copy may create the namespace)
and the server's memory cap (QED_CHECK_MEM_MB)."""
from __future__ import annotations

import subprocess

from app import worker


def test_checker_env_carries_sandbox_binary_and_memory_cap(qed, monkeypatch, tmp_path):
    monkeypatch.setenv("QED_UNSHARE", "/opt/qed/bin/unshare")
    monkeypatch.setenv("QED_CHECK_MEM_MB", "2560")
    monkeypatch.setenv("QED_ADMIN_TOKEN_SHOULD_NOT_LEAK", "x")
    seen = {}

    class Stop(Exception):
        pass

    def fake_popen(cmd, **kw):
        seen.update(kw["env"])
        raise Stop

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    b = qed.ctx.catalog.get("QED-004")
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(b"x")
    try:
        worker.run_checker(qed.ctx, b, archive, "0" * 64)
    except Stop:
        pass
    assert seen["QED_UNSHARE"] == "/opt/qed/bin/unshare" and seen["QED_CHECK_MEM_MB"] == "2560"
    assert "QED_ADMIN_TOKEN_SHOULD_NOT_LEAK" not in seen and "QED_ADMIN_TOKEN" not in seen
