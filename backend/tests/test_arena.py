"""Arena: free rounds with a fixed start and end, places by commit order, points only, no payouts."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "bounties" / "000-practice-transfer"   # stands in for an Arena statement
SOL_A = REPO / "practice" / "Solution.lean"                # an accepted proof of the fixture statement
T0 = 1_800_000_000.0                                       # FakeClock start


def _arena(tmp_path, monkeypatch, *, status="arena", opens=3600, closes=7200, extra=None):
    root = Path(os.environ["QED_BOUNTIES_DIR"])
    d = root / "104-arena-fixture"
    shutil.copytree(SRC, d)
    j = json.loads((d / "bounty.json").read_text())
    j.update(id="QED-104", slug="104-arena-fixture", title="Arena fixture", level="M", reward_sol=0)
    j.pop("practice", None)
    j["status"] = status
    j["arena"] = {"round": 1, "opens_at": T0 + opens, "closes_at": T0 + closes}
    j.update(extra or {})
    (d / "bounty.json").write_text(json.dumps(j))
    monkeypatch.setenv("QED_CHALLENGE_WINDOW_H", "0")


def test_upcoming_round_hides_the_statement_and_takes_no_commits(make_harness, tmp_path, monkeypatch):
    _arena(tmp_path, monkeypatch)
    qed = make_harness()
    b = qed.bounty("QED-104")
    assert b["status"] == "upcoming" and b["source"] is None and b["reward_sol"] == 0
    assert b["arena"] == {"round": 1, "opens_at": T0 + 3600, "closes_at": T0 + 7200}
    assert qed.c.get("/api/bounties/QED-104/Bounty.lean").status_code == 403
    qed.commit(qed.sorry(), bounty="QED-104", expect=409)
    a = qed.c.get("/api/arena").json()
    assert a["next"] == 1 and a["current"] is None and a["rounds"][0]["phase"] == "upcoming"
    assert a["rounds"][0]["tasks"][0]["status"] == "upcoming"


def test_live_round_shows_the_statement_and_logs_rejections_without_details(make_harness, tmp_path, monkeypatch):
    _arena(tmp_path, monkeypatch)
    qed = make_harness()
    qed.clock.advance(seconds=3600)
    b = qed.bounty("QED-104")
    assert b["status"] == "open" and "namespace Bounty" in b["source"]
    assert qed.c.get("/api/bounties/QED-104/Bounty.lean").status_code == 200
    c = qed.commit(qed.sorry(), bounty="QED-104", agent={"name": "bot", "model": "model-x"})
    qed.reveal(c["id"], qed.sorry())
    qed.work()
    log = qed.c.get("/api/attempts").json()
    assert log[0]["commit_id"] == c["id"] and log[0]["state"] == "rejected" and log[0]["reason"] == "forbidden token"
    assert "sorry" not in json.dumps(log)                    # a category only, never the checker's text
    lb = qed.c.get("/api/arena/leaderboard").json()
    assert lb["models"][0]["model"] == "model-x" and lb["models"][0]["attempts"] == 1 and lb["models"][0]["points"] == 0
    assert qed.bounty("QED-104")["winner"] is None


def test_draft_is_hidden_on_a_prelaunch_server_and_a_scheduled_round_is_shown(make_harness, tmp_path, monkeypatch):
    _arena(tmp_path, monkeypatch, status="arena-draft")
    qed = make_harness(prelaunch_closed=True)
    assert qed.c.get("/api/bounties/QED-104").status_code == 404
    assert qed.c.get("/api/arena").json()["rounds"] == []


def test_scheduled_round_is_listed_on_a_prelaunch_server(make_harness, tmp_path, monkeypatch):
    _arena(tmp_path, monkeypatch)
    qed = make_harness(prelaunch_closed=True)
    assert qed.bounty("QED-104")["status"] == "upcoming"
    ids = {b["id"] for b in qed.c.get("/api/bounties").json()}
    assert "QED-104" in ids and "QED-001" not in ids           # the frozen paid catalog stays invisible


def test_an_arena_task_with_a_reward_is_refused(make_harness, tmp_path, monkeypatch):
    _arena(tmp_path, monkeypatch, extra={"reward_sol": 1})
    qed = make_harness()
    assert qed.c.get("/api/bounties/QED-104").status_code == 404


def test_places_points_publication_and_no_payout(make_harness, tmp_path, monkeypatch):
    _arena(tmp_path, monkeypatch)
    qed = make_harness()
    qed.clock.advance(seconds=3600 + 120)                    # two minutes into the round
    a, bdata = qed.archive(SOL_A.read_text()), qed.archive(SOL_A.read_text() + "\n-- second prover\n")
    pa, pb = qed.pubkey(), qed.pubkey()
    ca = qed.commit(a, bounty="QED-104", payee=pa, agent={"name": "alpha", "model": "model-a"})
    qed.clock.advance(seconds=60)
    cb = qed.commit(bdata, bounty="QED-104", payee=pb)       # a human (no agent tag)
    qed.reveal(cb["id"], bdata)                              # the later commit is checked first …
    qed.work()
    qed.reveal(ca["id"], a)
    qed.work()
    qed.tick()
    task = qed.c.get("/api/arena").json()["rounds"][0]["tasks"][0]
    places = task["places"]
    assert [p["payee"] for p in places] == [pa, pb]          # … but places follow the commit order
    assert [p["points"] for p in places] == [10, 7] and all(p["settled"] for p in places)
    assert places[0]["solve_s"] == 120 and places[1]["solve_s"] == 180
    assert qed.c.get(f"/api/commits/{ca['id']}/archive").status_code == 404     # proofs stay private while live
    assert qed.c.get("/api/payouts?bounty_id=QED-104").json() == []
    assert qed.bounty("QED-104")["winner"] is None
    lb = qed.c.get("/api/arena/leaderboard").json()
    assert lb["players"][0]["payee"] == pa and lb["players"][0]["firsts"] == 1
    assert {m["model"] for m in lb["models"]} == {"model-a", "human (no agent tag)"}
    st = qed.c.get("/api/arena").json()["rounds"][0]["standings"]
    assert [(s["payee"], s["points"]) for s in st] == [(pa, 10), (pb, 7)]
    qed.clock.advance(seconds=7200)                          # the round is over
    assert qed.bounty("QED-104")["status"] == "finished"
    qed.commit(qed.sorry(), bounty="QED-104", expect=409)
    assert qed.c.get(f"/api/commits/{ca['id']}/archive").status_code == 200


TEST_SRC = SRC


def test_hidden_test_round_takes_commits_but_stays_out_of_public_views(make_harness, tmp_path, monkeypatch):
    root = Path(os.environ["QED_BOUNTIES_DIR"])
    d = root / "100-arena-test-fixture"
    shutil.copytree(TEST_SRC, d)
    j = json.loads((d / "bounty.json").read_text())
    j.update(id="QED-100", slug="100-arena-test-fixture", title="Arena test fixture", status="arena", reward_sol=0)
    j.pop("practice", None)
    j["arena"] = {"round": 0, "test": True, "opens_at": T0 - 60, "closes_at": T0 + 3600}
    (d / "bounty.json").write_text(json.dumps(j))
    qed = make_harness(prelaunch_closed=True)
    assert qed.bounty("QED-100")["status"] == "open"                     # reachable by its id
    assert "QED-100" not in {b["id"] for b in qed.c.get("/api/bounties").json()}
    assert qed.c.get("/api/arena").json()["rounds"] == []
    assert qed.c.get("/api/arena?include_test=1").json()["rounds"][0]["round"] == 0
    sol = (REPO / "practice" / "Solution.lean").read_text() + "\n-- dry run\n"
    data = qed.archive(sol)
    c = qed.commit(data, bounty="QED-100")
    qed.reveal(c["id"], data)
    qed.work()
    assert qed.get_commit(c["id"])["state"] == "accepted"
    assert qed.c.get("/api/feed").json() == [] and qed.c.get("/api/attempts").json() == []
    st = qed.c.get("/api/stats").json()
    assert st["accepted"] == 0 and st["provers"] == 0
    lb = qed.c.get("/api/arena/leaderboard").json()
    assert lb["players"] == [] and lb["models"] == []
    assert qed.c.get("/api/arena?include_test=1").json()["rounds"][0]["tasks"][0]["places"][0]["points"] == 10


def test_commit_sent_before_the_round_opened_does_not_count(make_harness, tmp_path, monkeypatch):
    """The round must be open when the commit transaction lands on chain, not only when it is registered."""
    import app.main as main
    _arena(tmp_path, monkeypatch)
    qed = make_harness(dev_skip_chain=False)
    qed.clock.advance(seconds=3600 + 120)                 # the round is open now
    def chain(block_time):
        return lambda *a, **k: {"ok": True, "reason": None, "signer": None, "slot": 5, "block_time": block_time}
    monkeypatch.setattr(main, "verify_commit_memo", chain(T0 + 3600 - 60))   # sent a minute before opening
    r = qed.commit(qed.sorry(), bounty="QED-104", expect=409)
    assert "before the bounty opened" in r["detail"]
    monkeypatch.setattr(main, "verify_commit_memo", chain(T0 + 3600 - 5))    # within the clock tolerance
    qed.commit(qed.sorry(), bounty="QED-104")
    monkeypatch.setattr(main, "verify_commit_memo", chain(T0 + 3600 + 60))   # after opening
    qed.commit(qed.archive("-- another\n"), bounty="QED-104")


def test_catalog_refuses_a_time_limit_the_checker_does_not_apply(make_harness, tmp_path, monkeypatch):
    _arena(tmp_path, monkeypatch, extra={"rules": {"time_limit_s": 60}})
    qed = make_harness()
    assert qed.c.get("/api/bounties/QED-104").status_code == 404     # skipped, with a log line saying why
