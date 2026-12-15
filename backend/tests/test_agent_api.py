"""GET /api/agent and /api/agent/attempts serve QED-1's public files as written by the agent."""
import json
from datetime import datetime, timezone


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write(env, clock, state="working", age_s=0):
    d = env / "data" / "agent"
    d.mkdir(parents=True, exist_ok=True)
    (d / "qed1.json").write_text(json.dumps({"agent": "QED-1", "state": state, "heartbeat": _iso(clock() - age_s),
                                             "recent": [], "bounties": []}))
    lines = [{"seq": i, "type": "attempt", "bounty": "QED-000" if i % 2 else "QED-001", "attempt": i} for i in range(1, 8)]
    (d / "attempts.jsonl").write_text("".join(json.dumps(e) + "\n" for e in lines))


def test_offline_when_not_started(qed):
    r = qed.c.get("/api/agent")
    assert r.status_code == 200 and r.json()["state"] == "offline"
    assert qed.c.get("/api/agent/attempts").json() == []


def test_summary_and_stale_heartbeat(qed, env, clock):
    _write(env, clock)
    d = qed.c.get("/api/agent").json()
    assert d["state"] == "working" and d["stale"] is False
    clock.advance(seconds=901)
    d = qed.c.get("/api/agent").json()
    assert d["state"] == "offline" and d["stale"] is True


def test_attempts_filters_and_pages(qed, env, clock):
    _write(env, clock)
    xs = qed.c.get("/api/agent/attempts").json()
    assert [e["seq"] for e in xs] == [7, 6, 5, 4, 3, 2, 1]
    xs = qed.c.get("/api/agent/attempts", params={"bounty_id": "QED-001", "limit": 2}).json()
    assert [e["seq"] for e in xs] == [6, 4]
    xs = qed.c.get("/api/agent/attempts", params={"before": 4}).json()
    assert [e["seq"] for e in xs] == [3, 2, 1]
    assert qed.c.get("/api/agent/attempts", params={"bounty_id": "QED-999"}).status_code == 404
    assert qed.c.get("/api/agent/attempts", params={"limit": 0}).status_code == 422
