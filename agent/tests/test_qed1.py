"""QED-1 tests. The model is a stub; Lean and checker/check.py are real."""
import http.server
import json
import shutil
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from qed1 import lean, llm  # noqa: E402
from qed1.__main__ import main as cli  # noqa: E402
from qed1.config import Config  # noqa: E402
from qed1.journal import Journal  # noqa: E402
from qed1.llm import ModelError, Reply  # noqa: E402
from qed1.runner import Agent, RefusedToStart, guard_reference  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
PRACTICE_OK = (REPO / "practice" / "Solution.lean").read_text()
FAKE_KEY = "sk-test-000000000000000000000000"


def reply(text, cost=0.001):
    return Reply(text=text, tokens_in=1200, tokens_out=400, cost_usd=cost, model="stub", seconds=0.1)


def block(code):
    return f"Plan: unfold the transfer and split on the condition.\n\n```lean4\n{code}\n```"


class Stub:
    def __init__(self, texts, cost=0.001):
        self.texts, self.cost, self.seen = list(texts), cost, []

    def __call__(self, cfg, messages):
        self.seen.append(messages)
        if not self.texts:
            raise ModelError("stub exhausted")
        t = self.texts.pop(0)
        if isinstance(t, Exception):
            raise t
        return reply(t, self.cost)


@pytest.fixture
def env(tmp_path, monkeypatch):
    root = tmp_path / "srv"
    (root / "bounties").mkdir(parents=True)
    src = REPO / "bounties" / "000-practice-transfer"
    for d in ("000-practice-transfer", "001-fixture"):
        dst = root / "bounties" / d
        dst.mkdir()
        for f in ("Bounty.lean", "bounty.json"):
            shutil.copy(src / f, dst / f)
    # QED-001 here is a fixture: the practice statement under a paid-bounty id
    p = root / "bounties" / "001-fixture" / "bounty.json"
    j = json.loads(p.read_text())
    j.update(id="QED-001", slug="001-fixture", title="Fixture 001", level="S", reward_sol=0.1, status="pre-launch")
    j.pop("practice", None)
    p.write_text(json.dumps(j))
    cfg = Config()
    cfg.bounties_dir = root / "bounties"
    cfg.data_dir = root / "data"
    cfg.api_key = FAKE_KEY
    cfg.cooldown_s = 0
    cfg.payee = "11111111111111111111111111111111"
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return cfg


def open_bounty(cfg, bid_dir, hours_ago):
    p = cfg.bounties_dir / bid_dir / "bounty.json"
    j = json.loads(p.read_text())
    j["status"] = "open"
    j["opened_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - hours_ago * 3600))
    p.write_text(json.dumps(j))


def practice(agent):
    return next(b for b in agent.catalog() if b["id"] == "QED-000")


# ------------------------------------------------------------------ the loop

def test_practice_run_learns_from_errors(env):
    linarith = PRACTICE_OK.replace("omega", "linarith")
    stub = Stub([block(linarith), block(PRACTICE_OK.replace("omega", "sorry")), "I think it is true.", block(PRACTICE_OK)])
    a = Agent(env, model=stub, sleep=lambda s: None)
    assert a.play(practice(a)) == "proved"
    att = a.journal.attempts("QED-000")
    assert [e["category"] for e in att] == ["mathlib", "forbidden", "no-code", "proved"]
    assert "linarith" in att[0]["stuck_at"]
    # Lean's real error went back to the model, with the Mathlib hint
    fb = stub.seen[1][-1]["content"]
    assert "unknown tactic" in fb and "Mathlib is not available" in fb
    # the official checker accepted the exact archive whose hash is in the journal
    out = env.out_dir / "QED-000"
    arch = (out / "solution.tar.gz").read_bytes()
    assert lean.sha256(arch) == att[-1]["archive_sha256"]
    v = lean.official_check(env, a.chk, env.bounties_dir / "000-practice-transfer", arch)
    assert v["result"] == "accepted"
    assert att[-1]["memo"] == f"qed:QED-000:{env.payee}:{att[-1]['archive_sha256']}"
    assert "solana transfer" in (out / "NEXT.txt").read_text()
    ok, _ = a.journal.verify()
    assert ok


def test_winning_code_hidden_until_reveal(env, monkeypatch):
    a = Agent(env, model=Stub([block(PRACTICE_OK)]), sleep=lambda s: None)
    assert a.play(practice(a)) == "proved"
    a.summary("idle")
    pub_log = (env.public_dir / "attempts.jsonl").read_text()
    pub = json.loads((env.public_dir / "qed1.json").read_text())
    win = [e for e in pub["recent"] if e.get("type") == "attempt"][0]
    assert "code" not in win and win["code_hidden"] == "until reveal"
    assert "Solution.target" not in pub_log and "omega" not in pub_log
    # reveal publishes it, and the chain still verifies
    monkeypatch.setenv("QED1_DATA_DIR", str(env.data_dir))
    assert cli(["reveal", "QED-000"]) == 0
    J = Journal(env.data_dir)
    assert J.verify()[0]
    assert "omega" in (env.public_dir / "attempts.jsonl").read_text()
    assert J.bounty_state("QED-000") == "revealed"


def test_failed_attempts_are_public_with_lean_output(env):
    stub = Stub([block(PRACTICE_OK.replace("omega", "simp"))] * 2)
    a = Agent(env, model=stub, sleep=lambda s: None)
    assert a.play(practice(a), max_attempts=2) == "gave-up"
    a.summary("idle")
    pub = json.loads((env.public_dir / "qed1.json").read_text())
    att = [e for e in pub["recent"] if e.get("type") == "attempt"]
    assert len(att) == 2 and all("code" in e and e["lean_output"] for e in att)
    assert pub["bounties"][0]["state"] == "gave-up"
    assert pub["totals"]["practice_attempts"] == 2 and pub["totals"]["attempts"] == 0


def test_key_never_written(env):
    a = Agent(env, model=Stub([block(PRACTICE_OK.replace("omega", "linarith")), block(PRACTICE_OK)]), sleep=lambda s: None)
    a.play(practice(a))
    a.summary("idle")
    for f in env.data_dir.rglob("*"):
        if f.is_file():
            assert FAKE_KEY not in f.read_text(errors="ignore"), f


# ------------------------------------------------------------------ fair play

def test_prelaunch_bounties_cannot_be_played(env):
    a = Agent(env, model=Stub([]))
    b = next(x for x in a.catalog() if x["id"] == "QED-001")
    ok, why = a.eligible(b, time.time())
    assert not ok and "not open" in why


def test_head_start(env):
    assert abs(env.head_start_h * 60 - 10) < 1e-9          # 10 minutes by default
    open_bounty(env, "001-fixture", hours_ago=6 / 60)
    a = Agent(env, model=Stub([]))
    b = next(x for x in a.catalog() if x["id"] == "QED-001")
    ok, why = a.eligible(b, time.time())
    assert not ok and "head start" in why
    open_bounty(env, "001-fixture", hours_ago=11 / 60)
    b = next(x for x in a.catalog() if x["id"] == "QED-001")
    assert a.eligible(b, time.time()) == (True, "ok")


def test_head_start_in_minutes_from_env(monkeypatch):
    from qed1.config import Config
    monkeypatch.setenv("QED1_HEAD_START_MIN", "25")
    assert abs(Config.from_env().head_start_h - 25 / 60) < 1e-9


def test_arena_round_clock(env):
    p = env.bounties_dir / "001-fixture" / "bounty.json"
    j = json.loads(p.read_text())
    iso_ = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    j["status"], j["arena"] = "arena-draft", {"round": 1, "opens_at": iso_(time.time() - 3600), "closes_at": iso_(time.time() + 3600)}
    p.write_text(json.dumps(j))
    a = Agent(env, model=Stub([]))
    b = lambda: next(x for x in a.catalog() if x["id"] == "QED-001")
    assert not a.eligible(b(), time.time())[0]                          # a draft round is never played
    j["status"] = "arena"
    j["arena"]["opens_at"] = iso_(time.time() - 5 * 60)
    p.write_text(json.dumps(j))
    ok, why = a.eligible(b(), time.time())
    assert not ok and "head start" in why                             # 5 minutes into the round
    j["arena"]["opens_at"] = iso_(time.time() - 3600)
    p.write_text(json.dumps(j))
    assert a.eligible(b(), time.time()) == (True, "ok")
    j["arena"]["closes_at"] = iso_(time.time() - 60)
    p.write_text(json.dumps(j))
    assert a.eligible(b(), time.time()) == (False, "Arena round finished")


def test_level_filter(env):
    env.levels = ("M",)
    open_bounty(env, "001-fixture", hours_ago=100)
    a = Agent(env, model=Stub([]))
    b = next(x for x in a.catalog() if x["id"] == "QED-001")
    assert not a.eligible(b, time.time())[0]


def test_cli_once_refuses_prelaunch(env, monkeypatch):
    monkeypatch.setenv("QED1_BOUNTIES_DIR", str(env.bounties_dir))
    monkeypatch.setenv("QED1_DATA_DIR", str(env.data_dir))
    assert cli(["once", "QED-001"]) == 1
    assert not (env.data_dir / "attempts.jsonl").exists() or not Journal(env.data_dir).attempts()


def test_refuses_when_reference_proofs_reachable(env):
    (env.bounties_dir.parent / "ref").mkdir()
    with pytest.raises(RefusedToStart):
        guard_reference(env)


def test_refuses_solution_inside_bounties(env):
    (env.bounties_dir / "001-fixture" / "Solution.lean").write_text("--")
    with pytest.raises(RefusedToStart):
        Agent(env, model=Stub([]))


def test_prompt_contains_only_public_material(env):
    stub = Stub([block(PRACTICE_OK)])
    a = Agent(env, model=stub, sleep=lambda s: None)
    a.play(practice(a))
    sent = json.dumps(stub.seen)
    assert (env.bounties_dir / "000-practice-transfer" / "Bounty.lean").read_text().strip()[:200] in json.loads(
        json.dumps(stub.seen[0][1]["content"]))
    assert FAKE_KEY not in sent


# ------------------------------------------------------------------ limits

def test_daily_budget_pauses(env):
    env.budget_day_usd = 0.002
    env.price_in = env.price_out = 0          # worst case 0: only real spend counts here
    stub = Stub([block(PRACTICE_OK.replace("omega", "simp"))] * 5, cost=0.0015)
    a = Agent(env, model=stub, sleep=lambda s: None)
    assert a.play(practice(a)) == "budget"
    assert len(a.journal.attempts()) == 2


def test_model_errors_stop_after_three(env):
    stub = Stub([ModelError("HTTP 500: boom")] * 3)
    a = Agent(env, model=stub, sleep=lambda s: None)
    assert a.play(practice(a)) == "model-error"
    assert not a.journal.attempts()
    assert sum(e["type"] == "model-error" for e in a.journal.entries) == 3


# ------------------------------------------------------------------ journal integrity

def test_tampering_is_detected(env):
    a = Agent(env, model=Stub([block(PRACTICE_OK.replace("omega", "simp")), block(PRACTICE_OK)]), sleep=lambda s: None)
    a.play(practice(a))
    p = env.data_dir / "attempts.jsonl"
    lines = p.read_text().splitlines()
    e = json.loads(lines[1])
    e["category"] = "proved"
    lines[1] = json.dumps(e)
    p.write_text("\n".join(lines) + "\n")
    assert not Journal(env.data_dir).verify()[0]


def test_code_swap_is_detected(env):
    a = Agent(env, model=Stub([block(PRACTICE_OK.replace("omega", "simp"))]), sleep=lambda s: None)
    a.play(practice(a), max_attempts=1)
    p = env.data_dir / "attempts.jsonl"
    lines = [json.loads(x) for x in p.read_text().splitlines()]
    for e in lines:
        if e.get("type") == "attempt":
            e["code"] = "theorem nope : True := trivial"
    p.write_text("".join(json.dumps(e) + "\n" for e in lines))
    assert not Journal(env.data_dir).verify()[0]


# ------------------------------------------------------------------ parsing

def test_extract_and_sanitize():
    t = "plan\n```lean\nimport Mathlib\nimport Aesop\nopen BigOperators Real Nat Topology Rat\n\ntheorem Solution.target : Bounty.Target := by\n  omega\n```"
    code, notes = lean.sanitize(lean.extract(t))
    assert code.startswith("import Bounty\n") and "Mathlib" not in code and "open Nat" in code
    assert len(notes) == 3
    assert lean.extract("no code here") is None
    assert lean.extract("x\n```lean4\na\n```\n```lean4\ntheorem Solution.target : B := b\n```").startswith("theorem")


def test_pack_is_deterministic():
    assert lean.pack("abc\n") == lean.pack("abc\n")


# ------------------------------------------------------------------ HTTP client

class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers.get("Authorization") != f"Bearer {FAKE_KEY}":
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"error":"bad key"}')
            return
        out = {"model": body["model"], "choices": [{"message": {"content": "```lean4\nx\n```"}}],
               "usage": {"prompt_tokens": 1000, "completion_tokens": 500}}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)


def test_chat_client():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = Config()
        cfg.api_base = f"http://127.0.0.1:{srv.server_port}"
        cfg.api_key, cfg.model, cfg.price_in, cfg.price_out = FAKE_KEY, "deepseek-v4-pro", 1.32, 3.96
        r = llm.chat(cfg, [{"role": "user", "content": "hi"}])
        assert r.tokens_in == 1000 and r.tokens_out == 500
        assert abs(r.cost_usd - (1000 * 1.32 + 500 * 3.96) / 1e6) < 1e-12
        cfg.api_key = "sk-wrong"
        with pytest.raises(ModelError) as e:
            llm.chat(cfg, [{"role": "user", "content": "hi"}])
        assert "401" in str(e.value) and "sk-wrong" not in str(e.value)
    finally:
        srv.shutdown()


def test_no_key_no_call():
    cfg = Config()
    cfg.api_key = None
    with pytest.raises(ModelError):
        llm.chat(cfg, [])


def test_budget_leaves_room_for_worst_case(env):
    env.max_tokens, env.price_in, env.price_out, env.budget_day_usd = 10_000, 1.0, 4.0, 0.05
    # worst case per attempt = 10k*4/1e6 + 30k*1/1e6 = 0.07 > 0.05: no attempt may start
    a = Agent(env, model=Stub([block(PRACTICE_OK)]), sleep=lambda s: None)
    assert a.play(practice(a)) == "budget"
    assert not a.journal.attempts()


class ReasoningStub(Stub):
    def __call__(self, cfg, messages):
        self.seen.append(messages)
        t = self.texts.pop(0)
        return Reply(text=t[0], reasoning=t[1], finish=t[2], tokens_in=100, tokens_out=16000, cost_usd=0.001,
                     model="stub", seconds=0.1)


def test_reasoning_only_replies(env):
    stub = ReasoningStub([("", "thinking " * 50, "length"), ("", "draft:\n```lean4\n" + PRACTICE_OK + "\n```", "stop")])
    a = Agent(env, model=stub, sleep=lambda s: None)
    assert a.play(practice(a)) == "proved"
    att = a.journal.attempts()
    assert att[0]["category"] == "too-long" and "Think less" in stub.seen[1][-1]["content"]
    assert att[1]["category"] == "proved" and "reasoning" in att[1]["notes"][0]
    assert att[0]["plan"].startswith("thinking")


def test_model_and_provider_never_public(env):
    env.model, env.api_base = "secret-model-x", "https://api.secret-vendor.example/v1"
    a = Agent(env, model=Stub([block(PRACTICE_OK.replace("omega", "simp")), block(PRACTICE_OK)]), sleep=lambda s: None)
    a.play(practice(a))
    a.summary("idle")
    for f in env.public_dir.rglob("*"):
        txt = f.read_text()
        assert "secret-model-x" not in txt and "secret-vendor" not in txt and '"stub"' not in txt, f
    assert any(e.get("model") for e in a.journal.entries)          # still in the private journal
    assert a.journal.verify()[0]


def test_hidden_test_round_is_never_played(env):
    p = env.bounties_dir / "001-fixture" / "bounty.json"
    j = json.loads(p.read_text())
    iso_ = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    j["status"], j["arena"] = "arena", {"round": 0, "test": True, "opens_at": iso_(time.time() - 7200), "closes_at": iso_(time.time() + 7200)}
    p.write_text(json.dumps(j))
    a = Agent(env, model=Stub([]))
    b = next(x for x in a.catalog() if x["id"] == "QED-001")
    assert a.eligible(b, time.time()) == (False, "test round (not played)")


def test_hidden_paid_test_bounty_is_never_played(env):
    open_bounty(env, "001-fixture", hours_ago=24)              # open long ago: past the head start
    p = env.bounties_dir / "001-fixture" / "bounty.json"
    j = json.loads(p.read_text())
    j["test"] = True
    p.write_text(json.dumps(j))
    a = Agent(env, model=Stub([]))
    b = next(x for x in a.catalog() if x["id"] == "QED-001")
    assert a.eligible(b, time.time()) == (False, "test bounty (not played)")


def test_example_env_works_from_any_folder(tmp_path, monkeypatch):
    """Copying .env.example as is must not point QED-1 at server-only paths."""
    from qed1.config import Config, REPO_DIR
    for k in list(__import__("os").environ):
        if k.startswith("QED1_"):
            monkeypatch.delenv(k)
    active = {}
    for line in (Path(__file__).resolve().parents[1] / ".env.example").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            active[k] = v
    for k, v in active.items():
        monkeypatch.setenv(k, v)
    monkeypatch.chdir(tmp_path)                          # a copy somewhere else, no model call involved
    c = Config.from_env()
    assert not any(str(p).startswith("/srv/") for p in (c.bounties_dir, c.checker, c.data_dir))
    assert c.bounties_dir == REPO_DIR / "bounties" and c.checker == REPO_DIR / "checker" / "check.py"


def test_missing_paths_are_named_at_start(tmp_path):
    from qed1.config import Config
    from qed1.runner import Agent, RefusedToStart
    c = Config()
    c.bounties_dir, c.checker, c.data_dir = tmp_path / "nope", tmp_path / "check.py", tmp_path / "data"
    with pytest.raises(RefusedToStart) as e:
        Agent(c, model=lambda *a, **k: None)
    assert "QED1_BOUNTIES_DIR" in str(e.value) and "QED1_CHECKER" in str(e.value)


def test_public_journal_recomputes_with_a_hidden_proof(tmp_path):
    """Anyone can recompute the published chain, also while a proof's code is still hidden."""
    from qed1.journal import Journal, entry_hash, GENESIS
    J = Journal(tmp_path)
    J.append({"type": "attempt", "bounty": "QED-101", "outcome": "rejected", "code": "theorem x : True := trivial"})
    J.append({"type": "attempt", "bounty": "QED-101", "outcome": "proved", "code": "secret proof",
              "archive_sha256": "ab" * 32})
    pub = [json.loads(l) for l in (tmp_path / "public" / "attempts.jsonl").read_text().splitlines()]
    assert pub[1].get("code_hidden") == "until reveal" and "code" not in pub[1]
    prev = GENESIS
    for e in pub:
        assert e["prev"] == prev and entry_hash(prev, e) == e["hash"]
        prev = e["hash"]


def test_operator_commands_do_not_break_the_chain(tmp_path):
    """The running agent and the operator's reveal/reset write the same journal from two processes."""
    from qed1.journal import Journal
    agent = Journal(tmp_path)
    agent.append({"type": "attempt", "bounty": "QED-101", "outcome": "gave-up"})
    operator = Journal(tmp_path)                          # e.g. `python3 -m qed1 reset QED-101`
    operator.append({"type": "reset", "bounty": "QED-101"})
    agent.append({"type": "attempt", "bounty": "QED-101", "outcome": "rejected"})
    ok, msg = Journal(tmp_path).verify()
    assert ok, msg
    assert [e["seq"] for e in agent.entries] == [1, 2, 3]
    assert any(e["type"] == "reset" for e in agent.entries)      # the agent sees the operator's entry
    operator.rewrite_public_log()
    assert len((tmp_path / "public" / "attempts.jsonl").read_text().splitlines()) == 3


def test_model_timeout_covers_a_long_answer(monkeypatch):
    """The answer is not streamed, so the request must wait long enough for max_tokens of output."""
    from qed1.config import Config
    for k in ("QED1_MAX_TOKENS", "QED1_REQUEST_TIMEOUT_S"):
        monkeypatch.delenv(k, raising=False)
    assert Config.from_env().request_timeout_s >= 300
    monkeypatch.setenv("QED1_MAX_TOKENS", "60000")
    assert Config.from_env().request_timeout_s >= 60000 / 80
    monkeypatch.setenv("QED1_REQUEST_TIMEOUT_S", "900")
    assert Config.from_env().request_timeout_s == 900


def test_line_separator_in_model_text_does_not_break_the_journal(tmp_path):
    """U+2028 is valid inside a JSON string but splitlines() treats it as a line break."""
    from qed1.journal import Journal
    J = Journal(tmp_path)
    J.append({"type": "attempt", "bounty": "QED-101", "outcome": "rejected", "plan": "step one step two end"})
    J.append({"type": "attempt", "bounty": "QED-101", "outcome": "rejected", "plan": "next"})
    again = Journal(tmp_path)                             # what a restart or the operator's command reads
    assert len(again.entries) == 2 and again.entries[0]["plan"] == "step one step two end"
    assert again.verify()[0]
    pub = (tmp_path / "public" / "attempts.jsonl").read_text(encoding="utf-8")
    assert len(pub.splitlines()) == 2                     # escaped on disk, so even splitlines() is safe


def test_unfinished_line_is_set_aside_not_glued_to(tmp_path):
    from qed1.journal import Journal
    J = Journal(tmp_path)
    J.append({"type": "attempt", "bounty": "QED-101", "outcome": "rejected"})
    with open(tmp_path / "attempts.jsonl", "ab") as f:    # a write cut off by a crash
        f.write(b'{"type": "attempt", "bou')
    J2 = Journal(tmp_path)
    J2.append({"type": "attempt", "bounty": "QED-101", "outcome": "rejected"})
    again = Journal(tmp_path)
    assert len(again.entries) == 2 and again.verify()[0]
    side = list(tmp_path.glob("attempts.broken-*.bin"))
    assert len(side) == 1 and side[0].read_bytes() == b'{"type": "attempt", "bou'


def test_summary_writes_do_not_collide(tmp_path):
    import threading
    from qed1.journal import _atomic_write
    errors = []

    def writer(n):
        try:
            for i in range(200):
                _atomic_write(tmp_path / "qed1.json", f'{{"w": {n}, "i": {i}}}'.encode())
        except Exception as e:
            errors.append(e)
    ts = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert errors == [] and json.loads((tmp_path / "qed1.json").read_text())["i"] == 199
    assert not list(tmp_path.glob("*.tmp"))


def test_public_log_with_a_fragment_is_rebuilt_not_appended_to(tmp_path):
    from qed1.journal import Journal
    J = Journal(tmp_path)
    J.append({"type": "attempt", "bounty": "QED-101", "outcome": "rejected"})
    with open(tmp_path / "public" / "attempts.jsonl", "ab") as f:   # a public write cut off by a crash
        f.write(b'{"type": "attem')
    J.append({"type": "attempt", "bounty": "QED-101", "outcome": "rejected"})
    lines = (tmp_path / "public" / "attempts.jsonl").read_text(encoding="utf-8").split("\n")
    assert lines[-1] == "" and [json.loads(l)["seq"] for l in lines[:-1]] == [1, 2]


def test_operator_note_keeps_the_agents_state(tmp_path):
    from qed1.config import Config
    from qed1.journal import Journal
    cfg = Config()
    cfg.data_dir = tmp_path
    agent = Journal(tmp_path)
    agent.write_summary(cfg, "working", current={"bounty": "QED-101", "attempt": 3})
    Journal(tmp_path).write_summary(cfg, None, note="reset QED-104 (operator)", keep_state=True)   # the operator
    s = json.loads((tmp_path / "public" / "qed1.json").read_text())
    assert s["state"] == "working" and s["current"]["bounty"] == "QED-101" and "operator" in s["note"]
