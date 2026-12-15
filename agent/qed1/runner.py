"""The QED-1 loop: bounty → model → Lean → errors back to the model → next attempt.

Fair-play rules enforced here, not just promised:
  * refuses to start if reference proofs are reachable from this machine;
  * the model is sent only what every player sees: Bounty.lean, the bounty text and Lean's errors;
  * a bounty (or a running Arena round) is played only once it is open AND the humans' head start
    (10 minutes by default) has passed —
    pre-launch bounties cannot be played, there is no override (practice QED-000 excepted);
  * a proof is not committed by this process: it holds no wallet key. The operator commits it
    with payee = the treasury, the same commands any player uses;
  * every attempt is appended to a hash-chained journal; the winning code is published at reveal.
"""
from __future__ import annotations

import json
import re
import signal
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import lean
from .config import Config
from .journal import Journal, iso
from .llm import ModelError, chat

SYSTEM = (
    "You are QED-1, a Lean 4 prover playing QED bounties. You write one file, Solution.lean, that proves "
    "`Bounty.Target` from the module Bounty.\n"
    "Hard rules:\n"
    "- Lean 4.34.0 with the core library only. There is NO Mathlib, NO Std/Batteries, NO Aesop: tactics such as "
    "linarith, nlinarith, norm_num, positivity, ring, field_simp, aesop, gcongr do not exist here.\n"
    "- Use core tactics: intro, intros, unfold, simp, simp only, simp_all, omega, decide, rfl, exact, apply, refine, "
    "constructor, cases, rcases, obtain, induction, split, by_cases, have, show, calc, contradiction, exfalso, "
    "and core lemmas (Nat.*, List.*, Int.*).\n"
    "- The file starts with `import Bounty` and must define `theorem Solution.target : Bounty.Target`. "
    "Helper lemmas above it are fine.\n"
    "- Forbidden in code (comments are ignored): sorry, admit, axiom, native_decide, unsafe, implemented_by, "
    "extern, opaque, #eval, #exit, macro, elab, syntax, notation, infix, prefix, postfix, initialize, "
    "set_option trace. Allowed axioms: propext, Classical.choice, Quot.sound.\n"
    "Answer with a short plan, then the complete Solution.lean in one ```lean4 block."
)

HINTS = {
    "mathlib": "That is a Mathlib tactic or lemma and Mathlib is not available. Use omega for linear arithmetic "
               "over Nat/Int, simp/decide/rfl, case splits, and core lemmas such as Nat.mul_le_mul, Nat.div_le_self, "
               "Nat.div_mul_le_self, Nat.le_div_iff_mul_le, Nat.sub_add_cancel.",
    "timeout": "It ran out of time. Avoid large decide or unbounded simp calls; split the proof into small lemmas.",
    "unknown-name": "That name does not exist in core Lean 4.34 or in Bounty.lean. Check the spelling against "
                    "Bounty.lean, or prove the fact yourself as a helper lemma.",
    "wrong-name": "The file must define exactly `theorem Solution.target : Bounty.Target`.",
    "forbidden": "Remove the forbidden construct from the code; the checker rejects the whole file if it "
                 "appears outside a comment.",
    "no-code": "Your reply had no ```lean4 block. Reply with the complete Solution.lean in one ```lean4 block.",
    "too-long": "You ran out of output before writing the proof. Think less, and write the complete Solution.lean "
                "in one ```lean4 block early in your answer.",
    "unsolved-goals": "Some goals are left open. Look at the goal state Lean printed and close each case.",
}


def task_prompt(b: dict) -> str:
    m = b["meta"]
    return (
        f"Bounty {m['id']}: {m.get('title', '')} (level {m.get('level', '?')}).\n{m.get('summary', '')}\n\n"
        "This is Bounty.lean. It is fixed and already compiled for you as the module `Bounty`; do not restate it.\n\n"
        f"```lean4\n{b['source'].rstrip()}\n```\n\n"
        "Complete the following Lean 4 code:\n\n"
        "```lean4\nimport Bounty\nopen Bounty\n\ntheorem Solution.target : Bounty.Target := by\n  sorry\n```\n\n"
        "Before producing the Lean 4 code to formally prove the given theorem, provide a detailed proof plan "
        "outlining the main proof steps and strategies. Then give the complete Solution.lean (no sorry) in one "
        "```lean4 block."
    )


def feedback(k: int, mx: int, cat: str, output: str, notes: list[str]) -> str:
    parts = [f"Attempt {k} of {mx} was rejected ({cat})."]
    if notes:
        parts.append("Note: " + "; ".join(notes) + " (only `import Bounty` is available).")
    if output:
        parts.append("Lean said:\n```\n" + output[:3500] + "\n```")
    if cat in HINTS:
        parts.append(HINTS[cat])
    parts.append("Give the complete corrected Solution.lean in one ```lean4 block.")
    return "\n\n".join(parts)


def plan_of(text: str) -> str:
    """The model's own words before its code: shown on the page as 'what it tried'."""
    i = text.find("```")
    s = re.sub(r"\s+", " ", (text[:i] if i >= 0 else text)).strip()
    return s[:700]


def head_start_txt(h: float) -> str:
    return f"{round(h * 60):g} min" if h < 1 else f"{h:g} h"


def parse_ts(v) -> float | None:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except ValueError:
        return None


class RefusedToStart(SystemExit):
    pass


def guard_reference(cfg: Config) -> None:
    """QED-1 must never be able to read our reference proofs. Refuse to run where they are reachable."""
    bad = []
    for p in (cfg.bounties_dir.parent / "ref", cfg.bounties_dir.parent / "qed-private",
              Path.home() / "Desktop" / "qed-private", cfg.data_dir.parent / "ref"):
        if p.exists():
            bad.append(str(p))
    if cfg.bounties_dir.is_dir():
        for f in cfg.bounties_dir.rglob("*"):
            if f.name in ("Solution.lean", "Teeth.lean") or f.suffix == ".olean":
                bad.append(str(f))
    if bad:
        raise RefusedToStart("QED-1 refuses to start: reference proofs or build files are reachable from here: "
                             + ", ".join(bad[:5]) + ". Run it on a machine that has only the public bounties.")


def check_paths(cfg: Config) -> None:
    """Say plainly which configured path is missing, instead of failing later with a traceback."""
    missing = [f"{name} = {p}" for name, p, ok in (
        ("QED1_BOUNTIES_DIR", cfg.bounties_dir, cfg.bounties_dir.is_dir()),
        ("QED1_CHECKER", cfg.checker, cfg.checker.is_file())) if not ok]
    if missing:
        raise RefusedToStart("QED-1 cannot start, not found: " + "; ".join(missing)
                             + ". Unset these in .env to use the repository's own folders, or point them at the real files.")


class Agent:
    def __init__(self, cfg: Config, model=chat, clock=time.time, sleep=time.sleep, journal: Journal | None = None):
        check_paths(cfg)
        guard_reference(cfg)
        self.cfg, self.model, self.clock, self.sleep = cfg, model, clock, sleep
        self.chk = lean.load_checker(cfg.checker)
        self.journal = journal or Journal(cfg.data_dir, clock=clock)
        try:
            self.journal.rewrite_public_log()             # heal a public log damaged by an earlier crash
        except OSError:
            pass
        self.stop = False

    # ----------------------------------------------------------- catalog

    def catalog(self) -> list[dict]:
        out = []
        for d in sorted(p for p in self.cfg.bounties_dir.iterdir() if p.is_dir()):
            mp, lp = d / "bounty.json", d / "Bounty.lean"
            if not (mp.is_file() and lp.is_file()):
                continue
            meta = json.loads(mp.read_text(encoding="utf-8"))
            raw = lp.read_bytes()
            out.append({"id": meta["id"], "dir": d, "meta": meta, "source": raw.decode("utf-8"),
                        "statement_ok": lean.sha256(raw) == meta.get("statement_sha256")})
        return out

    def titles(self) -> dict:
        return {b["id"]: {"title": b["meta"].get("title"), "level": b["meta"].get("level")} for b in self.catalog()}

    def api_status(self, bid: str) -> str | None:
        if not self.cfg.status_api:
            return None
        try:
            with urllib.request.urlopen(f"{self.cfg.status_api}/api/bounties/{bid}", timeout=20) as r:
                return json.loads(r.read().decode()).get("status")
        except Exception:
            return "unreachable"

    def eligible(self, b: dict, now: float) -> tuple[bool, str]:
        m = b["meta"]
        if m.get("practice"):
            return False, "practice bounty (only on request)"
        if m.get("test") is True:
            return False, "test bounty (not played)"
        if m.get("level") not in self.cfg.levels:
            return False, f"level {m.get('level')} is not played by QED-1"
        if not b["statement_ok"]:
            return False, "statement hash mismatch"
        status = str(m.get("status", "")).lower()
        if status == "arena":                       # a scheduled Arena task: its round sets the clock
            a = m.get("arena") if isinstance(m.get("arena"), dict) else {}
            opened, closes = parse_ts(a.get("opens_at")), parse_ts(a.get("closes_at"))
            if opened is None or closes is None:
                return False, "no Arena schedule"
            if now >= closes:
                return False, "Arena round finished"
            if a.get("test") is True:
                return False, "test round (not played)"
        elif status in ("open", "live"):
            opened = parse_ts(m.get("opened_at"))
            if opened is None:
                return False, "no opened_at date"
        else:
            return False, f"not open ({m.get('status')})"
        if now < opened + self.cfg.head_start_h * 3600:
            return False, f"humans' head start until {iso(opened + self.cfg.head_start_h * 3600)}"
        st = self.journal.bounty_state(b["id"])
        if st in ("proved", "revealed", "gave-up"):
            return False, st
        if self.journal.attempts_since_reset(b["id"]) >= self.cfg.max_attempts:
            return False, "attempt limit"
        api = self.api_status(b["id"])
        if api is not None and api not in ("open", "pending-check"):
            return False, f"API says {api}"
        return True, "ok"

    def summary(self, state, current=None, note=None):
        self._shown = (state, current, note)              # the agent's own state: the heartbeat repeats this,
        return self.journal.write_summary(self.cfg, state, current=current, note=note, titles=self.titles())

    # ----------------------------------------------------------- one bounty

    def play(self, b: dict, max_attempts: int | None = None) -> str:
        cfg, J = self.cfg, self.journal
        mx = max_attempts or cfg.max_attempts
        m = b["meta"]
        base = {"bounty": b["id"], "title": m.get("title"), "level": m.get("level"), "practice": bool(m.get("practice"))}
        ws = lean.Workspace(cfg, self.chk, b["dir"])
        try:
            J.append({**base, "type": "start", "model": cfg.model, "provider": cfg.provider,
                      "statement_sha256": m.get("statement_sha256")})
            task = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": task_prompt(b)}]
            history: list[dict] = []
            errors_in_row = 0
            k = J.attempts_since_reset(b["id"])
            started = iso(self.clock())
            while k < mx and not self.stop:
                if J.spent_since(self.clock() - 86400) + cfg.worst_case_usd() > cfg.budget_day_usd:
                    J.append({**base, "type": "paused", "reason": "daily budget reached"})
                    return "budget"
                if not base["practice"]:
                    api = self.api_status(b["id"])
                    if api is not None and api not in ("open", "pending-check"):
                        J.append({**base, "type": "stopped", "reason": f"bounty is {api}"})
                        return "closed"
                self.summary("working", current={**base, "attempt": k + 1, "max": mx, "since": started})
                try:
                    reply = self.model(cfg, task + history[-4:])
                except ModelError as e:
                    errors_in_row += 1
                    J.append({**base, "type": "model-error", "error": str(e)[:300]})
                    if errors_in_row >= 3:
                        return "model-error"
                    self.sleep(30 * errors_in_row)
                    continue
                errors_in_row = 0
                k += 1
                t0 = time.time()
                code = lean.extract(reply.text)
                from_reasoning = False
                if not code and reply.reasoning:
                    code = lean.extract_fenced(reply.reasoning)
                    from_reasoning = bool(code)
                notes, output, archive, verdict = [], "", None, None
                if from_reasoning:
                    notes.append("code taken from the model's reasoning: the answer itself had none")
                if not code:
                    if reply.finish == "length":
                        cat, stuck, line = "too-long", "ran out of output tokens before writing the proof", None
                    else:
                        cat, stuck, line = "no-code", "the reply had no Lean code block", None
                else:
                    code, more = lean.sanitize(code)
                    notes += more
                    bad = self.chk.first_forbidden(code)
                    if bad:
                        word, line, _ = bad
                        cat, stuck = "forbidden", f"forbidden token `{word}`"
                        output = f"Solution.lean:{line}: forbidden token `{word}`"
                    else:
                        comp = ws.compile(code)
                        output = comp.output
                        if comp.ok:
                            archive = lean.pack(code)
                            verdict = lean.official_check(cfg, self.chk, b["dir"], archive)
                            if verdict["result"] == "accepted":
                                cat, stuck, line = "proved", None, None
                            else:
                                cat, stuck, line = "checker", (verdict.get("reason") or "")[:240], None
                                output = verdict.get("reason") or ""
                        else:
                            cat, stuck, line = lean.classify(output, code)
                proved = cat == "proved"
                e = {**base, "type": "attempt", "attempt": k, "max": mx, "model": reply.model,
                     "tokens_in": reply.tokens_in, "tokens_out": reply.tokens_out, "cost_usd": round(reply.cost_usd, 6),
                     "seconds_model": reply.seconds, "seconds_lean": round(time.time() - t0, 1),
                     "outcome": "proved" if proved else "rejected", "category": cat, "stuck_at": stuck, "line": line,
                     "plan": plan_of(reply.text) or plan_of(reply.reasoning), "finish": reply.finish,
                     "reasoning_chars": len(reply.reasoning), "notes": notes, "lean_output": (output or "")[:4000],
                     "code": code}
                if proved:
                    sha = lean.sha256(archive)
                    payee = cfg.payee or "<TREASURY>"
                    e.update({"archive_sha256": sha, "axioms": verdict.get("axioms"),
                              "memo": f"qed:{b['id']}:{payee}:{sha}", "lean_output": ""})
                    self._save_proof(b["id"], code, archive, sha, payee)
                J.append(e)
                if proved:
                    self.summary("proved", note=f"{b['id']} proved — waiting for the operator to commit it")
                    return "proved"
                history += [{"role": "assistant", "content": f"```lean4\n{code}\n```" if code else reply.text[:2000]},
                            {"role": "user", "content": feedback(k, mx, cat, output, notes)}]
                self.sleep(cfg.cooldown_s)
            if self.stop:
                return "stopped"
            J.append({**base, "type": "gave-up", "attempts": k})
            return "gave-up"
        finally:
            ws.close()

    def _save_proof(self, bid, code, archive, sha, payee):
        d = self.cfg.out_dir / bid
        d.mkdir(parents=True, exist_ok=True)
        (d / "Solution.lean").write_text(code, encoding="utf-8")
        (d / "solution.tar.gz").write_bytes(archive)
        api = self.cfg.status_api or "https://api.qed.example"
        model = self.cfg.model.split("/")[-1][:64]
        (d / "NEXT.txt").write_text(
            f"QED-1 proved {bid}. Accepted by checker/check.py. Archive sha256 {sha}\n"
            "Commit it now, from the QED-1 ops wallet (SOL for fees only). The payee is the treasury.\n\n"
            f"1) solana transfer $(solana address) 0.000001 --with-memo \"qed:{bid}:{payee}:{sha}\" --allow-unfunded-recipient\n\n"
            f"2) curl -s -X POST {api}/api/commits -H 'content-type: application/json' -d "
            f"'{{\"bounty_id\":\"{bid}\",\"payee\":\"{payee}\",\"archive_sha256\":\"{sha}\",\"tx_signature\":\"<SIGNATURE>\","
            f"\"agent\":{{\"name\":\"QED-1\",\"model\":\"{model}\"}}}}'\n\n"
            f"3) curl -s -F archive=@solution.tar.gz {api}/api/commits/<COMMIT_ID>/reveal\n\n"
            f"4) after the reveal: python3 -m qed1 reveal {bid}   (publishes the code in the journal)\n",
            encoding="utf-8")

    # ----------------------------------------------------------- forever

    def run_forever(self):
        def _stop(*_):
            self.stop = True
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        rank = {"S": 0, "M": 1, "L": 2}
        while not self.stop:
            now = self.clock()
            cands, reasons = [], {}
            for b in self.catalog():
                ok, why = self.eligible(b, now)
                if ok:
                    cands.append(b)
                else:
                    reasons[why] = reasons.get(why, 0) + 1
            if not cands:
                self.summary("idle", note=f"waiting for an open bounty or Arena round past the {head_start_txt(self.cfg.head_start_h)} head start")
                self._nap(self.cfg.idle_sleep_s)
                continue
            cands.sort(key=lambda b: (self.journal.attempts_since_reset(b["id"]), rank.get(b["meta"].get("level"), 9), b["id"]))
            res = self.play(cands[0])
            if res == "budget":
                self.summary("paused", note="daily budget reached")
                self._nap(self.cfg.idle_sleep_s)
            elif res == "model-error":
                self.summary("error", note="the model API keeps failing; retrying later")
                self._nap(self.cfg.idle_sleep_s)
        self.summary("stopped", note="stopped by the operator")

    def _nap(self, s):
        end = self.clock() + s
        while not self.stop and self.clock() < end:
            self.sleep(min(60, max(0.0, end - self.clock())))
            if not self.stop:                             # not whatever another process last wrote to the file
                state, current, note = getattr(self, "_shown", ("idle", None, None))
                self.journal.write_summary(self.cfg, state, current=current, note=note, titles=self.titles())
