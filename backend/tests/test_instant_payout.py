from pathlib import Path
"""QED_CHALLENGE_WINDOW_H=0: the winner is payable right after the checks; the admin can still void before payment."""
import textwrap

from tests.test_mark_paid_chain import ACCEPT_CHECKER   # a checker that accepts every archive


def _win(make_harness, tmp_path, monkeypatch):
    monkeypatch.setenv("QED_CHALLENGE_WINDOW_H", "0")
    chk = tmp_path / "accept_check.py"
    chk.write_text(textwrap.dedent(ACCEPT_CHECKER))
    qed = make_harness(checker=chk)
    data = qed.archive("-- winning proof\n")
    c = qed.commit(data)
    qed.reveal(c["id"], data)
    qed.work()
    qed.tick()
    return qed, c


def test_payable_right_after_checks(make_harness, tmp_path, monkeypatch):
    qed, c = _win(make_harness, tmp_path, monkeypatch)
    b = qed.bounty()
    assert b["status"] == "payable"                      # no 48 h wait
    assert b["payout"]["status"] == "proposed" and b["payout"]["commit_id"] == c["id"]


def test_admin_can_void_a_payable_winner_before_payment(make_harness, tmp_path, monkeypatch):
    qed, c = _win(make_harness, tmp_path, monkeypatch)
    r = qed.c.post("/api/admin/challenge/QED-004", json={"reason": "checker bug"}, headers=qed.admin)
    assert r.status_code == 200, r.text
    b = qed.bounty()
    assert b["status"] == "open" and b["winner"] is None
    assert b["payout"]["status"] == "voided"
    assert qed.c.post("/api/admin/mark-paid/QED-004", json={"tx_signature": qed.txsig()},
                      headers=qed.admin).status_code == 409


def test_paid_reward_cannot_be_voided(make_harness, tmp_path, monkeypatch):
    qed, c = _win(make_harness, tmp_path, monkeypatch)
    assert qed.c.post("/api/admin/mark-paid/QED-004", json={"tx_signature": qed.txsig()},
                      headers=qed.admin).status_code == 200          # dev mode: recorded as before
    r = qed.c.post("/api/admin/challenge/QED-004", json={"reason": "too late"}, headers=qed.admin)
    assert r.status_code == 409


def test_default_keeps_the_bounty_window(make_harness, tmp_path, monkeypatch):
    monkeypatch.delenv("QED_CHALLENGE_WINDOW_H", raising=False)
    chk = tmp_path / "accept_check.py"
    chk.write_text(textwrap.dedent(ACCEPT_CHECKER))
    qed = make_harness(checker=chk)
    data = qed.archive("-- proof\n")
    c = qed.commit(data)
    qed.reveal(c["id"], data)
    qed.work()
    qed.tick()
    assert qed.bounty()["status"] == "in-challenge"


def test_public_rules_show_the_window_in_force(make_harness, monkeypatch):
    monkeypatch.setenv("QED_CHALLENGE_WINDOW_H", "0")
    h = make_harness()
    assert h.bounty("QED-004")["rules"]["challenge_window_h"] == 0


def test_published_bounties_have_no_waiting_period():
    import glob, json
    files = glob.glob(str(Path(__file__).resolve().parents[2] / "bounties" / "*" / "bounty.json"))
    assert len(files) >= 1
    for f in files:
        rules = json.load(open(f))["rules"]
        assert rules["challenge_window_h"] == 0, f
        assert "comments are ignored" in rules["forbidden_scope"], f
