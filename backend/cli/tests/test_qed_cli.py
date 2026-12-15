import gzip
import hashlib
import importlib.util
import io
import json
import os
import sys
import tarfile
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(os.path.dirname(HERE))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


qed = _load("qed_cli_under_test", os.path.join(BACKEND, "cli", "qed.py"))
fake_api = _load("fake_qed_api", os.path.join(HERE, "fake_qed_api.py"))
sys.path.insert(0, BACKEND)
from qed_solana.memo import b58encode  # noqa: E402
from qed_solana.memo import build_memo as solana_build_memo  # noqa: E402

PROOF = ("import Bounty\nimport Lemmas.A\n\nnamespace Solution\n"
         "theorem target : Bounty.Target := by decide\nend Solution\n")


def run(argv, **kw):
    out, err = io.StringIO(), io.StringIO()
    code = qed.main(argv, out=out, err=err, **kw)
    return code, out.getvalue(), err.getvalue()


def payee():
    return b58encode(os.urandom(32))


@pytest.fixture
def proof_dir(tmp_path):
    d = tmp_path / "proof"
    (d / "Lemmas").mkdir(parents=True)
    (d / ".lake").mkdir()
    (d / "Solution.lean").write_bytes(PROOF.encode())
    (d / "Lemmas" / "A.lean").write_bytes(b"theorem a : True := trivial\n")
    (d / "Bounty.lean").write_text("namespace Bounty\nend Bounty\n")  # from `qed get`: skipped
    (d / "lakefile.lean").write_text("import Lake\n")
    (d / ".lake" / "Junk.lean").write_text("junk")
    (d / "README.md").write_text("notes")
    return d


@pytest.fixture
def api(monkeypatch):
    srv = fake_api.FakeQedApi()
    base = srv.start()
    monkeypatch.setenv("QED_API", base)
    yield srv
    srv.stop()


# ------------------------------------------------------------------ pack

def test_pack_is_deterministic(proof_dir, tmp_path):
    a = qed.pack_bytes(qed.collect_files([str(proof_dir)]))
    now = time.time()
    for p in proof_dir.rglob("*.lean"):
        os.utime(p, (now + 1000, now + 1000))
        os.chmod(p, 0o600)
    b = qed.pack_bytes(qed.collect_files([str(proof_dir)]))
    assert a == b
    assert a[:2] == b"\x1f\x8b" and a[3] == 0 and a[4:8] == b"\0\0\0\0"  # no name, mtime 0
    with tarfile.open(fileobj=io.BytesIO(a), mode="r:gz") as tar:
        members = tar.getmembers()
        assert [m.name for m in members] == ["Lemmas/A.lean", "Solution.lean"]
        for m in members:
            assert m.isfile() and m.mtime == 0 and m.uid == 0 and m.gid == 0
            assert m.uname == "" and m.gname == "" and m.mode == 0o644
            assert qed.NAME_RE.match(m.name)
        assert tar.extractfile("Solution.lean").read() == PROOF.encode()   # byte for byte


def test_pack_order_independent(tmp_path):
    (tmp_path / "Solution.lean").write_bytes(PROOF.encode())
    (tmp_path / "Helper.lean").write_text("def x := 1\n")
    s, h = str(tmp_path / "Solution.lean"), str(tmp_path / "Helper.lean")
    assert qed.pack_bytes(qed.collect_files([s, h])) == qed.pack_bytes(qed.collect_files([h, s]))
    assert gzip.decompress(qed.pack_bytes(qed.collect_files([s]))).count(b"Solution.lean") == 1


def test_pack_command(proof_dir, tmp_path):
    out_path = tmp_path / "solution.tar.gz"
    code, out, _ = run(["pack", str(proof_dir), "-o", str(out_path)])
    assert code == 0
    data = out_path.read_bytes()
    assert hashlib.sha256(data).hexdigest() in out
    assert "skipped Bounty.lean" in out and "skipped lakefile.lean" in out
    assert "Junk" not in out and "README" not in out


def test_pack_lint_warns_on_sorry(tmp_path):
    (tmp_path / "Solution.lean").write_text("theorem t : False := by\n  sorry\n")
    code, out, _ = run(["pack", str(tmp_path / "Solution.lean"), "-o",
                        str(tmp_path / "s.tar.gz")])
    assert code == 0 and "Solution.lean:2: `sorry`" in out


@pytest.mark.parametrize("setup,needle", [
    (lambda d: (d / "Other.lean").write_text("x"), "Solution.lean missing"),
    (lambda d: (d / "my-proof.lean").write_text("x"), "not allowed"),
    (lambda d: (d / "Bounty.lean").write_text("x"), "reserved"),
    (lambda d: (d / "notes.txt").write_text("x"), "only .lean"),
    (lambda d: (d / "Solution.lean").write_bytes(b"\xff\xfe bad"), "UTF-8"),
])
def test_pack_rejects(tmp_path, setup, needle):
    setup(tmp_path)
    target = next(p for p in tmp_path.iterdir())
    with pytest.raises(qed.QedError) as e:
        qed.collect_files([str(target)])
    assert needle in str(e.value)


def test_pack_rejects_symlink_and_too_many(tmp_path):
    (tmp_path / "Real.lean").write_text("x")
    os.symlink(tmp_path / "Real.lean", tmp_path / "Solution.lean")
    with pytest.raises(qed.QedError, match="symlink"):
        qed.collect_files([str(tmp_path / "Solution.lean")])
    big = tmp_path / "big"
    big.mkdir()
    (big / "Solution.lean").write_text("x")
    for i in range(qed.MAX_FILES):
        (big / f"M{i}.lean").write_text("x")
    with pytest.raises(qed.QedError, match="too many"):
        qed.collect_files([str(big)])


# ------------------------------------------------------------------ memo

def test_memo_matches_qed_solana(tmp_path):
    for _ in range(50):
        p, sha = payee(), hashlib.sha256(os.urandom(8)).hexdigest()
        assert qed.build_memo("QED-004", p, sha) == solana_build_memo("QED-004", p, sha)
        assert qed.is_valid_pubkey(p)


def test_memo_command(tmp_path):
    archive = tmp_path / "solution.tar.gz"
    archive.write_bytes(qed.pack_bytes({"Solution.lean": PROOF.encode()}))
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    p = payee()
    code, out, _ = run(["memo", "4", "--wallet", p, "--archive", str(archive)])
    memo = f"qed:QED-004:{p}:{sha}"
    assert code == 0
    assert f"\n{memo}\n" in out
    assert f"--with-memo '{memo}'" in out
    assert "YOURSELF" in out and "pays them, not you" in out
    code, out, _ = run(["memo", "QED-004", "--wallet", p, "--archive", str(archive), "-q"])
    assert out == memo + "\n"


def test_memo_validates(tmp_path):
    archive = tmp_path / "solution.tar.gz"
    archive.write_bytes(qed.pack_bytes({"Solution.lean": b"x"}))
    code, _, err = run(["memo", "QED-004", "--wallet", "nope", "--archive", str(archive)])
    assert code == 1 and "bad wallet" in err
    code, _, err = run(["memo", "QED-04x", "--wallet", payee(), "--archive", str(archive)])
    assert code == 1 and "bad bounty id" in err
    (tmp_path / "plain.txt").write_text("hi")
    code, _, err = run(["memo", "QED-004", "--wallet", payee(), "--archive",
                        str(tmp_path / "plain.txt")])
    assert code == 1 and "not a .tar.gz" in err


def test_normalize_bounty_id():
    assert qed.normalize_bounty_id("qed-004") == "QED-004"
    assert qed.normalize_bounty_id("12") == "QED-012"
    with pytest.raises(qed.QedError):
        qed.normalize_bounty_id("QED-0004")


# ------------------------------------------------------------------ HTTP against a fake API

def test_bounties_and_show(api):
    code, out, _ = run(["bounties"])
    assert code == 0 and "QED-004" in out and "3 SOL" in out and "Example bounty" in out
    code, out, _ = run(["bounties", "--json"])
    assert json.loads(out)[0]["id"] == "QED-004"
    code, out, _ = run(["show", "qed-004"])
    assert code == 0 and "def Target" in out and "reveal_window_h: 2" in out


def test_api_flag_position_and_unreachable(api, monkeypatch):
    base = os.environ["QED_API"]
    monkeypatch.setenv("QED_API", "http://127.0.0.1:9")
    assert run(["bounties", "--api", base])[0] == 0
    assert run(["--api", base, "bounties"])[0] == 0
    code, _, err = run(["bounties"])
    assert code == 1 and "cannot reach the QED API" in err


def test_get_downloads_statement(api, tmp_path):
    target = tmp_path / "Bounty.lean"
    code, out, _ = run(["get", "QED-004", "-o", str(target)])
    assert code == 0 and target.read_text() == fake_api.SOURCE
    assert "matches the bounty's statement_sha256" in out
    target.write_text("changed")
    code, _, err = run(["get", "QED-004", "-o", str(target)])
    assert code == 1 and "--force" in err
    assert run(["get", "QED-004", "-o", str(target), "--force"])[0] == 0
    code, _, err = run(["get", "QED-999", "-o", str(tmp_path / "x.lean")])
    assert code == 1 and "HTTP 404" in err


def test_commit_reveal_status_flow(api, tmp_path):
    archive = tmp_path / "solution.tar.gz"
    archive.write_bytes(qed.pack_bytes({"Solution.lean": PROOF.encode()}))
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    p, sig = payee(), b58encode(os.urandom(64))

    code, out, err = run(["commit", "QED-004", "--wallet", p, "--archive", str(archive),
                          "--tx", sig, "--agent-name", "prover-7", "--agent-model", "m-1"])
    assert code == 0, err
    body = json.loads(api.requests[-1]["body"])
    assert body == {"bounty_id": "QED-004", "payee": p, "archive_sha256": sha,
                    "tx_signature": sig, "agent": {"name": "prover-7", "model": "m-1"}}
    assert api.requests[-1]["headers"]["Content-Type"] == "application/json"
    assert "next: qed reveal 1" in out and "warning" not in out

    code, out, err = run(["reveal", "1", str(archive)])
    assert code == 0, err
    req = api.requests[-1]
    assert req["path"] == "/api/commits/1/reveal"
    assert req["headers"]["Content-Type"].startswith("multipart/form-data; boundary=")
    assert api.commits[1]["status"] == "revealed"
    assert api.commits[1]["archive_filename"] == "solution.tar.gz"

    code, out, _ = run(["status", "1"])
    assert code == 0 and "status: revealed" in out
    code, out, _ = run(["status", "1", "--json"])
    assert json.loads(out)["archive_sha256"] == sha


def test_commit_without_agent_and_validation(api, tmp_path):
    archive = tmp_path / "s.tar.gz"
    archive.write_bytes(qed.pack_bytes({"Solution.lean": b"x"}))
    p, sig = payee(), b58encode(os.urandom(64))
    assert run(["commit", "QED-004", "--wallet", p, "--archive", str(archive), "--tx", sig])[0] == 0
    assert "agent" not in json.loads(api.requests[-1]["body"])
    n = len(api.requests)
    code, _, err = run(["commit", "QED-004", "--wallet", p, "--archive", str(archive),
                        "--tx", "short"])
    assert code == 1 and "bad --tx" in err and len(api.requests) == n  # nothing sent


def test_commit_not_finalized_hint(api, tmp_path):
    archive = tmp_path / "s.tar.gz"
    archive.write_bytes(qed.pack_bytes({"Solution.lean": b"x"}))
    api.fail_commit = (422, "commit transaction not verified: tx_not_found: no transaction")
    code, _, err = run(["commit", "QED-004", "--wallet", payee(), "--archive", str(archive),
                        "--tx", b58encode(os.urandom(64))])
    assert code == 1 and "HTTP 422" in err and "wait and run the same command again" in err


def test_reveal_wrong_archive_shows_api_detail(api, tmp_path):
    good, bad = tmp_path / "good.tar.gz", tmp_path / "bad.tar.gz"
    good.write_bytes(qed.pack_bytes({"Solution.lean": b"good"}))
    bad.write_bytes(qed.pack_bytes({"Solution.lean": b"bad"}))
    run(["commit", "QED-004", "--wallet", payee(), "--archive", str(good),
         "--tx", b58encode(os.urandom(64))])
    code, _, err = run(["reveal", "1", str(bad)])
    assert code == 1 and "HTTP 400" in err and "does not match" in err


def test_injected_transport():
    calls = []

    def transport(method, url, headers, body, timeout):
        calls.append((method, url, headers, body))
        return 200, {}, json.dumps({"id": 9, "status": "verified"}).encode()

    code, out, _ = run(["status", "9", "--api", "https://qed.example.test/"],
                       transport=transport)
    assert code == 0 and "status: verified" in out
    assert calls[0][:2] == ("GET", "https://qed.example.test/api/commits/9")
    assert calls[0][2]["User-Agent"].startswith("qed-cli/")


# ------------------------------------------------------------------ check (local run of the open checker)

def _fake_lean(tmp_path, monkeypatch):
    home = tmp_path / "lean"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / "lean").write_bytes(b"")
    monkeypatch.setenv("LEAN_HOME", str(home))


def _verdict_checker(tmp_path, result, reason=None, axioms=("propext", "Quot.sound"), code=None):
    p = tmp_path / "fake_check.py"
    v = {"bounty": "QED-004", "result": result, "reason": reason, "axioms": list(axioms), "lean": "4.34.0", "seconds": 1.5}
    p.write_bytes(("import json, sys\n"
                   f"v = json.loads({json.dumps(json.dumps(v))})\n"
                   "json.dump(v, open(sys.argv[sys.argv.index('--json') + 1], 'w'))\n"
                   f"sys.exit({code if code is not None else (0 if result == 'accepted' else 3 if result == 'error' else 1)})\n").encode())
    return str(p)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the checker sandbox is Linux-only")
@pytest.mark.parametrize("result,reason,code,want", [
    ("accepted", None, 0, ["✓ built in sandbox, no network", "✓ type = Bounty.Target",
                           "✓ axioms: propext, Quot.sound", "✓ leanchecker replay", "ACCEPTED (1.5 s)"]),
    ("rejected", "forbidden token `sorry` in Solution.lean:6", 1, ["✗ forbidden token `sorry`", "REJECTED"]),
    ("error", "statement failed to build (checker problem, not yours)", 3, ["could not check: statement failed"]),
])
def test_check_prints_the_checker_steps(proof_dir, tmp_path, monkeypatch, api, result, reason, code, want):
    _fake_lean(tmp_path, monkeypatch)
    chk = _verdict_checker(tmp_path, result, reason)
    c, out, err = run(["check", "QED-004", str(proof_dir), "--checker", chk])
    assert c == code, err
    for line in want:
        assert line in out, out
    assert ("archive sha256" in out) == (result == "accepted")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the checker sandbox is Linux-only")
def test_check_downloads_a_statement_this_clone_does_not_have(proof_dir, tmp_path, monkeypatch, api):
    _fake_lean(tmp_path, monkeypatch)
    seen = tmp_path / "seen.json"
    p = tmp_path / "spy_check.py"
    p.write_bytes(("import json, os, sys\n"
                   "d = sys.argv[1]\n"
                   f"json.dump({{'meta': json.load(open(os.path.join(d, 'bounty.json'))), "
                   f"'stmt': open(os.path.join(d, 'Bounty.lean')).read()}}, open({str(seen)!r}, 'w'))\n"
                   "json.dump({'result': 'accepted', 'axioms': [], 'seconds': 0.1}, open(sys.argv[sys.argv.index('--json') + 1], 'w'))\n"
                   "sys.exit(0)\n").encode())
    monkeypatch.setattr(qed, "REPO_DIR", str(tmp_path / "no-repo"))
    c, out, err = run(["check", "QED-004", str(proof_dir), "--checker", str(p)])
    assert c == 0, err
    got = json.loads(seen.read_text())
    assert got["stmt"] == fake_api.SOURCE and got["meta"]["id"] == "QED-004"
    assert got["meta"]["statement_sha256"] == hashlib.sha256(fake_api.SOURCE.encode()).hexdigest()
    assert "downloaded statement" in out


def test_check_says_what_is_missing(proof_dir, tmp_path, monkeypatch):
    if not sys.platform.startswith("linux"):
        c, out, err = run(["check", "QED-000", str(proof_dir)])
        assert c == 1 and "Linux" in err
        return
    c, out, err = run(["check", "QED-000", str(proof_dir), "--checker", str(tmp_path / "nope.py")])
    assert c == 1 and "checker not found" in err
    monkeypatch.setenv("LEAN_HOME", str(tmp_path / "no-lean"))
    c, out, err = run(["check", "QED-000", str(proof_dir), "--checker", _verdict_checker(tmp_path, "accepted")])
    assert c == 1 and "Lean not found" in err


@pytest.mark.skipif(not os.path.isfile(os.path.join(os.environ.get("LEAN_HOME", "/opt/lean-4.34.0-linux"), "bin", "lean")),
                    reason="Lean 4.34.0 not installed")
def test_check_real_checker_on_the_practice_proof():
    """The banner's command, for real: the published practice solution passes the real checker."""
    repo = os.path.dirname(BACKEND)
    c, out, err = run(["check", "QED-000", os.path.join(repo, "practice", "Solution.lean")])
    assert c == 0, out + err
    assert "ACCEPTED" in out and "✓ leanchecker replay" in out


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the checker sandbox is Linux-only")
@pytest.mark.parametrize("result,code", [("accepted", 0), ("rejected", 1), ("error", 3)])
def test_check_json_stdout_is_one_json_object(tmp_path, monkeypatch, api, result, code):
    _fake_lean(tmp_path, monkeypatch)
    d = tmp_path / "p"
    d.mkdir()
    (d / "Solution.lean").write_bytes(b"import Bounty\ntheorem Solution.target : Bounty.Target := by\n  sorry\n")
    chk = _verdict_checker(tmp_path, result, None if result == "accepted" else "why")
    c, out, err = run(["check", "QED-004", str(d), "--checker", chk, "--json"])
    assert c == code, err
    v = json.loads(out)                                   # the whole stdout, nothing stripped
    assert v["result"] == result
    assert "warning:" in err and "checking 1 file(s)" in err   # diagnostics went to stderr
    c, out, err = run(["check", "QED-004", str(d), "--checker", chk])
    assert "checking 1 file(s)" in out and "warning:" in out     # the normal mode still prints its steps


def test_get_force_keeps_the_old_file_when_the_hash_is_wrong(api, tmp_path, monkeypatch):
    target = tmp_path / "Bounty.lean"
    target.write_bytes(b"my earlier copy")
    monkeypatch.setitem(fake_api.BOUNTY, "statement_sha256", "00" * 32)     # the server's hash disagrees
    code, out, err = run(["get", "QED-004", "-o", str(target), "--force"])
    assert code == 1 and "mismatch" in err and "nothing was written" in err
    assert target.read_bytes() == b"my earlier copy" and not (tmp_path / "Bounty.lean.part").exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the checker sandbox is Linux-only")
def test_check_refuses_another_bountys_folder_or_verdict(proof_dir, tmp_path, monkeypatch, api):
    _fake_lean(tmp_path, monkeypatch)
    other = tmp_path / "practice-copy"
    other.mkdir()
    (other / "bounty.json").write_text(json.dumps({"id": "QED-000", "statement_sha256": "x"}))
    (other / "Bounty.lean").write_text("namespace Bounty\nend Bounty\n")
    chk = _verdict_checker(tmp_path, "accepted")
    c, out, err = run(["check", "QED-004", str(proof_dir), "--checker", chk, "--bounty-dir", str(other)])
    assert c == 1 and "folder of QED-000, not QED-004" in err and "ACCEPTED" not in out
    p = tmp_path / "wrong_answer.py"                      # a checker that answers for another bounty
    p.write_bytes(b"import json, sys\njson.dump({'bounty': 'QED-000', 'result': 'accepted', 'axioms': []}, "
                  b"open(sys.argv[sys.argv.index('--json') + 1], 'w'))\n")
    c, out, err = run(["check", "QED-004", str(proof_dir), "--checker", str(p)])
    assert c == 1 and "answered for QED-000, not QED-004" in err and "ACCEPTED" not in out


def test_get_leaves_a_neighbouring_part_file_alone(api, tmp_path):
    (tmp_path / "Bounty.lean.part").write_bytes(b"someone else's file")
    code, out, err = run(["get", "QED-004", "-o", str(tmp_path / "Bounty.lean")])
    assert code == 0, err
    assert (tmp_path / "Bounty.lean").read_text() == fake_api.SOURCE
    assert (tmp_path / "Bounty.lean.part").read_bytes() == b"someone else's file"
    assert not list(tmp_path.glob(".qed-get-*"))
