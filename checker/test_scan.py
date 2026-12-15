"""Forbidden-token scan: comments are ignored the way Lean reads them, anything unclear is scanned whole.
Every case here was compared with what Lean 4.34.0 itself treats as code."""
import io, os, re, sys, tarfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check  # noqa: E402

sys.path.insert(0, os.path.join(HERE, '..', 'backend', 'cli'))
import qed as cli  # noqa: E402


def hit(src):
    h = check.first_forbidden(src)
    return h and h[0]


@pytest.mark.parametrize('src', [
    '-- apply it to the prefix of the history\ntheorem t : True := trivial\n',
    '/- we never use sorry or an axiom here -/\ntheorem t : True := trivial\n',
    '/-- the notation in the statement -/\ntheorem t : True := trivial\n',
    '/-! ## a macro-free proof -/\ntheorem t : True := trivial\n',
    '/- outer /- inner: syntax, elab -/ still a comment: prefix -/\ntheorem t : True := trivial\n',
    'theorem t : True := by\n  trivial -- no sorry needed\n',
    'theorem t_prefix\' : True := trivial\n',          # an identifier that merely contains the word
    'theorem axiomatic : True := trivial\n',
])
def test_comments_and_lookalikes_pass(src):
    assert check.first_forbidden(src) is None


@pytest.mark.parametrize('src,word', [
    ('theorem t : False := by sorry\n', 'sorry'),
    ('axiom a : False\n', 'axiom'),
    ('notation "⊥⊥" => False\n', 'notation'),
    ('def s := "sorry"\n', 'sorry'),                      # strings count as code
    ('/-/- -/ macro "x" : term => `(1)\n', 'macro'),      # Lean: the 3-char opener, so one `-/` closes it
    ('/- a /- b -/ c -/ elab "x" : term => default\n', 'elab'),
    ('def s := "--" syntax "x" : term\n', 'syntax'),      # `--` inside a string is not a comment
    ('def s := "\\"--" prefix:max "!!" => id\n', 'prefix'),
    ('set_option trace.Meta true in\ntheorem t : True := trivial\n', 'set_option trace'),
    ('@[ csimp] theorem t : True := trivial\n', '@[ csimp'),
    ('set_option debug.skipKernelTC true\n', 'debug.'),
    ('binder_predicate x " >> " y:term => `($x > $y)\n', 'binder_predicate'),
])
def test_code_is_caught(src, word):
    assert hit(src) == word


@pytest.mark.parametrize('src', [
    'def S := {x : Int //-x < 0}\ndef s := "-/"\nnotation "q" => 1\n',             # `//` then `-x`
    'theorem t : True \\/-(1:Int) = -1 := Or.inl trivial\ndef s := "-/" notation "q" => 1\n',
    'def f : Id Int := do let x <--1; pure x notation "q" => 1\n',             # `<-` then `-1`
    'def «a--b» := 1 notation "q" => 1\n',
    'def s := s!"{1}" -- notation\n',
    'def s := r"\\" -- notation\n',
    "def c := '\"' -- notation \"\n",
    'def s := "{" -- notation\n',
])
def test_unclear_files_are_scanned_whole(src):
    assert check.code_only(src) is None
    h = check.first_forbidden(src)
    assert h and h[0] == 'notation' and h[2] is True


def test_whole_scan_still_rejects_comment_words():
    # the price of the safe fallback: in such a file a word in a comment counts
    assert hit('def S := {x : Int //-x < 0} -- prefix\n') == 'prefix'


def test_cli_copy_matches_the_checker():
    assert cli.FORBIDDEN_WORDS == check.FORBIDDEN_WORDS
    assert cli.FORBIDDEN == check.FORBIDDEN
    assert cli.SYMBOL_TOKENS == check.SYMBOL_TOKENS
    assert cli.EXOTIC.pattern == check.EXOTIC.pattern
    for src in ['-- prefix\nx', '/-/- -/ sorry', 'def S := {x : Int //-x < 0}', 'a "--" b']:
        assert cli.code_only(src) == check.code_only(src)


def test_cli_lint_ignores_comments():
    assert cli.lint({'Solution.lean': b'-- the prefix\ntheorem t : True := trivial\n'}) == []
    w = cli.lint({'Solution.lean': b'theorem t : False := by\n  sorry\n'})
    assert w and 'Solution.lean:2: `sorry`' in w[0]


LEAN_HOME = os.environ.get('LEAN_HOME', '/opt/lean-4.34.0-linux')
PRACTICE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'bounties', '000-practice-transfer')
SOLUTION = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'practice', 'Solution.lean')


def _tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.skipif(not os.path.exists(os.path.join(LEAN_HOME, 'bin', 'lean')), reason='Lean 4.34.0 not installed')
def test_macos_tar_metadata_is_skipped(tmp_path):
    """bsdtar on macOS writes ._Solution.lean (AppleDouble) next to Solution.lean; that must not reject a proof."""
    sol = open(SOLUTION, 'rb').read()
    apple_double = b'\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X        ' + bytes(40)
    arch = tmp_path / 'solution.tar.gz'
    arch.write_bytes(_tar([('./._Solution.lean', apple_double), ('./Solution.lean', sol), ('.DS_Store', b'\x00' * 8)]))
    v = check.check(PRACTICE, str(arch))
    assert v['result'] == 'accepted', v


def test_other_dotfiles_are_still_refused(tmp_path):
    arch = tmp_path / 'solution.tar.gz'
    arch.write_bytes(_tar([('Solution.lean', b'theorem x : True := trivial'), ('.hidden.lean', b'x')]))
    v = check.check(PRACTICE, str(arch))
    assert v['result'] == 'rejected' and 'not allowed in archive' in v['reason'], v


def _bounty_copy(tmp_path, statement: bytes, fix_hash: bool = True):
    import hashlib, json, shutil
    d = tmp_path / 'bounty'
    shutil.copytree(PRACTICE, d, ignore=shutil.ignore_patterns('*.olean', '*.ilean'))
    (d / 'Bounty.lean').write_bytes(statement)
    if fix_hash:
        meta = json.loads((d / 'bounty.json').read_text())
        meta['statement_sha256'] = hashlib.sha256(statement).hexdigest()
        (d / 'bounty.json').write_text(json.dumps(meta))
    return str(d)


@pytest.mark.skipif(not os.path.exists(os.path.join(LEAN_HOME, 'bin', 'lean')), reason='Lean 4.34.0 not installed')
def test_statement_that_does_not_build_is_an_error_not_a_rejection(tmp_path):
    """If our own statement fails to build, the proof was never checked: result 'error' (exit 3), never 'rejected'."""
    d = _bounty_copy(tmp_path, b'def Bounty.Target : Prop := this is not lean\n')
    arch = tmp_path / 'solution.tar.gz'
    arch.write_bytes(_tar([('Solution.lean', open(SOLUTION, 'rb').read())]))
    v = check.check(d, str(arch))
    assert v['result'] == 'error' and 'statement failed to build' in v['reason'], v


def test_changed_statement_file_is_an_error_not_a_rejection(tmp_path):
    d = _bounty_copy(tmp_path, b'-- edited\n', fix_hash=False)
    arch = tmp_path / 'solution.tar.gz'
    arch.write_bytes(_tar([('Solution.lean', b'theorem x : True := trivial')]))
    v = check.check(d, str(arch))
    assert v['result'] == 'error' and 'statement hash mismatch' in v['reason'], v


@pytest.mark.skipif(not os.path.exists(os.path.join(LEAN_HOME, 'bin', 'lean')), reason='Lean 4.34.0 not installed')
@pytest.mark.parametrize('limit,reason', [('TIME_LIMIT', 'time limit'), ('REPLAY_LIMIT', 'time limit (kernel replay)')])
def test_running_out_of_the_proofs_own_time_is_still_a_rejection(tmp_path, monkeypatch, limit, reason):
    """Only the server's outer timeout became a stall; the checker's own limits stay a normal verdict on the proof."""
    monkeypatch.setattr(check, limit, 0)
    arch = tmp_path / 'solution.tar.gz'
    arch.write_bytes(_tar([('Solution.lean', open(SOLUTION, 'rb').read())]))
    v = check.check(PRACTICE, str(arch))
    assert v['result'] == 'rejected' and v['reason'] == reason, v


def test_direct_run_refuses_a_time_limit_it_does_not_apply(tmp_path):
    import json
    d = _bounty_copy(tmp_path, open(os.path.join(PRACTICE, 'Bounty.lean'), 'rb').read())
    meta = json.loads(open(os.path.join(d, 'bounty.json')).read())
    meta.setdefault('rules', {})['time_limit_s'] = 60
    open(os.path.join(d, 'bounty.json'), 'w').write(json.dumps(meta))
    arch = tmp_path / 'solution.tar.gz'
    arch.write_bytes(_tar([('Solution.lean', b'theorem x : True := trivial')]))
    v = check.check(d, str(arch))
    assert v['result'] == 'error' and 'time_limit_s is 60' in v['reason'], v
