#!/usr/bin/env python3
"""QED checker — prototype.

usage: check.py <bounty-dir> <solution.tar.gz> [--json out.json]

Steps
  1. statement integrity: Bounty.lean must match the sha256 in bounty.json
  2. archive hygiene: plain .lean files only (macOS ._* metadata is skipped), no paths outside the root, no Bounty.lean
  3. token blacklist in code (FORBIDDEN_WORDS; comments ignored, strings count; exotic files scanned whole)
  4. imports: only `Bounty` and modules inside the archive
  5. build every module with no network, a time limit and a memory limit
  6. our own Check.lean: `example : Bounty.Target := Solution.target` + `#print axioms`
  7. leanchecker replays the solution modules in the Lean kernel
  8. axioms must be a subset of {propext, Classical.choice, Quot.sound}

Submitted code only ever runs inside steps 5 and 6: in a fresh user and
network namespace (no network), with wall-clock, memory and process limits and
a minimal environment. On the server the checker runs as an unprivileged user.

Exit code: 0 accepted, 1 rejected (a verdict on the proof), 3 could not check (our side:
the statement did not build, the bounty file changed) - result 'error', never a rejection.
"""
import hashlib, io, json, os, re, shutil, signal, subprocess, sys, tarfile, tempfile, threading, time

LEAN_HOME = os.environ.get('LEAN_HOME', '/opt/lean-4.34.0-linux')
LEAN = f'{LEAN_HOME}/bin/lean'
LEANCHECKER = f'{LEAN_HOME}/bin/leanchecker'
UNSHARE = os.environ.get('QED_UNSHARE', 'unshare')   # a server may use its own copy, allowed by an AppArmor profile
ALLOWED_AXIOMS = {'propext', 'Classical.choice', 'Quot.sound'}
# The published list (bounty.json, README, docs) comes from here, so the two never drift apart.
FORBIDDEN_WORDS = ['sorry', 'admit', 'axiom', 'native_decide', 'unsafe', 'implemented_by', 'extern', 'opaque',
                   '#eval', '#exit', 'run_cmd', 'run_tac', 'run_elab', 'run_meta', 'elab', 'elab_rules',
                   'macro', 'macro_rules', 'syntax', 'declare_syntax_cat', 'binder_predicate', 'notation',
                   'infix', 'infixl', 'infixr', 'prefix', 'postfix', 'initialize', 'builtin_initialize',
                   'debug.', 'skipKernelTC', '@[csimp', 'set_option trace']


def _pattern(w):
    if w == '@[csimp':
        return r'@\[\s*csimp'
    if w == 'set_option trace':
        return r'\bset_option\s+trace'
    if w in ('debug.', 'skipKernelTC') or w.startswith('#'):
        return re.escape(w)          # no word boundary: catches them inside longer names too
    return r'\b' + re.escape(w) + r'\b'


FORBIDDEN = [_pattern(w) for w in FORBIDDEN_WORDS]

# Constructs where a simple reading of comments and strings could disagree with Lean's own lexer:
# «quoted names», raw strings r"…" / r#"…"#, interpolated strings s!"…" m!"…" f!"…", and the
# character literals '"' and '\"'. A file that has any of them is scanned whole, comments included.
EXOTIC = re.compile(r'«|r#*"|[smf]!"|\'\\?"\'')


# Lean's symbol tokens that contain `-` or `/`. When one of them overlaps what looks like a comment
# opener (`x <--1` is `<-` then `-1`; `{x : Int //-x < 0}` has no comment), the file is scanned whole.
SYMBOL_TOKENS = ['->', '<-', '<->', '//', '\\/', '/\\', '=/=']


def _glued(src, i):
    for t in SYMBOL_TOKENS:
        for k in range(1, len(t)):
            if t[k] == src[i] and i - k >= 0 and src[i - k:i - k + len(t)] == t:
                return True
    return False


def code_only(src):
    """`src` with comments blanked out, read the way Lean reads them; None if the file must be scanned whole.
    Block comments nest and their opener takes three characters (`/-x`, `/--`, `/-!`), like Lean's
    `whitespace`/`finishCommentBlock`. Strings stay in (they count as code); a string with `{` in it
    might be interpolated, so then the whole file is scanned."""
    if EXOTIC.search(src):
        return None
    out, i, n = [], 0, len(src)
    while i < n:
        c, nx = src[i], src[i + 1] if i + 1 < n else ''
        if (c == '-' and nx == '-' or c == '/' and nx == '-') and _glued(src, i):
            return None
        if c == '-' and nx == '-':                      # line comment, up to the newline
            j = src.find('\n', i)
            i = n if j < 0 else j
            out.append(' ')
        elif c == '/' and nx == '-':                    # block comment
            i, depth = i + 3, 1
            while i < n and depth:
                two = src[i:i + 2]
                if two == '-/':
                    depth, i = depth - 1, i + 2
                elif two == '/-':
                    depth, i = depth + 1, i + 2
                else:
                    i += 1
            out.append(' ')
        elif c == '"':                                  # string literal, escapes skip one character
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == '\\' else 1
            lit = src[i:j + 1]
            if '{' in lit:
                return None
            out.append(lit)
            i = j + 1
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def first_forbidden(src):
    """-> (word, line, comments_scanned) for the first forbidden construct in code, or None."""
    code = code_only(src)
    whole = code is None
    text = src if whole else code
    hits = [(m.start(), m.group(0)) for m in (re.search(p, text) for p in FORBIDDEN) if m]
    if not hits:
        return None
    pos, word = min(hits)
    return word, text[:pos].count('\n') + 1, whole


NAME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_]*(/[A-Za-z][A-Za-z0-9_]*)*\.lean$')
MAX_FILES, MAX_BYTES, TIME_LIMIT = 50, 2_000_000, 3600
REPLAY_LIMIT = 600              # leanchecker, all modules together
RULES_TIME_LIMIT = TIME_LIMIT   # the only rules.time_limit_s this checker accepts in a bounty.json
# resident memory of the whole check; a server sets it below its own cap with QED_CHECK_MEM_MB
MEM_LIMIT = int(os.environ.get('QED_CHECK_MEM_MB') or 8192) * 1024**2
# Address space is only a backstop: every Lean worker thread reserves a 1 GiB region it mostly never
# touches, so an 8 GiB address-space cap rejected honest proofs of ~1400 lines (600 MB resident) with
# "failed to create thread". The real memory cap is MEM_LIMIT on resident memory, enforced by a watchdog.
AS_LIMIT = 64 * 1024**3
PAGE = os.sysconf('SC_PAGE_SIZE')


class Reject(Exception):
    pass


class Fault(Exception):
    """The checker could not check (our side, not the proof): result 'error', exit code 3, never a rejection."""


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def nproc_limit(margin=256):
    """RLIMIT_NPROC counts every thread of the user on the machine, not just this check, so a fixed
    256 fails ("failed to create thread") when the same user already runs other work. Allow what the
    user has now plus a margin: still a hard cap against fork bombs, but independent of other load."""
    uid, n = os.getuid(), 0
    for p in os.listdir('/proc'):
        if not p.isdigit():
            continue
        try:
            st = open(f'/proc/{p}/status').read()
        except OSError:
            continue
        if re.search(rf'^Uid:\s+{uid}\b', st, re.M):
            m = re.search(r'^Threads:\s+(\d+)', st, re.M)
            n += int(m.group(1)) if m else 1
    return n + margin


def session_procs(sid):
    """Processes of a session and their total resident memory."""
    pids, rss = [], 0
    for p in os.listdir('/proc'):
        if not p.isdigit():
            continue
        try:
            st = open(f'/proc/{p}/stat').read()
            f = st[st.rindex(')') + 2:].split()
            if int(f[3]) != sid:
                continue
            pids.append(int(p))
            rss += int(f[21]) * PAGE
        except (OSError, ValueError, IndexError):
            continue
    return pids, rss


def sandboxed(cmd, cwd, env, timeout):
    """No network (fresh net namespace), memory and process limits, wall-clock limit."""
    wrapped = [UNSHARE, '-rn', 'prlimit', f'--as={AS_LIMIT}', f'--nproc={nproc_limit()}', '--',
               'timeout', '-s', 'KILL', str(timeout)] + cmd
    proc = subprocess.Popen(wrapped, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)
    over = threading.Event()

    def watch():
        while proc.poll() is None:
            pids, rss = session_procs(proc.pid)
            if rss > MEM_LIMIT:
                over.set()
                for q in pids:
                    try:
                        os.kill(q, signal.SIGKILL)
                    except OSError:
                        pass
                return
            time.sleep(0.1)

    t = threading.Thread(target=watch, daemon=True)
    t.start()
    out, err = proc.communicate()
    t.join(1)
    if over.is_set():
        return subprocess.CompletedProcess(wrapped, 137, out,
                                           f'memory limit exceeded ({MEM_LIMIT // 1024**3} GiB resident)\n' + err)
    return subprocess.CompletedProcess(wrapped, proc.returncode, out, err)


def module_of(path):
    return path[:-5].replace('/', '.')


def imports_of(src):
    out = []
    for line in src.splitlines():
        s = line.strip()
        if s.startswith('import '):
            out += s[7:].split()
        elif s and not s.startswith('--') and not s.startswith('/-') and not s.startswith('module'):
            break
    return out


def check(bounty_dir, archive_path):
    t0 = time.time()
    v = {'bounty': None, 'archive_sha256': None, 'result': 'rejected', 'reason': None,
         'axioms': None, 'lean': '4.34.0', 'seconds': None}
    work = tempfile.mkdtemp(prefix='qed-')
    try:
        meta = json.load(open(os.path.join(bounty_dir, 'bounty.json')))
        v['bounty'] = meta['id']
        stmt = open(os.path.join(bounty_dir, 'Bounty.lean'), 'rb').read()
        if sha256(stmt) != meta['statement_sha256']:
            raise Fault('statement hash mismatch — the bounty file was changed')
        tl = (meta.get('rules') or {}).get('time_limit_s', RULES_TIME_LIMIT)
        if tl != RULES_TIME_LIMIT:
            raise Fault(f'rules.time_limit_s is {tl!r}, but this checker applies only {RULES_TIME_LIMIT} s')
        raw = open(archive_path, 'rb').read()
        v['archive_sha256'] = sha256(raw)

        # 2. archive hygiene
        files = {}
        try:
            tf = tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz')
            members = tf.getmembers()
        except Exception:
            raise Reject('not a valid .tar.gz')
        if len(members) > MAX_FILES:
            raise Reject('too many files')
        for m in members:
            name = m.name[2:] if m.name.startswith('./') else m.name
            if m.isdir():
                continue
            base = name.rsplit('/', 1)[-1]
            if m.isfile() and (base.startswith('._') or base == '.DS_Store'):
                continue      # macOS tar adds AppleDouble metadata (._X) next to each file: never read or built
            if not m.isfile() or not NAME_RE.match(name) or '..' in name:
                raise Reject(f'not allowed in archive: {m.name}')
            if name == 'Bounty.lean' or name.startswith('Bounty/') or name == 'Check.lean':
                raise Reject(f'reserved file name: {name}')
            data = tf.extractfile(m).read()
            if sum(len(x) for x in files.values()) + len(data) > MAX_BYTES:
                raise Reject('archive too large')
            files[name] = data.decode('utf-8', errors='strict')
        if 'Solution.lean' not in files:
            raise Reject('Solution.lean missing')

        # 3. token blacklist, in code (comments are ignored unless the file needs a whole scan)
        for name, src in files.items():
            hit = first_forbidden(src)
            if hit:
                word, line, whole = hit
                why = (' (this file uses «» names, raw or interpolated strings or a \'"\' character, '
                       'so its comments are checked too)') if whole else ''
                raise Reject(f'forbidden token `{word}` in {name}:{line}{why}')

        # 4. imports
        mods = {module_of(n): n for n in files}
        deps = {}
        for name, src in files.items():
            imps = imports_of(src)
            for i in imps:
                if i != 'Bounty' and i not in mods:
                    raise Reject(f'import not allowed in {name}: {i}')
            deps[module_of(name)] = [i for i in imps if i in mods]
        order, seen = [], {}
        def visit(m):
            if seen.get(m) == 1:
                raise Reject('import cycle')
            if seen.get(m) == 2:
                return
            seen[m] = 1
            for d in deps[m]:
                visit(d)
            seen[m] = 2
            order.append(m)
        for m in mods:
            visit(m)

        # 5. build — the statement from OUR copy, then the submission
        shutil.copy(os.path.join(bounty_dir, 'Bounty.lean'), work)
        for name, src in files.items():
            p = os.path.join(work, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, 'w').write(src)
        env = {'PATH': f'{LEAN_HOME}/bin:/usr/bin:/bin', 'LEAN_PATH': f'{work}:{LEAN_HOME}/lib/lean', 'HOME': work}
        r = sandboxed([LEAN, '-o', 'Bounty.olean', 'Bounty.lean'], work, env, 120)
        if r.returncode:
            raise Fault('statement failed to build (checker problem, not yours): ' + (r.stdout + r.stderr).strip()[:300])
        budget = TIME_LIMIT
        for m in order:
            left = int(budget - (time.time() - t0))
            if left <= 0:
                raise Reject('time limit')
            src = mods[m]
            r = sandboxed([LEAN, '-o', src[:-5] + '.olean', src], work, env, left)
            if r.returncode:
                err = (r.stdout + r.stderr).strip().splitlines()
                raise Reject(f'build failed in {src}: ' + (' | '.join(err[:6]) or f'exit {r.returncode}'))

        # 6. our check file
        open(os.path.join(work, 'Check.lean'), 'w').write(
            'import Bounty\nimport Solution\n'
            'example : Bounty.Target := Solution.target\n'
            '#print axioms Solution.target\n')
        r = sandboxed([LEAN, 'Check.lean'], work, env, 300)
        out = r.stdout + r.stderr
        if r.returncode:
            raise Reject('Solution.target does not prove Bounty.Target: ' + ' | '.join(out.strip().splitlines()[:4]))
        if 'does not depend on any axioms' in out:
            axioms = []
        else:
            m = re.search(r"depends on axioms: \[(.*?)\]", out, re.S)
            if not m:
                raise Reject('could not read axioms')
            axioms = [a.strip() for a in m.group(1).split(',') if a.strip()]
        v['axioms'] = axioms
        bad = [a for a in axioms if a not in ALLOWED_AXIOMS]
        if bad:
            raise Reject('uses axioms outside the allowed set: ' + ', '.join(bad))

        # 7. kernel replay: one shared budget for all modules, so the whole check has a fixed upper bound
        #    (build TIME_LIMIT + check file 300 s + replay REPLAY_LIMIT) and the server's outer timeout
        #    is only ever reached when something on our side hangs
        replay_end = time.time() + REPLAY_LIMIT
        for m in order:
            left = int(replay_end - time.time())
            if left <= 0:
                raise Reject('time limit (kernel replay)')
            r = sandboxed([LEANCHECKER, m], work, env, left)
            if r.returncode:
                raise Reject(f'leanchecker rejected {m}: ' + (r.stdout + r.stderr).strip()[:300])

        v['result'] = 'accepted'
    except Reject as e:
        v['reason'] = str(e)
    except Fault as e:
        v['result'], v['reason'] = 'error', str(e)
    finally:
        v['seconds'] = round(time.time() - t0, 1)
        shutil.rmtree(work, ignore_errors=True)
    return v


if __name__ == '__main__':
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    res = check(sys.argv[1], sys.argv[2])
    print(json.dumps(res, indent=2))
    if '--json' in sys.argv:
        json.dump(res, open(sys.argv[sys.argv.index('--json') + 1], 'w'), indent=2)
    sys.exit(0 if res['result'] == 'accepted' else 3 if res['result'] == 'error' else 1)
