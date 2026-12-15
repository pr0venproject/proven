#!/usr/bin/env python3
"""qed - command-line client for QED proof bounties (single file, Python 3 stdlib only).

  qed bounties                         list bounties
  qed show QED-004                     statement, reward and rules
  qed get QED-004                      download Bounty.lean
  qed check QED-004 [DIR|FILES...]     run the open checker locally, before you commit
  qed pack DIR|FILES... -o solution.tar.gz
  qed memo QED-004 --wallet PAYEE --archive solution.tar.gz
  qed commit QED-004 --wallet PAYEE --archive solution.tar.gz --tx SIGNATURE
  qed reveal COMMIT_ID solution.tar.gz
  qed status COMMIT_ID

API base: --api URL, or env QED_API (default https://provenfun.xyz, the public server).

You sign the commit memo transaction yourself, with your own wallet. This tool
never asks for, reads or stores a private key, and never sends a transaction.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid

__version__ = "0.1.0"

DEFAULT_API = "https://provenfun.xyz"
MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"

# Archive rules, mirrored from the checker (checker/check.py is authoritative).
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(/[A-Za-z][A-Za-z0-9_]*)*\.lean$")
RESERVED = {"Bounty.lean", "Check.lean"}
MAX_FILES, MAX_BYTES = 50, 2_000_000
SKIP_DIRS = {".lake", "lake-packages", "build", "__pycache__"}
SKIP_FILES = RESERVED | {"lakefile.lean"}
# The checker's forbidden list and comment rules, copied from checker/check.py (kept equal by a test).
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

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BOUNTY_RE = re.compile(r"QED-[0-9]{3}", re.ASCII)
SHA_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


class QedError(Exception):
    """User-facing error: printed as 'error: ...', exit code 1."""


class ApiError(QedError):
    def __init__(self, status: int, detail: str):
        super().__init__(f"API returned HTTP {status}: {detail}")
        self.status = status
        self.detail = detail


# ------------------------------------------------------------------ validation / memo

def b58decode(s: str) -> bytes | None:
    if not isinstance(s, str) or not s:
        return None
    n = 0
    for c in s:
        i = B58.find(c)
        if i < 0:
            return None
        n = n * 58 + i
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + body


def is_valid_pubkey(s: str) -> bool:
    raw = b58decode(s) if isinstance(s, str) and len(s) <= 44 else None
    return raw is not None and len(raw) == 32


def is_valid_signature(s: str) -> bool:
    raw = b58decode(s) if isinstance(s, str) and len(s) <= 88 else None
    return raw is not None and len(raw) == 64


def normalize_bounty_id(s: str) -> str:
    """'QED-004', 'qed-004', '004' and '4' all mean QED-004."""
    t = (s or "").strip().upper()
    if re.fullmatch(r"[0-9]{1,3}", t):
        t = f"QED-{int(t):03d}"
    if not BOUNTY_RE.fullmatch(t):
        raise QedError(f"bad bounty id {s!r}: expected QED-NNN, e.g. QED-004")
    return t


def check_payee(s: str) -> str:
    if not is_valid_pubkey(s):
        raise QedError(f"bad wallet {s!r}: expected a base58 Solana address (32 bytes)")
    return s


def build_memo(bounty_id: str, payee: str, archive_sha256: str) -> str:
    """Same format as qed_solana.memo.build_memo: qed:<bounty_id>:<payee>:<sha256>."""
    sha = (archive_sha256 or "").lower()
    if not BOUNTY_RE.fullmatch(bounty_id or "") or not is_valid_pubkey(payee) \
            or not SHA_RE.fullmatch(sha):
        raise QedError("cannot build memo: bad bounty id, payee or sha256")
    return f"qed:{bounty_id}:{payee}:{sha}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_archive(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise QedError(f"cannot read archive {path}: {e.strerror or e}")
    if data[:2] != b"\x1f\x8b":
        raise QedError(f"{path} is not a .tar.gz (create it with `qed pack`)")
    return data


# ------------------------------------------------------------------ pack

def collect_files(inputs: list[str], notes: list[str] | None = None) -> dict[str, bytes]:
    """Map archive name -> file bytes.

    A directory is walked recursively (paths kept relative to it; .lake, hidden dirs,
    Bounty.lean, Check.lean and lakefile.lean are skipped). A file is stored under its
    base name. Only regular .lean files, never symlinks.
    """
    notes = notes if notes is not None else []
    files: dict[str, bytes] = {}

    def add(arcname: str, path: str):
        if not NAME_RE.match(arcname) or ".." in arcname:
            raise QedError(f"file name not allowed by the checker: {arcname} "
                           "(letters, digits, _ and / only, ending in .lean)")
        if arcname in RESERVED or arcname.startswith("Bounty/"):
            raise QedError(f"reserved file name: {arcname}")
        if arcname in files:
            raise QedError(f"two inputs map to the same archive name: {arcname}")
        with open(path, "rb") as f:
            data = f.read()
        try:
            data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise QedError(f"{path} is not valid UTF-8")
        files[arcname] = data

    for inp in inputs:
        if os.path.islink(inp):
            raise QedError(f"refusing symlink: {inp}")
        if os.path.isdir(inp):
            for root, dirs, names in os.walk(inp, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in SKIP_DIRS
                                 and not os.path.islink(os.path.join(root, d)))
                for name in sorted(names):
                    path = os.path.join(root, name)
                    rel = os.path.relpath(path, inp).replace(os.sep, "/")
                    if not name.endswith(".lean"):
                        continue
                    if os.path.islink(path) or not os.path.isfile(path):
                        notes.append(f"skipped {rel} (not a regular file)")
                        continue
                    if rel in SKIP_FILES:
                        notes.append(f"skipped {rel} (provided by the checker / not part of a solution)")
                        continue
                    add(rel, path)
        elif os.path.isfile(inp):
            if not inp.endswith(".lean"):
                raise QedError(f"only .lean files can be packed: {inp}")
            add(os.path.basename(inp), inp)
        else:
            raise QedError(f"no such file or directory: {inp}")

    if not files:
        raise QedError("no .lean files found")
    if "Solution.lean" not in files:
        raise QedError("Solution.lean missing: the checker builds Solution.target from it")
    if len(files) > MAX_FILES:
        raise QedError(f"too many files ({len(files)} > {MAX_FILES})")
    if sum(len(v) for v in files.values()) > MAX_BYTES:
        raise QedError(f"sources too large (> {MAX_BYTES} bytes)")
    return files


def pack_bytes(files: dict[str, bytes]) -> bytes:
    """Deterministic .tar.gz: sorted names, mtime 0, uid/gid 0, no owner names, mode 0644,
    gzip header without file name or timestamp. Same input -> same bytes -> same sha256."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(files):
            data = files[name]
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.type = tarfile.REGTYPE
            try:
                tar.addfile(info, io.BytesIO(data))
            except ValueError as e:  # e.g. a path too long for ustar
                raise QedError(f"cannot pack {name}: {e}")
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def lint(files: dict[str, bytes]) -> list[str]:
    warnings = []
    for name in sorted(files):
        src = files[name].decode("utf-8")
        code = code_only(src)
        text = src if code is None else code
        hits = [(m.start(), m.group(0)) for m in (re.search(p, text) for p in FORBIDDEN) if m]
        if hits:
            pos, word = min(hits)
            line = text[:pos].count("\n") + 1
            where = " (comments in this file count too)" if code is None else ""
            warnings.append(f"{name}:{line}: `{word}` - the checker will reject this{where}")
    return warnings


# ------------------------------------------------------------------ HTTP

def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float):
    """-> (status, headers, body). HTTP error statuses are returned, not raised."""
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read(50 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read()


class Api:
    def __init__(self, base: str | None = None, transport=None, timeout: float = 60.0):
        base = (base or os.environ.get("QED_API") or DEFAULT_API).rstrip("/")
        if urllib.parse.urlsplit(base).scheme not in ("http", "https"):
            raise QedError(f"bad API URL {base!r}: expected http(s)://...")
        self.base = base
        self.transport = transport or urllib_transport
        self.timeout = timeout

    def request(self, method: str, path: str, body: bytes | None = None,
                headers: dict | None = None) -> bytes:
        h = {"User-Agent": f"qed-cli/{__version__}", "Accept": "application/json"}
        h.update(headers or {})
        try:
            status, _, data = self.transport(method, self.base + path, h, body, self.timeout)
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise QedError(f"cannot reach the QED API at {self.base}: {reason}")
        if status >= 400:
            raise ApiError(status, _detail(data))
        return data

    def get_json(self, path: str):
        return _json(self.request("GET", path))

    def get_bytes(self, path: str) -> bytes:
        return self.request("GET", path, headers={"Accept": "*/*"})

    def post_json(self, path: str, payload: dict):
        return _json(self.request("POST", path, json.dumps(payload).encode(),
                                  {"Content-Type": "application/json"}))

    def post_file(self, path: str, field: str, filename: str, data: bytes,
                  content_type: str = "application/gzip"):
        boundary = "qed" + uuid.uuid4().hex
        safe = re.sub(r'[^A-Za-z0-9._-]', "_", filename) or "archive"
        body = (f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{field}"; filename="{safe}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n").encode() + data + \
               f"\r\n--{boundary}--\r\n".encode()
        return _json(self.request("POST", path, body,
                                  {"Content-Type": f"multipart/form-data; boundary={boundary}"}))


def _json(data: bytes):
    try:
        return json.loads(data or b"null")
    except ValueError:
        raise QedError("API returned something that is not JSON")


def _detail(data: bytes) -> str:
    try:
        obj = json.loads(data)
    except ValueError:
        return (data or b"").decode("utf-8", "replace")[:300] or "(empty body)"
    if isinstance(obj, dict) and "detail" in obj:
        d = obj["detail"]
        return d if isinstance(d, str) else json.dumps(d)[:300]
    return json.dumps(obj)[:300]


# ------------------------------------------------------------------ commands

def _print_kv(obj: dict, out, skip=()):
    for k, v in obj.items():
        if k in skip:
            continue
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)
        print(f"{k}: {v}", file=out)


def _bounty_list(data) -> list:
    if isinstance(data, dict):
        for k in ("bounties", "items", "data"):
            if isinstance(data.get(k), list):
                return data[k]
    return data if isinstance(data, list) else []


def cmd_bounties(args, api: Api, out):
    data = api.get_json("/api/bounties")
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False), file=out)
        return 0
    rows = _bounty_list(data)
    if not rows:
        print("no bounties", file=out)
        return 0
    print(f"{'ID':<8} {'REWARD':>9}  {'LVL':<3}  {'STATUS':<11} TITLE", file=out)
    for b in rows:
        reward = b.get("reward_sol")
        reward = f"{reward:g} SOL" if isinstance(reward, (int, float)) else "?"
        print(f"{b.get('id', '?'):<8} {reward:>9}  {str(b.get('level', '')):<3}  "
              f"{str(b.get('status', '')):<11} {b.get('title', '')}", file=out)
    return 0


def cmd_show(args, api: Api, out):
    bid = normalize_bounty_id(args.bounty)
    b = api.get_json(f"/api/bounties/{bid}")
    if args.json:
        print(json.dumps(b, indent=2, ensure_ascii=False), file=out)
        return 0
    print(f"{b.get('id', bid)}  {b.get('title', '')}", file=out)
    reward = b.get("reward_sol")
    print(f"reward: {reward:g} SOL" if isinstance(reward, (int, float)) else "reward: ?",
          f"  level: {b.get('level', '?')}  status: {b.get('status', '?')}"
          f"  lean: {b.get('lean', '?')}", file=out)
    if b.get("summary"):
        print(b["summary"], file=out)
    rules = b.get("rules") or {}
    if rules:
        print("rules:", file=out)
        for k in ("reveal_window_h", "challenge_window_h", "time_limit_s"):
            if k in rules:
                print(f"  {k}: {rules[k]}", file=out)
        if rules.get("forbidden"):
            print("  forbidden: " + " ".join(rules["forbidden"]), file=out)
        if rules.get("allowed_axioms"):
            print("  allowed axioms: " + ", ".join(rules["allowed_axioms"]), file=out)
    if b.get("statement_sha256"):
        print(f"statement sha256: {b['statement_sha256']}", file=out)
    if b.get("source"):
        print("\n--- Bounty.lean ---", file=out)
        print(b["source"].rstrip("\n"), file=out)
    print("\nProve `theorem Solution.target : Bounty.Target` in Solution.lean "
          "(start with `import Bounty`).", file=out)
    return 0


def cmd_get(args, api: Api, out):
    bid = normalize_bounty_id(args.bounty)
    data = api.get_bytes(f"/api/bounties/{bid}/Bounty.lean")
    path = args.output
    sha = sha256_bytes(data)
    try:
        expected = api.get_json(f"/api/bounties/{bid}").get("statement_sha256")
    except (QedError, AttributeError):
        expected = None
    if expected and expected != sha:                   # checked before anything on disk is touched
        raise QedError(f"statement sha256 mismatch: bounty says {expected}, download is {sha}; nothing was written")
    if os.path.exists(path) and not args.force:
        with open(path, "rb") as f:
            if f.read() != data:
                raise QedError(f"{path} exists and differs; use --force to overwrite")
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".qed-get-", suffix=".part")
    try:                                               # a temp file of our own: nothing else nearby is touched
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)                          # the old file is replaced in one step, never half-written
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    print(f"saved {path} ({len(data)} bytes, sha256 {sha})", file=out)
    if expected:
        print("matches the bounty's statement_sha256", file=out)
    return 0


REPO_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # .../proven


def _local_bounty_dir(bid: str) -> str | None:
    """This repository's own folder for the bounty, if it has one (the practice bounty always)."""
    root = os.path.join(REPO_DIR, "bounties")
    if not os.path.isdir(root):
        return None
    for name in sorted(os.listdir(root)):
        meta = os.path.join(root, name, "bounty.json")
        try:
            with open(meta, encoding="utf-8") as f:
                if json.load(f).get("id") == bid and os.path.isfile(os.path.join(root, name, "Bounty.lean")):
                    return os.path.join(root, name)
        except (OSError, ValueError, AttributeError):
            continue
    return None


def cmd_check(args, api: Api, out):
    """Pack the proof exactly as `qed pack` does and run checker/check.py on it: the same file the server runs."""
    bid = normalize_bounty_id(args.bounty)
    if not sys.platform.startswith("linux"):
        raise QedError("the checker builds Lean in a Linux sandbox (unshare, prlimit): run `qed check` on Linux, "
                       "or in a Linux VM or container with Lean 4.34.0")
    checker = args.checker or os.environ.get("QED_CHECKER") or os.path.join(REPO_DIR, "checker", "check.py")
    if not os.path.isfile(checker):
        raise QedError(f"checker not found at {checker}: run qed from a clone of "
                       "https://github.com/pr0venproject/proven, or pass --checker PATH")
    lean_home = os.environ.get("LEAN_HOME", "/opt/lean-4.34.0-linux")
    if not os.path.isfile(os.path.join(lean_home, "bin", "lean")):
        raise QedError(f"Lean not found in {lean_home}: install Lean 4.34.0 and set LEAN_HOME (see the README)")

    diag = getattr(args, "_err", None) or sys.stderr if args.json else out   # --json: stdout is the verdict alone
    notes: list[str] = []
    files = collect_files(args.inputs or ["."], notes)
    data = pack_bytes(files)
    for n in notes:
        print(f"note: {n}", file=diag)
    for w in lint(files):
        print(f"warning: {w}", file=diag)

    with tempfile.TemporaryDirectory(prefix="qed-check-") as tmp:
        bdir = args.bounty_dir or _local_bounty_dir(bid)
        source = "local" if bdir else "downloaded"
        if args.bounty_dir:
            try:
                with open(os.path.join(bdir, "bounty.json"), encoding="utf-8") as f:
                    got = json.load(f).get("id")
            except (OSError, ValueError, AttributeError) as e:
                raise QedError(f"{bdir}: no readable bounty.json ({e})")
            if got != bid:
                raise QedError(f"{bdir} is the folder of {got}, not {bid}")
        if not bdir:                                   # not in this clone: fetch the published statement
            bdir = os.path.join(tmp, "bounty")
            os.mkdir(bdir)
            stmt = api.get_bytes(f"/api/bounties/{bid}/Bounty.lean")
            meta = api.get_json(f"/api/bounties/{bid}")
            if not isinstance(meta, dict) or not meta.get("statement_sha256"):
                raise QedError(f"{bid}: the server gave no statement_sha256")
            meta["id"] = bid
            with open(os.path.join(bdir, "Bounty.lean"), "wb") as f:
                f.write(stmt)
            with open(os.path.join(bdir, "bounty.json"), "w", encoding="utf-8") as f:
                json.dump(meta, f)
        arch = os.path.join(tmp, "solution.tar.gz")
        with open(arch, "wb") as f:
            f.write(data)
        verdict_path = os.path.join(tmp, "verdict.json")
        print(f"checking {len(files)} file(s) against {bid} ({source} statement) with {os.path.relpath(checker)}", file=diag)
        env = dict(os.environ, LEAN_HOME=lean_home)
        try:
            proc = subprocess.run([sys.executable, checker, bdir, arch, "--json", verdict_path],
                                  capture_output=True, env=env, timeout=args.timeout)
        except subprocess.TimeoutExpired:
            raise QedError(f"the checker did not finish in {args.timeout} s")
        try:
            with open(verdict_path, encoding="utf-8") as f:
                v = json.load(f)
        except (OSError, ValueError):
            tail = (proc.stderr or b"").decode(errors="replace").strip()[-400:]
            raise QedError(f"the checker gave no verdict (exit {proc.returncode}){': ' + tail if tail else ''}")

    if v.get("bounty") not in (None, bid):
        raise QedError(f"the checker answered for {v.get('bounty')}, not {bid}")
    secs = v.get("seconds")
    took = f" ({secs} s)" if secs is not None else ""
    if args.json:
        print(json.dumps(v, indent=2), file=out)
    elif v.get("result") == "accepted":
        ax = v.get("axioms") or []
        print("\u2713 built in sandbox, no network", file=out)
        print("\u2713 type = Bounty.Target", file=out)
        print(f"\u2713 axioms: {', '.join(ax) if ax else 'none'}", file=out)
        print("\u2713 leanchecker replay", file=out)
        print(f"ACCEPTED{took}", file=out)
    elif v.get("result") == "error":
        print(f"could not check: {v.get('reason')}", file=out)
    else:
        print(f"\u2717 {v.get('reason')}", file=out)
        print(f"REJECTED{took}", file=out)
    if not args.json and v.get("result") == "accepted":
        print(f"archive sha256 {sha256_bytes(data)}  (`qed pack` writes these exact bytes: commit that archive)", file=out)
    return {"accepted": 0, "rejected": 1}.get(v.get("result"), 3)


def cmd_pack(args, api, out):
    notes: list[str] = []
    files = collect_files(args.inputs, notes)
    data = pack_bytes(files)
    with open(args.output, "wb") as f:
        f.write(data)
    for n in notes:
        print(f"note: {n}", file=out)
    for name in sorted(files):
        print(f"  + {name} ({len(files[name])} bytes)", file=out)
    for w in lint(files):
        print(f"warning: {w}", file=out)
    print(f"wrote {args.output} ({len(data)} bytes)\nsha256 {sha256_bytes(data)}", file=out)
    print(f"next: qed memo QED-XXX --wallet <payout wallet> --archive {args.output}", file=out)
    return 0


def cmd_memo(args, api, out):
    bid = normalize_bounty_id(args.bounty)
    payee = check_payee(args.wallet)
    data = read_archive(args.archive)
    sha = sha256_bytes(data)
    memo = build_memo(bid, payee, sha)
    if args.quiet:
        print(memo, file=out)
        return 0
    print(f"""Memo for {bid}:

{memo}

archive sha256: {sha}  ({args.archive}, {len(data)} bytes)
payee:          {payee}  <- the reward goes to this address; check it

Sign and send this memo YOURSELF, from your own wallet. QED never asks for
your keys and this tool sends nothing. Any transaction works if it contains
one SPL Memo instruction (program {MEMO_PROGRAM_ID}, or Memo v4
Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH) whose text is exactly the line above, for example with the Solana CLI:

  solana transfer {payee} 0 --allow-unfunded-recipient --with-memo '{memo}'

(0 SOL to the payee: only the network fee is spent. If a tool refuses 0, send a
tiny amount to your own address instead.)

Then, with the transaction signature:
  qed commit {bid} --wallet {payee} --archive {args.archive} --tx <SIGNATURE>
and reveal the archive before the reveal deadline:
  qed reveal <COMMIT_ID> {args.archive}

Do not publish the archive before your commit is registered. The earliest
valid commit wins; copying someone else's commit pays them, not you.""", file=out)
    return 0


def cmd_commit(args, api: Api, out):
    bid = normalize_bounty_id(args.bounty)
    payee = check_payee(args.wallet)
    if not is_valid_signature(args.tx):
        raise QedError(f"bad --tx {args.tx!r}: expected a base58 transaction signature")
    sha = sha256_bytes(read_archive(args.archive))
    payload = {"bounty_id": bid, "payee": payee, "archive_sha256": sha, "tx_signature": args.tx}
    if args.agent_name or args.agent_model:
        payload["agent"] = {"name": args.agent_name or "", "model": args.agent_model or ""}
    try:
        res = api.post_json("/api/commits", payload)
    except ApiError as e:
        if "tx_not_found" in e.detail:
            raise QedError(f"{e}\nhint: a new transaction takes ~15-30 s to finalize; "
                           "wait and run the same command again")
        raise
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False), file=out)
        return 0
    _print_kv(res if isinstance(res, dict) else {"response": res}, out)
    if isinstance(res, dict):
        if res.get("memo") and res["memo"] != build_memo(bid, payee, sha):
            print("warning: the server's memo differs from the one computed locally", file=out)
        if res.get("id") is not None:
            deadline = f" before {res['reveal_deadline']}" if res.get("reveal_deadline") else ""
            print(f"\nnext: qed reveal {res['id']} {args.archive}{deadline}", file=out)
    return 0


def cmd_reveal(args, api: Api, out):
    data = read_archive(args.archive)
    res = api.post_file(f"/api/commits/{args.commit_id}/reveal", "archive",
                        os.path.basename(args.archive), data)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False), file=out)
        return 0
    print(f"uploaded {args.archive} (sha256 {sha256_bytes(data)})", file=out)
    _print_kv(res if isinstance(res, dict) else {"response": res}, out)
    print(f"\nnext: qed status {args.commit_id}", file=out)
    return 0


def cmd_status(args, api: Api, out):
    res = api.get_json(f"/api/commits/{args.commit_id}")
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False), file=out)
    else:
        _print_kv(res if isinstance(res, dict) else {"response": res}, out)
    return 0


# ------------------------------------------------------------------ main

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--api", default=argparse.SUPPRESS,
                        help=f"API base URL (env QED_API, default {DEFAULT_API})")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="print raw JSON responses")

    p = argparse.ArgumentParser(prog="qed", parents=[common],
                                description="Client for QED Lean proof bounties.",
                                epilog="You sign the memo transaction yourself; "
                                       "this tool never handles private keys.")
    p.add_argument("--version", action="version", version=f"qed {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    s = sub.add_parser("bounties", parents=[common], help="list bounties")
    s.set_defaults(func=cmd_bounties)

    s = sub.add_parser("show", parents=[common], help="show a bounty, its rules and statement")
    s.add_argument("bounty")
    s.set_defaults(func=cmd_show)

    s = sub.add_parser("get", parents=[common], help="download Bounty.lean")
    s.add_argument("bounty")
    s.add_argument("-o", "--output", default="Bounty.lean")
    s.add_argument("-f", "--force", action="store_true", help="overwrite an existing file")
    s.set_defaults(func=cmd_get)

    s = sub.add_parser("check", parents=[common], help="run the open checker locally on your proof (Linux, Lean 4.34.0)")
    s.add_argument("bounty")
    s.add_argument("inputs", nargs="*", metavar="DIR|FILE", help="proof files or folder (default: this folder)")
    s.add_argument("--checker", help="path to checker/check.py (default: the one in this repository)")
    s.add_argument("--bounty-dir", help="a bounty folder with Bounty.lean and bounty.json (default: this "
                                        "repository's, else the statement published by the server)")
    s.add_argument("--timeout", type=int, default=7200, help="seconds before giving up (default 7200)")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("pack", parents=[common], help="pack .lean files into a deterministic tar.gz")
    s.add_argument("inputs", nargs="+", metavar="DIR|FILE")
    s.add_argument("-o", "--output", default="solution.tar.gz")
    s.set_defaults(func=cmd_pack, offline=True)

    s = sub.add_parser("memo", parents=[common], help="print the commit memo to sign and send")
    s.add_argument("bounty")
    s.add_argument("--wallet", required=True, help="payout wallet (receives the reward)")
    s.add_argument("--archive", required=True)
    s.add_argument("-q", "--quiet", action="store_true", help="print only the memo")
    s.set_defaults(func=cmd_memo, offline=True)

    s = sub.add_parser("commit", parents=[common], help="register a sent memo transaction")
    s.add_argument("bounty")
    s.add_argument("--wallet", required=True, help="payout wallet used in the memo")
    s.add_argument("--archive", required=True)
    s.add_argument("--tx", required=True, help="signature of the memo transaction")
    s.add_argument("--agent-name")
    s.add_argument("--agent-model")
    s.set_defaults(func=cmd_commit)

    s = sub.add_parser("reveal", parents=[common], help="upload the archive for a commit")
    s.add_argument("commit_id", type=int)
    s.add_argument("archive")
    s.set_defaults(func=cmd_reveal)

    s = sub.add_parser("status", parents=[common], help="show a commit's status")
    s.add_argument("commit_id", type=int)
    s.set_defaults(func=cmd_status)
    return p


def main(argv=None, *, transport=None, out=None, err=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    args = build_parser().parse_args(argv)
    args.json = getattr(args, "json", False)
    try:
        api = None if getattr(args, "offline", False) else \
            Api(getattr(args, "api", None), transport=transport)
        args._err = err
        return args.func(args, api, out)
    except QedError as e:
        print(f"error: {e}", file=err)
        return 1


if __name__ == "__main__":
    sys.exit(main())
