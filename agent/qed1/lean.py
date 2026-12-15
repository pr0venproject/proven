"""Turning a model reply into a Lean file, compiling it for fast feedback, and the official check.

Fast loop: the file is compiled against our Bounty.olean inside the same sandbox the
checker uses (no network, memory and time limits) so the model gets Lean's full error
messages. Only a file that compiles goes to checker/check.py, whose verdict is the one
that counts — exactly what a human submission gets.
"""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import os
import re
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .config import Config

MATHLIB_TACTICS = ["linarith", "nlinarith", "norm_num", "positivity", "ring_nf", "ring", "field_simp",
                   "aesop", "polyrith", "gcongr", "bound", "interval_cases", "push_cast", "zify", "qify",
                   "lift", "tauto", "nlinarith!", "abel", "module", "linear_combination"]
MATHLIB_OPENS = {"BigOperators", "Real", "Topology", "Rat", "Filter", "Finset", "Polynomial", "ComplexConjugate"}

CODE_RE = re.compile(r"```(?:lean4|lean|Lean4|Lean)?[ \t]*\n(.*?)```", re.S)


def load_checker(path: Path):
    spec = importlib.util.spec_from_file_location("qed_check", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def extract(text: str) -> str | None:
    """Last fenced block that defines the target; else last fenced block; else a bare file."""
    blocks = [b.strip("\n") for b in CODE_RE.findall(text or "")]
    for b in reversed(blocks):
        if "target" in b and ("theorem" in b or "lemma" in b):
            return b
    if blocks:
        return blocks[-1]
    i = (text or "").find("theorem Solution.target")
    return text[i:].strip() if i >= 0 else None


def extract_fenced(text: str) -> str | None:
    """Only a fenced block that defines the target (used on the model's reasoning, never a bare guess)."""
    for b in reversed([b.strip("\n") for b in CODE_RE.findall(text or "")]):
        if re.search(r"theorem\s+(Solution\.)?target\b", b):
            return b
    return None


def sanitize(code: str) -> tuple[str, list[str]]:
    """Drop Mathlib-style headers the model writes out of habit; we always add `import Bounty`."""
    notes, out = [], []
    for line in code.split("\n"):                       # LF only, as Lean counts lines
        s = line.strip()
        if s.startswith("import "):
            if s != "import Bounty":
                notes.append(f"removed `{s}`")
            continue
        if s.startswith("open ") and not s.endswith(" in"):
            names = s[5:].split()
            keep = [n for n in names if n not in MATHLIB_OPENS]
            if len(keep) != len(names):
                notes.append(f"removed Mathlib namespaces from `{s}`")
                if not keep:
                    continue
                line = line[:len(line) - len(line.lstrip())] + "open " + " ".join(keep)
        out.append(line)
    body = "\n".join(out).strip("\n")
    return "import Bounty\n" + body + "\n", notes


def lemma_name(code: str) -> bool:
    return bool(re.search(r"theorem\s+Solution\.target\b", code) or
                (re.search(r"namespace\s+Solution\b", code) and re.search(r"theorem\s+target\b", code)))


@dataclass
class Compiled:
    ok: bool
    output: str


class Workspace:
    """One temp dir per bounty with our own Bounty.lean built once."""

    def __init__(self, cfg: Config, chk, bounty_dir: Path):
        self.cfg, self.chk, self.bounty_dir = cfg, chk, bounty_dir
        self.dir = Path(tempfile.mkdtemp(prefix="qed1-"))
        shutil.copy(bounty_dir / "Bounty.lean", self.dir)
        self.env = {"PATH": f"{chk.LEAN_HOME}/bin:/usr/bin:/bin",
                    "LEAN_PATH": f"{self.dir}:{chk.LEAN_HOME}/lib/lean", "HOME": str(self.dir)}
        r = chk.sandboxed([chk.LEAN, "-o", "Bounty.olean", "Bounty.lean"], str(self.dir), self.env, 300)
        if r.returncode:
            raise RuntimeError("Bounty.lean failed to build: " + (r.stdout + r.stderr)[:300])

    def compile(self, code: str) -> Compiled:
        for f in ("Solution.lean", "Solution.olean", "Solution.ilean", "Probe.lean"):
            (self.dir / f).unlink(missing_ok=True)
        (self.dir / "Solution.lean").write_text(code, encoding="utf-8")
        r = self.chk.sandboxed([self.chk.LEAN, "-o", "Solution.olean", "Solution.lean"], str(self.dir), self.env,
                               self.cfg.compile_timeout_s)
        out = (r.stdout + r.stderr).strip()
        if r.returncode == 137 or r.returncode == 124:
            return Compiled(False, (out + "\n" if out else "") + "error: time limit exceeded while compiling")
        if r.returncode:
            return Compiled(False, out or f"lean exited with code {r.returncode}")
        (self.dir / "Probe.lean").write_text("import Bounty\nimport Solution\n"
                                             "example : Bounty.Target := Solution.target\n", encoding="utf-8")
        r = self.chk.sandboxed([self.chk.LEAN, "Probe.lean"], str(self.dir), self.env, 120)
        if r.returncode:
            return Compiled(False, "Solution.lean compiles, but `Solution.target : Bounty.Target` is not there: "
                            + (r.stdout + r.stderr).strip()[:600])
        return Compiled(True, out)

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def pack(code: str) -> bytes:
    """Deterministic .tar.gz with one file, Solution.lean (fixed mtime/owner, so the hash is stable)."""
    data = code.encode("utf-8")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        ti = tarfile.TarInfo("Solution.lean")
        ti.size, ti.mtime, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = len(data), 0, 0o644, 0, 0, "", ""
        tf.addfile(ti, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0) as g:
        g.write(raw.getvalue())
    return gz.getvalue()


def official_check(cfg: Config, chk, bounty_dir: Path, archive: bytes) -> dict:
    fd, p = tempfile.mkstemp(suffix=".tar.gz")
    try:
        os.write(fd, archive)
        os.close(fd)
        return chk.check(str(bounty_dir), p)
    finally:
        os.unlink(p)


# ------------------------------------------------------------------ where did it get stuck

LOC_RE = re.compile(r"Solution\.lean:(\d+):(\d+): error(?:\([^)]*\))?: (.*)")


def _token_at(code: str, line: int, col: int) -> str:
    try:
        text = code.split("\n")[line - 1].rstrip("\r")
    except IndexError:
        return ""
    col = min(col, len(text))
    while col > 0 and re.match(r"[A-Za-z0-9_.!?']", text[col - 1]):
        col -= 1
    m = re.match(r"[A-Za-z_][A-Za-z0-9_.!?']*", text[col:])
    return m.group(0) if m else ""


def classify(output: str, code: str = "") -> tuple[str, str, int | None]:
    """(category, first error message, line). Categories are what the site shows as tags."""
    out = output or ""
    if "is not there" in out:
        return "wrong-name", out[:240], None
    m = LOC_RE.search(out)
    msg = m.group(3).strip() if m else (out.strip().splitlines() or [""])[0]
    line = int(m.group(1)) if m else None
    low = (out[m.start():] if m else out).lower()
    first = msg.lower()
    tok = _token_at(code, line, int(m.group(2))) if m and code else ""
    if tok and tok.split(".")[0] in MATHLIB_TACTICS:
        cat = "mathlib"
        msg = f"{msg}: `{tok}` (Mathlib)"
    elif "time limit" in low or "deterministic timeout" in low or "maxheartbeats" in low:
        cat = "timeout"
    elif "unknown tactic" in first or ("unexpected" in first and "expected" in first):
        cat = "syntax"
        if tok:
            msg = f"{msg}: `{tok}`"
    elif "unknown identifier" in first or "unknown constant" in first or "unknown namespace" in first:
        cat = "unknown-name"
    elif "unsolved goals" in first:
        cat = "unsolved-goals"
    elif "type mismatch" in first:
        cat = "type-mismatch"
    elif "omega could not" in first or "simp made no progress" in first or "decide" in first or "failed" in first:
        cat = "tactic-failed"
    else:
        cat = "other"
    if cat in ("unknown-name", "syntax"):
        bad = re.search(r"[`'](\w+)[`']", msg)
        if bad and bad.group(1) in MATHLIB_TACTICS:
            cat = "mathlib"
    return cat, msg[:240], line


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()
