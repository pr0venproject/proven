"""SQLite storage. One connection per request / per worker loop; writes that
must be atomic run inside `with tx(conn):` (BEGIN IMMEDIATE)."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS bounty_state (
    bounty_id        TEXT PRIMARY KEY,
    phase            TEXT NOT NULL DEFAULT 'race',   -- race | in-challenge | payable | paid
    winner_commit_id INTEGER,
    challenge_ends   REAL,
    paid_tx          TEXT,
    paid_at          REAL,
    updated_at       REAL
);

CREATE TABLE IF NOT EXISTS commits (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    bounty_id       TEXT NOT NULL,
    payee           TEXT NOT NULL,
    archive_sha256  TEXT NOT NULL,
    tx_signature    TEXT NOT NULL UNIQUE,
    memo            TEXT NOT NULL,
    signer          TEXT,
    slot            INTEGER NOT NULL,
    block_time      REAL,
    received_at     REAL NOT NULL,
    commit_time     REAL NOT NULL,
    reveal_deadline REAL NOT NULL,
    idx             INTEGER,
    -- committed | queued | checking | stalled | accepted | rejected | lapsed | voided | superseded
    state           TEXT NOT NULL,
    agent_name      TEXT,
    agent_model     TEXT,
    archive_file    TEXT,
    revealed_at     REAL,
    resolved_at     REAL,
    void_reason     TEXT,
    -- 1 for practice/test bounties, fixed when the commit is made: public numbers never depend on later catalog edits
    hidden          INTEGER
);
-- QED-000 is reserved for the practice bounty: its solution is public, so the same archive may be committed many times
CREATE UNIQUE INDEX IF NOT EXISTS commits_bounty_sha2
    ON commits(bounty_id, archive_sha256) WHERE state != 'superseded' AND bounty_id != 'QED-000';
CREATE INDEX IF NOT EXISTS commits_bounty_idx ON commits(bounty_id, idx);
CREATE INDEX IF NOT EXISTS commits_payee ON commits(payee, received_at);

CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    commit_id   INTEGER NOT NULL REFERENCES commits(id),
    status      TEXT NOT NULL,                       -- queued | running | done | cancelled
    attempts    INTEGER NOT NULL DEFAULT 0,
    enqueued_at REAL NOT NULL,
    started_at  REAL,
    finished_at REAL,
    error       TEXT
);
CREATE INDEX IF NOT EXISTS jobs_status ON jobs(status, id);

CREATE TABLE IF NOT EXISTS verdicts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    commit_id      INTEGER NOT NULL UNIQUE REFERENCES commits(id),
    bounty_id      TEXT NOT NULL,
    archive_sha256 TEXT NOT NULL,
    result         TEXT NOT NULL,                    -- accepted | rejected
    reason         TEXT,
    checked_at     REAL NOT NULL,
    raw_json       TEXT NOT NULL,                    -- the checker's verdict as printed
    canonical      TEXT NOT NULL,                    -- exact signed bytes (utf-8)
    signature      TEXT NOT NULL,                    -- ed25519, hex
    public_key     TEXT NOT NULL                     -- hex
);
CREATE INDEX IF NOT EXISTS verdicts_bounty ON verdicts(bounty_id, id);

CREATE TABLE IF NOT EXISTS payouts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    bounty_id     TEXT NOT NULL,
    commit_id     INTEGER NOT NULL,
    payee         TEXT NOT NULL,
    lamports      INTEGER NOT NULL,
    proposal_json TEXT NOT NULL,
    status        TEXT NOT NULL,                     -- proposed | paid
    created_at    REAL NOT NULL,
    paid_tx       TEXT,
    paid_at       REAL,
    UNIQUE (bounty_id, commit_id)
);

CREATE TABLE IF NOT EXISTS rate_events (
    payee TEXT NOT NULL,
    ts    REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_events_payee ON rate_events(payee, ts);

CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    kind      TEXT NOT NULL,
    bounty_id TEXT,
    commit_id INTEGER,
    detail    TEXT
);
"""


def connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def init(path: Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(commits)")}
        if "hidden" not in cols:                       # databases made before the column existed
            conn.execute("ALTER TABLE commits ADD COLUMN hidden INTEGER")
    finally:
        conn.close()


@contextmanager
def tx(conn: sqlite3.Connection):
    """BEGIN IMMEDIATE ... COMMIT, ROLLBACK on any exception."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def log_event(conn, ts: float, kind: str, bounty_id=None, commit_id=None, detail=None) -> None:
    conn.execute("INSERT INTO events (ts, kind, bounty_id, commit_id, detail) VALUES (?,?,?,?,?)",
                 (ts, kind, bounty_id, commit_id, detail))
