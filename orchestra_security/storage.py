# -*- coding: utf-8 -*-
"""
orchestra_security/storage.py — per-user SQLite persistence (v3).

v1/v2 used one JSON file per record (atomic via tempfile + os.replace,
mirroring orchestra_market/autotrade.py). v3 replaces the backend with a
small SQLite database per user -- one `records` table holding every
collection, keyed by (collection, record_id) -- while keeping the exact
same public `Collection` interface (save/load/exists/list_ids/list_all/
delete) and the exact same per-user-directory isolation model, so
runner.py, findings.py, approvals.py, evidence.py, ratelimit.py, and
security_lab.py's routes needed ZERO changes for this migration.

Deliberately still per-user-file-scoped (one .db file per user under the
same directory user_dir() already returned), not one shared database --
that preserves the existing "a user's data lives entirely under their
own directory, trivially removable/exportable/isolated" property instead
of trading it away for a single global database file.

SQLite's own locking (WAL journal mode + a busy timeout) handles
concurrent readers safely; write operations are additionally serialized
through a module-level lock, matching v1/v2's approach of guarding the
mutating half of every operation and leaving reads unlocked.

Existing v1/v2 JSON-file collections are NOT migrated automatically --
see migrate_to_sqlite.py for the one-time, idempotent, opt-in migration
script (run manually after deploying v3, before deleting the old JSON
directories).

The audit log (audit.py, audit_log.jsonl) and raw evidence blobs
(evidence.py, evidence_blobs/) are explicitly OUT of scope for this
conversion and remain plain files -- the audit log's tamper-evident
hash chain is a design property of being a flat append-only file, not
something a mutable database table should replace, and evidence blobs
are already addressed by content hash rather than by this Collection
abstraction.
"""

import json
import os
import sqlite3
import threading
import time

_LOCK = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    collection TEXT NOT NULL,
    record_id  TEXT NOT NULL,
    data       TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (collection, record_id)
)
"""


def _data_root():
    env = os.environ.get("SECURITY_LAB_DATA_DIR")
    if env:
        return env
    if os.path.isdir("/app/data"):
        return "/app/data/security_lab"
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "security_lab")


def user_dir(user_id):
    safe_user = "".join(c for c in str(user_id) if c.isalnum() or c in ("-", "_")) or "shared"
    d = os.path.join(_data_root(), safe_user)
    os.makedirs(d, exist_ok=True)
    return d


def _db_path(user_id):
    return os.path.join(user_dir(user_id), "security_lab.db")


def list_all_users():
    """(v20) Every user_id that has ever had data written under this
    data root -- i.e. every subdirectory of _data_root() that contains
    a security_lab.db file. Added for scheduler.py, which (unlike every
    route in this codebase) has no single request-scoped user_id to
    operate on and instead needs to sweep every known user's data once
    per tick. Best-effort: a directory name is reconstructed from the
    filesystem, not read back from any stored "real" user_id value, so
    it is exactly whatever user_dir()'s sanitization already produced
    when that user's data was first written (alphanumeric plus '-'/'_'
    only) -- see user_dir()'s own sanitization for why that's safe to
    treat as the user_id again here."""
    root = _data_root()
    if not os.path.isdir(root):
        return []
    users = []
    for name in sorted(os.listdir(root)):
        full = os.path.join(root, name)
        if os.path.isdir(full) and os.path.exists(os.path.join(full, "security_lab.db")):
            users.append(name)
    return users


def _connect(user_id):
    conn = sqlite3.connect(_db_path(user_id), timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute(_SCHEMA)
    return conn


class Collection:
    """One SQLite-backed collection (a named partition of the `records`
    table), scoped to a single user. Used for assessments, findings,
    approvals, evidence metadata, rate-limit buckets, tool-execution
    records. The audit log uses its own append-only file (audit.py),
    not this."""

    def __init__(self, user_id, name):
        self.user_id = user_id
        self.name = name
        # Eagerly ensure the user's directory + db file + schema exist,
        # matching v1/v2's behavior of creating the collection directory
        # in __init__ rather than lazily on first write.
        conn = _connect(user_id)
        conn.close()

    @staticmethod
    def _rid(record_id):
        return str(record_id)

    def save(self, record_id, data):
        payload = json.dumps(data, ensure_ascii=False, default=str)
        with _LOCK:
            conn = _connect(self.user_id)
            try:
                conn.execute(
                    "INSERT INTO records (collection, record_id, data, updated_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(collection, record_id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at",
                    (self.name, self._rid(record_id), payload, time.time()),
                )
                conn.commit()
            finally:
                conn.close()

    def load(self, record_id, default=None):
        conn = _connect(self.user_id)
        try:
            row = conn.execute(
                "SELECT data FROM records WHERE collection=? AND record_id=?",
                (self.name, self._rid(record_id)),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return default
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return default

    def exists(self, record_id):
        conn = _connect(self.user_id)
        try:
            row = conn.execute(
                "SELECT 1 FROM records WHERE collection=? AND record_id=?",
                (self.name, self._rid(record_id)),
            ).fetchone()
        finally:
            conn.close()
        return row is not None

    def list_ids(self):
        conn = _connect(self.user_id)
        try:
            rows = conn.execute(
                "SELECT record_id FROM records WHERE collection=? ORDER BY record_id",
                (self.name,),
            ).fetchall()
        finally:
            conn.close()
        return [r[0] for r in rows]

    def list_all(self):
        conn = _connect(self.user_id)
        try:
            rows = conn.execute(
                "SELECT data FROM records WHERE collection=? ORDER BY record_id",
                (self.name,),
            ).fetchall()
        finally:
            conn.close()
        out = []
        for (raw,) in rows:
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return out

    def delete(self, record_id):
        with _LOCK:
            conn = _connect(self.user_id)
            try:
                conn.execute(
                    "DELETE FROM records WHERE collection=? AND record_id=?",
                    (self.name, self._rid(record_id)),
                )
                conn.commit()
            finally:
                conn.close()
