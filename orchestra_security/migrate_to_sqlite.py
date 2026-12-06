# -*- coding: utf-8 -*-
"""
orchestra_security/migrate_to_sqlite.py — one-time migration of existing
v1/v2 per-user JSON-file collections into v3's SQLite-backed storage.

Deliberately narrow in scope, matching storage.py's own conversion: only
migrates the JSON-file Collections (assessments, action_specs,
approvals, findings, evidence, rate_limit_buckets, tool_executions).
Does NOT touch:
  - audit_log.jsonl   (append-only hash-chained log, intentionally stays
                        file-based; see storage.py's module docstring
                        and SECURITY_MODEL.md)
  - evidence_blobs/    (raw tool-output blob files, addressed by content
                        hash, not part of the Collection abstraction --
                        untouched either way)

Safe to run more than once: a record already present in the SQLite
database is left untouched (this migration never overwrites), so
re-running it after the app has already been serving requests against
the new backend can't clobber newer data with stale JSON. Old JSON files
are left in place -- this script only copies, it never deletes -- so a
failed or partial migration is always safely re-runnable, and the old
directories are only worth removing manually once you've confirmed the
new backend looks correct.

Usage (one-off, run manually inside the deployed container after
extracting v3, BEFORE removing any old JSON data):

    docker exec <container> python3 -m orchestra_security.migrate_to_sqlite
    # or, to migrate specific users only:
    docker exec <container> python3 -m orchestra_security.migrate_to_sqlite tester shared
"""
import json
import os
import sys

from . import storage

_COLLECTION_NAMES = (
    "assessments", "action_specs", "approvals", "findings",
    "evidence", "rate_limit_buckets", "tool_executions",
)


def _discover_user_ids():
    root = storage._data_root()
    if not os.path.isdir(root):
        return []
    return sorted(
        name for name in os.listdir(root)
        if os.path.isdir(os.path.join(root, name))
    )


def migrate_user(user_id):
    """Migrates one user's JSON collections into their SQLite db.
    Returns (migrated_count, already_present_count)."""
    migrated = 0
    skipped = 0
    base = storage.user_dir(user_id)
    for coll_name in _COLLECTION_NAMES:
        old_dir = os.path.join(base, coll_name)
        if not os.path.isdir(old_dir):
            continue
        coll = storage.Collection(user_id, coll_name)
        for fn in sorted(os.listdir(old_dir)):
            if not fn.endswith(".json") or fn.startswith(".tmp_"):
                continue
            record_id = fn[:-5]
            if coll.exists(record_id):
                skipped += 1
                continue
            path = os.path.join(old_dir, fn)
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, json.JSONDecodeError) as e:
                print(f"  ! skipping unreadable {path}: {e}", file=sys.stderr)
                continue
            coll.save(record_id, data)
            migrated += 1
    return migrated, skipped


def migrate_all(user_ids=None):
    user_ids = list(user_ids) if user_ids else _discover_user_ids()
    if not user_ids:
        print("no user directories found under SECURITY_LAB_DATA_DIR -- nothing to migrate")
        return 0, 0
    total_migrated = 0
    total_skipped = 0
    for uid in user_ids:
        m, s = migrate_user(uid)
        total_migrated += m
        total_skipped += s
        print(f"user {uid!r}: migrated {m} record(s), {s} already present in SQLite")
    print(f"done. total migrated={total_migrated}, already present={total_skipped}")
    return total_migrated, total_skipped


if __name__ == "__main__":
    migrate_all(sys.argv[1:] or None)
