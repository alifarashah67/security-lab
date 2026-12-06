# -*- coding: utf-8 -*-
"""tests/test_migrate_to_sqlite.py — the one-time v1/v2-JSON -> v3-SQLite
migration helper. Hand-writes legacy-layout JSON files (one file per
record, under <user_dir>/<collection>/<record_id>.json) since v3's own
storage.py no longer produces that layout itself -- this simulates
what an actual pre-v3 deployment's data directory looks like."""

import json
import os

from orchestra_security import migrate_to_sqlite, storage


def _write_legacy_record(user_id, collection, record_id, data):
    d = os.path.join(storage.user_dir(user_id), collection)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{record_id}.json"), "w", encoding="utf-8") as f:
        json.dump(data, f)


def test_migrate_user_imports_all_legacy_collections():
    _write_legacy_record("tester", "assessments", "a1", {"id": "a1", "title": "Test Assessment"})
    _write_legacy_record("tester", "findings", "f1", {"id": "f1", "status": "OBSERVED"})
    _write_legacy_record("tester", "findings", "f2", {"id": "f2", "status": "SUSPECTED"})

    migrated, skipped = migrate_to_sqlite.migrate_user("tester")

    assert migrated == 3
    assert skipped == 0
    assert storage.Collection("tester", "assessments").load("a1") == {"id": "a1", "title": "Test Assessment"}
    assert storage.Collection("tester", "findings").load("f2") == {"id": "f2", "status": "SUSPECTED"}


def test_migrate_is_idempotent_and_never_overwrites():
    _write_legacy_record("tester2", "assessments", "a1", {"id": "a1", "note": "original"})
    migrate_to_sqlite.migrate_user("tester2")

    # simulate the app having since written newer data through the new backend
    storage.Collection("tester2", "assessments").save("a1", {"id": "a1", "note": "updated-by-app"})

    migrated, skipped = migrate_to_sqlite.migrate_user("tester2")
    assert migrated == 0
    assert skipped == 1
    # the post-migration write must NOT have been clobbered by a re-run
    assert storage.Collection("tester2", "assessments").load("a1") == {"id": "a1", "note": "updated-by-app"}


def test_migrate_leaves_original_json_files_in_place():
    _write_legacy_record("tester3", "assessments", "a1", {"id": "a1"})
    migrate_to_sqlite.migrate_user("tester3")
    old_path = os.path.join(storage.user_dir("tester3"), "assessments", "a1.json")
    assert os.path.exists(old_path)  # migration copies, never deletes


def test_migrate_skips_unrelated_files_and_tmp_files():
    d = os.path.join(storage.user_dir("tester4"), "assessments")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, ".tmp_abc.json"), "w") as f:
        f.write("{not valid json, and shouldn't be touched anyway}")
    with open(os.path.join(d, "README.txt"), "w") as f:
        f.write("not a record")
    _write_legacy_record("tester4", "assessments", "a1", {"id": "a1"})

    migrated, skipped = migrate_to_sqlite.migrate_user("tester4")
    assert migrated == 1
    assert storage.Collection("tester4", "assessments").list_ids() == ["a1"]


def test_migrate_does_not_touch_audit_log_or_evidence_blobs():
    user_dir = storage.user_dir("tester5")
    audit_path = os.path.join(user_dir, "audit_log.jsonl")
    with open(audit_path, "w") as f:
        f.write('{"event": "should not move"}\n')
    blob_dir = os.path.join(user_dir, "evidence_blobs", "assess1")
    os.makedirs(blob_dir, exist_ok=True)
    with open(os.path.join(blob_dir, "somehash.bin"), "wb") as f:
        f.write(b"raw evidence bytes")

    migrate_to_sqlite.migrate_user("tester5")

    assert os.path.exists(audit_path)
    with open(audit_path) as f:
        assert f.read() == '{"event": "should not move"}\n'
    assert os.path.exists(os.path.join(blob_dir, "somehash.bin"))


def test_migrate_all_with_no_data_directory_is_a_no_op():
    migrated, skipped = migrate_to_sqlite.migrate_all(user_ids=["nobody-has-this-user"])
    assert migrated == 0
    assert skipped == 0


def test_migrate_all_discovers_users_when_none_specified():
    _write_legacy_record("discoverable-user", "assessments", "a1", {"id": "a1"})
    migrated, skipped = migrate_to_sqlite.migrate_all()
    assert migrated >= 1
    assert storage.Collection("discoverable-user", "assessments").load("a1") == {"id": "a1"}
