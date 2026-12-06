# -*- coding: utf-8 -*-
"""tests/test_storage.py — v3's SQLite-backed Collection. Exercises the
public interface directly (save/load/exists/list_ids/list_all/delete),
per-user isolation, and the on-disk artifact (one .db file per user, no
leftover per-record JSON files)."""

import os

from orchestra_security import storage


def test_save_and_load_round_trip():
    coll = storage.Collection("tester", "widgets")
    coll.save("w1", {"name": "Widget One", "count": 3})
    assert coll.load("w1") == {"name": "Widget One", "count": 3}


def test_load_missing_returns_default():
    coll = storage.Collection("tester", "widgets")
    assert coll.load("nope") is None
    assert coll.load("nope", default={"x": 1}) == {"x": 1}


def test_exists():
    coll = storage.Collection("tester", "widgets")
    assert coll.exists("w2") is False
    coll.save("w2", {"a": 1})
    assert coll.exists("w2") is True


def test_save_overwrites_existing_record():
    coll = storage.Collection("tester", "widgets")
    coll.save("w3", {"v": 1})
    coll.save("w3", {"v": 2})
    assert coll.load("w3") == {"v": 2}


def test_list_ids_and_list_all_sorted_and_scoped_to_collection():
    coll_a = storage.Collection("tester", "alpha")
    coll_b = storage.Collection("tester", "beta")
    coll_a.save("2", {"n": 2})
    coll_a.save("1", {"n": 1})
    coll_b.save("only-in-beta", {"n": 99})

    assert coll_a.list_ids() == ["1", "2"]
    assert coll_a.list_all() == [{"n": 1}, {"n": 2}]
    assert coll_b.list_ids() == ["only-in-beta"]


def test_delete_removes_record():
    coll = storage.Collection("tester", "widgets")
    coll.save("w4", {"a": 1})
    assert coll.exists("w4") is True
    coll.delete("w4")
    assert coll.exists("w4") is False
    assert coll.load("w4") is None


def test_delete_nonexistent_record_is_a_no_op():
    coll = storage.Collection("tester", "widgets")
    coll.delete("never-existed")  # must not raise


def test_users_are_isolated_from_each_other():
    coll_alice = storage.Collection("alice", "notes")
    coll_bob = storage.Collection("bob", "notes")
    coll_alice.save("n1", {"text": "alice's secret"})
    assert coll_bob.load("n1") is None
    assert coll_bob.list_ids() == []


def test_record_ids_with_special_characters_survive_round_trip():
    # SQLite params are bound, not interpolated into filenames the way
    # v1/v2's sanitized _path() had to -- so record IDs no longer need
    # to be alnum/-/_ only. Confirms that relaxation is safe.
    coll = storage.Collection("tester", "weird-ids")
    weird_id = "id with spaces/and:colons"
    coll.save(weird_id, {"ok": True})
    assert coll.load(weird_id) == {"ok": True}
    assert weird_id in coll.list_ids()


def test_one_sqlite_file_per_user_no_per_record_json_files():
    storage.Collection("tester", "widgets").save("w5", {"a": 1})
    user_root = storage.user_dir("tester")
    db_path = os.path.join(user_root, "security_lab.db")
    assert os.path.exists(db_path)
    # no stray per-collection directories/JSON files should appear
    for entry in os.listdir(user_root):
        assert not entry.endswith(".json")


def test_non_json_serializable_value_falls_back_to_str_like_v1_v2():
    import datetime
    coll = storage.Collection("tester", "widgets")
    coll.save("w6", {"when": datetime.datetime(2026, 1, 1)})
    loaded = coll.load("w6")
    assert loaded["when"] == "2026-01-01 00:00:00"
