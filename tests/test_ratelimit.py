# -*- coding: utf-8 -*-
import time

import pytest

from orchestra_security import ratelimit


def test_starts_full_and_consumes():
    ratelimit.try_consume("u1", "asm_1", max_per_min=10)
    b = ratelimit.peek("u1", "asm_1", 10)
    assert b["tokens"] == pytest.approx(9.0, abs=0.05)


def test_exhausts_and_rejects():
    for _ in range(5):
        ratelimit.try_consume("u1", "asm_2", max_per_min=5)
    with pytest.raises(ratelimit.RateLimitExceeded):
        ratelimit.try_consume("u1", "asm_2", max_per_min=5)


def test_rejected_consume_does_not_cost_tokens():
    for _ in range(3):
        ratelimit.try_consume("u1", "asm_3", max_per_min=3)
    b_before = ratelimit.peek("u1", "asm_3", 3)
    with pytest.raises(ratelimit.RateLimitExceeded):
        ratelimit.try_consume("u1", "asm_3", max_per_min=3)
    b_after = ratelimit.peek("u1", "asm_3", 3)
    assert b_before["tokens"] == pytest.approx(b_after["tokens"], abs=0.05)


def test_refills_over_time():
    for _ in range(5):
        ratelimit.try_consume("u1", "asm_4", max_per_min=5)
    with pytest.raises(ratelimit.RateLimitExceeded):
        ratelimit.try_consume("u1", "asm_4", max_per_min=5)
    time.sleep(1.2)  # at 5/min = 1 token per 12s, so 1.2s isn't a full token yet on its own,
    # but this test only asserts refill MOVED the needle, not that a full token is back
    b = ratelimit.peek("u1", "asm_4", 5)
    assert b["tokens"] > 0.0


def test_never_exceeds_capacity_even_after_long_idle():
    ratelimit.try_consume("u1", "asm_5", max_per_min=10)
    coll = ratelimit._bucket_collection("u1")
    bucket = coll.load("asm_5")
    bucket["last_refill"] = time.time() - 100000  # pretend a long time passed
    coll.save("asm_5", bucket)
    b = ratelimit.peek("u1", "asm_5", 10)
    assert b["tokens"] <= 10.0


def test_per_user_buckets_are_isolated():
    ratelimit.try_consume("alice", "asm_shared", max_per_min=1)
    with pytest.raises(ratelimit.RateLimitExceeded):
        ratelimit.try_consume("alice", "asm_shared", max_per_min=1)
    # bob's bucket for the "same" assessment id is independent
    ratelimit.try_consume("bob", "asm_shared", max_per_min=1)


def test_reset_clears_bucket():
    for _ in range(2):
        ratelimit.try_consume("u1", "asm_6", max_per_min=2)
    with pytest.raises(ratelimit.RateLimitExceeded):
        ratelimit.try_consume("u1", "asm_6", max_per_min=2)
    ratelimit.reset("u1", "asm_6")
    ratelimit.try_consume("u1", "asm_6", max_per_min=2)  # should not raise
