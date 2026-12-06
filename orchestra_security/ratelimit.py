# -*- coding: utf-8 -*-
"""
orchestra_security/ratelimit.py — token-bucket rate limiting (v2).

Replaces v1's sliding-window request-timestamp list in runner.py with a
real token bucket: capacity = the scope's max_request_rate_per_min,
refilled continuously at rate/60 tokens per second since the last check
(not reset in discrete per-minute chunks, so a burst right at a minute
boundary can't double the effective rate the way some naive
sliding-window implementations allow). One bucket per (user, assessment)
pair, persisted atomically via storage.py so it survives across
requests/process restarts, same as everything else in this feature.

Still file-based and still single-process — this is an upgrade in
correctness (real token-bucket semantics, no minute-boundary burst) over
v1, not a claim of distributed/concurrent-safe rate limiting. See
SECURITY_MODEL.md.

v3 adds a second, independent bucket namespace for AI Orchestra router
calls (see analysis.py / the /ai/* routes in security_lab.py). Network
actions and AI calls must never share one budget: a network scan runs
against `bucket_name="rate_limit_buckets"` (the original, still the
default so no existing caller needed to change), and AI calls run
against `bucket_name="ai_rate_limit_buckets"` -- same token-bucket
mechanics, same storage.Collection-per-user model, just a different
collection name so the two counters can never interfere with each other.
"""

import time

from . import storage

DEFAULT_BUCKET_COLLECTION = "rate_limit_buckets"
AI_BUCKET_COLLECTION = "ai_rate_limit_buckets"
# (v8) A third, independent bucket namespace for API-token-authenticated
# requests (see security_lab.py's before_request admission hook and
# policy.API_TOKEN_DEFAULT_RATE_LIMIT_PER_MIN) -- deliberately separate
# from both of the above so an automated script hitting this blueprint
# via a bearer token can never consume (or be starved by) a human
# session's own network-action or AI budgets, and vice versa. Bucket
# key is the token's own id, not an assessment id, so each token gets
# its own independent limit even for the same owning user.
API_TOKEN_BUCKET_COLLECTION = "api_token_rate_limit_buckets"


class RateLimitExceeded(Exception):
    def __init__(self, retry_after_s):
        self.retry_after_s = retry_after_s
        super().__init__(f"rate limit exceeded, retry after {retry_after_s:.1f}s")


def _bucket_collection(user_id, bucket_name=DEFAULT_BUCKET_COLLECTION):
    return storage.Collection(user_id, bucket_name)


def _load_bucket(user_id, key, capacity, bucket_name=DEFAULT_BUCKET_COLLECTION):
    coll = _bucket_collection(user_id, bucket_name)
    bucket = coll.load(key)
    now = time.time()
    if not bucket:
        return {"tokens": float(capacity), "capacity": float(capacity), "last_refill": now}
    return bucket


def _refill(bucket, capacity, refill_per_s, now):
    elapsed = max(0.0, now - bucket.get("last_refill", now))
    bucket["tokens"] = min(float(capacity), bucket.get("tokens", capacity) + elapsed * refill_per_s)
    bucket["capacity"] = float(capacity)
    bucket["last_refill"] = now
    return bucket


def try_consume(user_id, assessment_id, *, max_per_min, cost=1.0, bucket_name=DEFAULT_BUCKET_COLLECTION):
    """Attempts to consume `cost` tokens from the assessment's bucket.
    Returns True and persists the decremented bucket on success; raises
    RateLimitExceeded (with an estimated retry_after_s) on failure
    WITHOUT mutating the stored bucket, so a rejected request doesn't
    itself cost tokens. `bucket_name` selects which independent budget
    to draw from (network actions vs. AI router calls, see module
    docstring) — callers never need to pass it explicitly except the AI
    routes, which pass bucket_name=AI_BUCKET_COLLECTION."""
    capacity = max(1, int(max_per_min))
    refill_per_s = capacity / 60.0
    now = time.time()

    bucket = _load_bucket(user_id, assessment_id, capacity, bucket_name)
    bucket = _refill(bucket, capacity, refill_per_s, now)

    if bucket["tokens"] < cost:
        deficit = cost - bucket["tokens"]
        retry_after = deficit / refill_per_s if refill_per_s > 0 else 60.0
        raise RateLimitExceeded(retry_after)

    bucket["tokens"] -= cost
    _bucket_collection(user_id, bucket_name).save(assessment_id, bucket)
    return True


def peek(user_id, assessment_id, max_per_min, bucket_name=DEFAULT_BUCKET_COLLECTION):
    """Read-only view of current token count, for the Overview dashboard
    — does NOT consume or mutate the bucket."""
    capacity = max(1, int(max_per_min))
    refill_per_s = capacity / 60.0
    now = time.time()
    bucket = _load_bucket(user_id, assessment_id, capacity, bucket_name)
    bucket = dict(bucket)  # don't mutate the stored copy
    _refill(bucket, capacity, refill_per_s, now)
    return {"tokens": round(bucket["tokens"], 2), "capacity": capacity}


def reset(user_id, assessment_id, bucket_name=DEFAULT_BUCKET_COLLECTION):
    _bucket_collection(user_id, bucket_name).delete(assessment_id)
