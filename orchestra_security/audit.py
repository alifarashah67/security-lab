# -*- coding: utf-8 -*-
"""
orchestra_security/audit.py — append-only, hash-chained audit log.

Each user gets one audit log file (JSON Lines, one event per line —
appending a line is a much smaller atomic-append surface than rewriting
a whole JSON array, and it's easy to tail/grep). Every event's
current_hash covers its own content plus the previous event's hash, so
truncation or reordering is at least detectable by recomputing the
chain, even though this is file-based storage and not a real ledger.
"""

import hashlib
import json
import os
import time

from . import storage
from .models import AuditEvent, new_id

_REDACT_KEYS = {
    "password", "passwd", "secret", "api_key", "apikey", "token",
    "authorization", "auth", "cookie", "set-cookie", "session", "bearer",
    "access_key", "private_key", "credentials",
}


def redact(obj):
    """Recursively redacts anything whose key looks secret-shaped.
    Applied to audit parameters AND to any snapshot handed to the LLM
    (analysis.py reuses this same function so there's exactly one
    redaction implementation, not two that can drift apart)."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if any(bad in str(k).lower() for bad in _REDACT_KEYS):
                out[k] = "***REDACTED***"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def _log_path(user_id):
    return os.path.join(storage.user_dir(user_id), "audit_log.jsonl")


def _last_hash(user_id):
    path = _log_path(user_id)
    if not os.path.exists(path):
        return "0" * 64
    last = None
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                last = line
    if not last:
        return "0" * 64
    try:
        return json.loads(last)["current_hash"]
    except (json.JSONDecodeError, KeyError):
        return "0" * 64


def append_event(user_id, assessment_id, action, target, parameters,
                  approval_id="", outcome="ok", evidence_hash=""):
    prev_hash = _last_hash(user_id)
    safe_params = redact(parameters or {})
    payload = {
        "id": new_id("evt"),
        "timestamp": time.time(),
        "user_id": user_id,
        "assessment_id": assessment_id,
        "action": action,
        "target": target,
        "parameters": safe_params,
        "approval_id": approval_id,
        "outcome": outcome,
        "evidence_hash": evidence_hash,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, default=str)
    current_hash = hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()
    payload["current_hash"] = current_hash

    path = _log_path(user_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
    return payload


def read_events(user_id, assessment_id=None, limit=500):
    path = _log_path(user_id)
    if not os.path.exists(path):
        return []
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if assessment_id and ev.get("assessment_id") != assessment_id:
                continue
            events.append(ev)
    return events[-limit:]


def verify_chain(user_id):
    """Recomputes the hash chain end-to-end; returns (ok, first_broken_index)."""
    path = _log_path(user_id)
    if not os.path.exists(path):
        return True, None
    prev_hash = "0" * 64
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            ev = json.loads(line)
            expected_prev = ev.get("prev_hash")
            if expected_prev != prev_hash:
                return False, i
            body = {k: v for k, v in ev.items() if k != "current_hash"}
            canonical = json.dumps(body, sort_keys=True, default=str)
            recomputed = hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()
            if recomputed != ev.get("current_hash"):
                return False, i
            prev_hash = ev["current_hash"]
    return True, None
