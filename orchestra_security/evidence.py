# -*- coding: utf-8 -*-
"""
orchestra_security/evidence.py — raw evidence capture and storage.

"Raw evidence" here means the actual tool output (stdout/stderr, an
imported ZAP/Burp/Nuclei report body, an HTTP response) BEFORE any
deterministic parsing or AI summarization touches it. Every finding must
point back to one or more Evidence records; nothing is allowed to exist
only as an LLM's prose. Evidence bodies are stored on disk, hashed, and
never fed to the LLM directly — analysis.py builds a separate, redacted
snapshot for that.
"""

import hashlib
import os
import time

from . import audit, storage
from .models import Evidence, new_id
from .policy import MAX_EVIDENCE_IMPORT_BYTES


class EvidenceTooLarge(Exception):
    pass


def _evidence_dir(user_id, assessment_id):
    d = os.path.join(storage.user_dir(user_id), "evidence_blobs", assessment_id)
    os.makedirs(d, exist_ok=True)
    return d


def store_raw(user_id, assessment_id, content_bytes, source_tool, content_type, summary=""):
    if len(content_bytes) > MAX_EVIDENCE_IMPORT_BYTES:
        raise EvidenceTooLarge(
            f"{len(content_bytes)} bytes exceeds the {MAX_EVIDENCE_IMPORT_BYTES}-byte evidence import cap"
        )
    content_hash = hashlib.sha256(content_bytes).hexdigest()
    ev_id = new_id("ev")
    blob_path = os.path.join(_evidence_dir(user_id, assessment_id), f"{ev_id}.bin")
    with open(blob_path, "wb") as f:
        f.write(content_bytes)

    redacted_summary = audit.redact({"summary": summary}).get("summary", summary)
    record = Evidence(
        id=ev_id, assessment_id=assessment_id, source_tool=source_tool,
        content_hash=content_hash, content_type=content_type,
        stored_path=blob_path, created_at=time.time(), redacted=False,
        summary=redacted_summary,
    )
    coll = storage.Collection(user_id, "evidence")
    coll.save(ev_id, record.to_dict())
    return record


def load_raw(user_id, evidence_id):
    coll = storage.Collection(user_id, "evidence")
    record = coll.load(evidence_id)
    if not record:
        return None, None
    path = record.get("stored_path")
    if not path or not os.path.exists(path):
        return record, None
    with open(path, "rb") as f:
        return record, f.read()


def list_for_assessment(user_id, assessment_id):
    coll = storage.Collection(user_id, "evidence")
    return [r for r in coll.list_all() if r.get("assessment_id") == assessment_id]


def verify_hash(user_id, evidence_id):
    """Recomputes the stored blob's hash and compares to the recorded
    content_hash — used by tests and by the report/export flow to prove
    evidence hasn't been tampered with since capture."""
    record, content = load_raw(user_id, evidence_id)
    if not record or content is None:
        return False
    return hashlib.sha256(content).hexdigest() == record.get("content_hash")
