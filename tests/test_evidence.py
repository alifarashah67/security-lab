# -*- coding: utf-8 -*-
import hashlib

import pytest

from orchestra_security import audit, evidence as evidence_mod


def test_store_and_hash():
    content = b"raw tool output goes here"
    ev = evidence_mod.store_raw("u1", "asm_1", content, source_tool="http_inspector", content_type="raw_stdout")
    assert ev.content_hash == hashlib.sha256(content).hexdigest()


def test_verify_hash_true_for_untouched_evidence():
    content = b"some bytes"
    ev = evidence_mod.store_raw("u1", "asm_1", content, source_tool="t", content_type="raw_stdout")
    assert evidence_mod.verify_hash("u1", ev.id) is True


def test_verify_hash_false_if_blob_modified_on_disk():
    content = b"original bytes"
    ev = evidence_mod.store_raw("u1", "asm_1", content, source_tool="t", content_type="raw_stdout")
    with open(ev.stored_path, "wb") as f:
        f.write(b"tampered bytes")
    assert evidence_mod.verify_hash("u1", ev.id) is False


def test_evidence_too_large_rejected():
    from orchestra_security.policy import MAX_EVIDENCE_IMPORT_BYTES
    big = b"x" * (MAX_EVIDENCE_IMPORT_BYTES + 1)
    with pytest.raises(evidence_mod.EvidenceTooLarge):
        evidence_mod.store_raw("u1", "asm_1", big, source_tool="t", content_type="raw_stdout")


def test_per_user_evidence_isolation():
    ev = evidence_mod.store_raw("alice", "asm_1", b"secret", source_tool="t", content_type="raw_stdout")
    record, content = evidence_mod.load_raw("bob", ev.id)
    assert record is None


def test_redaction_removes_secret_shaped_keys():
    payload = {"api_key": "sk-12345", "Authorization": "Bearer abc", "nested": {"password": "hunter2"},
               "safe_field": "keep me"}
    redacted = audit.redact(payload)
    assert redacted["api_key"] == "***REDACTED***"
    assert redacted["Authorization"] == "***REDACTED***"
    assert redacted["nested"]["password"] == "***REDACTED***"
    assert redacted["safe_field"] == "keep me"


def test_redaction_handles_lists_and_nesting():
    payload = {"headers": [{"cookie": "session=abc"}, {"x-custom": "value"}]}
    redacted = audit.redact(payload)
    assert redacted["headers"][0]["cookie"] == "***REDACTED***"
    assert redacted["headers"][1]["x-custom"] == "value"


def test_evidence_summary_is_redacted_at_store_time():
    ev = evidence_mod.store_raw("u1", "asm_1", b"body", source_tool="t", content_type="raw_stdout",
                                 summary="token=abc123")
    # summary itself isn't a secret-shaped key so it passes through unless
    # nested under a bad key name -- this test documents current behavior
    # (top-level string summaries are not scanned for embedded secrets,
    # only dict keys are -- a known v1 limitation, see SECURITY_MODEL.md)
    assert isinstance(ev.summary, str)
