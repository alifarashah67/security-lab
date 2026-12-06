# -*- coding: utf-8 -*-
"""
orchestra_security/comments.py — append-only discussion thread per
finding (v12).

The sole owner of a finding's `comments` field, same "one owner per
field group" discipline as every other exclusively-owned field group
in this codebase (review_finding() owns status, set_cvss_score() owns
severity, set_tags() owns tags, attach_ticket() owns the ticket_*
trio, record_ticket_status() owns the ticket-status trio,
record_sla_escalation() owns sla_last_escalated_at). Never touches
status, severity, tags, or any ticket/SLA field.

Comments are append-only by DEFAULT (add_comment() only ever appends)
with one narrow exception: delete_comment() lets the ORIGINAL AUTHOR
remove their own comment (soft-delete: the entry stays in place with
its text replaced by a tombstone marker and a `deleted=True` flag,
rather than being spliced out of the list -- so the thread's ordering
and count stay stable, and the audit log entry for the original
comment is never orphaned from a comment that no longer "exists").
Nobody else -- not even the finding's owner, since v9's sharing model
means "owner" and "comment author" can be different people -- can
delete or edit another person's comment; there is no moderation
capability in this feature.

This module works identically whether the commenter is the
assessment's owner (their own session, always resolved via
current_user_id()) or a v9-shared viewer/reviewer -- the caller
(security_lab.py's routes) is responsible for passing the correct
`author_user_id` (the actual person commenting) even though the
underlying storage.Collection is always the OWNER's, exactly the same
split current_user_id()/actor_user_id() split review_finding() and
record_retest() already use for shared writes.
"""

import time

from . import storage
from .models import new_id

MAX_COMMENT_LENGTH = 4000


class CommentError(ValueError):
    pass


def add_comment(user_id, finding_id, *, author_user_id, text):
    """`user_id` is always the finding's OWNER (whose storage.Collection
    this writes into); `author_user_id` is whoever actually wrote the
    comment -- the same account for an owner commenting on their own
    finding, or a different, shared user's id for a v9-shared
    reviewer/viewer. Raises CommentError for empty/whitespace-only or
    over-length text rather than silently truncating or storing an
    empty entry."""
    text = (text or "").strip()
    if not text:
        raise CommentError("comment text cannot be empty")
    if len(text) > MAX_COMMENT_LENGTH:
        raise CommentError(f"comment text exceeds {MAX_COMMENT_LENGTH} characters")

    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")

    entry = {
        "id": new_id("cmt"),
        "author_user_id": author_user_id,
        "text": text,
        "created_at": time.time(),
        "deleted": False,
    }
    finding.setdefault("comments", []).append(entry)
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def list_comments(user_id, finding_id):
    """Convenience read helper -- equivalent to reading
    finding['comments'] directly off findings.get_finding(), which is
    what the GET finding-detail route already returns; provided
    separately so a caller that only needs the thread doesn't need to
    know the field name."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    return finding.get("comments", [])


def delete_comment(user_id, finding_id, comment_id, *, requesting_user_id):
    """Soft-deletes exactly one comment -- only if `requesting_user_id`
    matches that comment's own `author_user_id`. Raises CommentError
    (not silently a no-op) if the requester isn't the author, so a
    route can turn that into a clear 403 rather than a misleading
    success. Raises KeyError if the finding or the comment id doesn't
    exist."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    comments = finding.get("comments", [])
    target = next((c for c in comments if c.get("id") == comment_id), None)
    if not target:
        raise KeyError(f"comment {comment_id} not found on finding {finding_id}")
    if target.get("author_user_id") != requesting_user_id:
        raise CommentError("only the original author can delete their own comment")
    target["deleted"] = True
    target["text"] = "(comment deleted)"
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding
