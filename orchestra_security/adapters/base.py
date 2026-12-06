# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/base.py — common adapter contract.

Every adapter (both live-probe adapters like http_inspector and
import-only adapters like zap_importer) implements this interface so
runner.py can treat them uniformly: check availability, run within a
timeout, get back a normalized result plus raw bytes for evidence
storage. No adapter is allowed to build a shell string — anything that
does invoke a subprocess (none do in v1; see CHANGELOG for why nmap/zap/
burp/nuclei binaries are import-only or pure-stdlib for now) must use an
argument-array invocation and must NOT go through a shell interpreter.
"""

import time
from dataclasses import dataclass, field


class ToolUnavailable(Exception):
    pass


@dataclass
class AdapterResult:
    exit_status: str            # "ok" | "error" | "timeout" | "unavailable" | "blocked"
    tool_name: str
    tool_version: str
    raw_stdout: bytes = b""
    raw_stderr: bytes = b""
    normalized_findings: list = field(default_factory=list)  # list of finding-shaped dicts (unsaved)
    error_message: str = ""
    started_at: float = 0.0
    finished_at: float = 0.0


class BaseAdapter:
    name = "base"
    version = "0.0"
    category = "http_inspection"  # must be one of policy.ALLOWED_TOOL_CATEGORIES

    @classmethod
    def is_available(cls):
        """Must never assume — actually check (module import, binary on
        PATH via shutil.which, etc.) and return False cleanly rather
        than raising if the tool isn't present."""
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        raise NotImplementedError

    def _timed(self, fn):
        started = time.time()
        try:
            out = fn()
            return out, started, time.time()
        except Exception:
            return None, started, time.time()
