# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/nuclei_scanner.py — optional real
nuclei-backed template scanning (v4).

Detected, never assumed: is_available() checks `shutil.which("nuclei")`
at call time (not import time), matching nmap_scanner.py's (v3)
established pattern exactly. When nuclei isn't installed,
nuclei_importer.py's import-only path remains available regardless.

This is deliberately NOT "run nuclei with whatever templates the user
wants" -- that would be a straightforward path to autonomous
exploitation / brute forcing / injection testing, all explicitly
forbidden (policy.FORBIDDEN_CATEGORIES). Every run is hard-restricted,
in the adapter itself (not just by convention), to a fixed allowlist of
passive/informational template tags:

  nuclei -u <target> -tags <policy.NUCLEI_ALLOWED_TAGS>
         -etags <policy.NUCLEI_EXCLUDED_TAGS>
         -jsonl -silent -ni -duc -nc
         -rate-limit <N> -timeout <S>

  -tags / -etags   the allowlist/denylist from policy.py -- -etags is
                    applied by nuclei after -tags, so the denylist wins
                    on any overlap; both are passed together rather
                    than relying on either alone.
  -ni               disables interactsh (out-of-band interaction
                    testing) entirely -- this feature never initiates
                    OOB callbacks, which is exactly the kind of
                    "confirms remote code execution" technique this
                    package's exclusion list rules out.
  -jsonl -silent    machine-parseable output only, no banner noise
  -duc              disable nuclei's own template auto-update check
                    (this process should never reach out to the
                    internet for anything but the target itself)
  -nc               no ANSI color codes in output
  -rate-limit       capped at policy.NUCLEI_MAX_RATE_LIMIT_PER_SEC
  -timeout          per-request timeout, not the whole scan's

Argument-array invocation only (subprocess.run with a list, never a
shell interpreter) -- covered by the same structural
test_no_adapter_uses_shell_execution check as every other adapter.

JSONL output is parsed by nuclei_importer.parse_nuclei_jsonl() -- the
exact same function an imported nuclei report file goes through, so a
live scan and an imported report are classified identically.
"""

import shutil
import subprocess
import time

from .. import policy, scope as scope_mod
from .base import AdapterResult, BaseAdapter
from .nuclei_importer import parse_nuclei_jsonl

VERSION = "1.0-nuclei-tag-restricted"


class NucleiScannerAdapter(BaseAdapter):
    name = "nuclei_scanner"
    version = VERSION
    category = "vulnerability_scan_passive"

    @classmethod
    def is_available(cls):
        return shutil.which("nuclei") is not None

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        expected_ips = scope_snapshot.get("resolved_ips") or []

        try:
            scope_mod.validate_target(scope_snapshot, target, recheck_dns=True, expected_ips=expected_ips)

            nuclei_path = shutil.which("nuclei")
            if not nuclei_path:
                return AdapterResult(exit_status="unavailable", tool_name=self.name,
                                      tool_version=self.version, error_message="nuclei binary not found",
                                      started_at=started, finished_at=time.time())

            rate_limit = min(
                int(params.get("rate_limit", policy.NUCLEI_DEFAULT_RATE_LIMIT_PER_SEC)),
                policy.NUCLEI_MAX_RATE_LIMIT_PER_SEC,
            )
            args = [
                nuclei_path, "-u", target,
                "-tags", ",".join(policy.NUCLEI_ALLOWED_TAGS),
                "-etags", ",".join(policy.NUCLEI_EXCLUDED_TAGS),
                "-jsonl", "-silent", "-ni", "-duc", "-nc",
                "-rate-limit", str(rate_limit),
                "-timeout", str(int(timeout_s)),
            ]

            proc = subprocess.run(args, capture_output=True, timeout=timeout_s + 10, check=False)
            # nuclei's own exit code is not a reliable "did it work"
            # signal (nonzero can just mean "no templates matched" on
            # some versions) -- treat "produced parseable output, or
            # produced nothing at all" as success, and only surface
            # stderr content as an error when there's no stdout to show
            # for it either.
            if proc.returncode != 0 and not proc.stdout and proc.stderr:
                return AdapterResult(
                    exit_status="error", tool_name=self.name, tool_version=self.version,
                    raw_stdout=proc.stdout, raw_stderr=proc.stderr,
                    error_message=f"nuclei exited {proc.returncode}: {proc.stderr.decode(errors='replace')[:500]}",
                    started_at=started, finished_at=time.time(),
                )

            findings, parse_errors = parse_nuclei_jsonl(proc.stdout, target)
            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout=proc.stdout, raw_stderr=proc.stderr,
                normalized_findings=findings,
                error_message=(f"{parse_errors} output line(s) failed to parse as JSON" if parse_errors else ""),
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except subprocess.TimeoutExpired:
            return AdapterResult(exit_status="timeout", tool_name=self.name, tool_version=self.version,
                                  error_message=f"nuclei did not complete within {timeout_s}s",
                                  started_at=started, finished_at=time.time())
        except (OSError, ValueError) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
