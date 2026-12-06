# -*- coding: utf-8 -*-
"""
orchestra_security/siem_export.py — CEF (Common Event Format) export
and optional Syslog delivery for SIEM integration (v13).

CEF is ArcSight's log format, widely accepted by Splunk (via the CEF
technology add-on), Elastic (via its CEF ingest pipeline), QRadar, and
most other SIEM/log-management products as a standard structured-event
input. One CEF line per finding:

    CEF:0|AIOrchestraSecurityLab|SecurityLab|<version>|<category>|<title>|<cef_severity>|<extension key=value pairs>

Two independent ways to get findings into a SIEM:
  1. `cef_lines()` / `cef_export()` -- a PULL model: returns the CEF
     text so a route can serve it as a downloadable/curlable text
     file, which most SIEM "file monitor" or "scripted input"
     collectors can point at directly.
  2. `send_syslog()` -- a PUSH model: sends each CEF line as one
     Syslog message (RFC 3164 framing, since that's what CEF was
     originally designed to ride inside, and remains the most broadly
     supported framing for a CEF receiver) over UDP or TCP to an
     operator-configured collector host:port.

Same posture as notifications.py's webhook: send_syslog() sends TO a
destination the OPERATOR configures (their own SIEM collector), not to
the target under assessment -- scope.py's validation doesn't apply
here, the same "operator-configured infrastructure, not
untrusted-target input" reasoning notifications.py's module docstring
already lays out for webhook URLs.

HONEST LIMITATION: UDP delivery is fire-and-forget by the nature of
UDP itself (no delivery acknowledgment exists to check) -- a message
sent over UDP that never arrives raises no error here, the same as
real Syslog-over-UDP behaves everywhere, not a limitation specific to
this implementation. TCP delivery DOES raise SiemExportError back to
the caller on a connection or send failure, since TCP's own semantics
make that detectable.
"""

import socket
import time

from . import storage

_SETTINGS_COLLECTION = "settings"
_SIEM_SETTINGS_KEY = "siem_export"

_CEF_SEVERITY = {
    "CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3, "INFO": 1, "PROVISIONAL": 5,
}

_PRODUCT_VERSION = "13.0"
_SYSLOG_TIMEOUT_S = 5


class SiemExportError(Exception):
    pass


def _cef_escape(value):
    """CEF's own escaping rules: backslash and pipe must be escaped in
    header fields; backslash and equals must be escaped in extension
    values. Applying the (stricter) extension-field escaping
    everywhere is always safe -- it just occasionally escapes a
    character in a header field that didn't strictly need it there."""
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("|", "\\|")


def _cef_line(finding, assessment_name=""):
    severity = _CEF_SEVERITY.get(finding.get("severity"), 5)
    name = _cef_escape(finding.get("title") or "(untitled finding)")
    category = _cef_escape(finding.get("category") or "uncategorized")
    ext_parts = [
        f"src={_cef_escape(finding.get('affected_asset') or '')}",
        f"request={_cef_escape(finding.get('endpoint') or '')}",
        f"cs1Label=FindingStatus cs1={_cef_escape(finding.get('status') or '')}",
        f"cs2Label=AssessmentName cs2={_cef_escape(assessment_name)}",
        f"cs3Label=FindingId cs3={_cef_escape(finding.get('id') or '')}",
        f"cs4Label=CVE cs4={_cef_escape(finding.get('cve_id') or '')}",
        f"rt={int((finding.get('created_at') or 0) * 1000)}",
        f"msg={_cef_escape(finding.get('deterministic_reasoning') or '')}",
    ]
    header = f"CEF:0|AIOrchestraSecurityLab|SecurityLab|{_PRODUCT_VERSION}|{category}|{name}|{severity}"
    return header + "|" + " ".join(ext_parts)


def cef_lines(user_id, assessment_id, assessment_name=""):
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    return [_cef_line(f, assessment_name=assessment_name) for f in items]


def cef_export(user_id, assessment_id, assessment_name=""):
    """One CEF line per finding, newline-joined -- ready to be served
    as a downloadable .log/.txt file or piped straight into a syslog
    collector's file-watch input."""
    return "\n".join(cef_lines(user_id, assessment_id, assessment_name=assessment_name))


# ── settings: SIEM collector destination (optional, off by default) ──

def get_siem_config(user_id):
    settings = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SIEM_SETTINGS_KEY, default={}) or {}
    return {
        "host": settings.get("host", ""),
        "port": int(settings.get("port") or 514),
        "protocol": settings.get("protocol", "udp"),
        "configured": bool(settings.get("host")),
    }


def set_siem_config(user_id, host=None, port=None, protocol=None):
    settings = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SIEM_SETTINGS_KEY, default={}) or {}
    if host is not None:
        settings["host"] = host.strip()
    if port is not None:
        settings["port"] = int(port)
    if protocol is not None:
        if protocol not in ("udp", "tcp"):
            raise ValueError("protocol must be 'udp' or 'tcp'")
        settings["protocol"] = protocol
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SIEM_SETTINGS_KEY, settings)
    return get_siem_config(user_id)


def _syslog_wrap(cef_line, facility=1, severity=5):
    """RFC 3164 framing: <PRI>TIMESTAMP HOSTNAME TAG: MESSAGE. PRI =
    facility*8 + severity (using Syslog's own 0-7 severity scale here,
    NOT the 0-10 CEF severity scale computed in _cef_line -- these are
    two different, unrelated severity scales that happen to both be
    called "severity" in their respective specs)."""
    pri = facility * 8 + severity
    timestamp = time.strftime("%b %d %H:%M:%S", time.localtime())
    return f"<{pri}>{timestamp} ai-orchestra-security-lab: {cef_line}"


def send_syslog(user_id, assessment_id, assessment_name=""):
    """Sends every finding in this assessment as one Syslog-framed CEF
    message to this user's configured SIEM collector. Raises
    SiemExportError if no collector is configured, or (TCP only) if
    the connection/send itself fails. Returns the number of messages
    sent (attempted, for UDP -- see module docstring)."""
    config = get_siem_config(user_id)
    if not config["configured"]:
        raise SiemExportError("no SIEM collector configured -- set host/port first")
    lines = cef_lines(user_id, assessment_id, assessment_name=assessment_name)
    if not lines:
        return 0
    sock_type = socket.SOCK_DGRAM if config["protocol"] == "udp" else socket.SOCK_STREAM
    sock = socket.socket(socket.AF_INET, sock_type)
    sock.settimeout(_SYSLOG_TIMEOUT_S)
    try:
        if config["protocol"] == "tcp":
            try:
                sock.connect((config["host"], config["port"]))
            except OSError as e:
                raise SiemExportError(f"could not connect to SIEM collector: {e}")
        for line in lines:
            payload = (_syslog_wrap(line) + "\n").encode("utf-8", errors="replace")
            try:
                if config["protocol"] == "udp":
                    sock.sendto(payload, (config["host"], config["port"]))
                else:
                    sock.sendall(payload)
            except OSError as e:
                raise SiemExportError(f"failed sending to SIEM collector: {e}")
    finally:
        sock.close()
    return len(lines)
