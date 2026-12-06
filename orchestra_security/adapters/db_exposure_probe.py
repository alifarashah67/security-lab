# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/db_exposure_probe.py — v31's live public
database exposure probe: the Redis/MongoDB half of "RDS/Cloud SQL/
Redis/MongoDB open to the internet" (see `public_db_exposure_scan.py`'s
module docstring for why AWS RDS and GCP Cloud SQL get a NATIVE
cloud-API check instead, and why Redis/MongoDB do not — neither AWS
ElastiCache nor a self-hosted/Atlas MongoDB instance exposes a
comparable "publicly accessible" flag through a credential-light cloud
API; the actual real-world exposure pattern for these two services has
historically been self-hosted/hastily-deployed instances reachable
directly by IP — e.g. the 2017 "MongoDB ransom note" mass-exposure
incidents and repeated "MEOW attack" unauthenticated-Redis wipes — not
a managed-service configuration flag).

**Classified as a `runner.NETWORK_ADAPTERS`-style tool, reusing the
EXISTING `port_discovery` category** (`port_scanner.py`'s own category)
rather than adding a new one to `policy.ALLOWED_TOOL_CATEGORIES` — this
probe is fundamentally the same "is a specific port on the assessment's
scope target open and responsive" question `port_scanner.py` already
asks, just with two fixed, well-known database ports and a
protocol-aware read after the TCP connect succeeds, rather than a
generic port list. Goes through the full approval + rate-limit +
`scope.validate_target()` chokepoint, same as `port_scanner.py` — this
DOES connect directly to the target (unlike `domain_expiry_check.py`'s
third-party RDAP lookup), so scope enforcement here is not optional.

**Redis: full confirmation, not just reachability.** RESP (REdis
Serialization Protocol) inline commands are plain ASCII text, so this
module speaks just enough of it to send `PING\\r\\n` and read the reply
with stdlib sockets alone — no client library needed. A `+PONG`
response means the server accepted an UNAUTHENTICATED command and
answered it: a genuine, confirmed finding (CRITICAL), not a candidate.
A `-NOAUTH Authentication required.` response (or any other `-ERR`/
`-WRONGPASS`) means auth IS required — a GOOD outcome, correctly
reported as no finding, not silently treated as reachable-and-therefore-
risky. `PING` is the read-only Redis command with zero side effects and
zero data exposure — this probe never issues `INFO`, `CONFIG`,
`KEYS`, or any command that would read actual stored data.

**MongoDB: reachability only, HONESTLY not confirmed further.**
Distinguishing an authentication-required MongoDB from a genuinely
open one requires speaking MongoDB's binary wire protocol (BSON-encoded
OP_MSG/OP_QUERY `hello`/`isMaster` handshake) — this stdlib-only
codebase has no hand-rolled BSON encoder (unlike AWS SigV4 or GCP's
JWT signing, implementing one from scratch for a single boolean signal
was judged not worth the added attack surface/complexity for this
version). This probe therefore reports MongoDB port reachability as a
lower-confidence MEDIUM "candidate requiring manual verification"
finding — explicitly modeled on `adapters/subdomain_takeover.py`'s
same "candidate, not confirmed" honesty pattern — rather than silently
skipping the check or falsely claiming a confirmed unauthenticated
finding it cannot actually verify.

**Read-only / non-destructive, by construction**: the only bytes this
module ever sends are a TCP SYN/handshake (via `socket.create_connection`)
and, for Redis only, the literal 6-byte string `PING\\r\\n`. No code path
here can write, delete, or read stored data on either service.
"""

import socket
import time

from .. import scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-stdlib"

_DEFAULT_REDIS_PORT = 6379
_DEFAULT_MONGODB_PORT = 27017
_REDIS_PING = b"PING\r\n"
_READ_BUFFER = 256


class DbExposureProbeAdapter(BaseAdapter):
    name = "db_exposure_probe"
    version = VERSION
    category = "port_discovery"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        host = target
        params = params or {}
        redis_port = int(params.get("redis_port", _DEFAULT_REDIS_PORT))
        mongodb_port = int(params.get("mongodb_port", _DEFAULT_MONGODB_PORT))
        check_redis = bool(params.get("check_redis", True))
        check_mongodb = bool(params.get("check_mongodb", True))
        connect_timeout = min(float(params.get("connect_timeout_s", 3.0)), timeout_s)
        expected_ips = scope_snapshot.get("resolved_ips") or []

        try:
            # Same as port_scanner.py: validate the host once, then check
            # each specific port against scope's allowed_ports (empty list
            # there means "no restriction", same convention).
            scope_mod.validate_target(scope_snapshot, host, recheck_dns=True, expected_ips=expected_ips)

            lines = []
            findings = []

            if check_redis:
                scope_mod.check_port_protocol(scope_snapshot, port=redis_port)
                redis_result = _probe_redis(host, redis_port, connect_timeout)
                lines.append(f"redis {host}:{redis_port} -> {redis_result['status']}")
                if redis_result["status"] == "unauthenticated_access_confirmed":
                    findings.append({
                        "title": f"Redis at {host}:{redis_port} accepts unauthenticated commands",
                        "category": "redis_unauthenticated_access",
                        "affected_asset": host, "endpoint": f"{host}:{redis_port}",
                        "severity_hint": "CRITICAL",
                        "deterministic_reasoning": (
                            f"A live PING sent to {host}:{redis_port} received a +PONG reply with no "
                            f"authentication -- this Redis instance accepts unauthenticated commands "
                            f"from the network and, per the assessment's confirmed scope, from outside "
                            f"the intended perimeter."
                        ),
                        "remediation_recommendation": (
                            "Enable Redis AUTH (requirepass / an ACL user with a password), bind Redis "
                            "to a private interface only, and restrict network access with a firewall "
                            "or security group -- never expose Redis directly to the internet."
                        ),
                    })

            if check_mongodb:
                scope_mod.check_port_protocol(scope_snapshot, port=mongodb_port)
                mongo_reachable = _tcp_reachable(host, mongodb_port, connect_timeout)
                lines.append(f"mongodb {host}:{mongodb_port} -> "
                              f"{'reachable' if mongo_reachable else 'closed/filtered'}")
                if mongo_reachable:
                    findings.append({
                        "title": f"MongoDB port reachable at {host}:{mongodb_port} (candidate, unconfirmed)",
                        "category": "mongodb_open_port_candidate",
                        "affected_asset": host, "endpoint": f"{host}:{mongodb_port}",
                        "severity_hint": "MEDIUM",
                        "deterministic_reasoning": (
                            f"TCP port {mongodb_port} (MongoDB's default port) is open and accepting "
                            f"connections at {host}. This tool does NOT implement MongoDB's binary wire "
                            f"protocol, so it cannot confirm whether authentication is actually required "
                            f"-- this is a CANDIDATE for manual verification (e.g. `mongosh --host "
                            f"{host} --port {mongodb_port}`), not a confirmed unauthenticated-access "
                            f"finding. See this adapter's module docstring for why."
                        ),
                        "remediation_recommendation": (
                            "Manually confirm whether this MongoDB instance requires authentication. If "
                            "not, enable access control (authorization: enabled), bind to a private "
                            "interface, and restrict network access -- never expose MongoDB directly to "
                            "the internet."
                        ),
                    })

            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout="\n".join(lines).encode("utf-8"),
                normalized_findings=findings,
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except (OSError, ValueError) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


def _tcp_reachable(host, port, connect_timeout):
    try:
        with socket.create_connection((host, port), timeout=connect_timeout):
            return True
    except OSError:
        return False


def _probe_redis(host, port, connect_timeout):
    """Connects, sends a single RESP inline PING, and classifies the
    reply. Never raises for a normal "closed"/"auth required" outcome --
    only a genuine unexpected OSError propagates to the caller (which
    reports exit_status="error", same as any other adapter-level
    failure), so a firewall drop and "this port isn't even open" are
    both reported as "closed", not treated as a probe error."""
    try:
        with socket.create_connection((host, port), timeout=connect_timeout) as sock:
            sock.settimeout(connect_timeout)
            sock.sendall(_REDIS_PING)
            reply = sock.recv(_READ_BUFFER)
    except OSError:
        return {"status": "closed_or_filtered"}

    if reply.startswith(b"+PONG"):
        return {"status": "unauthenticated_access_confirmed"}
    if reply.startswith(b"-NOAUTH") or reply.startswith(b"-ERR") or reply.startswith(b"-WRONGPASS"):
        return {"status": "authentication_required"}
    if not reply:
        return {"status": "closed_or_filtered"}
    return {"status": "unrecognized_response"}  # open, but didn't speak RESP the way Redis does
