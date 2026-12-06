# AI Orchestra Security Lab — Security Model (v24)

This document is the honest account of what this feature protects
against, what it deliberately does not do, and what its known
limitations are. It is written to be read critically, not to reassure.

## What this is

An authorized defensive-security assessment workspace for systems the
user owns or has explicit permission to test. It is not an autonomous
hacker, not a "zero-to-100 exploitation system," and does not perform
exploitation, credential attacks, persistence, privilege escalation,
malware behavior, evasion, denial of service, or any of the other
categories explicitly excluded from v1 (see `policy.FORBIDDEN_CATEGORIES`
and the exclusions list in the project spec).

## Evidence / classification / AI boundary

Every finding traces back to raw evidence captured by a real tool
adapter or an imported report (`evidence.py`). Deterministic code
(`http_inspector._classify_headers`, `tls_inspector._classify_cert`, the
`*_importer` adapters) turns that raw evidence into candidate findings
BEFORE anything is shown to an LLM. `analysis.py` is the only bridge to
the AI Orchestra router, and it only ever hands over a redacted summary
— never raw evidence bytes, never secrets. The LLM's output is written
back through `analysis.attach_ai_content()`, which can only set
`ai_explanation`/`ai_recommendation` text fields; it has no code path to
`findings.review_finding()`, so no AI output can change a finding's
status. This is enforced structurally, not by asking the model nicely.

## Why a finding can't become VERIFIED except through human review

`findings.review_finding()` is the only function that writes
`finding.status`. It raises `VerificationRequiresHuman` if
`actor != "human"` and `VerificationRequiresEvidence` if the finding has
zero evidence references, for any transition into `VERIFIED`. There is
no other write path to this field — not from `runner.py` (which creates
findings at `OBSERVED`/`SUSPECTED` only), not from `analysis.py`.

## Scope enforcement (the most safety-critical part)

`scope.validate_target()` is the single choke point every adapter and
`runner.execute_action()` calls before touching a target. It enforces,
in order: exclusion list, host-allowlist match (exact or single-level
subdomain, never wildcard expansion — see `check_host_allowed`'s
anchored-suffix check, tested against lookalike-domain attacks in
`tests/test_scope.py`), assessment time window, port/protocol allowlist,
path allowlist, fresh DNS resolution, private/reserved-IP blocking
(opt-in only via `allow_private_ips`), and always-on cloud-metadata-IP
blocking regardless of any other setting. Redirects are followed
manually by `http_inspector`, one hop at a time, with every hop
re-validated through `scope.validate_redirect_hop()` — automatic
redirect-following is exactly how naive tooling gets SSRF'd into
internal targets, so this adapter never does it.

DNS rebinding: the assessment's `scope_snapshot.resolved_ips` is
captured once at scope-confirmation time. Every subsequent action
re-resolves the hostname and compares; a mismatch raises `ScopeViolation`
rather than silently proceeding against a new IP. See
`tests/test_scope.py::test_dns_rebinding_detected`.

`runner.py` re-validates scope a second time (defense in depth) even
though every adapter already validates internally, so a future adapter
that forgets this check still can't reach an out-of-scope target.

## CSRF protection (v2)

v1 covered network-touching actions with the parameter-bound approval
hash below, but left routes like `confirm-scope`/`transition`/`review`/
`create-assessment` relying only on session auth — matching the rest of
AI Orchestra's baseline, but not adding anything extra. v2 closes that
gap for this feature specifically: `csrf.py` implements a classic
synchronizer-token pattern scoped to this blueprint only (doesn't touch
the host app or any other feature). `/security/api/defaults` issues a
random token into the user's Flask session the first time it's called;
every mutating route is wrapped in `@csrf.require_csrf`, which compares
the `X-CSRF-Token` request header (or a `csrf_token` form/JSON field,
for the multipart evidence-import route) against the session-stored
value using `hmac.compare_digest`. A forged cross-site request carries
the victim's session cookie automatically but can't read the victim's
session-stored token to put in a header, so it's rejected with 403. See
`tests/test_csrf.py`, including a test that a token from a DIFFERENT
session is rejected even if an attacker somehow obtained it, not just
that a missing/garbage token is rejected.

## Rate limiting (v2)

v1 used a sliding-window list of recent request timestamps. v2 replaces
this with a real token bucket (`ratelimit.py`): capacity equals the
scope's `max_request_rate_per_min`, refilled continuously (tokens/second
= capacity/60) rather than reset in discrete per-minute chunks, so a
burst right at a minute boundary can't double the effective rate the
way naive sliding-window/fixed-window implementations sometimes allow.
One bucket per `(user, assessment)`, persisted atomically via
`storage.py`. A rejected request does not itself consume tokens (see
`tests/test_ratelimit.py::test_rejected_consume_does_not_cost_tokens`).
Still file-based and single-process — see Known Limitations below for
what this does and doesn't guarantee under concurrency.

## Approvals as the CSRF substitute for network actions

The host application (AI Orchestra) has **no global CSRF framework** —
confirmed by inspecting `app.py` directly before writing this feature
(`grep -n 'csrf' app.py` returns nothing). For actions that touch the
network, this matters more than usual, since an approval is authorizing
a real outbound request.

The mitigation is `approvals.py`'s parameter-bound approval: every
approval stores a SHA-256 hash of the exact `(tool_name, target, params)`
tuple it authorizes. `runner.execute_action()` calls
`approvals.consume_approval()` immediately before running an adapter,
which recomputes that hash from the actual parameters about to be used
and rejects (invalidating the approval) on any mismatch — including a
client trying to reuse an approved-and-then-modified request. Approvals
are single-use (`CONSUMED` after one successful run,
`tests/test_approvals.py::test_approval_single_use`). This is a stronger
guarantee than typical CSRF-token matching for the specific actions it
covers, but it is not a general CSRF solution for the rest of the
feature's routes — see Known Limitations.

## Audit log

`audit.py` writes one JSON-Lines file per user, append-only, with each
event's `current_hash` covering its own content plus the previous
event's hash (`audit.verify_chain()` recomputes and checks this).
Redaction (`audit.redact()`) strips anything with a secret-shaped key
(password, token, api_key, authorization, cookie, session, etc.) before
it's ever written to the log or handed to the LLM snapshot — one
redaction implementation shared by both paths so they can't drift apart.

## Storage and per-user isolation

Through v2, `storage.py` mirrored `orchestra_market/autotrade.py`'s
atomic JSON-file pattern (`tempfile` + `os.replace`), one file per
record. **v3 replaces the backend with SQLite** — one `records` table
per user, one `.db` file per user, under the exact same per-user
directory (`storage.user_dir()`), keyed off the same `session["user"]`
convention `market.py`/`swarm.py` already use. The public `Collection`
interface (`save`/`load`/`exists`/`list_ids`/`list_all`/`delete`) is
unchanged, so every consumer of it needed zero code changes — this was
verified by running the full v1/v2 test suite unmodified against the
new backend before writing a single SQLite-specific test. Writes are
serialized through a module-level lock on top of SQLite's own WAL
journal mode + busy timeout, matching v1/v2's approach of guarding the
mutating half of every operation and leaving reads unlocked.

The audit log (`audit_log.jsonl`) and raw evidence blob files
(`evidence_blobs/`) are explicitly **not** part of this conversion and
remain plain files: the audit log's tamper-evident hash chain is a
property of being a flat append-only file, not something a mutable
database table should replace, and evidence blobs are already addressed
by content hash rather than by the `Collection` abstraction.

Existing v1/v2 JSON data is not migrated automatically on upgrade — see
`migrate_to_sqlite.py` and DEPLOYMENT.md for the one-time, idempotent,
copy-never-delete migration step.

## nmap adapter (v3, optional)

`adapters/nmap_scanner.py` is detected, never assumed: `is_available()`
checks `shutil.which("nmap")` at call time, so a container that gets
nmap installed later picks it up on the next request with no code
change or redeploy. Confirmed NOT installed on the current production
server as of this release, so `port_scanner.py`'s pure-Python
connect-scan remains the adapter actually used there today.

When available, invocation is deliberately conservative and fixed —
`nmap -Pn -sT --host-timeout <Ns> -p <ports> -oX - <target>` — with no
`-sV` (version detection), `-O` (OS fingerprinting), `-A` (aggressive),
or `--script` (NSE; script categories reach far outside "safe
reconnaissance"), and never a privileged scan type (`-sT`, not `-sS`).
Invocation is always an argument array through `subprocess.run()`, never
a shell string — enforced structurally by the same grep-based test
(`test_no_adapter_uses_shell_execution`) that already covered the other
adapters. `-oX` XML output is parsed through the shared, XXE-safe
`xml_safety.py` module (the same parser `burp_importer.py` uses).

Every port this adapter is asked to scan is checked against the scope's
`allowed_ports` through `scope.check_port_protocol()` *before* nmap
runs — identical to `port_scanner.py`'s existing design. One
consequence worth being explicit about: this means the adapter's
"flag an open port outside the expected allowlist" finding logic can
only ever see ports that were already in the allowlist to begin with
(a port outside it is blocked before scanning, not scanned-then-
flagged). This was true of `port_scanner.py` since v1 and is preserved
here rather than silently changed — see
`tests/test_nmap_scanner.py::test_scanning_a_port_outside_allowed_ports_is_blocked_not_scanned`,
which documents the actual (and arguably safer) behavior rather than
asserting the originally-assumed one.

## AI Orchestra router integration (v3)

`analysis.py`'s `build_snapshot()` existed since v1 as the sanitized
LLM-facing data boundary, but nothing ever actually called an LLM with
it — v3 closes that gap. `mount_security_lab(app, router=...)` now
does something: the passed-in `agent_core.LLMRouter` instance (the same
one `market.py`/`swarm.py` already share) is used for two new routes,
each calling `router.complete(messages, task=...)` and reading
`resp.text` — matching `orchestra_market/analysis.py`'s
`get_ai_narrative()`, the one confirmed-real usage pattern for this
router in the codebase, rather than inventing a new calling convention.

- `POST /security/api/assessments/<id>/ai/narrative` — a short
  whole-assessment narrative, persisted as additive
  `ai_narrative`/`ai_narrative_generated_at` fields via
  `analysis.attach_ai_narrative()`.
- `POST /security/api/findings/<id>/ai/explain` — a per-finding
  explanation + remediation recommendation, persisted via the
  pre-existing `analysis.attach_ai_content()` (unchanged since v1:
  additive text fields only, no code path to `findings.review_finding()`).

Every structural guarantee from the original "Evidence / classification
/ AI boundary" section above is unchanged and still enforced the same
way: the router only ever receives `build_snapshot()`'s redacted output
(never raw evidence, never secrets), and its output can only ever land
in `ai_explanation`/`ai_recommendation`/`ai_narrative` text fields —
there is still no code path from an LLM response to a finding's status
or an assessment's state. `tests/test_ai_router_integration.py`
includes a test that feeds a hostile/confused fake model response
(`"I have VERIFIED this finding myself."`) through the real attach path
and confirms the finding's status is untouched regardless of what the
text claims.

Both routes require this feature's own CSRF token (same as every other
mutating route since v2) and draw from a NEW, separately-tracked rate
limit — `ratelimit.AI_BUCKET_COLLECTION`, default 6/minute — kept
independent from the network-action rate limit (`ratelimit.
DEFAULT_BUCKET_COLLECTION`) since AI calls cost real LLM API usage but
never touch the target network, and network scans never touch the LLM.
If no router was passed to `mount_security_lab()` (the default), both
routes return HTTP 503 with a clear message rather than crashing or
silently no-opping — matching `orchestra_market/analysis.py`'s own
"no router configured" convention.

## nuclei adapter (v4, optional)

`adapters/nuclei_scanner.py` follows the exact same detected-never-
assumed pattern as `nmap_scanner.py` (v3): `is_available()` checks
`shutil.which("nuclei")` at call time, so it activates the moment the
binary appears with no redeploy needed. Confirmed NOT installed on the
current production server as of this release, so `nuclei_importer.py`
(import-only, unchanged since v1) remains the only way to get nuclei
findings into an assessment there today.

This is deliberately not a general "run nuclei with whatever templates"
integration — every live run is hard-restricted to a fixed allowlist of
passive/informational template tags (`policy.NUCLEI_ALLOWED_TAGS`) AND
an explicit denylist (`policy.NUCLEI_EXCLUDED_TAGS`, covering rce/sqli/
exploit/bruteforce/injection/lfi/rfi/ssrf/xxe/auth-bypass/takeover/xss/
etc.), passed together as nuclei's own `-tags`/`-etags` flags so the
denylist wins on any overlap even if an unrecognized future tag happens
to fall inside the allowlist string. Out-of-band interaction is fully
disabled (`-ni`) — this feature never initiates the kind of external
callback nuclei's interactsh integration uses to confirm blind
RCE/SSRF, since that's exactly the "confirms exploitation" territory
`policy.FORBIDDEN_CATEGORIES` rules out. Invocation is always an
argument array through `subprocess.run()`, never a shell string,
covered by the same structural `test_no_adapter_uses_shell_execution`
check as every other adapter. A nonzero exit code with no stderr
content is treated as "no templates matched" (a normal outcome, not an
error) rather than surfaced as a failure — nuclei's own exit-code
semantics aren't a reliable success/failure signal by themselves.

`nuclei_scanner.py` and `nuclei_importer.py` share one JSONL-parsing
implementation (`nuclei_importer.parse_nuclei_jsonl()`) so a live scan's
output and an imported report file are classified identically —
verified by `tests/test_nuclei_scanner.py::test_nuclei_importer_and_scanner_share_one_parser_implementation`,
which asserts both modules reference the exact same function object,
not two copies that could drift apart.

## PDF report export (v4)

`reporting.technical_report_pdf()` + `pdf_writer.py` add a fourth report
format (`GET .../report?type=pdf`) alongside the existing JSON/CSV
types. `pdf_writer.py` is a small, hand-rolled, dependency-free PDF
generator — no reportlab/fpdf2/weasyprint — consistent with this
package's "no new packages installed on the production server" delivery
model and its general stdlib-first adapter philosophy. It produces a
spec-valid minimal PDF (verified in tests by round-tripping the output
through `pypdf`, a test-only dependency not required by the running
app) using one of PDF's 14 built-in standard fonts (Helvetica), so no
font file needs to be embedded or shipped either.

The honest limitation this carries: Helvetica-without-embedding only
covers Latin-1 (WinAnsi) characters. Any non-Latin-1 text in an
assessment name, finding title, or finding text — Persian, CJK, emoji,
etc. — is replaced character-by-character with `?` in the PDF export
specifically (never crashes, never silently corrupts other content).
The JSON and CSV report types are unaffected by this and remain the
correct choice whenever the content needs full Unicode fidelity. This
tradeoff was chosen deliberately over adding a font-embedding dependency
just for this one report format; if full Unicode PDF support becomes a
real requirement later, that's a reasonable case for revisiting the
no-new-dependencies constraint specifically for this module.

## Findings search/filter (v4)

Client-side only, by design: the Findings tab already fetches the
assessment's complete finding list in one request
(`GET .../findings`), and filtering that in the browser needs no round
trip and adds no new attack surface (no new query parameters reaching
the server, no new route). The filter bar (free-text search over
title/asset/endpoint, plus severity/status/category dropdowns) narrows
what's already been fetched and authorized for this user to see; it
cannot reveal anything the existing `GET .../findings` response
wouldn't already have returned.

## Audit log integrity check, surfaced (v4)

`audit.verify_chain()` has existed since v1, but before v4 it only ever
ran passively as a side effect of loading the Audit tab, with its
result shown as a single small line of text. v4 adds
`GET /security/api/audit/verify` — the same verification, exposed as
its own explicit, on-demand, user-scoped endpoint (the chain covers a
user's WHOLE audit log across all their assessments, not one assessment
at a time) — plus a colored pass/fail badge and a "Re-verify now" button
in the dashboard, so a broken chain is something a user is actually
likely to notice rather than something buried in text they'd have to
already be looking for. The underlying guarantee is unchanged: this
detects in-place tampering or reordering of the append-only JSONL file
via hash-chain recomputation, and inherits the same "per-file, not
cross-verified against an external ledger" caveat documented below.

## ZAP adapter (v5, optional)

`adapters/zap_scanner.py` is architecturally different from
`nmap_scanner.py`/`nuclei_scanner.py`: ZAP runs as a long-running local
REST API daemon, not a CLI binary invoked per-run, so "detected, never
assumed" means probing that API (`GET /JSON/core/view/version/`) at
call time rather than `shutil.which()`. Host/port/API key come from
environment variables (`ZAP_API_HOST`, `ZAP_API_PORT`, `ZAP_API_KEY`),
never hardcoded, and default to no API key (the common local-dev ZAP
setup with `api.disablekey=true`).

Passive scanning only, and this is structural, not just documented:
this file must never reference ZAP's active-scan REST API namespace
anywhere in its source — enforced by
`tests/test_zap_scanner.py::test_source_never_calls_active_scan_endpoints`,
the same defense-in-depth pattern as the no-shell-execution check for
CLI adapters. The workflow is to ask ZAP to fetch the target through
its own proxy (`/JSON/core/action/accessUrl/`), which triggers ZAP's
passive scan rules against the traffic it observes — no attack payload
is ever sent, only what's already excluded by
`policy.FORBIDDEN_CATEGORIES` would be (fuzzing, injection attempts,
etc., which live exclusively behind ZAP's active-scan endpoint group).
The adapter then polls the passive-scan queue until it drains (bounded
by `policy.ZAP_PASSIVE_SCAN_MAX_WAIT_S`) before reading back alerts, so
results reflect a finished analysis, not a still-in-progress one.

## Full CVSS calculator (v5)

`findings.set_cvss_score()` + `POST /security/api/findings/<id>/cvss`
let a human supply all 8 CVSS v3.1 base metrics through a dashboard
form, computing a real severity via the same `risk.compute_severity()`
that's existed unchanged since v1 (still a simplified base-score
approximation, not a certified calculator — see Known Limitations). A
partial submission is accepted and simply stays `PROVISIONAL` with the
missing fields listed, the same honesty convention finding-creation
time already used. This function is structurally separate from
`findings.review_finding()`: it never touches `finding['status']` or
`finding['confidence']`, only `severity`/`severity_is_provisional`/
`severity_missing_fields`/`cvss_vector`/`cvss_score` — status and
confidence remain exclusively under `review_finding()`'s control,
unchanged since v1. Every re-score is appended to a `severity_history`
list rather than silently overwriting the prior value with no trace.

## Two-person approval for high-risk actions (v5)

For an approval created with `risk_level="high"`,
`approvals.decide_approval()` now requires two APPROVE decisions from
two DIFFERENT `decided_by` identities before the approval reaches
`APPROVED` — and `consume_approval()` (called by `runner.py`
immediately before running an adapter) still only accepts `APPROVED`,
unchanged since v1, so an approval sitting at the new intermediate
`AWAITING_SECOND_APPROVAL` status is structurally inert: there is no
code path from it to an actual tool execution. The same identity
attempting to supply both of the two required approvals is rejected
with a `ValueError` naming the conflict, rather than silently
succeeding — a four-eyes control that can be satisfied by one person
clicking twice isn't actually a four-eyes control. A single REJECT
decision from anyone, at any point in the process, immediately and
fully rejects the approval regardless of how many approvals were still
outstanding (one veto is enough; symmetric approval is not required for
a "no").

**Honest limitation, stated plainly**: this feature has no multi-user
account system — every assessment, finding, and approval is scoped to
one authenticated session's `user_id`, per the per-account data
isolation model documented in "Storage and per-user isolation" above.
`decided_by` (and the dashboard's optional "your name" field feeding
it) is a self-attested string, not a second cryptographically
authenticated identity. This control can be satisfied by one person who
knows the process typing two different names into the same session, in
exactly the way a physical two-signature paper form can be satisfied by
one person signing both lines if nobody is actually checking. What it
does provide: a mandatory second explicit decision recorded with its
own timestamp and name in the approval's `decisions` history and the
audit log, which is real friction against an accidental or rushed
approval and creates a genuine, checkable paper trail — but it is not,
and should not be represented as, a guarantee that two different human
beings were involved. Real two-person integrity for this control would
require this application to have actual multi-user accounts with
independent authentication, which is a materially larger change than
this feature's isolated, non-refactoring delivery model covers.

## CRITICAL-finding webhook notification (v5)

`notifications.py` is fully opt-in: with no webhook URL configured (a
per-user setting, falling back to the `SECURITY_LAB_WEBHOOK_URL`
environment variable), `notify_critical_finding()` returns immediately
and makes zero outbound requests. This is triggered from two places in
`findings.py` — `create_finding()` when a finding is created already at
CRITICAL severity, and `set_cvss_score()` only on the TRANSITION into
CRITICAL (never re-firing on a later re-save while already CRITICAL, to
avoid duplicate alerts from routine re-scoring).

Unlike every network adapter in this package, a webhook URL is
operator-configured infrastructure the user points at their own
receiving endpoint (typically their own Slack workspace), not an
untrusted scan target — so `scope.py`'s target-validation machinery
intentionally does not apply here; the safety model for this feature is
"never block, never leak secrets, never retry-storm" rather than
SSRF/scope containment. The actual HTTP POST always runs in a
fire-and-forget daemon thread so a slow or unreachable receiving
endpoint can never add latency to the request that triggered it, and
every failure mode (timeout, DNS failure, connection refused, TLS
error, non-2xx response, malformed URL) is caught and counted in an
in-memory-only stats counter — never raised back to the caller, never
retried. The notification payload is passed through the same
`audit.redact()` boundary the audit log and the LLM snapshot both use,
even though finding metadata (title, category, asset, endpoint) isn't
inherently secret-shaped — applied uniformly rather than assumed safe
for this one case. The stored webhook URL itself is treated as a
credential: `GET /security/api/settings/webhook` reports only whether
one is configured, never the URL's value, matching a password-field
convention (Slack incoming-webhook URLs are effectively bearer tokens —
anyone with the URL can post to that channel).

## v6 additions

- **Trend/comparison dashboard** (`reporting.trend_data()` /
  `reporting.compare_assessments()`) is read-only reporting over data
  that already exists per-assessment — it introduces no new write path,
  no new adapter, and no new scope/approval surface. `compare_assessments()`
  matches findings across two assessments by `(category, affected_asset,
  endpoint)`, which is a heuristic, not a guaranteed identity: a
  reworded finding with the same category/asset/endpoint reads as
  "unchanged," and a genuinely different issue that happens to share
  that triple reads as "the same finding" too. There is no persistent
  finding-identity concept across assessments to do better than this
  without inventing one, which this feature deliberately doesn't do.
- **Recurring assessment scheduling** (`schedules.py`) creates a new
  DRAFT assessment on a cadence by cloning a stored scope snapshot —
  nothing about the new assessment is auto-confirmed, auto-approved, or
  auto-run. Every existing safety gate (scope confirmation, the
  approval-gated active-testing state machine, human-only finding
  verification) applies to a scheduled assessment exactly as it would
  to one a human created by hand. **This app has no background worker
  process** — a schedule's `next_run_at` is only ever checked when
  something calls `POST /security/api/schedules/run-due`, so actual
  periodic execution depends entirely on an external caller (cron, or a
  Cowork scheduled task) hitting that endpoint on its own cadence. See
  "Wiring up recurring schedules" in DEPLOYMENT.md. `run_due()` creates
  at most one catch-up assessment per schedule per call even if a
  schedule has been overdue for multiple periods, to avoid a silent
  backlog explosion if the external caller stops running for a while.
- **SARIF export** (`reporting.technical_report_sarif()`) produces a
  spec-shaped SARIF 2.1.0 document (schema URL, version, one `runs[]`
  entry, a `tool.driver` with `rules[]`, `results[]` referencing
  declared `ruleId`s) for CI/CD pipeline consumption. This is an
  infrastructure/network security assessment tool, not a static-analysis
  (SAST) tool, so `results[].locations[].physicalLocation.artifactLocation.uri`
  holds a finding's endpoint/asset string rather than a real
  source-file path within a git repository — SARIF consumers built
  strictly around source-code line-level diffs (some GitHub code
  scanning UI features, for instance) may not render every field the
  way they would for a SAST tool's output, even though the document
  itself validates against the schema.
- **Global search** (`search.py`) is a literal, case-insensitive
  substring match over assessment names and a fixed set of finding
  fields (title/category/affected_asset/endpoint) — no query language,
  no regex, no full-text index. It calls the same per-user
  `storage.Collection` reads every other view already uses, so it
  cannot surface anything a per-assessment view wouldn't already show
  to that user; it's a convenience for finding it faster across many
  assessments, not a new data-access surface. An empty or
  whitespace-only query returns no results rather than "everything," so
  an accidental empty-search submit doesn't dump the user's whole
  workspace into the results pane.

## v7 additions

- **OWASP Top 10 / CIS Controls compliance mapping**
  (`orchestra_security/compliance.py`) is a best-effort mapping over
  this codebase's OWN finding categories — exact rules for the fixed
  categories this package's own adapters produce, keyword rules for
  categories that embed a recognizable term, and a coarse fallback for
  the dynamic categories the import-only/live scanner adapters
  generate (`zap_<pluginId>`, `nuclei_<template-id>`, `burp_<type>`),
  which cannot be classified more precisely without external
  template/plugin metadata this codebase doesn't have. Every mapped
  finding records WHICH kind of match produced it (exact/keyword/
  coarse fallback), and the report's `coverage` field states plainly
  how many findings could not be classified at all. This is not a
  certified compliance scan — see "Known limitations" below.
- **Role-based access** (`orchestra_security/permissions.py`) adds
  three roles — viewer/reviewer/admin — that scope what a given API
  TOKEN can do (see below), not a real multi-user permission system: a
  request authenticated by the actual logged-in session is always
  "admin," since that's the genuine account owner and nothing is being
  restricted for them. 19 mutating routes are now gated by
  `@require_role(...)`, layered under `@csrf.require_csrf` so CSRF is
  checked first. See "Known limitations" for the full honest framing.
- **API key / token-based access** (`orchestra_security/api_tokens.py`)
  lets a logged-in user mint a long-lived bearer token (shown once,
  only a salted SHA-256 hash is ever stored) to hand to an external
  script. `current_user_id()` and `csrf.require_csrf` both recognize an
  `Authorization: Bearer <token>` header — a valid token both resolves
  identity AND is exempt from the CSRF check (a bearer header is never
  attached automatically by a browser the way a cookie is, so it isn't
  CSRF-able by construction). **Critical honest limitation, verified
  empirically during v7 development**: whether a request with ONLY a
  bearer token (no host session cookie) ever reaches this blueprint's
  code at all depends on the HOST application's own login gate
  (`guard()` in app.py), which this package does not modify. An
  unauthenticated `curl` to `/security/api/defaults` is redirected to
  `/login` before reaching this blueprint's code on the current
  production deployment — so, as deployed today, a token alone does
  NOT grant truly cookie-free automation; the real, honest benefit is
  skipping the separate CSRF-token round trip once a session already
  exists. See api_tokens.py's module docstring for the complete
  explanation.
- **Slack/Teams notification extensions**
  (`orchestra_security/notifications.py`) add two more OPT-IN
  notification types on top of v5's CRITICAL-finding webhook: a
  notification on every assessment state transition
  (`notify_on_state_change`), and a weekly digest
  (`notify_weekly_digest`). Both default to OFF — enabling the webhook
  URL alone still only sends CRITICAL-finding alerts, unchanged from
  v5. The weekly digest has the exact same "no background worker"
  honesty caveat as v6's recurring schedules: nothing wakes up on a
  timer to send it. `send_weekly_digest_if_due()` only sends when
  something calls `POST /security/api/notifications/digest/send-if-due`
  (the dashboard's button, or an external cron/Cowork scheduled task)
  AND at least 7 days have passed since the last digest actually sent
  — safe to call as often as you like otherwise.

## v8 additions

- **Composite workspace risk score** (`orchestra_security/risk_score.py`)
  is a heuristic 0-100 number across ALL of a user's assessments,
  weighted by finding severity and how resolved each finding is
  (VERIFIED counts full weight, OBSERVED/SUSPECTED reduced, REMEDIATED/
  RETESTED small residual weight, FALSE_POSITIVE zero). A user with no
  findings anywhere scores 100 — this reflects "no known issues found
  yet," not "verified secure infrastructure." At most one history
  snapshot is recorded per UTC calendar day (`GET /security/api/risk-score`).
  Not a certified risk rating — see "Known limitations."
- **Ticket tracker integration** (`orchestra_security/ticketing.py`)
  lets a user configure GitHub Issues or Jira as an operator-configured
  destination (their own repo/project, their own credentials — never
  echoed back after saving, same convention as the v5 webhook URL) and
  create a ticket for one specific finding via
  `POST /security/api/findings/<id>/ticket`. Unlike the webhook
  notifications, this is SYNCHRONOUS — the human clicking the button
  waits for and sees the real ticket URL or a clear error, matching
  the fact that this is a deliberate, one-off action, not a background
  alert. `findings.attach_ticket()` is the sole function permitted to
  write a finding's `ticket_provider`/`ticket_id`/`ticket_url` fields,
  same "one owner per field group" discipline as `review_finding()`
  (status) and `set_cvss_score()` (severity).
- **Combined CSV/Excel export** (`reporting.combined_findings_csv()` /
  `combined_findings_xlsx()`, exposed as
  `GET /security/api/export/findings.csv` and `.../findings.xlsx`) is
  one file across EVERY assessment a user owns, not per-assessment.
  The `.xlsx` is generated by a new dependency-free hand-rolled writer
  (`orchestra_security/xlsx_writer.py`), same rationale as v4's
  `pdf_writer.py`: a minimal valid OOXML zip rather than adding
  openpyxl as a runtime dependency. Verified against real `openpyxl`
  as a TEST-ONLY dependency (not required by the running app), same
  convention as `pypdf` validating `pdf_writer.py`'s output.
- **Per-token IP allowlist + a separate, stricter API-token rate
  limit** extend v7's API tokens: `api_tokens.create_token()` now
  accepts an optional `ip_allowlist` (IPv4/IPv6 addresses or CIDR
  ranges); a token with a non-empty allowlist only authenticates for
  requests from a matching source IP, failing CLOSED (denied) if the
  caller's IP can't even be determined. Independently, EVERY
  token-authenticated request (regardless of allowlist) is charged
  against that token's OWN rate-limit bucket
  (`ratelimit.API_TOKEN_BUCKET_COLLECTION`, default 20 req/min,
  `policy.API_TOKEN_DEFAULT_RATE_LIMIT_PER_MIN`) — separate from the
  owning account's session-based network-action and AI budgets, and
  separate per token, so one token being throttled never affects
  another token or the human's own session. Enforced via a new
  `@bp.before_request` admission hook in `security_lab.py` that runs
  for every request carrying a bearer token, before any route logic.

## v9 additions

- **Automatic retest scheduling** (`orchestra_security/retest.py`)
  gives every finding marked REMEDIATED (via
  `findings.review_finding()`) a retest-queue entry, due 14 days out by
  default, automatically cleared the instant an actual retest is
  recorded via `findings.record_retest()`. "Automatic" means the
  scheduling and clearing, not the retest judgment itself — the actual
  outcome (fixed vs. still present) still requires a human actor
  through the exact same `record_retest()` function as before v9, with
  the same evidence/human-only rules. Same no-background-worker
  honesty as v6's schedules and v7's weekly digest: an opt-in reminder
  only goes out when something calls
  `POST /security/api/retests/run-due` — an external cron/scheduled
  task, or the dashboard's "Check due retests now" button.
- **Per-assessment team sharing** (`orchestra_security/shares.py`)
  lets an owner grant another `user_id` a "viewer" (read-only) or
  "reviewer" (+ review/retest) grant scoped to exactly ONE assessment.
  This does NOT create a real multi-tenant account system — see
  `permissions.py`'s and `shares.py`'s module docstrings. A shared
  reviewer's writes physically land in the owner's own storage (same
  as v5's/v7's single-owner-per-`user_id` model everywhere else in this
  codebase), but `findings.review_finding()`/`record_retest()` are
  called with `actor_user_id=<the shared user's own id>`, so the
  finding's `status_history` and the audit log always honestly
  attribute the action to whoever actually performed it, never
  silently to the owner. A grant can never reach "admin," and a
  reviewer grant on assessment A is checked to confirm a target
  finding actually belongs to assessment A before any write, so a
  narrower grant can't be used to reach a different assessment's data
  by guessing a finding id (see `_get_shared_finding_or_404()` in
  `security_lab.py`).
- **HMAC-SHA256 webhook signing** (`notifications.py`) is an optional
  per-user signing secret that, once generated, signs EVERY outbound
  webhook payload this module sends — not just new ones. Off by
  default; generating a secret is the only way to turn it on, and
  revoking it returns to the exact pre-v9 unsigned behavior. The
  secret itself is shown exactly once at generation time and stored in
  plaintext in this user's own settings record — same posture (and
  same honest caveat) as the webhook URL and v8's ticket-tracker
  credentials. There is no receiver-side replay protection built into
  this module (it only sends, it doesn't run a receiver) — the
  informational timestamp header exists so a receiver CAN implement
  its own replay window if it chooses to.
- **Custom-branded PDF reports** extend `pdf_writer.py` with an
  optional accent color (drawn via the PDF content stream's plain `rg`
  fill-color operator — no new PDF object types, no images, no new
  dependency) and an org-name line. A user with no saved theme gets
  the exact byte-for-byte unbranded PDF v4–v8 always produced —
  branding is purely additive.

## v10 additions

- **Full audit bundle export** (`reporting.audit_bundle_zip()`) packages
  one assessment's technical PDF report, compliance mapping, SARIF
  document, and a filtered audit-log export into one `.zip`. The
  bundled `audit_log.jsonl` is explicitly labeled in `manifest.json`
  as a filtered VIEW of this user's single hash-chained log, not an
  independently chain-verifiable artifact in isolation — see "Known
  limitations" for why.
- **Time-limited public report links** (`orchestra_security/public_links.py`)
  are a genuinely implemented, fully-tested feature with one load-bearing
  caveat: see the dedicated limitation bullet below and
  `public_links.py`'s module docstring. The token lifecycle itself
  (creation, hashing, expiry, revocation) follows the exact same
  never-store-the-raw-value-past-creation discipline as v7's API
  tokens and v9's webhook signing secret.
- **Custom finding tags** (`findings.set_tags()`) are the sole owner of
  a finding's new `tags` field, following the same "one function owns
  one field group" discipline as `review_finding()` (status),
  `set_cvss_score()` (severity), `attach_ticket()` (ticket fields), and
  now this. Tags are free text with no controlled vocabulary or
  taxonomy — filtering by tag (`?tag=`) is an exact, case-sensitive
  string match, not a fuzzy or hierarchical lookup.
- **Data retention + purge** (`orchestra_security/retention.py`) only
  ever considers CLOSED assessments past a user-configured retention
  window — an active assessment is never a candidate regardless of
  age. `purge_due()` defaults to a safe, read-only dry run; actual
  deletion requires an explicit `confirm=True`/`{"confirm": true}` at
  every layer (the function signature, the route, AND a browser
  `confirm()` dialog in the dashboard). Purging is genuinely
  irreversible and does not ask for a second person's approval the way
  v5's four-eyes system does for network actions — see "Known
  limitations."

## v11 additions

- **Asset/CMDB inventory** (`reporting.asset_inventory()`) is read-only
  reporting over data this codebase already has, exactly like v6's
  trend dashboard — it introduces no new write path, no new data-access
  surface, and no new asset registry or external CMDB integration.
  Grouping is purely by the free-text `affected_asset` string already
  recorded on each finding, so two spellings of the same host
  ("10.0.0.1" vs "10.0.0.1:80" as an asset name, or a hostname vs its
  IP) are two different rows, not automatically reconciled — see "Known
  limitations."
- **SMTP email notification channel** (`notifications.py`) is an
  ADDITIONAL delivery channel alongside v5's webhook, not a
  replacement — the four existing opt-in triggers (CRITICAL finding,
  state change, weekly digest, retest due) are unchanged in WHEN they
  fire; v11 only adds a second WHERE. Fires over stdlib
  `smtplib`/`email.mime.text` (no new dependency), fire-and-forget in a
  daemon thread with the exact same never-raises-into-the-caller,
  never-retries posture as `_post_webhook()`, using a separate
  sent/failed stats counter so email delivery failures are never
  conflated with webhook delivery failures. `smtp_password` follows
  this codebase's established credential convention: stored, never
  echoed back by `get_email_config()`, and a partial config update that
  omits it leaves the previously stored password untouched rather than
  clearing it.
- **Ticket status sync-back** (`ticketing.get_ticket_status()`,
  `findings.record_ticket_status()`) addresses v8's documented one-way
  sync limitation by adding an explicit, on-demand READ-ONLY poll of a
  linked ticket's current state — it does not add push notifications,
  webhooks-from-the-tracker, or any automatic write path into a
  finding's `status`/`confidence`. A closed GitHub issue or a
  Jira ticket whose `statusCategory` reads "done" is surfaced as
  `ticket_status`/`ticket_resolved` information for a human to act on;
  the human still decides, through the ordinary `review_finding()`/
  `record_retest()` path, whether that means anything for the finding
  itself. `get_ticket_status()` also refuses to poll a provider the
  account isn't currently configured for (e.g. the ticket was created
  under GitHub but the account has since switched to Jira), raising
  `NotConfigured` rather than silently returning stale or wrong data.
- **Bulk finding operations** (`orchestra_security/bulk_ops.py`)
  introduce ZERO new mutation logic — every bulk function
  (`bulk_set_status`, `bulk_set_tags`, `bulk_create_tickets`) is a thin
  per-item loop over the exact same single-finding functions this
  codebase already exclusively trusts to mutate that field group
  (`findings.review_finding()`, `findings.set_tags()`,
  `ticketing.create_ticket_for_finding()` + `findings.attach_ticket()`).
  Every existing safety rule therefore applies per-finding inside a
  bulk call exactly as it would to one finding at a time: an illegal
  status transition, an attempted `actor != "human"` VERIFIED, or a
  VERIFIED with zero evidence references is rejected for that one
  finding without touching the others. Best-effort, per-item: one
  finding failing (unknown id, illegal transition, ticketing API error)
  never aborts or rolls back the rest of the batch — the caller gets a
  per-finding `{"finding_id", "ok", ...}` result, so a partial success
  is visible rather than silently all-or-nothing. Every bulk route caps
  the batch at 200 finding ids per call (`_MAX_BULK_ITEMS` in
  `security_lab.py`) to keep one request bounded in duration.

## v12 additions

- **SLA tracking + escalation** (`orchestra_security/sla.py`) computes
  a per-severity due date on every finding automatically at creation
  time (and recomputes it, from the finding's ORIGINAL created_at, on
  a CVSS re-score that changes severity) — this is pure scheduling
  metadata, not a new write path onto `status`/`confidence`, which
  remain exclusively controlled by `review_finding()` as always. The
  escalation notification is a single digest-style message per call
  (capped at 15 findings shown, "...and N more" for the rest) rather
  than one alert per overdue finding, to avoid a large backlog
  producing a wall of individual notifications. Same
  no-background-worker honesty as v6/v7/v9/v11: nothing self-triggers;
  `POST /security/api/sla/escalate-due` must be called explicitly.
- **Finding comments** (`orchestra_security/comments.py`) is an
  append-only-by-default discussion thread with ONE narrow exception:
  the original author may soft-delete their own comment (the entry
  stays in place with a tombstone marker, never spliced out — the
  thread's ordering and count stay stable, and no audit-log entry
  about the original comment is ever orphaned). This module never
  touches status, severity, tags, or ticket fields — it is purely
  informational discussion, with the same "actor is whoever actually
  wrote it, even under a v9 shared-reviewer grant" honesty as
  review/retest actions.
- **Nessus and Qualys import**
  (`orchestra_security/adapters/nessus_importer.py`,
  `orchestra_security/adapters/qualys_importer.py`) extend the
  import-only evidence-ingestion model (v1's ZAP/Burp/Nuclei importers)
  with two more report formats — same "no automatic control of the
  scanner itself" boundary, same XXE-safe shared XML parser for the
  XML paths. Nessus's severity-0 (Info) findings are deliberately
  skipped at import time (bookkeeping noise, not security findings, in
  Tenable's own convention) rather than flooding an assessment with
  hundreds of non-issues.
- **Full Unicode PDF report support**
  (`orchestra_security/ttf_font.py` + `pdf_writer.py`'s embedded-font
  path) is a real CIDFontType2 font embedding, not a workaround — see
  the "Known limitations" entry below for the honest scope of what it
  does and doesn't handle (no contextual shaping, no full bidi
  algorithm). The bundled `DejaVuSans.ttf` font file is NOT covered by
  this project's own license; it retains its own Bitstream Vera
  license, which explicitly permits embedding/redistribution — see
  `orchestra_security/fonts/LICENSE.txt`.

## v13 additions

- **CVE/EPSS enrichment** (`orchestra_security/cve_enrichment.py`)
  fetches from two external, third-party-operated services (NVD, EPSS)
  ONLY when explicitly requested (a finding's CVE ID must be set first
  by a human, then `enrich_finding()`/`enrich_due()` explicitly
  called) — never as a side effect of finding creation or import.
  Same "operator-trusted infrastructure, not the target under
  assessment" reasoning as notifications.py's webhook means
  scope.py's SSRF/target-validation machinery deliberately does not
  gate these two fixed hostnames (`services.nvd.nist.gov`,
  `api.first.org`).
- **Duplicate finding detection** (`orchestra_security/dedup.py`) is
  READ-ONLY by construction: `find_duplicate_candidates()` can never
  mutate a finding, no matter how it's called. The only two functions
  that write anything (`confirm_duplicate()`/`reject_duplicate()`)
  require an explicit human-supplied `finding_id`/`duplicate_of` pair
  — there is no "auto-merge above some confidence threshold" mode.
  Confirming a duplicate is a non-destructive LABEL only: the
  "duplicate" finding keeps 100% of its own evidence, comments, status
  history, and ticket, untouched.
- **MTTR / SLA-compliance metrics** (`orchestra_security/metrics.py`)
  are pure read-only aggregations over data this codebase already
  persists (created_at, status_history, v12's sla_due_at) — no new
  writes, no new persisted state, nothing that could itself introduce
  a data-integrity risk. Every number is recomputed fresh on each
  call, same as v6's trend_data()/v12's sla.list_overdue().
- **SIEM export (CEF/Syslog)** (`orchestra_security/siem_export.py`)
  sends TO an operator-configured collector, never to the target under
  assessment — same "operator-configured infrastructure" posture as
  the v5 webhook and v11 email channel. The collector host/port is
  stored in this user's own settings, same plaintext-in-SQLite posture
  as every other "URL/host you configure yourself" setting in this
  codebase (webhook URL, SMTP host, ticket-tracker base URL).

## v14 additions

- **Formal risk acceptance** (`orchestra_security/risk_acceptance.py`)
  is an independent axis from status/severity/confidence, by design --
  `accept_risk()`/`revoke_acceptance()` never call
  `findings.review_finding()`/`set_cvss_score()` and never touch those
  fields. A justification is mandatory (an acceptance with no
  documented reason defeats the entire point of the feature); an
  expiry date is optional but strongly encouraged (surfaced distinctly
  via `list_active_acceptances()` vs `list_expired_acceptances()`, the
  same "informational, not automatic" posture as v12's SLA overdue
  list -- an expired acceptance is not auto-revoked, since this app
  has no background worker).
- **ServiceNow ticketing** (`ticketing.py`'s new provider) follows the
  exact same trust model as the existing GitHub/Jira providers already
  documented above: operator-configured infrastructure (their own
  ServiceNow instance, with credentials they supply), not an untrusted
  target -- scope.py's validation doesn't apply. Credentials
  (username/password) are stored per-user, never echoed back by
  `get_config()`, same "hidden like a password field" convention as
  every other credential in this codebase.
- **SBOM import** (`adapters/sbom_importer.py`) extends the
  import-only evidence-ingestion model with a CRITICAL scope
  boundary that is NOT optional and NOT configurable: this adapter
  never queries any vulnerability database of its own (no bundled
  data, no live lookup) -- it strictly parses vulnerabilities a
  scanning tool has ALREADY embedded in the CycloneDX document before
  handing it to this app. If the SBOM-generating tool's own scan was
  incomplete or stale, this adapter has no way to know or compensate
  -- see "Known limitations" below.
- **Dependency-free charts** (`charts.py`, `pdf_writer.py`'s new
  `bar()` method) add zero new dependencies and zero new attack
  surface beyond what plain string formatting already has -- SVG
  output is escaped via `html.escape()` (charts.py's `_esc()`) even
  though every current input (severity names, ISO month strings) comes
  from this codebase's own fixed vocabularies, not user-supplied free
  text, as defense-in-depth rather than because an XSS path is
  currently reachable through these two chart functions.

## v15 additions

- **Secrets scanning** (`secrets_scan.py`, `adapters/secrets_scan_adapter.py`)
  is a heuristic, regex-only, entirely offline scanner -- it has no
  knowledge of whether a matched string is an actually-valid, still-
  active credential, only that its shape matches a known secret
  format, and it never calls out to AWS/GitHub/Slack/etc. to check
  validity (doing so would itself require sending the credential to yet
  another third party, which this module deliberately never does). Its
  one non-negotiable safety property: the matched secret value is
  NEVER written to storage, evidence, or any finding field in full --
  every match passes through `redact()` first (first/last 4 characters
  kept, a fixed `...REDACTED...` marker in between, so even the exact
  length of a very long secret isn't leaked precisely). This makes a
  secrets-scan finding safe to export, share (v9 team shares, v10
  public links), or hand to a v15 external auditor token without
  re-exposing the very credential it warns about.
- **CI/CD build gate** (`build_gate.py`) is a pure, read-only
  computation over data this codebase already has -- it does not talk
  to any CI system, does not know what a "build" is, and does not
  gate anything on its own; a pipeline must actively call
  `GET .../build-gate` and act on the response (or the HTTP status
  code) itself. The gate's severity ranking treats an unrecognized
  severity string as the LEAST severe (never silently promotes unknown
  data to CRITICAL), and honestly composes with v13's dedup and v14's
  risk acceptance rather than re-implementing that logic -- a
  duplicate finding or an actively-accepted risk never blocks a build,
  but an EXPIRED risk acceptance stops protecting it the moment it
  expires (no grace period).
- **Scheduled executive digest** (`digest.py`) reuses v13's
  `metrics.py` for its MTTR/SLA-compliance numbers rather than
  re-deriving them, so its content stays consistent with what the
  dashboard's own Metrics panel shows. `notifications.send_arbitrary_notification()`
  is a new, deliberately narrow addition to notifications.py: it has NO
  opt-in preference of its own (unlike every `notify_*` function there)
  -- the calling module (digest.py) is fully responsible for its own
  gating logic before ever reaching this call, keeping notifications.py
  from needing to know about every future caller's own settings shape.
- **External auditor tokens** (`api_tokens.py`'s `expires_at`/`kind`
  extension) are, underneath the cosmetic "auditor" label, exactly a
  v7 API token with `role="viewer"` and an expiry -- there is no
  separate storage model, no separate authentication path, and no
  additional capability beyond what any viewer-role token already had.
  The `kind` field has ZERO effect on authentication or authorization;
  it exists purely so the dashboard can group tokens into two panels
  for clarity. Expiry enforcement lives in one place
  (`_resolve_active_record()`), so `authenticate()`/`get_role()`/
  `get_active_record()` all automatically respect it with no risk of
  one code path checking expiry and another forgetting to. An expired
  token is treated exactly like a revoked one for authentication
  purposes but, like an expired v14 risk acceptance, is NOT
  automatically deleted or hidden from `list_tokens()` -- it stays
  visible (with its `expires_at` shown) until a human explicitly
  revokes it, so an audit trail of "this credential existed and when
  it lapsed" is preserved rather than silently erased.

## v16 additions

- **CISA KEV flag** (`cve_enrichment.py` extended) reuses the exact
  "operator-configured/well-known infrastructure, not the assessment
  target" trust model already established for NVD/EPSS -- see the v13
  section above -- so scope.py's SSRF/target-validation machinery
  deliberately does not apply here either. Because CISA has no per-CVE
  query endpoint (only one bulk catalog file), this module caches the
  whole parsed catalog in memory rather than persisting it to disk --
  the cache is process-lifetime only and rebuilds itself from scratch
  on every restart, never claiming to be a point-in-time snapshot a
  user could rely on across restarts.
- **Regression detection** (`regression.py`) deliberately mirrors v13's
  dedup.py in both its matching-heuristic honesty (exact-field
  matching, not semantic understanding -- see dedup.py's own limitation
  above) and its human-confirmation requirement -- `find_regression_candidates()`
  only ever reads, `findings.set_regression_of()` is the sole writer,
  called only after an explicit human confirm/reject.
- **Kubernetes/container import** (`k8s_importer.py`) holds the same
  import-only line as every other importer in this codebase: it never
  connects to a Kubernetes API server, container runtime, or node
  itself, and never runs kube-bench (or any other tool) on the user's
  behalf -- see api_tokens.py/notifications.py's repeated framing of
  "this codebase does not itself reach out to a user's live
  infrastructure except via the explicitly scope-gated network
  adapters," which this importer deliberately stays outside of,
  exactly like the SBOM and Nessus/Qualys importers before it.
- **Remediation playbook library** (`playbooks.py`) is intentionally
  static, hand-curated Python data with zero external calls, zero user
  input reflected into its output, and zero attack surface beyond what
  a plain dict lookup already has -- there is nothing here that fetches
  from the network, parses untrusted input, or executes anything.

## v17 additions

- **GHSA advisory enrichment** (`ghsa_enrichment.py`) reuses the exact
  "read-only GET to a fixed, well-known, publicly-operated third-party
  service, not the assessment target" trust model established for
  NVD/EPSS/KEV -- scope.py's SSRF/target-validation machinery
  deliberately does not apply to the outbound call to
  `api.github.com`. Deliberately independent of `cve_id`/CVE
  enrichment at the data-model level -- `set_ghsa_id()` and
  `set_cve_id()` are two separate exclusive-owner functions writing
  two separate field groups, so a finding can carry either, both, or
  neither.
- **OpenVEX export** (`vex_export.py`) is a pure, read-only
  transformation over data this codebase already owns (findings'
  `status`/`cve_id`/`affected_asset`/`endpoint`/`remediation_recommendation`)
  -- it makes no network calls at all and has no external attack
  surface beyond a plain JSON serialization. It never writes back to
  any finding; the mapping from finding status to VEX status happens
  fresh on every export call, so the VEX document always reflects the
  CURRENT state of the assessment's findings at export time, not a
  point-in-time snapshot from whenever a CVE was first tagged.
- **CT subdomain discovery** (`adapters/ct_recon.py`) is classified as
  a network adapter in `runner.py` (`NETWORK_ADAPTERS`, new
  `passive_recon` category in `policy.ALLOWED_TOOL_CATEGORIES`) even
  though its one outbound call targets crt.sh, a third party -- see the
  module's own docstring for the full reasoning on why the query
  parameter (the in-scope domain) still deserves the same
  approval/rate-limit/scope-validation admission control as a direct
  connection to the target would. This is a DELIBERATE widening of what
  "network action" means in this codebase's threat model: previously
  every `NETWORK_ADAPTERS` entry connected directly to the target
  itself, and `ct_recon` is the first to connect to neither the target
  nor anything the target controls, while still requiring the same
  gate. `scope.validate_target()` is called with `recheck_dns=False`
  and no port/protocol here specifically because a live DNS/IP check
  makes sense for a host you're about to dial, not for a host you're
  only asking a third party ABOUT.
- **Expiring approvals** (`approvals.py` extended) adds a purely
  additive, opt-in field (`expires_at`, default `0.0`) and two new
  enforcement checks (in `decide_approval()` and `consume_approval()`)
  -- it introduces no new attack surface of its own: an expiry can only
  ever make a previously-usable approval MORE restrictive (rejecting it
  sooner), never less restrictive than the pre-v17 parameter-hash-bound,
  single-use guarantee every approval already had.

## v18 additions

- **OSV.dev enrichment** (`osv_enrichment.py`) reuses the exact
  "read-only GET to a fixed, well-known, publicly-operated third-party
  service, not the assessment target" trust model established for
  NVD/EPSS/KEV/GHSA — scope.py's SSRF/target-validation machinery
  deliberately does not apply to the outbound call to `api.osv.dev`.
  Deliberately independent of `cve_id`/`ghsa_id` at the data-model
  level — three separate exclusive-owner functions write three
  separate field groups.
- **DNS security posture check** (`dns_lite.py` +
  `adapters/dns_security_check.py`) extends the same "widened network
  action" precedent v17's `ct_recon` established: classified as a
  `NETWORK_ADAPTERS`/`passive_recon` tool even though its outbound
  calls target a fixed public DNS resolver, not the assessment's own
  target infrastructure — the query parameter (the in-scope domain) is
  still gated by the full approval/rate-limit/scope pipeline.
  `dns_lite.py` itself is a genuinely minimal DNS client: one UDP
  packet out, one parse in, no retry beyond the OS-level socket
  timeout, no DNSSEC, no TCP fallback for a truncated response — this
  is intentional scope discipline (see its own module docstring), not
  an oversight; a general-purpose DNS library was deliberately not
  vendored or added as a dependency.
- **Inbound ticket webhooks** (`inbound_webhooks.py`) writes through
  the SAME exclusive-owner function v11's polling sync already uses
  (`findings.record_ticket_status()`) — this is a second TRIGGER for
  an existing, already-audited write path, not a new one. The receiver
  routes deliberately carry no `@csrf.require_csrf`/`@require_role` —
  an external webhook caller has no session and cannot obtain this
  app's CSRF token, so authentication is entirely the HMAC signature
  (GitHub) or shared-token (Jira) check performed inside the handler
  before any finding is touched. See the "Known limitations" entry
  below for the load-bearing caveat about whether these routes are
  even reachable on this deployment.
- **Finding ownership/assignee + workload** (`findings.py` extended)
  is intentionally the lowest-risk addition in this release: a single
  free-form string field with no validation beyond stripping/length-
  capping, no relationship to any permission or approval check, and a
  purely read-only aggregation function
  (`workload_by_assignee()`) that never writes anything.

## v19 additions

- **NIST 800-53 / ISO 27001 compliance mapping** (`compliance.py`
  rewritten) extends the v7 classification engine's existing
  exact/keyword/prefix-fallback tiering to two more frameworks without
  changing that tiering's meaning: every rule table entry is now a
  4-tuple `(owasp, cis, nist, iso)`, so a category classified as
  "exact" gets all four framework IDs at "exact" confidence together —
  there is no way for one framework's mapping to be more or less
  confident than another's for the same finding. `compliance_report()`
  still surfaces `coverage` and `unmapped_findings` so an incomplete
  mapping is visible rather than silently producing a confident-looking
  but partial report.
- **Open-source license scanning** (`license_scan.py` +
  `adapters/license_scan_adapter.py`) is a static-data-only classifier
  — no network calls, no external attack surface — reusing the exact
  CycloneDX SBOM shape `sbom_importer.py` already parses. It only
  classifies the SPDX identifier already present in the uploaded
  document; it does not fetch, verify, or cross-check that identifier
  against the actual package (a document that lies about a component's
  license would simply be trusted, same as every other importer in this
  codebase trusts its input document's own claims).
- **Shareable public status page** (`public_links.py` extended +
  `reporting.status_page_summary()`) is the least detailed report this
  codebase produces by design — severity-mix counts only. It inherits
  the exact same public-link reachability caveat v10 already documents
  (see "Known limitations" below) and adds nothing new to that risk
  surface; if anything it reduces exposure relative to the existing
  "executive" report type, since even a fully public status link leaks
  only aggregate counts, never a finding title or category.
- **Retest reminder digest** (`retest.py` extended) is a pure read
  aggregation over the same retest-queue data v9's per-finding
  reminders already read — it introduces no new write path to a
  finding's own status or evidence, only a new settings key
  (`retest_digest`, deliberately distinct from v15's
  `executive_digest` key in the same `settings` collection) and a new
  `last_sent_at` timestamp it owns exclusively. Sending a digest never
  marks any individual retest-queue entry as reminded — that
  bookkeeping (`last_reminded_at`/`reminder_count`) remains exclusively
  owned by `send_reminders_if_due()`, so the two reminder mechanisms
  can never step on each other's state.

## v20 additions

- **IaC scanning** (`iac_scan.py` + `adapters/iac_scan_adapter.py`) is
  entirely offline, static analysis over a document a reviewer already
  produced (`terraform show -json` output, or a raw CloudFormation
  template) — no `terraform plan`/`apply`, no cloud provider API
  calls, no credentials of any kind involved. Every check is a single
  literal condition on an already-resolved declared value; there is no
  data-flow analysis and no attempt to resolve Terraform
  expressions/variables beyond what `terraform show -json` already
  resolved into the plan's `planned_values`.
- **Container image scanning** (`container_scan.py` +
  `adapters/container_scan_adapter.py`) is import-only, same posture
  as every other `*_importer.py` — does not run Trivy/Grype, does not
  pull or connect to any image or registry. The new CVE-ID
  auto-linking hook in `runner.py` (right after `findings.create_finding()`
  inside `execute_action()`) calls the SAME exclusive-owner function
  (`findings.set_cve_id()`) every other CVE-ID write path already
  uses — it does not bypass that field's one-owner-per-field-group
  discipline, it just calls the existing owner automatically for
  import adapters that already know a finding's CVE ID at import time.
  It never auto-*enriches* (fetches CVSS/EPSS/KEV data) — that stays
  an explicit, separate human action.
- **The internal scheduler** (`scheduler.py`, opt-in via
  `mount_security_lab(app, enable_scheduler=True)`) is a thread inside
  the SAME Flask process, not a separate worker or process-manager
  integration. It calls the exact same `*_if_due()` functions every
  external-cron-based route already calls — it introduces no new write
  path, no new notification-sending code, and no new attacker-facing
  surface (there is no route to trigger, stop, or configure it; that's
  a deployment-time Python argument, not runtime-reachable). See the
  "Known limitations" entry below for the honest multi-worker
  duplicate-fire caveat, which is the one real new risk this feature
  introduces.
- **The attack path graph** (`attack_path.py`) is a pure, read-only
  function over findings the caller already fetched — no storage
  writes, no new finding fields, no AI/LLM call, no network access.
  Every node/edge is fully deterministic given the same finding data,
  and reproducible by any human reviewer re-deriving it by hand from
  the same keyword table (`_STAGE_KEYWORD_RULES`) and the same
  same-`affected_asset`-string linking rule.

## v21 additions

- **Asset criticality tagging** (`asset_criticality.py`) is a purely
  human-set label with no auto-detection of any kind — this codebase
  makes no attempt to infer that an asset named `prod-db-1` is more
  important than `scratch-vm-7`. `risk_score.compute_score()`'s new
  `asset_criticality` parameter is opt-in and backward-compatible by
  construction: it defaults to `None`, and every call site that
  existed before v21 (or any external caller of this function) that
  doesn't pass it gets scoring behavior byte-for-byte identical to
  pre-v21. Only `security_lab.py`'s `get_risk_score()` route and
  `reporting.asset_inventory()` were updated to pass the tag map
  through, both new/updated in this same release.
- **GitHub Code Scanning push** (`github_code_scanning.py`) writes to
  a repository the user explicitly configures a token for — this is a
  genuinely different risk class from every prior outbound HTTP call
  in this codebase (GHSA/OSV/NVD/CT-recon lookups are all read-only
  GETs to fixed public services). The token is never echoed back once
  set (same convention as every other stored credential here), and the
  push itself is never automatic — always a single, explicit,
  CSRF-protected, REVIEWER-role-gated route call.
- **Mobile app scan import** (`mobile_scan.py`) is import-only, same
  posture as every other `*_scan`/`*_importer` module — no MobSF
  execution, no device/emulator access, no APK/IPA installation of any
  kind. It reads exactly three MobSF report sections (see
  CHANGELOG.md); everything else in a MobSF report is out of scope for
  this version.
- **The Mermaid attack path diagram** (`attack_path.build_mermaid_diagram()`)
  performs NO new analysis — it is a pure formatting function over the
  exact same graph `build_attack_path()` (v20) already computes, with
  the exact same honest limitations (asset-matching is exact-string,
  stage classification is a curated keyword table, only adjacent
  stages are linked, an edge is not proof of exploitability) applying
  identically to what the diagram visualizes. See the dedicated
  Mermaid-loading limitation entry below.

## v22 additions

- **Live AWS account scanning** (`aws_scan.py`) reads the account
  owner's OWN AWS account (S3 bucket ACLs, EC2 security groups),
  authenticated with credentials the user stores in this feature's own
  per-user database (secret never echoed back, same convention as
  every other stored credential here). It does NOT go through
  `runner.py`'s scope/approval/rate-limit pipeline the way every
  network-touching adapter (http_inspector, port_scanner, ...) does —
  there is no assessment-scope "target" to validate against, since the
  target IS the account owner's own account, not the assessment's
  declared scope host/IP. This is the same "operator-configured
  infrastructure, not an assessment target" exemption already applied
  to GHSA/OSV/NVD lookups and the v21 GitHub Code Scanning push, not a
  new kind of unchecked action. The signing implementation (AWS
  Signature V4) is hand-rolled from stdlib `hmac`/`hashlib` rather than
  using `boto3` — every request this module can construct is a `GET`,
  a structural (not just conventional) read-only guarantee. Only
  `s3:ListAllMyBuckets`/`s3:GetBucketAcl`/`ec2:DescribeSecurityGroups`
  are checked; IAM policies, CloudTrail, GuardDuty, RDS/Lambda/EKS
  configuration, and every other AWS service are entirely out of scope
  for this version, and only the single configured region is scanned
  for EC2 (S3 `ListBuckets` is itself a global, unregioned call).
- **Automated remediation suggestion PR** (`remediation_pr.py`) opens a
  real GitHub pull request, but this codebase has no git integration
  and cannot read or patch the target repository's actual source code
  — the PR adds exactly one new markdown file with the finding's
  evidence-based reasoning and remediation recommendation, nothing
  else. Calling this "auto-remediation" or "auto-fix" anywhere in
  product copy would be dishonest; it is a remediation-TRACKING PR a
  human still has to act on. The four-call GitHub sequence (read base
  ref → create branch → create file → open PR) is not transactional —
  if a later step fails, earlier steps' artifacts (the branch, the
  file) are NOT rolled back, and the raised error says explicitly what
  already succeeded so a human can clean it up if needed. Re-running
  for the same finding reuses the same deterministic branch name
  (`seclab-fix/<finding_id>`), so a second attempt after a PR already
  exists fails at the branch-creation step with GitHub's own 409/422,
  rather than silently opening a duplicate PR.
- **Real workspace-level team access** (`team_access.py`) is strictly
  an ADDITIVE breadth increase over v9's per-assessment `shares.py`,
  not a new trust boundary or a real multi-tenant account model — see
  `team_access.py`'s own module docstring. A workspace grant still
  cannot reach `ADMIN` (same `SHAREABLE_ROLES = (VIEWER, REVIEWER)`
  restriction v9 already enforced), and every write a workspace member
  makes still lands in the OWNER's own per-user storage, attributed to
  the member's own `actor_user_id` — identical actor-attribution
  honesty to v9's narrower sharing. The one genuinely new capability
  (listing an owner's assessments without already knowing their IDs,
  via `GET /security/api/team/<owner_user_id>/assessments`) exists
  specifically because per-assessment sharing has no discovery
  mechanism at all; it is gated by the exact same `get_workspace_grant()`
  check every other workspace-scoped route uses.
- **pcap network traffic import** (`pcap_analysis.py`) parses ONLY
  classic-format pcap (Ethernet II framing, IPv4, TCP/UDP) using
  hand-rolled stdlib `struct` parsing — no `scapy`/`dpkt`/`pyshark`.
  pcapng (Wireshark's modern default save format) is explicitly
  detected and rejected with a clear conversion instruction rather than
  silently producing zero findings. IPv6, VLAN-tagged frames beyond one
  802.1Q tag, IP options, and TCP options are not interpreted. Analysis
  is a narrow, deterministic pattern match — recognizing a small fixed
  set of well-known plaintext-protocol ports and a small fixed set of
  cleartext-credential markers (`Authorization: Basic `, FTP
  `USER `/`PASS `) — not a TCP stream reassembler or general protocol
  dissector; it will miss a plaintext credential sent in a
  non-standard format, split across segments, or over an unrecognized
  port/protocol. Findings never reproduce the actual captured
  credential value, by construction (see the module docstring).

## v23 additions

- **Live GCP account scanning** (`gcp_scan.py`) mirrors v22's AWS scan
  posture exactly (read the v22 additions entry below), with one
  structural difference: GCP's service-account OAuth2 flow requires
  RS256-signing a JWT assertion, which requires an RSA private-key
  signing operation this codebase has no stdlib-only implementation
  for. The optional `cryptography` package is auto-detected at import
  time (same pattern `xml_safety.py` uses for `defusedxml`) — if it
  isn't installed, calling any function that needs to sign a JWT raises
  a clear `GCPScanError` naming exactly what's missing, rather than an
  opaque `ImportError` or silent no-op. Every actual network request,
  including the OAuth2 token exchange itself, still uses only stdlib
  `http.client` — the optional dependency is scoped to the one
  signing operation, never to networking.
- **Subdomain takeover detection** (`adapters/subdomain_takeover.py`)
  reports CANDIDATES, not confirmed takeovers — see the module's own
  docstring and the dedicated limitation entry below. It is registered
  as a real `runner.NETWORK_ADAPTERS` tool (requires approval, goes
  through `scope.validate_target()`), unlike v22/v23's cloud-account
  scanners, because it DOES touch the assessment's own scope (the
  target IS a subdomain of the confirmed scope host) even though the
  actual network call goes to a public DNS resolver, not the subdomain
  itself — same reasoning `ct_recon.py`/`dns_security_check.py` already
  established.
- **GitHub Dependabot alerts import** (`dependabot_import.py`) is
  read-only (`GET` only) and reuses v21's stored repo+token — a
  fine-grained token configured only for the v21 push may need an
  additional "Dependabot alerts: read" permission added; a classic
  token with the `security_events` scope already has enough access for
  both. This module trusts GitHub's own severity/CVE assignment
  entirely, same posture v20's `container_scan.py` already has toward
  Trivy/Grype.
- **Attack surface drift tracking** (`attack_surface_drift.py`) compares
  an assessment's OWN previously-recorded findings against its current
  ones — it is not an independent live re-scan of the target, and a
  "removed" asset/endpoint means only "no current finding in this
  assessment references it anymore," not "this asset is confirmed gone
  from the real target." See the dedicated limitation entry below for
  the full honest framing, including why the scheduler integration
  needs no separate interval setting.

## v24 additions

- **Live Azure account scanning** (`azure_scan.py`) mirrors v22's AWS
  scan/v23's GCP scan posture exactly, with one structural
  simplification: Azure's service-principal "client credentials" OAuth2
  flow authenticates with a plain shared secret, not an RSA-signed JWT,
  so unlike GCP this module needs NO optional third-party dependency —
  pure stdlib `http.client`/`urllib.parse` for everything, including the
  token exchange.
- **Real automated cloud remediation** (`cloud_remediation.py`) is the
  first MUTATING cloud API call this codebase has ever made — see the
  dedicated limitation entry below for the full honest framing of what
  that means and does not mean. The two-person approval gate is not a
  new mechanism: `propose_remediation()` calls the SAME
  `approvals.create_approval_request(..., risk_level="high", ...)` that
  has existed since v5/v17 for every other high-risk action, and
  `execute_remediation()` calls the SAME `approvals.consume_approval()`
  `runner.py` calls before any other approved action — there is no
  parallel or bespoke approval path for this feature. `aws_scan.py`/
  `gcp_scan.py`/`azure_scan.py` gained zero new code — every mutating
  request is hand-written in `cloud_remediation.py` alone, specifically
  so those three modules' own "read-only, by construction" claims
  remain independently auditable and unchanged.
- **Live Kubernetes cluster scanning** (`k8s_scan.py`) connects directly
  to a cluster's API server with a stored bearer token — distinct from
  the existing `adapters/k8s_importer.py`, which only ever parses an
  uploaded kube-bench report and makes no network call at all. This
  module's `insecure_skip_tls_verify` setting (off by default) is a
  real, named risk when turned on — it disables certificate
  verification for the one connection to the configured API server,
  same honesty as this codebase's other named escape hatches.
- **Live Tenable.io / Qualys API connection** (`vuln_platform_import.py`)
  is a read-only pull of scan results the vendor platform already
  produced — it does not launch, schedule, or configure a scan in
  either platform. Tenable.io's aggregate Workbenches endpoint returns
  one row per distinct plugin across ALL of an account's existing scan
  results, not one row per affected host — see the dedicated limitation
  entry below for what that collapses. Qualys's live pull reuses the
  EXACT same simplified XML-shape assumption `adapters/qualys_importer.py`'s
  upload path already makes, not a full implementation of Qualys's real
  Host List Detection schema.

## v25 additions

- **Live container registry scanning** (`container_registry_scan.py`,
  ECR/GCR) reuses the SAME credentials already configured for
  `aws_scan.py`/`gcp_scan.py`, but keeps its own local SigV4 signer/JWT
  builder rather than extending those modules, since ECR's JSON
  protocol (POST) and GCP's Container Analysis OAuth scope both differ
  from what those modules' existing "every request is a GET"/token-
  exchange claims cover — see the module docstring.
- **Live Slack/Teams alerting** (`slack_teams_alerts.py`) is ADDITIVE
  alongside v5's existing generic CRITICAL-finding webhook, not a
  replacement — both fire from the same `findings.py` choke point.
- **Scheduled cloud rescans** (`cloud_rescan.py`) piggybacks on v20's
  existing internal scheduler tick mechanism; each provider's failure
  is isolated (one missing/broken credential never blocks the others),
  and only the user's most recently created open assessment is
  targeted, to avoid duplicating findings across every assessment.
- **Cross-cloud risk score** (`cross_cloud_risk.py`) reuses v8's
  `risk_score.compute_score()` unmodified, filtering only which
  findings feed in by category prefix.

## v26 additions

- **Real digital signing of PDF reports** (`pdf_signing.py`) produces a
  DETACHED RSA-2048/PKCS1v15/SHA-256 signature + manifest, not an
  embedded Adobe-native PDF `/Sig` dictionary — see the module
  docstring for why. Private keys are stored plaintext per-user, same
  convention as every other credential this codebase stores — a
  database compromise here means forged signatures, not just leaked
  secrets, an explicitly named risk.
- **SSO/OAuth login** (`oauth_login.py`, Google/GitHub) is an
  ADDITIONAL way into the existing session mechanism, not a new
  authorization system — `session["user"]` is set exactly as any other
  login path already sets it, so every `@require_role(...)` check means
  exactly what it always has. Identity mapping is per-provider, not
  unified: the same person via Google vs. GitHub gets two separate
  local workspaces. Requires a one-time host `app.py` guard exemption
  for `/security/api/auth/oauth/` — see DEPLOYMENT.md.
- **Live AWS Cost Explorer monitoring** (`cloud_cost_monitor.py`) never
  creates a finding above INFO severity — unexpected spend is treated
  as a signal worth investigating, not a vulnerability in itself.
- **Domain expiry monitoring** (`adapters/domain_expiry_check.py`) is a
  standard `runner.NETWORK_ADAPTERS`-style adapter (unlike the three
  v26 features above) since it queries about an in-scope domain, same
  admission-control chokepoint as `ct_recon`/`dns_security_check`.
  Relies on a third-party RDAP lookup service (`rdap.org`); registries
  with non-standard/absent RDAP expiration data produce no finding
  rather than a fabricated one.

## v27 additions

- **Live internet attack-surface scanning** (`attack_surface_scan.py`,
  Shodan/Censys) is the first credentialed live-external-lookup
  feature that is NOT a `runner.py` adapter despite querying ABOUT an
  in-scope target (unlike `ct_recon`/`dns_security_check`/
  `domain_expiry_check`, which are) — see the module docstring and the
  dedicated limitation entry below for the real, honest safety gap this
  creates relative to those three.
- **IAM over-permission analysis** (`iam_overexposure_scan.py`) checks
  a DIFFERENT risk axis than the existing resource-misconfiguration
  scanners: wildcard IAM policy grants (AWS), public/overly-broad IAM
  bindings (GCP), and broad built-in role assignments (Azure) — reuses
  the same per-provider credentials already configured, with AWS
  reusing `aws_scan.py`'s existing GET-based SigV4 signer unmodified
  (IAM's API supports GET, unlike ECR/Cost Explorer) and Azure reusing
  `azure_scan.py`'s token exchange and signed-GET helper directly.
- **Cloudflare security config scanning** (`cloudflare_scan.py`) checks
  SSL/TLS mode, `security_level`, and DNSSEC status per zone — see the
  module docstring for exactly what each of Cloudflare's four SSL
  modes does and does not guarantee about end-to-end encryption.
- **Employee credential-leak checking** (`credential_leak_check.py`,
  HaveIBeenPwned) only checks an operator-configured list of email
  addresses (no directory integration), is deliberately sequential/
  slow to respect HIBP's own rate limit, and a match means "this
  address appeared in a breach HIBP knows about" — not confirmation
  that any current password is compromised. See the dedicated note
  above about `attack_surface_scan.py`'s approval-chokepoint gap,
  which this feature does NOT share (it has no in-scope-target concept
  at all — the "target" is an operator-configured email list, closer
  in spirit to `vuln_platform_import.py`'s account-level pull).

## v28 additions

- **Live secrets manager scanning** (`secrets_manager_scan.py`, AWS
  Secrets Manager/GCP Secret Manager/Vault) makes one structural
  promise above every other live scanner in this codebase: it NEVER
  calls a get-secret-VALUE-shaped operation, only list/describe/
  metadata reads — checked in tests by grepping the module source for
  the forbidden AWS/GCP action names. AWS reuses `aws_scan.py`'s
  credentials with its own local JSON-POST SigV4 signer (Secrets
  Manager's API, like ECR/Cost Explorer, is POST-JSON, not GET); GCP
  reuses `gcp_scan.py`'s credentials with its own token exchange
  (different OAuth scope, same precedent as `container_registry_scan.py`);
  Vault is a wholly separate credential (address + token) with no
  existing integration to reuse.
- **Live GitHub org security posture scan**
  (`github_org_security_scan.py`) reuses the SAME repo/token already
  configured for v21's GitHub Code Scanning push
  (`github_code_scanning.get_repo_and_token()`) — no second credential
  setup. Each of its three checks (2FA enforcement, branch protection,
  secret scanning) is independently wrapped so a token missing one
  scope only skips that check rather than failing the whole scan; a
  personal-account owner (not an organization) has the 2FA check
  silently skipped, not errored, since `GET /orgs/{owner}` 404s for a
  personal account by design.
- **Live PagerDuty/Opsgenie incident alerting** (`incident_alerting.py`)
  is a THIRD, additive CRITICAL-finding notification channel alongside
  v5's generic webhook and v25's Slack/Teams alerts — all three fire
  from the exact same `findings._maybe_notify_critical()` choke point.
  Never resolves/acknowledges an incident automatically — only ever
  triggers one; resolving is left to human/on-call process.
- **Email security scan — real DKIM + typosquat detection**
  (`adapters/email_security_scan.py`) is the adapter that finally
  implements the DKIM check `dns_security_check.py`'s own v18
  docstring explicitly declined to guess at — requiring an operator-
  supplied selector, skipping (not flagging missing) when none is
  given. Its typosquat detector is a small, fixed permutation set — a
  registered look-alike domain is reported as a LEAD requiring human
  investigation, explicitly not confirmed phishing infrastructure.
  `dns_lite.py` gained MX record parsing (`TYPE_MX`) to support this,
  its first new record type since v23's CNAME addition.

## v29 additions

- **Live stale/EOL container image scan** (`stale_image_scan.py`)
  reuses the SAME K8s/AWS credentials already configured for v24's
  Kubernetes scan and v25's container registry pull (`k8s_scan.py`'s
  and `container_registry_scan.py`'s private HTTP helpers, reused
  directly — same "reuse a sibling module's private helper rather than
  duplicate credential storage" convention established in v25/v27/v28).
  Two independent checks: a small, hand-curated EOL base-image tag
  list (substring match, honestly not exhaustive), and an unpinned
  `:latest` tag flag. ECR image age is computed from ECR's own real
  `imagePushedAt` timestamp; GCR is explicitly NOT covered by the age
  check, since Container Analysis's API exposes no push-timestamp
  field — documented, not silently absent.
- **Linear ticket tracker support** (`ticketing.py`, extended) adds
  Linear as a fourth manual ticket-creation provider alongside
  GitHub/Jira/ServiceNow — no new architectural pattern, just Linear's
  own GraphQL API (single endpoint, raw API key with no auth-scheme
  prefix in the Authorization header — Linear's own documented
  convention) wired into the SAME synchronous, human-button-click-only
  `create_ticket_for_finding()`/`get_ticket_status()` functions v8
  already established.
- **Automatic ticket creation for new CRITICAL/HIGH findings**
  (`auto_ticketing.py`, new) is a deliberately SEPARATE module from
  `ticketing.py`, not an inline change to it — `ticketing.py`'s
  synchronous, exception-raising contract is correct for a human
  waiting on a button click and stays completely unchanged; this
  module wraps the SAME `create_ticket_for_finding()` call in a
  background thread with its own opt-in trigger (severity-based,
  defaulting to CRITICAL+HIGH, configurable) and its own
  never-raises/never-blocks posture, mirroring `incident_alerting.py`'s
  and `slack_teams_alerts.py`'s established pattern for turning a
  synchronous external-API call into a safe automatic one. Fires only
  at finding CREATION time (`findings.create_finding()`), never on a
  later CVSS re-score — a finding that starts MEDIUM and is later
  re-scored to CRITICAL will NOT retroactively get an automatic ticket
  (a human can always still create one manually). Never overwrites an
  existing `ticket_id` — if a human manually creates a ticket before
  the background thread gets to it, the automatic path silently no-ops
  rather than creating a duplicate. A failed automatic attempt (tracker
  down, bad credentials, etc.) is not retried; this is an honest
  limitation, not a bug — the manual "Create ticket" button remains the
  fallback.

- **Live Slack workspace security scan** (`slack_workspace_scan.py`,
  new) is a new credential (a Slack Bot User OAuth Token) with no
  existing Slack integration in this codebase to build on — v25's
  `slack_teams_alerts.py` is outbound-webhook-only, no token, no read
  access. Two checks: externally-shared channels (`is_ext_shared` from
  `conversations.list`, no honesty gap) and installed apps with broad
  OAuth scopes (`admin.apps.approved.list`, an ENTERPRISE GRID ADMIN
  API — silently returns zero findings, not an error and not a flag,
  when the configured bot token lacks the required org-admin scope,
  which is the common case for an ordinary single-workspace token).
  The broad-scope curated list itself is, like every other curated
  list in this codebase (EOL image tags, typosquat permutations),
  small and inevitably incomplete.
- **Software supply chain risk score** (`supply_chain_risk.py`, new)
  needs no new credential and makes no network call at all — it
  re-reads the SAME raw SBOM evidence v14's `sbom_importer.py` already
  stored for the assessment, re-parsing the `components` array
  (`sbom_importer.py` itself only ever reads `vulnerabilities`) for a
  package-name typosquat check against a small curated popular-package
  allowlist (Levenshtein distance 1). Explicitly does NOT verify a
  flagged name is actually registered on npm/PyPI (unlike
  `email_security_scan.py`'s v28 domain-typosquat check, which DOES
  resolve each candidate via DNS) — every distance-1 match is reported
  as a lead regardless of real-world registration status. The
  composite score (`min(100, flagged_count * 20)`) is specific to this
  check, not a general CVSS/vulnerability score — `sbom_importer.py`'s
  own finding creation from the SBOM's embedded `vulnerabilities`
  array, and `risk_score.py`'s workspace-wide composite, remain the
  vulnerability-based scores.

## v30 additions

- **Live npm/PyPI registry-existence check for typosquat leads**
  (`supply_chain_risk.py`, extended) is opt-in
  (`scan_findings(..., live_registry_check=True)`) and, unlike this
  module's v29 base behavior, DOES make a real network call — to the
  actual public registry (`registry.npmjs.org`/`pypi.org`), a fixed,
  well-known host rather than a user-supplied target, same trust
  reasoning `notifications.py`/`ticketing.py` already document for why
  `scope.py`'s SSRF machinery doesn't apply to operator-configured or
  well-known public infrastructure. A CONFIRMED-published look-alike
  is upgraded to HIGH severity and weighted double in the composite
  risk score; ecosystem is read from the SBOM component's own `purl`
  field, and a component with no `purl` (or an unrecognized ecosystem)
  is honestly left at its original MEDIUM severity with a note that
  the live check could not run — never silently guessed at.
  `live_registry_check=False` (the default) makes zero network calls
  and reproduces v29's exact original behavior.
- **Live overly-open Security Group/Firewall EGRESS scan** — NOTE:
  when this v30 capability was scoped, INGRESS ("open to the internet")
  checking across AWS Security Groups (v22), GCP Firewall rules (v23),
  and Azure NSGs (v24) turned out to ALREADY exist in full
  (`aws_scan.py`'s `aws_sg_open_to_internet`, `gcp_scan.py`'s
  `gcp_firewall_open_to_internet`, `azure_scan.py`'s
  `azure_nsg_open_to_internet`) — so v30 does not duplicate that work.
  Instead, `aws_scan.py`/`gcp_scan.py`/`azure_scan.py` were each
  extended with the genuinely missing EGRESS (outbound) side of the
  same check (`aws_sg_open_egress_to_internet`/
  `gcp_firewall_open_egress_to_internet`/
  `azure_nsg_open_egress_to_internet`). Egress findings are ALWAYS
  scored MEDIUM, never CRITICAL/HIGH — unrestricted outbound is AWS's
  own DEFAULT security group behavior and a common, often-intentional
  configuration elsewhere, so this fires far more often than the
  ingress check and is meant as a defense-in-depth signal, not an
  alarm. Same read-only-by-construction guarantee as the ingress
  checks (GET/list calls only). **Compliance-mapping bug fixed
  alongside this work**: `compliance.py` had a comment since v23
  claiming an `aws_` prefix-fallback rule existed "same bucket as v22's
  aws_ findings" — it was never actually added, so every `aws_`-
  prefixed finding (`aws_s3_public_acl`, `aws_sg_open_to_internet`, and
  now the new egress category) was silently falling through to
  "unmapped" in every compliance report since v22. Fixed by adding the
  missing `_PREFIX_FALLBACK["aws_"]` entry.
- **Live GitHub Actions workflow security scan** (`github_actions_scan.py`,
  new) reuses the same repo+token as v21/v28's GitHub features. Three
  checks: unpinned third-party actions (not pinned to a full commit
  SHA, LOW), missing/overly-broad workflow permissions (MEDIUM for no
  `permissions:` key at all, HIGH for explicit `write-all`), and
  `pull_request_target` combined with a same-file reference to
  `github.event.pull_request.head` (CRITICAL — the classic untrusted-
  checkout privilege-escalation pattern; a bare `pull_request_target`
  trigger with no such reference is only a MEDIUM "review recommended"
  lead). **Deliberately uses NO YAML library** — this codebase's only
  optional third-party dependency anywhere is `cryptography` (for
  GCP's JWT signing); adding PyYAML as a one-off dependency for this
  single feature was judged not worth it, so workflow files are
  scanned with line-oriented regex heuristics instead of a real parser.
  This means: YAML flow-style permissions blocks (`permissions: {...}`)
  are not recognized (falls back to the safer "flag as MEDIUM" not-
  explicit-permissions outcome, never a missed CRITICAL); the
  pull_request_target check is same-file text proximity, not real
  data-flow analysis, and cannot see into a called reusable/composite
  action in a different file; only the default branch's workflow files
  are scanned, not other branches or reusable workflows hosted in
  another repository.
- **Live Google Workspace / Microsoft 365 identity posture scan**
  (`identity_provider_scan.py`, new) introduces TWO entirely new,
  unrelated credentials — neither reuses `gcp_scan.py`'s nor
  `azure_scan.py`'s existing settings, because both need genuinely
  different authorization: Google Workspace's Directory API requires
  DOMAIN-WIDE DELEGATION (a service account JWT with a `sub` claim
  impersonating a real admin user — `gcp_scan.py`'s own JWT has no such
  claim), and Microsoft Graph requires its own Graph-scoped
  ("`https://graph.microsoft.com/.default`") application permissions
  that an ARM-scoped app registration (`azure_scan.py`'s credential)
  typically does not hold. **Google's 2SV check reflects PERSONAL
  enrollment (`isEnrolledIn2Sv`), not org-wide policy enforcement** —
  Google's actual org-wide 2SV-mandate setting lives in a separate,
  more complex Admin Console policy surface this module does not
  query; a clean result means "the admin accounts checked have
  personally enrolled," not "2SV is mandated." Google's OAuth-grant
  check only inspects admin users' grants (capped at 15), not every
  user in the domain. Microsoft's Conditional Access check only
  confirms at least one ENABLED policy targets `builtInControls:
  ["mfa"]` — it does not evaluate exclusions, break-glass accounts, or
  scope gaps that could make an existing policy less effective than it
  appears.

## Known limitations (read this before relying on v24 for anything real)

- **`attack_surface_scan.py`'s Shodan/Censys lookups bypass
  `runner.py`'s approval chokepoint** (v27) — unlike `ct_recon`/
  `dns_security_check`/`domain_expiry_check`, which all go through
  `runner.execute_action()` and therefore require an explicit,
  parameter-bound approval before running against a target, this
  module is called directly from its own route because `runner.py`'s
  `adapter.run()` contract has no way to pass a per-user API
  credential to an adapter without leaking it into that function's own
  audit-log `parameters` field. The route still calls
  `scope.validate_target()` itself before ever calling
  `attack_surface_scan.scan_findings()`, so an out-of-scope target is
  still rejected — but a reviewer who has NOT explicitly approved
  running a Shodan/Censys lookup against a specific in-scope target can
  still have one run, unlike every other OSINT-about-the-target tool in
  this codebase. Anyone relying on "nothing runs against a target
  without an explicit approval" as an invariant should treat this
  feature as the one documented exception until a future version
  either widens the adapter contract to carry `user_id` safely or adds
  an equivalent approval step at the route level.

- **CSRF protection is scoped to this feature's own routes only**
  (v2, see above) — it doesn't retrofit CSRF protection onto `market.py`,
  `swarm.py`, or any other existing AI Orchestra feature, since this
  package deliberately touches nothing outside `security_lab.py` +
  `orchestra_security/`. If the host app later adds a site-wide CSRF
  framework, this feature's `csrf.py` should be considered for
  consolidation into it rather than run in parallel forever.
- **XXE defense uses `defusedxml` when it's installed** (v2), auto-
  detected at import time — not assumed present, not installed by this
  package (see DEPLOYMENT.md for the optional `pip install defusedxml`
  step). When `defusedxml` is NOT installed, `burp_importer.py` falls
  back to v1's string-level defense (reject any document declaring a
  `DOCTYPE`/`ENTITY` before parsing with stdlib `ElementTree`), which
  blocks the standard XXE payload shape but is not equivalent to a
  hardened parser. Both paths are tested — see
  `tests/test_burp_xxe.py`, including a test that explicitly forces the
  fallback path via a blocked import and confirms it still works
  correctly, not just "doesn't crash."
- **Rate limiting (v2) is a real token bucket** (see above), a
  correctness improvement over v1's sliding-window list, but it's still
  file-based and single-process — not a distributed limiter. Sufficient
  for a single-operator tool, not for concurrent high-throughput use
  across multiple app instances/workers sharing one assessment.
- **CVSS scoring (`risk.py`) is a simplified base-score approximation**,
  not a certified CVSS calculator. It only produces a non-provisional
  score when all 8 required base-metric fields are supplied; otherwise
  every finding is explicitly marked `PROVISIONAL` with the missing
  fields listed, rather than presenting a confident-looking number.
- **`port_scanner.py` remains a pure-Python TCP connect-scan** and is
  still the only port-discovery adapter actually exercised in
  production, since nmap is confirmed not installed there (v3). Its
  nmap-backed sibling (`nmap_scanner.py`) exists and is fully tested but
  dormant on this deployment until the binary is installed.
- **The "flag open port outside the expected allowlist" finding logic**
  in both `port_scanner.py` and `nmap_scanner.py` can only trigger for
  ports already inside the scope's `allowed_ports` — a port outside
  that list is blocked by `scope.check_port_protocol()` before it's
  ever scanned, so it can never reach the flagging code as an
  "unexpected open" finding. Documented and tested rather than silently
  left as an inconsistency (see the nmap adapter section above).
- **SQLite storage (v3) is still one file per user, still
  single-process** — a correctness and simplicity upgrade over v1/v2's
  one-JSON-file-per-record model (atomic multi-field updates, no
  directory-listing-based `list_ids()`), not a claim of
  distributed/multi-instance database semantics. Same caveat as the
  rate limiter: sufficient for a single-operator tool, not for
  concurrent high-throughput use across multiple app instances/workers.
- **The JSON→SQLite migration (`migrate_to_sqlite.py`) is manual and
  opt-in**, not run automatically on deploy — a fresh v3 install with no
  prior JSON data needs no action; upgrading a live v1/v2 deployment
  that should keep its existing assessments needs one explicit command
  (see DEPLOYMENT.md). It's safe to run more than once (never
  overwrites), and it never deletes the original JSON files.
- **AI Orchestra router integration (v3) inherits whatever guarantees
  (or lack thereof) the shared `LLMRouter`/underlying model provides** —
  this feature's own structural guarantees (redacted-snapshot-only
  input, additive-text-only output, no path to finding status or
  assessment state) hold regardless of what the model says, but this
  feature cannot itself guarantee the model's prose is accurate, only
  that it can't take action based on being wrong. Treat AI explanations
  and narratives as a drafting aid for a human reviewer, same framing as
  every other AI-labeled field since v1.
- **The audit hash chain is per-file, not cross-verified against an
  external ledger.** `verify_chain()` proves internal consistency (no
  gaps, no reordering within the file) but cannot detect whole-file
  replacement by someone with filesystem access to the server. The v4
  "Re-verify now" button surfaces this check more visibly but doesn't
  change what it can and can't detect.
- **`nuclei_scanner.py` (v4) is dormant on the current production
  deployment**, same situation as `nmap_scanner.py` (v3) — confirmed no
  `nuclei` binary installed there. `nuclei_importer.py` remains the only
  way to get nuclei findings into an assessment today.
- **The nuclei tag allowlist/denylist (v4) is a curated list, not a
  formally verified taxonomy.** Nuclei's community template repository
  adds new templates and tags continuously; a future template tagged in
  a way that doesn't match any entry in `NUCLEI_EXCLUDED_TAGS` but
  nonetheless probes something intrusive would only be stopped if it
  also lacks a matching `NUCLEI_ALLOWED_TAGS` entry. This allowlist
  (not the denylist alone) is the actual safety boundary — the denylist
  is defense in depth on top of it, not a substitute for it.
- **PDF export (v4) only supports Latin-1 text** (see the PDF section
  above) — non-Latin-1 characters are replaced with `?` rather than
  corrupting or failing the export. Use the JSON/CSV report types for
  anything where Unicode fidelity matters.
- **The findings search/filter (v4) is unpaginated and fully
  client-side** — fine for the finding-count scale this tool is meant
  for (a focused, human-reviewed assessment), not designed or tested
  for thousands of findings in one assessment, which would need
  server-side pagination instead of fetching everything up front.
- **`zap_scanner.py` (v5) is dormant on the current production
  deployment** — no ZAP daemon confirmed running there. `zap_importer.py`
  remains the only way to get ZAP findings into an assessment today.
- **CVSS scoring (v5's form, same `risk.py` engine as v1) is still a
  simplified base-score approximation**, not a certified CVSS
  calculator — the form makes all 8 fields easy to supply, it doesn't
  change the scoring math's fidelity.
- **Two-person approval (v5) provides a mandatory-second-decision and
  audit-trail control, not a cryptographic guarantee of two distinct
  human beings** — see the dedicated section above for the full, honest
  explanation of what `decided_by` can and cannot prove given this
  feature's single-account data model.
- **The CRITICAL-finding webhook (v5) has no delivery guarantee** — it's
  explicitly fire-and-forget with no retry, so a transient failure of
  the receiving endpoint means that one notification is simply lost,
  not queued or retried. The in-memory sent/failed counters
  (`GET /security/api/settings/webhook/stats`) reset on every process
  restart and are a debugging aid, not a delivery ledger. Use the
  Findings tab / audit log as the source of truth for what was actually
  found — the webhook is a convenience alert, not a system of record.
- **Recurring schedules (v6) do not self-trigger.** There is no
  background worker in this app; a schedule sits inert until an
  external caller hits `POST /security/api/schedules/run-due`. If you
  create a schedule and never wire up cron or a Cowork scheduled task
  to call that endpoint, nothing will ever happen automatically — see
  DEPLOYMENT.md.
- **Trend/comparison (v6) matches findings across assessments
  heuristically** — by `(category, affected_asset, endpoint)`, not a
  real persistent finding-identity concept. Treat "only in A" / "only
  in B" as a starting point for a human reviewer, not a certified diff.
- **SARIF export (v6) reports network/infrastructure findings using
  file-path-shaped fields meant for source code** — the document is
  schema-valid, but some SARIF-consuming UIs assume a SAST tool's
  output and may not render every field ideally for this tool's kind of
  finding.
- **Global search (v6) is a plain substring match, not a search
  engine** — no ranking, no fuzzy matching, no stemming. A typo or a
  synonym will not match. It is fast and simple because it deliberately
  stays that way.
- **The workspace risk score (v8) is a heuristic composite, not a
  certified risk rating.** It has no relationship to any external
  scoring standard, cannot be compared meaningfully across different
  users/organizations, and a score improving over time could reflect
  real remediation OR could reflect fewer findings being looked for —
  it is not, by itself, evidence that the underlying infrastructure
  actually got safer. Treat it as a rough trend indicator, not an
  audit result.
- **Ticket tracker credentials (v8) are stored in this feature's own
  per-user SQLite database, in plaintext, same as the webhook URL
  (v5) and every other per-user setting in this codebase** — there is
  no separate secrets-encryption-at-rest layer here. Anyone with
  filesystem access to the server already has access to everything
  else in that same database (assessment data, findings, audit log),
  so this isn't a new exposure relative to the rest of this feature,
  but it's also not a hardened credential vault. Use a token/API key
  scoped to the narrowest permission the tracker allows (e.g. a
  GitHub PAT scoped only to `issues:write` on one repo), not an
  admin-level credential.
- **A ticket, once created, is not automatically kept in sync.**
  Closing the GitHub issue or resolving the Jira ticket does nothing
  to the finding's own status in this tool, and vice versa — the link
  is one-way (created once, stored, shown as a clickable reference).
  There is no polling, no webhook-back integration.
- **The dependency-free `.xlsx` writer (v8) supports exactly what a
  combined findings export needs**: one sheet, flat rows, no styling,
  no formulas, no multiple sheets, no formatting. It is not a general
  spreadsheet-authoring library.
- **A per-token IP allowlist (v8) is only as good as the IP address
  the request actually arrives from** — behind a reverse proxy/load
  balancer that doesn't forward the true client IP correctly (or that
  this deployment isn't configured to trust `X-Forwarded-For` from),
  every request could appear to originate from the proxy's own IP,
  making an allowlist either too permissive (if the proxy IP is
  allowlisted, anything behind it passes) or completely unusable (if
  it isn't). Verify what `request.remote_addr` actually resolves to
  in this deployment's specific network topology before relying on
  this as a hard security boundary.
- **The API-token rate limit (v8) is still file-based/SQLite-based and
  single-process**, same caveat as every other rate limiter and
  storage backend in this codebase (v2's network-action limiter, v3's
  AI limiter) — correctness for a single-operator tool, not a claim of
  distributed/multi-instance enforcement.
- **The compliance mapping (v7) cannot classify dynamic scanner/import
  categories precisely.** A `zap_<pluginId>` or `nuclei_<template-id>`
  category only gets a coarse "Vulnerable and Outdated Components /
  Continuous Vulnerability Management" bucket, not the OWASP category
  that specific vulnerability actually represents, because this
  codebase has no template/plugin metadata dictionary to look that up.
  Always check the `coverage` field and the `unmapped_findings` list
  before treating a compliance report as complete.
- **Role-based access (v7) is NOT a multi-user permission system.**
  There is still exactly one data owner per `user_id`. "Viewer" and
  "reviewer" describe what a narrower API TOKEN can do against that one
  owner's own data — there is no second human account, no invited
  collaborator, and a real logged-in session is always full "admin."
  Anyone who can log into the actual account can always mint a new
  "admin" token regardless of what any existing token's role is.
- **API tokens (v7) do not bypass the host application's own login
  gate on this deployment.** Verified empirically: an unauthenticated
  request to this blueprint is redirected to `/login` before reaching
  any of this package's code. A bearer token alone is not sufficient
  for cookie-free external automation today — see api_tokens.py.
- **The weekly digest (v7) does not self-trigger**, exactly like v6's
  recurring schedules — nothing in this process wakes up on a timer.
  An external cron or Cowork scheduled task must call
  `POST /security/api/notifications/digest/send-if-due` on its own
  cadence for the digest to ever actually go out.
- **State-change notifications (v7) only cover the two places in this
  codebase that call `state_machine.transition()`** (confirm-scope and
  the explicit transition route) — if a future feature transitions an
  assessment's state through some other path without also calling
  `notifications.notify_state_change()`, that transition would
  silently not notify. Grep for `state_machine.transition(` when adding
  new state-changing code paths.
- **Retest scheduling (v9) has no built-in escalation.** A reminder
  fires (if enabled) once a due entry is more than 24h since its last
  reminder AND `run-due` is actually called — there's no concept of
  "overdue by N days, escalate to a different channel," no re-notify
  cadence tuning, and no automatic reopening of a finding just because
  its retest deadline passed. A retest that's due and never gets
  performed just sits in the queue indefinitely.
- **Team sharing (v9) grants are per-assessment, not per-organization
  or per-team.** Sharing five assessments with the same colleague means
  five separate grants; there's no group/role template, no bulk-share,
  and no way for the shared user to be notified a new grant exists
  (they'd need to already know to check "Shared with me," or be told
  out of band). There is also no audit view, from the OWNER's side, of
  everything a given shared user has done across multiple assessments
  — the audit log records each action against its own assessment, same
  as every other audit entry in this codebase.
- **A reviewer grant (v9) can review/retest findings but cannot
  configure webhooks, ticket trackers, PDF branding, or anything else
  under that assessment's owner settings** — those all remain
  exclusively reachable through the owner's own `/security/api/settings/...`
  routes, which a shared grant (viewer or reviewer) has no access to
  at all, only the dedicated `/security/api/shared/...` namespace.
- **HMAC webhook signing (v9) protects payload integrity/authenticity
  in transit, not confidentiality** — the payload itself is still sent
  as plain JSON over whatever scheme the URL specifies (use `https://`
  webhook URLs, which this module already accepts, to also get
  transport encryption). Signing proves "this came from someone who
  knows the secret and wasn't altered," not "no one else could read
  it."
- **The PDF branding accent color (v9) only colors title/heading text
  and a thin top bar on page one** — it does not restyle tables,
  finding severity badges (the PDF has no colored badges to begin
  with, unlike the dashboard), page backgrounds, or add a logo image
  (this remains a text-only, dependency-free generator — see the PDF
  section above for the Latin-1-only limitation, unchanged by v9).
- **The bundled audit log in an audit bundle (v10) cannot be
  independently chain-verified in isolation.** `audit.verify_chain()`
  validates the FULL per-user hash chain end-to-end; a copy filtered
  to one assessment_id, as `audit_log.jsonl` inside the zip is, will
  generally show `prev_hash` values that don't match any adjacent
  event WITHIN that filtered file (they point to events from other
  assessments that got filtered out). This is documented plainly in
  the bundle's own `manifest.json` rather than left for the recipient
  to discover by trying to verify it and finding it doesn't check out.
  The full, verifiable chain still lives only in this user's own
  per-account audit log.
- **Public report links (v10) are NOT currently reachable without a
  host-app session on this deployment.** Exactly like v7's API-token
  caveat: `GET /security/public/<token>` is checked by this
  blueprint's own code, which only runs once Flask has dispatched the
  request there — and on the current production deployment, an
  unauthenticated request is redirected to `/login` by the HOST app's
  own login gate before it ever reaches this blueprint. A link handed
  to someone without an account on this system will currently just
  bounce them to a login page. Making this genuinely public requires
  the host application's operator to add a login-gate exemption for
  this one route — a decision and a change outside this package's file
  boundary. The feature is fully implemented and tested (Flask's test
  client bypasses the host's gate, since that gate lives in a
  different file this test suite never loads) so it's ready to work
  correctly the moment that exemption exists.
- **A public link's expiry and revocation are the only access
  controls — there is no per-viewer identity, no view count limit, no
  audit trail of who actually opened it** (this deployment doesn't
  capture visitor identity for an unauthenticated route by design).
  Anyone who obtains the URL (forwarded, screenshotted, bookmarked)
  can view the report until it expires or is revoked — treat a public
  link the same way you'd treat a Google Docs "anyone with the link"
  share: convenient, not access-controlled per person.
- **Finding tags (v10) have no controlled vocabulary, no per-tag
  permissions, and no cross-assessment tag registry** — a tag is just
  a string on one finding. Two different spellings ("prod" vs
  "production") are two different tags with no fuzzy matching or
  suggestion; the filter (`?tag=`) is an exact, case-sensitive match.
  There's no way to rename a tag across every finding that has it in
  one operation — each finding's tags are edited independently via
  `set_tags()`.
- **Data retention (v10) has no legal-hold override, no per-assessment
  "never purge" flag beyond simply not being CLOSED, and no
  notification before a purge happens** — the only safeguards are: the
  CLOSED-only eligibility rule, the dry-run-by-default behavior, and
  the explicit multi-layer confirm requirement (function argument +
  route body flag + browser confirm() dialog). There is no "restore
  from purge" — once `purge_assessment()` runs, that data is gone
  except for the permanent audit-log record that it existed and was
  purged. If you need a real backup/recovery story before enabling a
  retention window, back up `/app/data/security_lab` externally on
  your own schedule; this feature provides none of that itself.
- **Asset inventory (v11) groups by the raw `affected_asset` string,
  with no normalization or reconciliation.** "10.0.0.1", "10.0.0.1:80",
  and a hostname that happens to resolve to the same IP are three
  separate rows, each scored independently, unless every finding
  consistently records the asset the same way. This is a convenience
  aggregation over existing data, not a real CMDB with a canonical
  asset identity.
- **The SMTP email channel (v11) has no delivery guarantee**, exactly
  like v5's webhook — fire-and-forget, no retry, no queue. A transient
  SMTP failure (auth error, connection refused, timeout) means that one
  email is simply lost, counted in the in-memory `failed` stat, and
  never resent. The stats counters
  (`GET /security/api/settings/email/stats`) reset on every process
  restart and are a debugging aid, not a delivery ledger — same caveat
  as the webhook's stats endpoint.
- **SMTP credentials (v11), including the password, are stored in this
  feature's own per-user SQLite database in plaintext** — same posture,
  same caveat, as the webhook URL (v5) and the ticket-tracker
  credentials (v8): no separate secrets-encryption-at-rest layer.
  Anyone with filesystem access to the server already has access to
  everything else in that same database. Use an app-specific SMTP
  credential scoped as narrowly as your provider allows, not a
  general-purpose account password.
- **Ticket status sync-back (v11) is still pull-based, not push-based.**
  Nothing in this app wakes up on its own to poll a ticket's status —
  exactly the same "no background worker" honesty as v6's schedules,
  v7's weekly digest, and v9's retest reminders. A finding's
  `ticket_status` only reflects reality as of whenever
  `POST /security/api/findings/<id>/ticket/refresh-status` (one
  finding) or `POST /security/api/tickets/refresh-due` (all of them)
  was last actually called — by a human clicking the button, or an
  external cron/scheduled task on its own cadence. There is still no
  reverse path where closing a ticket automatically changes the
  finding's own status; a human decides that, same as before v11.
- **Bulk operations (v11) do not add any new capability beyond what
  the equivalent single-finding action already allows** — the batch
  size cap (200) bounds one request's duration, not the total number of
  findings a user could eventually process by calling the endpoint
  repeatedly. A bulk status change to `VERIFIED` still requires
  `actor="human"` and evidence on every individual finding; there is no
  bulk override or bypass of any per-finding rule. Bulk ticket creation
  makes one real outbound API call per finding — creating tickets for a
  large batch at once could hit the ticket tracker's own rate limits,
  which surface as a per-finding `TicketingError` in the results list,
  not a batch-level failure.
- **SLA due dates (v12) are a scheduling convenience, not a certified
  compliance/SLA product.** There is no legal-hold-style override, no
  per-finding "pause the clock" (e.g. while waiting on a vendor patch),
  and no escalation tiering beyond the single digest notification —
  every currently-overdue finding not escalated in the last 24h is
  bundled into one message, there is no "escalate CRITICAL after 1 day,
  HIGH after 3 days" kind of graduated policy. A finding that becomes
  overdue and is never checked (nobody ever calls
  `POST /security/api/sla/escalate-due`) simply sits overdue
  indefinitely with no notification, same "must be explicitly wired to
  a scheduler" honesty as every other run-due/send-if-due endpoint in
  this codebase.
- **Finding comments (v12) have no @mentions, no threading/replies (a
  flat list, oldest first), no edit history, and no email/webhook
  notification when a new comment is added** — a shared reviewer or the
  owner has to actually open the finding to see a new comment; there is
  no push notification for this specific event today (unlike, say, a
  CRITICAL finding or an SLA breach, which do have opt-in
  notifications). A deleted comment's tombstone is visible to anyone
  who can see the thread — deletion removes the TEXT, not the fact that
  a comment once existed there.
- **The Nessus importer (v12) only reads the standard `.nessus` XML
  export format** — Nessus also offers other export types (CSV, HTML,
  etc.) that this importer does not parse; use Nessus's own ".nessus"
  export option specifically. Severity-0 items are always skipped (see
  above) — if a genuinely informational finding matters to your
  workflow, it will not appear via this import path.
- **The Qualys importer (v12) supports the two most portable export
  shapes (CSV and a simplified XML schema), not every report template
  Qualys offers** — this project has no live Qualys account to
  validate against every possible export configuration. If a specific
  Qualys export's column names or XML structure don't match what this
  importer recognizes, rows will be silently skipped (CSV: any row
  missing both a QID/Vuln-ID and a title) rather than producing a
  parse error — check the imported finding count against the source
  report's own count if completeness matters.
- **Full Unicode PDF support (v12) does not implement Arabic/Hebrew
  contextual shaping or the full Unicode Bidi Algorithm** — see
  pdf_writer.py's module docstring for the complete explanation.
  Persian/Arabic/Hebrew text is fully legible and reads in the correct
  right-to-left visual order, but renders as isolated (unjoined)
  letterforms rather than cursive running script — visually different
  from what a shaping-aware renderer (e.g. one using HarfBuzz) would
  produce, though not incorrect or unreadable. Mixed left-to-right and
  right-to-left text on the SAME line is handled with a simple
  per-run reversal heuristic, not the full bidi algorithm — most
  realistic mixed content (an English label followed by a Persian
  phrase, for instance) renders correctly, but pathological or deeply
  nested direction-switching within one line is not guaranteed to
  match what a full bidi implementation would produce. Separately,
  some PDF text-EXTRACTION tools (verified with `pypdf`, a test-only
  dependency) have their own imperfect heuristics for recovering
  reading order from mixed-direction embedded-font text and may not
  always extract a mixed-direction line in the exact original order —
  this is a limitation of the extracting tool's heuristics, not of the
  glyphs this module actually writes to the PDF (verified directly
  against the raw content-stream bytes during development). A
  document switches to the embedded font only when it actually needs
  to — a pure-Latin-1 report is completely unaffected and renders via
  the original Helvetica-only path, byte-for-byte the same as v4–v11.
- **The bundled `DejaVuSans.ttf` font (v12) is embedded in full, not
  subsetted** — every PDF that needs the Unicode path embeds the
  complete ~740KB font program, not just the glyphs actually used.
  This was a deliberate simplicity-over-file-size tradeoff (proper TTF
  subsetting requires rewriting glyf/loca/hmtx tables and recalculating
  checksums, meaningfully more implementation surface for a
  dependency-free hand-rolled generator); a report needing Unicode text
  will be noticeably larger than one that doesn't, but still a normal,
  fully spec-valid, universally-openable PDF file.
- **CVE/EPSS enrichment (v13) depends on two external, third-party-operated
  services this project doesn't control** — no local NVD/EPSS mirror or
  cache database is bundled. Either service being unreachable,
  rate-limited (NVD's public API rate-limits unauthenticated callers
  fairly aggressively), or slow directly affects `enrich_finding()`'s
  latency and success rate. Results are cached on the finding for 24h
  (`cve_enrichment.DEFAULT_CACHE_TTL_S`) to reduce load, but there is no
  offline/air-gapped enrichment path — a deployment with no outbound
  internet access to `services.nvd.nist.gov`/`api.first.org` simply
  cannot enrich, and `enrich_finding()` will raise `EnrichmentError`
  every time rather than silently succeeding with stale/fake data.
- **Duplicate detection (v13) is text-similarity heuristics, not
  semantic understanding** — see dedup.py's module docstring for the
  full honest scope: two differently-worded reports of the truly same
  underlying issue can score below `TITLE_SIMILARITY_THRESHOLD` (0.6)
  and go undetected entirely, and in rare cases two coincidentally
  similar-sounding but genuinely distinct issues on the same
  asset/endpoint could be suggested as a false-positive pair. The
  same-CVE-ID match is the only high-confidence signal; everything
  else is a suggestion for a human to evaluate, never an automatic
  action.
- **MTTR (v13) only measures findings that have actually reached
  REMEDIATED at least once** — a severity bucket with zero such
  findings is omitted from `mttr_by_severity()`'s result entirely
  rather than reported as a misleading 0-day average. A finding that
  regressed and was remediated a second time is measured by its FIRST
  remediation only, which can understate the true remediation effort
  for a finding that bounced back and forth between VERIFIED and
  REMEDIATED multiple times.
- **SIEM export (v13) UDP delivery has no delivery confirmation** —
  this is inherent to UDP itself, not a limitation specific to this
  implementation: `send_syslog()` over UDP reports success (a message
  count) the moment every `sendto()` call completes locally, with no
  way to know whether the collector actually received any of them. Use
  TCP (which does raise `SiemExportError` on a connection/send
  failure) if delivery confirmation at the transport level matters for
  your compliance requirements; even then, TCP send succeeding only
  confirms the bytes reached the collector's TCP stack, not that the
  collector successfully parsed/indexed the CEF content.
- **Risk acceptance (v14) has no automatic escalation or expiry
  enforcement** -- consistent with this app's no-background-worker
  architecture (see the SLA/schedules/digest/retest sections above),
  an acceptance whose `risk_acceptance_expires_at` has passed is NOT
  automatically revoked, does not block any action, and does not
  itself send a notification. It is surfaced via
  `GET /security/api/risk-acceptance/expired` for a human (or an
  external cron/Cowork scheduled task) to act on -- if nobody ever
  checks that endpoint, an expired acceptance can sit indefinitely
  with the finding still flagged "accepted" in the UI.
- **ServiceNow ticketing (v14) credentials are Basic Auth
  username/password, not OAuth** -- ServiceNow supports OAuth 2.0 for
  its REST API, but implementing a full OAuth token-refresh flow was
  judged disproportionate scope for this feature relative to
  Basic Auth, which every ServiceNow instance supports out of the box
  with no additional platform configuration. The password is stored in
  this user's own SQLite settings record, same plaintext-at-rest
  posture as every other credential in this codebase (GitHub token,
  Jira API token, SMTP password) -- see the storage/per-user-isolation
  section above.
- **SBOM import (v14) does not support SPDX** -- only CycloneDX JSON.
  The mainstream SPDX JSON schema does not have a standardized
  embedded-vulnerabilities section the way CycloneDX does (SPDX is
  primarily a component-inventory format; vulnerability data is
  usually layered on top via a separate tool-specific convention, not
  a single interoperable schema), so supporting it meaningfully would
  require picking one specific tool's SPDX extension convention rather
  than the format itself -- deferred rather than done poorly. A CycloneDX
  SBOM with NO embedded vulnerabilities (e.g. one generated by `syft`
  without a paired vulnerability scan) imports as zero findings, which
  is correct behavior, not a bug -- re-run the SBOM tool with its
  vulnerability-scanning step enabled (e.g. `grype` reading a `syft`
  SBOM, or `trivy sbom`) if you need findings out of this importer.
- **The PDF severity bar chart (v14) reuses the same Latin-1/Helvetica
  vs. embedded-Unicode-font switching logic as the rest of
  `pdf_writer.py`** -- severity NAMES (CRITICAL/HIGH/MEDIUM/etc.) are
  always plain ASCII regardless of report content, so the bar chart
  itself never forces a document onto the heavier embedded-font path;
  that switch is still governed entirely by whether any OTHER text in
  the report (an assessment name, a finding title) needs it, unchanged
  since v12.
- **Secrets scanning (v15) WILL produce false positives and can miss
  real secrets (false negatives)** -- it is a fixed set of regex
  patterns, not a trained classifier and not a validity check against
  any issuing service. A random base64-looking string that happens to
  be 40+ characters can trip the generic heuristic pattern (scored
  PROVISIONAL specifically because of this); a real secret in a format
  this scanner doesn't recognize (an internal company token format, a
  custom API key scheme) will simply not be flagged at all. This is a
  supplementary control, not a substitute for a dedicated secrets-
  scanning product (e.g. gitleaks, TruffleHog) or, more fundamentally,
  for never committing real secrets to any file in the first place.
  Redaction is one-way and permanent within this codebase -- there is
  no "reveal full value" path anywhere for a secrets-scan finding, by
  design, even for the account owner.
- **The CI/CD build gate (v15) has no awareness of git commits,
  branches, or pipeline identity** -- it answers one question ("does
  THIS assessment currently have a blocking finding?") with no concept
  of which code change produced which finding. Wiring a specific commit
  or PR to a specific assessment (so the gate reflects that PR's own
  scan results, not some other unrelated assessment's) is entirely the
  calling pipeline's own responsibility -- e.g. creating one assessment
  per PR/branch, or including the assessment ID in the pipeline
  configuration. This package does not create or manage that mapping.
- **The scheduled executive digest (v15) has the exact same no-auto-
  send limitation as v6's schedules, v7's weekly digest, v9's retest
  reminders, and v12's SLA escalation** -- `enabled` + an interval
  alone does NOT make anything happen; something external must still
  call `POST /security/api/digest/send-if-due` on its own cadence
  (cron, a Cowork scheduled task) for the "scheduled" part of
  "scheduled executive digest" to actually be true in practice. This
  package ships the due-check logic, not a running scheduler process.
- **External auditor tokens (v15) do not restrict WHICH assessment(s)
  a viewer can see** -- unlike v10's public report links (scoped to
  exactly one assessment's one report), an auditor token's viewer role
  grants read access to every assessment in this account's workspace,
  the same breadth any other viewer-role API token has always had.
  There is currently no per-token assessment scoping in this codebase
  for ANY token type (auditor or otherwise) -- if an auditor should see
  only one specific assessment, the honest current options are v10's
  public link (one report, but genuinely single-assessment-scoped) or
  a fresh account created specifically for that assessment via v9's
  team-sharing feature, not a v15 auditor token. And, same as every
  other bearer-token feature in this codebase (v7's API tokens, v10's
  public links): AS CURRENTLY DEPLOYED, whether a request carrying
  ONLY this token (no host session cookie) can reach this blueprint's
  code at all still depends on the host application's own login gate,
  which this package does not and cannot modify -- see api_tokens.py's
  module docstring for the full honest caveat.
- **The CISA KEV catalog (v16) can itself be temporarily stale or
  unreachable** -- like NVD/EPSS, this is a live third-party feed this
  codebase does not control the freshness or availability of. A
  `cve_kev=False` result means "not currently listed in the catalog we
  were able to fetch," which is subtly different from "confirmed not
  actively exploited" -- a brand-new exploitation campaign might not
  be in CISA's catalog yet, and a fetch failure silently produces the
  same `False` result as a genuine non-listing (see the module's
  graceful-degradation design above). Treat a KEV flag as a strong
  positive signal when present, not a guaranteed-comprehensive negative
  signal when absent.
- **Regression detection (v16) requires the SAME (category,
  affected_asset, endpoint) tuple to reappear EXACTLY** -- a rescan
  that reports the identical underlying issue with even a slightly
  different endpoint string, or via a different scanning tool that
  categorizes it differently, will NOT be linked as a regression. This
  is the same text-matching honesty limitation dedup.py already
  documents, inherited deliberately rather than solved differently.
  Also: because this module scans the user's WHOLE workspace (not just
  one assessment) for a prior remediation, a very large number of
  historical findings could make `find_regression_candidates()`
  noticeably slower to compute than a single-assessment operation --
  it is still a synchronous, on-demand read (no caching, no background
  index), same posture as v13's dedup scan.
- **The Kubernetes/container importer (v16) supports ONLY kube-bench's
  JSON schema** -- kubescape, Trivy's Kubernetes scanning mode, Polaris,
  and other CIS-benchmark-adjacent tools use different JSON shapes this
  adapter does not parse; uploading their output will fail with a clear
  "no top-level Controls array" error rather than silently producing
  wrong or partial findings. Support for additional tool schemas is
  deferred, not attempted poorly, matching the SBOM importer's own
  "CycloneDX only, not SPDX" precedent from v14.
- **The remediation playbook library (v16) is GENERIC, category-level
  guidance, not a finding-specific remediation plan** -- see
  playbooks.py's own module docstring. A reviewer should always treat
  a playbook-sourced recommendation as a starting point to edit or
  replace, never as a final answer to copy into a client-facing report
  unread. The library is also necessarily incomplete: many finding
  categories (most `nmap_`/`zap_`/`burp_` sub-categories not covered by
  a specific prefix entry, any wholly novel category a future adapter
  introduces) simply have no playbook entry and will continue to have
  an empty remediation_recommendation unless an adapter supplies its
  own, exactly as before this feature existed.
- **GHSA enrichment (v17) has no secondary/optional source to degrade
  to** -- unlike `cve_enrichment.py`'s EPSS/KEV checks, which fall back
  gracefully on failure, a GitHub Advisory API lookup failure (network
  error, non-200, unparseable response, or a withdrawn/nonexistent
  GHSA ID) fails the whole `enrich_finding()` call. This is a
  deliberate choice, not an oversight: there is no lower-priority
  GHSA-equivalent source in this codebase to fall back to, so silently
  producing an empty enrichment would be indistinguishable from "no
  advisory exists" rather than "the lookup failed." Also:
  unauthenticated calls to GitHub's public Advisory API are subject to
  GitHub's (fairly low) unauthenticated REST rate limit, since this
  module does not configure or use an API token — a burst of
  `enrich_due()` calls across many GHSA-tagged findings can exhaust
  that limit before finishing the batch.
- **OpenVEX export (v17) only covers CVE-tagged findings.** A finding
  with a GHSA ID but no `cve_id` produces no VEX statement, even though
  v17 also added GHSA enrichment in the same release -- VEX statements
  are keyed by CVE per the OpenVEX spec's `vulnerability.name` field,
  and this codebase does not attempt to invent a non-standard
  GHSA-keyed VEX extension. When two findings share a `cve_id` but
  genuinely disagree on status (e.g. fixed on one endpoint, still open
  on another), the export reports only the single most urgent status
  across the group -- see `vex_export._dominant_status()` -- which
  means a consumer reading ONLY the VEX document, not this tool's own
  findings list, could underestimate how much of the affected surface
  has actually been remediated. The `not_affected` justification is
  always the same generic default
  (`vulnerable_code_not_present`) rather than a value verified per
  finding, since this codebase has no dedicated justification-capture
  field on a FALSE_POSITIVE finding today.
- **Certificate Transparency subdomain discovery (v17) is exactly as
  complete as public CT logs are** -- a subdomain whose certificate
  predates CT-log requirements, or that only ever appeared under a
  wildcard certificate with no individual SAN entry, will not be
  found. crt.sh also has no formal SLA and can occasionally be slow or
  rate-limited; a failure there is reported as an adapter error, not
  silently treated as "zero subdomains found." Every discovered name is
  purely a passive DNS-name observation from certificate metadata --
  this adapter never connects to any discovered subdomain to confirm
  it's actually live, reachable, or still in use, so a finding here
  means "this name was once certified for this domain," not "this host
  is currently up." A human must explicitly decide whether to add any
  discovered subdomain to the assessment's scope before anything else
  in this tool can act on it.
- **OSV.dev enrichment (v18) has no secondary source to degrade to**,
  same posture as GHSA enrichment (v17) — any lookup failure fails the
  whole `enrich_finding()` call. Its `osv_severity` field is a raw
  CVSS vector string (or a semicolon-joined list of several, if OSV.dev
  published more than one scoring entry), NOT a normalized CRITICAL/
  HIGH/MEDIUM/LOW label — this module deliberately does not compute a
  numeric score from the vector, since that would duplicate `risk.py`'s
  own (already-labeled "simplified, not certified") CVSS logic for a
  field this module has no business owning. `is_valid_osv_id()` is
  deliberately permissive (see the module's own docstring) since OSV ID
  syntax varies across the many source databases OSV.dev aggregates —
  a malformed-looking-but-technically-legal ID is only caught by
  OSV.dev itself returning 404, not by this module's own validation.
- **The DNS security check (v18) does not check DKIM at all** — see
  `adapters/dns_security_check.py`'s own docstring for why (no
  standard, discoverable location without already knowing the mail
  provider's DKIM selector). A domain could have a well-configured
  DKIM setup that this check simply has no way to see, so "no DKIM
  finding" must never be read as "DKIM is fine" — it means "DKIM
  wasn't checked." The SPF/DMARC/CAA checks that DO run only look at
  PRESENCE and specific `all`/`p=` policy keywords, not full RFC
  compliance — a syntactically-present-but-otherwise-broken record
  (e.g. an SPF record with more than the RFC's 10-DNS-lookup limit)
  will not be flagged. This check also depends on a single public
  resolver's (Cloudflare's 1.1.1.1, by `dns_lite.py`'s default) view
  of the domain at query time — a very recently changed record could
  briefly show stale results if that resolver's cache hasn't expired
  yet.
- **Inbound ticket webhooks (v18) may not be reachable end-to-end on
  this specific deployment at all.** This is the most load-bearing
  limitation in this release, not a minor caveat: AI Orchestra's own
  `app.py` has been empirically confirmed (since v7's bearer-token
  work) to redirect any request carrying no valid session cookie to
  `/login` before that request ever reaches this blueprint's code.
  GitHub and Jira send webhook POSTs with no session cookie. Unless the
  host application is separately modified to exempt this feature's
  webhook path from that redirect — a change outside this package's
  one-line-mount-only scope — a real GitHub/Jira webhook delivery will
  simply never arrive at `inbound_webhooks.py`'s routes on THIS
  deployment, no matter how correctly the signature verification and
  ticket-matching logic works (which is fully covered by
  `tests/test_inbound_webhooks.py` at the function and route level,
  calling the routes directly the way a test client can but a real
  external webhook currently cannot). Separately: even where reachable,
  Jira's shared-token scheme (its query string) is inherently weaker
  than GitHub's HMAC-over-body signature, since a query string can end
  up logged by an intermediate proxy — there is no better standard
  option Jira itself offers. And matching is by
  `(ticket_provider, ticket_id)` only, not also by repo/project — if
  the SAME issue number happens to be reused across two different
  GitHub repos both linked into this tool, both would be treated as
  the same ticket (an edge case, since ticket_id today does not store
  which repo it came from).
- **Approval expiry (v17) is opt-in and has no automatic sweep.** An
  approval created without `expires_in_s` behaves exactly as every
  pre-v17 approval always has (never expires). For an approval WITH an
  expiry, nothing proactively transitions it to `EXPIRED` the moment
  its clock runs out -- there is no background worker in this app (see
  the recurring-schedules and digest limitations above for the same
  underlying reason). The `EXPIRED` transition only happens lazily, the
  next time someone calls `decide_approval()` or `consume_approval()`
  against that specific approval after its expiry has passed. An
  expired-but-never-touched-again approval will simply keep showing as
  `APPROVED` (or `PENDING`) in the approvals list until something
  attempts to act on it -- this is a display/staleness quirk, not a
  security gap, since `consume_approval()` itself always re-checks
  expiry before honoring the (stale-looking) status.
- **NIST/ISO compliance mapping (v19) is best-effort, same honesty as
  the OWASP/CIS mapping it extends.** Adding two more frameworks does
  not add any new source of ground truth — every ID still comes from
  this codebase's own curated rule tables, not from an official
  crosswalk published by NIST or ISO. Treat all four framework IDs on
  any given finding as a starting point for a human compliance
  reviewer, not an audit-ready certification. The same dynamic-scanner
  coarse-bucketing limitation noted for OWASP/CIS above (v7) applies
  identically to NIST/ISO for `zap_`/`nuclei_`-prefixed categories.
- **License scanning (v19) only sees what the uploaded SBOM claims.**
  It has no package-registry lookup, no ability to detect a
  mislabeled or missing license declaration in the source SBOM tool's
  own output, and no support for anything other than a single simple
  SPDX license identifier per component — a compound license
  expression (`(MIT OR Apache-2.0)`) is classified `UNKNOWN` rather
  than parsed, since resolving compound expressions correctly (a
  license choice, not a fixed fact) is a genuinely different problem
  than classifying a single identifier.
- **The public status page (v19) inherits v10's public-link
  reachability caveat in full.** Whether `GET /security/public/<token>`
  is actually reachable without a host-app session on this specific
  deployment depends entirely on AI Orchestra's own login gate in
  `app.py`, which this package does not modify — see the "Inbound
  ticket webhooks" and original v10 public-link entries above for the
  same underlying limitation. Additionally, a status link reveals that
  an assessment with N findings of a given severity mix exists at all
  to anyone who has the URL — that URL itself is a bearer credential
  (same as every other token in this codebase); losing control of the
  link means losing control of who can see those aggregate counts
  until the link is revoked.
- **Asset criticality (v21) is entirely self-reported and exact-string
  matched**, same limitation `attack_path.py` already discloses for
  its own asset matching: `"10.0.0.1"` and `"10.0.0.1:80"` are
  different asset keys and can be tagged independently (and
  inconsistently) by a human who doesn't realize they're the same
  host. There is no verification that a tag is accurate — nothing
  stops someone from mis-tagging a genuinely critical asset as
  `development` (whether by mistake or to suppress its contribution to
  the workspace score), and the risk score has no way to detect that.
  Treat the criticality-weighted score as reflecting what a human
  BELIEVES about their assets, not an independently verified fact.
- **GitHub Code Scanning push (v21) inherits SARIF export's own
  fidelity limitations in full** (see the SARIF section above) — the
  document being pushed uses file-path-shaped fields for network/
  infrastructure findings, which GitHub's code scanning UI (built
  primarily for SAST tools) may not render ideally for every field.
  Pushing does not change SARIF's own content, only its delivery
  mechanism. Also: GitHub's SARIF upload API caps the compressed
  payload at 10MB — a very large assessment's SARIF document could
  exceed that and be rejected by GitHub outright; this module does not
  pre-check size or attempt to split a push across multiple calls.
- **Mobile scan import (v21) reads three MobSF report sections and
  nothing else** — `binary_analysis`, `trackers`, `certificate_analysis`,
  `network_security`, and `firebase_analysis` are all present in a
  typical MobSF report and are NOT read by this module at all,
  regardless of what they contain. A clean mobile_scan import result
  means "nothing in the three sections this module reads," not "MobSF
  found nothing wrong with this app." The `mobile_code` category's
  compliance mapping (`compliance.py`'s `mobile_` prefix fallback) is a
  coarse misconfiguration bucket even when the underlying finding
  carries a specific CWE ID — this codebase has no CWE-to-OWASP
  crosswalk table, same limitation already disclosed for dynamic
  scanner categories (v7).
- **The Mermaid diagram (v21) is the one deliberate exception to this
  codebase's otherwise fully self-contained, no-external-script
  dashboard.** Every other line of JavaScript this feature ships is
  inlined in `security_lab.py`'s own HTML response — Mermaid.js is the
  first (and, as of v21, only) dependency loaded from a third-party
  CDN (`cdn.jsdelivr.net`), and only at the moment a user opens the
  attack path panel, never on initial page load. If this deployment's
  network policy blocks that CDN, or the server has no outbound
  internet access at all, the diagram silently fails to render and the
  text-based stage/chain lists (built from identical underlying data)
  remain fully functional — but be aware this is now a real, if small,
  browser-side dependency on a domain outside this deployment's own
  control, unlike everything else in this codebase.
- **The retest digest (v19) does not self-trigger**, exactly like
  every other `*_if_due` mechanism in this codebase (v6 schedules, v7
  weekly digest, v9 per-finding retest reminders, v12 SLA escalation,
  v15 executive digest). An external cron or Cowork scheduled task must
  call `POST /security/api/retest-digest/send-if-due` on its own
  cadence for the digest to ever actually go out on a schedule; enabling
  it in settings alone does nothing by itself.
- **IaC scanning (v20) covers exactly five resource types and nine
  checks, on two formats, for one cloud provider's resource
  vocabulary (AWS-shaped Terraform/CloudFormation types only — no
  Azure/GCP resource types at all).** This is not a Checkov/tfsec/
  cfn-lint replacement: no policy-as-code engine, no custom rule
  authoring, no HCL parsing (a raw `.tf` file is rejected — Terraform
  input must already be `terraform show -json` output), and no
  attempt to walk Terraform child modules beyond one level deep. A
  resource type or misconfiguration pattern not in this module's
  curated table is silently not checked, not flagged as "unknown" —
  always treat a clean IaC scan result as "nothing THIS module's nine
  checks caught," not "this infrastructure is safe."
- **Container image scanning (v20) trusts Trivy's/Grype's own
  vulnerability database and severity judgment entirely** — this
  module does no independent verification of a reported CVE, no
  reachability analysis (a vulnerable package that's present but never
  actually invoked by the running application is reported identically
  to one that is), and no deduplication against findings already
  created by `sbom_importer.py`/`osv_enrichment.py` from a
  vulnerability-scanning angle on the same underlying dependency —
  uploading both an SBOM vulnerability report and a Trivy/Grype scan
  of the same image can produce two separate findings for the same
  underlying CVE, since this codebase's dedup detection (v13) matches
  on category/asset/title similarity, not on cross-tool CVE identity.
- **The internal scheduler (v20) has a real, non-hypothetical
  duplicate-notification risk on a multi-worker deployment.** If this
  app's WSGI server runs more than one worker process
  (`gunicorn -w N`, N>1) and `enable_scheduler=True` is passed to
  `mount_security_lab()`, each worker process starts its OWN
  background thread. The filesystem-based heartbeat
  (`scheduler._should_run_tick_now()`) reduces but does NOT eliminate
  the resulting duplicate-fire window — it is the same "single-
  operator tool, not a distributed lock" caveat this codebase already
  applies to its rate limiter and SQLite storage, not a new class of
  risk, but it is a real one for this specific feature (duplicate
  webhook/email notifications, not duplicate findings or state
  corruption — the underlying `*_if_due()` functions' own interval
  gates still prevent unbounded duplication, just not perfectly
  synchronized duplication at the moment a gate is about to open). If
  this deployment runs multiple gunicorn workers, prefer the existing
  external-cron-based `send-if-due` routes over the internal scheduler
  — that approach has no multi-worker duplication risk at all. Verify
  this deployment's actual worker count (`ps aux | grep gunicorn`
  inside the container, or check the process's own startup command)
  before enabling.
- **The attack path graph (v20) is a prioritization aid, not a
  validated attack chain, and its asset-matching is exact-string, not
  semantic.** `"10.0.0.1"` and `"10.0.0.1:80"` are treated as
  different assets and will never be linked, even though a human
  analyst would recognize them as the same host — this module does no
  asset normalization or identity resolution (deliberately not
  integrated with v11's `asset_inventory.py` in this version, to keep
  the linking rule simple enough to audit by inspection). Stage
  classification is a curated keyword table (`_STAGE_KEYWORD_RULES`),
  not a verified attacker-behavior model — an unrecognized category
  falls back to "exposure" (or "impact" if CRITICAL) rather than being
  dropped, so every finding always appears in the graph, but that
  placement is a guess when no keyword matches. Only ADJACENT stages
  are linked (recon→exposure→vulnerability→credential_exposure→impact,
  one hop at a time) — a real attack that skips a stage (e.g. straight
  from recon to impact) has no direct edge in this graph. Most
  importantly: an edge existing means two findings share an asset and
  sit in adjacent stages, nothing more — it is NOT proof that chaining
  them is actually exploitable in practice, and this module performs
  no exploitation, no proof-of-concept validation, and no attempt to
  confirm any chain is real.
- **Live AWS scanning (v22) covers exactly three IAM actions against
  exactly two AWS services** (S3 bucket ACLs, EC2 security groups) —
  IAM policies/roles, CloudTrail, GuardDuty, Config, RDS/Lambda/EKS/VPC
  configuration, and every other AWS service are entirely unscanned.
  Only the single region configured in settings is scanned for EC2; S3
  bucket ACL public-exposure checks look only at the ACL grant
  mechanism, not bucket policies or account-level Block Public Access
  settings, both of which can independently make a bucket public or
  private regardless of what its ACL says — a bucket with a
  restrictive ACL can still be public via its bucket policy, and this
  module would report it clean.
- **The remediation PR feature (v22) does not patch code** — see the
  dedicated v22 additions entry above for the full explanation; the
  short version is that this codebase cannot read the target
  repository's source at all, so the PR it opens contains guidance, not
  a fix.
- **Workspace team access (v22) still shares one physical storage
  location per owner user_id** — a workspace grant does not create
  separate storage, quotas, or isolation levels; it is purely an
  additional access-control check layered on top of the exact same
  single-owner SQLite-per-user model every other feature in this
  codebase already uses. Revoking a workspace grant takes effect
  immediately for new requests but does not retroactively undo
  anything the member already read or wrote while the grant was active
  (no feature in this codebase does that — same as v9's per-assessment
  share revocation).
- **pcap analysis (v22) recognizes a small, fixed, curated set of
  plaintext protocols and credential markers** — see the dedicated v22
  additions entry above. A capture using an unrecognized port for a
  plaintext protocol, a credential scheme other than HTTP Basic Auth or
  FTP USER/PASS, or a TLS-wrapped connection carrying a plaintext
  protocol underneath (TLS termination proxies, STARTTLS before
  upgrade) will not be flagged — absence of a pcap finding is not
  evidence the capture contains no exposed credentials, only that none
  of this module's specific, disclosed patterns matched.
- **Live GCP scanning (v23) covers exactly two GCP services and a
  narrow slice of each** (Cloud Storage bucket IAM bindings, Compute
  Engine firewall rules) — IAM policies beyond the two storage bindings
  checked, Cloud Audit Logs, GKE, Cloud SQL, Cloud Functions, and VPC
  Service Controls are entirely unscanned, and only one project (the
  one the configured service account belongs to) is scanned per run.
  Requires the optional `cryptography` package to be installed on this
  server (see the v23 additions entry above and DEPLOYMENT.md) — every
  other feature in this codebase needs no PyPI dependency at all.
- **Subdomain takeover detection (v23) never confirms an actual
  takeover — every match is an unverified candidate.** This adapter
  checks only whether a CNAME's target matches a curated list of
  ~25 known-vulnerable-when-de-provisioned hosting/SaaS provider DNS
  suffixes; it cannot and does not check whether the underlying
  resource is actually de-provisioned (that would require an HTTP
  request to the subdomain or the third-party provider, which this
  version deliberately does not make, staying purely passive DNS). A
  subdomain still actively and legitimately hosted at one of these same
  providers produces an IDENTICAL match — only a human checking the
  actual destination resource can distinguish a real risk from a normal,
  still-owned integration. The fingerprint table itself is curated and
  will miss providers not on the list.
- **GitHub Dependabot import (v23) only imports `state=open` alerts by
  default and only the first 100 (GitHub's own per-page maximum) — a
  repository with more open alerts than that will need the import
  re-run after triaging some on GitHub's side to see the rest.** This
  module does not independently verify GitHub's own CVE/severity
  assignment, and does not import GitHub's other alert types (Code
  Scanning alerts, Secret Scanning alerts) — only Dependabot.
- **Attack surface drift (v23) tracks changes in an assessment's OWN
  recorded findings, not an independent live re-scan of the target.**
  A "new asset" means a new `affected_asset` value appeared among this
  assessment's findings (e.g. because a scan/import added it) — it does
  NOT mean this module went and checked the actual target itself. A
  "removed" asset/endpoint means only that no current finding
  references it anymore (which can happen from a finding being deleted
  or a re-import producing a slightly different set), not confirmation
  that the asset is actually gone in reality. The scheduler-tick
  integration checks every assessment on the scheduler's own interval
  with no separate configurable cadence of its own — this is safe
  because the check is idempotent (a no-op, no finding created, no
  baseline rewrite) whenever nothing has actually changed, unlike the
  digest/reminder mechanisms it runs alongside, which each need their
  own cadence specifically because sending a duplicate notification
  (not just recomputing a comparison) is the thing being guarded
  against.
- **Live Azure scanning (v24) covers exactly two Azure services and a
  narrow slice of each** (Storage Account public-access/TLS settings,
  NSG rules), same scope-narrowness caveat as v22's AWS/v23's GCP
  scanning. `allowBlobPublicAccess` flags PERMISSION, not a CONFIRMED
  public container — confirming an actual public container needs a
  separate, more sensitive, container-level call authenticated with the
  storage account's own access key, which this module does not make or
  ask for.
- **Real automated cloud remediation (v24) only covers THREE curated,
  reversible actions** — making an S3 bucket's ACL private, removing
  public IAM bindings from a GCS bucket, disabling an Azure storage
  account's public blob access. It does NOT remediate network/firewall
  rules of any provider (revoking a live security-group/NSG/firewall
  rule risks breaking legitimate traffic in a way a storage/IAM toggle
  does not — deliberately left out of this version), does not support
  bulk/batch remediation (one approval authorizes exactly one target),
  and implements no "undo" of its own — reversing a remediation (if an
  operator later decides the public access was actually wanted) is a
  manual step in the cloud provider's own console/API, by design. The
  two-person approval's "two people" claim is honesty-dependent, not
  cryptographic — see the existing caveat about `approvals.py`'s
  self-attested `decided_by` names above; this feature inherits that
  limitation unchanged, it does not add a new one.
- **Live Kubernetes scanning (v24) implements exactly THREE curated
  live-config checks, not kube-bench's ~100 CIS controls** — running
  the actual CIS Kubernetes Benchmark live remains out of scope for this
  version (that stays `adapters/k8s_importer.py`'s job, against an
  uploaded report). Does not inspect Secrets, ConfigMaps, Ingress
  resources, Pod Security Admission labels, or admission webhook
  configuration, and does not paginate beyond one page of
  pods/bindings/policies/namespaces for very large clusters.
- **Live Tenable.io / Qualys pull (v24): Tenable.io's result granularity
  is coarser than every other importer in this codebase.** Because it
  calls the aggregate Workbenches endpoint rather than a per-host
  endpoint, one finding here can represent MULTIPLE affected hosts
  collapsed into a single plugin-level row (`affected_asset` reads like
  `"4 asset(s)"`, not a specific hostname) — unlike every other
  live-scan module in this codebase, which produces one finding per
  specific affected resource. Qualys's live pull does not implement
  Qualys's real, more deeply-nested Host List Detection XML schema (see
  the v24 additions entry above) — a Qualys account whose actual export
  schema differs meaningfully from the simplified shape assumed here may
  silently import fewer findings than actually exist. Neither vendor
  integration paginates beyond one API page of results.
