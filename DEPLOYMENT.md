# Deployment — AI Orchestra Security Lab v39

This is an **upgrade package on top of v1–v38**, still fully
non-destructive: it overwrites `security_lab.py` and
`orchestra_security/` in place at the same `/app` locations previous
versions used (adds every v25–v39 module — see CHANGELOG.md's v25–v39
entries for the full per-version list — and updates several existing
ones, notably `compliance.py`, `aws_scan.py`/`azure_scan.py`/`gcp_scan.py`,
`adapters/tls_inspector.py`, and `security_lab.py` itself). If you
haven't deployed a previous version yet, this package is also a
complete standalone install (v39 is a superset, not a diff).

**v39 adds three live modules** — `mail_forwarding_audit.py` (mailboxes that silently forward mail outside the organisation, and rules that hide payment / password / security-alert mail — Google Workspace and Microsoft 365), `snapshot_exposure_audit.py` (disk snapshots, database snapshots and machine images that anyone or an untrusted account can restore — AWS, Azure, GCP) and `git_history_secrets_scan.py` (secrets ever committed to the connected GitHub repository, including ones already deleted from the code). No new credential. Of the four modules requested for v39, the admin-console MFA-enforcement audit was not built (see CHANGELOG).

**v38 adds three live modules** — `resource_tagging_audit.py` (which cloud resources have no owner / miss required tags, per resource type with compliance %), `serverless_permission_audit.py` (Lambda / Cloud Functions running with admin, privilege-escalation or wildcard permissions, the default service account, or public invocation) and `credential_age_audit.py` (API keys and secrets older than the rotation limit, never expiring, or expired but not removed — across AWS, Microsoft 365, GCP, GitHub and every credential stored in Security Lab). No new credential. Of the four modules requested for v38, the CDN/WAF cache-poisoning configuration check was not built (see CHANGELOG).

**v37 adds two live modules** — `cloud_logging_audit.py` (is there an audit trail, and is it kept long enough: CloudTrail / VPC flow logs / Azure Activity Log export / GCP Data Access logs and retention) and `thirdparty_app_audit.py` (external OAuth apps with access to Google Workspace / Microsoft 365 data, per app, across all users) — and fixes v30's Google OAuth-grant check, which returned a false clean result. No new credential; the Google side needs one more domain-wide-delegation scope (see below). Of the four modules requested for v37, the stale privileged-access review and the container image layer secrets scan were not built (see CHANGELOG).

**v36 adds the DMARC aggregate-report analyzer** (`dmarc_report_analyzer.py`):
collects your rua= reports from Gmail over IMAP (read-only, Gmail App
Password) or by upload, and tells you per sending server how much mail
passes SPF/DKIM alignment and whether you are ready for p=quarantine /
p=reject. One new stored secret (the App Password, per user, never
echoed). One new scheduler job (collect only, when enabled).

**v35 adds four live modules** — `cicd_audit.py` (GitLab CI / CircleCI /
Jenkins: hardcoded secrets in pipeline definitions, unmasked/unprotected
variables, secrets passed to fork PRs, anonymous Jenkins access),
`email_policy_audit.py` (whether DMARC/SPF actually ENFORCE),
`ct_monitor.py` (new certificates on undeclared subdomains or from
unexpected CAs) and `k8s_netpol_audit.py` (NetworkPolicies that are
default-allow in practice) — plus 10 routes, 4 Reports-view panels
(inside the existing groups) and `compliance.py` entries. New stored
secrets: the GitLab / CircleCI / Jenkins API tokens, per user, never
echoed back (same convention as every other credential here).
**From v35 on, deploy through the build source** — see "Deploy steps".

**v34 is UI-only** — the dashboard adopts the main chat's shared design
tokens and the Reports view is grouped into collapsible domains (see
"Dashboard look and the shared design tokens" below). Only
`security_lab.py` changes. **It is meant to be deployed together with the
main app's `ui_tokens.py` + `ui_tokens.css` (and the matching `app.py`),
which are NOT in this zip** — without them the dashboard simply keeps its
original palette.

**v33 adds four live modules** — `iac_drift_scan.py` (Terraform state vs.
live AWS/GCP/Azure), `k8s_rbac_audit.py` (RoleBinding/ClusterRoleBinding
over-permission), `lookalike_domain_monitor.py` (look-alike/phishing
domains, DNS + RDAP registration date) and `dockerhub_exposure_scan.py`
(anonymously-pullable Docker Hub repos) — plus 8 routes, 4 Reports-view
panels and 3 `compliance.py` prefix entries. **No new secret is stored**:
drift and RBAC reuse the AWS/GCP/Azure/Kubernetes credentials already
configured, and the other two need no credential at all. The one new
permission requirement is on the Kubernetes token (see "Live Kubernetes
RBAC over-permission audit" below).

**v32 itself is UI-only**: one static, informational card on the main
`/security` dashboard pointing users to the separate AI Orchestra Live
English Coach Chrome extension (see "Live English Coach discoverability
card" below). It only changes `security_lab.py`'s page HTML — no new
module, route, setting, environment variable, or dependency.

**Only ONE of the versions folded into this package needs an `app.py`
change**: v26's OAuth/SSO login (see "SSO/OAuth login" below) — every
other feature, including all four v31 additions, v32's dashboard
card, all four v33 and all four v35 modules, works with the mount
call you're already running (with or without v20's
`enable_scheduler=True`) unchanged.

**No new PyPI dependency at all in v32–v39.** **No new REQUIRED PyPI dependency in v31** — `cryptography` (optional
since v23, needed for live GCP scanning) is now ALSO used, still only
when the corresponding feature is actually invoked, by
`cloud_native_findings.py`'s GCP SCC pull, `public_db_exposure_scan.py`'s
GCP Cloud SQL check, and `adapters/tls_inspector.py`'s weak-signature/
weak-key checks — every import is local/lazy, never at module load
time, so the app starts and every other v31 feature works fine with
`cryptography` absent (`cloud_native_findings.py`'s AWS/Azure providers
and `public_db_exposure_scan.py`'s AWS RDS check need it not at all;
`adapters/db_exposure_probe.py`'s Redis/MongoDB probe and
`vuln_feed_import.py`'s Snyk pull use only the Python standard library
`socket`/`http.client`/`json`).

**Read this before deploying if you have existing v1/v2 data you want
to keep**: v3 switched the storage backend from one-JSON-file-per-record
to SQLite. If you're upgrading straight from v1/v2 (skipping v3–v20),
existing data is still NOT migrated automatically — see "Migrating
existing v1/v2 data" below.

## IMPORTANT — note on this zip's internal layout

Like the v9–v38 release zips, this one has NO wrapping top-level
folder — extracting it lands `security_lab.py`, `orchestra_security/`,
and `tests/` directly wherever you extract to. If you extract straight
into `/app`, the files are already in their final place; a subsequent
`cp -r some-wrapper-folder/... .` step will correctly fail with "No
such file or directory" — that's expected, not a problem; just skip
straight to the verification step below.

v25–v39 introduce NO new browser-side dependency (v21's Mermaid.js CDN
lazy-load remains the only one).

## Test results (run before packaging)

```
python3 -m py_compile security_lab.py orchestra_security/*.py orchestra_security/adapters/*.py tests/*.py
-> COMPILE OK

python3 -m pytest tests/ -q
-> 2119 passed, 5 skipped (2124 total, up from 2087 in v38 -- the 37
   new tests are v39's test_mail_forwarding_audit.py, test_snapshot_exposure_audit.py and test_git_history_secrets_scan.py)
   (5 skip only for two test-only optional extras this package itself
   doesn't need -- `pip install pypdf openpyxl` un-skips them; every
   v31–v39 test runs and passes with just `cryptography` installed -- see
   "Optional dependencies" below)
```

Also verified: Flask blueprint mounts cleanly into a fresh `Flask(__name__)`
app (268 routes registered, up from 259 in v38) and serves `/security` (200)
and `/security/api/defaults` (200) in a test client.

## Required environment variables

None are strictly required — every setting has a safe default:

| Variable | Default | Purpose |
|---|---|---|
| `SECURITY_LAB_DATA_DIR` | `/app/data/security_lab` (or `./data/security_lab` outside a container) | Where per-user data is stored. |
| `SECURITY_LAB_WEBHOOK_URL` | unset (no notifications) | (v5) Fallback CRITICAL-finding webhook URL. |
| `ZAP_API_HOST` | `127.0.0.1` | (v5) Host for a local OWASP ZAP daemon, if running one. |
| `ZAP_API_PORT` | `8080` | (v5) Port for the above. |
| `ZAP_API_KEY` | unset (no key sent) | (v5) API key for the ZAP daemon, if required. |
| `SECURITY_LAB_OAUTH_GOOGLE_CLIENT_ID` / `_CLIENT_SECRET` | unset (Google sign-in unavailable) | (v26) Google OAuth2 app credentials — see "SSO/OAuth login" below. |
| `SECURITY_LAB_OAUTH_GITHUB_CLIENT_ID` / `_CLIENT_SECRET` | unset (GitHub sign-in unavailable) | (v26) GitHub OAuth2 app credentials — see "SSO/OAuth login" below. |

v27–v39 add no new environment variables (v26's four OAuth
client-credential variables above, deployment-wide rather than
per-user since there is by definition no authenticated user yet at
login time, remain the most recent addition to this table).
Azure/Kubernetes/Tenable/Qualys/Cloudflare/HIBP/GitHub/Slack/
PagerDuty-Opsgenie/Linear/Google-Workspace/M365 credentials are all
per-user, configured through the dashboard (stored the same way every
other credential in this codebase already is).

## Optional dependencies / optional local services (not installed by this package, not required)

Same list as v15–v23 (defusedxml, nmap, nuclei, ZAP daemon,
pypdf/openpyxl test-only, `cryptography`) — v24–v30 add NO new one,
though `cryptography`'s set of features that need it grew (see above).
Outbound network calls v25–v30 add, all explicit and human-initiated
(a "Run scan now"/"Pull..." click, or an automatic CRITICAL/HIGH
finding notification once a provider is configured): AWS Cost
Explorer, Cloudflare API, HaveIBeenPwned, GitHub REST API (org
security + Actions workflow contents), PagerDuty/Opsgenie, Linear,
Slack (both the outbound webhook poster and, new since v29, the
workspace-scan Web API), RDAP (`rdap.org`, domain expiry), and Google
Workspace Admin SDK / Microsoft Graph. v33 adds: Docker Hub's public
API (`hub.docker.com`, anonymous GETs), more DNS A/MX queries to the
public resolver and RDAP lookups (look-alike monitoring — outbound UDP
53 must be allowed from the container), and the Kubernetes API's RBAC
list endpoints. v35 adds: the GitLab API (gitlab.com or your own
instance), the CircleCI API (circleci.com), your Jenkins (the URL you
configure; one request deliberately WITHOUT credentials, to test
anonymous access), crt.sh, DNS TXT queries (DMARC/SPF), and the
Kubernetes networkpolicies/pods/namespaces lists. v36 adds: IMAP over TLS
to imap.gmail.com:993 (DMARC report collection) and reverse-DNS (PTR)
lookups of report source IPs.

No packages are installed on the production server by this delivery.

## Deploy steps

**From v35 on, deploy THROUGH THE BUILD SOURCE, not with `docker cp`.**
Since 2026-10-03 `/opt/ai-orchestra` is a verified mirror of the running
app (see its BUILD_SOURCE_SYNC.md), the image is built from it with locked
package versions, and all runtime data lives on volumes (`/data` and
`/app/data`). Copying files straight into the container would bring back
the drift that sync removed: the next rebuild would silently undo them.

```bash
# 1. From your own machine, upload the zip
scp ai-orchestra-security-lab-v39.zip root@<SERVER_IP>:/root/

# 2. On the server: back up exactly the files this release replaces, and
#    tag the current image so a rollback is one command
ssh root@<SERVER_IP>
cd /opt/ai-orchestra
tar czf /root/build-source-before-v39.tar.gz security_lab.py orchestra_security tests CHANGELOG.md DEPLOYMENT.md
docker tag csai-ai-orchestra:latest csai-ai-orchestra:pre-v39

# 3. Extract into the BUILD SOURCE (no wrapping folder in the zip)
python3 -c "import zipfile; zipfile.ZipFile('/root/ai-orchestra-security-lab-v39.zip').extractall('/opt/ai-orchestra')"

# 4. Build the image from it (locked versions; ~10 s with the layer cache)
cd /opt/csai && docker compose build ai-orchestra

# 5. Recreate only this service (~20 s downtime; data stays on its volumes)
docker compose up -d --no-deps ai-orchestra

# 6. Confirm it came back up cleanly, from the new code
docker logs --tail 50 csai-ai-orchestra-1
docker exec csai-ai-orchestra-1 grep -c wireGitHistorySecrets /app/security_lab.py   # expect >= 1
```

**Verified on `csai-ai-orchestra-1` itself, 2026-09-12**: this exact
sequence was run for the actual v24→v30 upgrade (the running container
was on v24 beforehand — `security_lab.py` had no `v25`+ marker and
`orchestra_security/` held 75 files; after this deploy it holds 118,
`security_lab.py` matches the packaged copy byte-for-byte, and
`GET /security` returns HTTP 200 post-restart with a clean startup log,
no import/mount errors). This container's image has no `ps` binary, so
step 5's file-existence check above is the reliable verification method
here — see "The internal scheduler" section below for the working
alternative to `ps aux | grep gunicorn` if you need the worker count.
The same container already has Flask 3.1.3 and `cryptography` 50.0.0
installed, so every v31 feature — including the `cryptography`-gated
GCP SCC pull, Cloud SQL check, and `tls_inspector` weak-signature/
weak-key checks — works immediately post-restart with no extra
`pip install` step.

**v32 verified on `csai-ai-orchestra-1` itself, 2026-09-30**: the
container was running exactly v31 beforehand (`security_lab.py` md5
matched the packaged v31 copy; saved as `/app/security_lab.py.v31.bak`
before extracting). After steps 3–7 above: `security_lab.py` matches
the packaged v32 copy byte-for-byte, gunicorn came back up with the
internal scheduler started and no import/mount errors, public
`https://<your-domain>/security` returns 302 → `/login` (unauthenticated,
as before) and `/login` returns 200, and the logged-in `/security` page
rendered from the deployed file contains the English Coach card in the
left column, before `detailPane` (the check under "Post-deploy smoke
check" below). The one warning in the startup log, an OpenAI model
discovery 401 `invalid_api_key` from the main `ai_orchestra` app, is
pre-existing (logged since 2026-08-07) and unrelated to Security Lab.

**v33 verified on `csai-ai-orchestra-1` itself, 2026-09-30**: the
container was running exactly v32 beforehand (`security_lab.py` and
`compliance.py` md5 matched the packaged v32 copies; both saved as
`*.v32.bak` in step 4a). After steps 3–7: `security_lab.py`,
`compliance.py` and the new modules match the packaged v33 copies
byte-for-byte; gunicorn came back up with the internal scheduler started
and no import/mount errors (the only log warning is the pre-existing,
unrelated OpenAI 401 noted above); public `/security` → 302 `/login` and
`/login` → 200 as before. Rendered from the deployed code inside the
container with a throwaway data dir (no real data touched): 232 routes;
the logged-in page contains all four v33 panels and v32's English Coach
card; a real Docker Hub run against the public `docker` namespace
returned 200 with Docker Hub's true total (419 public), the listing
correctly marked as capped, and an exact name in "Must be private"
(`whalesay`, last updated 2015 — outside the visible 100) still found via
the direct lookup; DNS (UDP 53 to 1.1.1.1) and RDAP both work from the
container; the RBAC and drift routes return clear 400 errors without
credentials / with an invalid state. IaC drift and the RBAC audit were
NOT exercised against a real cloud account or cluster (no credentials
configured on this deployment) — see "Post-deploy smoke check" for the
steps.

## Migrating existing v1/v2 data

Only needed if upgrading a deployment with existing v1/v2 data that
hasn't already been migrated for an earlier version:

```bash
docker exec csai-ai-orchestra-1 python3 -m orchestra_security.migrate_to_sqlite
```

## One-time `app.py` mount (apply this yourself, separately — only if not already applied)

```python
from security_lab import mount_security_lab
mount_security_lab(app, router=orch.router)
# or, if you enabled v20's internal scheduler:
# mount_security_lab(app, router=orch.router, enable_scheduler=True)
```

That is the ONLY change this feature requires in `app.py` for v25,
v27, v28, v29, and v30. v26 is the one exception — see "SSO/OAuth
login" below for the additional one-time change it needs.

## The internal scheduler (v20, optional, OFF by default)

**Read `orchestra_security/scheduler.py`'s full module docstring
before enabling this — it documents a real multi-worker duplicate-
notification risk, not boilerplate.** To enable, change the mount
call to:

```python
from security_lab import mount_security_lab
mount_security_lab(app, router=orch.router, enable_scheduler=True)
# optionally also: scheduler_interval_s=300  (default: 5 minutes)
```

Once enabled, a background thread inside this SAME process
periodically calls every existing `*_if_due()` mechanism (v6
schedules, v7 weekly digest, v9 retest reminders, v12 SLA escalation,
v15 executive digest, v19 retest digest, and — new in v23 — attack
surface drift checking) for every known user — no external
cron/Cowork scheduled task is needed for those seven mechanisms once
this is on. The v23 drift check has no separate cadence setting of its
own (see SECURITY_MODEL.md) — it just runs on the scheduler's own tick
interval and is a no-op when nothing has changed. **Before enabling on this deployment specifically,
check whether `csai-ai-orchestra-1` runs a single gunicorn worker or
multiple** — multiple workers each start their own scheduler thread,
and while this module includes a best-effort cross-worker de-dup
heartbeat, it is not a true distributed lock (see SECURITY_MODEL.md's
limitation entry). If this deployment runs multiple workers, the safer
choice is to leave `enable_scheduler` off and keep using the existing
external-cron-based `send-if-due` routes for all six mechanisms,
exactly as before v20.

**How to actually check the worker count on THIS image**: this
container's image has no `ps` binary (`docker exec csai-ai-orchestra-1
ps aux | grep gunicorn` fails with "executable file not found in
$PATH" — found while verifying the v30 deploy below, not a hypothetical).
Two commands that do work instead:
```bash
# Count "Booting worker" lines since the most recent "Starting gunicorn"
# in the logs -- one line per worker booted at last startup/restart.
docker logs csai-ai-orchestra-1 2>&1 | tail -200 \
  | awk '/Starting gunicorn/{buf=""} {buf=buf"\n"$0} END{print buf}' \
  | grep -c 'Booting worker'

# Or, more directly, from inside the container (python3 IS present):
docker exec csai-ai-orchestra-1 python3 -c \
  "import os; print(len([p for p in os.listdir('/proc') if p.isdigit()]))"
# (rough proc-count sanity check only -- the log-grep above is the
# authoritative source of the actual gunicorn worker count)
```

**Verified state on `csai-ai-orchestra-1`, checked 2026-09-12**: the
scheduler is already `enable_scheduler=True` in production (its
startup log line reads `security lab internal scheduler started
(interval=300s)`), and the log-grep command above confirms exactly
**1** gunicorn worker booted at the last restart (`gthread` worker
class, no `-w N` flag in this deployment's gunicorn invocation) — so
the multi-worker duplicate-notification risk described above does NOT
currently apply here. Re-run the check above after any change to this
deployment's gunicorn worker count (e.g. adding `-w N`) before assuming
this still holds.

## IaC security scanning (v20, optional)

In the Import panel, pick `iac_scan`. For Terraform, upload the output
of `terraform show -json <planfile> > plan.json` (NOT a raw `.tf`
file) with format `terraform-plan-json`; for CloudFormation, upload
the raw template JSON with format `cloudformation`. Nine checks across
S3 buckets, security groups, RDS instances, IAM policies, and
CloudTrail trails — see CHANGELOG.md for the full list.

## Container image vulnerability scanning (v20, optional)

In the Import panel, pick `container_scan` and upload a Trivy
(`trivy image --format json ... > report.json`) or Grype
(`grype <image> -o json > report.json`) report, with format `trivy` or
`grype` to match. A finding whose scanner-reported ID is a real CVE ID
is automatically linked and immediately eligible for "Enrich from
NVD/EPSS."

## Attack path / kill-chain graph (v20, optional, no setup needed)

In an assessment's Overview tab, click "Load attack path graph" — see
SECURITY_MODEL.md for the full honest scope of what an edge in this
graph does and does not represent before treating it as anything more
than a prioritization aid. **(v21)** The same panel now also renders
an actual Mermaid diagram above the text lists, lazy-loaded from a CDN
the first time you open the panel — see "The Mermaid attack path
diagram" note below if your server has restricted outbound internet
access from the browser's perspective (this is a browser-side fetch,
not a server-side one).

## Asset criticality tagging (v21, optional)

In the Overview tab's "Asset inventory" view, use the new per-row
dropdown to tag an asset's criticality
(crown_jewel/production/staging/development/unknown). This feeds into
the workspace risk score (`GET /security/api/risk-score`) automatically
— no separate action needed once tagged. See SECURITY_MODEL.md for the
honest limitation on self-reported, exact-string asset matching.

## Push findings to GitHub Code Scanning (v21, optional)

In an assessment's Reports view, under "Push to GitHub Code Scanning,"
enter a repo (`owner/name`) and a fine-grained GitHub PAT scoped to
that repo's `security_events: write` permission (the repo must have
GitHub Advanced Security / code scanning enabled), save, then enter a
commit SHA and ref and click "Push now." Always an explicit, single
human-initiated action.

## Mobile app scan import (v21, optional)

In the Import panel, pick `mobile_scan` and upload a MobSF JSON static
analysis report (format `mobsf`) for an APK or IPA. Reads manifest
findings, code-pattern findings, and dangerous permissions — see
CHANGELOG.md for exactly which MobSF report sections are (and are not)
read.

## Live AWS account scanning (v22, optional)

In an assessment's Reports view, under "Live AWS account scan," enter
an access key ID, secret access key, and region, save, then click "Run
scan now." Recommend minting an IAM key scoped to exactly
`s3:ListAllMyBuckets`, `s3:GetBucketAcl`, `ec2:DescribeSecurityGroups`
— a broader key works but grants far more access than this feature
needs. Structurally read-only (every request is a `GET`); see
SECURITY_MODEL.md for the exact scope (two services, three actions,
one region at a time). **v30 update**: the same scan now also flags
security groups with unrestricted EGRESS (outbound) rules on
sensitive ports, always at MEDIUM severity (this fires on most
accounts' DEFAULT security group — expected, not a bug, see
SECURITY_MODEL.md).

## Automated remediation suggestion PR (v22, optional)

Requires the same GitHub repo/token already configured for v21's
GitHub Code Scanning push (Reports view). From any finding's detail
view, click "Open remediation PR (GitHub)" — opens a real PR on a new
branch (`seclab-fix/<finding_id>`) containing one new markdown file
with that finding's evidence and remediation guidance. **This does not
patch any source code** — see SECURITY_MODEL.md before describing this
feature as "auto-fix" anywhere.

## Real workspace team access (v22, optional)

In the sidebar, click "Team access." Grant a second real, logged-in
user_id `viewer` or `reviewer` access across your ENTIRE workspace
(not just one assessment, unlike v9's existing per-assessment
sharing, which still works unchanged). The granted user sees a
"Workspaces shared with you" section in their own Team access view and
can browse all of your assessments from there. Never grants `admin`.

## pcap network traffic import (v22, optional)

In the Import panel, pick `pcap_import` and upload a classic-format
`.pcap` capture (format `pcap`) — NOT `.pcapng` (Wireshark's modern
default; re-export as `.pcap` first, or convert with
`tshark -F pcap -w out.pcap -r in.pcapng`). Flags traffic to well-known
plaintext-protocol ports and cleartext HTTP Basic Auth / FTP
USER/PASS credential markers — see SECURITY_MODEL.md for exactly what
is and is not detected before treating a clean result as "no
credentials were exposed in this capture."

## Live Azure account scanning (v24, optional)

In an assessment's Reports view, under "Live Azure account scan," enter
a tenant ID, client (app registration) ID, subscription ID, and the
service principal's client secret, save, then click "Run scan now."
Recommend a service principal scoped to only the built-in `Reader`
role — a broader principal works but grants far more access than this
feature needs. Structurally read-only (every request is a `GET`); no
optional PyPI dependency needed (unlike GCP scanning above). **v30
update**: also flags NSGs with unrestricted Outbound rules, at MEDIUM
severity.

## Real automated cloud remediation (v24, optional — mutating, two-person approved)

**The only mutating cloud feature in this tool — read
SECURITY_MODEL.md's dedicated limitation entry before using this on a
real account.** In an assessment's Reports view, under "Real automated
cloud remediation," pick a curated action (`aws_s3_make_bucket_private`,
`gcp_gcs_remove_public_iam_binding`, or
`azure_storage_disable_public_access`), enter the target (the AWS/GCP
bucket name, or `resource_group/storage_account_name` for Azure) and
optionally a finding ID, then click "Propose remediation." This creates
a `risk_level="high"` approval requiring TWO DIFFERENT people to
approve it in the existing Approvals tab (same mechanism/route
`decide_approval` already uses for every other high-risk action —
nothing new to configure) before "Execute" will do anything. Uses the
SAME AWS/GCP/Azure credentials already configured for the respective
live scan above.

## Live Kubernetes cluster scanning (v24, optional)

In an assessment's Reports view, under "Live Kubernetes cluster scan,"
enter the cluster's API server URL and a bearer token with (at least)
the built-in `view` ClusterRole bound cluster-wide, save, then click
"Run scan now." If the API server presents a self-signed/private-CA
certificate your server's trust store doesn't recognize, check
"insecure_skip_tls_verify" — off by default, a real named risk when
enabled (see SECURITY_MODEL.md). Distinct from the existing
`k8s_importer` upload tool (Import panel) — that one parses an uploaded
kube-bench report; this one connects live.

## Live Tenable.io / Qualys API connection (v24, optional)

In an assessment's Reports view, under "Live Tenable.io / Qualys API
connection": for Tenable.io, enter an API access key + secret key pair
(Tenable's own "API Keys" settings page), save, then click "Pull
Tenable.io results"; for Qualys, enter your VM module username +
password, save, then click "Pull Qualys results." Both are read-only
pulls of scan results that ALREADY exist in that vendor account —
neither launches or configures a scan.

## SSO/OAuth login (v26, optional — requires an app.py change)

Real OAuth2 sign-in (Google and/or GitHub) as an ADDITIONAL way into
this feature's existing session mechanism — NOT a new authorization
system. Set the relevant env vars above for whichever provider(s) you
want (a provider with only one of its two vars set stays unavailable),
then **add this one exemption to your host app's own login guard**
(`app.py`'s `before_request`/`guard()` — the same kind of gap v18's
inbound webhooks already documented): a not-yet-authenticated visitor
must be able to reach `/security/api/auth/oauth/...` directly, or the
sign-in flow can never start. Point your OWN login page's "Sign in
with Google/GitHub" links (or buttons) at
`/security/api/auth/oauth/google/start` and
`/security/api/auth/oauth/github/start` — this package does not render
its own pre-login page (`/security` itself serves the full dashboard
app, which is presumably behind the same guard as every other route
here), so the actual button/link lives in whatever your host app
already uses as its login page.

**Read before enabling**: identity mapping is per-provider, not
unified — the same person signing in via Google vs. GitHub gets two
completely separate local workspaces (`google:<email>` vs.
`github:<username>`). Pick one provider (or the host app's own
original login) per person and stick with it. CSRF protection for the
OAuth flow itself uses the standard `state` parameter, independent of
this codebase's own `csrf.py` (which only protects already-
authenticated mutating routes). See `orchestra_security/oauth_login.py`'s
module docstring for the full detail.

## Live AWS Cost Explorer monitoring (v26, optional)

Reuses the SAME AWS credentials already configured for "Live AWS
account scan" above — add `ce:GetCostAndUsage` to that IAM key (a
single additional read-only action; Cost Explorer's own API always
lives at `ce.us-east-1.amazonaws.com` regardless of which region your
resources are in — this is not configurable, it's how the AWS Cost
Explorer API works). In an assessment's Reports view, under "Live AWS
Cost Explorer monitoring," optionally tune the lookback window,
anomaly multiplier, and minimum-dollar floor, then click "Load daily
spend" any time, or "Check for anomaly" to run the actual threshold
check against the current assessment — creates a single INFORMATIONAL
finding (never higher) only if the most recent day's spend exceeds
both the configured multiplier AND the minimum absolute dollar
increase over the mean of prior days. Unexpected spend is a SIGNAL
worth investigating (compromised key, public bucket used as a free
CDN, SSRF'd instance calling out at scale) — this feature does not
claim to identify the cause, only to flag the spike.

## Domain expiry monitoring (v26, optional, no setup needed)

A standard tool action (not a settings/route pair) — from the "Run a
tool" panel, select `domain_expiry_check`, target the in-scope domain,
declare the action, get it approved, then run it. Looks up the
domain's own expiration date via RDAP (the JSON-over-HTTPS successor
to legacy WHOIS) through the free public `rdap.org` lookup service —
flags a CRITICAL finding if the domain has already expired, or a HIGH/
MEDIUM warning if it's within the configurable critical/warning
windows (defaults: 7 / 30 days). See
`orchestra_security/adapters/domain_expiry_check.py`'s module
docstring for the honest limitation on registries with non-standard or
absent RDAP expiration data.

## Live internet attack-surface scan (v27, optional — read the approval-gap note first)

In an assessment's Reports view, under "Live internet attack-surface
scan," configure a Shodan API key and/or a Censys API ID + secret,
save, then click "Run Shodan lookup" / "Run Censys lookup." **Read
SECURITY_MODEL.md's dedicated limitation entry first** — unlike
`ct_recon`/`dns_security_check`/domain expiry monitoring, this feature
does not require a separate approval before running against a target
(a credential-passing architecture constraint, not an oversight); it
does still enforce the assessment's own scope. If the target is a
domain rather than a literal IP, the assessment's own captured
`resolved_ips` (from scope declaration) is used — a target with none
captured cannot be looked up.

## Live IAM over-permission analysis (v27, optional)

Reuses the SAME AWS/GCP/Azure credentials already configured for the
live scans above. In an assessment's Reports view, under "Live IAM
over-permission analysis," click "Scan AWS IAM" / "Scan GCP IAM" /
"Scan Azure IAM." Each provider needs one additional read permission
beyond what its existing live scan already uses: AWS — `iam:ListPolicies`,
`iam:GetPolicyVersion`; GCP — `resourcemanager.projects.getIamPolicy`
(covered by the same `roles/viewer`-or-broader custom role, via the
`cloud-platform.read-only` scope); Azure — `Microsoft.Authorization/
roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read`
(both included in the built-in `Reader` role already recommended
above). See `iam_overexposure_scan.py`'s module docstring for exactly
what each provider's check does and does not cover.

## Live Cloudflare security config scan (v27, optional)

In an assessment's Reports view, under "Live Cloudflare security
config scan," configure a Cloudflare API Token (NOT the legacy Global
API Key — mint one scoped to `Zone -> SSL and Certificates -> Read`,
`Zone -> DNS -> Read`, `Zone -> Zone Settings -> Read` for whichever
zone(s) you want scanned), optionally a specific zone name (blank =
every zone visible to the token, up to 20), then click "Run Cloudflare
scan." Flags weak SSL/TLS mode, `security_level: off`, and disabled
DNSSEC — see `cloudflare_scan.py`'s module docstring for exactly what
each of Cloudflare's SSL modes means.

## Live employee credential-leak check (v27, optional, needs a paid HIBP key)

In an assessment's Reports view, under "Live employee credential-leak
check," paste a HaveIBeenPwned API key (a paid subscription — HIBP has
not offered a free tier for this endpoint since 2019) and a list of
employee email addresses (one per line, capped at 25 per run), save,
then click "Run credential-leak check." Deliberately sequential/slow
(~1.6s between each address) to respect HIBP's own rate limit — do not
expect this to complete instantly for a large list. See
`credential_leak_check.py`'s module docstring for exactly what a match
does and does not confirm before treating a finding as "this
employee's password is currently compromised."

## Live secrets manager scan (v28, optional)

In an assessment's Reports view, under "Live secrets manager scan,"
set a staleness threshold (days, default 365) and optionally a Vault
address + token, then click "Scan AWS Secrets Manager" / "Scan GCP
Secret Manager" / "Scan Vault." **This module NEVER reads a secret's
value** — only rotation/versioning metadata (see
`secrets_manager_scan.py`'s module docstring, which explains exactly
why that guarantee holds structurally, not just by convention). AWS/
GCP reuse the same credentials already configured for those providers'
live scans above; add `secretsmanager:ListSecrets` (AWS) — no
additional GCP permission beyond what `cloud-platform.read-only`
already covers. Vault needs its own token with, at minimum, `read`
capability on `sys/mounts`.

## Live GitHub org security posture scan (v28, optional)

Reuses the SAME repo + token already configured for v21's GitHub Code
Scanning push (Overview tab) — no separate setup. In an assessment's
Reports view, under "Live GitHub org security posture scan," click
"Run GitHub org security scan." Checks org-wide 2FA enforcement
(skipped, not errored, for a personal-account owner), default-branch
protection, and secret scanning / push protection status. Token needs
`read:org` (for the 2FA check) and `repo` scopes; a token missing
`read:org` simply skips that one check rather than failing the whole
scan.

## Live GitHub Actions workflow security scan (v30, optional)

Reuses the SAME repo + token as above — no separate setup. In an
assessment's Reports view, under "Live GitHub Actions workflow
security scan," click "Run GitHub Actions scan." Scans every workflow
file at `.github/workflows/*.yml`/`*.yaml` on the repo's default
branch for: unpinned third-party actions (not pinned to a full commit
SHA), missing or overly-broad (`write-all`) workflow permissions, and
the classic `pull_request_target` + untrusted-PR-checkout privilege-
escalation pattern. This is a TEXT-HEURISTIC scan, not a real YAML
parser (this codebase has no YAML library dependency anywhere) — see
`github_actions_scan.py`'s module docstring and SECURITY_MODEL.md for
exactly what this can and cannot catch before treating a clean result
as "these workflows are safe."

## Live Google Workspace / Microsoft 365 identity posture scan (v30, optional, two new credentials)

Two ENTIRELY SEPARATE credentials — configure either, both, or
neither.

**Google Workspace**: needs `pip install cryptography` (same
requirement as GCP scanning above). Create a service account in Google
Cloud Console, enable DOMAIN-WIDE DELEGATION for it, and in the Google
Workspace Admin Console authorize its client ID for scope
`https://www.googleapis.com/auth/admin.directory.user.readonly`. Paste
the service account's full JSON key and the email of a real super
admin to impersonate (domain-wide delegation requires impersonating an
actual admin user — the service account cannot call the Directory API
as itself).

**Microsoft 365**: register an app in Entra ID (Azure AD) with
APPLICATION (not delegated) Graph permissions `Reports.Read.All` and
`Policy.Read.All`, grant admin consent, and create a client secret.
This is a SEPARATE app registration from the one used for "Live Azure
account scanning" above (that one is scoped for Azure Resource
Manager, not Microsoft Graph, and typically will not have these
permissions).

In an assessment's Reports view, under "Live Google Workspace /
Microsoft 365 identity scan," save whichever credentials you have,
then run any of: "Scan Google admin 2SV" (admin accounts without
2-Step Verification enrolled), "Scan Google OAuth grants" (admin
accounts' third-party app grants with broad Directory/Drive/Gmail
scopes), "Scan M365 MFA registration" (any user without MFA
registered, admins flagged HIGH), "Scan M365 Conditional Access" (no
enabled policy enforces MFA tenant-wide). See SECURITY_MODEL.md for
exactly what each check does and does not confirm before treating a
clean result as "identity security is fine" — in particular, the
Google 2SV check reflects personal enrollment, not org-wide policy
enforcement.

## Live PagerDuty / Opsgenie incident alerting (v28, optional)

A THIRD, ADDITIVE CRITICAL-finding alert channel alongside v5's
generic webhook and v25's Slack/Teams alerts (Overview tab). In the
Overview tab, under "Live PagerDuty / Opsgenie incident alerting,"
configure a PagerDuty Events API v2 routing key and/or an Opsgenie API
key + region (US or EU — using the wrong region produces an auth
failure against an otherwise-correct key, see
`incident_alerting.py`'s module docstring). Save either, both, or
neither independently of the other two channels. Re-triggering for the
same finding updates the existing incident on each platform (via
`dedup_key`/`alias`) rather than opening a duplicate.

## Email security scan — real DKIM + typosquat detection (v28, optional, no setup needed)

A standard tool action (like Domain expiry monitoring above) — from
the "Run a tool" panel, select `email_security_scan`, target the
in-scope domain, optionally set a `dkim_selector` parameter (the DKIM
check is SKIPPED, not flagged missing, if you don't know the selector
— see the adapter's module docstring for why it can't be guessed),
declare the action, get it approved, then run it. Checks MX record
presence, the given DKIM selector's TXT record, and a small set of
common typosquat permutations of the domain for existing DNS
registration. A registered look-alike domain is a LEAD requiring human
investigation, not confirmed phishing infrastructure.

## Live stale/EOL container image scan (v29, optional)

Reuses the SAME K8s/AWS credentials already configured above — no
separate setup beyond an ECR staleness threshold (days, default 180).
In an assessment's Reports view, under "Live stale/EOL container image
scan," click "Scan K8s cluster" / "Scan ECR." Matches image tags
against a small, hand-curated EOL list and (ECR only) flags images
older than the threshold via ECR's real `imagePushedAt` timestamp — see
`stale_image_scan.py`'s module docstring for why GCR isn't covered by
the age check and what "not matched" against the EOL list does and
does not mean.

## Linear ticket tracker support (v29, optional)

A fourth provider alongside GitHub/Jira/ServiceNow for the EXISTING
(v8) "Create ticket" per-finding button — no new integration, just a
new option in the same Overview tab "Ticket tracker" panel. Select
"Linear" as the provider, then supply a Linear API key (Settings →
API in Linear) and the target team's ID (found in the team's Settings
page URL in Linear, or via Linear's own API). Note Linear's
Authorization header carries the raw API key with no `Bearer `/`Basic
` prefix — this is Linear's own documented convention, handled for you
by `ticketing.py`.

## Automatic ticket creation for new CRITICAL/HIGH findings (v29, optional)

Opt-in, off by default. Requires a ticket tracker already configured
in the "Ticket tracker" panel above (any of GitHub/Jira/ServiceNow/
Linear). In the Overview tab, under "Automatic ticket creation for new
findings," enable it and pick which severities should trigger an
automatic ticket (defaults to CRITICAL + HIGH). A ticket is then
created automatically, in the background, the moment a matching new
finding is created — never on a later severity re-score, and never a
second time for a finding that already has a ticket (whether created
automatically or by a human clicking the manual button first). A
transient failure to reach the tracker at creation time is not
retried automatically; the existing manual "Create ticket" button on
the finding remains available at any time as a fallback. See
`auto_ticketing.py`'s module docstring for the full reasoning,
including why this is a separate module from `ticketing.py` rather
than an inline change to it.

## Live Slack workspace security scan (v29, optional, new credential)

Requires a Slack Bot User OAuth Token (`xoxb-...`) — create a Slack
app at api.slack.com/apps, add the `channels:read`/`groups:read`
scopes (for the external-sharing check) and install it to the
workspace. In an assessment's Reports view, under "Live Slack
workspace security scan," save the token, then click "Scan
externally-shared channels" and/or "Scan apps for broad OAuth scopes."
**Read this before assuming a clean "broad OAuth scope apps" result
means no risky apps exist**: that check calls Slack's
`admin.apps.approved.list`, an Enterprise Grid ADMIN API — an ordinary
bot token from a non-Enterprise-Grid workspace (or one without admin
scope) will get `missing_scope`/`not_allowed_token_type` back, which
this module treats as "could not be checked," silently returning zero
findings rather than flagging or erroring. See
`slack_workspace_scan.py`'s module docstring and SECURITY_MODEL.md.

## Software supply chain risk score (v29, optional, no new credential)

Requires an SBOM already imported for the assessment (Overview tab,
evidence import, `sbom_importer`, CycloneDX JSON format — see v14's
existing SBOM import). In an assessment's Reports view, under
"Software supply chain risk score," click "Load risk score" for a
read-only view, or "Scan & create findings" to create a finding per
typosquat lead. Checks dependency NAMES (not versions or published
registry status) against a small curated list of popular npm/PyPI
package names for one-character-edit-distance look-alikes — a
reported match is a LEAD requiring human investigation, not confirmed
malicious. See `supply_chain_risk.py`'s module docstring for what this
does and does not check.

**v30 update**: check the new "Live-check npm/PyPI registry for each
lead" box before scanning/loading the score to additionally query the
real npm/PyPI registry for each typosquat lead — a name CONFIRMED
published right now is upgraded to HIGH severity (and weighted double
in the risk score) since it represents real, live squatting
infrastructure rather than a theoretical one-edit-away name. This only
works for SBOM components that carry a `purl` field identifying npm or
PyPI as the ecosystem — components without one (or from another
ecosystem) are honestly left at MEDIUM with a note that the live check
was skipped.

## Live GCP account scanning (v23, optional, needs `cryptography`)

Requires `pip install cryptography` on this server (see above — no
other feature needs it). In an assessment's Reports view, under "Live
GCP account scan," enter a project ID, paste the FULL JSON contents of
a service account key, save, then click "Run scan now." Recommend a
service account scoped to only `roles/storage.objectViewer` and
`roles/compute.viewer` (or an equivalent custom role) — a broader key
works but grants far more access than this feature needs. **v30
update**: also flags EGRESS firewall rules open to 0.0.0.0/0, at
MEDIUM severity — needs no additional scope (`compute.viewer` already
covers egress rules the same as ingress ones).

## Subdomain takeover detection (v23, optional)

A standard tool action (not a settings/route pair like the other three
v23 features) — from the "Run a tool" panel, select
`subdomain_takeover_scan`, target a discovered subdomain (e.g. one
v17's `ct_recon` already found), declare the action, get it approved,
then run it. Every match is a candidate requiring manual verification
— see SECURITY_MODEL.md before treating a match as a confirmed
takeover.

## GitHub Dependabot alerts import (v23, optional)

Requires the same GitHub repo/token already configured for v21's
GitHub Code Scanning push (Reports view). Click "Import open Dependabot
alerts" to pull the repo's existing open alerts in as findings — the
mirror image of the push above (reads GitHub's own Dependabot findings
in, rather than sending this tool's findings out).

## Attack surface drift tracking (v23, optional, no setup needed)

In an assessment's Attack Surface tab, click "Save current as
baseline" once you're satisfied the current view reflects a known-good
state, then click "Check now" later to detect and flag any new/
disappeared assets or endpoints as a finding. If the v20 internal
scheduler is enabled, this also runs automatically on its existing tick
interval with no separate setup required.

## The Mermaid attack path diagram (v21, browser-side dependency note)

The attack path panel's diagram rendering loads Mermaid.js from
`cdn.jsdelivr.net` in the VIEWER'S BROWSER the first time the panel is
opened — this is unrelated to the server's own network access (the
server never fetches anything from this CDN). If your organization's
browsers are behind a proxy/firewall that blocks `cdn.jsdelivr.net`,
the diagram will silently fail to render and the text-based stage/
chain lists (identical underlying data) remain fully usable.

## NIST 800-53 / ISO 27001 compliance mapping (v19, automatic, no setup needed)

Existing compliance report views (Overview tab → "Compliance report")
now show two additional sections, "By NIST SP 800-53" and "By ISO/IEC
27001", alongside the existing OWASP/CIS ones — no separate action
needed, same underlying report call.

## Open-source license scanning (v19, optional)

In the Import panel, pick `license_scan` and upload the same CycloneDX
SBOM JSON you'd otherwise feed to `sbom_importer` — creates a finding
for any component with a missing license or a copyleft/unknown-tier
license; permissively-licensed components are skipped.

## Shareable public status page (v19, optional — verify reachability first)

In an assessment's "Public links" panel, create a link with type
"status page (counts only, v19)" — the resulting URL renders a minimal
HTML page (severity-count summary only, no finding details) with no
login required, IF this deployment's host app allows an unauthenticated
request to reach it (see SECURITY_MODEL.md's public-link caveat — same
one that applies to v10's executive/technical link types).

## Retest reminder digest (v19, optional)

In the Findings tab's "Retest queue" view, use the new "Scheduled
retest digest" panel: enable it and set an interval, then point cron/a
Cowork scheduled task at `POST /security/api/retest-digest/send-if-due`
for a recurring cadence, or use "Send now" any time. Additive alongside
the existing "Check due retests now" button (v9) — enabling one does
not disable the other.

## OSV.dev vulnerability enrichment (v18, optional, per-finding)

Set an OSV ID (e.g. `PYSEC-2023-123`, `GO-2023-1234`,
`RUSTSEC-2023-0001`, or a `GHSA-...`/`OSV-...` ID) on a finding and
click "Enrich from OSV.dev" in the finding detail's new OSV.dev
section. Independent of the existing CVE/GHSA ID fields. Bulk refresh:
`POST /security/api/assessments/<id>/osv/enrich-due`.

## DNS security posture check (v18, optional)

In the "Run a tool" panel (Findings tab), pick `dns_security_check` as
the tool and enter the in-scope domain as the target — same
declare-action → request-approval → run flow as every other network
adapter. Checks SPF/DMARC/CAA records and creates informational/
misconfiguration findings for anything missing or weak. Requires
outbound UDP:53 (see above) — DKIM is NOT checked (see
SECURITY_MODEL.md for why).

## Inbound ticket webhooks (v18, optional — verify reachability first)

In the Overview tab's "Inbound ticket webhooks" panel, save a GitHub
webhook secret and/or a Jira shared token, then copy the shown webhook
URL into GitHub's repo webhook settings (`Settings → Webhooks`, content
type `application/json`, same secret) or Jira's webhook automation
(pointing at the URL with `?token=<your-token>` appended). **Before
relying on this, read the honest caveat in SECURITY_MODEL.md and test
with a real webhook delivery** — this deployment's host app may
redirect the incoming request to `/login` before it ever reaches these
routes, the same limitation already documented for v7's bearer tokens.
If it doesn't work, v11's existing "Refresh status" polling button
still works exactly as before.

## Finding ownership/assignee + workload (v18, optional)

Set a free-form assignee on any finding from its detail view. See
per-assignee open-finding counts in the Overview tab's "Workload by
assignee" panel (per-assessment) or via
`GET /security/api/workload` (whole workspace).

## CISA KEV flag (v16, automatic, part of v13's CVE enrichment)

Any existing "Enrich from NVD/EPSS" call now also checks CISA's Known
Exploited Vulnerabilities catalog automatically — no separate action
needed. A finding whose CVE is currently KEV-listed shows a
"⚠ CISA KEV — actively exploited" badge in its CVE section. Also
available standalone: `GET /security/api/kev/check?cve_id=CVE-2021-44228`.

## GHSA advisory enrichment (v17, optional, per-finding)

Set a GHSA ID (`GHSA-xxxx-xxxx-xxxx`) on a finding and click "Enrich
from GitHub Advisory" — pulls the advisory's summary, severity, and any
linked CVE ID.

## OpenVEX export (v17, optional, no setup needed)

In an assessment's Reports panel, download "OpenVEX (.json)" — one
statement per distinct CVE across the assessment's findings.

## Certificate Transparency subdomain discovery (v17, optional)

In the "Run a tool" panel, pick `ct_recon` and enter the in-scope
domain — discovers subdomains via crt.sh, one informational finding
per discovered name.

## Expiring approvals (v17, optional)

When declaring an action, optionally set "Expires in (minutes)" before
requesting approval — leave it blank for the default of "never
expires."

## Regression detection (v16, optional)

In an assessment's Overview tab, click "Scan for regressions" — lists
findings that reappeared after a matching (category/asset/endpoint)
finding had already been REMEDIATED or RETESTED, for you to confirm or
reject.

## Kubernetes/container scan importer (v16, optional)

In the Import panel, pick "k8s_importer" and upload a kube-bench JSON
report — only FAIL/WARN results become findings.

## Remediation playbook library (v16, automatic, no setup needed)

New findings without adapter-supplied remediation guidance are
auto-filled with generic, category-level guidance where available.

## Secrets scanning (v15, optional)

Upload a file via the Import panel's `secrets_scan` tool.

## CI/CD build gate (v15, optional)

`GET /security/api/assessments/<id>/build-gate?fail_on=CRITICAL`.

## Scheduled executive digest (v15, optional)

Enable in the Overview tab; point cron/a Cowork scheduled task at
`POST /security/api/digest/send-if-due`, or use "Send digest now."

## External auditor tokens (v15, optional)

Create a time-limited, viewer-role token from the "External auditor
access" panel in the API tokens view.

## CVE / EPSS enrichment (v13, optional, per-finding)

Set a CVE ID on a finding and click "Enrich from NVD/EPSS."

## Duplicate finding detection (v13, no setup needed)

"Scan for duplicates" in an assessment's Overview tab.

## MTTR / SLA-compliance metrics (v13, no setup needed)

"Load metrics" in an assessment's Overview tab.

## SIEM export: CEF + Syslog (v13, optional)

Configure a collector and use "Download CEF export" / "Send to SIEM now."

## SLA tracking + escalation (v12, no setup needed for defaults)

Every new finding gets a due date based on severity.

## Finding comments (v12, no setup needed)

Post via a finding's "Comments" section.

## Nessus / Qualys importer (v12, no setup needed)

Available in the Import panel.

## Full Unicode PDF reports (v12, automatic, no setup needed)

## Asset inventory (v11, no setup needed)

## Configuring the SMTP email channel (v11, optional)

## Ticket status sync-back (v11, requires ticketing already configured)

Manual "Refresh status" button — still works regardless of whether
v18's inbound webhooks are reachable on this deployment.

## Bulk finding operations (v11, no setup needed)

## Live cloud-native findings aggregation (v31, optional)

In an assessment's Reports view, under "Live cloud-native findings
aggregation," optionally set a GCP SCC parent (e.g.
`organizations/123456789` or `projects/123456789` — SCC has no way to
auto-discover this for a bare service account key), then click "Pull
GuardDuty findings" / "Pull Security Hub findings" / "Pull Defender for
Cloud assessments" / "Pull SCC findings." AWS/Azure reuse the SAME
credentials already configured for those providers' live scans above —
add `guardduty:ListDetectors`, `guardduty:ListFindings`,
`guardduty:GetFindings`, `securityhub:GetFindings` to the AWS key, and
`Microsoft.Security/assessments/read` (covered by the built-in
`Security Reader` role) to the Azure service principal. GCP needs
`roles/securitycenter.findingsViewer` at the configured `scc_parent`
scope, and (same as v23's GCP scan) the optional `cryptography`
package for RS256 JWT signing. A provider with its detection service
not yet enabled in that account/region correctly returns zero findings,
not an error.

## Live public database exposure scan (v31, optional)

Two independent halves. **AWS RDS / GCP Cloud SQL**: in an assessment's
Reports view, under "Live public database exposure scan," click "Scan
AWS RDS" / "Scan GCP Cloud SQL." Both reuse the SAME credentials
already configured for those providers' live scans above — add
`rds:DescribeDBInstances` to the AWS key; GCP needs the `sqlservice.admin`
scope (Cloud SQL Admin has no narrower read-only scope) plus, same as
above, the optional `cryptography` package. **Redis / MongoDB**: a live
network probe against THIS ASSESSMENT'S scope target (not a cloud
account check) — run the `db_exposure_probe` tool from the Actions
panel like any other network action (requires an approval, goes
through the same scope/rate-limit chokepoint as `port_scanner`). Redis
gets a genuine confirmed finding (an unauthenticated `PING` answered);
MongoDB gets an honest reachability-only "candidate, manual
verification needed" finding — see `adapters/db_exposure_probe.py`'s
module docstring for exactly why the two are not symmetric.

## Live TLS certificate expiry & misconfiguration scan (v31, automatic, no setup needed)

`tls_inspector` (a `runner.NETWORK_ADAPTERS` tool, same Actions-panel
approval flow as always) now also flags certificates approaching
expiry (configurable `warning_window_days`/`critical_window_days`
params, default 30/7), self-signed certificates, and a hostname
mismatch between the target and the certificate's identity. With the
optional `cryptography` package installed, it additionally flags a
weak signature hash (MD5/SHA-1) and an RSA key under 2048 bits — absent
`cryptography`, those two checks are silently skipped (every other
check still runs). No new credential, no new settings route.

## Live Snyk / Dependabot vulnerability feed (v31, optional for Snyk; Dependabot reuses v23's setup)

In an assessment's Reports view, under "Live Snyk / Dependabot
vulnerability feed," for Snyk enter an org ID, project ID, and API
token (from Snyk's account settings), save, then click "Pull Snyk
issues" — pulls EXISTING aggregated issues for that one configured
project via Snyk's v1 API (does not trigger a new Snyk scan). The
"Import Dependabot alerts" button here is a convenience duplicate of
the SAME import v23's Overview-tab Dependabot button already performs
(reuses that same GitHub repo/token, no separate setup) — either button
produces identical findings.

## Live English Coach discoverability card (v32, automatic, no setup needed)

The main `/security` dashboard's left column now shows an "AI Orchestra
Live English Coach" panel directly under Workspace. It is information
only — no link, no button, no route behind it: a short note that the
Coach is a SEPARATE Chrome extension (a live English-class assistant
for Google Meet, not part of Security Lab/Flask) and the steps to
install it (`chrome://extensions` → Developer mode → Load unpacked →
the `chrome_extension` folder inside the separate
`ai-orchestra-live-english-coach` project → start that project's local
backend with `python language_coach.py`). Nothing in this package
installs, serves, or connects to the Coach; to remove the card, roll
back `security_lab.py` to v31.

## Live Terraform / IaC drift detection (v33, optional, reuses AWS/GCP/Azure credentials)

In an assessment's Reports view, under "Live Terraform / IaC drift
detection," pick the provider, choose a Terraform state file
(`terraform state pull > state.json`, format version 4 — Terraform
0.12+) and click "Run drift check." Compared: `aws_security_group` and
`aws_s3_bucket`; `google_compute_firewall` and `google_storage_bucket`;
`azurerm_network_security_group` and `azurerm_storage_account` —
existence plus internet exposure (0.0.0.0/0 ingress / internet inbound
rule / blob public access). Uses the credentials already saved under
"Live AWS/GCP/Azure account scanning" — nothing new to configure.
Resources outside the configured AWS region / GCP project / Azure
subscription are skipped and counted, not reported as deleted.
"Also report live assets not in this state" is off by default: turn it
on only if this one state file is meant to manage everything of those
types in the account.

**The state file is not stored.** It is read from the request, compared,
and discarded; evidence holds only the findings and a count summary.
Even so, it travels in the request — only upload state through the
HTTPS dashboard.

## Live Kubernetes RBAC over-permission audit (v33, optional, reuses the Kubernetes connection)

Reports view → "Run RBAC audit." Uses the API server, token and TLS
setting saved under "Live Kubernetes cluster scanning" (v24). **The
token needs one extra permission**: `get`/`list` on `roles`,
`rolebindings`, `clusterroles` and `clusterrolebindings` in API group
`rbac.authorization.k8s.io`. The built-in `view` ClusterRole does NOT
include RBAC objects, so bind a small read-only role:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: seclab-rbac-reader}
rules:
- apiGroups: ["rbac.authorization.k8s.io"]
  resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
  verbs: ["get", "list"]
```

If it is missing, the run fails with the API server's HTTP 403 message —
never an empty "clean" result. A `cluster-admin` ClusterRoleBinding to an
ordinary user is still reported by v24's k8s scan
(`k8s_live_unexpected_cluster_admin`), not repeated here.

## Live look-alike / phishing domain monitoring (v33, optional, no credential)

Reports view → "Live look-alike / phishing domain monitoring": enter up
to 5 brand domains, any look-alike domains you own yourself (never
reported), the "newly registered" window (default 30 days), "Save
settings," then "Check look-alike domains." Up to 60 look-alikes per brand
domain are checked for A/MX records via the public DNS resolver
(1.1.1.1, UDP 53 — must be reachable from the container), and up to 25
live ones get an RDAP registration-date lookup via rdap.org. Newly
registered + MX = HIGH. Every result is a lead to investigate, not proof
of phishing.

## Live Docker Hub public image exposure scan (v33, optional, no credential)

Reports view → "Live Docker Hub public image exposure": set the
namespace (organization or user), the repos that must be private and
the repos that are allowed to be public (comma-separated; shell patterns
like `internal-*` work), "Save settings," then "Scan Docker Hub." The
scan is anonymous on purpose — it sees exactly what the public can pull,
and no Docker Hub token is ever asked for. **Docker Hub only lets an
anonymous caller list a namespace's 100 most recently updated
repositories** (verified live); for bigger namespaces the run summary
says so and gives the real total, and every EXACT name under "Must be
private" is still checked directly, with no cap — so list the
important private repos by exact name, not only as patterns like
`internal-*` (patterns only match within the visible 100). On a first run, every public
repo not yet in the allowlist is a LOW "unreviewed" finding; add the
intentional ones to "Allowed public" to silence them. For a HIGH finding,
make the repo private AND rotate anything that was baked into its images.

## Dashboard look and the shared design tokens (v34, automatic)

The dashboard's colours, fonts and corner radii come from the main app's
`/app/ui_tokens.css` — the same file the main chat page uses — inlined into
the page when `security_lab.py` is imported (so a change to the tokens needs
a restart, like any other code change). Edit colours there, not in
`security_lab.py`. Variable names are the chat's (`--bg`, `--panel`,
`--accent`, `--muted`, …) plus the dashboard's severity/status set (`--ok`,
`--warn`, `--crit`, `--high`, `--info`, `--prov` and their `*-soft`
backgrounds). Dark only for the dashboard for now.

`security_lab.UI_TOKENS_SOURCE` is `"shared"` when the file was found and
`"legacy"` when it was not (standalone install) — in which case the
original v1–v33 palette is used and nothing breaks.

The Reports view groups its integration panels into 8 collapsible domains
with a filter box; nothing to configure. Which groups a person leaves open
is remembered in their own browser only.

## Live CI/CD secrets & config audit (v35, optional, new credentials)

Reports view → *Code & supply chain* → "Live CI/CD secrets & config audit".
Per provider (each optional):
- **GitLab** — URL (default gitlab.com), project paths (`group/app`, up to
  10) and a token with `read_api`. Reading CI/CD variables needs the
  Maintainer role; without it the run says so in its notes and still scans
  `.gitlab-ci.yml`. Variable values come back from the API and are dropped
  immediately — only names and the masked/protected flags are used.
- **CircleCI** — project slugs (`gh/org/repo`) and a personal API token.
- **Jenkins** — URL, user and API token. One request is made WITHOUT the
  credentials on purpose (to find anonymous read access). The user needs
  Overall/Read and Job/ExtendedRead (to read `config.xml`).
Secrets found in pipeline files are shown redacted (first/last 4
characters) and never stored in full.

## Live DMARC / SPF policy strength audit (v35, optional, no credential)

Reports view → *Network & external exposure* → enter the domains you send
mail from → "Check DMARC / SPF". The summary line says per domain whether
DMARC is actually enforced. Passive DNS (TXT) only.

## Live Certificate Transparency monitoring (v35, optional, no credential)

Reports view → *Network & external exposure*: domains, expected subdomain
patterns (`www, api, mail*, *.staging`), optionally the CAs you use, and
the look-back window. The first run records a baseline (and still reports
anything unexpected inside the window); later runs report only new
certificates. crt.sh is free and sometimes slow for large domains, and it
answers 404 when its database query times out — each fetch is retried
twice, and a failure is reported, never treated as "nothing new".

## Live Kubernetes NetworkPolicy audit (v35, optional, reuses the Kubernetes connection)

Reports view → *Containers & Kubernetes* → "Run NetworkPolicy audit". Reads
namespaces, pods and networkpolicies (the built-in `view` ClusterRole is
enough). Namespaces with no policy at all are reported by the existing
cluster scan, not repeated. Remember that NetworkPolicies only take effect if
the cluster's CNI enforces them.

## DMARC aggregate-report analyzer (v36, optional; Gmail App Password or uploads)

Reports view → *Network & external exposure* → "DMARC aggregate-report
analyzer".

1. Make sure your DMARC record has `rua=mailto:<address>` and that mail to
   that address reaches a Gmail account (a forward is fine).
2. In that Google account: Security → 2-Step Verification (must be on) →
   **App passwords** → create one (name it e.g. "Security Lab DMARC"). Paste
   the 16 characters into "Gmail App Password" (spaces don't matter), with
   the Gmail address and the report address, and save. It is never shown
   again; revoke it in your Google account at any time.
3. List your **known senders** — the services that legitimately send as
   your domain — as IP/CIDR ranges, hostname patterns (`*.google.com`) or
   DKIM domains (`sendgrid.net`).
4. "Collect & analyze now" in an assessment. Tick "Collect new reports
   automatically once a day" to keep collecting in the background (the
   internal scheduler only collects; findings are created when you analyze).

No Gmail at all: upload report files (.xml / .gz / .zip) instead — the
analysis is the same. The verdict needs at least 7 days and 50 messages of
reports; until then it says INSUFFICIENT_DATA.

Read-only towards Gmail: the folder is opened with EXAMINE and messages are
fetched with BODY.PEEK — nothing is marked read, moved or deleted.

## Live cloud audit-logging coverage (v37, optional, reuses cloud credentials)

Reports view → *Cloud* → "Live cloud audit-logging coverage": set the required retention (default 365 days) and run per provider. AWS needs `cloudtrail:DescribeTrails`/`GetTrailStatus`, `logs:DescribeLogGroups`, `ec2:DescribeVpcs`/`DescribeFlowLogs` and `s3:GetLifecycleConfiguration` on the trail bucket (all in `SecurityAudit`); Azure the Reader role; GCP the service account's existing read-only access (Logging and Resource Manager reads are covered by `roles/viewer`).

## Live third-party OAuth app audit (v37, optional, reuses Google Workspace / M365 settings)

Reports view → *Identity, access & secrets*. **Google**: add `https://www.googleapis.com/auth/admin.directory.user.security` to the service account's domain-wide delegation (Admin console > Security > API controls > Domain-wide delegation) — the same scope v30's OAuth-grant check now uses; without it the run says exactly that instead of returning nothing. **M365**: the app registration's `Directory.Read.All` application permission is enough. List vetted apps under "Trusted apps".

## Live cloud resource tagging / ownership audit (v38, optional, reuses cloud credentials)

Reports view → *Cloud*: set the required tags (default `owner, environment`) and run per provider. AWS needs `ec2:DescribeInstances`, `s3:ListAllMyBuckets`/`GetBucketTagging` and `tag:GetResources` (all in `ReadOnlyAccess`); Azure the Reader role; GCP `roles/cloudasset.viewer` with the Cloud Asset API enabled.

## Live serverless over-permission audit (v38, optional, reuses cloud credentials)

Reports view → *Cloud*. AWS needs `lambda:ListFunctions`/`GetFunctionUrlConfig`/`GetPolicy` and `iam:ListAttachedRolePolicies`/`ListRolePolicies`/`GetRolePolicy`/`GetPolicy`/`GetPolicyVersion` (in `SecurityAudit`); GCP `cloudfunctions.functions.list`/`getIamPolicy` and `resourcemanager.projects.getIamPolicy` (in `roles/viewer` + `roles/cloudfunctions.viewer`).

## Live API key / credential rotation-age audit (v38, optional, no new credential)

Reports view → *Identity, access & secrets*: set the rotation limit (default 90 days) and run per source. AWS needs `iam:ListUsers`/`ListAccessKeys`; M365 `Application.Read.All` (or `Directory.Read.All`); GCP `iam.serviceAccountKeys.list`. "Stored credentials" starts counting at its first run — run it once now so later runs can report real ages.

## Live mailbox forwarding-rule abuse detection (v39, optional, reuses Google Workspace / M365 settings)

Reports view → *Identity, access & secrets*. **Google**: add `https://www.googleapis.com/auth/gmail.settings.basic` to the service account's domain-wide delegation (Admin console > Security > API controls > Domain-wide delegation). **M365**: add the `MailboxSettings.Read` application permission to the app registration and grant admin consent. List partner domains you forward to on purpose under "Allowed forwarding domains".

## Live snapshot / machine-image public-exposure scan (v39, optional, reuses cloud credentials)

Reports view → *Cloud*. AWS needs `ec2:DescribeSnapshots`/`DescribeSnapshotAttribute`/`DescribeImages`/`DescribeImageAttribute`/`GetSnapshotBlockPublicAccessState`/`GetImageBlockPublicAccessState` and `rds:DescribeDBSnapshots`/`DescribeDBSnapshotAttributes` (in `SecurityAudit`); Azure the Reader role; GCP `compute.images.list`/`getIamPolicy` and `compute.snapshots.list`/`getIamPolicy` (grant them with a small custom role if the service account's existing roles lack the `getIamPolicy` permissions — the run then reports HTTP 403 for that call). List accounts you share with on purpose under "Trusted AWS accounts".

## Secrets-in-git-history scan (v39, optional, reuses the GitHub code-scanning settings)

Reports view → *Code*. Uses the repository and token configured for GitHub code scanning (the token needs read access to contents). Each run makes about one GitHub API call per commit — 300 commits is well inside GitHub's 5000 requests/hour.

## Rollback (non-destructive — no broad deletes)

To undo ONLY v39 (back to v38), same procedure with the v39 backup:

```bash
cd /opt/ai-orchestra && rm -rf orchestra_security && tar xzf /root/build-source-before-v39.tar.gz
docker tag csai-ai-orchestra:pre-v39 csai-ai-orchestra:latest
cd /opt/csai && docker compose up -d --no-deps ai-orchestra
```

To undo ONLY v38 (back to v37), same procedure with the v38 backup:

```bash
cd /opt/ai-orchestra && rm -rf orchestra_security && tar xzf /root/build-source-before-v38.tar.gz
docker tag csai-ai-orchestra:pre-v38 csai-ai-orchestra:latest
cd /opt/csai && docker compose up -d --no-deps ai-orchestra
```

To undo ONLY v37 (back to v36), same procedure with the v37 backup:

```bash
cd /opt/ai-orchestra && rm -rf orchestra_security && tar xzf /root/build-source-before-v37.tar.gz
docker tag csai-ai-orchestra:pre-v37 csai-ai-orchestra:latest
cd /opt/csai && docker compose up -d --no-deps ai-orchestra
```

To undo ONLY v36 (back to v35), same procedure with the v36 backup:

```bash
cd /opt/ai-orchestra && rm -rf orchestra_security && tar xzf /root/build-source-before-v36.tar.gz
docker tag csai-ai-orchestra:pre-v36 csai-ai-orchestra:latest
cd /opt/csai && docker compose up -d --no-deps ai-orchestra
```

Stored DMARC reports and the App Password stay in the per-user database,
unused. Revoke the App Password in the Google account if you roll back.

To undo ONLY v35 (back to v34), restore the build source and recreate from
the previous image:

```bash
cd /opt/ai-orchestra && rm -rf orchestra_security && tar xzf /root/build-source-before-v35.tar.gz
docker tag csai-ai-orchestra:pre-v35 csai-ai-orchestra:latest
cd /opt/csai && docker compose up -d --no-deps ai-orchestra
```

The four v35 modules' settings (and its API tokens) stay in the
per-user database, unused, until removed.

To undo ONLY v34 (back to v33's look, and the chat page as it was
before), restore the two files saved in step 4a and restart;
`ui_tokens.py`/`.css` are then unused and can stay:

```bash
docker exec csai-ai-orchestra-1 bash -c "cp /app/security_lab.py.v33.bak /app/security_lab.py && cp /app/app.py.bak-before-ui-v34 /app/app.py"
docker restart csai-ai-orchestra-1
```

To undo ONLY v33 (back to v32), restore the two files saved in step 4a
and restart; the four new v33 modules are then simply unused (v32's
`security_lab.py` never imports them) and can be left in place:

```bash
docker exec csai-ai-orchestra-1 bash -c "cp /app/security_lab.py.v32.bak /app/security_lab.py && cp /app/orchestra_security/compliance.py.v32.bak /app/orchestra_security/compliance.py"
docker restart csai-ai-orchestra-1
```

To undo ONLY v32 (remove the English Coach card, back to v31), restore
the copy saved before the v32 deploy — v32 changed no other runtime
file:

```bash
docker exec csai-ai-orchestra-1 cp /app/security_lab.py.v31.bak /app/security_lab.py
docker restart csai-ai-orchestra-1
```

To remove Security Lab entirely:

```bash
docker exec -it csai-ai-orchestra-1 bash
cd /app
rm -f security_lab.py
rm -rf orchestra_security
exit
docker restart csai-ai-orchestra-1
```

If you also added the `app.py` mount lines, remove those two lines
first. Rolling back does NOT delete any data already written to
`/app/data/security_lab`.

## Post-deploy smoke check

```bash
curl -s https://<your-domain>/security/api/defaults | python3 -m json.tool
```

Should return `"ok": true` and a `tools` list, all `"available": true`
except `nmap_scanner`, `zap_scanner`, and `nuclei_scanner` unless
separately installed/started (`ct_recon`, `dns_security_check`,
`license_scan`, `iac_scan`, `container_scan`, and `mobile_scan` should
all show `"available": true` — all pure stdlib). (An unauthenticated
curl may instead redirect to `/login` — expected; use a logged-in
browser session.)

To confirm the v39 features specifically: run the git-history scan on the connected repository and confirm the summary shows commits_scanned and distinct_secrets; run the AWS snapshot check and confirm the block-public-access state is reported (or a note if the region does not support it).

To confirm the v38 features specifically: run the tagging audit on Azure and confirm a per-type compliance summary; run "Stored credentials" once and confirm it reports the number of tracked credentials and no findings on the first run.

To confirm the v37 features specifically: run the AWS logging check on an account whose only trail is single-region and confirm `logging_cloudtrail_not_multiregion`; run the Google app audit and confirm the summary lists apps with user counts (or the clear scope error if `admin.directory.user.security` was not added yet).

To confirm the v36 feature specifically: upload one real aggregate report
(e.g. a Google report zip from the rua mailbox) and run "Collect & analyze
now" — the table should list the sending IPs with their pass percentages;
with the App Password set, the status line shows how many mails/reports were
collected, and the mails in Gmail stay unread.

To confirm the v35 features specifically:
- **DMARC/SPF**: add a domain you know is `p=none` (many are) and confirm
  `email_policy_dmarc_monitor_only` plus "NOT enforced" in the summary; a
  `p=reject` domain with `-all` should produce no finding.
- **CT monitoring**: add a domain with expected subdomains `www` only and a
  look-back of 365 days; the first run should list other recently issued
  names as `ct_monitor_unexpected_subdomain`, and an immediate second run
  should report nothing new.
- **NetworkPolicy**: on a test cluster, add a policy with `ingress: [{}]` and
  `podSelector: {}` and confirm a HIGH `k8s_netpol_allow_all_ingress`.
- **CI/CD**: point Jenkins at a test instance with anonymous read enabled and
  confirm `cicd_anonymous_read_access`; on GitLab, a variable named
  `TEST_TOKEN` that is not masked should give `cicd_unmasked_secret_variable`.

To confirm the v34 change specifically: open `/security` — the page
uses the chat's dark navy background and blue/violet buttons; the
assessment list reads "DRAFT · demo" (not "DRAFT Â· demo"); an
assessment's Reports tab shows 8 collapsed groups with a filter box, and
typing e.g. `docker` opens only "Containers & Kubernetes". From the server:
`docker exec -w /app csai-ai-orchestra-1 python3 -c "import security_lab as s; print(s.UI_TOKENS_SOURCE)"`
prints `shared`.

To confirm the v33 features specifically:
- **IaC drift**: with AWS credentials configured, upload the state of a
  small test stack, open port 22 to 0.0.0.0/0 on one of its security
  groups in the AWS console, run the drift check and confirm an
  `iac_drift_internet_exposure_added` HIGH finding naming that port;
  revert the console change and confirm the next run has no finding.
- **RBAC audit**: on a test cluster, `kubectl create clusterrolebinding
  seclab-test --clusterrole=view --group=system:authenticated` is NOT
  flagged (view has no risky rule), while `kubectl create rolebinding
  seclab-test2 --clusterrole=cluster-admin --user=someone -n default`
  IS flagged as `k8s_rbac_namespaced_cluster_admin`. Delete both after.
- **Look-alike domains**: set a brand domain you know has registered
  look-alikes and confirm live look-alikes appear with registration dates.
- **Docker Hub**: set a namespace with known public repos and confirm
  the public repo count matches the namespace's public page on
  hub.docker.com.

To confirm the v32 feature specifically:
- **Live English Coach card**: open `/security` in a logged-in browser
  session and confirm the "AI Orchestra Live English Coach" panel shows
  in the left column under Workspace, with the install steps and no
  clickable link/button. From the server, without a browser or a real
  login (unauthenticated `/security` redirects to `/login`), render the
  logged-in page from the deployed file itself with a throwaway data
  dir, so no real data is touched:
  ```bash
  docker exec -e SECURITY_LAB_DATA_DIR=/tmp/v32_card_check -w /app csai-ai-orchestra-1 python3 -c "
  from flask import Flask; import security_lab
  app=Flask(__name__); app.secret_key='x'; security_lab.mount_security_lab(app)
  c=app.test_client()
  with c.session_transaction() as s: s['user']='v32-check'
  print('englishCoachCard' in c.get('/security').get_data(as_text=True))"
  docker exec csai-ai-orchestra-1 rm -rf /tmp/v32_card_check
  ```
  Expect `True`.

To confirm the v31 features specifically:
- **Cloud-native findings aggregation**: with GuardDuty/Security Hub
  already enabled on a real AWS account, click "Pull GuardDuty
  findings" / "Pull Security Hub findings" and confirm findings appear
  matching that account's existing GuardDuty/Security Hub console view
  (or zero findings, not an error, if neither has fired yet). Same for
  Defender for Cloud / SCC once the corresponding credential + (for
  GCP) `scc_parent` is configured.
- **Public database exposure scan (RDS/Cloud SQL)**: against a real AWS
  account with at least one RDS instance whose `PubliclyAccessible` is
  `true`, click "Scan AWS RDS" and confirm a finding appears; a
  `PubliclyAccessible=false` instance must NOT appear.
- **Public database exposure probe (Redis/MongoDB)**: run
  `db_exposure_probe` (Actions panel) against an intentionally-exposed
  test Redis instance with no `requirepass` set — confirm a CRITICAL
  `redis_unauthenticated_access` finding appears; against one WITH
  `requirepass` set, confirm no finding appears. A reachable test
  MongoDB instance should produce the MEDIUM "candidate" finding
  regardless of its actual auth setting (see the module's honest scope
  note — this check does not distinguish the two for MongoDB).
- **TLS certificate expiry & misconfig scan**: run `tls_inspector`
  against a certificate expiring within 30 days and confirm a
  `tls_cert_expiry_warning` finding appears with the expected severity;
  against a self-signed test certificate and confirm
  `tls_self_signed_certificate` appears.
- **Snyk vulnerability feed**: configure a real Snyk org ID, project ID,
  and API token for a project Snyk has already scanned, click "Pull
  Snyk issues," and confirm findings appear matching that project's
  existing Snyk dashboard.

To confirm the v24 features specifically:
- **Live Azure scanning**: configure a real service principal, click
  "Run scan now," confirm findings appear (or a clear `AzureScanError`
  if credentials are wrong — never a silent empty result).
- **Cloud remediation**: propose a remediation, confirm the "Execute"
  route returns 409 with a status about the approval not being
  APPROVED until it has been approved by two DIFFERENT names in the
  Approvals tab, and only then confirm the execute call succeeds.
- **Live Kubernetes scanning**: point at a real (or kind/minikube test)
  cluster with a `view`-scoped token, click "Run scan now," confirm
  findings appear for any privileged pods/unexpected cluster-admin
  bindings/namespaces missing NetworkPolicies that actually exist.
- **Live Tenable.io/Qualys pull**: configure real credentials for
  either vendor, click "Pull ... results," confirm findings appear
  matching that vendor's existing scan results.

To confirm the v21 features specifically:
- **Asset criticality**: open the Asset Inventory view, set an asset's
  criticality to `crown_jewel`, then reload the workspace risk score
  and confirm it decreased (more penalty) relative to before the tag
  was set (assuming that asset has at least one open finding).
- **GitHub Code Scanning push**: configure a real repo + PAT, push an
  assessment with at least one finding, and confirm the SARIF results
  appear under that repo's Security → Code scanning tab on GitHub
  within a minute or two (GitHub processes uploads asynchronously).
- **Mobile scan import**: upload a MobSF JSON report containing at
  least one `high`-severity manifest or code finding via the
  `mobile_scan` import tool and confirm a finding is created.
- **Mermaid attack path diagram**: open an assessment with findings on
  the same affected asset spanning at least two adjacent stages, click
  "Load attack path graph," and confirm an actual rendered diagram
  appears above the text lists (not just the text lists alone). If it
  doesn't render but the text lists do, check the browser console for
  a blocked request to `cdn.jsdelivr.net` — see SECURITY_MODEL.md's
  Mermaid limitation entry.

To confirm v20 features (IaC scanning, container scanning, internal
scheduler, attack path graph) and earlier versions — see prior release
notes in CHANGELOG.md, unchanged in v21.

To confirm the AI router integration (v3): open any assessment with at
least one finding, click "Ask AI to explain this finding" or "Generate
AI narrative". A 503 response means `router=orch.router` isn't wired to
a configured router on this deployment.
