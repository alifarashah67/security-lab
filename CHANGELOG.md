# Changelog

## v40 — WAF coverage audit, backup / DR readiness audit, VPN configuration audit, mobile secrets importer

The four modules proposed as "v34" are built as **defensive, read-only audits**: nothing sends attack traffic, tests a WAF bypass, or touches a device. No new PyPI dependency, credential or environment variable. 74 new tests (2255 passing in the sandbox; the 8 `test_db_exposure_probe` / `test_tls_inspector` failures also occur on the untouched v39 source — sandbox networking), 273 routes (up from 268).

**Added**
- `orchestra_security/waf_audit.py` (new) — **AWS**: internet-facing ALBs and CloudFront distributions with no web ACL, WAFv2 ACLs with no rules / count-only rules / no managed rule groups / no logging. **Azure**: Application Gateways without WAF, WAF policies disabled or detection-only (Front Door too). **GCP**: backend services with no Cloud Armor policy, policies that never block, Adaptive Protection off. Categories `waf_*`. Routes `POST /security/api/assessments/<id>/waf-audit/<aws|azure|gcp>/run`.
- `orchestra_security/backup_dr.py` (new) — **AWS**: RDS with no / short backup retention, single-AZ, no deletion protection; no AWS Backup plan, short lifecycle, stale recovery points. **Azure**: no Recovery Services vault for VMs, soft delete off, locally-redundant storage. **GCP**: Cloud SQL without backups / PITR, single-zone, no deletion protection. Thresholds `min_retention_days` (7) and `max_backup_age_hours` (48). Routes `GET`/`POST /security/api/settings/backup-dr`, `POST .../backup-dr/<provider>/run`.
- `orchestra_security/vpn_audit.py` (new) — offline analysis of pasted OpenVPN / WireGuard / strongSwan `ipsec.conf` text: weak ciphers/digests, old protocol versions, compression, missing server-certificate check, no control-channel guard, embedded keys/credentials, DNS/IPv6 leak risk, no preshared key, aggressive mode, weak DH groups, weak PSKs, DPD off. The text is never stored and secret values never appear in findings. Route `POST /security/api/assessments/<id>/vpn-audit/run`.
- `orchestra_security/mobile_secrets.py` + `adapters/mobile_secrets_adapter.py` (new importer `mobile_secrets`) — reads the MobSF sections `mobile_scan` skips (secrets, Firebase, network security config, signing certificate) or scans an uploaded APK/IPA/zip in memory with the `secrets_scan` patterns (member/size caps, zip path-traversal skipped). Stored evidence is the redacted report, never the upload.
- Compliance mapping for `waf_*`, `backup_*`, `vpn_*` and the mobile categories; Reports UI panels (cloud group +1, network group +2, importer option).
- `tests/test_waf_audit.py`, `tests/test_backup_dr.py`, `tests/test_vpn_audit.py`, `tests/test_mobile_secrets.py`; `tests/test_ui_v34.py` counts updated (51 sections, 322 ids).

## v39 — live mailbox forwarding-rule abuse detection (Google Workspace / Microsoft 365), live snapshot / machine-image public-exposure scan, secrets-in-git-history scan

Last release of the v37–v39 run. Three of the four requested v39 modules were built; the **admin-console MFA-enforcement audit** was deliberately not built (see v37's note; v30's identity scan already reports admins without MFA). Non-destructive on top of v38; no new PyPI dependency, credential or environment variable. 37 new tests (2124 total, up from 2087), 268 routes (up from 259).

**Added**
- `orchestra_security/mail_forwarding_audit.py` (new) — the persistence step of business e-mail compromise. **Google Workspace**: for every active user (up to 300) the Gmail `autoForwarding` setting and filters, read by impersonating the user with the `gmail.settings.basic` scope (Gmail settings are only readable as the mailbox owner). **Microsoft 365**: every enabled user's inbox rules (`mailFolders/inbox/messageRules`, `MailboxSettings.Read`); users without a mailbox (404) are skipped; Graph paging never followed off graph.microsoft.com. Findings: `mailfwd_external_auto_forward` (HIGH; CRITICAL when the original is trashed / archived / marked read), `mailfwd_external_forward_rule` (HIGH — forward / redirect / forward-as-attachment to an outside address), `mailfwd_hiding_rule` (MEDIUM — delete, archive or move-and-mark-read for mail about invoices, payments, passwords, security alerts, MFA…). "Outside" = not your domains (Google: the users' domains; M365: verified tenant domains) and not in `allowed_forward_domains`. When no mailbox is readable the run fails naming the missing scope/permission instead of reporting clean. Honest limit: Exchange's admin-set `ForwardingSmtpAddress` is not in Graph and is not checked. New routes `GET`/`POST /security/api/settings/mail-forwarding`, `POST /security/api/assessments/<id>/mail-forwarding/<google|m365>/run`.
- `orchestra_security/snapshot_exposure_audit.py` (new) — **AWS**: public EBS snapshots (`DescribeSnapshots RestorableBy=all`, complete) → `snapshot_public` CRITICAL; snapshots shared with accounts outside `trusted_account_ids` (`createVolumePermission`, first 200) → `snapshot_shared_untrusted` MEDIUM; public AMIs → `snapshot_image_public` HIGH, AMIs shared with untrusted accounts → LOW; manual RDS snapshots with `restore=all` → CRITICAL, untrusted shares → MEDIUM; EBS-snapshot / AMI block-public-access off → `snapshot_block_public_off` LOW (an API the account/region does not support becomes a note, not a failure). **Azure**: snapshots with `networkAccessPolicy AllowAll` → `snapshot_download_unrestricted` LOW; Compute Galleries shared as `Community` → `snapshot_image_public`. **GCP**: images / snapshots whose IAM policy grants `allUsers`/`allAuthenticatedUsers`. New routes `GET`/`POST /security/api/settings/snapshot-exposure`, `POST /security/api/assessments/<id>/snapshot-exposure/<aws|azure|gcp>/run`.
- `orchestra_security/git_history_secrets_scan.py` (new) — walks the last `max_commits` (default 300, 10–2000) commits of the default branch (or `branch`; optional `repo` override readable by the same token), runs `secrets_scan.py`'s patterns over the lines each commit ADDED (with correct new-file line numbers from the hunk headers), and checks each distinct secret against the current file: `secret_git_history_in_head` (still in the code) or `secret_git_history_removed` (deleted but still in every clone and fork — rotate it). Severity from the pattern; one finding per secret with its introducing commit, file:line and other files. Only redacted values leave the module. New routes `GET`/`POST /security/api/settings/git-history-secrets`, `POST /security/api/assessments/<id>/git-history-secrets/run`.
- `tests/test_mail_forwarding_audit.py`, `tests/test_snapshot_exposure_audit.py`, `tests/test_git_history_secrets_scan.py` — 37 new tests.

**Changed**
- `orchestra_security/compliance.py` — `mailfwd_` → A01 / CIS-3 / AC-4 (information flow) / A.5.14 (information transfer); `snapshot_` → A01 / CIS-3 / AC-3 / A.8.3; git-history categories reuse the existing `secret_` bucket (A02 / CIS-3 / SC-28 / A.8.12). `snapshot_download_unrestricted` replaced `…_export_unrestricted`, which contains the "port" keyword.
- `security_lab.py` — 9 routes, 3 Reports panels (Identity, Cloud, Code).
- `tests/test_ui_v34.py` (48 sections, 304 ids).

## v38 — live cloud resource tagging / ownership audit, live serverless over-permission audit (Lambda / Cloud Functions), live API key / credential rotation-age audit

Second release of the v37–v39 run. Three of the four requested v38 modules were built; the **CDN/WAF cache-poisoning configuration check** was deliberately not built (see v37's note). Non-destructive on top of v37; no new PyPI dependency, credential or environment variable. 39 new tests (2087 total, up from 2048), 259 routes (up from 252).

**Added**
- `orchestra_security/resource_tagging_audit.py` (new) — which resources nobody owns. Required tags are configurable (`required_tags`, default `owner, environment`; keys case-insensitive, empty values count as missing). One `tagging_missing_required` finding per resource TYPE (MEDIUM when an owner-like tag — owner/team/contact/maintainer — is missing, else LOW) with counts and up to 10 example ids; compliance % per type in the run summary. **AWS**: EC2 `DescribeInstances` (sees never-tagged instances), S3 `GetBucketTagging` per bucket (max 100; `NoSuchTagSet` = untagged), and every other type from the Resource Groups Tagging API (JSON 1.1 `GetResources`, paginated — it only returns resources that have or once had tags, documented). **Azure**: every resource in the subscription (`/resources`, `nextLink` only followed on management.azure.com). **GCP**: Cloud Asset Inventory `searchAllResources` labels (a 403 explains that the Cloud Asset API / `roles/cloudasset.viewer` is needed). New routes `GET`/`POST /security/api/settings/resource-tagging`, `POST /security/api/assessments/<id>/resource-tagging/<aws|azure|gcp>/run`.
- `orchestra_security/serverless_permission_audit.py` (new) — what an attacker gets after code execution in a function. **AWS**: every Lambda function's execution role (attached managed policies — `AdministratorAccess` → `serverless_admin_role` CRITICAL, `IAMFullAccess`/`PowerUserAccess` → escalation — customer-managed policy default versions and inline policies analysed statement by statement: `"Action": "*"`, privilege-escalation actions such as `iam:PassRole`/`iam:PutRolePolicy`/`lambda:UpdateFunctionCode` on `*` → `serverless_privilege_escalation` HIGH, `service:*` on `*` → `serverless_wildcard_permissions` HIGH), aggregated per role with the functions using it; function URLs with `AuthType NONE` and unconditioned `Principal: "*"` resource-policy statements → `serverless_public_invoke` MEDIUM. **GCP**: Cloud Functions (v2 API) running as the Compute/App Engine default service account (`serverless_default_service_account`, CRITICAL if it holds Owner), service accounts holding `roles/owner`/`roles/editor`, and `allUsers`/`allAuthenticatedUsers` invokers. New route `POST /security/api/assessments/<id>/serverless-permissions/<aws|gcp>/run`.
- `orchestra_security/credential_age_audit.py` (new) — rotation age against `max_age_days` (default 90, 7–730). **aws**: Active IAM user access keys older than the limit (`keyage_rotation_overdue`, MEDIUM; HIGH beyond 2× the limit; the key Security Lab itself uses is named; findings carry only `AKIA…1234`). **m365**: app-registration client secrets older than the limit, secrets created to live more than 2× the limit (`keyage_no_expiry`), expired secrets/certificates still registered (`keyage_expired_unremoved`). **gcp**: enabled user-managed service-account keys older than the limit. **github**: the configured token's `github-authentication-token-expiration` header — none = never expires. **stored**: every other credential in Security Lab's own settings (GitLab, CircleCI, Jenkins, Cloudflare, Slack, …) tracked by a 16-hex-char SHA-256 fingerprint and first-seen date — the secret itself is never copied; a changed value restarts its clock; ages are reported as "at least N days". New routes `GET`/`POST /security/api/settings/credential-age`, `POST /security/api/assessments/<id>/credential-age/<aws|m365|gcp|github|stored>/run`.
- `tests/test_resource_tagging_audit.py`, `tests/test_serverless_permission_audit.py`, `tests/test_credential_age_audit.py` — 39 new tests.

**Changed**
- `orchestra_security/compliance.py` — `tagging_` → A05 / CIS-4 / CM-6 / A.8.9; `serverless_` → A01 / CIS-4 / AC-3 / A.5.15; `keyage_` → A07 / CIS-16 / IA-2 / A.5.17 (all names checked against the keyword rules).
- `security_lab.py` — 7 routes, 3 Reports panels (two in Cloud, one in Identity).
- `tests/test_ui_v34.py` (45 sections, 284 ids).

## v37 — live cloud audit-logging coverage check, live third-party OAuth app audit (Google Workspace / Microsoft 365); v30 Google OAuth-grant check no longer returns a false clean result

Part of a v37–v39 run the user asked for in one go. Two of the four requested v37 modules were built; the **stale privileged-access review** and the **container image layer secrets scan** were deliberately not built (together with v38's CDN/WAF check and v39's MFA-enforcement audit they re-create the content of an earlier v34 request that was declined). Non-destructive on top of v36; no new PyPI dependency, credential or environment variable. 32 new tests (2048 total, up from 2016), 252 routes (up from 246).

**Added**
- `orchestra_security/cloud_logging_audit.py` (new) — will there be logs to investigate an incident, and will they still exist? **AWS**: no logging CloudTrail trail (`logging_cloudtrail_missing`, CRITICAL), none multi-region (`…_not_multiregion`, HIGH), log-file validation off (`…_no_validation`, LOW), the trail's S3 lifecycle expiry or CloudWatch log-group retention below `min_retention_days` (default 365; `logging_short_retention`, MEDIUM), VPCs without an ACTIVE flow log (`logging_vpc_flow_logs_missing`). CloudTrail and CloudWatch Logs are AWS JSON 1.1 APIs, so the module signs its own POSTs (with `X-Amz-Target` in the signed headers; S3/EC2 reuse `aws_scan._signed_get`). **Azure**: no subscription diagnostic setting (`logging_azure_activity_log_unrouted`, HIGH — the Activity Log then lives 90 days in-platform only), Administrative/Security/Policy categories missing, Log Analytics workspace retention below the minimum. **GCP**: no DATA_READ/DATA_WRITE audit config for allServices (`logging_gcp_data_access_logs_off`), `_Default` log bucket retention below the minimum (LOW instead of MEDIUM when export sinks exist), subnetworks without flow logs. Reuses the AWS/Azure/GCP credentials (GCP via `cloud_native_findings`' read-only cloud-platform token). New routes `GET`/`POST /security/api/settings/cloud-logging-audit`, `POST /security/api/assessments/<id>/cloud-logging-audit/<aws|azure|gcp>/run`.
- `orchestra_security/thirdparty_app_audit.py` (new) — external OAuth apps per app, across ALL users (v30 only looked at the first 15 admins): **Google Workspace** `users/{key}/tokens` for every user (up to 500), aggregated per OAuth client with user/admin counts and scope tiers (Admin SDK / cloud-platform CRITICAL, full Gmail / Gmail send / Gmail forwarding settings / full Drive HIGH, read-only mail/drive/directory MEDIUM; +1 when an admin granted it); **Microsoft 365** delegated `oauth2PermissionGrants` (incl. tenant-wide `AllPrincipals`) and Microsoft Graph application permissions (`appRoleAssignedTo`), third-party = owning tenant is neither yours nor Microsoft's, +1 for an unverified publisher; Graph pagination never followed off graph.microsoft.com. Categories `thirdparty_app_risky_access`, `thirdparty_app_tenant_wide_consent`; `trusted_apps` setting; full app inventory in the run summary. Reuses `identity_provider_scan.py`'s Google/M365 settings. New routes `GET`/`POST /security/api/settings/thirdparty-apps`, `POST /security/api/assessments/<id>/thirdparty-apps/<google|m365>/run`.
- `tests/test_cloud_logging_audit.py`, `tests/test_thirdparty_app_audit.py` — 32 new tests.

**Fixed**
- `orchestra_security/identity_provider_scan.py` (v30) — Google's `users/{key}/tokens` endpoint requires the `admin.directory.user.security` scope, which v30's token never requested, and v30 skipped every per-user error silently: its OAuth-grant check most likely returned "no broad grants" on every run. The OAuth check now requests that scope (the MFA check's token is unchanged), and when no admin's grants are readable it raises an error naming the missing scope instead of reporting a clean result. `_google_get_access_token` gained an optional `scope` argument (replacing a module-global swap that would not have been thread-safe under gunicorn's threads).

**Changed**
- `orchestra_security/compliance.py` — `logging_` → A09 Security Logging & Monitoring Failures / CIS-8 / AU-6 / A.8.16; `thirdparty_app_` → access control (names avoid `oauth_`, which contains the "auth" keyword; `…_unrouted` replaced `…_not_exported`, which contains "port").
- `security_lab.py` — 6 routes, 2 Reports panels (Cloud and Identity groups), wired by a reusable generator.
- `tests/test_identity_provider_scan.py` (mocks accept the new `scope` argument), `tests/test_ui_v34.py` (42 sections, 265 ids).

## v36 — DMARC aggregate-report analyzer (Gmail IMAP read-only, or upload): who sends as your domain, does it pass, and are you ready for p=quarantine/reject?

Picked by the user. Non-destructive on top of v35 — same locations, no `app.py` change, no new PyPI dependency (stdlib `imaplib`/`email`/`zipfile`/`gzip`), no new environment variable. 29 new tests (2016 total, up from 1987), 246 routes (up from 242).

**Added**
- `orchestra_security/dmarc_report_analyzer.py` (new) — reads the XML aggregate reports receivers send to your `rua=` address and turns them into the decision v35's `email_policy_audit.py` cannot make from DNS alone.
  - **Collection, read-only, two ways.** (1) Gmail over IMAP with a Gmail **App Password**, stored per user in plaintext and never echoed back (same convention as every credential here): mailbox opened with EXAMINE, messages fetched with `BODY.PEEK[]` (nothing marked read), no store/copy/move/delete code path — the tests' fake IMAP server fails on any of those. Search is Gmail's `X-GM-RAW "to:<rua address> has:attachment"` (plain `TO` search on other servers) in the `\All` special-use folder (Gmail's "All Mail" whatever its localized name), so archived reports count; only UIDs above the last one seen are fetched, reset safely on a UIDVALIDITY change; at most 200 mails per run. (2) Manual upload of `.xml` / `.xml.gz` / `.zip`, no mail credential at all. *Why not the main app's existing Google OAuth (it has gmail.readonly): that token belongs to the main app's owner while Security Lab data is per user, so reusing it would let any Security Lab user read the owner's mail — and Security Lab must stay installable standalone.*
  - **Parsing**: zip (≤ 5 entries) / gzip / plain XML, each capped at 20 MB decompressed (zip-bomb safe), parsed with `xml_safety.py` (entity tricks rejected), namespaces stripped so RFC 7489 and DMARCbis reports both parse. Reports stored once per user (reporter + report id; re-delivered reports are not double-counted), kept 180 days.
  - **Analysis** over a window (default 30 days), per source IP: messages, % aligned-DKIM pass, % aligned-SPF pass, % DMARC pass, reverse-DNS name (best-effort, top 40), DKIM signing domains; classified against your `known_senders` (IP/CIDR, hostname patterns like `*.google.com`, DKIM domains like `sendgrid.net`). Findings: `dmarc_agg_sender_alignment_failing` (a known or partly-passing sender whose mail fails DMARC > 2% — real mail enforcement would block; HIGH at ≥ 1% of all volume; the reasoning names the likely cause — DKIM missing for that service, SPF include missing, or forwarding), `dmarc_agg_unknown_sender` (never passes, not known — spoofing or a forgotten service), `dmarc_agg_policy_upgrade_ready` (INFO, with the concrete next step: none → quarantine with a pct ramp, quarantine → reject). Run summary: verdict READY / READY_AFTER_REVIEW / NOT_READY / INSUFFICIENT_DATA (< 7 days or < 50 messages of reports) plus the full per-sender table, shown in the dashboard.
  - New routes `GET`/`POST /security/api/settings/dmarc-reports`, `POST /security/api/dmarc-reports/upload`, `POST /security/api/assessments/<id>/dmarc-reports/run`. Panel in the Reports view's *Network & external exposure* group, next to v35's DMARC/SPF audit.
- `tests/test_dmarc_report_analyzer.py` (new) — 29 tests on sample report XML (RFC 7489 and namespaced), zip/gz/xml extraction, decompression bombs, entity tricks, de-duplication and retention, every verdict, known-sender matching by CIDR / rDNS / DKIM domain, a fake IMAP server (new-UIDs-only, UIDVALIDITY reset, Gmail-extension fallback, bad attachments, login failure), the scheduler hook, settings, and the routes.

**Changed**
- `orchestra_security/scheduler.py` — registers `dmarc_report_analyzer.check_if_due` (when the user enabled it: collects new reports once per interval, default daily; it never creates findings on its own — analysis happens when someone clicks "Collect & analyze now" in an assessment).
- `orchestra_security/compliance.py` — prefix `dmarc_agg_` (same bucket as the other email-policy categories); names avoid "source" and "enforcement", both of which contain the "rce" keyword.
- `tests/test_ui_v34.py` — Reports counts for the new panel (40 sections, 252 ids).

**Not changed**
- No behaviour change to any v1–v35 route; all 1987 pre-v36 tests pass.

## v35 — live CI/CD (GitLab / CircleCI / Jenkins) secrets & config audit, live DMARC/SPF policy strength audit, live Certificate Transparency monitoring, live Kubernetes NetworkPolicy audit

Four items picked by the user as v35 priorities. Non-destructive on top of v34 — same `security_lab.py` + `orchestra_security/` locations, no `app.py` change, no new PyPI dependency or environment variable. 90 new tests (1987 total, up from 1897), 242 routes (up from 232). **First release deployed through the synced build source** (`/opt/ai-orchestra` → image rebuild → recreate) instead of `docker cp` into the container — see DEPLOYMENT.md.

**Added**
- `orchestra_security/cicd_audit.py` (new) — CI systems beyond v30's GitHub Actions scan. **GitLab** (token with read_api): `.gitlab-ci.yml` on the default branch scanned for hardcoded secrets and `curl|sh`-style remote scripts; CI/CD variables whose NAME looks secret but are not masked (`cicd_unmasked_secret_variable`, HIGH) or not protected (`cicd_unprotected_variable`, MEDIUM) — the API returns variable VALUES, which are discarded immediately and never stored, logged or put in a finding (a test plants a value and asserts it appears nowhere); public project with public job logs (`cicd_public_job_logs`). **CircleCI**: forked-PR builds that also receive secrets (`cicd_fork_pr_secrets`, HIGH; v2 project-settings endpoint with v1.1 fallback, which needs the full `github`/`bitbucket` VCS name) and the latest pipeline's config source. **Jenkins**: an unauthenticated probe of the root API — answered = `cicd_anonymous_read_access` (HIGH), `useSecurity:false` = `cicd_jenkins_security_disabled` (CRITICAL) — and each top-level job's `config.xml` (max 50; a job URL pointing to another host is never followed). Secret detection reuses `secrets_scan.py`'s patterns and one-way `redact()`; `$VAR`/`${VAR}`/`${{ … }}` references are not reported. New routes `GET`/`POST /security/api/settings/cicd-audit`, `POST /security/api/assessments/<id>/cicd-audit/<gitlab|circleci|jenkins>/run`.
- `orchestra_security/email_policy_audit.py` (new) — DMARC/SPF policy STRENGTH for a configured list of sending domains, i.e. exactly what v18's presence-only `adapters/dns_security_check.py` documents it does not validate: duplicate DMARC records (receivers then apply none), invalid records (no `v=DMARC1` first / bad `p`), `p=none`, `pct<100`, `sp=none` under an enforcing `p`, missing `rua`; SPF missing / duplicate (permerror) / `+all` / neutral (`?all` or no `all` without `redirect`) / `~all` (MEDIUM when DMARC isn't enforcing, LOW when it is) / deprecated `ptr` / **the 10-DNS-lookup limit counted recursively through `include:` and `redirect=`** the way receivers count it (loop- and depth-safe). Per-domain "enforced / not enforced" verdict in the run summary. Passive DNS only. New routes `GET`/`POST /security/api/settings/email-policy`, `POST /security/api/assessments/<id>/email-policy/run`.
- `orchestra_security/ct_monitor.py` (new) — Certificate Transparency MONITORING (v17's `ct_recon.py` is one-shot recon with no memory): per configured domain it remembers which crt.sh entries it has seen, so each run reports only new certificates (within `lookback_days`), judged against operator-maintained `expected_subdomains` patterns (`ct_monitor_unexpected_subdomain`, MEDIUM — shadow-IT lead, one finding per name) and, if set, `expected_issuers` (`ct_monitor_unexpected_issuer`, HIGH — mis-issuance signal). First run records the baseline but still evaluates the lookback window. A crt.sh failure is an error, never "nothing new". **Found by a live read-only check right after the first deploy:** crt.sh answers HTTP 404 (not 5xx) when its database query fails or times out under load — the same query returned 404 and, seconds later, 200 with data — so fetches now retry twice (404/429/5xx and connection errors, 4 s then 10 s) before reporting a failure, and the error message says so instead of blaming rate limits. New routes `GET`/`POST /security/api/settings/ct-monitor`, `POST /security/api/assessments/<id>/ct-monitor/run`.
- `orchestra_security/k8s_netpol_audit.py` (new) — in namespaces that HAVE NetworkPolicies: running pods no Ingress policy selects (`k8s_netpol_uncovered_pods`), no policy selecting all pods (`k8s_netpol_no_default_deny`), rules allowing any source (`k8s_netpol_allow_all_ingress`), `0.0.0.0/0`/`::/0` ipBlocks without `except` (`k8s_netpol_internet_cidr`), `namespaceSelector: {}` peers (`k8s_netpol_open_to_all_namespaces`), allow-all egress (`k8s_netpol_allow_all_egress`). Full `matchLabels`/`matchExpressions` semantics; hostNetwork and completed pods skipped. Namespaces with NO policy are not repeated (v24's `k8s_scan.py` already reports them; counted in the summary). Reuses the Kubernetes connection; `view` covers the three lists it reads. New route `POST /security/api/assessments/<id>/k8s-netpol-audit/run`.
- Reports view: the four panels sit inside v34's groups — CI/CD in *Code & supply chain* (now 5), DMARC/SPF and CT in *Network & external exposure* (now 5), NetworkPolicy in *Containers & Kubernetes* (now 6).
- `tests/test_cicd_audit.py`, `tests/test_email_policy_audit.py`, `tests/test_ct_monitor.py`, `tests/test_k8s_netpol_audit.py` — 90 new tests (including the transient-404 retry observed live).

**Changed**
- `orchestra_security/compliance.py` — prefixes `cicd_`, `email_policy_`, `ct_monitor_`, `k8s_netpol_` (network segmentation: A05/CIS-12/SC-7/A.8.20) and exact rules putting the three secret-exposure CI categories in the secrets bucket and the two Jenkins access categories in broken access control. Category names were chosen to dodge `_KEYWORD_RULES` substrings (`dmarc_no_rua`, not `…_reporting`, which contains "port"; nothing in `ct_monitor_*` says "certificate", which contains "cert"); tests pin every one. Also restores the space lost in v33 in `_EXACT_RULES["domain_expired"] = (…)` (cosmetic).
- `tests/test_ui_v34.py` — expected Reports counts updated for the 4 new panels (39 sections, 239 ids); the wiring test now checks that the group wiring runs after every panel's own wiring instead of matching one exact line.

**Not changed**
- No behaviour change to any v1–v34 route; all 1897 pre-v35 tests pass (two of them with updated expected counts, above).

## v34 — dashboard UI: shared AI Orchestra design tokens, Reports view grouped into collapsible domains, double-encoded "·" fixed

UI-only, picked by the user after a UI review; approved from before/after screenshots before deploying. Non-destructive on top of v33 — only `security_lab.py` changes (plus one new test file); no route, setting, module, dependency or environment variable is added or removed. 8 new tests (1897 total, up from 1889), 232 routes (unchanged).

**Changed**
- `security_lab.py` — **design tokens shared with the main chat.** The dashboard's style block no longer defines its own palette: it inlines the main app's `ui_tokens.css` (via `ui_tokens.py`, shipped with the main app in the same `/app` directory — NOT in this zip) at import time, the same file the chat page uses. The dashboard now uses the chat's background (`#05070f`), accent (`#5686f5`, was `#4f8cff`), font stack (`-apple-system, "Segoe UI", system-ui` — Roboto is gone), violet primary-button gradient, radius scale (6/9/12px + pill) and severity/status colours; all ~20 hard-coded component colours (badges, inputs, buttons, banner, active row) were replaced with tokens. Dark only (the user's choice for now). On a standalone install without `ui_tokens.py`, the page falls back to `_LEGACY_UI_TOKENS` — the original v1–v33 palette — and keeps working (`security_lab.UI_TOKENS_SOURCE` says which is in use).
- `security_lab.py` — **Reports view grouped.** The 35 integration panels that had accumulated from v20 to v33 as one flat ~7,900px list are now 8 collapsible `<details>` groups: Reports & sharing (2), Cloud — AWS/GCP/Azure (10), Identity, access & secrets (5), Containers & Kubernetes (5), Network & external exposure (3), Code & supply chain (4), Vulnerability feeds (3), Alerts & automation (3). All start collapsed (~820px); a filter box shows only matching panels and opens their groups; Expand all / Collapse all; which groups are open is remembered per browser in `localStorage` (a convenience only — wrapped in try/catch, never required). Each panel's markup was moved verbatim: all 209 v33 element ids are unchanged (3 added: the filter and the two buttons), so every existing `wire*()` function works untouched. The report-download buttons now wrap instead of squeezing their labels, and the empty report-output box stays hidden until a report is loaded.
- `security_lab.py` — **8 double-encoded "·" fixed.** The page source literally contained `Â·` (U+00C2 U+00B7) in 8 places (e.g. the assessment list's "DRAFT · demo" rendered as "DRAFT Â· demo"). Not a charset problem — Flask already serves the page as `text/html; charset=utf-8` (a first attempt that set the charset explicitly produced a doubled header and was caught by the new test, then reverted).
- `tests/test_ui_v34.py` (new) — 8 tests: page served as UTF-8 with no `Â` left; Roboto and the old `--sub` variable gone; **every CSS variable the page uses is defined** in the legacy fallback; the shared tokens are picked up when `ui_tokens` is importable (fresh interpreter with a stub module on the path); the 8 groups in order and all 35 panels inside them, none loose; ids unique (212) and every id the group wiring looks up exists; each group's count badge matches its panels; the group wiring is called.

**Not changed**
- No behaviour change to any route; all 1889 pre-v34 tests pass unmodified.
- `orchestra_security/`: zero lines changed.

## v33 — live Terraform/IaC drift detection, live Kubernetes RBAC over-permission audit, live look-alike/phishing domain monitoring, live Docker Hub public image exposure scan

Four items picked by the user as v33 priorities. Non-destructive on top of v32 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree, no `app.py` changes, no new PyPI dependency, no new environment variable, and NO new secret stored anywhere (IaC drift and the RBAC audit reuse the AWS/GCP/Azure/Kubernetes credentials earlier versions already configured; look-alike monitoring and the Docker Hub scan need no credential at all). 83 new tests (1889 total, up from 1806), 232 routes (up from 224).

**Added**
- `orchestra_security/iac_drift_scan.py` (new) — compares a Terraform state file (format v4 / Terraform 0.12+, pasted or uploaded per run) against the LIVE account: `aws_security_group` + `aws_s3_bucket`, `google_compute_firewall` + `google_storage_bucket`, `azurerm_network_security_group` + `azurerm_storage_account`. For each: does it still exist, and does its internet exposure (0.0.0.0/0 ingress port signature / internet-sourced inbound rule / blob public access) match what Terraform applied. Categories `iac_drift_internet_exposure_added` (HIGH), `iac_drift_deleted_outside_terraform` (MEDIUM), `iac_drift_attribute_changed` (LOW — narrower live than in code), and opt-in `iac_drift_unmanaged_cloud_asset` (LOW, capped at 50 — off by default since one state file rarely covers a whole account). Live data comes only from the EXISTING `aws_scan`/`gcp_scan`/`azure_scan` GET helpers (no new signing code); resources in another AWS region / GCP project / Azure subscription than the configured one are skipped and counted, never reported as deleted. **The state file is never stored** — Terraform state routinely holds plaintext secrets, so evidence contains only the findings plus a count summary (a test asserts a secret planted in a state attribute never reaches stored evidence). The live counterpart of v20's static `iac_scan.py`, with a distinct `iac_drift_` prefix so the two evidence sources are never conflated. New route `POST /security/api/assessments/<id>/iac-drift/<aws|gcp|azure>/run`; a new panel renders in the Reports view.
- `orchestra_security/k8s_rbac_audit.py` (new) — resolves every ClusterRoleBinding AND RoleBinding to the rules of the role it grants and flags over-permission, closing the gaps in v24's single `k8s_scan.py` RBAC check without repeating it: broad built-in groups (`system:anonymous`/`system:unauthenticated`/`system:authenticated` — which `k8s_scan.py` skips entirely because of their `system:` prefix) holding real power (`k8s_rbac_public_group_binding`, CRITICAL); the `default` ServiceAccount holding real power (`k8s_rbac_default_service_account_bound`, HIGH); namespaced RoleBindings to `cluster-admin` (`k8s_rbac_namespaced_cluster_admin`, HIGH — `k8s_scan.py` never reads RoleBindings); custom roles with `*`/`*`/`*` rules, i.e. cluster-admin in all but name (`k8s_rbac_wildcard_permissions`, HIGH); `escalate`/`bind`/`impersonate` (`k8s_rbac_privilege_escalation_verbs`, HIGH); cluster-wide secret read (`k8s_rbac_cluster_wide_secret_read`, HIGH) and pod exec (`k8s_rbac_cluster_wide_pod_exec`, MEDIUM). One finding per (binding, subject), most specific category wins; built-in discovery/public-info bindings, `system:` control-plane identities and kube-system ServiceAccounts are not flagged. Reuses `k8s_scan.py`'s credentials and GET helper; the token needs list on the four RBAC object kinds (see DEPLOYMENT.md). New route `POST /security/api/assessments/<id>/k8s-rbac-audit/run`; a new panel in the Reports view.
- `orchestra_security/lookalike_domain_monitor.py` (new) — brand look-alike domain monitoring: for up to 5 configured brand domains, generates up to 60 look-alikes each (homoglyphs such as `o`→`0`/`m`→`rn`, phishing affixes such as `-login`/`-secure`/`-verify`, 12 TLDs, plus the omission/transposition/doubling edits v28's email check already used), checks A AND MX records on a small thread pool (a mail-only phishing domain has no website), and asks RDAP (reusing `adapters/domain_expiry_check.py`'s `_rdap_lookup()` as-is, capped at 25 lookups per run) when each live one was registered. `lookalike_domain_newly_registered` (within a configurable window, default 30 days — HIGH with MX, MEDIUM without) and `lookalike_domain_registered` (LOW). An `owned_domains` allowlist keeps the brand's own defensive registrations out. Passive only: DNS via the public resolver and RDAP via rdap.org, nothing ever sent to a look-alike domain. Goes beyond v28's `email_typosquat_domain_registered` (≤15 single-edit permutations, A record only, no registration date, scope-target adapter). New routes `GET`/`POST /security/api/settings/lookalike-domains`, `POST /security/api/assessments/<id>/lookalike-domains/run`; a new panel in the Reports view.
- `orchestra_security/dockerhub_exposure_scan.py` (new) — lists what an ANONYMOUS caller can pull from a configured Docker Hub namespace (`/v2/namespaces/<ns>/repositories?ordering=last_updated`, falling back to the long-stable `/v2/repositories/<ns>/`). **Docker Hub limits anonymous listing to the first 100 repositories** (page 2 answers HTTP 403 "pagination offset too large for anonymous requests") — found by a live read-only check against the real API before deploying, which the first (mock-only) version of this module did not handle: it treated that 403 as a hard error. Fixed by (1) ordering by `last_updated`, so the visible 100 are the most recently changed repos — where an accidental public flip shows up, (2) looking up every EXACT name in `expected_private_repos` directly (`/v2/namespaces/<ns>/repositories/<repo>`, 200 = public, 404 = not), which has no cap, so the HIGH check is complete for named repos in any namespace size, and (3) reporting the cap in the run summary with Docker Hub's own total public count. A nonexistent namespace answers 200 with zero repos, same as one with nothing public — the summary says so. The anonymous view is by definition the public one, so no Docker Hub credential is asked for or stored. Each public repo is classified against user-configured `expected_private_repos` / `allowed_public_repos` patterns: `dockerhub_expected_private_repo_public` (HIGH), `dockerhub_sensitive_named_repo_public` (MEDIUM — name contains internal/private/secret/prod/staging/infra/…), `dockerhub_unreviewed_public_repo` (LOW), allowlisted → no finding; each carries the public pull count. Complements v25's `container_registry_scan.py`, which deliberately leaves Docker Hub out and checks vulnerabilities, not exposure. New routes `GET`/`POST /security/api/settings/dockerhub-exposure`, `POST /security/api/assessments/<id>/dockerhub-exposure/run`; a new panel in the Reports view.
- `tests/test_iac_drift_scan.py`, `tests/test_k8s_rbac_audit.py`, `tests/test_lookalike_domain_monitor.py`, `tests/test_dockerhub_exposure_scan.py` — 83 new tests, including the Docker Hub behaviors observed live (the anonymous 403 at offset 100, the direct lookup, 400 for an invalid namespace).

**Changed**
- `security_lab.py` — the 8 routes and 4 Reports-view panels above. The v33 routes share a small `_record_live_scan()` / `_assessment_for_live_scan()` helper pair (evidence → provisional findings → audit event, and the assessment-state gate) instead of repeating that block four more times; the run routes also return the scan's `summary` so the panel can say what was compared/skipped. Every pre-v33 route is untouched.
- `orchestra_security/compliance.py` — three new `_PREFIX_FALLBACK` entries: `k8s_rbac_` → A01/CIS-4/AC-3/A.5.15 (over-broad RBAC is broken ACCESS CONTROL, not generic misconfiguration), `lookalike_domain_` → same bucket as v28's `email_typosquat_domain_registered`, `dockerhub_` → A05/CIS-3/AC-3/A.8.12 (data protection / leakage). `iac_drift_*` needs no entry — it falls through to v20's existing `iac_` prefix. All new category names were checked against `_KEYWORD_RULES` substrings (e.g. "resource" contains "rce" and would have been mis-bucketed as Injection), and tests pin every new category's mapping.

**Not changed**
- No behavior change to any v1–v32 route. All 1806 pre-v33 tests still pass unmodified.
- `k8s_scan.py`, `aws_scan.py`, `gcp_scan.py`, `azure_scan.py`, `dns_lite.py`, `adapters/domain_expiry_check.py`, `adapters/email_security_scan.py`, `container_registry_scan.py`: zero lines changed — v33 only calls their existing functions.

## v32 — AI Orchestra Live English Coach discoverability card on the main dashboard

One small, UI-only item picked by the user. Non-destructive on top of v31 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree, no `app.py` changes, no new route, no new setting, no new dependency. 4 new tests (1806 total, up from 1802), 224 routes (unchanged).

**Added**
- `security_lab.py` — a new static, informational panel (`id="englishCoachCard"`) in the main dashboard's left column, directly under the Workspace panel: title "AI Orchestra Live English Coach", a short note that it is a SEPARATE Chrome extension (a live English-class assistant for Google Meet, not part of Security Lab or this Flask app), and install steps — open `chrome://extensions`, turn on Developer mode, Load unpacked, select `ai-orchestra-live-english-coach/chrome_extension` (the separate project's `chrome_extension` folder), and start that project's local backend (`python language_coach.py`, `ws://localhost:8765`) before clicking Start. Discoverability only: no link, no button, no JS — plain markup in `_PAGE_HTML`, so it renders even if the dashboard's JS fails and is never replaced when `detailPane` re-renders. The folder is given as a project-relative path, not a machine-specific absolute path, since the dashboard is served to every user.
- `tests/test_english_coach_card.py` (new) — 4 tests: the card is served on `/security`, carries the install steps, contains nothing clickable (`<a`, `<button`, `href=`, `onclick`), and sits in the static left column after the Workspace panel and before `detailPane`.

**Not changed**
- No behavior change to any v1–v31 route. All 1802 pre-v32 tests still pass unmodified.
- The Live English Coach project itself: zero lines changed. Security Lab does not bundle, serve, or talk to it.

## v31 — live cloud-native findings aggregation (GuardDuty/Security Hub/Defender for Cloud/SCC), live public database exposure scan (RDS/Cloud SQL/Redis/MongoDB), live TLS certificate expiry & misconfig scan, live Snyk/Dependabot vulnerability feed ingestion

Four items picked by the user as v31 priorities. Non-destructive on top of v30 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree, no `app.py` changes (reuses the existing mount call and every existing AWS/Azure/GCP/GitHub credential already configured by earlier versions). 83 new tests (1802 total, up from 1719), 224 routes (up from 217).

**Added**
- `orchestra_security/cloud_native_findings.py` (new) — live, read-only pull of findings each cloud provider's OWN managed detection service has ALREADY computed, rather than this codebase computing anything itself: **AWS GuardDuty** (`ListDetectors` + `ListFindings` + `GetFindings`) and **AWS Security Hub** (`GetFindings`, `RecordState=ACTIVE` only) — two differently-shaped REST-JSON APIs behind one dispatch, with GuardDuty's plain-GET `ListDetectors` reusing `aws_scan._signed_get()` and a new local REST-JSON SigV4 POST signer (payload hash = SHA-256 of the actual body, same reasoning `cloud_cost_monitor.py`'s own POST signer already documents) for the POST-verbed-but-still-read-only `ListFindings`/`GetFindings`/`GetFindings` calls; **Azure Defender for Cloud** (`Microsoft.Security/assessments`, `status.code="Unhealthy"` only), a plain ARM GET reusing `azure_scan.py`'s token exchange and signed-GET helper directly; and **GCP Security Command Center** (`sources/-/findings`, `state="ACTIVE"` only), which needs its own RS256 JWT with the broader `cloud-platform.read-only` scope `gcp_scan.py`'s own JWT does not request, and the ONE new setting this feature needs — `gcp_scc_parent` (an organization/folder/project resource name; SCC has no way to auto-discover this for a bare service account key). AWS/Azure otherwise reuse those sibling modules' EXISTING credentials with zero new settings. New routes `GET`/`POST /security/api/settings/cloud-native-findings`, `POST /security/api/assessments/<id>/cloud-native-findings/<aws_guardduty|aws_securityhub|azure_defender|gcp_scc>/run`; a new panel renders in the Reports view.
- `orchestra_security/public_db_exposure_scan.py` (new) — live public database exposure scan, the AWS RDS / GCP Cloud SQL half: `rds:DescribeDBInstances` (reusing `aws_scan._signed_get()` directly — RDS speaks the SAME Query-protocol GET API shape as EC2) flags any instance with AWS's own `PubliclyAccessible=true`; `sqladmin.instances.list` (its own RS256 JWT, needing Cloud SQL Admin's `sqlservice.admin` scope) flags an instance with `ipv4Enabled=true` AND an explicit `0.0.0.0/0` `authorizedNetworks` entry. Both reuse `aws_scan.py`'s/`gcp_scan.py`'s EXISTING credentials, no new settings. New routes `POST /security/api/assessments/<id>/public-db-exposure/<aws_rds|gcp_cloudsql>/run`; a new panel renders in the Reports view.
- `orchestra_security/adapters/db_exposure_probe.py` (new) — live public database exposure scan, the Redis / MongoDB half: unlike RDS/Cloud SQL, neither AWS ElastiCache nor a self-hosted/Atlas MongoDB instance exposes a comparable "publicly accessible" flag through a credential-light cloud API, so this is instead a `runner.NETWORK_ADAPTERS`-style live TCP probe against THIS ASSESSMENT'S SCOPE TARGET, reusing the EXISTING `port_discovery` category (`port_scanner.py`'s own — no new `policy.ALLOWED_TOOL_CATEGORIES` entry needed). **Redis**: a genuine confirmed finding — sends a plain-text RESP `PING`, and a `+PONG` reply with no authentication is a real CRITICAL `redis_unauthenticated_access` finding; a `-NOAUTH`/`-ERR` reply is correctly treated as a GOOD outcome (no finding), never conflated with reachability. **MongoDB**: an HONEST reachability-only MEDIUM `mongodb_open_port_candidate` finding — confirming authentication would require hand-rolling MongoDB's binary BSON wire protocol, which this stdlib-only codebase does not have, so this is explicitly a "candidate requiring manual verification" (the same honesty pattern `adapters/subdomain_takeover.py` already established), never a false confirmed-unauthenticated claim it can't actually back up. Reachable through the existing generic actions/approvals routes like any other network tool — no bespoke route added.
- `adapters/tls_inspector.py` (**Changed**, not new — see below) gains v31's live TLS certificate expiry & misconfiguration scan.
- `orchestra_security/vuln_feed_import.py` (new) — unified vulnerability FEED ingestion: a new live **Snyk** pull (v1 Aggregated Issues API, `Authorization: token` auth, one configured org+project) alongside v23's EXISTING `dependabot_import.py`, exposed together behind one dispatch function and one dashboard panel — same "two vendors, one module" posture as v24's `vuln_platform_import.py` (Tenable.io/Qualys). The `dependabot` provider is a THIN, unmodified pass-through to `dependabot_import.fetch_alerts()`/`parse_alerts()` — zero new Dependabot logic, v23's own dedicated route is untouched. New routes `GET`/`POST /security/api/settings/snyk-import`, `POST /security/api/assessments/<id>/vuln-feed/<snyk|dependabot>/run`; a new panel renders in the Reports view.
- `tests/test_cloud_native_findings.py`, `tests/test_public_db_exposure_scan.py`, `tests/test_db_exposure_probe.py`, `tests/test_tls_inspector.py` (the first test file this adapter has ever had), `tests/test_vuln_feed_import.py` — 83 new tests. Full suite: 1802 passed/skipped (was 1719 in v30).

**Changed**
- `orchestra_security/adapters/tls_inspector.py` — v1 only ever flagged an outdated negotiated protocol version and an ALREADY-expired certificate. v31 adds: expiry WARNING windows (CRITICAL if expired, HIGH within `critical_window_days` [default 7], MEDIUM within `warning_window_days` [default 30] — the SAME day-window pattern `adapters/domain_expiry_check.py` established for domain expiry, category `tls_cert_expiry_warning`); self-signed certificate detection (`tls_self_signed_certificate`, a structural issuer==subject check); hostname mismatch detection against the certificate's CN and every SAN DNS entry, with basic `*.example.com` wildcard support (`tls_hostname_mismatch`); and, only when the optional `cryptography` package is installed (same auto-detect-and-degrade pattern `gcp_scan.py`/`pdf_signing.py` already use), a weak signature hash (MD5/SHA-1, `tls_weak_signature_algorithm`) and weak RSA key size (<2048 bits, `tls_weak_key_size`) check. This REQUIRED switching the adapter's TLS handshake from the default *verifying* context to an explicit `CERT_NONE`/`check_hostname=False` context — under v1's default-verifying context, a self-signed or hostname-mismatched certificate made the handshake itself raise `SSLCertVerificationError`, which the adapter caught and reported as `exit_status="error"`, meaning v1 could never actually PRODUCE a self-signed or hostname-mismatch FINDING, only fail to connect. v31 connects the same way professional TLS-scanning tools (sslyze, testssl.sh) do — inspecting whatever certificate is presented, not enforcing a browser's trust policy — and does its own classification against it.
- `orchestra_security/compliance.py` — one new `_PREFIX_FALLBACK["snyk_"]` entry (same vulnerable/outdated-component bucket as `dependabot_alert`/`container_vuln`). Every other v31 category needed NO new compliance.py entry at all: `cloud_native_findings.py`'s and `public_db_exposure_scan.py`'s `aws_`/`azure_`/`gcp_`-prefixed categories already fall through to the EXISTING `aws_`/`azure_`/`gcp_` prefix fallbacks (fixed in v30), and `adapters/db_exposure_probe.py`'s `redis_unauthenticated_access`/`mongodb_open_port_candidate` already match the EXISTING `"auth"`/`"port"` `_KEYWORD_RULES` substrings — found while wiring v31's mapping and confirmed by new tests in `test_compliance_mapping.py` rather than assumed.
- `orchestra_security/runner.py` — `NETWORK_ADAPTERS` gained `"db_exposure_probe"`; `adapters/__init__.py`'s `ADAPTERS` dict gained the same entry. No other adapter's registration changed.

**Not changed**
- No behavior change to any v1–v30 route's success path. All 1719 pre-v31 tests still pass unmodified.
- `dependabot_import.py` itself: zero lines changed. `vuln_feed_import.py`'s `dependabot` provider calls its existing public functions as-is.
- `aws_scan.py`/`azure_scan.py`/`gcp_scan.py`/`tls_inspector.py`'s own credential/settings storage: unchanged. Every v31 module that needs AWS/Azure/GCP access reads those sibling modules' existing `_credentials()` rather than asking for a duplicate credential.

## v30 — live GitHub Actions workflow scanning, live Google Workspace/M365 identity posture, outbound-egress checks for AWS/GCP/Azure, live supply-chain-risk registry verification

Non-destructive on top of v29 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree, no `app.py` changes (reuses the existing mount call and, for GitHub-touching features, v21's existing GitHub credential storage).

**Added**
- `orchestra_security/github_actions_scan.py` (new) — live, read-only GitHub Actions workflow security scan: unpinned third-party actions (a `uses:` reference not pinned to a full commit SHA), missing or overly-broad workflow `permissions:` blocks, and the classic `pull_request_target` + untrusted-checkout privilege-escalation pattern. Reuses the SAME repo/token already configured for v21's GitHub Code Scanning push (`github_code_scanning.get_repo_and_token()`) — no second GitHub credential step. Deliberately has NO YAML library dependency (this codebase's only optional third-party package remains `cryptography`) — workflow files are scanned with line-oriented regex heuristics, not a real YAML parser, a documented, honest limitation. New route `POST /security/api/assessments/<id>/github-actions-scan/run`; a new panel renders in the Reports view.
- `orchestra_security/identity_provider_scan.py` (new) — live, read-only Google Workspace / Microsoft 365 identity security posture scan: MFA/2-Step-Verification enrollment gaps (especially on admin accounts) and, for Microsoft 365, whether ANY enabled Conditional Access policy actually enforces MFA org-wide. Needs TWO ENTIRELY NEW CREDENTIALS (a Google Workspace domain-wide-delegated service account, and an Azure AD app registration with Microsoft Graph application permissions) — neither `gcp_scan.py`'s nor `azure_scan.py`'s existing credentials can be reused, since both are scoped for infrastructure APIs, not Admin SDK Directory / Graph. New routes `GET`/`POST /security/api/settings/identity-provider-scan`, `POST /security/api/assessments/<id>/identity-provider-scan/<google_workspace|m365>/<check>/run`; a new panel renders in the Reports view.

**Changed**
- `aws_scan.py`/`azure_scan.py`/`gcp_scan.py` — added an OUTBOUND-egress mirror of each provider's existing inbound-open-to-the-internet check (unrestricted egress on an AWS security group / Azure NSG / GCP firewall rule), new categories `aws_sg_open_egress_to_internet`/`azure_nsg_open_egress_to_internet`/`gcp_firewall_open_egress_to_internet`.
- `compliance.py` — while wiring the new egress categories' compliance mapping, found and fixed a real gap dating to v23: the `aws_`/`gcp_`/`azure_` prefix-fallback entries referenced in this file's own comments since v23 had never actually been added to `_PREFIX_FALLBACK`, so every v22+ live-cloud finding (not just the new egress ones) had been silently reported as `basis="unmapped"` in every compliance report until this fix.
- `supply_chain_risk.py` — added an opt-in `live_registry_check=True` mode that actually queries the real npm/PyPI registry for each typosquat lead; a lead confirmed as a currently-published package name escalates from MEDIUM to HIGH severity.

## v29 — live stale/EOL container image scan, Linear ticket tracker support, automatic CRITICAL/HIGH ticket creation, live Slack workspace security scan, software supply chain risk score

Non-destructive on top of v28 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree, no `app.py` changes.

**Added**
- `orchestra_security/stale_image_scan.py` (new) — live stale/EOL container image detection across a running Kubernetes cluster and AWS ECR: checks running-pod and registry image tags against a curated list of known end-of-life base-image patterns, and (ECR only, where a real push timestamp is available) flags images older than a configurable age threshold. Reuses `k8s_scan.py`'s and `aws_scan.py`'s existing credentials/HTTP helpers, no new settings of its own beyond an age threshold. New route `POST /security/api/assessments/<id>/stale-image-scan/<k8s|ecr>/run`; a new panel renders in the Reports view.
- `orchestra_security/slack_workspace_scan.py` (new) — live, read-only Slack WORKSPACE security posture scan (a new credential, a Slack Bot User OAuth Token, unrelated to v25's outbound-only `slack_teams_alerts.py`): externally-shared channels, and Slack apps installed with an overly broad OAuth scope. New routes `GET`/`POST /security/api/settings/slack-workspace-scan`, `POST /security/api/assessments/<id>/slack-workspace-scan/<check>/run`; a new panel renders in the Reports view.
- `orchestra_security/supply_chain_risk.py` (new) — software supply chain risk score: package-name typosquat detection (Damerau-Levenshtein distance-1 against a curated popular-package list) against the SAME SBOM already imported via v14's `adapters/sbom_importer.py`, plus a small composite 0-100 score. No new credential, no new network call by default — re-reads SBOM bytes already stored as Evidence. New routes `GET /security/api/assessments/<id>/supply-chain-risk/score`, `POST /security/api/assessments/<id>/supply-chain-risk/scan`; a new panel renders in the Reports view.
- `orchestra_security/auto_ticketing.py` (new) — opt-in AUTOMATIC ticket creation for new CRITICAL/HIGH findings, built entirely on top of the existing `ticketing.py` (adds no new provider integration of its own) — fires the same `ticketing.create_ticket_for_finding()` the existing manual "Create ticket" button already calls, from a separate async-safe trigger rather than inline in `create_finding()`. New routes `GET`/`POST /security/api/settings/auto-ticketing`.

**Changed**
- `ticketing.py` — added Linear as a fourth ticket-tracker provider, alongside the existing GitHub Issues / Jira / (v14) ServiceNow.

## v28 — live secrets manager rotation scanning, live GitHub org security posture, real DKIM + typosquat email security scan, dedicated PagerDuty/Opsgenie incident alerting

Non-destructive on top of v27 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree, no `app.py` changes.

**Added**
- `orchestra_security/secrets_manager_scan.py` (new) — live, read-only secret-ROTATION-posture scanning across AWS Secrets Manager, GCP Secret Manager, and HashiCorp Vault. Never reads a secret's VALUE, only its rotation/versioning metadata — the single most important guarantee this module makes; enforced structurally, not just by convention (`tests/test_secrets_manager_scan.py` greps this module's own source for the AWS/GCP value-fetching action names and asserts zero matches). New routes `GET`/`POST /security/api/settings/secrets-manager-scan`, `POST /security/api/assessments/<id>/secrets-manager-scan/<aws|gcp|vault>/run`; a new panel renders in the Reports view.
- `orchestra_security/github_org_security_scan.py` (new) — live, read-only GitHub organization/repository security posture scan: org-wide 2FA enforcement, branch protection on the repo's default branch, and whether GitHub's own secret scanning + push protection are enabled. Reuses the SAME repo/token already configured for v21's GitHub Code Scanning push. New route `POST /security/api/assessments/<id>/github-org-security-scan/run`; a new panel renders in the Reports view.
- `orchestra_security/adapters/email_security_scan.py` (new) — email security posture check: MX record presence, a REAL DKIM record lookup (completing what `dns_security_check.py`'s SPF/DMARC/CAA checks deliberately left out), and a simple typosquat/look-alike-domain detector. A `runner.NETWORK_ADAPTERS`-style tool, same category/approval-chokepoint posture as `dns_security_check.py`/`ct_recon.py`.
- `orchestra_security/incident_alerting.py` (new) — dedicated PagerDuty/Opsgenie incident alerting for new CRITICAL findings, ADDITIVE alongside v5's generic webhook AND v25's Slack/Teams alerts (a third independent notification channel, same trigger point, same opt-in/no-op-when-unconfigured posture). New routes `GET`/`POST /security/api/settings/incident-alerting`.

## v27 — live internet attack-surface scan (Shodan/Censys), live IAM over-permission analysis, live Cloudflare security config scan, live employee credential-leak check

Non-destructive on top of v26 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree, no `app.py` changes.

**Added**
- `orchestra_security/attack_surface_scan.py` (new) — live internet attack-surface visibility via Shodan and/or Censys: what the public internet already knows about an in-scope host's open ports, services, and banners, independent of this tool's own `port_scanner`/`nmap_scanner` adapters. Unlike the keyless OSINT adapters (`ct_recon.py`/`dns_security_check.py`/`domain_expiry_check.py`), this needs a paid API credential, so it bypasses `runner.py`'s pipeline and still explicitly re-validates the target against scope at the route level. New routes `GET`/`POST /security/api/settings/attack-surface-scan`, `POST /security/api/assessments/<id>/attack-surface-scan/<shodan|censys>/run`; a new panel renders in the Reports view.
- `orchestra_security/iam_overexposure_scan.py` (new) — live, read-only IAM over-permission analysis across AWS, GCP, and Azure: wildcard actions/resources, public/anonymous bindings, and built-in "everything" roles assigned broadly — a different risk axis than `aws_scan.py`/`gcp_scan.py`/`azure_scan.py`'s existing resource-misconfiguration checks. Reuses the SAME credentials already configured for those three scanners. New route `POST /security/api/assessments/<id>/iam-overexposure-scan/<aws|gcp|azure>/run`; a new panel renders in the Reports view.
- `orchestra_security/cloudflare_scan.py` (new) — live, read-only Cloudflare security configuration scanning: SSL/TLS mode, DNSSEC status, and Cloudflare's own "security level" setting, for every zone (or one named zone) in the configured account. Authenticates via a scoped Cloudflare API Token, never the legacy Global API Key. New routes `GET`/`POST /security/api/settings/cloudflare-scan`, `POST /security/api/assessments/<id>/cloudflare-scan/run`; a new panel renders in the Reports view.
- `orchestra_security/credential_leak_check.py` (new) — live employee credential-leak monitoring via the HaveIBeenPwned (HIBP) API v3: checks a configured list of employee email addresses against HIBP's breach database. Needs a paid HIBP API key. New routes `GET`/`POST /security/api/settings/credential-leak-check`, `POST /security/api/assessments/<id>/credential-leak-check/run`; a new panel renders in the Reports view.

## v26 — SSO/OAuth login, live AWS Cost Explorer monitoring, domain expiry monitoring, real cryptographic PDF report signing

Non-destructive on top of v25 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree. **OAuth login is the one feature in this release that DOES need a one-time `app.py` change** (a login route must be reachable by an unauthenticated visitor; see DEPLOYMENT.md) — every other v26 item works with the existing mount call unchanged.

**Added**
- `orchestra_security/oauth_login.py` (new) — real OAuth2 sign-in (Google and GitHub) as an additional entry point into this feature's existing session-based identity mechanism (`session["user"]`), for teams who want to sign in with an existing Google/GitHub account rather than a plain username. New routes `GET /security/api/auth/oauth/providers`, `GET /security/api/auth/oauth/<provider>/start`, `GET /security/api/auth/oauth/<provider>/callback`.
- `orchestra_security/cloud_cost_monitor.py` (new) — live, read-only AWS Cost Explorer monitoring: surfaces daily spend alongside security findings and flags an unexpected spend SPIKE as an INFO-severity finding (unexpected cost is a common downstream signal of a security incident, not a security finding in itself, so it never lands above INFO regardless of spike size). Reuses the SAME AWS credentials already configured for `aws_scan.py`. New routes `GET`/`POST /security/api/settings/cloud-cost-monitor`, `GET /security/api/cloud-cost-monitor/daily`, `POST /security/api/assessments/<id>/cloud-cost-monitor/check`; a new panel renders in the Reports view.
- `orchestra_security/adapters/domain_expiry_check.py` (new) — live domain expiration monitoring via RDAP (the IETF-standardized JSON-over-HTTPS successor to WHOIS). A `runner.NETWORK_ADAPTERS`-style tool, same approval/rate-limit/scope-validation chokepoint as `ct_recon.py`/`dns_security_check.py`.
- `orchestra_security/pdf_signing.py` (new) — real cryptographic signing of generated PDF reports: a genuine RSA-2048 PKCS#1v1.5/SHA-256 detached signature plus a JSON manifest (`{pdf_sha256, signature_b64, algorithm, ...}`), NOT an embedded Adobe-native `/Sig` PDF signature (a deliberately, honestly scoped limitation — see the module's own docstring on why a hand-rolled PKCS#7/CMS encoder was judged a worse trade-off for a security feature than an honestly-simpler detached signature). Needs the optional `cryptography` package. New routes `GET /security/api/settings/pdf-signing`, `POST /security/api/settings/pdf-signing/rotate-keypair`, and report type `pdf_signed` on the existing `GET /security/api/assessments/<id>/report` route.

## v25 — cross-cloud risk score, live container registry vulnerability scanning (ECR/GCP Artifact Registry), opt-in automatic cloud rescanning, dedicated Slack/Teams alerts

Non-destructive on top of v24 — same `security_lab.py` + `orchestra_security/` locations, no new files outside that tree, no `app.py` changes.

**Added**
- `orchestra_security/cross_cloud_risk.py` (new) — a combined 0-100 cross-cloud risk score aggregating every AWS/GCP/Azure/Kubernetes live-scan finding across ALL of a user's assessments into one number, with its own snapshot history. Reuses v8's `risk_score.compute_score()` scoring function UNCHANGED — this module's only job is deciding which findings feed into it (any category starting with `aws_`/`gcp_`/`azure_`/`k8s_live_`/`container_ecr_`/`container_gcr_`). New route `GET /security/api/cross-cloud-risk-score`.
- `orchestra_security/container_registry_scan.py` (new) — live container registry vulnerability scanning for AWS ECR and GCP Artifact Registry, pulling each provider's OWN native image-scan results (distinct from v20's import-only `container_scan.py`, which parses an uploaded Trivy/Grype report). New route `POST /security/api/assessments/<id>/container-registry/<ecr|gcr>/run`; a new panel renders in the Reports view.
- `orchestra_security/cloud_rescan.py` (new) — opt-in automatic re-running of the live cloud scanners (AWS/GCP/Azure/Kubernetes) on the same opt-in internal scheduler v20 already added, one run per user per configured interval against their most recently created eligible assessment; a provider with no credentials configured is silently skipped. New routes `GET`/`POST /security/api/settings/cloud-rescan`, `POST /security/api/cloud-rescan/run-now`.
- `orchestra_security/slack_teams_alerts.py` (new) — dedicated Slack/Teams incoming-webhook alerting for new CRITICAL findings, ADDITIVE alongside v5's existing generic webhook: a proper Slack Block Kit message and a proper Teams `MessageCard`, richer and more scannable than the v5 webhook's flat `{"text": "..."}` body. New routes `GET`/`POST /security/api/settings/slack-teams-alerts`.

## v24 — live Azure scanning, real automated cloud remediation, live Kubernetes scanning, live Tenable.io/Qualys

Four items picked by the user as v24 priorities. Non-destructive on
top of v23 — same `security_lab.py` + `orchestra_security/` locations,
no new files outside that tree, no `app.py` changes. 63 new tests
(1410 total, up from 1347), 171 routes (up from 157).

**Added**
- `orchestra_security/azure_scan.py` (new) — live, read-only scanning of
  the account owner's OWN Azure subscription: Storage Account
  `allowBlobPublicAccess`/`minimumTlsVersion` checks, and Network
  Security Group rules with an Allow/Inbound rule open to the internet
  on a curated sensitive-port list, mirroring v22's AWS scan/v23's GCP
  scan reasoning exactly. Authenticates via a service principal's
  client-credentials OAuth2 flow (client ID + client secret, a plain
  shared secret) — unlike GCP, this needs NO optional third-party
  dependency (no RSA-signed JWT step), so it's pure stdlib
  `http.client`/`urllib.parse`. Same bypass of `runner.py`'s
  scope/approval pipeline as AWS/GCP scanning, for the same reason. New
  routes `GET`/`POST /security/api/settings/azure-scan`,
  `POST /security/api/assessments/<id>/azure-scan/run`; a new panel
  renders in the Reports view.
- `orchestra_security/cloud_remediation.py` (new) — the FIRST mutating
  cloud API call this codebase has ever made. A narrow, curated set of
  THREE reversible remediation actions (make an S3 bucket's ACL
  private, remove allUsers/allAuthenticatedUsers IAM bindings from a
  GCS bucket, disable an Azure storage account's public blob access) —
  no other action type exists, and no code path can reach a mutating
  call without first passing through the exact SAME two-different-
  approvers gate (`approvals.py`'s `risk_level="high"` mechanism, in use
  since v5/v17 for every other high-risk action) that `execute_remediation()`
  enforces via `approvals.consume_approval()` before dispatching to any
  provider handler. Every execution stores a before/after JSON record
  as evidence and, if a linked finding is currently VERIFIED, auto-
  transitions it to REMEDIATED. `aws_scan.py`/`gcp_scan.py`/`azure_scan.py`
  themselves gained zero new code paths — every mutating PUT/PATCH is
  hand-written in this new module alone, so those three modules' own
  "read-only, by construction" claims stay true. New routes
  `GET /security/api/cloud-remediation/actions`,
  `POST /security/api/assessments/<id>/cloud-remediation/propose`,
  `POST /security/api/cloud-remediation/<approval_id>/execute`; a new
  panel renders in the Reports view, and the two-person decision itself
  uses the EXISTING Approvals tab/route unchanged.
- `orchestra_security/k8s_scan.py` (new) — live, read-only scanning of a
  Kubernetes cluster's API server (bearer-token auth): pods running
  privileged or with hostNetwork/hostPID/hostIPC set, ClusterRoleBindings
  granting `cluster-admin` to a subject outside the expected
  `system:`/control-plane set, and namespaces with zero NetworkPolicies.
  Distinct from the existing (import-only) `adapters/k8s_importer.py` —
  that one parses an uploaded kube-bench JSON report; this one connects
  directly to the live cluster and checks live pod/RBAC/NetworkPolicy
  objects, using a DIFFERENT category prefix (`k8s_live_...` vs.
  `k8s_cis_...`) so a reviewer can always tell which source a
  Kubernetes finding came from. Optional `insecure_skip_tls_verify`
  setting (named identically to kubeconfig's own field) for
  self-signed/private-CA API servers, off by default. New routes
  `GET`/`POST /security/api/settings/k8s-scan`,
  `POST /security/api/assessments/<id>/k8s-scan/run`; a new panel
  renders in the Reports view.
- `orchestra_security/vuln_platform_import.py` (new) — a read-only pull
  of scan results ALREADY produced by Tenable.io or Qualys, via each
  vendor's own API, replacing the manual `nessus_importer.py`/
  `qualys_importer.py` file-upload path for scans that already exist in
  the vendor account. Tenable.io: X-ApiKeys access/secret key auth
  against the Workbenches aggregate-vulnerabilities endpoint; findings
  use a new `tenable_{plugin_id}` category (Tenable.io and Nessus share
  the same plugin numbering, but a distinct prefix keeps a live pull
  distinguishable from an uploaded .nessus file). Qualys: Basic Auth
  against the Host List Detection XML endpoint; findings reuse the
  EXISTING `qualys_{qid}` category (a QID is a QID regardless of how it
  reached this tool) via the same simplified HOST/VULN_INFO XML shape
  `adapters/qualys_importer.py`'s upload path already assumes. Neither
  launches, schedules, or modifies a scan — read-only pull of existing
  results only. New routes `GET`/`POST /security/api/settings/tenable-scan`,
  `GET`/`POST /security/api/settings/qualys-live-scan`,
  `POST /security/api/assessments/<id>/vuln-platform/<tenable|qualys>/run`;
  a new panel renders in the Reports view.

## v23 — live GCP scanning, subdomain takeover detection, Dependabot import, attack surface drift

Four items picked by the user as v23 priorities. Non-destructive on
top of v22 — same `security_lab.py` + `orchestra_security/` locations,
no new files outside that tree, no `app.py` changes. 66 new tests
(1347 total, up from 1281), 157 routes (up from 150).

**Added**
- `orchestra_security/gcp_scan.py` (new) — live, read-only scanning of
  the account owner's OWN GCP project: `storage.buckets.list` +
  `storage.buckets.getIamPolicy` (flags any bucket IAM binding to the
  built-in `allUsers`/`allAuthenticatedUsers` members) and
  `compute.firewalls.list` (flags ingress rules open to `0.0.0.0/0` on
  a curated sensitive-port list, mirroring v22's AWS scan reasoning
  exactly). The ONE optional third-party dependency this module needs
  is `cryptography`, for RS256-signing the self-signed JWT assertion
  GCP's OAuth2 service-account flow requires (there is no HMAC-only
  path for GCP auth, unlike AWS's SigV4) — auto-detected at import
  time, same "prefer it when installed, never assume it, clear error
  otherwise" pattern `xml_safety.py` already uses for `defusedxml`;
  every actual network request (including the token exchange) still
  uses only stdlib `http.client`. Same bypass of `runner.py`'s
  scope/approval pipeline as v22's AWS scan, for the same reason (no
  assessment-scope "target" — the target is the account owner's own
  project). New routes `GET`/`POST /security/api/settings/gcp-scan`,
  `POST /security/api/assessments/<id>/gcp-scan/run`; a new panel
  renders in the Reports view.
- `orchestra_security/adapters/subdomain_takeover.py` (new) — passive
  subdomain takeover risk detection: resolves a target's CNAME record
  and checks it against a curated table of third-party hosting/SaaS
  provider DNS suffixes (Heroku, GitHub Pages, S3, Azure, Fastly, and
  ~20 others) known to be exploitable via subdomain takeover when the
  underlying resource has been de-provisioned. Registered as a
  standard `runner.NETWORK_ADAPTERS` tool (`subdomain_takeover_scan`,
  `passive_recon` category) — requires an approval and goes through
  `scope.validate_target()`, same as v17's `ct_recon`/v18's
  `dns_security_check`, and works directly on subdomains those tools
  already discovered (any subdomain of the assessment's `target_host`
  is automatically in scope). **Every match is a candidate requiring
  manual verification, never a confirmed takeover** — this adapter does
  not make any HTTP request to confirm the resource is actually
  unclaimed, staying purely passive DNS. `dns_lite.py` (v18) gained
  CNAME record support (`TYPE_CNAME`) to power this.
- `orchestra_security/dependabot_import.py` (new) — read-only import of
  a GitHub repository's EXISTING Dependabot alerts
  (`GET /repos/{owner}/{repo}/dependabot/alerts`), reusing the SAME
  repo+token settings as v21's GitHub Code Scanning push and v22's
  remediation PR — no third GitHub credential configuration step. The
  mirror image of v21's push: that feature sends this tool's own
  findings TO GitHub; this one reads GitHub's own Dependabot findings
  IN. A finding whose alert carries a CVE ID is automatically linked via
  the same exclusive-owner `findings.set_cve_id()` every other CVE
  write path uses (same v20-established auto-link pattern). New route
  `POST /security/api/assessments/<id>/dependabot-import/run`; a new
  button renders in the Reports view next to the GitHub Code Scanning
  panel.
- `orchestra_security/attack_surface_drift.py` (new) — lets a human
  save the current per-assessment attack surface (the same view the
  existing `attack-surface` route already computes) as a baseline, then
  detect and flag NEW or DISAPPEARED assets/endpoints compared to it as
  a deterministic `attack_surface_drift` finding on each subsequent
  check. The first check for an assessment silently establishes the
  baseline (never flags every asset as "new" on first run); after a
  drift finding is created, the baseline advances to the new state, so
  the same drift is never re-flagged. Wired into v20's opt-in internal
  scheduler as a seventh tick function
  (`attack_surface_drift.check_all_assessments_if_due`) — when the
  scheduler is enabled, drift is checked automatically on its existing
  tick interval, no separate interval setting needed since the check is
  a no-op (no finding, no baseline rewrite) when nothing changed. New
  routes `POST /security/api/assessments/<id>/attack-surface/baseline`,
  `GET /security/api/assessments/<id>/attack-surface/drift` (preview,
  no side effects), `POST /security/api/assessments/<id>/attack-surface/drift/check`
  (creates a finding if drift is found); a new panel renders in the
  Attack Surface tab.

## v22 — live AWS scanning, remediation PR, real workspace team access, pcap import

Four items picked by the user as v22 priorities. Non-destructive on
top of v21 — same `security_lab.py` + `orchestra_security/` locations,
no new files outside that tree, no `app.py` changes. 72 new tests
(1281 total, up from 1209), 150 routes (up from 141).

**Added**
- `orchestra_security/aws_scan.py` (new) — live, read-only scanning of
  the account owner's OWN AWS account: `s3:ListAllMyBuckets` +
  `s3:GetBucketAcl` (flags any bucket ACL grant to the built-in
  AllUsers/AuthenticatedUsers groups) and `ec2:DescribeSecurityGroups`
  (flags ingress rules open to `0.0.0.0/0` on a curated list of
  sensitive ports — SSH/RDP/databases/"all ports" — NOT port 80/443,
  which is normal for a public web server and would otherwise be pure
  noise). Hand-rolled AWS Signature Version 4 using only stdlib
  `hmac`/`hashlib`/`http.client` — no `boto3`, no AWS SDK installed.
  Structurally read-only: every request this module can construct is a
  `GET`; there is no code path capable of issuing a mutating AWS API
  call. Does NOT go through `runner.py`'s scope/approval pipeline —
  there is no assessment-scope "target" here, the target is the
  account owner's own account authenticated with their own credentials,
  the same "operator-configured infrastructure" exemption already
  applied to GHSA/OSV lookups and the v21 GitHub Code Scanning push.
  New routes `GET`/`POST /security/api/settings/aws-scan`,
  `POST /security/api/assessments/<id>/aws-scan/run`; a new panel
  renders in the Reports view.
- `orchestra_security/remediation_pr.py` (new) — opens a real GitHub
  pull request containing a markdown remediation write-up for one
  finding (title, severity, category, deterministic reasoning,
  remediation recommendation), via the GitHub Contents API (no local
  git checkout needed — GitHub commits the file server-side). Reuses
  the SAME repo+token settings as the v21 GitHub Code Scanning push
  (`github_code_scanning.get_repo_and_token()`) rather than asking for
  GitHub credentials a second time. **Honesty**: this codebase has no
  git integration and cannot read or patch the target repository's
  actual source files — this is a remediation-TRACKING PR (one new
  markdown file), never an automated code fix; the module's own
  docstring and every UI/API surface referencing it say so explicitly.
  New route
  `POST /security/api/assessments/<id>/findings/<finding_id>/remediation-pr`;
  a new button renders on the finding detail view.
- `orchestra_security/team_access.py` (new) — extends v9's per-
  assessment `shares.py` with a genuine WHOLE-WORKSPACE grant: an owner
  names a second real, independently-logged-in user_id who then gets
  `viewer`/`reviewer` access across the owner's ENTIRE workspace
  (every assessment they own, including ones created after the grant),
  never `admin`. `security_lab.py`'s existing `_require_share_grant()`
  helper now falls back to a workspace grant whenever no matching
  per-assessment share exists, so every pre-existing
  `/security/api/shared/<owner_user_id>/<assessment_id>/...` route
  (view, list findings, report, review, comment, retest) already works
  for a workspace grant with zero duplicated route logic. New
  discovery route `GET /security/api/team/<owner_user_id>/assessments`
  (the one genuinely new capability — listing an owner's assessments
  without already knowing their IDs, which per-assessment sharing alone
  cannot do) plus owner-side management routes
  (`GET`/`POST /security/api/team`, `POST /security/api/team/<member_user_id>/revoke`)
  and member-side `GET /security/api/team/workspaces-shared-with-me`;
  a new "Team access" panel in the sidebar.
- `orchestra_security/pcap_analysis.py` + `orchestra_security/adapters/pcap_adapter.py`
  (new) — imports a classic-format `.pcap` capture (hand-rolled
  Ethernet/IPv4/TCP/UDP parsing using only stdlib `struct` — no scapy/
  dpkt/pyshark) and deterministically flags (a) traffic to well-known
  plaintext-protocol ports (FTP/Telnet/HTTP/SNMP/IMAP/POP3) and (b) a
  cleartext HTTP Basic Authentication header or FTP `USER`/`PASS`
  command observed in a packet payload — grouped by (destination,
  category) so one chatty session produces one finding, not thousands.
  The actual credential value is never reproduced in any finding.
  pcapng input (Wireshark's modern default) is explicitly rejected with
  a clear "re-export as classic pcap" error rather than silently
  producing zero findings. Import-only, same posture as every other
  `*_scan`/`*_importer` module. Registered as the `pcap_import`
  evidence-import tool (`format=pcap`).

## v21 — asset criticality scoring, GitHub Code Scanning push, mobile scan import, Mermaid attack path

Four items picked by the user as v21 priorities. Non-destructive on
top of v20 — same `security_lab.py` + `orchestra_security/` locations,
no new files outside that tree, no new `app.py` changes. 52 new tests
(1209 total, up from 1157), 141 routes (up from 136).

**Added**
- `orchestra_security/asset_criticality.py` (new) — a human-set
  criticality tag (`crown_jewel`/`production`/`staging`/`development`/
  `unknown`) per `affected_asset` string, set from the Asset Inventory
  view (v11). `risk_score.compute_score()` gained a new, backward-
  compatible optional `asset_criticality` parameter (every pre-v21
  caller that doesn't pass it scores IDENTICALLY to before v21) that
  multiplies each finding's penalty by a disclosed per-tier multiplier
  (crown_jewel ×2.0 down to development ×0.5) — a workspace's risk
  score can now reflect that ten findings on a disposable dev sandbox
  matter less than one finding on a crown-jewel production database,
  which the severity×status-only scoring before v21 had no way to
  express. New routes `GET`/`POST /security/api/asset-criticality`; a
  new criticality dropdown renders per row in the Asset Inventory view.
- `orchestra_security/github_code_scanning.py` (new) — pushes an
  assessment's existing SARIF report (the same document the "SARIF
  (CI/CD)" download already produces, v6) directly into a GitHub
  repository's Security → Code scanning tab via GitHub's official
  SARIF upload API. Always an explicit, single human-initiated push —
  never automatic, never triggered by import/scan completion. Requires
  a fine-grained PAT (`security_events: write` on the target repo,
  which must have GitHub Advanced Security enabled) stored the same
  "plaintext, per-user, never echoed back" way every other credential
  in this codebase already is. New routes
  `GET`/`POST /security/api/settings/github-code-scanning`,
  `POST /security/api/assessments/<id>/github-code-scanning/push`; a
  new panel renders in the Reports view.
- `orchestra_security/mobile_scan.py` + `orchestra_security/adapters/mobile_scan_adapter.py`
  (new) — imports MobSF (Mobile Security Framework)'s own JSON static-
  analysis report for an APK/IPA. Reads three stable sections
  (`manifest_analysis.manifest_findings`, `code_analysis.findings`,
  dangerous `permissions`) into findings; does not run MobSF itself,
  does not decompile or install any app package — import-only, same
  posture as every other `*_scan`/`*_importer` module. Registered as
  the `mobile_scan` evidence-import tool (`format=mobsf`).
- `attack_path.py`'s (v20) graph gained `build_mermaid_diagram()`: the
  exact same nodes/edges, rendered as Mermaid flowchart source (one
  subgraph per non-empty stage, one edge per chain). The attack path
  panel now renders an actual diagram (Mermaid.js lazy-loaded from a
  CDN only when the panel is opened — the one deliberate exception to
  this codebase's otherwise fully self-contained, no-external-script
  dashboard) ABOVE the existing text-based stage/chain lists, which
  remain fully functional (built from the same underlying data,
  unaffected) if the CDN script fails to load.

## v20 — IaC scanning, container image scanning, real internal scheduler, attack path graph

Four items picked by the user as v20 priorities — the "heavier" round.
Non-destructive on top of v19 — same `security_lab.py` +
`orchestra_security/` locations, no new files outside that tree, no
new `app.py` changes required (the internal scheduler is opt-in via a
new `mount_security_lab()` keyword argument, not a change to the
mount call's required shape). 77 new tests (1157 total, up from 1080),
136 routes (up from 135 — only one new route; IaC and container
scanning both reuse the existing `evidence/import` route, same
pattern as every importer since v8).

**Added**
- `orchestra_security/iac_scan.py` + `orchestra_security/adapters/iac_scan_adapter.py`
  (new) — static misconfiguration scanning over Terraform plan JSON
  (`terraform show -json planfile > plan.json` — NOT raw `.tf` files,
  no HCL parsing) and raw CloudFormation JSON templates. Nine checks
  across five resource types (S3 bucket, EC2/VPC security group, RDS
  DB instance, IAM policy, CloudTrail trail): public bucket ACLs,
  missing bucket encryption/versioning, security groups open to
  0.0.0.0/0 on sensitive ports or all ports, publicly accessible or
  unencrypted databases, wildcard IAM Allow statements, and disabled/
  single-region CloudTrail logging. Import-only, same offline posture
  as every other `*_importer`/`*_scan` module — no `terraform plan`
  execution, no cloud API calls, no credentials. Registered as the
  `iac_scan` evidence-import tool (`format=terraform-plan-json` or
  `format=cloudformation`).
- `orchestra_security/container_scan.py` + `orchestra_security/adapters/container_scan_adapter.py`
  (new) — container image vulnerability scan import for Trivy and
  Grype JSON reports (`format=trivy` or `format=grype`). Same
  import-only posture as `sbom_importer.py`/`k8s_importer.py` — does
  not run `trivy image`/`grype` itself, does not pull or inspect any
  image. A finding whose scanner-reported ID is a real CVE ID is now
  automatically linked through the SAME exclusive-owner function
  (`findings.set_cve_id()`) every other CVE-tagged finding uses — a
  new, small `runner.py` hook, not a new write path — so a container
  finding is immediately eligible for "Enrich from NVD/EPSS" without a
  human having to retype an ID the scanner already reported.
- `orchestra_security/scheduler.py` (new) + `storage.list_all_users()`
  (new) — an opt-in, in-process background thread
  (`mount_security_lab(app, enable_scheduler=True)`) that periodically
  calls every existing `*_if_due()` mechanism (v6 schedules, v7 weekly
  digest, v9 retest reminders, v12 SLA escalation, v15 executive
  digest, v19 retest digest) for every known user itself, removing the
  need for an external cron/Cowork scheduled task for those six
  mechanisms specifically. Defaults to OFF — no existing deployment's
  behavior changes unless this is explicitly turned on. Ships with a
  best-effort, filesystem-based cross-worker heartbeat to reduce (not
  eliminate) duplicate-fire risk on a multi-gunicorn-worker deployment
  — **read `scheduler.py`'s own module docstring in full before
  enabling on this specific deployment**, which currently is unknown
  to run single- or multi-worker; see SECURITY_MODEL.md's honest
  limitation entry.
- `orchestra_security/attack_path.py` (new) — a deterministic,
  no-network, no-AI "attack path" graph over one assessment's existing
  findings: groups findings into five kill-chain stages (recon →
  exposure → vulnerability → credential exposure → impact) via a
  curated category-keyword table (same style as `compliance.py`'s
  framework mapping), then draws an edge between two findings in
  ADJACENT stages that share the same `affected_asset` string. A
  prioritization aid, explicitly NOT a confirmed/validated exploit
  chain — see the module's own extensive honest-scope docstring on
  asset-matching being exact-string (not semantic) and only
  adjacent-stage pairs being linked. New route
  `GET /security/api/assessments/<id>/attack-path`; a new "Attack path
  / kill-chain graph" panel renders in the assessment overview,
  grouped by stage with the linked chains listed below.

## v19 — NIST/ISO compliance mapping, open-source license scanning, public status page, retest digest

Four items picked by the user as v19 priorities. Non-destructive on top
of v18 — same `security_lab.py` + `orchestra_security/` locations, no
new files outside that tree, no new `app.py` changes. 55 new tests
across all four v19 features (1080 total, up from 1025), 135 routes
(up from 132).

**Added**
- `orchestra_security/compliance.py` (rewritten) — the existing
  OWASP Top 10 / CIS Controls v8 classification engine is extended to
  also map every finding category to **NIST SP 800-53 Rev. 5** and
  **ISO/IEC 27001:2022 Annex A** control IDs. Every classification rule
  (exact match / keyword match / category-prefix fallback) is now a
  4-tuple carrying all four framework IDs, so all four share the exact
  same confidence tier (`basis`) per finding — there is no case where
  OWASP is "exact" but NIST is "fallback" for the same finding.
  `map_finding_category()`'s return signature changed from a 3-tuple
  to a 5-tuple (`owasp, cis, nist, iso, basis`); `compliance_report()`
  now returns `by_nist` and `by_iso` groupings alongside the existing
  `by_owasp`/`by_cis`. New "By NIST SP 800-53" / "By ISO/IEC 27001"
  sections render in the dashboard's compliance report view.
- `orchestra_security/license_scan.py` + `orchestra_security/adapters/license_scan_adapter.py`
  (new) — open-source license risk scanning over a CycloneDX SBOM
  document (the same format `sbom_importer.py` already accepts — the
  same file can be imported through either tool independently, one for
  vulnerability findings, one for license findings). Classifies every
  component's declared SPDX license identifier into
  permissive/weak-copyleft/strong-copyleft/unknown tiers and creates a
  finding for anything in a risky tier or with no declared license at
  all; permissively-licensed components are skipped entirely (no
  finding created) to keep signal-to-noise reasonable. Registered as
  the `license_scan` evidence-import tool (`POST
  /security/api/assessments/<id>/evidence/import`, same route the SBOM
  and other importers already use — no new route).
- `orchestra_security/public_links.py` + `orchestra_security/reporting.py::status_page_summary()`
  (extended) — a third public-link report type, `"status"`, alongside
  the existing `"executive"`/`"technical"` types. Deliberately the
  **least detailed** report this codebase produces: severity-mix
  *counts* only (e.g. "2 CRITICAL, 5 HIGH"), open/resolved totals, and
  a last-updated timestamp — no finding titles, categories, endpoints,
  or evidence of any kind, which makes it strictly more conservative
  than even the existing "executive" type (which does include
  verified-high-risk finding titles). Unlike the JSON the other two
  report types return, a `"status"` link renders an actual minimal HTML
  page (`GET /security/public/<token>`, `Content-Type: text/html`) —
  meant to be handed to a client as a link they can open in a browser,
  not an API response they'd have to parse. Same public-link honesty
  caveat as v10 applies: see `public_links.py`'s docstring on whether
  this deployment's host app actually allows an unauthenticated request
  to reach it.
- `orchestra_security/retest.py` (extended) — a second, opt-in
  **digest-style** retest reminder, additive alongside (not replacing)
  v9's existing `send_reminders_if_due()`, which fires one notification
  per overdue finding. The new `build_retest_digest()` /
  `send_retest_digest_now()` / `send_retest_digest_if_due()` bundle
  every currently-due retest into a single summary message, mirroring
  v15's executive-digest architecture exactly (own settings key
  `"retest_digest"` in the same `settings` collection so it can't
  collide with v15's `"executive_digest"` key; own enabled/interval-days
  toggle; a manual bypass-the-interval "send now" alongside the
  interval-gated "send if due"). New routes
  `GET`/`POST /security/api/settings/retest-digest`,
  `POST /security/api/retest-digest/send`,
  `POST /security/api/retest-digest/send-if-due`; a new "Scheduled
  retest digest" panel renders in the dashboard's retest queue view.
  Same "no background worker — an external cron / Cowork scheduled
  task must call send-if-due on its own cadence" honesty as every other
  *_if_due route in this app.

## v18 — OSV.dev enrichment, DNS security posture check, inbound ticket webhooks, finding ownership/workload

Four items picked by the user as v18 priorities. Non-destructive on top
of v17 — same `security_lab.py` + `orchestra_security/` locations, no
new files outside that tree, no new `app.py` changes. 76 new tests
(1025 total, up from 949), 132 routes (up from 122).

**Added**
- `orchestra_security/osv_enrichment.py` (new) — OSV.dev vulnerability
  database enrichment, mirroring `cve_enrichment.py`/`ghsa_enrichment.py`'s
  exact shape. For a finding tagged with an OSV ID (new
  `findings.set_osv_id()`, exclusive owner of that field -- deliberately
  independent of `cve_id`/`ghsa_id`, so a finding can carry any
  combination of the three, or none), fetches the vulnerability's
  summary, raw CVSS severity vector string(s), and known aliases (other
  identifiers for the same vulnerability, e.g. a linked CVE or GHSA ID)
  from `api.osv.dev`, stored via new `findings.record_osv_enrichment()`.
  Closes the gap `sbom_importer.py`'s own docstring already flagged
  ("not every SBOM vulnerability ID is a CVE (some are GHSA/OSV-only
  advisories)") — an OSV-native, PYSEC-, GO-, or RUSTSEC- ID from an
  SBOM import can now be enriched directly. New routes
  `POST /security/api/findings/<id>/osv`,
  `POST /security/api/findings/<id>/osv/enrich`,
  `POST /security/api/assessments/<id>/osv/enrich-due`; an OSV.dev
  section now renders in the finding detail view alongside CVE/GHSA.
- `orchestra_security/dns_lite.py` + `orchestra_security/adapters/dns_security_check.py`
  (new) — a minimal, stdlib-only DNS resolver (supporting exactly TXT
  and CAA record queries via a hand-rolled RFC 1035 wire-format
  client, since Python's stdlib has no arbitrary-record-type resolver
  and this project avoids adding a `dnspython` dependency) backing a
  new passive SPF/DMARC/CAA posture check. Flags a missing SPF record,
  an overly permissive `+all` SPF policy, a missing DMARC record, a
  monitor-only `p=none` DMARC policy, and a missing CAA record.
  Classified as a `passive_recon` network adapter (new
  `dns_security_check` in `runner.NETWORK_ADAPTERS`) — same "the query
  parameter is the target domain, so it still needs approval/rate-limit/
  scope gating even though the actual call goes to a public DNS
  resolver, not the target" reasoning v17's `ct_recon` established.
  DKIM is deliberately NOT checked (no discoverable standard location
  without already knowing the mail provider's selector — see
  SECURITY_MODEL.md). No new route: reuses the existing action-declare/
  approve/run flow and `/defaults` tool listing.
- `orchestra_security/inbound_webhooks.py` (new) — real-time inbound
  ticket-status sync from GitHub/Jira webhooks, complementing (not
  replacing) v11's polling-based sync — both call the same exclusive-
  owner `findings.record_ticket_status()`. GitHub requests are verified
  via the standard `X-Hub-Signature-256` HMAC-SHA256-over-body header;
  Jira (which has no native webhook signing) uses a shared token in the
  webhook URL's query string. New routes
  `GET`/`POST /security/api/settings/inbound-webhook` (configure a
  per-provider secret, authenticated/CSRF-protected/ADMIN, same
  "configured: true/false, never echo the secret back" convention as
  the outbound webhook setting) and the two unauthenticated receivers
  `POST /security/api/webhooks/inbound/<user_id>/github` /
  `.../jira` (no session/CSRF possible for an external caller —
  security is the signature/token check alone). **Read this module's
  own docstring and SECURITY_MODEL.md's honest caveat**: this
  deployment's host app very likely redirects an unauthenticated
  webhook POST to `/login` before it ever reaches these routes, the
  same blocking mechanism already documented for v7's bearer tokens —
  this feature is fully implemented and tested at the function level
  but may not be reachable end-to-end here without a host-app change
  outside this package's scope.
- Finding ownership/assignee + workload dashboard
  (`findings.py` extended) — a free-form `assignee` label per finding
  (new `findings.set_assignee()`, exclusive owner, purely
  organizational, never gates any check) and new
  `findings.workload_by_assignee()` aggregating OPEN finding counts per
  assignee, across one assessment or the whole workspace. New routes
  `POST /security/api/findings/<id>/assignee`,
  `GET /security/api/assessments/<id>/workload`,
  `GET /security/api/workload`; new "Assignee" field in the finding
  detail view and a "Workload by assignee" panel in the Overview tab.

**Not changed**: every v1–v17 route, storage schema (beyond the new
optional Finding fields, which default identically to pre-v18
behavior), and safety invariant (scope validation, CSRF/role checks,
human-only VERIFIED transitions, one-owner-per-field-group discipline)
is untouched.

## v17 — GHSA advisory enrichment, OpenVEX export, Certificate Transparency subdomain discovery, expiring approvals

Four items picked by the user as v17 priorities. Non-destructive on top
of v16 — same `security_lab.py` + `orchestra_security/` locations, no
new files outside that tree, no new `app.py` changes. 58 new tests
(949 total, up from 891), 122 routes (up from 119).

**Added**
- `orchestra_security/ghsa_enrichment.py` (new) — GitHub Security
  Advisory enrichment, mirroring `cve_enrichment.py`'s exact shape and
  posture. For a finding tagged with a GHSA ID (`GHSA-xxxx-xxxx-xxxx`,
  set via new `findings.set_ghsa_id()`, exclusive owner of that field),
  fetches the advisory's summary, GitHub's own severity rating, and any
  linked CVE ID from GitHub's public Advisory API
  (`api.github.com/advisories/{id}`), storing the result via new
  `findings.record_ghsa_enrichment()` (exclusive owner of
  `ghsa_summary`/`ghsa_severity`/`ghsa_cve_id`/`ghsa_enriched_at`).
  Deliberately independent of `cve_id`/CVE enrichment — a finding can
  carry a GHSA ID with no CVE assigned yet (GitHub frequently publishes
  advisories before, or without ever getting, a CVE), or both at once.
  Closes the GHSA-only-advisory gap noted in v14's own documented
  limitations. New routes `POST /security/api/findings/<id>/ghsa`,
  `POST /security/api/findings/<id>/ghsa/enrich`,
  `POST /security/api/assessments/<id>/ghsa/enrich-due`; a GHSA section
  now renders in the finding detail view alongside the existing CVE
  section.
- `orchestra_security/vex_export.py` (new) — generates an OpenVEX
  (Vulnerability Exploitability eXchange, v0.2.0 spec shape) JSON
  document for an assessment, exposed via the existing report route as
  `GET /security/api/assessments/<id>/report?type=vex`. Only findings
  carrying a `cve_id` produce a statement (VEX is inherently about a
  specific vulnerability identifier); findings sharing the same CVE are
  grouped into ONE statement listing every affected product, picking
  the most severe/urgent applicable VEX status across the group rather
  than an arbitrary one. Finding status maps to VEX status as:
  VERIFIED/OBSERVED → `affected`, FALSE_POSITIVE → `not_affected`
  (with a documented generic `justification`, since this codebase has
  no dedicated justification-capture field today), REMEDIATED/RETESTED
  → `fixed`, SUSPECTED (or anything unrecognized) →
  `under_investigation`.
- `orchestra_security/adapters/ct_recon.py` (new) — passive subdomain
  discovery via Certificate Transparency logs (crt.sh), extracting
  distinct subdomain names from every certificate logged for the
  in-scope domain's Subject Alternative Names. No connection is ever
  made to the target or to any discovered subdomain — the only network
  call is a read-only GET to crt.sh. Classified as a
  `runner.NETWORK_ADAPTERS`-style tool (new `passive_recon` entry in
  `policy.ALLOWED_TOOL_CATEGORIES`) even though the outbound call
  targets a third party, not the assessment's target itself — the QUERY
  parameter IS the target domain, so it still goes through the existing
  approval + rate-limit + `scope.validate_target()` admission-control
  chokepoint before running (called with `recheck_dns=False` and no
  port/protocol, since this adapter never actually dials the target
  host). Each discovered subdomain becomes its own INFORMATIONAL
  finding (`category=ct_recon_subdomain`, `severity_hint=PROVISIONAL`)
  for a human to review and optionally add to scope — this adapter
  never expands scope on its own. No new route: reuses the existing
  action-declare/approve/run flow and the existing `/defaults` tool
  listing (both already derive from the adapter registry automatically).
- Expiring approvals (`orchestra_security/approvals.py` extended) — an
  optional `expires_in_s` at approval-creation time (new
  `create_approval_request(..., expires_in_s=...)` parameter,
  `Approval.expires_at` field, defaulting to `0.0` = "never expires",
  matching every pre-v17 approval's existing behavior exactly).
  Enforced at TWO points via new `approvals.is_expired()`:
  `decide_approval()` refuses to approve an already-expired PENDING
  request (moving it straight to a new `EXPIRED` status), and
  `consume_approval()` refuses to consume an APPROVED approval whose
  expiry has since passed (same `EXPIRED` status) rather than letting
  `runner.execute_action()` run the now-stale action. The existing
  `POST /security/api/assessments/<id>/approvals` route accepts an
  optional `expires_in_s` in its body; the approvals table now shows an
  "expires" column, and the run-tool form has an optional
  "expires in (minutes)" field.

**Not changed**: every v1–v16 route, storage schema (beyond the new
optional Finding/Approval fields, which default identically to pre-v17
behavior), and safety invariant (scope validation, CSRF/role checks,
human-only VERIFIED transitions, one-owner-per-field-group discipline)
is untouched.

## v16 — CISA KEV flag, regression detection, Kubernetes/container import, remediation playbooks

Four items picked by the user as v16 priorities. Non-destructive on top
of v15 — same `security_lab.py` + `orchestra_security/` locations, no
new files outside that tree, no new `app.py` changes. 50 new tests
(891 total, up from 841), 119 routes (up from 114).

**Added**
- CISA KEV (Known Exploited Vulnerabilities) flag (`cve_enrichment.py`
  extended) — every v13 CVE enrichment call now ALSO checks whether the
  CVE is currently listed in CISA's published catalog of vulnerabilities
  known to be actively exploited in the wild, adding `cve_kev` (bool)
  and `cve_kev_date_added` fields to the finding, owned by the same
  `record_cve_enrichment()` write as the CVSS/EPSS fields. CISA
  publishes one bulk JSON catalog file (no per-CVE query endpoint), so
  this module fetches and caches the whole catalog in memory (12-hour
  TTL, process-lifetime only) rather than re-downloading it on every
  enrich call. Degrades gracefully to `cve_kev=False` on any
  catalog-fetch failure, same posture as the existing EPSS degradation.
  New ad-hoc route `GET /security/api/kev/check?cve_id=...`; a KEV
  badge now renders in the finding detail's CVE section.
- `orchestra_security/regression.py` (new) — detects when a finding
  reappears (same category/affected_asset/endpoint) after a matching
  OLDER finding had already reached REMEDIATED or RETESTED, since this
  app creates a new finding record per scan rather than mutating an
  existing one. Same "informational, not automatic" posture as v13's
  dedup.py — a candidate must be explicitly confirmed by a human via
  `findings.set_regression_of()` (new exclusive owner of
  `is_regression`/`regression_of_finding_id`/`regression_confirmed_at`/
  `regression_confirmed_by`). New routes
  `GET /security/api/assessments/<id>/regressions/candidates`,
  `POST`/`DELETE /security/api/findings/<id>/regression`.
- `orchestra_security/adapters/k8s_importer.py` (new) — imports
  kube-bench's CIS Kubernetes Benchmark JSON report (import-only, no
  cluster/API-server connection of its own, same boundary as the SBOM
  importer). Only FAIL/WARN results become findings (FAIL→HIGH,
  WARN→MEDIUM); PASS/INFO are skipped as non-findings. Category
  `k8s_cis_<test_number>` (e.g. `k8s_cis_1.1.1`) keeps the specific CIS
  control ID visible and groupable. Wired as `tool_name=k8s_importer`,
  `format=kube-bench` on the existing evidence-import route (no new
  route), new OWASP/CIS compliance mapping for the `k8s_cis_` prefix.
- `orchestra_security/playbooks.py` (new) — a small, static, hand-
  curated remediation guidance library keyed by finding category
  (exact match, then prefix fallback, mirroring compliance.py's own
  two-tier framing). `findings.create_finding()` consults it ONLY when
  the caller didn't already supply `remediation_recommendation` — an
  adapter's own specific guidance always wins; this is a fallback, not
  an override, and still the same initial write `create_finding()`
  already performs, not a new field owner. New read-only reference
  route `GET /security/api/playbooks`.

**Fixed**
- `cve_enrichment.check_kev()` broadened its exception handling from
  `EnrichmentError` to `Exception` so ANY KEV-catalog-fetch failure
  degrades gracefully as documented, rather than only network/HTTP/JSON
  failures specifically — caught during this version's own test run
  before it became a real bug.

**Not changed**: every v1–v15 route, storage schema (beyond the new
optional Finding fields, which default identically to pre-v16
behavior), and safety invariant (scope validation, CSRF/role checks,
human-only VERIFIED transitions, one-owner-per-field-group discipline)
is untouched.

## v15 — secrets scanning, CI/CD build gate, scheduled executive digest, external auditor tokens

Four items picked by the user as v15 priorities. Non-destructive on top
of v14 — same `security_lab.py` + `orchestra_security/` locations, no
new files outside that tree, no new `app.py` changes. 65 new tests
(841 total, up from 776), 114 routes (up from 108).

**Added**
- `orchestra_security/secrets_scan.py` + `orchestra_security/adapters/secrets_scan_adapter.py`
  (new) — regex-based secrets/credential leak scanning over an uploaded
  evidence file (log, config, source snippet). Detects AWS access keys,
  AWS secret keys, GitHub tokens, Slack tokens, Google API keys, Stripe
  live secret keys, private key blocks, passwords embedded in URLs,
  JWT-shaped tokens, and a generic `key/secret/password = "..."`
  heuristic (scored PROVISIONAL to flag it as lower-confidence). A
  heuristic, offline, regex-only scanner — never calls out to any
  vendor to check whether a matched value is a still-valid credential.
  **Critical safety property**: the actual secret value is NEVER stored
  in full anywhere — every match is passed through `secrets_scan.redact()`
  first, keeping only the first/last 4 characters with a fixed
  `...REDACTED...` marker in between, so a finding this scanner creates
  is safe to view, export, or share without re-exposing the credential
  it's warning about. Wired into evidence import as `tool_name=secrets_scan`
  (`POST /security/api/assessments/<id>/evidence/import`, no new route),
  new OWASP/CIS compliance mapping for the `secret_*` category prefix.
- `orchestra_security/build_gate.py` (new) — a CI/CD build-gate
  evaluation: does this assessment currently have a finding bad enough
  to block a build/deploy? Read-only, pure computation, safe to call as
  often as a pipeline likes. `fail_on` sets the minimum blocking
  severity (default CRITICAL); `max_open` is an independent cap on
  total open findings regardless of severity. Automatically excludes
  resolved findings, v13 duplicates, and v14 risk-accepted findings (an
  EXPIRED acceptance stops protecting a finding from the gate). New
  route `GET /security/api/assessments/<id>/build-gate?fail_on=...&max_open=...`
  — returns HTTP 200 on pass, 412 on fail, so a pipeline can check the
  status code alone (`curl -f`) without parsing JSON.
- `orchestra_security/digest.py` (new) — a scheduled EXECUTIVE digest,
  distinct from v7's lightweight weekly trend digest: severity
  breakdown, v13 MTTR-by-severity, v13 SLA compliance, and the
  highest-severity still-open findings, scoped to one assessment or the
  whole workspace, sent over the already-configured webhook/email
  channels via a new generic `notifications.send_arbitrary_notification()`.
  Same "no background worker" honesty as every other due-check endpoint
  in this codebase — nothing self-triggers; point cron or a Cowork
  scheduled task at `POST /security/api/digest/send-if-due` for a
  recurring cadence (no-op unless enabled AND the configured interval
  has elapsed), or use `POST /security/api/digest/send` any time to
  send immediately regardless of the interval. New routes
  `GET/POST /security/api/settings/digest`,
  `POST /security/api/digest/send`, `POST /security/api/digest/send-if-due`.
- External auditor tokens (`orchestra_security/api_tokens.py` extended)
  — a viewer-role, time-limited (default 14 days) bearer token for
  handing to someone outside the organization (an external auditor, a
  client) without creating them a real account, distinct from v10's
  public report links (which share exactly one report): this grants
  read-only access to the whole dashboard's viewer-level API. Built by
  adding a generic `expires_at` field (and expiry enforcement) plus a
  cosmetic `kind` label to EVERY API token, not a separate storage
  model — `create_auditor_token()` is a thin convenience wrapper around
  the same `create_token()` every v7 token already goes through. A
  token with no `expires_in_days` given behaves byte-for-byte like
  every token minted before v15 (never expires). New route
  `POST /security/api/auditor-tokens`; existing `GET /security/api/tokens`
  and `POST /security/api/tokens/<id>/revoke` are reused unchanged.

**Not changed**: every v1–v14 route, storage schema (beyond the two new
optional token fields, which default identically to pre-v15 behavior),
and safety invariant (scope validation, CSRF/role checks, human-only
VERIFIED transitions, one-owner-per-field-group discipline) is
untouched.

## v14 — formal risk acceptance, ServiceNow ticketing, SBOM (CycloneDX) import, dependency-free charts

Four items picked by the user as v14 priorities. Non-destructive on top
of v13 — same `security_lab.py` + `orchestra_security/` locations, no
new files outside that tree, no new `app.py` changes.

**Added**
- `orchestra_security/risk_acceptance.py` (new) — a formal risk
  acceptance workflow: a human, documented decision that a real,
  still-present risk will NOT be fixed right now, with a required
  justification and an optional expiry date. Deliberately NOT a new
  finding status — independent of `status`/`severity`/`confidence`,
  which remain exclusively controlled by `review_finding()`/
  `set_cvss_score()` as always; a finding can be simultaneously
  VERIFIED and risk-accepted. New fields on `Finding`: `risk_accepted`,
  `risk_acceptance_justification`, `risk_accepted_by`,
  `risk_accepted_at`, `risk_acceptance_expires_at`. An expired
  acceptance is not auto-revoked or escalated (this app has no
  background worker, same honesty as v6/v7/v9/v11/v12) — it's surfaced
  via `list_expired_acceptances()` for a human to act on. New routes
  `POST/DELETE /security/api/findings/<id>/risk-acceptance`,
  `GET /security/api/risk-acceptance/expired`.
- ServiceNow ticketing provider (`orchestra_security/ticketing.py`
  extended) — joins GitHub/Jira as a third ticket-tracker option, using
  ServiceNow's REST Table API (Basic Auth, instance subdomain +
  username + password) to create and poll incidents. An incident's
  numeric `state` code 6 (Resolved) or 7 (Closed) reads as resolved;
  8 (Canceled) deliberately does NOT, since a canceled incident is
  abandoned, not fixed. Reuses the existing
  `GET/POST /security/api/settings/ticketing` routes (no new routes) —
  set `provider: "servicenow"` plus `servicenow_instance`/
  `servicenow_username`/`servicenow_password`.
- `orchestra_security/adapters/sbom_importer.py` (new) — imports
  vulnerabilities already identified by a CycloneDX-emitting SBOM tool
  (Trivy, Grype, OWASP Dependency-Track, etc.) from the SBOM document's
  own embedded `vulnerabilities` array. This project does NOT maintain
  its own vulnerability database and does not itself match components
  against any feed — it only parses what the generating tool already
  found. One finding is created per (vulnerability, affected component)
  pair. An SBOM with no embedded vulnerabilities parses successfully
  with zero findings (a normal outcome, not an error). SPDX is
  deliberately NOT supported in this version — see SECURITY_MODEL.md.
  Reuses the existing evidence-import route
  (`tool_name: "sbom_importer"`, `format: "cyclonedx"`) — no new route.
- `orchestra_security/charts.py` (new) — dependency-free SVG chart
  generation (a horizontal severity-distribution bar chart, a
  two-series opened-vs-closed burndown trend chart), no external
  charting library, matching this package's "nothing new installed on
  the production server" delivery model. New routes
  `GET /security/api/assessments/<id>/charts/severity.svg`,
  `GET /security/api/assessments/<id>/charts/burndown.svg` (both
  `image/svg+xml`, embeddable directly via `<img>`). `pdf_writer.py`'s
  `SimplePDF` also gained a real vector `bar()` method (filled
  rectangles via the same `re`/`f` PDF operators the v9 accent bar
  already uses) — `technical_report_pdf()`'s executive summary now
  includes an actual severity-distribution bar chart, not just the
  text summary.
- Dashboard: a "Risk acceptance" section in the finding detail view
  (accept with justification/expiry, or revoke); a ServiceNow option
  and fields in the ticket-tracker settings panel; an `sbom_importer`
  option in the evidence-import panel; severity-distribution and
  burndown charts embedded in the Overview tab's metrics panel.

**Fixed**
- `tests/test_report_theme.py::test_technical_report_pdf_with_no_saved_theme_is_unbranded`
  updated: the severity bar chart now legitimately uses `rg` color
  operators in every technical PDF report regardless of branding
  theme, so the test's old "zero `rg` operators anywhere" assertion no
  longer distinguishes "unbranded" from "branded" — it now checks
  precisely that no saved accent color exists for that user instead.

**Not changed:** every v1–v13 route, field, and behavior is untouched.
A finding with no risk acceptance set behaves exactly as before (all
new v14 fields default to False/empty/zero); ServiceNow is opt-in
(GitHub/Jira continue working exactly as before if already configured);
SBOM import is a new optional importer, not a replacement for any
existing one; the PDF bar chart only appears when an assessment has at
least one finding (an empty assessment's report is unaffected beyond
gaining a harmless zero-chart no-op).

## v13 — CVE/EPSS enrichment, duplicate finding detection, MTTR/SLA-compliance metrics, SIEM (CEF/Syslog) export

Four items picked by the user as v13 priorities. Non-destructive on top
of v12 — same `security_lab.py` + `orchestra_security/` locations, no
new files outside that tree, no new `app.py` changes.

**Added**
- `orchestra_security/cve_enrichment.py` (new) — for a finding that
  carries a CVE ID (set via the new `set_cve_id()`), fetches the CVE's
  own CVSS base score/description from the NVD REST API and its
  Exploit Prediction Scoring System (EPSS) score/percentile from
  FIRST.org's EPSS API. Both are read-only GETs to fixed,
  operator-trusted third-party services (same posture as
  notifications.py's outbound webhook — not a request to the target
  under assessment, so scope.py's validation doesn't apply). Fully
  on-demand: nothing is enriched automatically at finding creation or
  import time. Results are cached on the finding (`cve_enriched_at`)
  for 24h before a bare (non-forced) re-check will hit the network
  again. An NVD lookup failure raises; an EPSS failure or missing EPSS
  record degrades to a zero score rather than failing the whole call.
  New fields on `Finding`: `cve_id`, `cve_description`,
  `cve_cvss_score`, `cve_cvss_version`, `cve_cvss_severity`,
  `epss_score`, `epss_percentile`, `cve_enriched_at`. New routes
  `POST /security/api/findings/<id>/cve` (set/clear the CVE ID),
  `POST /security/api/findings/<id>/cve/enrich` (single-finding
  enrich, `force` optional), `POST /security/api/assessments/<id>/cve/enrich-due`
  (bulk, capped at 20 findings per call).
- `orchestra_security/dedup.py` (new) — surfaces LIKELY duplicate
  finding pairs within one assessment: certain (score 1.0) if both
  findings share the same non-empty CVE ID, or a best-effort heuristic
  (score = title-similarity ratio) if both findings share the same
  `affected_asset` AND `endpoint` and their titles are similar enough
  (`TITLE_SIMILARITY_THRESHOLD = 0.6`). Read-only: `find_duplicate_candidates()`
  never mutates anything — a human must explicitly `confirm_duplicate()`
  or `reject_duplicate()`. Confirming is a LABEL (new `duplicate_of`/
  `duplicate_confirmed_at`/`duplicate_confirmed_by` fields on
  `Finding`), never a merge or delete — the duplicate keeps its own
  full history/evidence/comments. New routes
  `GET /security/api/assessments/<id>/duplicates/candidates`,
  `POST /security/api/findings/<id>/duplicate`,
  `DELETE /security/api/findings/<id>/duplicate`.
- `orchestra_security/metrics.py` (new) — Mean Time To (first)
  Remediate grouped by severity (`mttr_by_severity()`, in days, only
  over findings that have actually reached REMEDIATED at least once);
  an SLA-compliance breakdown (`sla_compliance()`) bucketing every
  finding with an `sla_due_at` into resolved-on-time / resolved-late /
  open-within-SLA / open-overdue, plus a `compliance_pct` combining
  the two "currently fine" buckets; and a 6-month opened-vs-closed
  burndown (`monthly_burndown()`). All three are pure read-only
  functions re-derived fresh from existing finding data (created_at,
  status_history, v12's sla_due_at) — no new persisted state. New
  routes `GET /security/api/metrics/mttr`,
  `GET /security/api/metrics/sla-compliance`,
  `GET /security/api/metrics/burndown` (all accept an optional
  `assessment_id` query param; omitted = across the whole workspace).
- `orchestra_security/siem_export.py` (new) — renders findings as CEF
  (Common Event Format) lines, the structured-event format Splunk,
  Elastic, QRadar, and most SIEM products accept as input. Two
  delivery paths: a pull model (`cef_export()` — a downloadable/curlable
  text export, `GET /security/api/assessments/<id>/export/cef`) and a
  push model (`send_syslog()` — RFC 3164-framed Syslog over UDP or TCP
  to an operator-configured collector, `POST /security/api/assessments/<id>/export/cef/send`).
  Same posture as notifications.py's webhook: the destination is
  operator-configured infrastructure (their own SIEM collector), not
  the target under assessment. UDP delivery is inherently fire-and-forget
  (no delivery acknowledgment exists to check, matching real
  Syslog-over-UDP everywhere); TCP delivery raises back to the caller
  on a connection/send failure. New settings routes
  `GET/POST /security/api/settings/siem`.
- Dashboard: a "SIEM export" settings section, a "Duplicate findings"
  scan-and-confirm panel, and an MTTR/SLA-compliance/burndown metrics
  panel added to the assessment Overview tab; a "CVE" section (set ID,
  enrich, show CVSS/EPSS/description) and a "Duplicate" section added
  to the finding detail view.

**Not changed:** every v1–v12 route, field, and behavior is untouched.
A finding with no `cve_id` set behaves exactly as before (all new v13
fields default to empty/zero/None); dedup's candidate scan is
read-only until a human confirms; SIEM export requires an explicit
opt-in host/port configuration before `send_syslog()` will do
anything.

## v12 — SLA tracking + escalation, finding comments, Nessus/Qualys import, full Unicode PDF reports

Four items picked by the user as v12 priorities. Non-destructive on top
of v11 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- `orchestra_security/sla.py` (new) — a per-severity SLA due date
  (`sla_due_at`) computed automatically the instant a finding is
  created and recomputed on a CVSS re-score that changes severity
  (from the finding's original `created_at`, so a re-score tightens or
  relaxes the deadline without resetting the SLA clock). Defaults:
  CRITICAL=7 days, HIGH=30, MEDIUM=90, LOW=180, INFO=365,
  PROVISIONAL=30 — fully overridable per user. A finding is "overdue"
  only while in an unresolved status (OBSERVED/SUSPECTED/VERIFIED);
  FALSE_POSITIVE/REMEDIATED/RETESTED are never overdue regardless of
  age. Same no-background-worker honesty as v6/v7/v9/v11:
  `send_escalation_if_due()` only sends a ONE-SHOT digest notification
  (over the v5 webhook and/or v11 email channel) summarizing every
  currently-overdue finding when something explicitly calls
  `POST /security/api/sla/escalate-due` — an external cron/scheduled
  task, or the dashboard's "Check SLA breaches now" button. New routes
  `GET/POST /security/api/settings/sla`, `GET /security/api/sla/overdue`,
  `POST /security/api/sla/escalate-due`.
- `orchestra_security/comments.py` (new) — an append-only discussion
  thread per finding, exclusively owning the new `comments` field
  (same one-owner-per-field-group discipline as every other exclusive
  field owner in this codebase). Works for both the assessment owner
  and a v9-shared reviewer, with the actual commenter's own user_id
  always recorded as `author_user_id` — never silently attributed to
  the owner, same honesty as shared review/retest actions. The
  original author (and only the original author) can soft-delete their
  own comment; nobody else, not even the owner, can delete or edit
  another person's comment — there is no moderation capability. New
  routes `POST /security/api/findings/<id>/comments`,
  `DELETE /security/api/findings/<id>/comments/<comment_id>`, and the
  shared-access `POST /security/api/shared/<owner>/<assessment>/findings/<id>/comments`
  (reviewer grant required; a viewer grant cannot comment).
- Nessus and Qualys evidence import
  (`orchestra_security/adapters/nessus_importer.py`,
  `orchestra_security/adapters/qualys_importer.py`, new) — join
  ZAP/Burp/Nuclei as import-only report formats, same "no automatic
  control of the scanner itself" posture. Nessus parses the standard
  `.nessus` (NessusClientData_v2) XML format through the same shared
  XXE-safe `xml_safety.py` every other XML-consuming adapter in this
  package uses; severity-0 (Info) ReportItems are skipped as
  bookkeeping noise, not imported as findings. Qualys supports CSV
  (the primary, recommended path — Qualys's "Scan Results"/"Host List
  Detection" export, matched by a small set of known column-name
  aliases since Qualys lets an account customize export columns) and a
  simplified reading of Qualys's XML report schema; severity is mapped
  by Qualys's numeric 1-5 scale, not by label text (which varies by
  Qualys product). New importer options in the dashboard's Import
  panel, plus a Format selector (xml/json/csv).
- Full Unicode PDF report support — `orchestra_security/ttf_font.py`
  (new) is a minimal, dependency-free TrueType table reader (parses
  `cmap` formats 4/12, `hmtx`/`hhea`, `head`) just enough to embed
  `orchestra_security/fonts/DejaVuSans.ttf` (bundled, Bitstream Vera
  license — see `fonts/LICENSE.txt`) into `pdf_writer.py`'s hand-rolled
  PDF generator as a real, spec-valid CIDFontType2 composite font
  (Identity-H encoding, per-glyph widths, a ToUnicode CMap for text
  extraction). A document switches to the embedded font automatically
  the instant it contains any character outside Latin-1; a pure-Latin-1
  document is completely unaffected and still uses the original
  Helvetica-only path, byte-for-byte as before v12. Honest limitation:
  no Arabic/Hebrew contextual shaping and no full Unicode Bidi
  Algorithm are implemented (a materially larger undertaking than a
  dependency-free PDF generator can reasonably take on) — each
  contiguous right-to-left-script run is character-reversed so
  Persian/Arabic/Hebrew text reads in correct visual order, but glyphs
  render in isolated forms rather than cursively joined. Verified
  visually (rendered to PNG via `pdftoppm` during development) as well
  as structurally (glyph indices and advance widths cross-checked
  against `fontTools` as ground truth).
- `tests/test_sla.py`, `tests/test_comments.py`,
  `tests/test_nessus_qualys_import.py`, `tests/test_unicode_pdf.py` —
  82 new tests. Full suite: 662 passed (was 580 in v11).

**Fixed**
- `reporting.technical_report_pdf()` used an em-dash ("—") in two
  hard-coded strings (the report title and each finding's summary
  line). Since v12 switches an ENTIRE document to the embedded Unicode
  font the instant any character is outside Latin-1, this meant every
  technical PDF report — even a purely English/ASCII one — would have
  unconditionally switched to CID-font mode, needlessly inflating file
  size and making the raw PDF bytes no longer contain plain, grep-able
  ASCII text for otherwise-plain-English content. Fixed by replacing
  both em-dashes with a plain ASCII hyphen; caught by
  `tests/test_audit_bundle.py::test_audit_bundle_uses_saved_pdf_theme`,
  which asserts a literal ASCII string appears in the raw PDF bytes.

**Not changed**
- No behavior change to any v1–v11 route's success path — SLA tracking,
  comments, the two new importers, and Unicode PDF support are all
  additive and inert by default (no SLA policy override needed for
  sensible defaults, no comments until someone adds one, existing
  importers unaffected, existing pure-Latin-1 PDF reports render
  byte-for-byte as before). All 580 prior tests still pass unmodified.
- `findings.review_finding()`/`set_tags()`/`attach_ticket()`/
  `record_ticket_status()`'s exclusive ownership of their respective
  field groups is unchanged; `comments.add_comment()` and
  `findings.record_sla_escalation()` follow the same discipline for
  their new field groups and never touch status/severity/tags/ticket
  fields.

## v11 — asset/CMDB inventory, SMTP email channel, ticket status sync-back, bulk finding operations

Four items picked by the user as v11 priorities. Non-destructive on top
of v10 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- `reporting.asset_inventory(user_id)` — a lightweight asset/CMDB-style
  view built entirely from data this codebase already has (no new asset
  registry, no external CMDB integration). One row per distinct
  `affected_asset` across EVERY assessment the user owns, with a
  per-asset risk score reusing `risk_score.compute_score()`'s exact
  severity × status weighting so an asset seen across multiple
  assessments gets one aggregated score rather than several. Sorted
  worst (lowest score) first. New route
  `GET /security/api/asset-inventory`. New "Asset inventory" view in
  the dashboard's Workspace panel.
- SMTP email notification channel (`notifications.py`) — an ADDITIONAL
  channel alongside the v5 webhook, not a replacement: each of the four
  existing triggers (CRITICAL finding, state change, weekly digest,
  retest due) now fires BOTH the webhook (if configured) AND email (if
  enabled/configured), independently — either, both, or neither can be
  active. Required restructuring every notify function's early-return
  gate from `if not url: return` to `if not url and not email_enabled:
  return` so an email-only user isn't silently skipped. Sends via
  stdlib `smtplib`/`email.mime.text` (no new dependency), fire-and-forget
  in a daemon thread with its own `sent`/`failed` stats counter, same
  posture as `_post_webhook()`. `smtp_password` is never echoed back by
  `get_email_config()`, same "hidden like a password field" convention
  as every other credential in this codebase; `set_email_config()` is a
  partial update, so omitting the password on a later save preserves
  the previously stored one. New routes
  `GET/POST /security/api/settings/email`,
  `GET /security/api/settings/email/stats`. New "Email notification
  channel" section in Overview.
- Ticket status sync-back (`ticketing.py`, `findings.record_ticket_status()`)
  — addresses v8's documented "one-way sync" limitation by making it
  possible to pull a linked ticket's CURRENT status from GitHub or Jira
  on demand. `_github_get_issue()`/`_jira_get_issue()` are read-only
  polls (GitHub's binary open/closed state; Jira's `statusCategory.key
  == "done"`, so this stays correct across custom per-project workflow
  names). Still not push-based — nothing self-triggers, matching v6's
  schedules / v9's retest reminders / v7's digest. Deliberately never
  writes to a finding's `status`/`confidence`; a closed ticket is
  surfaced as information for a human to act on, not an automatic
  status transition. `record_ticket_status()` is the sole owner of the
  new `ticket_status`/`ticket_resolved`/`ticket_last_checked_at`
  fields, same one-owner-per-field-group discipline as
  `attach_ticket()`. New routes
  `POST /security/api/findings/<id>/ticket/refresh-status` (single) and
  `POST /security/api/tickets/refresh-due` (batch, best-effort per
  finding — one ticket API error never aborts the rest). New "Refresh
  status" button + status display in the finding detail view's Ticket
  section.
- `orchestra_security/bulk_ops.py` (new) — bulk operations over a set
  of findings (status change, tag change, ticket creation), each
  capped at 200 findings per call. Deliberately contains ZERO new
  mutation logic — every bulk function is a thin per-item loop over the
  exact same single-finding functions already exclusively trusted to
  mutate that field group (`findings.review_finding()`,
  `findings.set_tags()`, `ticketing.create_ticket_for_finding()` +
  `findings.attach_ticket()`), so a bulk action can never do anything a
  human clicking through each finding one at a time couldn't already
  do — every illegal-transition rejection, human-only-VERIFIED rule,
  and evidence requirement applies per-finding exactly as before.
  Best-effort per item: one finding failing (unknown id, illegal
  transition, ticketing error) never aborts or rolls back the others —
  the caller gets a per-finding `{"ok": bool, ...}` result list. New
  routes `POST /security/api/findings/bulk/status`,
  `.../bulk/tags`, `.../bulk/tickets`. New checkbox column + bulk
  action bar in the dashboard's Findings view.
- `tests/test_asset_inventory.py`, `tests/test_email_channel.py`,
  `tests/test_ticket_status_sync.py`, `tests/test_bulk_ops.py` — 65 new
  tests (9 + 16 + 21 + 19). Full suite: 580 passed (was 515 in v10).

**Not changed**
- No behavior change to any v1–v10 route's success path — asset
  inventory, email, ticket sync-back, and bulk operations are all
  additive and off/empty by default (no email configured, no bulk
  action taken, no ticket ever polled) until explicitly used. All 515
  prior tests still pass unmodified.
- `findings.review_finding()`/`set_tags()`/`attach_ticket()`'s
  exclusive ownership of their respective field groups is unchanged;
  `record_ticket_status()` follows the same discipline for the new
  ticket-status fields and never touches `status`/`confidence`;
  `bulk_ops.py` never touches finding storage directly, only through
  those same owning functions.

## v10 — audit bundle export, public report links, finding tags, data retention + purge

Four items picked by the user as v10 priorities. Non-destructive on top
of v9 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- Full audit bundle export (`reporting.audit_bundle_zip()`) — one
  downloadable `.zip` per assessment bundling the branded technical
  PDF report, the OWASP/CIS compliance mapping, the SARIF document,
  a JSONL export of that assessment's audit events, and a
  `manifest.json` describing every file's purpose (including an
  explicit honest note that the bundled audit log is a FILTERED VIEW
  of the user's single hash-chained log, not independently
  chain-verifiable in isolation). New `?type=audit_bundle` value on
  the existing report route, new "Audit bundle (.zip)" button in
  Reports.
- `orchestra_security/public_links.py` (new) — time-limited,
  token-based public report links (executive summary or technical),
  with expiry and owner-side revocation, same hash-stored/shown-once
  convention as v7's API tokens and v9's webhook signing secret. New
  owner routes `GET/POST /security/api/assessments/<id>/public-links`
  + `.../public-links/<id>/revoke`, and the actual view route
  `GET /security/public/<token>` (no session, no CSRF check). **Critical
  honest limitation, same shape as v7's API-token caveat**: on the
  current production deployment, the host app's own login gate
  intercepts an unauthenticated request before it ever reaches this
  blueprint, so this link is NOT currently reachable without a host-app
  session — see public_links.py's module docstring. New "Public share
  links" section in the Reports tab.
- Custom finding tags (`findings.set_tags()`, new field on
  `Finding.tags`) — free-form organizational labels per finding, with
  `?tag=` filtering added to the existing findings-list route and
  `findings.list_findings()`. New route
  `POST /security/api/findings/<id>/tags`. New Tags section in the
  finding detail view with an inline editor.
- `orchestra_security/retention.py` (new) — a per-user retention
  window (days, 0 = disabled by default); only CLOSED assessments past
  the window are ever purge candidates, never an active/in-progress
  one regardless of age. `purge_due()` is a safe dry run by default;
  actual deletion requires an explicit `{"confirm": true}` on
  `POST /security/api/retention/purge-due`. Purging removes the
  assessment, its findings, evidence (including on-disk blob files),
  approvals, tool-execution records, retest-queue entries, and v9
  sharing grants — but never touches the user's audit log, which
  permanently records that the purge happened via a new
  `purge_assessment` audit event. Same no-background-worker honesty as
  v6/v7/v9: nothing self-triggers. New "Data retention" view in the
  Workspace panel with a preview-then-confirm flow (including a
  browser confirm() dialog before an actual purge).
- `tests/test_finding_tags.py`, `tests/test_public_links.py`,
  `tests/test_retention.py`, `tests/test_audit_bundle.py` — 57 new
  tests (14 + 16 + 18 + 9). Full suite: 515 passed (was 458 in v9).

**Not changed**
- No behavior change to any v1–v9 route's success path — audit
  bundles, public links, tags, and retention are all additive and
  off/empty by default (no tags, no retention window, no public
  links) until explicitly configured. All 458 prior tests still pass
  unmodified.
- `findings.review_finding()`/`record_retest()`/`set_cvss_score()`/
  `attach_ticket()`'s exclusive ownership of their respective fields is
  unchanged; `set_tags()` follows the same one-owner-per-field-group
  discipline for the new `tags` field and never touches any other
  field.

## v9 — automatic retest workflow, team sharing, HMAC webhook signing, branded PDF reports

Four items picked by the user as v9 priorities. Non-destructive on top
of v8 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- `orchestra_security/retest.py` (new) — a REMEDIATED finding
  automatically gets a retest-queue entry the instant
  `findings.review_finding()` marks it so (default due in 14 days, one
  entry per finding); the entry is automatically cleared the instant an
  actual retest is recorded via `findings.record_retest()`. Same
  no-background-worker honesty as v6's schedules/v7's weekly digest:
  `send_reminders_if_due()` only sends an opt-in webhook reminder when
  something calls it — the dashboard's "Check due retests now" button,
  or an external cron/scheduled task hitting the new
  `POST /security/api/retests/run-due` on its own cadence. New
  `GET /security/api/retests` (the queue), new `notify_retest_due`
  notification preference, new "Retest queue" view in the Workspace
  panel.
- `orchestra_security/shares.py` (new) — per-assessment team sharing.
  An owner grants another `user_id` a "viewer" (read-only) or
  "reviewer" (+ review/retest) grant scoped to exactly ONE assessment —
  never full account access, never "admin". A shared reviewer's writes
  land in the owner's own storage, but the finding's `status_history`
  and the audit log always record the actual shared user as the actor,
  never silently attributed to the owner. New owner-side routes
  `GET/POST /security/api/assessments/<id>/shares` +
  `.../shares/<user_id>/revoke`; new shared-access routes under
  `/security/api/shared/<owner_user_id>/<assessment_id>/...`
  (assessment, findings, report, review, retest) plus
  `GET /security/api/shared-with-me`. New "Shared with me" view and a
  per-assessment "Sharing" panel in Overview. See permissions.py's and
  shares.py's module docstrings for the honest framing: this remains a
  single-owner-per-`user_id` storage model, not a real multi-tenant
  account system.
- HMAC-SHA256 webhook signing (`notifications.py`) — an optional
  per-user signing secret (`generate_webhook_secret()`, shown once,
  never echoed back) signs EVERY outbound webhook payload this module
  ever sends (critical-finding alert, state-change alert, weekly
  digest, new retest-due reminder) with an
  `X-Security-Lab-Signature: sha256=<hmac>` header plus an informational
  timestamp header, the same shared-secret verification model
  Stripe/GitHub/Slack use for their own outgoing webhooks. Off by
  default — no secret means no signature header, byte-for-byte the same
  unsigned payload as pre-v9. New routes
  `GET /security/api/settings/webhook/signing`,
  `.../signing/generate`, `.../signing/revoke`. New "Webhook signing"
  section in Overview's Notifications area.
- Custom-branded executive PDF reports — `pdf_writer.py` gained an
  optional `theme={"accent_rgb": (r,g,b)}` that colors the title/heading
  text and draws a thin colored bar across the top of the first page,
  using the PDF content stream's plain `rg` fill-color operator (no new
  PDF object types, no image embedding — stays exactly as
  dependency-free as before). `reporting.get_report_theme()`/
  `set_report_theme()` store a per-user `#RRGGBB` accent color + org
  name; `technical_report_pdf()` applies the user's saved theme by
  default (an unset theme renders byte-for-byte the same unbranded PDF
  as v4–v8). New routes `GET/POST /security/api/settings/report-theme`.
  New "PDF report branding" section in Overview.
- `tests/test_retest_queue.py`, `tests/test_webhook_signing.py`,
  `tests/test_team_sharing.py`, `tests/test_report_theme.py` — 60 new
  tests (15 + 13 + 15 + 17). Full suite: 458 passed (was 398 in v8).

**Not changed**
- No behavior change to any v1–v8 route's success path — sharing,
  signing, retest scheduling, and PDF branding are all additive and
  off/unbranded by default. All 398 prior tests still pass unmodified.
- `findings.review_finding()`'s existing transition rules, evidence
  requirements, and human-only-VERIFIED enforcement are completely
  unchanged for both an owner's own routes and the new shared-access
  routes — a shared "reviewer" grant goes through the exact same
  `review_finding()`/`record_retest()` functions an owner's own click
  would, with the same illegal-transition and evidence checks.

## v8 — workspace risk score, ticket tracker integration, combined CSV/Excel export, per-token IP allowlist + stricter rate limit

Four items picked by the user as v8 priorities. Non-destructive on top
of v7 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- `orchestra_security/risk_score.py` (new) — a composite 0-100 score
  across every one of a user's assessments, weighted by finding
  severity × how resolved each finding is (VERIFIED full weight,
  OBSERVED/SUSPECTED reduced, REMEDIATED/RETESTED small residual,
  FALSE_POSITIVE zero). `reporting.all_findings_for_user()` gathers the
  flat finding list; `GET /security/api/risk-score` computes it fresh,
  records at most one history snapshot per UTC calendar day, and
  returns the trend. New "Risk score" view in the dashboard's
  Workspace panel with a big colored number and a history table.
- `orchestra_security/ticketing.py` (new) — per-finding ticket
  creation in GitHub Issues or Jira, via `stdlib http.client` (no new
  dependency, same posture as `notifications.py`'s webhook poster).
  Operator-configured destination + credentials (never echoed back
  after saving). Unlike the fire-and-forget webhook, this is
  SYNCHRONOUS — a human clicks "Create ticket" on one finding and sees
  the resulting URL or a clear error immediately.
  `findings.attach_ticket()` (new) is the sole function permitted to
  write `ticket_provider`/`ticket_id`/`ticket_url` on a finding, same
  discipline as `review_finding()` owning status and `set_cvss_score()`
  owning severity. New routes: `GET/POST /security/api/settings/ticketing`,
  `POST /security/api/findings/<id>/ticket`. New Ticket section in the
  finding detail view, and ticket-tracker config in the Overview tab's
  settings area.
- `orchestra_security/xlsx_writer.py` (new) — a small, dependency-free
  `.xlsx` (OOXML) generator, same rationale as v4's `pdf_writer.py`:
  hand-rolled minimal valid zip/XML structure rather than adding
  openpyxl as a runtime dependency. `reporting.combined_findings_csv()`
  / `combined_findings_xlsx()` produce ONE file across every
  assessment a user owns (not per-assessment), exposed as
  `GET /security/api/export/findings.csv` and `.../findings.xlsx`. New
  download links in the dashboard's Workspace panel. Verified against
  real `openpyxl` as a test-only dependency, same convention as
  `pypdf` validating the PDF writer — not required by the running app.
- Per-token IP allowlist (`api_tokens.create_token(..., ip_allowlist=...)`,
  IPv4/IPv6 or CIDR, fails closed when the caller's IP can't be
  determined) plus a new, independent, stricter rate limit for EVERY
  API-token-authenticated request
  (`ratelimit.API_TOKEN_BUCKET_COLLECTION`, default 20 req/min via
  `policy.API_TOKEN_DEFAULT_RATE_LIMIT_PER_MIN`), keyed per-token so
  different tokens (even for the same user) never share a budget with
  each other or with the owner's own session. Enforced by a new
  `@bp.before_request` admission hook that runs before any route logic
  for a bearer-token-carrying request. Dashboard's "API tokens" panel
  gained an IP-allowlist textarea and shows each token's configured
  allowlist.
- `tests/test_risk_score.py`, `tests/test_ticketing.py`,
  `tests/test_xlsx_export.py`, `tests/test_token_ip_and_ratelimit.py`
  — 69 new tests (17 + 20 + 11 + 21). Full suite: 398 passed (was 329
  in v7).

**Not changed**
- No behavior change to any v1–v7 route's success path for a plain
  session-authenticated request — the new admission hook only acts on
  requests carrying an `Authorization: Bearer` header. All 329 prior
  tests still pass unmodified.
- The v5 webhook / v7 extended-notification behavior is unchanged;
  ticket creation is a separate, explicitly-triggered action with no
  automatic link to notifications.

## v7 — OWASP/CIS compliance mapping, role-based API tokens, API key access, extended Slack/Teams notifications

Four items picked by the user as v7 priorities. Non-destructive on top
of v6 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- `orchestra_security/compliance.py` (new) — best-effort OWASP Top 10
  (2021) / CIS Controls v8 mapping over this codebase's own finding
  categories: exact rules for the fixed categories the built-in
  adapters produce, keyword rules for categories embedding a
  recognizable term, and a coarse fallback for dynamic import/scanner
  categories (`zap_<pluginId>`, `nuclei_<template-id>`, `burp_<type>`)
  that can't be classified more precisely without external template
  metadata. `reporting.compliance_mapping()` wraps it per assessment,
  exposed as `GET .../report?type=compliance`. Every report states its
  own `coverage` (exact/keyword/coarse-fallback/unmapped counts) rather
  than presenting every row with equal confidence. New "OWASP/CIS
  mapping" button in the Reports tab renders grouped tables plus an
  unmapped-findings list.
- `orchestra_security/permissions.py` + `orchestra_security/api_tokens.py`
  (new) — role-scoped API tokens (viewer/reviewer/admin) and a
  `@require_role(...)` gate applied to 19 mutating routes, layered
  under the existing `@csrf.require_csrf`. A logged-in session is
  always "admin" — nothing is restricted for the real account owner;
  roles only ever narrow what a minted TOKEN can do. Tokens are shown
  once at creation (only a salted SHA-256 hash is stored), listed and
  revocable from a new "API tokens" panel in the dashboard's Workspace
  section. `current_user_id()` and `csrf.require_csrf` both recognize
  `Authorization: Bearer <token>`, and a valid token is exempt from the
  CSRF check (not automatically attachable by a browser, so not
  CSRF-able by construction). **Honest, empirically-verified caveat**:
  whether a bearer-token-only request (no session cookie) ever reaches
  this blueprint's code depends on the HOST app's own login gate, which
  this package does not modify — confirmed today's deployment redirects
  unauthenticated requests to `/login` first, so a token alone doesn't
  grant fully cookie-free automation; its real benefit today is
  skipping the separate CSRF-token round trip. New routes:
  `POST/GET /security/api/tokens`,
  `POST /security/api/tokens/<id>/revoke`. See SECURITY_MODEL.md for
  the complete framing.
- `notifications.py` extended with two more opt-in notification types
  over the same webhook URL, both OFF by default: a notification on
  every assessment state transition (`notify_on_state_change`,
  wired into both confirm-scope and the explicit transition route),
  and a weekly digest (`notify_weekly_digest`) summarizing all
  assessments via `reporting.trend_data()`. The digest has the same
  "no background worker" honesty caveat as v6's recurring schedules —
  `send_weekly_digest_if_due()` only sends when something calls
  `POST /security/api/notifications/digest/send-if-due` AND at least 7
  days have passed since the last one actually sent; safe to call more
  often (no-op) or less often (catches up on next call). New route
  `GET/POST /security/api/settings/notifications`. Dashboard's
  Notifications panel gained two checkboxes and a "send weekly digest
  now" button.
- `tests/test_compliance_mapping.py`, `tests/test_role_based_access.py`,
  `tests/test_api_tokens.py`, `tests/test_notification_extensions.py` —
  53 new tests (12 + 12 + 15 + 14). Full suite: 329 passed (was 276 in
  v6).

**Not changed**
- No behavior change to any v1–v6 route's success path for a normal,
  session-authenticated request — every mutating route's role
  requirement is satisfied automatically by a real logged-in session
  (always "admin"), so nothing already using the dashboard normally is
  affected. All 276 prior tests still pass unmodified.
- The CRITICAL-finding webhook (v5) behavior is unchanged — enabling a
  webhook URL alone still only sends CRITICAL-finding alerts; the two
  new notification types require their own separate opt-in toggles.

## v6 — trend/comparison dashboard, recurring assessment scheduling, SARIF export, global search

Four items picked by the user as v6 priorities. Non-destructive on top
of v5 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- `reporting.trend_data()` / `reporting.compare_assessments()` — a
  cross-assessment trend table (one row per assessment, oldest first,
  finding counts broken down by severity, verified-high/critical
  count) and a two-assessment diff (findings matched heuristically by
  `(category, affected_asset, endpoint)`, reported as "only in A" /
  "only in B" / common count). New routes `GET /security/api/trends`
  and `GET /security/api/compare?a=...&b=...`. New "Workspace" panel in
  the dashboard sidebar with a "Trends & comparison" view.
- `orchestra_security/schedules.py` (new) — recurring assessment
  scheduling. `RecurringSchedule` (new dataclass in `models.py`) stores
  a name, cadence (`daily`/`weekly`/`monthly`), a scope snapshot to
  clone, and `next_run_at`. `run_due()` clones the stored scope into a
  brand-new DRAFT assessment for any schedule whose `next_run_at` has
  passed, then advances `next_run_at` by exactly one cadence interval
  (catching up one period per call, not exploding into a backlog if the
  external caller stops running for a while). **This app has no
  background worker** — a schedule only ever runs when something calls
  `POST /security/api/schedules/run-due`; see "Wiring up recurring
  schedules" in DEPLOYMENT.md for how to point cron or a Cowork
  scheduled task at it. New routes: `POST/GET /security/api/schedules`,
  `POST /security/api/schedules/<id>/active`,
  `POST /security/api/schedules/run-due`. New "Recurring schedules"
  view in the dashboard's Workspace panel, with the no-self-trigger
  caveat surfaced directly in the UI, not just the docs.
- `reporting.technical_report_sarif()` — SARIF 2.1.0 export for CI/CD
  pipeline integration, exposed as `GET .../report?type=sarif`
  (`application/sarif+json`). Spec-shaped: `$schema`/`version` at the
  top, one `runs[]` entry with a `tool.driver` and declared `rules[]`,
  `results[]` each referencing a declared `ruleId`, severity mapped to
  SARIF's `error`/`warning`/`note` levels. Honest caveat: this is an
  infrastructure assessment tool, not SAST, so
  `results[].locations[]` carries a finding's endpoint/asset string
  rather than a real source-file path — see SECURITY_MODEL.md. New
  "SARIF (CI/CD)" download link in the Reports tab.
- `orchestra_security/search.py` (new) — global, case-insensitive,
  literal-substring search across a user's assessments (matches
  assessment name and finding title/category/affected_asset/endpoint).
  No new data-access surface — it only searches what
  `storage.Collection(user_id, ...)` already returns to that user
  per-assessment, just faster across many of them. Empty/whitespace
  query returns no results rather than everything. New route
  `GET /security/api/search?q=...`. New "Search all assessments" view
  in the dashboard's Workspace panel, debounced 250ms, with clickable
  result groups that jump straight to the matching assessment.
- `tests/test_trends_compare.py`, `tests/test_global_search.py`,
  `tests/test_schedules.py`, `tests/test_sarif_report.py` — 45 new
  tests (11 + 12 + 14 + 8). Full suite: 276 passed (was 231 in v5).

**Not changed**
- No behavior change to any v1–v5 route's success path. All 231 prior
  tests still pass unmodified.
- Every existing safety gate (scope confirmation, approval-gated active
  testing, human-only finding verification) applies to a
  schedule-created assessment exactly as it would to a manually-created
  one — scheduling only automates the "create a DRAFT with this scope"
  step, nothing past it.

## v5 — real ZAP adapter, full CVSS calculator, two-person approval for high-risk actions, CRITICAL-finding webhook

Four items picked by the user as v5 priorities. Non-destructive on top
of v4 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- `orchestra_security/adapters/zap_scanner.py` — optional real OWASP
  ZAP passive-scan integration. Architecturally different from
  nmap_scanner/nuclei_scanner: ZAP runs as a local REST API daemon, not
  a CLI binary, so `is_available()` probes the API
  (`GET /JSON/core/view/version/`) instead of `shutil.which()`.
  Host/port/API key come from `ZAP_API_HOST`/`ZAP_API_PORT`/`ZAP_API_KEY`
  environment variables, never hardcoded. Passive scanning only — this
  file must never reference ZAP's active-scan REST API namespace
  anywhere in its source, enforced structurally by
  `tests/test_zap_scanner.py::test_source_never_calls_active_scan_endpoints`.
  Workflow: ask ZAP to fetch the target through its own proxy
  (triggers passive scan rules on the observed traffic, no attack
  payload ever sent), poll until ZAP's passive-scan queue drains, read
  back recorded alerts. Uses stdlib `http.client`, no new dependency.
- Full CVSS v3.1 base-metric scoring: `findings.set_cvss_score()` (new)
  + `POST /security/api/findings/<id>/cvss` + an 8-field dropdown form
  in the finding detail view. Computes a real, non-provisional severity
  via the existing `risk.compute_severity()` (unchanged since v1) when
  all 8 fields are supplied; a partial submission stays provisional
  with the missing fields listed, same honesty convention as
  finding-creation time. Deliberately separate from
  `findings.review_finding()` — severity and status/confidence are
  different axes, and this function never touches `status`/
  `confidence`. Records a `severity_history` list on the finding for
  auditability of re-scoring.
- Four-eyes (two-person) approval for `risk_level="high"` actions:
  `approvals.py`'s `decide_approval()` now requires two DIFFERENT
  `decided_by` identities before an approval reaches `APPROVED` (and
  therefore becomes usable by `consume_approval()`, which still only
  accepts `APPROVED` — an `AWAITING_SECOND_APPROVAL` approval is
  structurally inert). The same identity attempting to supply both
  approvals is rejected with a clear error. A single rejection from
  anyone, at any point, immediately and fully rejects it. The dashboard's
  Approvals tab now shows an "N/M approvals" progress indicator and an
  optional "your name" field for the person deciding. **Honest caveat**:
  this feature has no multi-user account system, so `decided_by` is a
  self-attested name recorded under one authenticated session, not a
  cryptographically distinct identity — see SECURITY_MODEL.md for the
  full explanation of what this control does and doesn't guarantee.
- `orchestra_security/notifications.py` (new) — opt-in outbound webhook
  notification (Slack-incoming-webhook-compatible JSON payload) fired
  when a finding's severity is or becomes CRITICAL (at creation time,
  or via a CVSS re-score that crosses into CRITICAL — never re-fires on
  a re-save while already CRITICAL). No webhook URL configured (per-user
  setting, falling back to the `SECURITY_LAB_WEBHOOK_URL` environment
  variable) means this module makes zero outbound requests. Runs in a
  fire-and-forget daemon thread so a slow/unreachable endpoint can never
  add latency to the request that triggered it; all failures are
  swallowed, never raised, never retried. New routes:
  `GET/POST /security/api/settings/webhook` (the stored URL is NEVER
  echoed back in the GET response, matching a password-field
  convention) and `GET /security/api/settings/webhook/stats`. New
  Notifications panel in the Overview tab.
- `tests/test_zap_scanner.py`, `tests/test_cvss_scoring.py`,
  `tests/test_two_person_approval.py`, `tests/test_notifications.py` —
  50 new tests (14 + 10 + 9 + 17). Full suite: 231 passed (was 181 in v4).

**Not changed**
- No behavior change to any v1–v4 route's success path. All 181 prior
  tests still pass unmodified.
- `zap_importer.py`'s import-only behavior and API are unchanged —
  `zap_scanner.py` is a new, separate adapter, not a replacement.
- Ordinary (non-`"high"`) approvals behave exactly as before v5: one
  decision fully approves or fully rejects.

## v4 — real nuclei adapter, PDF report export, findings search/filter, audit integrity check in dashboard

Four items picked by the user as v4 priorities. Non-destructive on top
of v3 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes.

**Added**
- `orchestra_security/adapters/nuclei_scanner.py` — optional real
  nuclei-backed template scanning, used only when `nuclei` is detected
  on the server (`shutil.which("nuclei")`, checked at call time, never
  assumed installed — confirmed NOT installed on the current production
  server, same as nmap in v3). Deliberately NOT a general "run nuclei
  with any template" integration: every run is hard-restricted to a
  fixed tag allowlist (`policy.NUCLEI_ALLOWED_TAGS` — tech/misconfig/
  exposure/panel/ssl/headers/cors/config) AND an explicit tag denylist
  (`policy.NUCLEI_EXCLUDED_TAGS` — rce/sqli/exploit/bruteforce/
  injection/lfi/rfi/ssrf/xxe/etc.), passed together as `-tags`/`-etags`
  so the denylist wins on any overlap. Out-of-band interaction is fully
  disabled (`-ni`), matching this package's forbidden-categories list
  (no OOB-callback-based "confirmed RCE" techniques). Argument-array
  `subprocess.run()` only. A new tool category,
  `policy.vulnerability_scan_passive`, was added specifically to keep
  this distinct from the existing, broader `http_inspection` category.
  `nuclei_importer.py`'s JSONL-parsing logic was factored into a shared
  `parse_nuclei_jsonl()` function so a live scan's output and an
  imported report file are classified identically, one implementation.
- `orchestra_security/pdf_writer.py` — a small, dependency-free PDF
  generator (hand-rolled PDF object/xref/trailer structure, Helvetica
  base-14 font, automatic pagination) plus
  `reporting.technical_report_pdf()`, exposed as
  `GET .../report?type=pdf`. Written from scratch rather than adding
  reportlab/fpdf2 as a new dependency, consistent with this package's
  "no new packages installed on the production server" delivery model.
  Known, documented limitation: Helvetica only covers Latin-1, so
  non-Latin-1 text (Persian, CJK, emoji, etc.) in an assessment name or
  finding is replaced character-by-character with `?` rather than
  corrupting the file or crashing the export — the JSON/CSV report
  types remain the source of truth for anything Unicode-sensitive. A
  test-only dependency, `pypdf`, is used in `tests/test_pdf_report.py`
  to actually parse the generated bytes and confirm they're valid,
  extractable PDF — not required by the running application itself.
- Findings search/filter bar in the dashboard's Findings tab —
  free-text search (title/asset/endpoint) plus severity/status/category
  dropdowns, all client-side against the already-fetched findings list
  (no new API route; the existing `GET .../findings` already returns
  everything needed).
- `GET /security/api/audit/verify` — an explicit, on-demand,
  user-scoped re-run of `audit.verify_chain()` (which existed since v1
  but was only ever run passively as a side effect of loading the Audit
  tab). The Audit tab now shows a colored verified/broken badge and a
  "Re-verify now" button that hits this endpoint directly, rather than
  requiring a full page/tab reload to see a fresh check.
- `tests/test_nuclei_scanner.py`, `tests/test_pdf_report.py`,
  `tests/test_findings_filter_ui.py`, `tests/test_audit_verify_route.py`
  — 30 new tests (14 + 8 + 3 + 5). Full suite: 181 passed (was 151 in v3).

**Not changed**
- No behavior change to any v1/v2/v3 route's success path. All 151
  prior tests still pass unmodified.
- `nuclei_importer.py`'s import-only behavior and API are unchanged —
  `nuclei_scanner.py` is a new, separate adapter, not a replacement.

## v3 — real nmap adapter, SQLite storage, real AI Orchestra router integration

Three items picked by the user as v3 priorities. Non-destructive on top
of v2 — same `security_lab.py` + `orchestra_security/` locations, no new
files outside that tree, no new `app.py` changes beyond the existing
mount call (`mount_security_lab(app, router=...)` — v3 is the first
release where passing a real `router` actually does something).

**Added**
- `orchestra_security/adapters/nmap_scanner.py` — optional real
  nmap-backed port/service discovery, used only when `nmap` is detected
  on the server (`shutil.which("nmap")`, checked at call time, never
  assumed installed — confirmed NOT installed on the current production
  server, so `port_scanner.py`'s pure-Python connect-scan remains the
  only active port adapter there today; this becomes usable the moment
  nmap is installed, with no further deploy needed). Conservative,
  fixed invocation only: `nmap -Pn -sT --host-timeout <Ns> -p <ports>
  -oX - <target>` — no `-sV`/`-O`/`-A`/`--script`, no privileged `-sS`.
  Argument-array `subprocess.run()` only, XML output parsed through the
  same XXE-safe parser as the Burp importer.
- `orchestra_security/xml_safety.py` — the XXE-safe XML parsing backend
  (defusedxml-when-available, string-level DOCTYPE/ENTITY rejection
  fallback either way) factored out of `burp_importer.py` so
  `nmap_scanner.py`'s report parsing gets the same defense for free
  instead of a second, possibly-drifting copy.
- `orchestra_security/storage.py` rewritten to a SQLite-backed
  `Collection` (one `records` table per user, one `.db` file per user
  under the same per-user directory as before) — same public interface
  (`save`/`load`/`exists`/`list_ids`/`list_all`/`delete`), so every
  consumer (`runner.py`, `findings.py`, `approvals.py`, `evidence.py`,
  `ratelimit.py`, `security_lab.py`'s routes) needed zero changes.
  `orchestra_security/migrate_to_sqlite.py` — a one-time, idempotent,
  copy-never-delete migration script for existing v1/v2 JSON-file data
  (`python3 -m orchestra_security.migrate_to_sqlite`, see the file's own
  docstring and DEPLOYMENT.md). The audit log (`audit_log.jsonl`) and
  raw evidence blob files are explicitly untouched by this conversion —
  both are intentionally still flat files (see storage.py's docstring).
- Real AI Orchestra router integration in `analysis.py`
  (`build_snapshot()` existed since v1 but nothing had ever called an
  LLM with it — this closes that gap). Two new routes, each CSRF-
  protected and rate-limited against a NEW, separately-tracked token
  bucket (`ratelimit.AI_BUCKET_COLLECTION`, default 6/min — independent
  of the network-action rate limit, since AI calls don't touch the
  target and network scans don't cost LLM API calls):
  - `POST /security/api/assessments/<id>/ai/narrative` — drafts a short
    whole-assessment narrative from the sanitized snapshot, persisted
    as additive `ai_narrative` / `ai_narrative_generated_at` fields.
  - `POST /security/api/findings/<id>/ai/explain` — drafts a
    per-finding explanation + remediation recommendation, persisted via
    the existing `attach_ai_content()` (unchanged: text fields only,
    never touches status).
  - `GET /security/api/assessments/<id>/ai/ratelimit` — AI-bucket token
    count for the dashboard.
  Both call `router.complete(messages, task=...)` and read `resp.text`,
  matching `orchestra_market/analysis.py`'s `get_ai_narrative()` — the
  one confirmed-real usage pattern for `agent_core.LLMRouter` in this
  codebase. If no router was passed to `mount_security_lab()`, both
  routes return `503` (`analysis.RouterNotConfigured`), not a crash.
  Dashboard: an "Ask AI to explain this finding" button on the finding
  detail view, a "Generate AI narrative" button on the Overview tab.
- `tests/test_nmap_scanner.py`, `tests/test_storage.py`,
  `tests/test_migrate_to_sqlite.py`, `tests/test_ai_router_integration.py`
  — 47 new tests (11 + 12 + 7 + 17). Full suite: 151 passed (was 104 in v2).

**Fixed**
- A module-identity test-isolation bug surfaced while adding
  `xml_safety.py`: `tests/test_burp_xxe.py`'s helper for forcing a clean
  reimport of the defusedxml-detection logic was replacing the
  `xml_safety` module object outright, which silently desynced any
  other already-imported adapter's reference to it (their
  `UnsafeOrInvalidXML` became a different class than the one a
  later-importing test expected, so `pytest.raises(...)` stopped
  catching it — order-dependent, passed in isolation, failed in the
  full suite). Fixed by reloading `xml_safety` in place
  (`importlib.reload`) instead of replacing the module object, so every
  holder of a `from .. import xml_safety` reference stays in sync.

**Not changed**
- No behavior change to any v1/v2 route's success path. All 104 v1/v2
  tests still pass unmodified.
- `NETWORK_ADAPTERS` in `runner.py` gained `"nmap_scanner"` but the set
  of scope/approval/rate-limit checks every network adapter goes
  through is identical — nmap isn't a special case in `runner.py`.

## v2 — CSRF, real rate limiting, defusedxml (addresses 3 of v1's documented limitations)

Picks up 3 items from v1's "Known limitations" list in SECURITY_MODEL.md,
chosen by the user as the v2 priorities. Non-destructive on top of v1 —
same `security_lab.py` + `orchestra_security/` locations, no new files
outside that tree, no new `app.py` changes beyond the v1 mount (already
applied).

**Added**
- `orchestra_security/csrf.py` — session-bound synchronizer-token CSRF
  protection for this feature's own mutating routes (`create_assessment`,
  `confirm-scope`, `transition`, `actions`, `approvals` create/decide,
  `actions/.../run`, `evidence/import`, `findings/.../review`,
  `findings/.../retest`). `/security/api/defaults` now returns a
  `csrf_token`; the dashboard JS attaches it automatically to every
  non-GET request.
- `orchestra_security/ratelimit.py` — real token-bucket rate limiter,
  replacing `runner.py`'s v1 sliding-window timestamp list. One bucket
  per `(user, assessment)`, continuous refill, rejected requests don't
  cost tokens. New `GET /security/api/assessments/<id>/ratelimit`
  endpoint + an Overview-tab token count in the dashboard.
- `burp_importer.py` now prefers `defusedxml` (detected at import time,
  not assumed installed) for XXE-hardened XML parsing, falling back
  cleanly to v1's string-level `DOCTYPE`/`ENTITY` rejection + stdlib
  `ElementTree` when `defusedxml` isn't present. Both paths are tested.
- `tests/test_csrf.py`, `tests/test_ratelimit.py`, `tests/test_burp_xxe.py`
  — 18 new tests. Full suite: 104 passed (was 86 in v1).

**Fixed**
- `burp_importer.py`'s severity map was missing `"critical"` entirely
  (only high/medium/low/informational were mapped), so any Burp finding
  reported as Critical silently fell through to `PROVISIONAL` severity
  instead of `CRITICAL`. Found while writing v2's XXE test coverage,
  fixed as a one-line map addition — not a v1 regression from this
  release, a pre-existing bug this release happened to surface.

**Not changed**
- No behavior change to any v1 route's success path — all v1 tests
  still pass unmodified except for the CSRF-token plumbing the test
  client now needs (see `tests/conftest.py`'s `client` fixture, which
  auto-attaches a valid token so existing tests didn't need per-test
  changes).

## v1 — initial release

Authorized defensive-security assessment workspace, isolated from the
rest of AI Orchestra. See SECURITY_MODEL.md for the full safety model.

**Added**
- `security_lab.py` — Flask blueprint, mounted via `mount_security_lab(app, router=...)`.
- `orchestra_security/` package:
  - `models.py` — data model (Assessment, Scope, Finding, Evidence, Approval, AuditEvent, ToolExecutionRecord).
  - `scope.py` — server-side scope validation (SSRF/redirect/DNS-rebinding/private-IP/metadata guards).
  - `authorization.py` — mandatory scope-confirmation gate, per-user ownership checks.
  - `state_machine.py` — deterministic 12-state assessment lifecycle.
  - `policy.py` — central hard-coded limits and forbidden-category list.
  - `runner.py` — the only module that invokes an adapter; wires state/scope/approval/rate-limit checks together.
  - `evidence.py` — raw evidence capture, SHA-256 hashing, per-user storage.
  - `findings.py` — finding lifecycle; enforces human-only, evidence-backed VERIFIED transitions.
  - `risk.py` — CVSS-aware severity scoring with explicit PROVISIONAL fallback.
  - `approvals.py` — parameter-bound, single-use approval gate (the CSRF-equivalent control for network actions).
  - `audit.py` — append-only, hash-chained audit log with centralized redaction.
  - `reporting.py` — technical/executive/JSON/CSV report generation.
  - `storage.py` — atomic, per-user JSON persistence (mirrors `orchestra_market/autotrade.py`'s pattern).
  - `analysis.py` — the sole LLM boundary; builds a redacted snapshot, never exposes a mutating call.
  - `adapters/` — `http_inspector`, `tls_inspector`, `port_scanner` (live, stdlib-only, scope-gated), `zap_importer`, `burp_importer`, `nuclei_importer` (import-only, no external binary assumed).
- `tests/` — 86 tests covering scope matching/boundaries/rebinding, state transitions, finding lifecycle rules, approval binding/invalidation, evidence hashing/redaction, per-user isolation, report generation, and route-level integration.
- `DEPLOYMENT.md`, `SECURITY_MODEL.md`, this file.

**v1 scope decisions (see project spec for full list of exclusions)**
- Evidence import and safe passive inspection are prioritized over broad
  automated scanning, per the spec.
- `port_scanner` is a conservative pure-Python TCP connect-scan, not an
  nmap wrapper — nmap/ZAP/Burp/Nuclei binaries are not assumed installed;
  ZAP/Burp/Nuclei are import-only in v1.
- No autonomous exploitation, credential attacks, persistence,
  privilege escalation, malware generation, evasion, denial of service,
  or any other category in the explicit exclusion list.

**Not changed**
- No file outside `security_lab.py` + `orchestra_security/` + `tests/`
  was created or modified. `app.py` requires exactly one mount addition,
  delivered separately per the deployment instructions — this package
  does not touch it.
