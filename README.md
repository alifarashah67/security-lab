# Security Lab

A **defensive** security assessment workspace for systems you own or are authorised to test: cloud posture audits, Kubernetes and identity checks, secret scanning, vulnerability enrichment, risk scoring and reporting. Built as a module of my AI Orchestra platform.

It does **not** exploit, brute-force, phish, escalate privileges or run intrusive scans. Those categories are blocked in code (`orchestra_security/policy.py`). See [`SECURITY_MODEL.md`](SECURITY_MODEL.md) for the full safety model and its known limits.

## What it covers

- **Cloud posture (read-only):** AWS, Azure, GCP and Cloudflare: IAM over-exposure, public storage and snapshots, WAF coverage, logging, backup and disaster-recovery readiness, serverless permissions, resource tagging, credential age.
- **Kubernetes and containers:** RBAC and network-policy audits, image and registry scans, stale images.
- **Code and supply chain:** secret scanning (including git history), GitHub Actions and org settings, IaC scanning and drift, licence and supply-chain risk, Dependabot / OSV / GHSA / CVE enrichment.
- **Identity and email:** identity-provider settings, mailbox forwarding-rule abuse (Google Workspace, Microsoft 365), DMARC report analysis, look-alike domain monitoring.
- **Workflow:** findings with evidence, deduplication, risk scoring and attack paths, approvals, SLAs, ticketing, Slack/Teams alerts, SIEM export, PDF/XLSX/SARIF reports, compliance mapping.

## Safety model, in short

1. **Scope first.** Every action re-validates the target against a confirmed scope on the server.
2. **Evidence before AI.** Deterministic code turns raw evidence into findings; the LLM only receives a redacted summary and can only write explanation text.
3. **Humans verify.** Only a human can mark a finding as verified, and only if it has evidence.
4. **Approvals.** Every action that touches the network needs a parameter-bound approval.

## Layout

| Path | Contents |
| --- | --- |
| `security_lab.py` | Thin Flask blueprint (routes validate input and delegate) |
| `orchestra_security/` | 118 modules: scanners, audits, importers, findings, risk, reporting |
| `tests/` | 162 test files |
| `SECURITY_MODEL.md`, `CHANGELOG.md`, `DEPLOYMENT.md` | Safety model, version history, deployment |

## Tests

```bash
pip install pytest
python -m pytest tests --continue-on-collection-errors
```

2,255 tests pass standalone. A few test files import `orchestra_core` from the host AI Orchestra app and are skipped outside it; the TLS and database-exposure probe tests need network access.

## Author

Ali Farashah – [LinkedIn](https://www.linkedin.com/in/ali-hosseini-farashah-6988a313a) · [GitHub](https://github.com/alifarashah67)
