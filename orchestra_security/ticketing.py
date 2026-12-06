# -*- coding: utf-8 -*-
"""
orchestra_security/ticketing.py — per-finding ticket creation in an
external tracker (GitHub Issues, Jira, or (v14) ServiceNow, or (v29)
Linear).

Same trust model as notifications.py's webhook (v5): a ticket tracker
is OPERATOR-CONFIGURED INFRASTRUCTURE (the user's own GitHub repo or
Jira project, with credentials they supply), not an untrusted target
being assessed -- so scope.py's SSRF/target-validation machinery
doesn't apply here, matching notifications.py's own reasoning.

UNLIKE the webhook notifications, ticket creation is a SYNCHRONOUS,
user-initiated action (a human clicks "Create ticket" for one specific
finding and needs to know whether it worked and what the resulting
ticket URL is) -- not a fire-and-forget background post. A failure
raises TicketingError with a clear message rather than being silently
swallowed, and nothing about finding creation/review/CVSS-scoring ever
calls this module automatically; it is only ever invoked by an explicit
route handler in response to an explicit button click. This mirrors
notify_critical_finding()'s clean boundary in reverse: that function
is fire-and-forget because it's automatic; this one is synchronous and
loud because it's a deliberate action the user is waiting on.

Credentials (a GitHub personal access token, or a Jira email + API
token) are stored per-user, never echoed back by get_config() -- same
"hidden like a password field" convention as the webhook URL.
"""

import base64
import http.client
import json
import time
import urllib.parse

from . import audit, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "ticketing"
_REQUEST_TIMEOUT_S = 10

PROVIDERS = ("github", "jira", "servicenow", "linear")  # v29 adds "linear"

# (v14) ServiceNow incident states considered "resolved" for
# get_ticket_status()'s normalized reading -- ServiceNow's own numeric
# state codes: 6=Resolved, 7=Closed (8=Canceled is deliberately NOT
# included here -- a canceled incident isn't "fixed", it's abandoned,
# a materially different signal a human should see as "unresolved,
# needs attention" rather than "done").
_SERVICENOW_RESOLVED_STATES = {"6", "7"}


class TicketingError(Exception):
    pass


class NotConfigured(TicketingError):
    pass


def _load_full_config(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY, default={}) or {}


def get_config(user_id):
    """Public, safe-to-return view -- NEVER includes the GitHub token
    or Jira API token, same convention as
    notifications.get_webhook_url()'s GET route never echoing the URL
    back. Only whether a provider is configured, and which one, and
    its non-secret identifying fields (repo name, project key, base
    URL, email)."""
    full = _load_full_config(user_id)
    provider = full.get("provider", "")
    return {
        "provider": provider,
        "configured": bool(provider),
        "github_repo": full.get("github_repo", ""),
        "jira_base_url": full.get("jira_base_url", ""),
        "jira_project_key": full.get("jira_project_key", ""),
        "jira_email": full.get("jira_email", ""),
        "servicenow_instance": full.get("servicenow_instance", ""),
        "servicenow_username": full.get("servicenow_username", ""),
        "linear_team_id": full.get("linear_team_id", ""),  # v29 -- API key never echoed, same convention
    }


def set_config(user_id, provider, **fields):
    """`provider` must be "" (clears/disables), "github", "jira", or
    (v14) "servicenow". Unknown extra fields are silently
    accepted-and-stored so the caller doesn't need to know which
    provider's fields are which -- only the fields relevant to the
    chosen provider are ever read back out by create_ticket_for_finding()."""
    provider = (provider or "").strip()
    if provider and provider not in PROVIDERS:
        raise TicketingError(f"provider must be one of {PROVIDERS} or empty (to disable)")
    record = {"provider": provider}
    for key in ("github_repo", "github_token", "jira_base_url", "jira_project_key",
                "jira_email", "jira_api_token", "servicenow_instance",
                "servicenow_username", "servicenow_password",
                "linear_api_key", "linear_team_id"):  # v29
        if key in fields and fields[key] is not None:
            record[key] = str(fields[key]).strip()
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, record)


def build_ticket_content(finding, assessment):
    """Pure function -- builds the (title, body) pair for either
    provider, redacted through the same boundary as the audit log and
    the webhook notifications, even though these are ordinary metadata
    fields rather than raw evidence (consistent "never send anything
    secret-shaped" discipline applied uniformly rather than assumed
    safe)."""
    safe = audit.redact({
        "assessment_name": assessment.get("name"),
        "assessment_id": assessment.get("id"),
        "finding_id": finding.get("id"),
        "title": finding.get("title"),
        "category": finding.get("category"),
        "severity": finding.get("severity"),
        "affected_asset": finding.get("affected_asset"),
        "endpoint": finding.get("endpoint"),
        "deterministic_reasoning": finding.get("deterministic_reasoning", ""),
        "remediation_recommendation": finding.get("remediation_recommendation", ""),
    })
    title = f"[Security Lab] {safe['severity']}: {safe['title']}"
    body_lines = [
        f"Assessment: {safe['assessment_name']} ({safe['assessment_id']})",
        f"Finding ID: {safe['finding_id']}",
        f"Category: {safe['category']}",
        f"Affected asset: {safe['affected_asset']}",
        f"Endpoint: {safe['endpoint']}",
        "",
        f"Reasoning: {safe['deterministic_reasoning']}" if safe["deterministic_reasoning"] else "",
        f"Remediation: {safe['remediation_recommendation']}" if safe["remediation_recommendation"] else "",
        "",
        "Created automatically by AI Orchestra Security Lab.",
    ]
    body = "\n".join(line for line in body_lines if line is not None)
    return title, body


def _github_create_issue(repo, token, title, body):
    if not repo or not token:
        raise NotConfigured("GitHub ticketing requires both a repo (owner/repo) and a token")
    payload = json.dumps({"title": title, "body": body}).encode("utf-8")
    conn = http.client.HTTPSConnection("api.github.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", f"/repos/{repo}/issues", body=payload, headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "ai-orchestra-security-lab",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise TicketingError(f"could not reach GitHub: {e}")
    finally:
        conn.close()
    if resp.status not in (200, 201):
        raise TicketingError(f"GitHub API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise TicketingError("GitHub API returned an unparseable response")
    return {"id": str(parsed.get("number", "")), "url": parsed.get("html_url", "")}


def _jira_create_issue(base_url, project_key, email, api_token, title, body):
    if not (base_url and project_key and email and api_token):
        raise NotConfigured("Jira ticketing requires base_url, project_key, email, and an API token")
    parsed_url = urllib.parse.urlparse(base_url)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
        raise TicketingError(f"invalid Jira base_url: {base_url!r}")
    conn_cls = http.client.HTTPSConnection if parsed_url.scheme == "https" else http.client.HTTPConnection
    auth = base64.b64encode(f"{email}:{api_token}".encode("utf-8")).decode("ascii")
    payload = json.dumps({
        "fields": {
            "project": {"key": project_key},
            "summary": title,
            "description": {
                "type": "doc", "version": 1,
                "content": [{"type": "paragraph", "content": [{"type": "text", "text": body}]}],
            },
            "issuetype": {"name": "Bug"},
        }
    }).encode("utf-8")
    conn = conn_cls(parsed_url.hostname, parsed_url.port, timeout=_REQUEST_TIMEOUT_S)
    try:
        path = (parsed_url.path.rstrip("/") if parsed_url.path else "") + "/rest/api/3/issue"
        conn.request("POST", path, body=payload, headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise TicketingError(f"could not reach Jira: {e}")
    finally:
        conn.close()
    if resp.status not in (200, 201):
        raise TicketingError(f"Jira API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise TicketingError("Jira API returned an unparseable response")
    key = parsed.get("key", "")
    issue_url = f"{base_url.rstrip('/')}/browse/{key}" if key else ""
    return {"id": key, "url": issue_url}


def _github_get_issue(repo, token, issue_number):
    """(v11) Read-only poll of one GitHub issue's current state.
    "closed" is treated as resolved -- GitHub's binary open/closed
    model has no intermediate states, unlike Jira's."""
    if not repo or not token:
        raise NotConfigured("GitHub ticketing requires both a repo (owner/repo) and a token")
    conn = http.client.HTTPSConnection("api.github.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", f"/repos/{repo}/issues/{issue_number}", headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "ai-orchestra-security-lab",
            "Accept": "application/vnd.github+json",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise TicketingError(f"could not reach GitHub: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise TicketingError(f"GitHub API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise TicketingError("GitHub API returned an unparseable response")
    state = parsed.get("state", "open")
    return {"status": state, "resolved": state == "closed"}


def _jira_get_issue(base_url, email, api_token, issue_key):
    """(v11) Read-only poll of one Jira issue's current status.
    "resolved" is read from Jira's own `statusCategory.key` ("done"),
    not from a hardcoded status-name list -- Jira workflows are
    per-project customizable, but every status is still bucketed into
    exactly one of "new"/"indeterminate"/"done" by Jira itself, so this
    stays correct across custom workflow names."""
    if not (base_url and email and api_token):
        raise NotConfigured("Jira ticketing requires base_url, email, and an API token")
    parsed_url = urllib.parse.urlparse(base_url)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
        raise TicketingError(f"invalid Jira base_url: {base_url!r}")
    conn_cls = http.client.HTTPSConnection if parsed_url.scheme == "https" else http.client.HTTPConnection
    auth = base64.b64encode(f"{email}:{api_token}".encode("utf-8")).decode("ascii")
    conn = conn_cls(parsed_url.hostname, parsed_url.port, timeout=_REQUEST_TIMEOUT_S)
    try:
        path = (parsed_url.path.rstrip("/") if parsed_url.path else "") + f"/rest/api/3/issue/{issue_key}?fields=status"
        conn.request("GET", path, headers={"Authorization": f"Basic {auth}", "Accept": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise TicketingError(f"could not reach Jira: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise TicketingError(f"Jira API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise TicketingError("Jira API returned an unparseable response")
    status_field = (parsed.get("fields") or {}).get("status") or {}
    name = status_field.get("name", "")
    category = (status_field.get("statusCategory") or {}).get("key", "")
    return {"status": name, "resolved": category == "done"}


def _servicenow_create_incident(instance, username, password, title, body):
    """(v14) ServiceNow's REST Table API: POST to
    /api/now/table/incident with Basic auth. `instance` is just the
    subdomain (e.g. "acme" for acme.service-now.com), not a full URL --
    matching how ServiceNow itself refers to instances, and avoiding
    the need to separately validate/parse an operator-supplied full
    URL the way Jira's base_url does."""
    if not (instance and username and password):
        raise NotConfigured("ServiceNow ticketing requires instance, username, and password")
    payload = json.dumps({"short_description": title, "description": body}).encode("utf-8")
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    conn = http.client.HTTPSConnection(f"{instance}.service-now.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/api/now/table/incident", body=payload, headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise TicketingError(f"could not reach ServiceNow: {e}")
    finally:
        conn.close()
    if resp.status not in (200, 201):
        raise TicketingError(f"ServiceNow API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise TicketingError("ServiceNow API returned an unparseable response")
    result = parsed.get("result") or {}
    sys_id = result.get("sys_id", "")
    number = result.get("number", "")
    url = f"https://{instance}.service-now.com/nav_to.do?uri=incident.do%3Fsys_id={sys_id}" if sys_id else ""
    return {"id": sys_id, "number": number, "url": url}


def _servicenow_get_incident(instance, username, password, sys_id):
    """(v14) Read-only poll of one ServiceNow incident's current state.
    See _SERVICENOW_RESOLVED_STATES for which numeric state codes count
    as resolved."""
    if not (instance and username and password):
        raise NotConfigured("ServiceNow ticketing requires instance, username, and password")
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    conn = http.client.HTTPSConnection(f"{instance}.service-now.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        path = f"/api/now/table/incident/{sys_id}?sysparm_fields=state,number"
        conn.request("GET", path, headers={"Authorization": f"Basic {auth}", "Accept": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise TicketingError(f"could not reach ServiceNow: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise TicketingError(f"ServiceNow API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise TicketingError("ServiceNow API returned an unparseable response")
    result = parsed.get("result") or {}
    state = str(result.get("state", ""))
    return {"status": state, "resolved": state in _SERVICENOW_RESOLVED_STATES}


def _linear_graphql(api_key, query, variables):
    """(v29) Linear's entire public API is a single GraphQL endpoint
    (`POST /graphql`) -- unlike every other provider here, there is no
    separate create/get URL, only a different query/mutation string
    against the same endpoint. Authenticates via an `Authorization`
    header carrying the raw API key (no 'Bearer '/'Basic ' prefix --
    this is Linear's own documented convention, not a mistake)."""
    if not api_key:
        raise NotConfigured("Linear ticketing requires an API key")
    payload = json.dumps({"query": query, "variables": variables}).encode("utf-8")
    conn = http.client.HTTPSConnection("api.linear.app", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/graphql", body=payload, headers={
            "Authorization": api_key, "Content-Type": "application/json",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise TicketingError(f"could not reach Linear: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise TicketingError(f"Linear API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise TicketingError("Linear API returned an unparseable response")
    if parsed.get("errors"):
        raise TicketingError(f"Linear API returned errors: {parsed['errors']}")
    return parsed.get("data") or {}


def _linear_create_issue(api_key, team_id, title, body):
    if not team_id:
        raise NotConfigured("Linear ticketing requires a team_id")
    mutation = """
        mutation($teamId: String!, $title: String!, $description: String!) {
          issueCreate(input: {teamId: $teamId, title: $title, description: $description}) {
            success
            issue { identifier url }
          }
        }
    """
    data = _linear_graphql(api_key, mutation, {"teamId": team_id, "title": title, "description": body})
    result = (data.get("issueCreate") or {})
    if not result.get("success"):
        raise TicketingError("Linear reported issueCreate did not succeed")
    issue = result.get("issue") or {}
    return {"id": issue.get("identifier", ""), "url": issue.get("url", "")}


def _linear_get_issue(api_key, issue_identifier):
    """(v29) Linear's own workflow states are per-team customizable,
    like Jira's -- but every state has a `type` bucketed into exactly
    one of "triage"/"backlog"/"unstarted"/"started"/"completed"/
    "canceled" by Linear itself, so "completed" is read as resolved the
    same way Jira's statusCategory.key == "done" is."""
    query = """
        query($id: String!) {
          issue(id: $id) { state { name type } }
        }
    """
    data = _linear_graphql(api_key, query, {"id": issue_identifier})
    state = ((data.get("issue") or {}).get("state") or {})
    return {"status": state.get("name", ""), "resolved": state.get("type") == "completed"}


def get_ticket_status(user_id, finding):
    """(v11) Polls the actual provider for a finding's linked ticket's
    CURRENT status -- addresses v8's documented "one-way sync"
    limitation by making it possible to pull the latest status on
    demand (still not push-based/webhook-driven; see
    SECURITY_MODEL.md). Raises NotConfigured if the finding has no
    linked ticket, or if the account's ticket tracker configuration no
    longer matches the ticket's original provider (e.g. the user
    switched from GitHub to Jira after this ticket was created --
    there's no way to poll a provider this account isn't configured
    for anymore)."""
    provider = finding.get("ticket_provider")
    ticket_id = finding.get("ticket_id")
    if not provider or not ticket_id:
        raise NotConfigured("this finding has no linked ticket")
    config = _load_full_config(user_id)
    if config.get("provider") != provider:
        raise NotConfigured(
            f"this ticket was created via {provider!r} but the account's ticket tracker "
            f"is now configured for {config.get('provider') or '(nothing)'!r}"
        )
    if provider == "github":
        return _github_get_issue(config.get("github_repo", ""), config.get("github_token", ""), ticket_id)
    if provider == "jira":
        return _jira_get_issue(
            config.get("jira_base_url", ""), config.get("jira_email", ""),
            config.get("jira_api_token", ""), ticket_id,
        )
    if provider == "servicenow":
        return _servicenow_get_incident(
            config.get("servicenow_instance", ""), config.get("servicenow_username", ""),
            config.get("servicenow_password", ""), ticket_id,
        )
    if provider == "linear":
        return _linear_get_issue(config.get("linear_api_key", ""), ticket_id)
    raise TicketingError(f"unknown provider {provider!r}")


def create_ticket_for_finding(user_id, finding, assessment):
    """Synchronous. Raises NotConfigured if no provider is set up, or
    TicketingError for any failure talking to the provider's API.
    Returns {"provider", "id", "url"} on success -- the caller (the
    route) is responsible for persisting this onto the finding via
    findings.attach_ticket(), the ONLY function permitted to write
    those three fields (same "one owner per field group" discipline as
    review_finding()/set_cvss_score())."""
    config = _load_full_config(user_id)
    provider = config.get("provider", "")
    if not provider:
        raise NotConfigured("no ticket tracker is configured for this account")

    title, body = build_ticket_content(finding, assessment)
    if provider == "github":
        result = _github_create_issue(config.get("github_repo", ""), config.get("github_token", ""), title, body)
    elif provider == "jira":
        result = _jira_create_issue(
            config.get("jira_base_url", ""), config.get("jira_project_key", ""),
            config.get("jira_email", ""), config.get("jira_api_token", ""), title, body,
        )
    elif provider == "servicenow":
        result = _servicenow_create_incident(
            config.get("servicenow_instance", ""), config.get("servicenow_username", ""),
            config.get("servicenow_password", ""), title, body,
        )
    elif provider == "linear":
        result = _linear_create_issue(
            config.get("linear_api_key", ""), config.get("linear_team_id", ""), title, body,
        )
    else:
        raise TicketingError(f"unknown provider {provider!r}")

    return {"provider": provider, "id": result["id"], "url": result["url"], "created_at": time.time()}
