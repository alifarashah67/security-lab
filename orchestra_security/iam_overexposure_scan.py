# -*- coding: utf-8 -*-
"""
orchestra_security/iam_overexposure_scan.py — v27's live, read-only
IAM over-permission analysis across AWS, GCP, and Azure: finds
identity/access grants that are broader than least-privilege practice
recommends (wildcard actions/resources, public/anonymous bindings,
built-in "everything" roles assigned broadly) — a DIFFERENT axis of
risk than aws_scan.py/gcp_scan.py/azure_scan.py's existing resource-
misconfiguration checks (an S3 bucket being public vs. an IAM policy
that COULD make things public are two different findings).

**Reuses the SAME credentials already configured for
aws_scan.py/gcp_scan.py/azure_scan.py** — this module reads those
settings directly (`aws_scan._credentials()`, `gcp_scan._credentials()`,
`azure_scan._credentials()`); there is no separate credential step.
Additional IAM read permissions are required beyond what those three
modules already ask for — see DEPLOYMENT.md for exactly which ones per
provider.

**Same "operator-configured infrastructure, not an assessment scope
target" bypass of runner.py's pipeline** as every other live cloud
scanner in this codebase (aws_scan.py/gcp_scan.py/azure_scan.py/
k8s_scan.py/container_registry_scan.py/cloud_cost_monitor.py) — an
account-level scan, findings created directly by the route.

**AWS**: uses `aws_scan.py`'s existing GET+query-string SigV4 signer
(`_signed_get`) unmodified — IAM's API, unlike ECR/Cost Explorer, is a
classic AWS "Query" protocol API that supports GET with query-string
parameters, so this module needs NO separate signer (unlike
container_registry_scan.py/cloud_cost_monitor.py, which both needed
their own POST/JSON signer). Calls `ListPolicies` (scope=Local, i.e.
customer-managed policies only — AWS-managed policies are excluded,
see HONEST LIMITATIONS) then `GetPolicyVersion` for each policy's
default version, and flags any statement with `Effect=Allow` AND
(`Action` includes `"*"` OR `Resource` includes `"*"`) as
over-permissive. Response bodies are XML, parsed the same
`xml_safety.safe_fromstring()` way `aws_scan.py`'s own S3/EC2 XML
responses already are.

**GCP**: needs a DIFFERENT OAuth2 scope
(`https://www.googleapis.com/auth/cloud-platform.read-only`) than
gcp_scan.py's own storage/compute-scoped token — same reasoning and
same "own local JWT-build + token-exchange, not calling gcp_scan.py's
internal function" pattern container_registry_scan.py already
established. Calls Cloud Resource Manager's
`projects.getIamPolicy` and flags any binding whose `members` includes
`allUsers` or `allAuthenticatedUsers` (a PUBLIC binding — the most
severe possible IAM finding, CRITICAL) or whose `role` is
`roles/owner` (project-wide full control) assigned to more than one
member.

**Azure**: reuses `azure_scan.py`'s existing token exchange
(`_get_access_token`) and signed-GET helper (`_signed_get`) directly —
Azure's ARM control-plane API needs no separate protocol handling the
way AWS/GCP's IAM-adjacent APIs did, so no new signer of any kind is
needed here. Calls `Microsoft.Authorization/roleAssignments` (list at
subscription scope) plus `roleDefinitions` (to resolve each
assignment's role name) and flags any assignment of the built-in
`Owner` or `Contributor` roles, or any custom role definition whose
`Actions` includes `"*"`.

**Read-only, by construction**: every request across all three
providers is a `GET` (AWS/Azure) or a read-only `getIamPolicy` POST
call (GCP — `getIamPolicy` is a READ operation despite being POST-
shaped; it never modifies a policy, only `setIamPolicy`, which this
module never calls, does that).

HONEST LIMITATIONS (read before treating a clean result as "IAM is
fine"):
- **AWS**: only customer-managed policies are checked (`Scope=Local`)
  — AWS-managed policies (e.g. the built-in `AdministratorAccess`)
  attached to a user/role are NOT independently re-flagged here (AWS
  itself already documents which of its managed policies are broad).
  Does not check inline policies (embedded directly on a user/role/
  group, not a standalone policy object) or resource-based policies
  (bucket policies, etc. — those are `aws_scan.py`'s domain). Does not
  resolve WHICH users/roles/groups a flagged policy is actually
  attached to — a flagged policy that exists but is attached to
  nothing is still flagged (the policy document itself is what's
  evaluated, not its blast radius).
- **GCP**: only checks the PROJECT-level IAM policy — does not walk
  organization or folder-level bindings that could ALSO grant access
  to this project (GCP's IAM is hierarchical; a binding at the org
  level is invisible to this check). Does not evaluate custom IAM
  roles' own permission lists for wildcards, only built-in `roles/
  owner` and public bindings.
- **Azure**: only checks role assignments at the SUBSCRIPTION scope
  configured in settings — does not walk management-group-level
  assignments that could also apply. Does not evaluate whether a
  flagged assignment's principal is actually still valid/in-use (a
  stale assignment to a deleted user is still flagged).
- **None of these three checks constitute a full least-privilege audit**
  — they catch specific, well-known over-broad patterns (wildcards,
  public bindings, built-in "everything" roles), not every possible
  privilege-escalation path.
"""

import base64
import http.client
import json
import time as time_mod
import urllib.parse

from . import aws_scan, azure_scan, gcp_scan, storage, xml_safety

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

_REQUEST_TIMEOUT_S = 30
_MAX_POLICIES_PER_RUN = 30
_MAX_ROLE_ASSIGNMENTS_PER_RUN = 100

_IAM_NS = "{https://iam.amazonaws.com/doc/2010-05-08/}"

_GCP_RESOURCE_MANAGER_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"


class IamOverexposureScanError(Exception):
    pass


# ── AWS ──────────────────────────────────────────────────────────────

def _aws_list_customer_managed_policies(access_key_id, secret_access_key, region):
    raw = aws_scan._signed_get(
        service="iam", region=region, host="iam.amazonaws.com", canonical_uri="/",
        query_params={"Action": "ListPolicies", "Version": "2010-05-08", "Scope": "Local",
                       "MaxItems": str(_MAX_POLICIES_PER_RUN)},
        access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    root = xml_safety.safe_fromstring(raw)
    policies = []
    for member in root.findall(f".//{_IAM_NS}Policies/{_IAM_NS}member"):
        policies.append({
            "policy_name": member.findtext(f"{_IAM_NS}PolicyName", ""),
            "arn": member.findtext(f"{_IAM_NS}Arn", ""),
            "default_version_id": member.findtext(f"{_IAM_NS}DefaultVersionId", ""),
        })
    return policies


def _aws_get_policy_document(arn, version_id, access_key_id, secret_access_key, region):
    raw = aws_scan._signed_get(
        service="iam", region=region, host="iam.amazonaws.com", canonical_uri="/",
        query_params={"Action": "GetPolicyVersion", "Version": "2010-05-08",
                       "PolicyArn": arn, "VersionId": version_id},
        access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    root = xml_safety.safe_fromstring(raw)
    doc_encoded = root.findtext(f".//{_IAM_NS}Document", "")
    if not doc_encoded:
        return None
    try:
        return json.loads(urllib.parse.unquote(doc_encoded))
    except json.JSONDecodeError:
        return None


def _aws_findings(user_id):
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)
    raw = []
    for policy in _aws_list_customer_managed_policies(access_key_id, secret_access_key, region):
        if not policy["default_version_id"]:
            continue
        doc = _aws_get_policy_document(policy["arn"], policy["default_version_id"],
                                        access_key_id, secret_access_key, region)
        if not doc:
            continue
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            wildcard_action = "*" in actions
            wildcard_resource = "*" in resources
            if wildcard_action or wildcard_resource:
                raw.append({
                    "title": f"Over-permissive AWS IAM policy: {policy['policy_name']}"
                             + (" (Action=*)" if wildcard_action else "")
                             + (" (Resource=*)" if wildcard_resource else ""),
                    "category": "aws_iam_overpermissive_policy",
                    "severity_hint": "CRITICAL" if (wildcard_action and wildcard_resource) else "HIGH",
                    "affected_asset": policy["arn"],
                    "endpoint": policy["policy_name"],
                    "deterministic_reasoning": (
                        f"Customer-managed IAM policy {policy['arn']} (version "
                        f"{policy['default_version_id']}) has an Allow statement with "
                        f"Action={actions if not wildcard_action else '*'!r}, "
                        f"Resource={resources if not wildcard_resource else '*'!r}."
                    ),
                    "remediation_recommendation": "Scope this policy's Action/Resource elements to the "
                                                  "specific API calls and ARNs actually needed, rather than "
                                                  "using a wildcard.",
                })
    return raw


# ── GCP ──────────────────────────────────────────────────────────────

def _gcp_get_access_token(sa):
    """Own local JWT-build + token exchange, scoped for Resource
    Manager reads -- same reasoning/pattern as
    container_registry_scan.py's own duplicate (see module docstring)."""
    if not HAVE_CRYPTOGRAPHY:
        raise IamOverexposureScanError(
            "GCP IAM scanning requires the optional 'cryptography' package for RS256 JWT signing "
            "(same requirement gcp_scan.py already has, see DEPLOYMENT.md)"
        )

    def _b64url(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    now = int(time_mod.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"], "scope": _GCP_RESOURCE_MANAGER_SCOPE, "aud": sa["token_uri"],
        "iat": now, "exp": now + 3600,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")) + b"." +
        _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    )
    try:
        private_key = serialization.load_pem_private_key(sa["private_key"].encode("utf-8"), password=None)
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError) as e:
        raise IamOverexposureScanError(f"could not sign JWT with the configured service account private key: {e}")
    assertion = (signing_input + b"." + _b64url(signature)).decode("ascii")

    body = ("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion).encode("ascii")
    conn = http.client.HTTPSConnection("oauth2.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/token", body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise IamOverexposureScanError(f"could not reach oauth2.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise IamOverexposureScanError(f"GCP token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise IamOverexposureScanError(f"unexpected non-JSON response from GCP token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise IamOverexposureScanError(f"GCP token exchange response had no access_token: {parsed}")
    return token


def _gcp_findings(user_id):
    sa, project_id = gcp_scan._credentials(user_id)
    token = _gcp_get_access_token(sa)
    conn = http.client.HTTPSConnection("cloudresourcemanager.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", f"/v1/projects/{project_id}:getIamPolicy",
                      body=b"{}", headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise IamOverexposureScanError(f"could not reach cloudresourcemanager.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise IamOverexposureScanError(f"GCP getIamPolicy returned HTTP {resp.status}: {raw[:800]!r}")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise IamOverexposureScanError(f"unexpected non-JSON response from GCP getIamPolicy: {e}")

    raw_findings = []
    for binding in doc.get("bindings", []):
        role = binding.get("role", "")
        members = binding.get("members", []) or []
        public_members = [m for m in members if m in ("allUsers", "allAuthenticatedUsers")]
        if public_members:
            raw_findings.append({
                "title": f"Public GCP IAM binding: role {role} granted to {', '.join(public_members)}",
                "category": "gcp_iam_public_binding",
                "severity_hint": "CRITICAL",
                "affected_asset": project_id,
                "endpoint": role,
                "deterministic_reasoning": f"Project {project_id}'s IAM policy grants role {role!r} to "
                                          f"{', '.join(public_members)} -- this makes the granted role's "
                                          f"permissions available to ANYONE, not just members of this "
                                          f"organization.",
                "remediation_recommendation": f"Remove {', '.join(public_members)} from this binding's members "
                                              f"and grant the role to specific, named identities instead.",
            })
        elif role == "roles/owner" and len(members) > 1:
            raw_findings.append({
                "title": f"GCP project Owner role assigned to {len(members)} members",
                "category": "gcp_iam_broad_owner_role",
                "severity_hint": "HIGH",
                "affected_asset": project_id,
                "endpoint": role,
                "deterministic_reasoning": f"Project {project_id}'s IAM policy grants roles/owner (full "
                                          f"project control) to {len(members)} members: {members}.",
                "remediation_recommendation": "Review whether every one of these members genuinely needs "
                                              "full project ownership, or whether a narrower built-in/custom "
                                              "role would suffice.",
            })
    return raw_findings


# ── Azure ────────────────────────────────────────────────────────────

_AZURE_BROAD_ROLES = {"Owner", "Contributor"}


def _azure_findings(user_id):
    tenant_id, client_id, client_secret, subscription_id = azure_scan._credentials(user_id)
    token = azure_scan._get_access_token(tenant_id, client_id, client_secret)

    assignments_doc = azure_scan._signed_get(
        f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleAssignments"
        f"?api-version=2022-04-01", token,
    )
    definitions_doc = azure_scan._signed_get(
        f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions"
        f"?api-version=2022-04-01", token,
    )
    role_names_by_id = {}
    custom_wildcard_roles = set()
    for item in definitions_doc.get("value", [])[:_MAX_ROLE_ASSIGNMENTS_PER_RUN]:
        role_id = item.get("name", "")
        props = item.get("properties", {}) or {}
        role_names_by_id[role_id] = props.get("roleName", role_id)
        if props.get("type") == "CustomRole":
            for perm in props.get("permissions", []) or []:
                if "*" in (perm.get("actions") or []):
                    custom_wildcard_roles.add(role_id)

    raw = []
    for item in assignments_doc.get("value", [])[:_MAX_ROLE_ASSIGNMENTS_PER_RUN]:
        props = item.get("properties", {}) or {}
        role_def_id = props.get("roleDefinitionId", "")
        role_id = role_def_id.rsplit("/", 1)[-1] if role_def_id else ""
        role_name = role_names_by_id.get(role_id, role_id)
        principal_id = props.get("principalId", "unknown-principal")
        if role_name in _AZURE_BROAD_ROLES:
            raw.append({
                "title": f"Azure {role_name} role assigned to principal {principal_id}",
                "category": "azure_iam_broad_role_assignment",
                "severity_hint": "HIGH" if role_name == "Owner" else "MEDIUM",
                "affected_asset": subscription_id,
                "endpoint": role_name,
                "deterministic_reasoning": f"Subscription {subscription_id} has a role assignment granting "
                                          f"the built-in {role_name!r} role to principal {principal_id}.",
                "remediation_recommendation": f"Confirm principal {principal_id} genuinely needs {role_name} "
                                              f"at subscription scope, or narrow to a resource-group scope/"
                                              f"less-privileged role.",
            })
        elif role_id in custom_wildcard_roles:
            raw.append({
                "title": f"Azure custom role with wildcard actions assigned to principal {principal_id}",
                "category": "azure_iam_wildcard_custom_role",
                "severity_hint": "CRITICAL",
                "affected_asset": subscription_id,
                "endpoint": role_name,
                "deterministic_reasoning": f"Subscription {subscription_id} has a role assignment granting "
                                          f"custom role {role_name!r} (id {role_id}), whose permissions "
                                          f"include a wildcard (\"*\") action, to principal {principal_id}.",
                "remediation_recommendation": f"Scope custom role {role_name!r}'s Actions to the specific "
                                              f"operations actually needed, rather than a wildcard.",
            })
    return raw


# ── dispatch ─────────────────────────────────────────────────────────

def scan_findings(user_id, provider):
    """provider must be 'aws', 'gcp', or 'azure'."""
    if provider == "aws":
        return _aws_findings(user_id)
    if provider == "gcp":
        return _gcp_findings(user_id)
    if provider == "azure":
        return _azure_findings(user_id)
    raise IamOverexposureScanError(f"unknown provider {provider!r} -- only 'aws', 'gcp', or 'azure' are supported")
