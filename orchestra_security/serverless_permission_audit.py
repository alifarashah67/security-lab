# -*- coding: utf-8 -*-
"""
orchestra_security/serverless_permission_audit.py — v38's live serverless
OVER-PERMISSION audit for AWS Lambda and GCP Cloud Functions: what could an
attacker do with a function's identity if they got code execution in it
(a vulnerable dependency, an injection bug) — and who may invoke it.

**Relationship to iam_overexposure_scan.py (v27)**: that module looks at IAM
users/roles in general. This one starts from the functions and follows each
one to the identity it actually runs as, because a function is the most
exposed place a role is used (it parses untrusted input).

AWS (reuses aws_scan.py's credentials; Lambda REST + IAM Query GETs):
- `serverless_admin_role` (CRITICAL) — the execution role has
  AdministratorAccess, or a policy allowing `"Action": "*"`.
- `serverless_privilege_escalation` (HIGH) — the role can grant itself more
  (iam:PassRole / iam:Put*Policy / iam:Attach*Policy / iam:CreatePolicyVersion
  / iam:CreateAccessKey / iam:UpdateAssumeRolePolicy / lambda:UpdateFunctionCode
  on `*`), or has IAMFullAccess / PowerUserAccess.
- `serverless_wildcard_permissions` (HIGH) — `"service:*"` on `"Resource": "*"`
  (e.g. `s3:*` on every bucket in the account).
- `serverless_public_invoke` (MEDIUM) — a function URL with AuthType NONE, or
  a resource policy letting Principal `*` invoke it without a condition.
  Often intentional for a public HTTP endpoint — the finding says so.
GCP (reuses gcp_scan.py's service account via cloud_native_findings' read-only
token; Cloud Functions v2 + Resource Manager getIamPolicy):
- `serverless_default_service_account` (HIGH, CRITICAL if that account holds
  roles/owner) — the function runs as the default compute / App Engine
  service account, which usually holds roles/editor on the whole project.
- `serverless_admin_role` — the function's (non-default) service account
  holds roles/owner or roles/editor on the project.
- `serverless_public_invoke` (MEDIUM) — allUsers / allAuthenticatedUsers may
  invoke it.

One finding per (function, issue). Execution roles shared by several functions
are analysed once and the finding lists every function using them.

**What this does NOT do** (honesty, not a roadmap): does not evaluate
permission boundaries, SCPs, resource-based policies on the TARGET resources,
or conditions inside the role's policies (a statement with a Condition is still
counted); Lambda covers the configured region, at most MAX_FUNCTIONS functions;
GCP covers Cloud Functions (not Cloud Run services deployed directly) in one
project.
"""

import json
import urllib.parse

from . import aws_scan, cloud_logging_audit as cla, cloud_native_findings, gcp_scan, xml_safety

MAX_FUNCTIONS = 100
PROVIDERS = ("aws", "gcp")
_IAM = "{https://iam.amazonaws.com/doc/2010-05-08/}"
_ESCALATION = {"iam:passrole", "iam:putrolepolicy", "iam:attachrolepolicy", "iam:putuserpolicy", "iam:attachuserpolicy",
               "iam:createpolicyversion", "iam:createaccesskey", "iam:updateassumerolepolicy", "iam:*",
               "lambda:updatefunctioncode", "lambda:*", "sts:assumerole"}
_ADMIN_MANAGED = {"arn:aws:iam::aws:policy/AdministratorAccess"}
_ESCALATION_MANAGED = {"arn:aws:iam::aws:policy/IAMFullAccess", "arn:aws:iam::aws:policy/PowerUserAccess"}


class ServerlessAuditError(Exception):
    pass


def _f(category, severity, asset, endpoint, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": endpoint, "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


def _as_list(v):
    return v if isinstance(v, list) else ([v] if v is not None else [])


def analyze_policy_document(doc):
    """Returns {"admin": [...], "escalation": [...], "wildcard": [...]} evidence strings."""
    out = {"admin": [], "escalation": [], "wildcard": []}
    for st in _as_list((doc or {}).get("Statement")):
        if st.get("Effect") != "Allow" or "NotAction" in st:
            continue
        actions = [a.lower() for a in _as_list(st.get("Action"))]
        resources = _as_list(st.get("Resource"))
        all_res = "*" in resources
        if "*" in actions:
            out["admin"].append('"Action": "*"' + (' on "*"' if all_res else f" on {resources[:2]}"))
            continue
        for a in actions:
            if a in _ESCALATION and (all_res or a.startswith("lambda:")):
                out["escalation"].append(f"{a} on {'*' if all_res else resources[:2]}")
            elif a.endswith(":*") and all_res:
                out["wildcard"].append(f'{a} on "*"')
    return out


# ── AWS ──────────────────────────────────────────────────────────────────

def _iam(params, akid, secret):
    raw = aws_scan._signed_get(service="iam", region="us-east-1", host="iam.amazonaws.com", canonical_uri="/",
                               query_params={**params, "Version": "2010-05-08"}, access_key_id=akid, secret_access_key=secret)
    return xml_safety.safe_fromstring(raw)


def _role_evidence(role_name, akid, secret):
    ev = {"admin": [], "escalation": [], "wildcard": []}
    attached = _iam({"Action": "ListAttachedRolePolicies", "RoleName": role_name}, akid, secret)
    for p in attached.iter(f"{_IAM}member"):
        arn = p.findtext(f"{_IAM}PolicyArn") or ""
        if arn in _ADMIN_MANAGED:
            ev["admin"].append(f"managed policy {arn.rsplit('/', 1)[-1]}")
        elif arn in _ESCALATION_MANAGED:
            ev["escalation"].append(f"managed policy {arn.rsplit('/', 1)[-1]}")
        elif ":aws:policy/" not in arn and arn:
            pol = _iam({"Action": "GetPolicy", "PolicyArn": arn}, akid, secret)
            ver = pol.findtext(f".//{_IAM}DefaultVersionId")
            pv = _iam({"Action": "GetPolicyVersion", "PolicyArn": arn, "VersionId": ver}, akid, secret)
            doc = json.loads(urllib.parse.unquote(pv.findtext(f".//{_IAM}Document") or "{}"))
            for k, v in analyze_policy_document(doc).items():
                ev[k] += [f"{arn.rsplit('/', 1)[-1]}: {x}" for x in v]
    inline = _iam({"Action": "ListRolePolicies", "RoleName": role_name}, akid, secret)
    for name_el in inline.iter(f"{_IAM}member"):
        name = name_el.text or ""
        rp = _iam({"Action": "GetRolePolicy", "RoleName": role_name, "PolicyName": name}, akid, secret)
        doc = json.loads(urllib.parse.unquote(rp.findtext(f".//{_IAM}PolicyDocument") or "{}"))
        for k, v in analyze_policy_document(doc).items():
            ev[k] += [f"inline {name}: {x}" for x in v]
    return ev


def _lambda_get(path, akid, secret, region):
    try:
        return json.loads(aws_scan._signed_get(service="lambda", region=region, host=f"lambda.{region}.amazonaws.com",
                                               canonical_uri=path, query_params={}, access_key_id=akid,
                                               secret_access_key=secret) or b"{}")
    except aws_scan.AWSScanError as e:
        if "HTTP 404" in str(e):
            return None
        raise


def _aws(user_id):
    akid, secret, region = aws_scan._credentials(user_id)
    fns = (_lambda_get("/2015-03-31/functions/", akid, secret, region) or {}).get("Functions", [])[:MAX_FUNCTIONS]
    by_role, out = {}, []
    for fn in fns:
        by_role.setdefault(fn.get("Role", ""), []).append(fn.get("FunctionName", "?"))
        name = fn.get("FunctionName", "?")
        url = _lambda_get(f"/2021-10-31/functions/{urllib.parse.quote(name, safe='')}/url", akid, secret, region)
        pol = _lambda_get(f"/2015-03-31/functions/{urllib.parse.quote(name, safe='')}/policy", akid, secret, region)
        public = []
        if url and url.get("AuthType") == "NONE":
            public.append(f"function URL {url.get('FunctionUrl', '')} with AuthType NONE")
        if pol and pol.get("Policy"):
            for st in _as_list(json.loads(pol["Policy"]).get("Statement")):
                princ = st.get("Principal")
                if st.get("Effect") == "Allow" and (princ == "*" or (isinstance(princ, dict) and princ.get("AWS") == "*")) \
                        and not st.get("Condition"):
                    public.append(f"resource policy statement {st.get('Sid', '')!r} lets anyone invoke it")
        if public:
            out.append(_f("serverless_public_invoke", "MEDIUM", f"lambda:{name}", fn.get("FunctionArn", name),
                          f"Lambda function {name} can be invoked by anyone",
                          "; ".join(public) + ". Fine for a deliberate public HTTP endpoint — then the function must "
                                              "treat all input as hostile and its role should be minimal.",
                          "If it is not meant to be public, set the function URL AuthType to AWS_IAM / remove the "
                          "public statement; if it is, keep its role least-privilege."))
    for role_arn, names in by_role.items():
        role_name = role_arn.rsplit("/", 1)[-1]
        if not role_name:
            continue
        ev = _role_evidence(role_name, akid, secret)
        fl = ", ".join(names[:10]) + (" …" if len(names) > 10 else "")
        for kind, cat, sev, title in (("admin", "serverless_admin_role", "CRITICAL", "has full administrator rights"),
                                      ("escalation", "serverless_privilege_escalation", "HIGH", "can escalate its own privileges"),
                                      ("wildcard", "serverless_wildcard_permissions", "HIGH", "has wildcard service permissions")):
            if ev[kind]:
                out.append(_f(cat, sev, f"iam-role:{role_name}", role_arn,
                              f"Execution role {role_name} of {len(names)} Lambda function(s) {title}",
                              f"Functions {fl} run as {role_name}, which allows: {'; '.join(ev[kind][:6])}. Code "
                              f"execution inside any of these functions (a vulnerable dependency, an injection) hands "
                              f"these rights to the attacker.",
                              "Give each function its own role with only the actions and resources it uses "
                              "(IAM Access Analyzer can generate one from CloudTrail activity)."))
    return out, {"provider": "aws", "region": region, "functions": len(fns), "roles": len(by_role)}


# ── GCP ──────────────────────────────────────────────────────────────────

def _is_default_sa(email, project):
    return email.endswith("-compute@developer.gserviceaccount.com") or email == f"{project}@appspot.gserviceaccount.com"


def _gcp(user_id):
    sa, project = gcp_scan._credentials(user_id)
    token = cloud_native_findings._scc_access_token(sa)
    fns = cla._gcp_call("GET", "cloudfunctions.googleapis.com",
                        f"/v2/projects/{project}/locations/-/functions?pageSize=500", token).get("functions", [])[:MAX_FUNCTIONS]
    pol = cla._gcp_call("POST", "cloudresourcemanager.googleapis.com", f"/v1/projects/{project}:getIamPolicy", token,
                        {"options": {"requestedPolicyVersion": 3}})
    roles_of = {}
    for b in pol.get("bindings", []):
        for m in b.get("members", []):
            roles_of.setdefault(m.split(":", 1)[-1], set()).add(b.get("role"))
    out = []
    for fn in fns:
        name = fn.get("name", "?").rsplit("/", 1)[-1]
        email = (fn.get("serviceConfig") or {}).get("serviceAccountEmail") or ""
        roles = roles_of.get(email, set())
        strong = sorted(roles & {"roles/owner", "roles/editor"})
        if email and _is_default_sa(email, project):
            out.append(_f("serverless_default_service_account", "CRITICAL" if "roles/owner" in roles else "HIGH",
                          f"cloudfunction:{name}", fn.get("name", name),
                          f"Cloud Function {name} runs as the default service account",
                          f"{name} runs as {email}, the project's default service account"
                          + (f", which holds {', '.join(strong)} on the project" if strong else "")
                          + ". Every function and VM using it shares its rights; code execution in this function "
                            "gives an attacker project-wide access.",
                          "Create a dedicated service account for the function with only the roles it needs."))
        elif strong:
            out.append(_f("serverless_admin_role", "CRITICAL" if "roles/owner" in strong else "HIGH",
                          f"cloudfunction:{name}", fn.get("name", name),
                          f"Cloud Function {name}'s service account holds {', '.join(strong)}",
                          f"{name} runs as {email}, which holds {', '.join(strong)} on project {project}.",
                          "Replace the basic role with the specific predefined roles the function needs."))
        try:
            iam = cla._gcp_call("GET", "cloudfunctions.googleapis.com", f"/v2/{fn['name']}:getIamPolicy", token)
        except cla.CloudLoggingAuditError:
            iam = {}
        public = sorted({m for b in iam.get("bindings", []) for m in b.get("members", [])
                         if m in ("allUsers", "allAuthenticatedUsers")})
        if public:
            out.append(_f("serverless_public_invoke", "MEDIUM", f"cloudfunction:{name}", fn.get("name", name),
                          f"Cloud Function {name} can be invoked by {', '.join(public)}",
                          f"The function's IAM policy grants invocation to {', '.join(public)}. Fine for a deliberate "
                          f"public endpoint — then its service account must be minimal.",
                          "Remove allUsers/allAuthenticatedUsers if it is not meant to be public."))
    return out, {"provider": "gcp", "project": project, "functions": len(fns)}


def scan_findings(user_id, provider):
    if provider == "aws":
        return _aws(user_id)
    if provider == "gcp":
        return _gcp(user_id)
    raise ServerlessAuditError(f"unknown provider {provider!r} -- only 'aws' or 'gcp'")
