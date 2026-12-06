# -*- coding: utf-8 -*-
"""tests/test_azure_scan.py — v24's live read-only Azure account
scanning (orchestra_security/azure_scan.py): settings, the OAuth2
client-credentials token exchange, Storage Account checks, NSG rule
checks. Same convention as test_aws_scan.py/test_gcp_scan.py: every
outbound call is monkeypatched via a FakeConn, never a real network
call."""

import json

import pytest

from orchestra_security import azure_scan, storage

_TOKEN_RESPONSE = (200, {"access_token": "fake-azure-token", "expires_in": 3600})

_STORAGE_ACCOUNTS_RESPONSE = (200, {"value": [
    {"name": "publicstorage", "properties": {"allowBlobPublicAccess": True, "minimumTlsVersion": "TLS1_0"}},
    {"name": "privatestorage", "properties": {"allowBlobPublicAccess": False, "minimumTlsVersion": "TLS1_2"}},
]})

_NSG_RESPONSE = (200, {"value": [
    {"name": "allow-ssh-nsg", "properties": {"securityRules": [
        {"name": "AllowSSH", "properties": {"direction": "Inbound", "access": "Allow",
                                             "sourceAddressPrefix": "*", "destinationPortRange": "22"}},
        {"name": "AllowHTTPS", "properties": {"direction": "Inbound", "access": "Allow",
                                               "sourceAddressPrefix": "Internet", "destinationPortRange": "443"}},
        {"name": "DenyRDP", "properties": {"direction": "Inbound", "access": "Deny",
                                            "sourceAddressPrefix": "*", "destinationPortRange": "3389"}},
    ]}},
    {"name": "internal-only-nsg", "properties": {"securityRules": [
        {"name": "AllowInternal", "properties": {"direction": "Inbound", "access": "Allow",
                                                  "sourceAddressPrefix": "10.0.0.0/8", "destinationPortRange": "443"}},
    ]}},
]})


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_router(responses_by_host):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            status, body = responses_by_host[self._host]
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


def _configure(user_id):
    azure_scan.set_settings(
        user_id, tenant_id="tenant-1", client_id="client-1",
        client_secret="shh", subscription_id="sub-1",
    )


# ── settings ──────────────────────────────────────────────────────────

def test_default_settings():
    s = azure_scan.get_settings("az-user1")
    assert s == {"tenant_id": "", "client_id": "", "subscription_id": "", "secret_configured": False}


def test_set_settings_stores_non_secret_fields_visibly():
    _configure("az-user2")
    s = azure_scan.get_settings("az-user2")
    assert s["tenant_id"] == "tenant-1"
    assert s["client_id"] == "client-1"
    assert s["subscription_id"] == "sub-1"
    assert s["secret_configured"] is True


def test_settings_never_echo_secret_back():
    _configure("az-user3")
    s = azure_scan.get_settings("az-user3")
    assert "shh" not in json.dumps(s)
    assert "client_secret" not in s


def test_scan_requires_all_credentials():
    azure_scan.set_settings("az-user4", tenant_id="t", client_id="c")  # missing secret + subscription
    with pytest.raises(azure_scan.AzureScanError, match="missing Azure settings"):
        azure_scan.list_storage_accounts("az-user4")


def test_scan_requires_credentials_at_all():
    with pytest.raises(azure_scan.AzureScanError):
        azure_scan.list_storage_accounts("az-user5")


# ── token exchange ─────────────────────────────────────────────────────

def test_get_access_token_success(monkeypatch):
    FakeConn = _fake_conn_router({"login.microsoftonline.com": _TOKEN_RESPONSE})
    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", FakeConn)
    token = azure_scan._get_access_token("tenant-1", "client-1", "shh")
    assert token == "fake-azure-token"


def test_get_access_token_raises_on_error(monkeypatch):
    FakeConn = _fake_conn_router({"login.microsoftonline.com": (401, {"error": "invalid_client"})})
    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(azure_scan.AzureScanError):
        azure_scan._get_access_token("tenant-1", "client-1", "wrong")


# ── Storage Accounts ───────────────────────────────────────────────────

def test_list_storage_accounts(monkeypatch):
    _configure("az-user6")
    FakeConn = _fake_conn_router({
        "login.microsoftonline.com": _TOKEN_RESPONSE,
        "management.azure.com": _STORAGE_ACCOUNTS_RESPONSE,
    })
    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", FakeConn)
    accounts = azure_scan.list_storage_accounts("az-user6")
    assert len(accounts) == 2
    public = next(a for a in accounts if a["name"] == "publicstorage")
    assert public["allow_blob_public_access"] is True
    assert public["minimum_tls_version"] == "TLS1_0"


# ── NSG rules ──────────────────────────────────────────────────────────

def test_list_nsg_rules_filters_deny_and_internal(monkeypatch):
    _configure("az-user7")
    FakeConn = _fake_conn_router({
        "login.microsoftonline.com": _TOKEN_RESPONSE,
        "management.azure.com": _NSG_RESPONSE,
    })
    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", FakeConn)
    nsgs = azure_scan.list_nsg_rules("az-user7")
    open_nsg = next(n for n in nsgs if n["name"] == "allow-ssh-nsg")
    assert len(open_nsg["open_rules"]) == 2  # AllowSSH + AllowHTTPS; DenyRDP excluded (access=Deny)
    internal_nsg = next(n for n in nsgs if n["name"] == "internal-only-nsg")
    assert internal_nsg["open_rules"] == []  # source is 10.0.0.0/8, not internet-wide


def test_rule_is_sensitive():
    assert azure_scan._rule_is_sensitive("22") is True
    assert azure_scan._rule_is_sensitive("443") is False
    assert azure_scan._rule_is_sensitive("*") is True
    assert azure_scan._rule_is_sensitive("20-25") is True


# ── (v30) NSG EGRESS (Outbound) rules ────────────────────────────────

_NSG_WITH_EGRESS_RESPONSE = (200, {"value": [
    {"name": "default-egress-nsg", "properties": {"securityRules": [
        {"name": "AllowAllOutbound", "properties": {"direction": "Outbound", "access": "Allow",
                                                      "destinationAddressPrefix": "*", "destinationPortRange": "*"}},
        {"name": "DenySomethingElse", "properties": {"direction": "Outbound", "access": "Deny",
                                                       "destinationAddressPrefix": "*", "destinationPortRange": "22"}},
    ]}},
    {"name": "internal-egress-nsg", "properties": {"securityRules": [
        {"name": "AllowInternalOnly", "properties": {"direction": "Outbound", "access": "Allow",
                                                        "destinationAddressPrefix": "10.0.0.0/8",
                                                        "destinationPortRange": "443"}},
    ]}},
]})


def test_list_nsg_rules_includes_egress_open_to_internet(monkeypatch):
    _configure("az-user9")
    FakeConn = _fake_conn_router({
        "login.microsoftonline.com": _TOKEN_RESPONSE,
        "management.azure.com": _NSG_WITH_EGRESS_RESPONSE,
    })
    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", FakeConn)
    nsgs = azure_scan.list_nsg_rules("az-user9")
    default_nsg = next(n for n in nsgs if n["name"] == "default-egress-nsg")
    assert len(default_nsg["open_egress_rules"]) == 1  # only Allow -- Deny is excluded
    internal_nsg = next(n for n in nsgs if n["name"] == "internal-egress-nsg")
    assert internal_nsg["open_egress_rules"] == []  # destination is 10.0.0.0/8, not internet-wide


def test_scan_findings_flags_egress_as_medium(monkeypatch):
    _configure("az-user10")

    class PathRouter:
        def __init__(self, host, *a, **k):
            self._host = host
            self._path = None

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            if self._host == "login.microsoftonline.com":
                return _FakeResp(*_TOKEN_RESPONSE)
            if "storageAccounts" in (self._path or ""):
                return _FakeResp(200, {"value": []})
            if "networkSecurityGroups" in (self._path or ""):
                return _FakeResp(*_NSG_WITH_EGRESS_RESPONSE)
            raise AssertionError(f"unexpected path {self._path}")

        def close(self):
            pass

    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", PathRouter)
    raw = azure_scan.scan_findings("az-user10")
    egress_findings = [r for r in raw if r["category"] == "azure_nsg_open_egress_to_internet"]
    assert len(egress_findings) == 1
    assert egress_findings[0]["severity_hint"] == "MEDIUM"
    assert egress_findings[0]["affected_asset"] == "default-egress-nsg"


# ── scan_findings() ────────────────────────────────────────────────────

def test_scan_findings_combines_storage_and_nsg_findings(monkeypatch):
    _configure("az-user8")
    # storage and NSG both live at management.azure.com, distinguished only by path -- use a
    # path-aware router instead of the simple host-only one used by the earlier tests above
    class PathRouter:
        def __init__(self, host, *a, **k):
            self._host = host
            self._path = None

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            if self._host == "login.microsoftonline.com":
                return _FakeResp(*_TOKEN_RESPONSE)
            if "storageAccounts" in self._path:
                return _FakeResp(*_STORAGE_ACCOUNTS_RESPONSE)
            if "networkSecurityGroups" in self._path:
                return _FakeResp(*_NSG_RESPONSE)
            raise AssertionError(f"unexpected path {self._path}")

        def close(self):
            pass

    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", PathRouter)
    raw = azure_scan.scan_findings("az-user8")
    categories = {r["category"] for r in raw}
    assert categories == {"azure_storage_public_access_allowed", "azure_storage_weak_tls",
                           "azure_nsg_open_to_internet"}
    sg_findings = [r for r in raw if r["category"] == "azure_nsg_open_to_internet"]
    assert len(sg_findings) == 1  # only AllowSSH (port 22) is sensitive; AllowHTTPS (443) is
    # normal for a public web server and is not flagged, same curated-sensitive-ports reasoning
    # as aws_scan.py/gcp_scan.py


# ── route-level tests ──────────────────────────────────────────────────

def test_settings_routes(client):
    from tests.conftest import login
    login(client, "az-route-user1")
    r = client.get("/security/api/settings/azure-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["tenant_id"] == ""

    r = client.post("/security/api/settings/azure-scan",
                     json={"tenant_id": "t1", "client_id": "c1", "client_secret": "s1", "subscription_id": "sub1"})
    assert r.status_code == 200
    settings = r.get_json()["settings"]
    assert settings["tenant_id"] == "t1"
    assert settings["secret_configured"] is True


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "az-route-user2")
    client.post("/security/api/settings/azure-scan",
                json={"tenant_id": "t1", "client_id": "c1", "client_secret": "s1", "subscription_id": "sub1"})

    r = client.post("/security/api/assessments", json={"name": "Azure Scan Route Test"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("az-route-user2", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    class PathRouter:
        def __init__(self, host, *a, **k):
            self._host = host
            self._path = None

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            if self._host == "login.microsoftonline.com":
                return _FakeResp(*_TOKEN_RESPONSE)
            if "storageAccounts" in self._path:
                return _FakeResp(*_STORAGE_ACCOUNTS_RESPONSE)
            if "networkSecurityGroups" in self._path:
                return _FakeResp(*_NSG_RESPONSE)
            raise AssertionError(f"unexpected path {self._path}")

        def close(self):
            pass

    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", PathRouter)

    r = client.post(f"/security/api/assessments/{aid}/azure-scan/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 3  # public access + weak tls + 1 open nsg rule (AllowSSH)
    assert all(f["evidence_ids"] for f in findings)


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "az-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Azure Scan Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("az-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/azure-scan/run", json={})
    assert r.status_code == 400
