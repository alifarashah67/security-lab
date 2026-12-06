# -*- coding: utf-8 -*-
"""
orchestra_security/cloud_cost_monitor.py — v26's live, read-only AWS
Cost Explorer monitoring: surfaces daily spend alongside security
findings and flags an unexpected spend SPIKE as an informational
finding (unexpected cost is a common downstream SIGNAL of a security
incident -- a leaked key mining crypto, a public S3 bucket serving as
a free CDN, an SSRF'd instance calling out at scale -- not a security
finding in itself, which is why this always lands as INFO severity,
never higher, regardless of how large the spike is).

**Reuses the SAME AWS credentials already configured for aws_scan.py**
(this module reads those settings directly via `aws_scan._credentials()`
— there is no separate Cost Explorer credential step). Recommend adding
`ce:GetCostAndUsage` to the same IAM key already scoped for
`aws_scan.py`'s `s3:ListAllMyBuckets`/`s3:GetBucketAcl`/
`ec2:DescribeSecurityGroups` — a narrow, single additional read-only
action.

**Hand-rolled SigV4 JSON POST, like ECR in container_registry_scan.py,
NOT reused from aws_scan.py**: Cost Explorer, like ECR, uses AWS's
JSON 1.1 protocol (POST, `X-Amz-Target` header, JSON body, payload
hash is the SHA-256 of the actual body) rather than aws_scan.py's
GET+query-string protocol. This module keeps its own local SigV4
signer for the same reason container_registry_scan.py does — so
aws_scan.py's own "every request is a GET" docstring claim stays true
and auditable in isolation, with zero cross-module coupling.

**Cost Explorer has exactly ONE API endpoint region, regardless of
which AWS region your resources live in**: `ce.us-east-1.amazonaws.com`
— this is not a bug or a hardcoded default that should track the
user's configured `aws_scan.py` region, it is how the AWS Cost
Explorer API actually works (a global billing view, one endpoint).

**Read-only, by construction**: the only action this module ever calls
is `GetCostAndUsage` (a read). No code path here creates, modifies, or
deletes any budget, alert, or billing configuration.

**What "anomaly" means here, precisely (a simple heuristic, not
anomaly-detection ML)**: this pulls the last `lookback_days` of daily,
unblended total cost, computes the mean of every day EXCEPT the most
recent one, and flags the most recent day as an anomaly if it exceeds
`(mean_of_prior_days * multiplier)` AND is at least
`min_absolute_increase_usd` higher in absolute terms (the multiplier
alone would falsely flag noisy jumps on accounts with near-zero spend,
e.g. $0.02 -> $0.09 is a 4.5x multiplier but a meaningless dollar
amount). Both the multiplier and the absolute floor are configurable
per user; sensible defaults are provided. This is intentionally a
simple, auditable threshold check — not a claim of statistical
rigor or of detecting every anomalous spend pattern.
"""

import datetime
import hashlib
import hmac
import http.client
import json

from . import aws_scan, storage

_SETTINGS_COLLECTION = "cloud_cost_monitor_settings"
_SETTINGS_KEY = "settings"
_REQUEST_TIMEOUT_S = 30
_CE_HOST = "ce.us-east-1.amazonaws.com"  # Cost Explorer's one and only API endpoint region

_DEFAULT_LOOKBACK_DAYS = 14
_DEFAULT_ANOMALY_MULTIPLIER = 2.0
_DEFAULT_MIN_ABSOLUTE_INCREASE_USD = 5.0


class CloudCostMonitorError(Exception):
    pass


# ── settings ─────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "lookback_days": s.get("lookback_days", _DEFAULT_LOOKBACK_DAYS),
        "anomaly_multiplier": s.get("anomaly_multiplier", _DEFAULT_ANOMALY_MULTIPLIER),
        "min_absolute_increase_usd": s.get("min_absolute_increase_usd", _DEFAULT_MIN_ABSOLUTE_INCREASE_USD),
    }


def set_settings(user_id, lookback_days=None, anomaly_multiplier=None, min_absolute_increase_usd=None):
    s = _load(user_id)
    if lookback_days is not None:
        lookback_days = int(lookback_days)
        if lookback_days < 3:
            raise CloudCostMonitorError("lookback_days must be at least 3 (need prior days to compare against)")
        s["lookback_days"] = lookback_days
    if anomaly_multiplier is not None:
        anomaly_multiplier = float(anomaly_multiplier)
        if anomaly_multiplier <= 1.0:
            raise CloudCostMonitorError("anomaly_multiplier must be greater than 1.0")
        s["anomaly_multiplier"] = anomaly_multiplier
    if min_absolute_increase_usd is not None:
        min_absolute_increase_usd = float(min_absolute_increase_usd)
        if min_absolute_increase_usd < 0:
            raise CloudCostMonitorError("min_absolute_increase_usd cannot be negative")
        s["min_absolute_increase_usd"] = min_absolute_increase_usd
    _save(user_id, s)
    return get_settings(user_id)


# ── SigV4 JSON POST (Cost Explorer's own protocol, see module docstring) ──

def _ce_signed_post(action, body_dict, *, access_key_id, secret_access_key):
    region = "us-east-1"  # Cost Explorer's fixed API region, independent of aws_scan.py's configured region
    body_bytes = json.dumps(body_dict).encode("utf-8")
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    now = datetime.datetime.utcnow()
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    target = f"AWSInsightsIndexService.{action}"

    canonical_uri = "/"
    canonical_querystring = ""
    canonical_headers = (
        f"content-type:application/x-amz-json-1.1\n"
        f"host:{_CE_HOST}\n"
        f"x-amz-date:{amz_date}\n"
        f"x-amz-target:{target}\n"
    )
    signed_headers = "content-type;host;x-amz-date;x-amz-target"
    canonical_request = "\n".join([
        "POST", canonical_uri, canonical_querystring, canonical_headers, signed_headers, payload_hash,
    ])

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/ce/aws4_request"
    string_to_sign = "\n".join([
        algorithm, amz_date, credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    def _hmac(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "ce")
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"{algorithm} Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    headers = {
        "Host": _CE_HOST, "X-Amz-Date": amz_date, "Authorization": authorization,
        "X-Amz-Target": target, "Content-Type": "application/x-amz-json-1.1",
    }

    conn = http.client.HTTPSConnection(_CE_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/", body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise CloudCostMonitorError(f"could not reach {_CE_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise CloudCostMonitorError(f"Cost Explorer {action} returned HTTP {resp.status}: {raw[:800]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise CloudCostMonitorError(f"unexpected non-JSON response from Cost Explorer {action}: {e}")


# ── GetCostAndUsage ──────────────────────────────────────────────────

def get_daily_cost(user_id, lookback_days=None):
    """Returns a list of {date, amount_usd} for the last `lookback_days`
    days (oldest first), unblended total cost across all services."""
    access_key_id, secret_access_key, _region = aws_scan._credentials(user_id)
    if lookback_days is None:
        lookback_days = get_settings(user_id)["lookback_days"]

    end = datetime.date.today()
    start = end - datetime.timedelta(days=lookback_days)
    body = {
        "TimePeriod": {"Start": start.isoformat(), "End": end.isoformat()},
        "Granularity": "DAILY",
        "Metrics": ["UnblendedCost"],
    }
    doc = _ce_signed_post("GetCostAndUsage", body, access_key_id=access_key_id, secret_access_key=secret_access_key)

    daily = []
    for period in doc.get("ResultsByTime", []):
        date_str = (period.get("TimePeriod") or {}).get("Start", "")
        amount_str = ((period.get("Total") or {}).get("UnblendedCost") or {}).get("Amount", "0")
        try:
            amount = float(amount_str)
        except (TypeError, ValueError):
            amount = 0.0
        daily.append({"date": date_str, "amount_usd": round(amount, 2)})
    return daily


def detect_anomaly(user_id, daily=None):
    """Returns a dict describing the anomaly check outcome. Never
    raises for "no anomaly found" -- only for a real API/credentials
    failure (propagated from get_daily_cost)."""
    settings = get_settings(user_id)
    if daily is None:
        daily = get_daily_cost(user_id, lookback_days=settings["lookback_days"])
    if len(daily) < 2:
        return {"anomaly": False, "reason": "not enough days of data yet", "daily": daily}

    *prior, latest = daily
    prior_amounts = [d["amount_usd"] for d in prior]
    mean_prior = sum(prior_amounts) / len(prior_amounts) if prior_amounts else 0.0
    latest_amount = latest["amount_usd"]

    threshold = mean_prior * settings["anomaly_multiplier"]
    absolute_increase = latest_amount - mean_prior
    is_anomaly = (
        latest_amount > threshold
        and absolute_increase >= settings["min_absolute_increase_usd"]
    )
    return {
        "anomaly": is_anomaly,
        "latest_date": latest["date"],
        "latest_amount_usd": latest_amount,
        "mean_prior_days_usd": round(mean_prior, 2),
        "multiplier_used": settings["anomaly_multiplier"],
        "absolute_increase_usd": round(absolute_increase, 2),
        "daily": daily,
    }
