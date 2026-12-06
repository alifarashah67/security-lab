# -*- coding: utf-8 -*-
"""
orchestra_security/email_policy_audit.py — v35's live DMARC / SPF policy
STRENGTH audit: not "is there a record", but "does this domain's policy
actually stop someone else from sending mail as it".

**Relationship to adapters/dns_security_check.py (v18)**: that adapter is a
presence check against one assessment's scope target — no SPF, SPF `+all`,
no DMARC, DMARC `p=none`, no CAA — and its own docstring lists what it
deliberately does NOT validate: SPF records over the 10-DNS-lookup limit,
malformed DMARC tags, and so on. This module is the deep check for a
configured list of domains (the ones the organisation actually sends mail
from), and validates exactly those things:

DMARC (`_dmarc.<domain>`): missing; more than one `v=DMARC1` record (RFC 7489
§6.6.3: receivers then apply NO DMARC policy at all); invalid (first tag not
`v=DMARC1`, or `p` missing/unknown — also treated as no policy); `p=none`
(monitor only); `pct` below 100 (only that share of failing mail is acted
on); `sp=none` while `p` enforces (every subdomain is spoofable); no `rua`
(nobody receives aggregate reports, so abuse goes unseen).

SPF (apex `TXT v=spf1`): missing; more than one record (permerror — SPF then
fails for every message); `+all` (authorises any sender); `?all` or no `all`
and no `redirect` (neutral — authorises nothing, rejects nothing); `~all`
(soft-fail — weak on its own, MEDIUM when DMARC is not enforcing, LOW when it
is); the deprecated `ptr` mechanism; and the **10-DNS-lookup limit**, counted
recursively through `include:` and `redirect=` exactly as receivers count it
(`include`, `a`, `mx`, `ptr`, `exists`, `redirect` each cost one lookup) —
over 10 is a permerror, so SPF silently stops working.

Each domain also gets a one-line verdict in the run summary: "enforced"
(DMARC `p=quarantine|reject` at `pct=100`, single valid record) or not.

**Passive only**: TXT queries to the public resolver via dns_lite.py, the
same posture as dns_security_check.py — nothing is sent to the domain's own
mail or name servers directly.

**What this does NOT do** (honesty, not a roadmap): does not check DKIM (the
selector is not discoverable — same reasoning as dns_security_check.py);
does not send test mail or read DMARC aggregate reports; does not resolve
`mx`/`a` mechanisms' own host lists (each counts as one lookup, which is what
the limit is about) and stops recursing at depth 10 or after 30 queries;
does not validate `ruf`/`fo`/`rf`/`ri` tags or alignment (`adkim`/`aspf`)
beyond reporting them.
"""

import re

from . import dns_lite, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "email_policy_audit"
MAX_DOMAINS = 10
SPF_LOOKUP_LIMIT = 10
_MAX_SPF_QUERIES = 30
_MAX_SPF_DEPTH = 10
_DNS_TIMEOUT_S = 4
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists")


class EmailPolicyAuditError(Exception):
    pass


# ── settings ───────────────────────────────────────────────────────────

def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"domains": list(s.get("domains") or [])}


def set_settings(user_id, domains=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    if domains is not None:
        if isinstance(domains, str):
            domains = re.split(r"[\s,]+", domains)
        cleaned = []
        for d in domains:
            d = (d or "").strip().lower().rstrip(".")
            if not d:
                continue
            if not _DOMAIN_RE.match(d):
                raise EmailPolicyAuditError(f"{d!r} is not a valid domain name")
            if d not in cleaned:
                cleaned.append(d)
        if len(cleaned) > MAX_DOMAINS:
            raise EmailPolicyAuditError(f"at most {MAX_DOMAINS} domains are supported")
        s["domains"] = cleaned
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


# ── parsing ─────────────────────────────────────────────────────────────

def parse_dmarc(record):
    """Returns (tags_dict, error_or_None)."""
    parts = [p.strip() for p in record.split(";") if p.strip()]
    tags = {}
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    if not parts or parts[0].replace(" ", "").lower() != "v=dmarc1":
        return tags, "the first tag is not v=DMARC1"
    p = tags.get("p", "").lower()
    if p not in ("none", "quarantine", "reject"):
        return tags, f"the required p= tag is {'missing' if not p else repr(p)}"
    return tags, None


def _spf_records(domain):
    return [t for t in dns_lite.query(domain, dns_lite.TYPE_TXT, timeout_s=_DNS_TIMEOUT_S)
            if t.lower().startswith("v=spf1") and (len(t) == 6 or t[6] == " ")]


def _spf_terms(record):
    return record.split()[1:]


def count_spf_lookups(domain, record, _state=None, _depth=0):
    """Counts DNS-querying terms recursively through include:/redirect=,
    the way receivers enforce RFC 7208's limit. Returns (count, notes)."""
    state = _state if _state is not None else {"queries": 0, "notes": [], "seen": set()}
    count = 0
    for term in _spf_terms(record):
        t = term.lstrip("+-~?").lower()
        name = re.split(r"[:=/]", t, 1)[0]
        target = t.split(":", 1)[1] if ":" in t else None
        if t.startswith("redirect="):
            name, target = "redirect", t.split("=", 1)[1]
        if name not in _LOOKUP_MECHANISMS and name != "redirect":
            continue
        count += 1
        if name in ("include", "redirect") and target:
            if _depth >= _MAX_SPF_DEPTH or state["queries"] >= _MAX_SPF_QUERIES:
                state["notes"].append(f"stopped following {name}:{target} (recursion cap)")
                continue
            if target in state["seen"]:
                state["notes"].append(f"{target} included more than once / loop")
                continue
            state["seen"].add(target)
            state["queries"] += 1
            try:
                sub = _spf_records(target)
            except dns_lite.DnsQueryError as e:
                state["notes"].append(f"could not resolve {target}: {e}")
                continue
            if len(sub) != 1:
                state["notes"].append(f"{target} has {len(sub)} SPF records (include then fails)")
                continue
            sub_count, _ = count_spf_lookups(target, sub[0], state, _depth + 1)
            count += sub_count
    return count, state["notes"]


def _all_qualifier(record):
    for term in _spf_terms(record):
        if term.lower().lstrip("+-~?") == "all":
            return term[0] if term[0] in "+-~?" else "+"
    return None


# ── finding-shaping ────────────────────────────────────────────────────

def _f(domain, category, severity, title, reasoning, remediation, endpoint=None):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": domain,
            "endpoint": endpoint or domain, "deterministic_reasoning": reasoning,
            "remediation_recommendation": remediation}


def audit_domain(domain):
    """Returns (findings, verdict_dict). Raises dns_lite.DnsQueryError on a
    transport failure (the caller decides whether that fails the run)."""
    out = []
    dmarc_name = f"_dmarc.{domain}"
    dmarc = [t for t in dns_lite.query(dmarc_name, dns_lite.TYPE_TXT, timeout_s=_DNS_TIMEOUT_S)
             if t.replace(" ", "").lower().startswith("v=dmarc1")]
    enforced = False
    policy = None
    if not dmarc:
        out.append(_f(domain, "email_policy_dmarc_missing", "HIGH", f"{domain} publishes no DMARC policy",
                      f"No v=DMARC1 TXT record at {dmarc_name}: receivers apply no DMARC policy, so mail "
                      f"forged as @{domain} is judged by SPF/DKIM alone and usually delivered.",
                      "Publish a DMARC record, start with p=none + rua= reporting, then move to "
                      "p=quarantine and p=reject once legitimate senders pass.", dmarc_name))
    elif len(dmarc) > 1:
        out.append(_f(domain, "email_policy_dmarc_multiple_records", "HIGH",
                      f"{domain} publishes {len(dmarc)} DMARC records — receivers ignore all of them",
                      f"{len(dmarc)} v=DMARC1 records at {dmarc_name}. RFC 7489 §6.6.3: with more than one, "
                      f"receivers apply no DMARC policy at all, whatever the records say.",
                      "Merge them into exactly one DMARC record.", dmarc_name))
    else:
        tags, err = parse_dmarc(dmarc[0])
        if err:
            out.append(_f(domain, "email_policy_dmarc_invalid", "HIGH", f"{domain}'s DMARC record is invalid",
                          f"DMARC record {dmarc[0]!r} at {dmarc_name}: {err}. Receivers discard an invalid "
                          f"record, so the domain effectively has no DMARC policy.",
                          "Rewrite it as 'v=DMARC1; p=<none|quarantine|reject>; rua=mailto:...'.", dmarc_name))
        else:
            policy = tags["p"].lower()
            pct = tags.get("pct", "100")
            try:
                pct_n = int(pct)
            except ValueError:
                pct_n = 100
            if policy == "none":
                out.append(_f(domain, "email_policy_dmarc_monitor_only", "MEDIUM",
                              f"{domain}'s DMARC policy is monitor-only (p=none)",
                              f"DMARC record {dmarc[0]!r}: p=none asks receivers to take no action on mail "
                              f"that fails DMARC — forged mail is still delivered.",
                              "After checking the aggregate reports, move to p=quarantine, then p=reject.",
                              dmarc_name))
            else:
                if pct_n < 100:
                    out.append(_f(domain, "email_policy_dmarc_partial_pct", "MEDIUM",
                                  f"{domain}'s DMARC p={policy} only applies to {pct_n}% of failing mail",
                                  f"pct={pct_n}: the remaining {100 - pct_n}% of mail that fails DMARC is "
                                  f"treated as if the policy were one step weaker.",
                                  "Raise pct to 100 (or remove the tag; 100 is the default).", dmarc_name))
                else:
                    enforced = True
                if tags.get("sp", "").lower() == "none":
                    out.append(_f(domain, "email_policy_dmarc_subdomains_unprotected", "MEDIUM",
                                  f"{domain} enforces DMARC but sp=none leaves every subdomain spoofable",
                                  f"p={policy} protects {domain} itself, but sp=none tells receivers to take no "
                                  f"action for mail from any subdomain (e.g. billing.{domain}).",
                                  "Remove sp=none (subdomains then inherit p) or set sp=quarantine/reject.",
                                  dmarc_name))
            if not tags.get("rua"):
                out.append(_f(domain, "email_policy_dmarc_no_rua", "LOW",
                              f"{domain}'s DMARC record has no rua= aggregate-report address",
                              "Without rua=, nobody receives the reports that show who is sending mail as "
                              "this domain, so spoofing attempts and broken legitimate senders go unseen.",
                              "Add rua=mailto:<address you monitor> (or a DMARC reporting service).",
                              dmarc_name))

    spf = _spf_records(domain)
    lookups = None
    if not spf:
        out.append(_f(domain, "email_policy_spf_missing", "MEDIUM", f"{domain} publishes no SPF record",
                      f"No v=spf1 TXT record at {domain}: receivers cannot check which servers may send "
                      f"as @{domain}.", "Publish one SPF record listing your mail senders, ending in -all."))
    elif len(spf) > 1:
        out.append(_f(domain, "email_policy_spf_multiple_records", "HIGH",
                      f"{domain} publishes {len(spf)} SPF records — SPF fails for every message",
                      f"{len(spf)} v=spf1 records at {domain}. RFC 7208 §4.5: that is a permerror, so SPF "
                      f"never passes for this domain.", "Merge them into exactly one SPF record."))
    else:
        rec = spf[0]
        q = _all_qualifier(rec)
        has_redirect = any(t.lower().startswith("redirect=") for t in _spf_terms(rec))
        if q == "+":
            out.append(_f(domain, "email_policy_spf_allows_any_sender", "HIGH",
                          f"{domain}'s SPF record authorises every server on the internet (+all)",
                          f"SPF {rec!r} ends in +all: any server passes SPF for @{domain}.",
                          "End the record in -all (or ~all while migrating)."))
        elif q == "?" or (q is None and not has_redirect):
            out.append(_f(domain, "email_policy_spf_neutral", "MEDIUM",
                          f"{domain}'s SPF record is neutral (?all or no 'all')",
                          f"SPF {rec!r} gives a neutral result for unlisted servers — it neither authorises "
                          f"nor rejects them, so it does nothing against spoofing.", "End the record in -all."))
        elif q == "~":
            sev = "LOW" if enforced else "MEDIUM"
            out.append(_f(domain, "email_policy_spf_softfail", sev,
                          f"{domain}'s SPF record only soft-fails unlisted senders (~all)",
                          f"SPF {rec!r} ends in ~all: unlisted servers 'soft-fail', which most receivers "
                          f"still accept" + ("" if enforced else ", and DMARC is not enforcing either") + ".",
                          "Use -all once all legitimate senders are listed."))
        if any(t.lower().lstrip("+-~?").split(":")[0] == "ptr" for t in _spf_terms(rec)):
            out.append(_f(domain, "email_policy_spf_ptr_mechanism", "LOW",
                          f"{domain}'s SPF record uses the deprecated ptr mechanism",
                          "RFC 7208 §5.5 says ptr SHOULD NOT be used: it is slow, unreliable, and some "
                          "receivers ignore it.", "Replace ptr with explicit ip4:/ip6:/include: terms."))
        lookups, notes = count_spf_lookups(domain, rec)
        if lookups > SPF_LOOKUP_LIMIT:
            out.append(_f(domain, "email_policy_spf_too_many_lookups", "HIGH",
                          f"{domain}'s SPF record needs {lookups} DNS lookups (limit {SPF_LOOKUP_LIMIT}) — "
                          f"SPF permanently fails",
                          f"Counted through include:/redirect= the way receivers do: {lookups} DNS-querying "
                          f"terms. Over {SPF_LOOKUP_LIMIT} is a permerror (RFC 7208 §4.6.4), so SPF silently "
                          f"stops working." + (f" Notes: {'; '.join(notes)}." if notes else ""),
                          "Flatten includes into ip4:/ip6: ranges, or drop senders you no longer use."))
    verdict = {"domain": domain, "dmarc_policy": policy, "dmarc_enforced": enforced,
               "spf_records": len(spf), "spf_lookups": lookups}
    return out, verdict


def scan_findings(user_id):
    """Returns (raw_findings, summary)."""
    domains = get_settings(user_id)["domains"]
    if not domains:
        raise EmailPolicyAuditError("no domains configured -- set at least one first")
    findings, verdicts, errors = [], [], []
    for d in domains:
        try:
            f, v = audit_domain(d)
        except dns_lite.DnsQueryError as e:
            errors.append(f"{d}: {e}")
            continue
        findings += f
        verdicts.append(v)
    if errors and not verdicts:
        raise EmailPolicyAuditError("every DNS lookup failed: " + "; ".join(errors))
    return findings, {"domains": verdicts, "dns_errors": errors}
