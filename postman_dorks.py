#!/usr/bin/env python3
"""
postman_dorks.py -- CTI monitor for leaked secrets in the public Postman API Network.

Searches the public network for your scope terms, fetches the objects that actually
mention you, scans them for credentials, and on every run after the first tells you
only what is NEW since last time.

Covers four surfaces. The fourth is where real credentials are usually found:

    1. collections   -- /_api/collection/{uid}?populate=true
    2. environments  -- /_api/environment/{uid}          (plaintext values[])
    3. workspaces    -- /_api/workspace/{uuid} + /globals (fan-out, mocks, monitors)
    4. FERN DOCS     -- <team>.docs.buildwithfern.com     ("View docs site")

Surface 4 is NOT documenter.getpostman.com. Postman's current "View docs site"
feature renders to Fern, which serves a per-tenant /llms.txt index and /openapi.json
and renders saved example request bodies in full. A monitor that only watches the
Postman API misses it entirely.

Usage:
    export SLACK_WEBHOOK=...                 # optional, alerts on new findings only
    export POSTMAN_API_KEY=PMAK-...          # optional, only for --audit-own
    python3 postman_dorks.py -f postman_dorks.txt
    python3 postman_dorks.py --selftest      # positive control per stage
    python3 postman_dorks.py -f postman_dorks.txt --max-minutes 45

Only point this at assets you are authorised to monitor.
"""

import argparse
import hashlib
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# -- Config --------------------------------------------------------------------

PROXY_URL   = "https://www.postman.com/_api/ws/proxy"
API_BASE    = "https://www.postman.com/_api"
FERN_HOST   = "{handle}.docs.buildwithfern.com"

# Postman's own UI UA. A default python-requests/urllib UA gets 403 on /_api.
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

API_DELAY   = 2.5    # /_api is 30 req / rolling 60s per IP. Measured, not documented.
FERN_DELAY  = 0.6    # separate host, separate bucket
SEARCH_SIZE = 25     # hard cap: size > 25 -> HTTP 400
SEARCH_MAX_FROM = 200  # hard cap: from > 200 -> HTTP 400 (so ~225 per index per query)

SEARCH_INDICES = [
    "collaboration.workspace", "runtime.collection", "runtime.request",
    "runtime.environment", "runtime.monitor", "runtime.mock",
    "adp.api", "adp.specification", "flow.flow", "apinetwork.team",
]

OUT_DIR = "Dorks Outputs"


# -- Detection: TIER1, shaped tokens, applied to every string ------------------

TIER1 = [
    ("jwt",                re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("aws_access_key",     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key",     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_secret",      re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("stripe_restricted",  re.compile(r"\brk_live_[0-9A-Za-z]{16,}\b")),
    ("slack_token",        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("slack_webhook",      re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Za-z]+/B[0-9A-Za-z]+/[0-9A-Za-z]+")),
    ("github_token",       re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b")),
    ("postman_api_key",    re.compile(r"\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b")),
    ("atlassian_token",    re.compile(r"\bATATT3[0-9A-Za-z_=-]{30,}\b")),
    ("sendgrid_key",       re.compile(r"\bSG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{20,}\b")),
    ("twilio_sid",         re.compile(r"\bAC[0-9a-f]{32}\b")),
    ("openai_key",         re.compile(r"\bsk-(?:proj-)?[0-9A-Za-z_-]{32,}\b")),
    ("npm_token",          re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("private_key",        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("azure_storage_key",  re.compile(r"AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}")),
    ("basic_auth_url",     re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:@/]{2,}:[^\s:@/]{4,}@[A-Za-z0-9.-]+")),
]

# -- Detection: TIER2, keyword + entropy, ONLY in credential-bearing positions --
#
# Scoped on purpose. Run over a whole document this fires on every UUID, asset
# hash and base64 image in the collection; scoped to the fields where Postman
# actually stores credentials it barely needs a deny-list at all.

CRED_KEYS = {
    "token", "access_token", "access-token", "accesstoken", "refresh_token",
    "api_key", "apikey", "api-key", "x-api-key", "x-apikey", "x-auth-token",
    "authorization", "auth", "bearer", "password", "passwd", "pwd", "pass",
    "secret", "client_secret", "clientsecret", "client-secret", "app_secret",
    "consumer_secret", "private_key", "privatekey", "cookie", "session",
    "sessionid", "session_id", "credential", "credentials", "pat",
    "personal_access_token", "signature", "x-auth", "integration_key",
    "secret_key", "secretkey", "apisecret", "api_secret",
}

# A populated value in a credential-bearing field IS the finding. Entropy only
# grades it -- the leaked Passport secret in the real case was 40 chars of
# alnum, and the staff password was a common default pattern with LOW entropy.
# Gating TIER2 on entropy alone would have missed the password.

# A value is a placeholder when, after removing template syntax and any auth
# scheme prefix, there is not enough left to be a secret -- or when every word
# in it comes from documentation vocabulary ("your_password_here").
# Three detector bugs lived here, all caught by the offline tests:
#   - "Bearer {{access_token}}" survived an anchored ^{{...}}$ regex
#   - "your_password_here" survived a single-trailing-word alternation
#   - both leaked into the Fern text scanner, which shares this function

# Closing braces are OPTIONAL on purpose. _KV's value class excludes "}", so a
# templated header arrives here truncated as "{{access_token" -- requiring the
# closing "}}" let it through as a 14-char "secret".
_TEMPLATE = re.compile(r"\{\{[^}]*(?:\}\})?|<[^>]{0,60}>|\$\{[^}]*\}?|%[A-Za-z_]+%|:[A-Za-z_][A-Za-z0-9_]*")
_AUTH_PREFIX = re.compile(r"^(?:bearer|basic|token|apikey|api-key|jwt)\s+", re.I)
_FILLER = {
    "your", "my", "our", "some", "test", "fake", "dummy", "sample", "example",
    "insert", "enter", "add", "replace", "put", "here", "goes", "the", "a", "an",
    "value", "values", "api", "key", "apikey", "token", "secret", "password",
    "passwd", "pwd", "pass", "client", "id", "clientid", "clientsecret", "auth",
    "bearer", "basic", "todo", "tbd", "changeme", "none", "null", "undefined",
    "na", "string", "foo", "bar", "baz", "redacted", "masked", "hidden", "removed",
}

MIN_CRED_LEN = 8


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_placeholder(v: str) -> bool:
    s = (v or "").strip()
    if not s:
        return True
    s = _AUTH_PREFIX.sub("", s).strip()          # "Bearer {{tok}}" -> "{{tok}}"
    if not s:
        return True
    if len(set(s)) <= 2:                         # "xxxxxxxx", "000000000"
        return True
    # Strip template syntax; if what is left is too short to be a secret, the
    # value WAS the template.
    if len(_TEMPLATE.sub("", s).strip(" \t\"'`,;:/?&=-")) < MIN_CRED_LEN:
        return True
    # Every word is documentation filler, e.g. "your_password_here".
    words = [w for w in re.split(r"[^A-Za-z0-9]+", s.lower()) if w]
    if words and all(w in _FILLER or re.fullmatch(r"x+|0+|1+", w) for w in words):
        return True
    return False


def mask(v: str) -> str:
    s = (v or "").strip()
    if not s:
        return "(empty)"
    digest = hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:10]
    return f"{s[:4]}...[{len(s)} chars sha256:{digest}]"


def shape_of(v: str) -> str:
    s = (v or "").strip()
    if re.fullmatch(r"[a-fA-F0-9]{32}", s):   return "hex32"
    if re.fullmatch(r"[a-fA-F0-9]{40}", s):   return "hex40"
    if re.fullmatch(r"[a-fA-F0-9]{64}", s):   return "hex64"
    if re.fullmatch(r"[A-Za-z0-9]{40}", s):   return "alnum40"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", s, re.I):
        return "uuid"
    if s.startswith(("http://", "https://")): return "url"
    if "@" in s and "." in s:                 return "emailish"
    return "opaque"


# Credential key/value pairs as they appear in raw blobs, rendered docs and curl
# examples:  "client_secret": "abc"   client_secret=abc   client_secret: abc
#
# This is NOT only a Fern concern. /_api/collection returns Postman's INTERNAL
# schema (data.requests[], NOT Collection v2.1 item[]), where `headers` is a raw
# string -- "Authorization: Bearer x" -- and `rawModeData` is the whole request
# body as ONE string. Those carry no {key, value} pair for the field-name
# scoping to bite on, so without this pass a client_secret in a login body,
# exactly where a real-world leak was found, is invisible to the structured scanner.
# The optional scheme word matters: "Authorization: Bearer <token>" puts
# "Bearer" between the separator and the secret, and without consuming it the
# value group lands on "Bearer" (6 chars), fails the length floor, and the whole
# header is silently skipped -- the single most common place a token lives.
_KV = re.compile(
    r"""["'`]?(?P<k>[A-Za-z][A-Za-z0-9_\-]{1,40})["'`]?\s*[:=]\s*"""
    r"""(?:(?:Bearer|Basic|Token|JWT|ApiKey|Key)\s+)?"""
    r"""["'`]?(?P<v>[^\s"'`,}&<>]{%d,200})""" % MIN_CRED_LEN)

_KV_MIN_BLOB = 20   # short strings cannot hold an embedded pair worth reporting


def _kv_findings(text, origin, path, seen):
    """Credential-named key/value pairs inside a string. Shared by both scanners."""
    out = []
    for m in _KV.finditer(text):
        k, v = m.group("k"), m.group("v").strip()
        if k.strip().lower() not in CRED_KEYS or is_placeholder(v):
            continue
        key = ("tier2", k.lower(), hashlib.sha256(v.encode()).hexdigest()[:16])
        if key in seen:
            continue
        seen.add(key)
        ent = shannon(v)
        out.append({
            "tier": 2,
            "severity": "HIGH" if (len(v) >= 20 and ent >= 3.2) else "MEDIUM",
            "detector": f"cred_field:{k.lower()}", "origin": origin,
            "path": path, "field": k, "shape": shape_of(v),
            "entropy": round(ent, 2), "masked": mask(v), "_raw": v,
        })
    return out


def _walk(node, path, out):
    """Yield (path, key_name_or_None, string_value) for every string in the JSON."""
    if isinstance(node, dict):
        # Postman's {key, value} pair shape: environments values[], collection
        # variable[], header[], auth.bearer[], urlencoded body fields.
        pair_name = node.get("key") if isinstance(node.get("key"), str) else None
        for k, v in node.items():
            p = f"{path}.{k}" if path else k
            if isinstance(v, str):
                name = pair_name if k == "value" and pair_name else k
                out.append((p, name, v))
            else:
                _walk(v, p, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            p = f"{path}[{i}]"
            if isinstance(v, str):
                out.append((p, None, v))
            else:
                _walk(v, p, out)


def scan_document(doc, origin):
    """Return findings for one fetched JSON document. Values are never stored raw."""
    strings = []
    _walk(doc, "", strings)
    findings, seen = [], set()

    for path, name, value in strings:
        if not isinstance(value, str) or not value.strip():
            continue

        # TIER1 -- shaped tokens, anywhere in the document.
        for det, rx in TIER1:
            m = rx.search(value)
            if not m:
                continue
            hit = m.group(0)
            key = (det, path, hashlib.sha256(hit.encode()).hexdigest()[:16])
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "tier": 1, "severity": "HIGH", "detector": det, "origin": origin,
                "path": path, "field": name, "shape": shape_of(hit),
                "masked": mask(hit), "_raw": hit,
            })

        # TIER2b -- embedded pairs inside raw blobs (headers, rawModeData, scripts).
        if len(value) >= _KV_MIN_BLOB:
            findings.extend(_kv_findings(value, origin, path, seen))

        # TIER2 -- credential-bearing field names only.
        if not name or name.strip().lower() not in CRED_KEYS:
            continue
        s = value.strip()
        if len(s) < MIN_CRED_LEN or is_placeholder(s):
            continue
        ent = shannon(s)
        key = ("tier2", path, hashlib.sha256(s.encode()).hexdigest()[:16])
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "tier": 2,
            "severity": "HIGH" if (len(s) >= 20 and ent >= 3.2) else "MEDIUM",
            "detector": f"cred_field:{name.strip().lower()}", "origin": origin,
            "path": path, "field": name, "shape": shape_of(s),
            "entropy": round(ent, 2), "masked": mask(s), "_raw": s,
        })

    return findings


def findings_hash(findings):
    """Identity of WHAT is leaking, so a clean object that turns dirty re-alerts."""
    sig = sorted(f"{f['detector']}|{f['path']}|{f['masked']}" for f in findings)
    return hashlib.sha256("\n".join(sig).encode()).hexdigest()[:16]


# -- Dork file -----------------------------------------------------------------

def handles_of(doc):
    """
    Team/publisher handles on a search document.

    A team row (apinetwork.team) carries `publicHandle` and NOT
    `publisherHandle` -- which is null on those rows. Harvesting only
    publisherHandle meant six in-scope staff teams were logged as
    "not individually fetchable" and their Fern docs sites were never checked:
    a run that fetched nothing and reported a clean estate.
    """
    out = []
    for k in ("publisherHandle", "publicHandle"):
        v = doc.get(k)
        if isinstance(v, str) and v.strip():
            out.append(v.strip())
    return out


def load_dorkfile(path):
    """Plain lines with [section] headers. Returns {section: [lines]}."""
    p = Path(path)
    if not p.exists():
        die(f"dork file not found: {path}")
    out, section = {}, "queries"
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip().lower()
            out.setdefault(section, [])
            continue
        out.setdefault(section, []).append(s)
    return out


def load_ownership(path="ownership.txt"):
    p = Path(__file__).parent / path
    if not p.exists():
        return []
    pats = []
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip().lower()
        if s and not s.startswith("#"):
            pats.append(s)
    return pats


def host_is_owned(host, patterns):
    h = (host or "").strip().lower()
    if not h:
        return False
    for pat in patterns:
        if pat.startswith("*."):
            if h == pat[2:] or h.endswith("." + pat[2:]):
                return True
        elif h == pat:
            return True
    return False


# -- HTTP ----------------------------------------------------------------------

class Budget:
    """Wall-clock cap. A truncated sweep must never read as 'nothing found'."""
    def __init__(self, minutes):
        self.limit = minutes * 60 if minutes else None
        self.start = time.time()
        self.truncated = False
        self.stopped_at = None

    def spent(self):
        return time.time() - self.start

    def exhausted(self):
        return self.limit is not None and self.spent() >= self.limit


def _open(url, data=None, headers=None, timeout=30):
    hdrs = {"User-Agent": BROWSER_UA, "Accept": "application/json"}
    if data is not None:
        hdrs.update({"Content-Type": "application/json",
                     "Origin": "https://www.postman.com",
                     "Referer": "https://www.postman.com/"})
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs,
                                 method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")
    except Exception as e:                       # noqa: BLE001 -- network layer
        return 0, {}, json.dumps({"_transport_error": str(e)})


def api_json(url, body=None, retries=2):
    """One /_api call, honouring the 429 retry epoch. Returns (status, obj)."""
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries + 1):
        st, hdrs, raw = _open(url, data)
        try:
            obj = json.loads(raw)
        except ValueError:
            obj = {"_non_json": raw[:300]}
        if st == 429:
            wait = 65
            detail = str((obj.get("detail") if isinstance(obj, dict) else "") or "")
            m = re.search(r"(\d{10,})", detail)
            if m:
                wait = max(5, int(m.group(1)) - int(time.time())) + 3
            if attempt < retries:
                log(f"    [!] 429 -- waiting {wait}s")
                time.sleep(wait)
                continue
        return st, obj
    return st, obj


def search(query, indices, frm=0):
    """
    /search-all. ALWAYS sorted.

    Measured 2026-12-18: the relevance path returns data[] == [] for some terms
    that the recency path returns 25 rows for, with the same meta.total. Sorting
    is not a preference here, it is what makes rows come back at all.
    """
    body = {"service": "search", "method": "POST", "path": "/search-all", "body": {
        "queryIndices": indices, "queryText": query,
        "size": SEARCH_SIZE, "from": min(frm, SEARCH_MAX_FROM),
        "clientTraceId": "", "requestOrigin": "srp",
        "mergeEntities": True, "nonNestedRequests": True, "domain": "public",
        "sort": [{"field": "updatedAt", "order": "desc"}],
    }}
    st, obj = api_json(PROXY_URL, body)
    if st != 200:
        return st, [], {}
    data = obj.get("data")
    if isinstance(data, dict):     # shape flips to data.<entityType>[] in some modes
        rows = [x for v in data.values() if isinstance(v, list) for x in v]
    else:
        rows = data or []
    docs = [r.get("document", r) for r in rows if isinstance(r, dict)]
    # meta.total is NOT an oracle: measured non-zero totals alongside an empty
    # data[], because the index counts objects the serving layer refuses to
    # return. Carried for reporting only -- never branch on it.
    return st, docs, (obj.get("meta") or {}).get("total") or {}


def fetch_collection(uid):
    """
    ?populate=true is MANDATORY. Without it the API returns 200 with metadata
    only -- no requests, no headers, no bodies, no scripts -- and a scanner
    built without it reports a clean estate for ever.

    404 here is ambiguous: exceeding the rate limit returns
    404 instanceNotFoundError, not 429. Re-check before believing a deletion.
    """
    st, obj = api_json(f"{API_BASE}/collection/{uid}?populate=true")
    if st == 404 and _err_name(obj) == "instanceNotFoundError":
        time.sleep(API_DELAY * 2)
        st, obj = api_json(f"{API_BASE}/collection/{uid}?populate=true")
    return st, obj


def fetch_environment(uid):
    return api_json(f"{API_BASE}/environment/{uid}")


def fetch_workspace(wsid):
    return api_json(f"{API_BASE}/workspace/{wsid}")


def fetch_globals(ws_uuid):
    return api_json(f"{API_BASE}/workspace/{ws_uuid}/globals")


# A collection/environment uid that /_api can actually fetch looks like
# {ownerId}-{uuid}. Workspace dependencies also carry 24-hex ObjectId-style ids
# for extensibleCollections, and those are NOT fetchable: /_api/collection/{id}
# returns 400 and /_api/extensible-collection/{id} returns 404 (probed
# 2026-12-18). They are reported as unresolved rather than queued, so the gap is
# visible instead of becoming a stage that always 404s.
FETCHABLE_UID = re.compile(r"^\d+-[0-9a-fA-F-]{36}$")

_DEP_KINDS = {
    "collection": "collection", "collections": "collection",
    "extensiblecollections": "collection", "extensiblecollection": "collection",
    "environment": "environment", "environments": "environment",
    "mock": "mock", "mocks": "mock", "codemocks": "mock",
    "monitor": "monitor", "monitors": "monitor",
}


def workspace_children(obj):
    """
    Collections / environments / mocks listed by a workspace fetch.

    Two shapes seen live: a list of dicts carrying an id, and -- under
    `dependencies` -- a list of BARE ID STRINGS. Handle both, and infer from any
    plausibly-named key rather than hard-coding a schema that will quietly start
    returning nothing. `globals` is deliberately absent: it is fetched directly
    from /workspace/{id}/globals, which is confirmed readable.
    """
    data = (obj.get("data") if isinstance(obj, dict) else None) or obj or {}
    if not isinstance(data, dict):
        return [], []
    wsid = data.get("id")
    pub = data.get("publisherHandle")
    buckets = [data] + ([data["dependencies"]]
                        if isinstance(data.get("dependencies"), dict) else [])
    out, unresolved = [], []
    for bucket in buckets:
        for k, v in bucket.items():
            kind = _DEP_KINDS.get(k.lower())
            if not kind or not isinstance(v, list):
                continue
            for el in v:
                oid = el.get("id") if isinstance(el, dict) else (
                    el if isinstance(el, str) else None)
                if not oid:
                    continue
                if FETCHABLE_UID.match(oid):
                    out.append({"entityType": kind, "id": oid,
                                "name": el.get("name") if isinstance(el, dict) else None,
                                "publisherHandle": pub, "workspaceId": wsid})
                else:
                    unresolved.append(f"{kind}:{oid}")
    return out, unresolved


def _err_name(obj):
    if isinstance(obj, dict):
        for k in ("error", "errors"):
            e = obj.get(k)
            if isinstance(e, dict):
                return e.get("name")
        return obj.get("name")
    return None


def existence(status, obj):
    """
    403 vs 404 is a clean existence oracle on /_api.

    Fabricated ids (valid shape, real or fake owner) -> 404 instanceNotFoundError.
    Real-but-not-public ids -> 403 forbiddenError with model and owner resolved.
    Lets the monitor tell 'never existed' from 'exists, access revoked', i.e.
    detect an exposure that has since been CLOSED rather than silently dropping it.
    """
    if status == 200:
        return "public"
    name = _err_name(obj)
    if status == 403 and name == "forbiddenError":
        return "exists_private"
    if status == 404 and name == "instanceNotFoundError":
        return "absent"
    return f"unknown_http_{status}"


# -- Fern docs surface ----------------------------------------------------------
#
# Postman's "View docs site" renders a public workspace to Fern, which serves a
# per-tenant /llms.txt index of every endpoint and an /openapi.json, and renders
# SAVED EXAMPLE REQUEST BODIES IN FULL. In the incident this tool was built from,
# an OAuth client secret, a staff password and an e-signature secret were all
# readable on Fern while the Postman API returned 403 for the same objects.
#
# NOTE: a Fern 404 is a BLIND oracle. Measured 2026-12-18, a real tenant and a
# fabricated one both return a byte-identical 2028-byte 404 behind Cloudflare
# wildcard DNS. You cannot tell 'no docs site' from 'docs site unpublished'.

FERN_LINK = re.compile(r"https?://[^\s)\"'<>]+\.md\b")
FERN_REL  = re.compile(r"\((/[^\s)]+\.md)\)")
FERN_INDEX = re.compile(r"https?://[^\s)\"'<>]+/llms\.txt\b")


def looks_like_html(text):
    """
    Fern answers /openapi.json with HTTP 200 and an HTML SPA shell when the
    tenant has no spec -- verified on docs.buildwithfern.com, 2026-12-18. A 200
    is therefore not evidence of content. Gate on the body, not the status, or
    the monitor stores a login page and calls it an OpenAPI spec.
    """
    head = text.lstrip()[:200].lower()
    return head.startswith(("<!doctype", "<html")) or "<head>" in head


def fern_links(raw, handle):
    """
    Split an llms.txt body into (markdown pages, nested section indexes).

    Real Fern llms.txt is HIERARCHICAL: its own header says "For section-specific
    indexes, append /llms.txt to any section URL", and most entries point at a
    nested llms.txt rather than a .md page. Collecting only .md links found
    0 pages on alpacamarkets (19 KB index) and 2 on hostinger-api (21 KB) --
    hundreds of endpoint pages sat one level down, unseen.
    """
    pages, indexes = [], []
    # No llms.txt guard needed here: FERN_LINK only matches URLs ending .md, so
    # a section index can never land in `pages`. The offline test asserts that
    # invariant, so broadening FERN_LINK will fail loudly rather than silently
    # queueing indexes as pages.
    for m in FERN_LINK.finditer(raw):
        if m.group(0) not in pages:
            pages.append(m.group(0))
    for m in FERN_INDEX.finditer(raw):
        if m.group(0) not in indexes:
            indexes.append(m.group(0))
    if not pages and not indexes:
        base = f"https://{FERN_HOST.format(handle=handle)}"
        for m in FERN_REL.finditer(raw):
            u = base + m.group(1)
            if u not in pages:
                pages.append(u)
    return pages, indexes


def fern_pages_from_index(raw, handle):
    """Markdown pages only. Kept for the self-test and the offline assertions."""
    return fern_links(raw, handle)[0]


def fern_get(handle, path, timeout=25):
    url = f"https://{FERN_HOST.format(handle=handle)}{path}"
    st, _, raw = _open(url, headers={"Accept": "text/plain,application/json,*/*"},
                       timeout=timeout)
    return st, url, raw


def fern_sweep(handle, scope_terms, budget, max_pages=60, max_indexes=25):
    """
    Crawl a tenant's Fern docs site: the root llms.txt, every nested section
    index it names (bounded), /openapi.json, and every .md page discovered.
    """
    results = []
    st, root_url, raw = fern_get(handle, "/llms.txt")
    if st == 200 and looks_like_html(raw):
        log("    fern /llms.txt -> HTTP 200 but the body is an HTML shell "
            "-- treated as ABSENT, not as content")
        return results, 0
    log(f"    fern /llms.txt -> HTTP {st} ({len(raw)} bytes)")
    if st != 200:
        return results, st
    results.append({"url": root_url, "kind": "fern_llms", "text": raw})

    time.sleep(FERN_DELAY)
    st_o, url_o, raw_o = fern_get(handle, "/openapi.json")
    if st_o == 200 and not looks_like_html(raw_o):
        log(f"    fern /openapi.json -> HTTP 200 ({len(raw_o)} bytes)")
        results.append({"url": url_o, "kind": "fern_openapi", "text": raw_o})
    elif st_o == 200:
        log("    fern /openapi.json -> HTTP 200 but HTML shell, skipped")
    else:
        log(f"    fern /openapi.json -> HTTP {st_o}")

    pages, queue = fern_links(raw, handle)
    seen_idx, dropped_idx = {root_url}, 0
    while queue:
        if budget.exhausted() or len(seen_idx) > max_indexes:
            dropped_idx = len(queue)
            budget.truncated = True
            break
        idx = queue.pop(0)
        if idx in seen_idx:
            continue
        seen_idx.add(idx)
        time.sleep(FERN_DELAY)
        si, _, sraw = _open(idx, headers={"Accept": "text/plain,*/*"})
        if si != 200 or looks_like_html(sraw):
            continue
        results.append({"url": idx, "kind": "fern_llms", "text": sraw})
        sub_pages, sub_idx = fern_links(sraw, handle)
        for u in sub_pages:
            if u not in pages:
                pages.append(u)
        for u in sub_idx:
            if u not in seen_idx and u not in queue:
                queue.append(u)
    log(f"    fern crawled {len(seen_idx)} index(es) -> {len(pages)} page(s)"
        + (f"; {dropped_idx} index(es) NOT crawled" if dropped_idx else ""))

    if len(pages) > max_pages:
        log(f"    [!] capping at {max_pages} of {len(pages)} pages -- "
            f"{len(pages) - max_pages} NOT fetched")
        budget.truncated = True
    for u in pages[:max_pages]:
        if budget.exhausted():
            budget.truncated = True
            log("    [!] budget spent mid-fern-sweep -- pages NOT fetched")
            break
        time.sleep(FERN_DELAY)
        sp, _, body = _open(u, headers={"Accept": "text/plain,*/*"})
        if sp == 200 and body.strip() and not looks_like_html(body):
            results.append({"url": u, "kind": "fern_page", "text": body})
    return results, st


# -- Scanning text surfaces (Fern markdown / OpenAPI) ---------------------------

_JSON_BLOCK = re.compile(r"```(?:json|jsonc)?\s*(\{.*?\})\s*```", re.S)


def scan_text(text, origin):
    """TIER1 over the raw text, TIER2 over credential-named key/value pairs."""
    findings, seen = [], set()

    for det, rx in TIER1:
        for m in rx.finditer(text):
            hit = m.group(0)
            key = (det, hashlib.sha256(hit.encode()).hexdigest()[:16])
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "tier": 1, "severity": "HIGH", "detector": det, "origin": origin,
                "path": "(text)", "field": None, "shape": shape_of(hit),
                "masked": mask(hit), "_raw": hit,
            })

    findings.extend(_kv_findings(text, origin, "(text)", seen))

    # Fenced JSON bodies get the structured scanner too, so Postman's
    # {key, value} pair shape is understood inside a rendered example.
    for m in _JSON_BLOCK.finditer(text):
        try:
            findings.extend(scan_document(json.loads(m.group(1)), origin))
        except ValueError:
            pass

    return dedupe(findings)


def dedupe(findings):
    out, seen = [], set()
    for f in findings:
        k = (f["detector"], f["path"], f["masked"])
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def in_scope(blob, scope_terms):
    """
    The trap that makes or breaks this tool.

    Postman's queryText tokenises and ignores quotes and dots, so "cc.example.com"
    matches cc / example / com and returns Vonage, Meta and Salesforce. A search
    hit is a CANDIDATE, never a finding. Only a literal scope term present in the
    FETCHED document promotes it.
    """
    if not scope_terms:
        return True, None
    low = blob.lower()
    for t in scope_terms:
        if t.lower() in low:
            return True, t
    return False, None


def extract_hosts(blob):
    return sorted({m.group(1).lower()
                   for m in re.finditer(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", blob)})


# -- Snapshot and diff ----------------------------------------------------------

def out_path(stem):
    d = Path(__file__).parent / OUT_DIR
    d.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return d / f"{stem}_output_{ts}.json"


def load_previous(stem):
    d = Path(__file__).parent / OUT_DIR
    if not d.exists():
        return {}
    for cand in sorted(d.glob(f"{stem}_output_*.json"), reverse=True):
        try:
            data = json.loads(cand.read_text(encoding="utf-8"))
            log(f"[~] diffing against {cand.name}")
            return data
        except (ValueError, OSError):
            continue
    return {}


def seen_index(previous):
    """
    Identity = object id + hash of the findings inside it.

    Keyed on the id alone, a collection triaged clean last month stays 'seen'
    for ever -- including the day its owner pastes a live Bearer token into it.
    Keyed on id+updatedAt, a renamed folder reopens a closed finding. This keys
    on WHAT is leaking.
    """
    return {f"{h['kind']}:{h['id']}:{h['findings_hash']}" for h in previous.get("hits", [])}


def hit_key(hit):
    return f"{hit['kind']}:{hit['id']}:{hit['findings_hash']}"


# -- Alerting -------------------------------------------------------------------

def slack_post(webhook, text):
    st, _, body = _open(webhook, data=json.dumps({"text": text}).encode(),
                        headers={"Content-Type": "application/json"})
    if st not in (200, 204):
        log(f"[!] Slack POST returned HTTP {st}: {body[:200]}")
    return st in (200, 204)


def slack_summary(new_hits, budget, searched, stem):
    lines = [f"*Postman leak monitor* — {len(new_hits)} new finding group(s)"]
    if budget.truncated:
        lines.insert(0, ":warning: *PARTIAL sweep* — budget spent, coverage incomplete. "
                        "This is NOT a clean result.")
    for h in new_hits[:20]:
        sev = sorted({f["severity"] for f in h["findings"]})
        lines.append(f"\n• `{h['kind']}` *{h.get('name') or h['id']}*  "
                     f"(publisher `{h.get('publisher')}`)  [{','.join(sev)}]")
        lines.append(f"  {h['url']}")
        for f in h["findings"][:6]:
            lines.append(f"    - {f['severity']} `{f['detector']}` at `{f['path']}` "
                         f"→ {f['masked']}")
        if len(h["findings"]) > 6:
            lines.append(f"    - … and {len(h['findings']) - 6} more in this object")
    if len(new_hits) > 20:
        lines.append(f"\n… and {len(new_hits) - 20} more groups — see {stem} output JSON")
    lines.append(f"\n_{searched} queries swept in {int(budget.spent())}s_")
    return "\n".join(lines)


# -- Optional liveness check ----------------------------------------------------

def maybe_validate(findings, hosts, ownership):
    """
    Liveness-test a credential ONLY when the request that would carry it targets
    a host we own. A third party's AWS key in their own workspace is classified
    and never touched -- probing it is authenticating with someone else's
    credential, on a cron, with no engagement covering it.

    KNOWN GAP (deliberate): a credential of ours saved against localhost /
    127.0.0.1 matches no ownership pattern, so it is classified, not tested.
    The destination is the only ownership evidence this tool has.
    """
    owned = [h for h in hosts if host_is_owned(h, ownership)]
    for f in findings:
        if not owned:
            f["liveness"] = "not_tested:no_owned_destination"
            continue
        f["liveness"] = f"eligible:{owned[0]}"
    return findings


# -- Plumbing ------------------------------------------------------------------

def log(msg=""):
    print(msg, flush=True)


def die(msg):
    log(f"[ERROR] {msg}")
    sys.exit(1)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def record(kind, oid, name, publisher, url, findings, state, scope_term, hosts):
    return {
        "kind": kind, "id": oid, "name": name, "publisher": publisher, "url": url,
        "state": state, "scope_term": scope_term, "hosts": hosts,
        "findings_hash": findings_hash(findings),
        "finding_count": len(findings),
        "severities": sorted({f["severity"] for f in findings}),
        "findings": findings,
        "seen_at": now_iso(),
    }


# -- Sweep ---------------------------------------------------------------------

def sweep(args):
    conf       = load_dorkfile(args.file)
    queries    = conf.get("queries", [])
    scope      = conf.get("scope", [])
    teams      = list(conf.get("teams", []))
    ownership  = load_ownership()
    if not queries and not teams:
        die("dork file has no [queries] and no [teams]")
    if not scope:
        log("[!] WARNING: no [scope] terms. Every token match will be reported. "
            "Postman's search tokenises -- expect heavy noise.")
    log(f"[+] {len(queries)} queries | {len(scope)} scope terms | "
        f"{len(teams)} seed teams | {len(ownership)} ownership patterns")

    budget = Budget(args.max_minutes)
    stem   = Path(args.file).stem
    prev   = {} if args.no_diff else load_previous(stem)
    seen   = seen_index(prev)
    log(f"[~] diff {'ON' if prev else 'OFF (first run)'} -- "
        f"{len(seen)} finding-group keys known\n")

    strong, weak, totals = {}, {}, {}
    qlist = queries[args.resume:] if args.resume else queries

    for i, q in enumerate(qlist, start=1 + args.resume):
        if budget.exhausted():
            budget.truncated = True
            budget.stopped_at = i - 1
            log(f"[!] budget spent at query {i - 1}/{len(queries)} -- "
                f"remaining queries NOT swept")
            break
        st, docs, total = search(q, SEARCH_INDICES)
        totals[q] = total
        if st != 200:
            log(f"[{i}/{len(queries)}] {q!r} -> HTTP {st} (skipped)")
            time.sleep(API_DELAY)
            continue
        s_count = 0
        for d in docs:
            oid = d.get("id")
            if not oid:
                continue
            blob = json.dumps(d, ensure_ascii=False)
            ok, term = in_scope(blob, scope)
            bucket = strong if ok else weak
            bucket.setdefault(oid, d)
            if ok:
                s_count += 1
                for h in handles_of(d):
                    if h not in teams:
                        teams.append(h)
                # A request/mock/monitor row is a pointer, not a fetchable object.
                # Pivot to its workspace so the fan-out reaches the collections
                # and environments that actually hold the credentials.
                et = (d.get("entityType") or "").lower()
                wsid = d.get("workspaceId")
                if et not in ("collection", "environment", "workspace") and wsid:
                    # extensibleCollection included on purpose: its id is not
                    # fetchable directly, only reachable via the workspace.
                    strong.setdefault(wsid, {
                        "entityType": "workspace", "id": wsid, "workspaceId": wsid,
                        "name": d.get("workspaceName"),
                        "publisherHandle": d.get("publisherHandle"),
                    })
        log(f"[{i}/{len(queries)}] {q!r} -> {len(docs)} rows, "
            f"{s_count} match [scope]  (index totals: "
            f"{ {k: v for k, v in total.items() if v} })")
        time.sleep(API_DELAY)

    log(f"\n[+] candidates: {len(strong)} in-scope, {len(weak)} token-only")
    order = list(strong.values())
    if args.include_weak:
        order += list(weak.values())
    elif weak:
        log(f"    [i] {len(weak)} token-only candidates NOT fetched "
            f"(use --include-weak to fetch them)")

    hits = []
    fetched = 0
    queue = list(order)
    done = set()
    while queue:
        d = queue.pop(0)
        key = f"{(d.get('entityType') or '').lower()}:{d.get('id')}"
        if key in done:
            continue
        done.add(key)
        if budget.exhausted():
            budget.truncated = True
            log(f"[!] budget spent after {fetched} fetches -- "
                f"{len(queue) + 1} candidate(s) NOT fetched")
            break
        if args.max_fetch and fetched >= args.max_fetch:
            log(f"    [!] --max-fetch {args.max_fetch} reached -- "
                f"{len(queue) + 1} candidate(s) NOT fetched")
            budget.truncated = True
            break
        h, children = fetch_and_scan(d, scope, ownership)
        fetched += 1
        time.sleep(API_DELAY)
        if h:
            hits.append(h)
        for c in children:
            if f"{c['entityType']}:{c['id']}" not in done:
                queue.append(c)

    # -- Fern: the surface that actually held the credentials in the real case.
    log(f"\n[+] Fern docs sweep over {len(teams)} team handle(s)")
    for handle in teams:
        if budget.exhausted():
            budget.truncated = True
            log(f"[!] budget spent -- Fern sweep incomplete, "
                f"handles after {handle!r} NOT checked")
            break
        log(f"  [fern] {handle}")
        pages, st = fern_sweep(handle, scope, budget,
                               max_pages=args.max_fern_pages,
                               max_indexes=args.max_fern_indexes)
        for pg in pages:
            ok, term = in_scope(pg["text"], scope)
            if not ok:
                continue
            f = scan_text(pg["text"], pg["kind"])
            if not f:
                continue
            hosts = extract_hosts(pg["text"])
            maybe_validate(f, hosts, ownership)
            hits.append(record(pg["kind"], pg["url"], pg["url"].rsplit("/", 1)[-1],
                               handle, pg["url"], f, "public", term, hosts))
            log(f"      !! {len(f)} finding(s) in {pg['url']}")

    new_hits = [h for h in hits if hit_key(h) not in seen] if prev else hits
    return finish(args, stem, queries, totals, hits, new_hits, budget, teams)


def fetch_and_scan(doc, scope, ownership):
    """Returns (hit_or_None, child_candidates)."""
    et   = (doc.get("entityType") or "").lower()
    oid  = doc.get("id")
    name = doc.get("name")
    pub  = doc.get("publisherHandle")
    extra = []

    if et == "collection":
        st, obj = fetch_collection(oid)
        url = f"{API_BASE}/collection/{oid}?populate=true"
    elif et == "environment":
        st, obj = fetch_environment(oid)
        url = f"{API_BASE}/environment/{oid}"
    elif et == "workspace":
        wsid = doc.get("workspaceId") or oid
        st, obj = fetch_workspace(wsid)
        url = f"{API_BASE}/workspace/{wsid}"
        if st == 200:
            extra, unresolved = workspace_children(obj)
            if unresolved:
                log(f"    [!] {len(unresolved)} workspace dependency id(s) are not "
                    f"fetchable by any known route -- NOT scanned: "
                    f"{unresolved[:3]}{' ...' if len(unresolved) > 3 else ''}")
            time.sleep(API_DELAY)
            # Workspace globals are a real secret store and are readable here.
            gst, gobj = fetch_globals(wsid)
            if gst == 200:
                obj = {"workspace": obj, "globals": gobj}
    else:
        hs = handles_of(doc)
        log(f"    [skip] {et} {oid} -- not individually fetchable"
            + (f"; handle(s) {hs} queued for the Fern sweep" if hs else ""))
        return None, extra

    state = existence(st, obj)
    if state != "public":
        # 'exists_private' is evidence, not nothing: an exposure that has been
        # CLOSED. Recorded so a vanished leak is visible instead of forgotten.
        log(f"    {et} {oid} -> {state}")
        if state == "exists_private":
            return record(et, oid, name, pub, url, [], state, None, []), extra
        return None, extra

    blob = json.dumps(obj, ensure_ascii=False)
    ok, term = in_scope(blob, scope)
    if not ok:
        log(f"    {et} {oid} -> public but no [scope] term in body (token match, dropped)")
        return None, extra
    findings = dedupe(scan_document(obj, et))
    hosts = extract_hosts(blob)
    maybe_validate(findings, hosts, ownership)
    log(f"    {et} {oid} -> public, scope={term!r}, {len(findings)} finding(s)"
        + (f", {len(extra)} child object(s)" if extra else ""))
    return record(et, oid, name, pub, url, findings, "public", term, hosts), extra


def finish(args, stem, queries, totals, hits, new_hits, budget, teams):
    payload = {
        "meta": {
            "started": now_iso(), "source_file": args.file,
            "queries": len(queries), "teams_swept": teams,
            "partial": budget.truncated, "stopped_at_query": budget.stopped_at,
            "elapsed_s": int(budget.spent()), "index_totals": totals,
            "note": "index_totals are reported only. meta.total counts objects the "
                    "serving layer refuses to return and is never used as an oracle.",
        },
        "hits": hits,
    }
    if not args.unmask:
        for h in payload["hits"]:
            for f in h["findings"]:
                f.pop("_raw", None)
    p = out_path(stem)
    p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    log("\n" + "=" * 68)
    if budget.truncated:
        log("[!] PARTIAL SWEEP -- coverage incomplete. This is NOT a clean result.")
    log(f"[+] {len(hits)} object(s) with findings | {len(new_hits)} NEW")
    log(f"    output: {p}")
    if not args.unmask:
        log("    values masked; re-run with --unmask to write raw values "
            "(output dir is gitignored)")
    for h in new_hits:
        log(f"\n  NEW [{h['kind']}] {h.get('name') or h['id']} "
            f"(publisher {h.get('publisher')}) [{','.join(h['severities'])}]")
        log(f"       {h['url']}")
        for f in h["findings"]:
            log(f"       - {f['severity']} {f['detector']} @ {f['path']} -> {f['masked']}"
                + (f"  [{f.get('liveness')}]" if f.get("liveness") else ""))
    log("=" * 68)

    hook = os.environ.get("SLACK_WEBHOOK")
    if hook and (new_hits or budget.truncated):
        if slack_post(hook, slack_summary(new_hits, budget, len(queries), stem)):
            log("[+] Slack notified")
    elif hook:
        log("[~] nothing new -- Slack stays silent")
    return 2 if new_hits else 0


# -- Self-test: a positive control per stage ------------------------------------
#
# This tool is a silent-zero machine. A Cloudflare 403, a changed /_api path, a
# forgotten ?populate=true, or a detector that never fires all produce exactly
# the same output as 'no leaks': nothing. Every stage that can return zero gets
# a control that MUST return non-zero, so a broken stage fails loudly instead of
# reporting a clean estate.

FIXTURE = Path(__file__).parent / "fixtures" / "leaky_collection.json"


def selftest():
    results = []

    def check(name, ok, detail=""):
        results.append((name, ok, detail))
        log(f"  [{'OK ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))

    log("[*] self-test: positive control per stage\n")

    # 1. Detector, offline. Must fire on the bundled fixture.
    if not FIXTURE.exists():
        check("detector fixture present", False, f"missing {FIXTURE}")
    else:
        found = dedupe(scan_document(json.loads(FIXTURE.read_text(encoding="utf-8")),
                                     "fixture"))
        dets = {f["detector"] for f in found}
        check("detector: TIER1 fires", "aws_access_key" in dets and "jwt" in dets,
              f"{sorted(d for d in dets if not d.startswith('cred_field'))}")
        check("detector: TIER2 fires in credential fields",
              any(d.startswith("cred_field:client_secret") for d in dets)
              and any(d.startswith("cred_field:password") for d in dets),
              f"{sorted(d for d in dets if d.startswith('cred_field'))}")
        check("detector: placeholders suppressed",
              not any("PLACEHOLDER" in f["masked"] for f in found)
              and all("{{" not in (f.get("_raw") or "") for f in found),
              f"{len(found)} findings total")

    # 2. Search transport. A query that must return rows.
    st, docs, total = search("stripe", ["runtime.collection"])
    check("search: HTTP 200", st == 200, f"HTTP {st}")
    check("search: canary returns rows (NOT just a total)", len(docs) > 0,
          f"{len(docs)} rows, total={ {k: v for k, v in total.items() if v} }")
    time.sleep(API_DELAY)

    # 3. Existence oracle. A fabricated id must be 'absent', not 'private'.
    st, obj = api_json(f"{API_BASE}/collection/"
                       "11111111-11111111-2222-4333-8444-555555555555?populate=true")
    check("existence oracle discriminates (fabricated id -> absent)",
          existence(st, obj) == "absent", f"HTTP {st} -> {existence(st, obj)}")
    time.sleep(API_DELAY)

    # 4. Collection fetch with ?populate=true must return request bodies, not
    #    just metadata. Without populate the API returns a 200 with no items.
    if docs:
        st, obj = fetch_collection(docs[0].get("id"))
        body = json.dumps(obj)
        check("collection fetch: HTTP 200", st == 200, f"HTTP {st}")
        reqs = (obj.get("data") or {}).get("requests")
        check("collection fetch: populate=true returns request bodies",
              isinstance(reqs, list) and len(reqs) > 0,
              f"{len(body)} bytes, requests="
              f"{len(reqs) if isinstance(reqs, list) else None}")
        time.sleep(API_DELAY)

    # 5. Environment fetch -- the plaintext-values surface.
    st, envs, _ = search("token", ["runtime.environment"])
    time.sleep(API_DELAY)
    if envs:
        st, env = fetch_environment(envs[0].get("id"))
        check("environment fetch: HTTP 200", st == 200, f"HTTP {st}")
        check("environment fetch: values[] present",
              isinstance((env.get("data") or env).get("values"), list),
              f"env {envs[0].get('id')}")
        time.sleep(API_DELAY)
    else:
        check("environment search returns rows", False, "0 rows")

    # 6. Fern transport. A tenant 404 is a BLIND oracle -- real and fabricated
    #    tenants return byte-identical 404s -- so control the transport instead.
    st, _, raw = _open("https://docs.buildwithfern.com/llms.txt",
                       headers={"Accept": "text/plain,*/*"})
    check("fern transport reachable", st == 200 and not looks_like_html(raw),
          f"HTTP {st}, {len(raw)} bytes")
    fpages = fern_pages_from_index(raw, "docs") if st == 200 else []
    check("fern index parsing finds pages on a real tenant", len(fpages) > 0,
          f"{len(fpages)} .md links")
    if fpages:
        time.sleep(FERN_DELAY)
        sp, _, body = _open(fpages[0], headers={"Accept": "text/plain,*/*"})
        check("fern page fetch returns markdown, not an HTML shell",
              sp == 200 and not looks_like_html(body),
              f"HTTP {sp}, {len(body)}b from {fpages[0][:60]}")
    st_o, _, raw_o = _open("https://docs.buildwithfern.com/openapi.json",
                           headers={"Accept": "application/json,*/*"})
    check("fern openapi HTML-shell trap still detected",
          st_o != 200 or looks_like_html(raw_o) or raw_o.lstrip().startswith("{"),
          f"HTTP {st_o}, html_shell={looks_like_html(raw_o)}")

    # 7. Informational: the python-UA 403 trap. Not a failure either way.
    req = urllib.request.Request(
        PROXY_URL,
        data=json.dumps({"service": "search", "method": "POST", "path": "/search-all",
                         "body": {"queryIndices": ["runtime.collection"],
                                  "queryText": "stripe", "size": 5, "from": 0,
                                  "domain": "public"}}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            ua_status = r.status
    except urllib.error.HTTPError as e:
        ua_status = e.code
    except Exception:                                        # noqa: BLE001
        ua_status = 0
    log(f"  [i  ] default-UA probe -> HTTP {ua_status} "
        f"({'403 trap still live, browser UA required' if ua_status == 403 else 'trap not reproduced today'})")

    # 8. Credentials, if configured.
    key = os.environ.get("POSTMAN_API_KEY")
    if key:
        st, _, _ = _open("https://api.postman.com/me", headers={"X-Api-Key": key})
        check("POSTMAN_API_KEY valid", st == 200, f"HTTP {st}")
    else:
        log("  [i  ] POSTMAN_API_KEY unset -- skipping own-asset audit control")
    if os.environ.get("SLACK_WEBHOOK"):
        log("  [i  ] SLACK_WEBHOOK set (not posted by --selftest)")

    failed = [n for n, ok, _ in results if not ok]
    log("\n" + "=" * 68)
    if failed:
        log(f"[FAIL] {len(failed)}/{len(results)} control(s) failed: {failed}")
        log("       Do NOT trust a zero result from this run.")
        hook = os.environ.get("SLACK_WEBHOOK")
        if hook:
            slack_post(hook, ":rotating_light: *Postman leak monitor BROKEN* — "
                             f"self-test failed: {', '.join(failed)}. "
                             "A zero result today means nothing.")
    else:
        log(f"[OK] all {len(results)} controls passed")
    log("=" * 68)
    return 1 if failed else 0


# -- CLI -----------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description="CTI monitor for leaked secrets in the public Postman API Network",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("-f", "--file", help="dork file (sections: queries/scope/teams)")
    ap.add_argument("--selftest", action="store_true",
                    help="run a positive control per stage and exit")
    ap.add_argument("--max-minutes", type=int, default=45, metavar="N",
                    help="wall-clock budget; a truncated sweep is labelled PARTIAL "
                         "(default 45, 0 = unlimited)")
    ap.add_argument("--max-fetch", type=int, default=120, metavar="N",
                    help="cap on objects fetched per run (default 120, 0 = unlimited)")
    ap.add_argument("--max-fern-pages", type=int, default=60, metavar="N",
                    help="cap on Fern doc pages fetched per team (default 60)")
    ap.add_argument("--max-fern-indexes", type=int, default=25, metavar="N",
                    help="cap on nested Fern section indexes crawled per team "
                         "(default 25); Fern llms.txt is hierarchical")
    ap.add_argument("--include-weak", action="store_true",
                    help="also fetch candidates whose search metadata does NOT "
                         "contain a [scope] term (slow, noisy, better recall)")
    ap.add_argument("--resume", type=int, default=0, metavar="N",
                    help="skip the first N queries")
    ap.add_argument("--no-diff", action="store_true",
                    help="report every finding, not just new ones")
    ap.add_argument("--unmask", action="store_true",
                    help="write raw secret values to the output JSON "
                         "(the output dir is gitignored; Slack stays masked)")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.file:
        ap.error("-f/--file is required (or use --selftest)")
    return sweep(args)


if __name__ == "__main__":
    sys.exit(main())
