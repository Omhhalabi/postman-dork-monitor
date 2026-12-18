#!/usr/bin/env python3
"""
Offline assertions for postman_dorks.py. No network, no credentials.

A broken monitor does not crash -- it quietly reports a clean estate for ever.
Each assertion below covers one way that happens, and each has been shown to
fail when its fix is reverted. A test that has only ever passed is not evidence.

    python3 test_postman_dorks.py
"""
import json
import sys
from pathlib import Path

import postman_dorks as pd

HERE = Path(__file__).parent
FIXTURE = HERE / "fixtures" / "leaky_collection.json"
FERN_MD = HERE / "fixtures" / "fern_page.md"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [OK ] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" -- {detail}" if detail else ""))


doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
found = pd.dedupe(pd.scan_document(doc, "collection"))
dets = {f["detector"] for f in found}
raws = [f.get("_raw", "") for f in found]

print("\n-- detectors: planted positives must fire --")

# 1. TIER1 anywhere in the document.
check("TIER1 finds the AWS key in a header value", "aws_access_key" in dets, sorted(dets))

# 2. TIER1 inside a {key,value} auth pair.
check("TIER1 finds the JWT in auth.bearer[].value", "jwt" in dets, sorted(dets))

# 3. TIER2 in a credential-named field. The real leak was a 40-char Passport
#    secret -- shaped like nothing, so only the FIELD NAME identifies it.
check("TIER2 finds client_secret by field name",
      "cred_field:client_secret" in dets, sorted(dets))

# 4. TIER2 must not be gated on entropy. The real staff password was a common
#    default pattern; an entropy threshold alone would have dropped it.
check("TIER2 finds a low-entropy password", "cred_field:password" in dets,
      f"entropy={pd.shannon('Passw0rd@2026'):.2f}")

print("\n-- detectors: planted negatives must NOT fire --")

# 5. {{var}} placeholders. Collections are full of them; firing here buries
#    every real finding under noise on the first run.
check("{{placeholder}} values suppressed",
      not any("{{" in r for r in raws), [r for r in raws if "{{" in r])

# 6. Empty strings. Publishers who blank a value leave the key behind.
check("empty values suppressed", all(r.strip() for r in raws))

# 7. <angle>, your_x_here and xxxxx conventions.
check("documentation placeholders suppressed",
      not any(r in ("your_password_here", "<client_secret>", "xxxxxxxxxxxx")
              for r in raws), [r for r in raws if "your_" in r or r.startswith("<")])

# 8. THE TIER2 SCOPING ASSERTION. A UUID in request_id is indistinguishable from
#    a real key by shape and entropy. Running TIER2 over the whole document
#    instead of credential-named fields only makes every collection a finding.
check("UUID in a non-credential field does not fire",
      "3f2504e0-4f89-11d3-9a0c-0305e82c3301" not in raws)

# 9. base_url is not a credential even though it is a {key,value} pair.
check("base_url does not fire", "https://api.example.com" not in raws)

print("\n-- is_placeholder directly --")

# Pinned individually because the fixture alone left the low-alphabet branch
# untested: a mutation that deleted it kept all other assertions green.
check("low-alphabet value is a placeholder", pd.is_placeholder("abababababab"))
check("repeated-char value is a placeholder", pd.is_placeholder("xxxxxxxxxxxx"))
check("templated value is a placeholder", pd.is_placeholder("Bearer {{access_token}}"))
check("filler words are a placeholder", pd.is_placeholder("your_password_here"))
check("angle placeholder is a placeholder", pd.is_placeholder("<client_secret>"))
# ...and the other side: real secrets must survive every one of those branches.
check("a low-entropy real password is NOT a placeholder",
      not pd.is_placeholder("Passw0rd@2026"))
check("a 40-char secret is NOT a placeholder",
      not pd.is_placeholder("a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1"))
check("a real JWT is NOT a placeholder",
      not pd.is_placeholder("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dBjftJeZ4CVPmB92K27u"))

print("\n-- Fern text surface --")

fern = pd.scan_text(FERN_MD.read_text(encoding="utf-8"), "fern_page")
fdets = {f["detector"] for f in fern}
fraws = [f.get("_raw", "") for f in fern]
# The real credentials were on Fern, not in the Postman API. A JSON-only
# scanner reads the rendered markdown as prose and finds nothing.
check("scan_text finds client_secret in a rendered example body",
      "cred_field:client_secret" in fdets, sorted(fdets))
check("scan_text finds the credential in a curl -d flag",
      any("a7f3c9e2" in r for r in fraws))
check("scan_text suppresses placeholders in prose",
      not any("{{" in r or r == "your_password_here" for r in fraws),
      [r for r in fraws if "{{" in r])

print("\n-- real internal schema (data.requests[], raw string blobs) --")

# /_api/collection returns Postman's INTERNAL schema, not Collection v2.1.
# `headers` is a raw string and `rawModeData` is the whole body as ONE string,
# so neither carries a {key, value} pair for the field-name scoping to bite on.
# Verified against a live public collection on 2026-12-18. The structured
# scanner alone found NOTHING in either -- which is where the real leak was.
INTERNAL = HERE / "fixtures" / "internal_schema_collection.json"
idoc = json.loads(INTERNAL.read_text(encoding="utf-8"))
ifound = pd.dedupe(pd.scan_document(idoc, "collection"))
idets = {f["detector"] for f in ifound}
iraws = [f.get("_raw", "") for f in ifound]

check("client_secret inside rawModeData is found",
      any("a7f3c9e2" in r for r in iraws), sorted(idets))
check("password inside rawModeData is found",
      "Passw0rd@2026" in iraws, iraws)
check("credential inside the raw `headers` string is found",
      any("8f14e45f" in r for r in iraws), iraws)
check("templated values in raw blobs stay suppressed",
      not any("{{" in r or r == "your_password_here" for r in iraws),
      [r for r in iraws if "{{" in r])
check("empty internal variable does not fire", all(r.strip() for r in iraws))

print("\n-- team handle harvesting --")

# A team row carries publicHandle and NOT publisherHandle. Harvesting only the
# latter made a real sweep fetch nothing and report a clean estate while six
# in-scope staff teams sat unchecked.
check("publicHandle is harvested from a team row",
      pd.handles_of({"entityType": "team", "publicHandle": "acme-dev-team-1",
                     "publisherHandle": None}) == ["acme-dev-team-1"],
      pd.handles_of({"entityType": "team", "publicHandle": "acme-dev-team-1"}))
check("publisherHandle is still harvested from a collection row",
      pd.handles_of({"entityType": "collection", "publisherHandle": "someteam"})
      == ["someteam"])
check("both are harvested when both are present",
      pd.handles_of({"publisherHandle": "a", "publicHandle": "b"}) == ["a", "b"])
check("a row with no handle yields none", pd.handles_of({"entityType": "request"}) == [])
check("blank handles are ignored",
      pd.handles_of({"publisherHandle": "  ", "publicHandle": ""}) == [])

print("\n-- fern index parsing / HTML-shell gate --")

LLMS = """# Example Docs
- [Login](https://acme.docs.buildwithfern.com/api-reference/ws/auth/login.md)
- [Get token](https://acme.docs.buildwithfern.com/api-reference/ws/auth/token.md)
- dupe: https://acme.docs.buildwithfern.com/api-reference/ws/auth/login.md
"""
pg = pd.fern_pages_from_index(LLMS, "acme")
check("llms.txt absolute links parsed", len(pg) == 2, pg)
check("llms.txt links de-duplicated", len(set(pg)) == len(pg))

# Real Fern llms.txt is HIERARCHICAL -- most entries point at a nested
# /llms.txt section index, not a .md page. Collecting only .md links returned
# 0 pages for alpacamarkets (19 KB index, 102 section indexes) and 2 for
# hostinger-api (21 KB, 124). Following one level found 92 pages on the first.
NESTED = """# Alpaca API Docs
- For section-specific indexes, append `/llms.txt` to any section URL
## Docs
- [ws](https://acme.docs.buildwithfern.com/api-reference/ws/llms.txt)
- [Stock](https://acme.docs.buildwithfern.com/api-reference/ws/market-data/stock/llms.txt)
- [About](https://acme.docs.buildwithfern.com/api-reference/ws/about-us.md)
"""
npages, nidx = pd.fern_links(NESTED, "acme")
check("nested section indexes are separated from pages", len(nidx) == 2, nidx)
check("a .md page alongside indexes is still collected",
      npages == ["https://acme.docs.buildwithfern.com/api-reference/ws/about-us.md"],
      npages)
check("an llms.txt URL is never treated as a page",
      not any(u.endswith("llms.txt") for u in npages), npages)

REL = "- [Login](/api-reference/ws/auth/login.md)\n- [Me](/api-reference/ws/me.md)\n"
rp = pd.fern_pages_from_index(REL, "acme")
check("relative links fall back to absolute",
      rp == ["https://acme.docs.buildwithfern.com/api-reference/ws/auth/login.md",
             "https://acme.docs.buildwithfern.com/api-reference/ws/me.md"], rp)
check("an index with no links yields none", pd.fern_pages_from_index("nothing", "a") == [])

# Fern answers /openapi.json with 200 + an HTML shell when there is no spec.
# Storing that as "the OpenAPI spec" is the catch-all-200 trap.
check("HTML shell detected by doctype", pd.looks_like_html("<!DOCTYPE html><html>"))
check("HTML shell detected by <head>", pd.looks_like_html("\n  <html lang=en><head>"))
check("real JSON is not an HTML shell", not pd.looks_like_html('{"openapi":"3.0.0"}'))
check("markdown is not an HTML shell", not pd.looks_like_html("# Login\n\nSome text"))

print("\n-- diff identity --")

# 10. The clean-yesterday-dirty-today case. Keyed on object id alone, a
#     collection triaged clean stays 'seen' for ever, including the day its
#     owner pastes a live token into it.
base = pd.findings_hash(found)
plus = pd.findings_hash(found + [{"detector": "aws_access_key", "path": "item[9]",
                                  "masked": "AKIA...[20 chars sha256:deadbeefca]"}])
check("findings_hash changes when a new secret appears", base != plus)

# 11. ...but must not churn on ordering, or every run re-alerts everything.
check("findings_hash is order-independent",
      pd.findings_hash(found) == pd.findings_hash(list(reversed(found))))

check("findings_hash of nothing is stable", pd.findings_hash([]) == pd.findings_hash([]))

print("\n-- workspace fan-out --")

# A request row is a pointer, not a fetchable object. Without the pivot to its
# workspace, a public request whose URL IS your host -- the strongest signal the
# search can give -- was dropped in silence. Caught by an end-to-end dry run,
# which reported "1 match [scope]" and then zero findings.
# Ids must be in the {ownerId}-{uuid} form /_api can actually fetch. The
# earlier version of this test used "c-1"/"e-1", which the uid filter correctly
# rejects -- the test data was wrong, not the filter.
C1 = "10000001-11111111-1111-1111-1111-111111111111"
C2 = "10000001-22222222-2222-2222-2222-222222222222"
E1 = "10000001-33333333-3333-3333-3333-333333333333"
M1 = "10000001-44444444-4444-4444-4444-444444444444"
ws = {"data": {"id": "ws-1", "publisherHandle": "someteam",
               "collections": [{"id": C1, "name": "Core"}, {"id": C2}],
               "environments": [{"id": E1, "name": "prod"}],
               "mocks": [{"id": M1}], "monitors": [],
               "name": "My Workspace", "unrelated": ["not", "dicts"]}}
UIDS = sorted([C1, C2, E1, M1])
kids, unres = pd.workspace_children(ws)
kinds = sorted({k["entityType"] for k in kids})
check("fan-out finds collections and environments",
      kinds == ["collection", "environment", "mock"], kinds)
check("fan-out returns every fetchable child id",
      sorted(k["id"] for k in kids) == UIDS, sorted(k["id"] for k in kids))
check("fan-out ignores non-dict lists", all(isinstance(k["id"], str) for k in kids))
check("fan-out survives a missing/renamed key", pd.workspace_children({}) == ([], []))

# dependencies carries BARE ID STRINGS, not dicts -- the live shape. The first
# version of this function looked only at top-level lists of dicts and returned
# zero children for every real workspace.
dep = {"data": {"id": "ws-1", "dependencies": {
    "extensibleCollections": ["6b1c8e0ae11c037240f06256"],
    "collections": ["10000001-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"],
    "globals": ["a51d3003-c03b-4aa7-8fd6-0ba93fcb99db"]}}}
dkids, dunres = pd.workspace_children(dep)
check("dependencies bare-string ids are picked up",
      [k["id"] for k in dkids] == ["10000001-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"],
      [k["id"] for k in dkids])
# Probed live: /_api/collection/{24-hex} -> 400, /extensible-collection -> 404.
# Reported, never queued, so the gap stays visible instead of 404ing every run.
check("unfetchable ObjectId-style ids are reported, not queued",
      dunres == ["collection:6b1c8e0ae11c037240f06256"], dunres)
check("globals is not queued as a child (fetched via its own endpoint)",
      not any("a51d3003" in k["id"] for k in dkids))

print("\n-- scope filter (the tokenisation trap) --")

# 12. Postman's queryText ignores quotes and dots: "cc.example.com" matches
#     cc / example / com and returns Vonage, Meta and Salesforce. Without a
#     literal re-filter on the FETCHED document the tool reports hundreds of
#     unrelated workspaces as exposures.
vonage = json.dumps({"name": "Vonage Contact Centre APIs",
                     "url": "https://api.vonage.com/cc/v1/legal"})
ok, term = pd.in_scope(vonage, ["example.com", "exampleapp"])
check("token-only match is rejected", ok is False, term)

real = json.dumps({"name": "Core APIs", "url": "https://api.example.com/v2/login"})
ok, term = pd.in_scope(real, ["example.com", "exampleapp"])
check("literal scope match is accepted", ok is True and term == "example.com", term)

check("no scope terms means pass-through", pd.in_scope("anything", [])[0] is True)

print("\n-- existence oracle (403 vs 404) --")

# 13. A fabricated id returns 404 instanceNotFoundError; a real-but-private id
#     returns 403 forbiddenError. Collapsing them loses the ability to tell
#     'never existed' from 'exposure has been closed'.
check("403 forbiddenError -> exists_private",
      pd.existence(403, {"error": {"name": "forbiddenError"}}) == "exists_private")
check("404 instanceNotFoundError -> absent",
      pd.existence(404, {"error": {"name": "instanceNotFoundError"}}) == "absent")
check("200 -> public", pd.existence(200, {"data": {}}) == "public")
check("unexpected status is not silently 'absent'",
      pd.existence(500, {}).startswith("unknown_"))

print("\n-- ownership gate --")

own = ["*.example.com", "example.com"]
check("wildcard matches a subdomain", pd.host_is_owned("api.example.com", own))
check("wildcard matches the apex", pd.host_is_owned("example.com", own))
check("a third-party host is NOT owned", not pd.host_is_owned("api.acme-corp.com", own))
check("lookalike suffix is NOT owned", not pd.host_is_owned("notexample.com", own))
# Documented gap, asserted so it cannot regress into silently probing.
check("localhost is NOT owned (documented gap)",
      not pd.host_is_owned("localhost", own) and not pd.host_is_owned("127.0.0.1", own))

f = [{"detector": "x", "path": "p", "masked": "m"}]
pd.maybe_validate(f, ["api.acme-corp.com"], own)
check("third-party destination is never eligible for liveness",
      f[0]["liveness"].startswith("not_tested"), f[0]["liveness"])
f = [{"detector": "x", "path": "p", "masked": "m"}]
pd.maybe_validate(f, ["api.example.com"], own)
check("owned destination is eligible", f[0]["liveness"].startswith("eligible"),
      f[0]["liveness"])

print("\n-- dork file parsing --")

tmp = HERE / "fixtures" / "_tmp_dorks.txt"
tmp.write_text("# c\n[queries]\nalpha\nbeta\n\n[scope]\nexample.com\n"
               "[teams]\nsome-team\n", encoding="utf-8")
conf = pd.load_dorkfile(tmp)
tmp.unlink()
check("sections parse", conf.get("queries") == ["alpha", "beta"], conf)
check("scope section parses", conf.get("scope") == ["example.com"], conf)
check("teams section parses", conf.get("teams") == ["some-team"], conf)

print("\n-- masking --")

check("mask never contains the full value",
      "a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1" not in
      pd.mask("a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1"))
check("mask carries length and digest for correlation",
      "40 chars" in pd.mask("a" * 40) and "sha256:" in pd.mask("a" * 40))

print("\n" + "=" * 60)
print(f"{passed} passed, {failed} failed")
print("=" * 60)
sys.exit(1 if failed else 0)
