# postman-dork-monitor

Hunts your brand's leaked secrets in the **public Postman API Network**, scans what
it finds, and on every run after the first tells you only what is **new**.

Sibling of [github-dork-monitor](https://github.com/Omhhalabi/github-dork-monitor).
Same idea, completely different platform: Postman needs no credential, its search
is fuzzy rather than a dork language, and the secrets live somewhere the Postman
API will not show you.

> Only point this at assets you are authorised to monitor. The dork list in this
> repo is placeholders — put your own scope in it.

## The surface that matters

Postman's **"View docs site"** renders a public workspace to **Fern**, at
`<team>.docs.buildwithfern.com`. Fern serves a per-tenant `/llms.txt` index of
every endpoint, an `/openapi.json`, and **renders saved example request bodies in
full** — which is where OAuth client secrets, staff passwords and partner tokens
actually end up.

This is **not** `documenter.getpostman.com`, the legacy documenter that most
tooling still looks at. A monitor that only watches the Postman API misses the
highest-yield surface completely: in the case this tool was built from, the
Postman API returned `403` for the very collections whose credentials were
sitting in plain text on Fern.

Four surfaces, in order of yield:

| # | Surface | Endpoint |
|---|---|---|
| 4 | **Fern docs site** | `https://<team>.docs.buildwithfern.com/llms.txt`, `/openapi.json`, every `.md` page |
| 2 | Environments | `/_api/environment/{uid}` → `data.values[].value`, plaintext |
| 1 | Collections | `/_api/collection/{uid}?populate=true` |
| 3 | Workspaces + globals | `/_api/workspace/{id}`, `/_api/workspace/{id}/globals` |

Discovery is `POST /_api/ws/proxy` → `/search-all`. **No API key, no cookie, no
account.** `POSTMAN_API_KEY` is only useful for auditing what *you* have
published — `api.postman.com` cannot search the public network at all.

## Install

Python 3.9+. **No dependencies** — standard library only.

## Usage

```powershell
python3 postman_dorks.py --selftest
```

```powershell
python3 postman_dorks.py -f postman_dorks.txt
```

```powershell
python3 postman_dorks.py -f postman_dorks.txt --max-minutes 45 --include-weak
```

| Flag | Meaning |
|---|---|
| `-f`, `--file` | Dork file with `[queries]` / `[scope]` / `[teams]` sections. |
| `--selftest` | A positive control per stage. Run it before you trust a zero. |
| `--max-minutes` | Wall-clock budget, default 45. A truncated sweep is labelled `PARTIAL`. |
| `--max-fetch` | Cap on objects fetched per run, default 120. |
| `--max-fern-pages` | Cap on Fern pages per team, default 60. |
| `--max-fern-indexes` | Cap on nested Fern section indexes per team, default 25. |
| `--include-weak` | Also fetch candidates whose search metadata lacks a `[scope]` term. Slower, noisier, better recall. |
| `--resume N` | Skip the first N queries. |
| `--no-diff` | Report everything, not just what is new. |
| `--unmask` | Write raw secret values to the output JSON. Slack stays masked either way. |

Environment: `SLACK_WEBHOOK` (alerts on new findings only, silent otherwise),
`POSTMAN_API_KEY` (optional).

Exit codes: `0` nothing new, `2` new findings, `1` self-test failed.

Output goes to `Dorks Outputs/<dorkfile>_output_<timestamp>.json`; the next run
diffs against the most recent one automatically.

## Dork file

Postman search is **not** GitHub search. There are no field operators, and
`queryText` tokenises and ignores quotes and dots.

```
[queries]
targetbrand
api.example.com
public/api/appSignin

[scope]
example.com
targetbrand

[teams]
some-team-handle
```

- `[queries]` produce **candidates**.
- `[scope]` is what makes a candidate a **hit** — a literal substring that must
  appear in the *fetched* document.
- `[teams]` are swept directly, Fern included. Handles also accumulate
  automatically from `publisherHandle` on any scope hit.

`ownership.txt` (gitignored, see `ownership.txt.example`) lists hosts you own. A
credential is marked eligible for liveness testing only when the request that
would carry it targets one of them.

## What this tool will not do

It **classifies** credentials; it does not probe them. Findings that belong to
you are tagged `eligible:<host>`, everything else `not_tested:no_owned_destination`.
Probing a third party's key — a customer's AWS key in their own workspace — is
authenticating with someone else's credential, on a schedule, with nothing
covering it. Wire a site-specific prober into `maybe_validate()` if you want one.

Known gap, asserted in the tests so it cannot regress: a credential of yours
saved against `localhost` or `127.0.0.1` matches no ownership pattern, so it is
classified and never tested. The destination is the only ownership evidence this
tool has. Dev-tier leaks need manual triage.

## Measured traps

Every item below was verified against live Postman on 2026-12-18, and each one
produces *silence* rather than an error — which is why the self-test exists.

1. **`?populate=true` is mandatory.** Without it `/_api/collection/{uid}` returns
   `200` with metadata only — no requests, no headers, no bodies. A scanner built
   without it reports a clean estate for ever.
2. **The schema is Postman's internal one, not Collection v2.1.** It is
   `data.requests[]`, not `item[]`; `headers` is a **raw string**
   (`"Authorization: Bearer x"`) and `rawModeData` is the whole body as **one
   string**. Neither carries a `{key, value}` pair, so field-name scoping alone
   finds nothing in exactly the place the real leak was.
3. **Rate limiting returns `404`, not `429`,** on the collection endpoint —
   `instanceNotFoundError`. A diff monitor must not record that as "exposure
   removed". This tool re-checks before believing a deletion.
4. **A default `python-requests`/`urllib` User-Agent gets `403`.** A browser UA
   is required. The self-test probes this and reports whether the trap is live.
5. **`meta.total` is not an oracle.** Measured non-zero totals alongside an
   **empty** `data[]`, because the index counts objects the serving layer refuses
   to return. Never branch on a count; assert on rows.
6. **Relevance order can return zero rows where recency returns 25** for the same
   query. Every search is sent sorted by `updatedAt`.
7. **`queryText` tokenises and ignores quotes and dots.** `"cc.example.com"`
   matches `cc`/`example`/`com` and returns Vonage, Meta and Salesforce. Hence
   `[scope]`.
8. **Fern's `/openapi.json` answers `200` with an HTML SPA shell** when the tenant
   has no spec. Gate on the body, not the status.
9. **A Fern `404` is a blind oracle.** A real tenant and a fabricated one return a
   byte-identical 2028-byte `404` behind Cloudflare wildcard DNS. You cannot tell
   "no docs site" from "unpublished".
10. **`postman.com/<anything>/workspace/<anything>` returns an identical
    102500-byte SPA shell at `200`.** Never use a page load to confirm a fix.
11. **`403` vs `404` on `/_api` is a clean existence oracle.** Fabricated ids give
    `404 instanceNotFoundError`; real-but-private ids give `403 forbiddenError`
    with the model and owner resolved. The tool records `exists_private` so a
    *closed* exposure is visible rather than forgotten.
12. **Hard caps:** `size` ≤ 25, `from` ≤ 200, applied per index — about 225
    results per index per query. Narrow queries are mandatory. Rate limit is
    ~30 requests per rolling 60s per IP, with no `RateLimit-*` headers on
    `/_api/ws/proxy` (the retry epoch is in the 429 body).
13. **Fern's `llms.txt` is hierarchical.** Its own header says "For
    section-specific indexes, append `/llms.txt` to any section URL", and most
    entries point at a nested index rather than a `.md` page. Collecting only
    `.md` links yielded **0 pages** on a 19 KB index with 102 section indexes
    behind it, and 2 on a 21 KB one with 124. The tool crawls nested indexes,
    bounded by `--max-fern-indexes`, and logs every index and page it drops.
14. **A team row carries `publicHandle`, not `publisherHandle`** — the latter is
    null on `apinetwork.team` documents. Harvesting only `publisherHandle` meant
    in-scope team profiles were logged as "not individually fetchable" and their
    Fern docs sites were never checked: a run that fetched nothing and reported
    a clean estate. Found by running the tool against a real scope.
15. **Workspace `dependencies` holds bare id strings,** not objects, and its
    `extensibleCollections` ids are **not fetchable** by any known route
    (`/_api/collection/{id}` → 400, `/_api/extensible-collection/{id}` → 404).
    They are reported as unresolved, never queued.

## Self-check

```powershell
python3 test_postman_dorks.py
```

70 offline assertions, no network, no credentials. They cover the detector, the
placeholder suppressor, the scope filter, the existence oracle, the ownership
gate, the diff identity, Fern index parsing and the HTML-shell gate.

Eleven deliberate mutations were run against the suite and each was caught:
unscoping TIER2, disabling the scope filter, making `findings_hash`
order-dependent, removing each of the three placeholder branches, dropping the
nested-index collection, and removing the HTML-shell gate. Two mutations
initially survived: the low-alphabet branch, for which a direct assertion was
added, and an `llms.txt` guard that turned out to be unreachable dead code and
was deleted. A test that has only ever passed is not evidence.

`--selftest` adds 14 live controls: the search returns rows (not just a total),
`populate=true` returns request bodies, a fabricated id resolves as `absent`, an
environment returns `values[]`, and the whole Fern path — index parse, page
fetch, HTML-shell rejection — runs against a real tenant. Any failure exits `1`
and, if `SLACK_WEBHOOK` is set, says the monitor is broken, because a zero result
from a broken run means nothing.
