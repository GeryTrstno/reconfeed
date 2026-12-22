# ReconFeed security self-assessment

**Target:** the live deployment (Cloudflare Worker API + PWA behind Cloudflare Access) and this repository.
**Date:** 2026-12-12, remediation verified 2026-12-14. Phase 4 code reviewed 2026-12-22.
**Type:** authorized self-assessment of my own asset: white-box source review plus non-intrusive, unauthenticated black-box checks against the live host. No DoS, fuzzing, or brute force.
**Assessor:** the repository owner, with AI-assisted code review (Claude).

## Result

No Critical or High issues. The two concerns that matter most for this design, SQL injection and a Cloudflare Access bypass, were not found. One Medium and several Low findings were fixed in [PR #1](https://github.com/GeryTrstno/reconfeed/pull/1) and in the Sprint 1 hardening PR.

| # | Severity | Finding | Status |
|---|---|---|---|
| F1 | Medium | Stored XSS via unvalidated URL scheme (`javascript:`) on feed item links | Fixed: scheme allowlist at ingest (`models.safe_url`) and at render (`safeHref`), plus CSP |
| F2 | Low–Medium | No CSP or security headers on the HTML shell (static assets bypass the Worker) | Fixed: `web/public/_headers` (strict CSP, `frame-ancestors 'none'`, nosniff, HSTS) |
| F3 | Low | Telegram digest: incomplete HTML escaping, no URL-scheme check | Fixed: full escaping + same URL allowlist, unit-tested |
| F4 | Low | `AUTH_DISABLED` could switch off auth if set in production | Fixed: honoured only while Access is not configured (fail closed) |
| F5 | Low | `/api/digest/test` lets an authenticated session spam the Telegram chat | Fixed: limited to once per minute |
| F6 | Info | Single-tenant shared state; safety relies on the Access policy staying owner-only | Accepted by design, documented |
| F7 | Info | No app-level CSRF control beyond SameSite + CORS preflight | Fixed: state-changing routes require an `X-ReconFeed` header |
| — | Info | No HSTS on responses | Fixed in PR #1 |

## Attack surface

```
Internet ──► Cloudflare Access (email OTP / SSO) ──► Worker
                                                    ├─ /api/*  Hono API, verifies the Access JWT itself
                                                    └─ /*      static PWA (Workers Assets, _headers)
GitHub Actions (fetchers) ──► D1 REST API (token scoped to D1 edit)
Third-party feeds (RSS, NVD, GHSA, KEV, …) ──► fetcher ──► D1 ──► UI   ← untrusted content path
```

The interesting trust boundary is the last line: every title, summary and URL comes from external feeds, so feed content is treated as attacker-controlled.

## F1: stored XSS through feed links (Medium)

**Path:** `fetcher/reconfeed/sources/rss.py` → D1 → `/api/items` → `ItemCard.tsx`.

The RSS fetcher stored each entry's `<link>` verbatim, and the card rendered it as `<a href={item.url}>`. React escapes text but does not block `javascript:` URLs in `href`. A malicious or compromised feed entry with a `javascript:` or `data:text/html` link would therefore run script in the app's origin, with the owner's Access session, on click.

**Why Medium:** it needs a poisoned entry in an ingested feed and a click from the single authenticated user.

**Fix (defense in depth):**
1. `Item.__post_init__` passes every URL through `safe_url()`, so all sources are covered in one place and only `http`/`https` survive ingest.
2. The UI renders links through `safeHref()`; anything else becomes a non-navigating element.
3. A strict CSP (`script-src 'self'`) blocks `javascript:` navigation even if both checks were bypassed.

## Confirmed strengths

- **No SQL injection.** All D1 queries are parameterized. Category and sort are allowlisted, numbers are clamped, list filters are deduplicated and capped. Search input is reduced to quoted FTS5 prefix tokens, so FTS operators cannot be injected. Filters are tested against real SQLite (`web/test/query.sqlite.test.ts`).
- **No Access bypass.** Live checks: `/`, `/api/items`, `/.env`, `/.git/config` and `/wrangler.jsonc` all redirect to the Access login. A forged `Cf-Access-Jwt-Assertion` (`alg:none`) is ignored at the edge. Inside the Worker, the JWT is verified again (RS256 via the team JWKS, issuer and audience), and the API fails closed until both values are configured (`web/test/auth.test.ts`).
- **No unsafe DOM sinks.** No `dangerouslySetInnerHTML`, `innerHTML` or `eval`; summaries are stripped to plain text at ingest.
- **CI hardening.** Least-privilege `permissions`, `workflow_dispatch` input passed through env and regex-validated, actions pinned to commit SHAs, secret scanning (gitleaks) on the full history, CodeQL, Dependabot.

## Phase 4 review (2026-12-22)

Self-review of the code added in Phase 4, before the merge. The new data it handles is a client's scan output, which is more sensitive than anything stored before, and two new places where foreign text ends up outside the UI: exported reports and commands to copy.

| Area | Risk | Control |
|---|---|---|
| Scan text of a client | Leaves the device, or ends up in the public demo | Parsed and matched in the browser; `/api/kb/match` accepts product names only. Stored only on "Simpan", in the private database. The demo export has no code path to `engagement`, `saved_view` or `bounty_follow`, and `test_demo_files_carry_public_data_only` checks its files |
| Watchlist | An event of kind `critical` exists only for watchlist matches, so publishing it would reveal the terms | Left out of the demo export, tested |
| Commands to copy (nuclei, Metasploit, searchsploit) | Command injection through a feed or through host names, which the scanned side controls (reverse DNS) | Built only from ids and paths that match an allowlist; targets only as plain `host:port` (`web/test/phase4.ui.test.ts`) |
| Markdown and CSV export | Markup or spreadsheet formulas in CVE names and banners | Escaped; cells that start with `=`, `+`, `-` or `@` are quoted |
| Stored engagements | Oversized or malformed input, later rendered and sent to Telegram | Size limits, known fields only (`cleanComponents`), HTML-escaped in messages |
| New queries | SQL injection | Numbered parameters throughout; the text of a saved filter goes through the same parser as the URL |
| Telegram alerts | Flooding the chat | One message per run at most, repeated items are remembered, the test button works once a minute |

Accepted: a saved engagement is readable by whoever passes Cloudflare Access and by whoever holds the D1 token. For work under an NDA, use *Cek Stack* without saving, or delete the engagement afterwards.

## Not covered

- Authenticated DAST of the API (would need an Access session).
- Cloudflare-managed components (Access login flow, TLS, `CF_Authorization` cookie), which are outside the application's code.
