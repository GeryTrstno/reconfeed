# ReconFeed security self-assessment

**Target:** the live deployment (Cloudflare Worker API + PWA behind Cloudflare Access) and this repository.
**Date:** 2026-12-12, remediation verified 2026-12-14.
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

## Not covered

- Authenticated DAST of the API (would need an Access session).
- Cloudflare-managed components (Access login flow, TLS, `CF_Authorization` cookie), which are outside the application's code.
