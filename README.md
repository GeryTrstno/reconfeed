<div align="center">

<img src="web/public/favicon.svg" width="72" alt="ReconFeed logo" />

# ReconFeed

**Personal security intelligence dashboard for pentesters.** It pulls CVEs, exploits, security news, bug bounty scopes, and CTF events from official APIs and RSS, ranks them by real-world risk and by *my* watchlist, and answers the question that starts every engagement: *which of these versions can I exploit today?*

Runs entirely on free tiers: **GitHub Actions + Cloudflare Workers + D1 + Access. Cost: $0/month.**

**[Try the read-only demo →](https://gerytrstno.github.io/reconfeed/)** (daily snapshot, no login) · [Check a sample stack](https://gerytrstno.github.io/reconfeed/#page=stack&id=1) · [This week's trends](https://gerytrstno.github.io/reconfeed/#page=trends)

[![ci](https://github.com/GeryTrstno/reconfeed/actions/workflows/ci.yml/badge.svg)](https://github.com/GeryTrstno/reconfeed/actions/workflows/ci.yml)
[![fetch](https://github.com/GeryTrstno/reconfeed/actions/workflows/fetch.yml/badge.svg)](https://github.com/GeryTrstno/reconfeed/actions/workflows/fetch.yml)
[![security](https://github.com/GeryTrstno/reconfeed/actions/workflows/security.yml/badge.svg)](https://github.com/GeryTrstno/reconfeed/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/GeryTrstno/reconfeed/badge)](https://scorecard.dev/viewer/?uri=github.com/GeryTrstno/reconfeed)

<img src="docs/screenshots/desktop.png" width="68%" alt="Desktop view" />&nbsp;<img src="docs/screenshots/mobile.png" width="24%" alt="Mobile view" />

</div>

---

## Why

As an offensive security engineer (web, mobile, and infra VAPT), I need to know within hours when a Fortinet edge device lands in CISA KEV, when a Laravel advisory drops, or when a public exploit appears. I don't want to find out days later from a newsletter. ReconFeed puts all of that in one place, highlights what is actually being exploited, and sends a short Telegram digest every morning at 07:00 WIB.

## Features

### Cek Stack: from scan output to exploitable CVEs

<img src="docs/screenshots/cek-stack.png" width="100%" alt="Cek Stack: an nmap scan on the left, matching CVEs with exploits on the right" />

- **Paste what you have**: `nmap -sV` (text, `-oG`, `-oX`), httpx, WhatWeb, WPScan, HTTP headers, `package.json`, `composer.json`, or a hand-written list. Scanner names are resolved to CPE products (`Apache httpd`, `IIS`, `vCenter`, `PAN-OS`), and Exchange builds to their CU.
- **Version matching that admits doubt**: every CVE is *affected*, *check the full version*, *check the distro patch*, or *unknown*, and what is not affected is left out. Fixed versions are only suggested on the same branch.
- **Ranked by what can be fired today**: CISA KEV, Metasploit modules (with rank and `check` support), nuclei templates, Exploit-DB, SSVC, EPSS, and unauthenticated network reach weigh more than a bare CVSS score. Commands for nuclei, Metasploit, and searchsploit are ready to copy.
- **Engagements**: save a client's stack, see what is new since the last visit, get a Telegram message when a new CVE or exploit matches, and export the findings as Markdown for the report or as CSV.
- **The scan stays in the browser**: it is parsed there, and only product names go to the API. The text is stored only when you save it.
- Backed by a knowledge base of about **40,000 CVEs** and 16,000 products: everything in CISA KEV, Metasploit, nuclei, and Exploit-DB (since 2010), plus CVEs since 2024 with CVSS ≥ 7 that are exploitable over the network without a victim's click.

### Feed

- **Escalations**: when an old CVE enters KEV, gets a Metasploit module, a nuclei template, or a public exploit, crosses 10% EPSS, or is marked as actively exploited by CISA, it returns to the top as unread, labelled with what changed. The history is in the detail panel.
- **CISA SSVC and affected versions**: exploitation status, automatable, technical impact, plus vulnerable ranges and fixed versions from CPE, CNA, and GitHub data. This matters since NVD stopped enriching every CVE in April 2026.
- **Saved filters**: any filter combination under a name, with a count of new matches and an optional Telegram alert.
- **CVE & advisories**: NVD API 2.0, CISA KEV, GitHub Security Advisories, Exploit-DB index, and FIRST EPSS, all merged into one record per CVE, plus vendor PSIRT advisories (Fortinet, Microsoft MSRC, Cisco) with their CVSS score and CVE ids.
- **Weaponization signals**: CVEs with a Metasploit module (exploit or auxiliary) or a ProjectDiscovery nuclei template are flagged, so "is there a ready-made exploit / detection check?" is answered at a glance when scoping an engagement.
- **CVE detail panel**: CVSS + vector, EPSS, KEV due date and required action, Metasploit modules and nuclei templates with direct links, affected products, CWE, references, and quick links to NVD, CVE.org, Exploit-DB and GitHub PoC search.
- **Risk-based highlighting**: an item counts as *critical* if CVSS ≥ 9, it is in KEV, or CISA marks it as actively exploited. Priority also weighs public exploits, SSVC, EPSS, and watchlist matches.
- **Watchlist**: vendors, products, and keywords (e.g. `Fortinet`, `Android`, `Laravel`), matched as whole words (`Go` does not hit `Google`). A new term is matched against every stored item right away, so old items are re-ranked instantly.
- **Security & tech news**: BleepingComputer, The Hacker News, Krebs, SecurityWeek, Dark Reading, PortSwigger Research, Project Zero, and Indonesian media (detikInet). Full list in [Data sources](#data-sources).

### Bug bounty and trends

- **Bug bounty catalogue**: about 900 public programs on HackerOne, Bugcrowd, Intigriti, and YesWeHack with rewards and in-scope targets. Search, follow, and copy targets or the root domains behind the wildcards for subdomain enumeration. A followed program's scope changes are ranked up and sent to Telegram; new wildcards and mobile apps are called out.
- **Weekly trends**: KEV entries, severe CVEs, and exploits per week over half a year, bug classes and products that are rising against their 8-week average, and what entered KEV or got an exploit this week. Every row leads to the matching items.

<img src="docs/screenshots/trends.png" width="100%" alt="Trends: weekly counts and rising bug classes" />

### Everything else

- **CTF events**: upcoming events from CTFtime, with WIB times, format, duration, and weight.
- **Bug bounty news**: new public programs and in-scope changes (added/removed targets) as feed items, plus bug bounty write-ups.
- **Security jobs**: pentest, red team, AppSec, cloud security, SOC/DFIR roles from Himalayas, Remote OK, and the monthly HN "Who is hiring?" thread, with salary and location.
- **Business & finance**: Indonesian markets and economy (CNBC Indonesia, Katadata, detikFinance) and Southeast Asian startups (Tech in Asia, e27).
- **Auto-tagging** (RCE, SQLi, SSRF, auth bypass, ransomware, supply chain, Android/iOS, funding, IPO, …) and full-text search (SQLite FTS5).
- **Advanced filters**: severity, CVSS range, EPSS minimum, CISA KEV, public exploit, source, tags (any of), and a custom date range (WIB). Active filters show as removable chips and live in the URL, so a filtered view can be bookmarked.
- **Story clustering**: the same story from several outlets (BleepingComputer, The Hacker News, SecurityWeek, …; CNBC Indonesia, Katadata, …) folds into one card with "+N sumber". Titles are compared by IDF-weighted overlap of word stems, so two write-ups of one zero-day merge while two different "Microsoft patches …" stories don't.
- **Read/unread, bookmarks**, "mark all read".
- **Source & feed health**: every RSS feed and job API records how many entries it returned and how old its newest one is, so a feed that silently stopped publishing (0 new items, no error) shows as *basi* in Settings and in the Telegram alert, instead of looking healthy.
- **Highlights panel** on wide screens: critical CVEs, upcoming CTFs, and watchlist hits at a glance.
- **Keyboard-driven**: `j`/`k` to move, `Enter` for details, `v` to open the source, `m` read, `b` bookmark, `/` search, `?` for help. Items that arrived since your last visit are marked *BARU*.
- **PWA**: installable on Android and iOS, dark UI, offline view of the last loaded feed, and a "new version available" prompt after each deploy. UI in Bahasa Indonesia.
- **Telegram**: a daily digest, alerts every 2 hours for escalations, engagements, saved filters, and followed programs (one message at most, silent at night), and source health alerts when a source keeps failing or fetching stops.
- **Security-assessed**: white-box + black-box self-assessment with every finding fixed. See [docs/security-assessment.md](docs/security-assessment.md).

## Data sources

Every item comes from an official API, a published data file, or a site's own RSS feed. Nothing is scraped from HTML.

| Source | Endpoint | What it provides | Auth | How often |
|---|---|---|---|---|
| **NVD CVE API 2.0** (NIST) | `services.nvd.nist.gov/rest/json/cves/2.0` | CVE details, CVSS v4/v3.1/v3/v2, CWE, affected CPE (vendor/product), references, `cisaExploitAdd` flag | Free API key (`NVD_API_KEY`), optional but 10× higher rate limit | Every 2 h, incremental by `lastModStartDate`; CVEs published > 30 days ago are skipped in the feed unless in KEV, but still update the knowledge base |
| **NVD data feed mirror** (Fraunhofer FKIE) | `github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-<year>.json.xz` | The initial load of the exploit knowledge base: asking the API for 40,000 CVEs one by one would take a day | None | Once, and when many records are missing |
| **CISA KEV** | `cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | CVEs exploited in the wild, ransomware use, remediation due date | None | Every 2 h (new entries since the last run) |
| **GitHub Security Advisories** | `api.github.com/advisories?type=reviewed` | Reviewed advisories for npm, PyPI, Composer, Maven, Go, …; package names, CVSS, EPSS | `GITHUB_TOKEN` (provided by Actions) | Every 2 h, by `updated` date |
| **Exploit-DB** (OffSec) | `gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv` | Public exploits mapped to CVEs → "Exploit publik" badge; new exploits as items; exploits per CVE for Cek Stack | None (official GitLab mirror, ETag-cached) | Every 2 h (304 Not Modified when unchanged) |
| **FIRST EPSS** | `api.first.org/data/v1/epss` (new items) · `epss.empiricalsecurity.com/epss_scores-<date>.csv.gz` (daily file) | Probability a CVE is exploited in the next 30 days | None | With every NVD batch; the daily file re-scores stored CVEs and the knowledge base |
| **CTFtime** | `ctftime.org/api/v1/events/` | Upcoming CTFs (next 45 days): dates, format, weight, onsite/online, organizers | None | Every 2 h |
| **RSS: security news** | BleepingComputer `bleepingcomputer.com/feed/` · The Hacker News `feeds.feedburner.com/TheHackersNews` · Krebs on Security `krebsonsecurity.com/feed/` · SecurityWeek `securityweek.com/feed/` · Dark Reading `darkreading.com/rss.xml` | Security news | None | Every 2 h (conditional GET) |
| **RSS: research** | PortSwigger Research `portswigger.net/research/rss` · Google Project Zero `googleprojectzero.blogspot.com/feeds/posts/default` | Web/mobile/exploitation research | None | Every 2 h |
| **RSS: Indonesia** | detikInet `inet.detik.com/rss` | Indonesian tech & security news | None | Every 2 h |
| **bounty-targets-data** (arkadiyt) | `raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/{hackerone,bugcrowd,intigriti,yeswehack}_data.json` | Public bug bounty / VDP programs and their in-scope targets. Diffed against the previous run: new programs and scope changes become items, and the full catalogue feeds the *Program Bounty* page. The first run only records a baseline. | None | Every 2 h |
| **RSS: bug bounty write-ups** | InfoSec Write-ups `infosecwriteups.com/feed` · Medium tag `medium.com/feed/tag/bug-bounty-writeup` | Write-ups | None | Every 2 h |
| **Vendor PSIRT RSS** | Fortinet `filestore.fortinet.com/fortiguard/rss/ir.xml` · Microsoft `api.msrc.microsoft.com/update-guide/rss` · Cisco `sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml` | Vendor advisories with CVSS and CVE ids (tab "CVE & Advisory") | None | Every 2 h |
| **Metasploit module index** (Rapid7) | `raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json` | CVEs with exploit/auxiliary modules → "Metasploit" badge, exploit flag | None (ETag cached) | Every 2 h |
| **nuclei-templates index** (ProjectDiscovery) | `raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json` | CVEs with a detection template → "nuclei" badge | None (ETag cached) | Every 2 h |
| **Remote OK API** | `remoteok.com/api` | Latest remote jobs, filtered to security roles here (its `tags=` filter stopped working in Dec 2026). Each item links back to Remote OK, per its API terms. | None | Every 2 h |
| **Himalayas API** | `himalayas.app/jobs/api/search?q=security` | Remote security jobs (security titles only). Each item links back to Himalayas. | None | Every 6 h |
| **Remotive API** (disabled) | `remotive.com/api/remote-jobs?search=security` | Its public API shrank to ~13 listings with no security roles in Dec 2026; re-enable in `sources.yaml` if it recovers. | None | Every 8 h |
| **HN Algolia API** | `hn.algolia.com/api/v1/search_by_date` | Security roles from the current "Ask HN: Who is hiring?" thread (headline must name a security role) | None | Every 6 h |
| **RSS: business & finance** | CNBC Indonesia `cnbcindonesia.com/{market,news,tech}/rss` · Katadata `katadata.co.id/rss` · detikFinance `finance.detik.com/rss` · Tech in Asia `feeds.feedburner.com/techinasia` · e27 `e27.co/index_wp.php/feed/` | Markets, economy, funding, startups | None | Every 2 h |

Kontan and Bisnis.com are listed but disabled: their feeds answer automated clients with HTTP 403 or a Cloudflare challenge.

The **Semua** (All) tab mixes CVEs and security news. Business, bug bounty, jobs, and events each have their own tab because they are high-volume or not dated by publication.

All sources are configured in [`fetcher/config/sources.yaml`](fetcher/config/sources.yaml). Each fetch run writes its status to the `fetch_state` table, and the app shows that status under *Pengaturan → Status sumber*. Requests use the `ReconFeedBot` User-Agent, and RSS feeds honor `robots.txt`.

## Architecture

```mermaid
flowchart LR
  subgraph GH[GitHub Actions · fetch workflow]
    F[Python fetchers<br/>NVD · KEV · GHSA · Exploit-DB · EPSS<br/>Metasploit · nuclei · bounty scopes · RSS · CTFtime]
    F --> N[normalize → dedup → merge per CVE → auto-tag]
    F --> K[exploit knowledge base<br/>affected versions + exploit signals]
    K --> T[weekly trends]
  end
  N & K & T -- D1 REST API --> DB[(Cloudflare D1<br/>SQLite + FTS5)]
  subgraph CF[Cloudflare]
    ACC[Cloudflare Access<br/>email OTP / GitHub SSO] --> W[Worker · Hono API<br/>+ static assets PWA]
    W <--> DB
    CRON[Cron Triggers<br/>digest 00:00 UTC · ops and alerts every 2h] --> W
  end
  W -- workflow_dispatch every 2h --> F
  U[Phone / laptop<br/>parses scans, matches versions] --> ACC
  W -- digest, alerts, source health --> TG[Telegram]
```

**Design decisions**

| Decision | Why |
|---|---|
| Heavy fetching in **GitHub Actions**, not in the Worker | Parsing NVD JSON and a 10 MB Exploit-DB CSV would blow the Workers Free 10 ms CPU limit. Actions is free for public repos and has a proper Python runtime. |
| Fetch started by the **Worker's cron**, not GitHub's `schedule` | GitHub's scheduled trigger is best effort: in practice it ran 3 of ~23 expected 2-hourly runs over two days. Cloudflare Cron Triggers are reliable, so the Worker calls `workflow_dispatch` every 2 h and checks source health in the same tick. A 6-hourly GitHub schedule stays as fallback. |
| **D1** (SQLite) | Free tier (5M rows read and 100k rows written per day, 5 GB). FTS5 gives search for free, and the same `schema.sql` runs locally in tests. |
| **Write budget** for D1 | Every index entry counts as a written row, so 40,000 CVEs cannot be loaded in one go. The fetcher counts what it wrote today, stops the knowledge base load at 70k rows, and continues the next day, most dangerous CVEs first. Upserts skip rows that did not change. |
| Escalations as **triggers** | Whatever writes to a CVE (NVD upsert, exploit flags, EPSS refresh), one SQLite trigger compares old and new and records the event. No write path can forget it. |
| Feed query as **merged index ranges** | The list is the union of "published in the window" and "escalated in the window", each read newest-first and only as far as the page needs: about 400 rows read per page instead of 14,500. |
| Versions compared **in the browser** | The Worker has 10 ms of CPU per request. It hands over the CVEs of each product as JSON that SQLite built, and the client compares versions. A nice side effect: the client's scan never leaves the device unless it is saved. |
| Priority as a **SQL view** over a **materialized watchlist index** | Matches live in `item_watch` (computed at ingest, and by the Worker when a term is added), so the view joins an index instead of scanning every term with `LIKE` per row. Watchlist edits still re-rank old items instantly. |
| **Expression indexes** on `coalesce(published_at, fetched_at)` | Every list is sorted and windowed by that expression; indexing it turns full scans + sorts into index range scans. |
| **Edge cache** for aggregate endpoints | Tag cloud, source facets, and highlights scan many rows but only change when a fetch lands, so the Worker caches them for 5–10 minutes (Cache API), behind Access. |
| Public demo as a **static snapshot** on GitHub Pages | Recruiters can click around without an Access login, and there is no second API to secure: the same UI reads a daily JSON export with no personal state (no read/bookmark marks, engagements, saved filters or followed programs, default watchlist only, news summaries dropped). Its queries are a second implementation in TypeScript, tested against the SQL on the same data. |
| **Cloudflare Access** in front, plus **JWT verification in the API** | Zero auth code to maintain, MFA-capable login, and defense in depth: the API rejects requests without a valid Access JWT (issuer + audience checked against Access JWKS), so a direct `*.workers.dev` hit or a misrouted path cannot bypass auth. |
| Official APIs/RSS only | Identifying User-Agent, `robots.txt` honored for feeds, per-host throttling, retry with backoff on 429/5xx, conditional GET (ETag / Last-Modified). Exploit-DB comes from its official GitLab CSV, not from scraping the site. |

## Security notes (threat model, short)

- **AuthN/Z**: single user behind Cloudflare Access. The API verifies `Cf-Access-Jwt-Assertion` itself (RS256 signature via team JWKS, issuer, audience). Until both `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` are set, the API fails closed and only shows a setup screen with the values read from the Access token, so no dashboard digging is needed. `AUTH_DISABLED` exists only for local dev (`.dev.vars`). Covered by tests with locally signed JWTs (valid, wrong audience, wrong issuer, garbage).
- **Client data**: a pasted scan is parsed in the browser; the API receives product names, never hosts or versions. A saved engagement (name, text, components) is stored in the private D1 database only, is never exported to the demo, and can be deleted from its page.
- **Untrusted text in reports and commands**: CVE names come from public feeds and host names from the scanned side. Markdown and CSV exports escape markup and spreadsheet formulas, and the commands to copy are built only from validated CVE ids, module paths, and plain `host:port` values, so nothing from a feed can end up in a shell.
- **Injection**: all SQL is parameterized. Search input is reduced to quoted FTS5 tokens, so FTS operators can't be injected. Item IDs are validated against an allow-list regex. Tests cover this.
- **XSS**: React escapes all feed content, and summaries are stripped to plain text at ingest. Telegram digest text is HTML-escaped (tested). External links use `rel="noopener noreferrer"`.
- **Secrets**: Cloudflare token (D1 edit scope only), NVD key, and Telegram token live in GitHub Secrets / Worker secrets, never in the repo.
- **CSRF**: state-changing routes require a custom `X-ReconFeed` header on top of Access's SameSite cookie, so cross-site requests can't write without a CORS preflight the API never grants.
- **Supply chain & CI**: least-privilege `permissions`, every action pinned to a commit SHA, `persist-credentials: false`, Dependabot for pip/npm/actions, CodeQL (`security-extended`), gitleaks over the full history, and OpenSSF Scorecard. The `workflow_dispatch` input goes through an env var and is regex-validated, never interpolated into the shell. The Worker's dispatch token is a fine-grained PAT limited to this repo and *Actions: write*.
- **Public demo**: a static site with no API, built from a snapshot that excludes personal state (read/bookmark marks, engagements, saved filters, followed programs, user-added watchlist terms and the events they caused, fetcher cursors). A test checks the exported files for it. The edge cache only stores aggregate responses, and only after Access has authenticated the request.
- **Headers**: strict CSP, `frame-ancestors 'none'`, HSTS and nosniff on the PWA (`web/public/_headers`); `hono/secure-headers`, `default-src 'none'` and `Cache-Control: no-store` on the API.
- **Assessment**: findings, fixes and what was not covered are in [docs/security-assessment.md](docs/security-assessment.md). Report issues via [SECURITY.md](SECURITY.md).

## Repository layout

```
.
├── db/schema.sql            # single source of truth for SQLite (tests) and D1 (prod)
├── fetcher/                 # Python 3.11+ package `reconfeed`
│   ├── reconfeed/sources/   # nvd, kev, ghsa, exploitdb, epss, signals (Metasploit, nuclei), bounty, rss, ctftime, jobs
│   ├── reconfeed/kb.py      # exploit knowledge base: what goes in, incremental updates, write budget
│   ├── reconfeed/affected.py # product names and version ranges from CPE, CNA and GHSA data
│   ├── reconfeed/trends.py  # weekly trends
│   ├── reconfeed/store.py   # SQLiteStore + D1Store (REST), merge-on-upsert SQL
│   ├── config/sources.yaml  # feeds, watchlist seed, retention, knowledge base rules
│   ├── config/tags.yaml     # auto-tag rules
│   └── tests/               # offline tests with recorded fixtures (httpx MockTransport)
├── web/                     # Vite + React 19 + Tailwind 4 PWA, Hono API on Workers
│   ├── worker/              # API, Access JWT auth, digest, alerts, SQL builders
│   ├── src/                 # UI; stack.ts, products.ts, versions.ts, stackCheck.ts are the Cek Stack engine
│   └── e2e/                 # Playwright tests on the demo build, under the production CSP
└── .github/workflows/       # ci, fetch (dispatched by the Worker), deploy, demo (GitHub Pages), security, scorecard
```

## Run locally

```bash
# 1) Fetcher against a local SQLite DB (real network)
cd fetcher
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q                                   # offline tests
reconfeed init-db --db local.db
reconfeed run --db local.db --only kev,ctftime,rss

# 2) Web + API with a local D1
cd ../web
npm ci
cp .dev.vars.example .dev.vars              # disables auth locally
npm run db:local                            # apply schema to local D1
npm run build && npm run dev:api            # http://localhost:8787
```

## Deploy (≈15 minutes, all from the browser)

Everything deploys from GitHub Actions; no local tooling needed. The live instance runs at `reconfeed.gerytrstno.web.id` (private, behind Cloudflare Access).

1. **Cloudflare D1**: dashboard → *Storage & Databases → D1* → **Create** a database named `reconfeed`. Copy its **Database ID**.
2. **API tokens** (dashboard → *My Profile → API Tokens → Create Token*):
   - `CF_API_TOKEN` (used by the fetcher): custom token, *Account → D1 → Edit* only.
   - `CF_DEPLOY_TOKEN` (used by the deploy workflow): template **Edit Cloudflare Workers**, plus *Account → D1 → Edit* and *Zone → DNS → Edit* (zone resources: only your domain).
3. **GitHub Secrets** (repo → *Settings → Secrets and variables → Actions*):
   `CF_ACCOUNT_ID`, `CF_D1_DATABASE_ID`, `CF_API_TOKEN`, `CF_DEPLOY_TOKEN`, `NVD_API_KEY` (free, from nvd.nist.gov).
4. *(Optional, recommended)* add the **repository variable** `CUSTOM_DOMAIN`, e.g. `feed.example.com` (the zone must be on Cloudflare and the hostname must not have an existing CNAME). The Worker is then served only there: `workers.dev` and preview URLs are switched off, and any previously attached custom domain is detached automatically. When renaming, update the Access application's domain **first**, then the variable.
5. Run **Actions → deploy → Run workflow**. It applies `db/schema.sql`, seeds the default watchlist, and deploys the Worker (Cloudflare creates the DNS record and TLS certificate for the custom domain).
6. **Cloudflare Access** (*Zero Trust → Access → Applications → Add → Self-hosted*): protect the app hostname, allow only your email (one-time PIN or GitHub login). Open the app: it shows a setup screen with your `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD`. Add both as **repository variables**. `APP_URL` defaults to `https://$CUSTOM_DOMAIN`. Re-run **deploy**. Until Access is configured, the API refuses every request (fail closed).
7. Run **Actions → fetch → Run workflow** once. The feed is there after the first run; the knowledge base behind *Cek Stack* fills over about two days, because of D1's daily write limit, most dangerous CVEs first. *Cek Stack* shows how much is missing until then, and *Tren* starts when it is complete.
8. **Reliable 2-hourly fetch (recommended)**: create a fine-grained personal access token (GitHub → *Settings → Developer settings → Fine-grained tokens*) with access to **only this repository** and the permission **Actions: Read and write**. Add it as the secret `GH_DISPATCH_TOKEN` and re-run **deploy**. The Worker then starts the fetch workflow every 2 hours. Without it, only GitHub's best-effort 6-hourly schedule runs.
9. **Telegram digest and alerts (optional)**: create a bot with @BotFather, send it a message, get your chat id, add secrets `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`, and re-run **deploy**. Test from *Pengaturan → Kirim digest sekarang*. The same chat gets alerts for escalated CVEs, engagements, saved filters, and followed programs (choose which under *Pengaturan → Alert Telegram*), and a message when a source has not succeeded for 6 hours (`STALE_HOURS`) or fetching stops, and when it recovers.
10. **Public demo (optional)**: *Settings → Pages → Source: GitHub Actions*, then run **Actions → demo** once. It republishes a snapshot daily at `https://<user>.github.io/<repo>/`.

<details><summary>Deploy from your machine instead</summary>

```bash
cd web && npx wrangler login
npx wrangler d1 create reconfeed        # put the id in wrangler.jsonc
npm run db:remote && npx wrangler d1 execute reconfeed --remote --file ../db/seed.sql
npm run deploy
```
</details>

### Monthly cost

| Component | Plan | Cost |
|---|---|---|
| GitHub Actions (public repo) | Free | $0 |
| Cloudflare Workers + static assets | Free (100k req/day) | $0 |
| Cloudflare D1 | Free (5M reads/day, 100k writes/day, 5 GB) | $0 |
| Cloudflare Access | Free (≤ 50 users) | $0 |
| GitHub Actions (private repo) | 2,000 free min/month; fetch uses ≈ 300–700 | $0 |
| Custom domain (optional) | — | ~$10/year |

## Roadmap

- [x] MVP: CVE + news + CTF, watchlist, search, bookmarks, PWA, Telegram digest
- [x] Phase 2: business & finance feed, bug bounty program launches and scope changes, security job postings
- [x] Advanced filters (severity, CVSS, EPSS, KEV, exploit, source, tags, date range)
- [x] Sprint 2: D1 performance (expression indexes, materialized whole-word watchlist, edge cache), daily EPSS refresh, public read-only demo
- [x] Sprint 3: vendor PSIRT feeds, Metasploit/nuclei signals, CVE detail panel, keyboard shortcuts, PWA update prompt
- [ ] Indonesian IT events (BSSN has no public feed yet; community calendars)
- [x] Reliability & supply-chain hardening: Worker-dispatched fetch, source health alerts, pinned actions, CodeQL, gitleaks, Scorecard
- [ ] AI summaries (Claude Haiku) for long advisories, plus an email digest
- [x] Phase 3: cross-outlet story clustering, per-feed health (silent-zero detection), CSP without `unsafe-inline`, Playwright UI smoke test in CI
- [x] Phase 4: Cek Stack with engagements and an exploit knowledge base, CVE escalations, SSVC and affected versions, bug bounty catalogue, saved filters with alerts, weekly trends

## License

MIT
