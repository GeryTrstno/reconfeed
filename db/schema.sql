-- ReconFeed schema: shared by local SQLite (dev/tests) and Cloudflare D1 (prod).
CREATE TABLE IF NOT EXISTS items (
  id           TEXT PRIMARY KEY,           -- e.g. cve:CVE-2026-1234, news:<sha1>, ctf:<id>
  category     TEXT NOT NULL,              -- cve | news | event | biz | bounty | job
  source       TEXT NOT NULL,
  title        TEXT NOT NULL,
  url          TEXT,
  summary      TEXT,
  lang         TEXT DEFAULT 'en',
  published_at TEXT,                       -- ISO-8601 UTC
  updated_at   TEXT,
  fetched_at   TEXT NOT NULL,
  tags         TEXT NOT NULL DEFAULT '[]', -- JSON array
  severity     TEXT,
  cvss         REAL,
  epss         REAL,
  in_kev       INTEGER NOT NULL DEFAULT 0,
  has_exploit  INTEGER NOT NULL DEFAULT 0,
  event_start  TEXT,
  event_end    TEXT,
  extra        TEXT NOT NULL DEFAULT '{}'  -- JSON object, source-specific
);
-- Every list/stat query filters and sorts on coalesce(published_at, fetched_at); SQLite (and D1) use an
-- index on that exact expression, so these turn full-table scans into range scans.
DROP INDEX IF EXISTS idx_items_cat_pub;
DROP INDEX IF EXISTS idx_items_pub;
CREATE INDEX IF NOT EXISTS idx_items_cat_sort ON items(category, coalesce(published_at, fetched_at));
CREATE INDEX IF NOT EXISTS idx_items_sort ON items(coalesce(published_at, fetched_at));
CREATE INDEX IF NOT EXISTS idx_items_event ON items(event_start);
CREATE INDEX IF NOT EXISTS idx_items_fetched ON items(fetched_at);  -- "what arrived since": saved filters, alerts

CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
  title, summary, tags, content='items', content_rowid='rowid'
);
CREATE TRIGGER IF NOT EXISTS items_ai AFTER INSERT ON items BEGIN
  INSERT INTO items_fts(rowid, title, summary, tags) VALUES (new.rowid, new.title, new.summary, new.tags);
END;
CREATE TRIGGER IF NOT EXISTS items_ad AFTER DELETE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, title, summary, tags) VALUES ('delete', old.rowid, old.title, old.summary, old.tags);
END;
-- Only re-index when indexed text really changed: score refreshes and no-op upserts would otherwise cost
-- extra FTS row writes each (D1's free tier allows 100k row writes a day).
DROP TRIGGER IF EXISTS items_au;
CREATE TRIGGER items_au AFTER UPDATE OF title, summary, tags ON items
WHEN old.title IS NOT new.title OR old.summary IS NOT new.summary OR old.tags IS NOT new.tags BEGIN
  INSERT INTO items_fts(items_fts, rowid, title, summary, tags) VALUES ('delete', old.rowid, old.title, old.summary, old.tags);
  INSERT INTO items_fts(rowid, title, summary, tags) VALUES (new.rowid, new.title, new.summary, new.tags);
END;

CREATE TABLE IF NOT EXISTS item_state (
  item_id       TEXT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
  read_at       TEXT,
  bookmarked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_item_state_bookmark ON item_state(bookmarked_at) WHERE bookmarked_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS watchlist (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  term       TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind       TEXT NOT NULL DEFAULT 'keyword',   -- vendor | product | keyword
  weight     INTEGER NOT NULL DEFAULT 30,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

-- Watchlist matches, materialized: written by the fetcher at ingest and by the Worker when a term is
-- added (whole-word, case-insensitive match; see fetcher/reconfeed/watch.py and web/worker/watch.ts).
CREATE TABLE IF NOT EXISTS item_watch (
  item_id  TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  watch_id INTEGER NOT NULL REFERENCES watchlist(id) ON DELETE CASCADE,
  PRIMARY KEY (item_id, watch_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_item_watch_watch ON item_watch(watch_id);

-- Cross-outlet story clusters for news/biz (fetcher/reconfeed/cluster.py). cluster_id is the id of the
-- story's first item, which the list shows as the card; members are hidden behind "+N sumber". Deleting the
-- lead item (retention) drops the cluster, so members become visible again instead of vanishing.
CREATE TABLE IF NOT EXISTS item_cluster (
  item_id    TEXT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
  cluster_id TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_item_cluster_cluster ON item_cluster(cluster_id);

CREATE TABLE IF NOT EXISTS fetch_state (
  source        TEXT PRIMARY KEY,
  last_run      TEXT,
  last_success  TEXT,
  last_status   TEXT,
  last_count    INTEGER,
  etag          TEXT,
  last_modified TEXT
);

-- Per-feed health (RSS feeds, job APIs), written by the fetcher every run. `entries`/`newest_at` describe
-- what the feed itself returned, so a feed that silently stopped publishing (always 0 new items, no error)
-- shows up as stale instead of looking healthy. See fetcher/reconfeed/sources/__init__.py:report_feed.
CREATE TABLE IF NOT EXISTS feed_health (
  source      TEXT NOT NULL,              -- fetch_state source: rss | jobs
  feed        TEXT NOT NULL,              -- feed name from sources.yaml
  category    TEXT,
  checked_at  TEXT NOT NULL,              -- last run that tried this feed
  entries     INTEGER,                    -- usable entries in the last full response (NULL: never fetched)
  newest_at   TEXT,                       -- newest entry's publish time
  last_new_at TEXT,                       -- last run that produced at least one new item
  last_count  INTEGER NOT NULL DEFAULT 0, -- new items in the last run
  stale_days  INTEGER NOT NULL DEFAULT 3, -- newest_at older than this = stale
  error       TEXT,
  PRIMARY KEY (source, feed)
) WITHOUT ROWID;

-- Small key/value store for the Worker's ops jobs (e.g. last source-health alert sent).
CREATE TABLE IF NOT EXISTS alert_state (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- CVE escalations: what changed on a CVE after it was first stored. One row per kind (the first time it
-- happened). An escalated CVE moves back to the top of the feed (web/worker/query.ts) and becomes unread.
--   kev         added to CISA KEV            active      CISA SSVC: active exploitation observed
--   metasploit  Metasploit module published  exploit     public exploit published (Exploit-DB)
--   nuclei      nuclei template published    poc         CISA SSVC: from "none" to a public PoC
--   epss        EPSS crossed 10%             critical    a watchlist match rescored to CVSS >= 9 after its
--                                                        first 12 hours (some 17 CVEs a day get their first
--                                                        critical score late; without the watchlist it is noise)
CREATE TABLE IF NOT EXISTS item_event (
  item_id TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  kind    TEXT NOT NULL,
  at      TEXT NOT NULL,                      -- when ReconFeed saw it
  detail  TEXT,                               -- kev: remediation due date; epss: "3.2>41"; critical: score
  PRIMARY KEY (item_id, kind)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_item_event_at ON item_event(at);

-- Triggers, so every write path (upsert, exploit/signal flags, EPSS refresh) is covered. They spell out
-- NOT EXISTS instead of INSERT OR IGNORE: inside an UPSERT the outer statement's conflict policy (ABORT)
-- overrides the trigger's own, and a repeated event would fail the whole write.
DROP TRIGGER IF EXISTS items_escalate;
CREATE TRIGGER items_escalate AFTER UPDATE OF in_kev, has_exploit, tags, epss, cvss, extra ON items
WHEN new.category = 'cve' BEGIN
  INSERT INTO item_event (item_id, kind, at, detail)
    SELECT new.id, 'kev', strftime('%Y-%m-%dT%H:%M:%SZ','now'), json_extract(new.extra, '$.kev.due_date')
    WHERE new.in_kev > old.in_kev
      AND NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'kev');
  INSERT INTO item_event (item_id, kind, at)
    SELECT new.id, 'metasploit', strftime('%Y-%m-%dT%H:%M:%SZ','now')
    WHERE instr(new.tags, '"metasploit"') > 0 AND instr(old.tags, '"metasploit"') = 0
      AND NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'metasploit');
  INSERT INTO item_event (item_id, kind, at)
    SELECT new.id, 'nuclei', strftime('%Y-%m-%dT%H:%M:%SZ','now')
    WHERE instr(new.tags, '"nuclei-template"') > 0 AND instr(old.tags, '"nuclei-template"') = 0
      AND NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'nuclei');
  INSERT INTO item_event (item_id, kind, at)
    SELECT new.id, 'exploit', strftime('%Y-%m-%dT%H:%M:%SZ','now')
    WHERE new.has_exploit > old.has_exploit
      AND NOT (instr(new.tags, '"metasploit"') > 0 AND instr(old.tags, '"metasploit"') = 0)
      AND NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'exploit');
  INSERT INTO item_event (item_id, kind, at)
    SELECT new.id, 'active', strftime('%Y-%m-%dT%H:%M:%SZ','now')
    WHERE json_extract(new.extra, '$.ssvc.e') = 'active' AND json_extract(old.extra, '$.ssvc.e') IS NOT 'active'
      AND new.in_kev = 0
      AND json_extract(new.extra, '$.ssvc.t') >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-3 days')
      AND NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'active');
  INSERT INTO item_event (item_id, kind, at)
    SELECT new.id, 'poc', strftime('%Y-%m-%dT%H:%M:%SZ','now')
    WHERE json_extract(new.extra, '$.ssvc.e') = 'poc' AND json_extract(old.extra, '$.ssvc.e') = 'none'
      AND NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'poc');
  INSERT INTO item_event (item_id, kind, at, detail)
    SELECT new.id, 'epss', strftime('%Y-%m-%dT%H:%M:%SZ','now'),
      round(old.epss * 100, 1) || '>' || round(new.epss * 100, 1)
    WHERE old.epss < 0.1 AND new.epss >= 0.1
      AND NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'epss');
  INSERT INTO item_event (item_id, kind, at, detail)
    SELECT new.id, 'critical', strftime('%Y-%m-%dT%H:%M:%SZ','now'), new.cvss
    WHERE new.cvss >= 9 AND coalesce(old.cvss, 0) < 9
      AND coalesce(new.published_at, new.fetched_at) < strftime('%Y-%m-%dT%H:%M:%SZ','now','-12 hours')
      AND EXISTS (SELECT 1 FROM item_watch WHERE item_id = new.id)
      AND NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'critical');
END;
-- An older CVE that enters the feed because it was just added to KEV: without an event it would be filed
-- under its original publication date and never be seen.
DROP TRIGGER IF EXISTS items_escalate_new;
CREATE TRIGGER items_escalate_new AFTER INSERT ON items
WHEN new.category = 'cve' AND new.in_kev = 1
  AND json_extract(new.extra, '$.kev.date_added') >= date(new.fetched_at, '-7 days')
  AND new.published_at < json_extract(new.extra, '$.kev.date_added') BEGIN
  INSERT INTO item_event (item_id, kind, at, detail)
    SELECT new.id, 'kev', new.fetched_at, json_extract(new.extra, '$.kev.due_date')
    WHERE NOT EXISTS (SELECT 1 FROM item_event WHERE item_id = new.id AND kind = 'kev');
END;
DROP TRIGGER IF EXISTS item_event_unread;
CREATE TRIGGER item_event_unread AFTER INSERT ON item_event BEGIN
  UPDATE item_state SET read_at = NULL WHERE item_id = new.item_id AND read_at IS NOT NULL;
END;
-- Catch up on KEV additions of the last two weeks that were stored before this table existed.
INSERT INTO item_event (item_id, kind, at, detail)
SELECT id, 'kev', json_extract(extra, '$.kev.date_added') || 'T00:00:00Z', json_extract(extra, '$.kev.due_date')
FROM items
WHERE category = 'cve' AND in_kev = 1
  AND json_extract(extra, '$.kev.date_added') >= date('now', '-14 days')
  AND published_at < json_extract(extra, '$.kev.date_added')
  AND NOT EXISTS (SELECT 1 FROM item_event e WHERE e.item_id = items.id AND e.kind = 'kev');

-- Exploit knowledge base behind "Cek Stack" (fetcher/reconfeed/kb.py): every CVE with a KEV entry, a
-- Metasploit module, a nuclei template or a public exploit, plus recent high-severity CVEs that can be
-- exploited over the network without a victim's help, with the affected versions. Kept apart from `items`,
-- which only holds what the feed shows and is pruned after a year.
CREATE TABLE IF NOT EXISTS kb_cve (
  cve        TEXT PRIMARY KEY,
  name       TEXT,                            -- short name from KEV, nuclei, Metasploit or Exploit-DB
  title      TEXT NOT NULL,                   -- first sentence of the description
  published  TEXT,                            -- YYYY-MM-DD
  cvss       REAL,
  vector     TEXT,
  ssvc       TEXT,                            -- exploitation/automatable/technical impact: active/yes/total
  epss       REAL,
  cwes       TEXT NOT NULL DEFAULT '[]',
  products   TEXT NOT NULL DEFAULT '[]',      -- affected.py entries: [{"v","p","r","fix"}]
  kev        TEXT,                            -- date added to CISA KEV
  ransomware INTEGER NOT NULL DEFAULT 0,      -- known use in ransomware campaigns (KEV)
  msf        TEXT NOT NULL DEFAULT '[]',      -- [{"path","type","rank","check","stability"}]
  nuclei     TEXT,                            -- template path in nuclei-templates
  edb        TEXT NOT NULL DEFAULT '[]',      -- [{"id","type","ok"}], ok = verified by Exploit-DB
  nvd_hash   TEXT NOT NULL DEFAULT '',        -- of the columns that come from the NVD record
  sig_hash   TEXT NOT NULL DEFAULT '',        -- of the exploit signals; '' = none
  changed_at TEXT NOT NULL                    -- when it became relevant: publication, KEV entry, new exploit
) WITHOUT ROWID;
-- Partial, so the backfill of older CVEs does not pay for it. Queries must repeat the literal condition.
CREATE INDEX IF NOT EXISTS idx_kb_cve_changed ON kb_cve(changed_at) WHERE changed_at >= '2026-12-01';
CREATE TABLE IF NOT EXISTS kb_product (
  product TEXT NOT NULL,                      -- normalised names (affected.py): "http server", "apache"
  vendor  TEXT NOT NULL,
  cve     TEXT NOT NULL,
  PRIMARY KEY (product, vendor, cve)
) WITHOUT ROWID;

-- Stacks checked in "Cek Stack" (one per engagement or client). Private to this database.
CREATE TABLE IF NOT EXISTS engagement (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  stack      TEXT NOT NULL DEFAULT '',        -- the pasted technology list or scan output (cut at 60K characters)
  components TEXT NOT NULL DEFAULT '[]',      -- what was read from it: products and versions (web/src/stackCheck.ts)
  alert      INTEGER NOT NULL DEFAULT 0,      -- Telegram message when a new CVE matches
  checked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')), -- last opened: newer CVEs count as new
  alert_since TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')), -- when the alert was switched on
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

-- Public bug bounty programs with their in-scope targets (fetcher/reconfeed/sources/bounty.py).
CREATE TABLE IF NOT EXISTS bounty_program (
  id            TEXT PRIMARY KEY,             -- <platform>:<key>
  platform      TEXT NOT NULL,
  name          TEXT NOT NULL,
  url           TEXT,
  bounty        INTEGER NOT NULL DEFAULT 0,   -- 0 = VDP
  min_bounty    REAL,
  max_bounty    REAL,
  currency      TEXT,
  assets        TEXT NOT NULL DEFAULT '[]',   -- asset tags: web, mobile, network, ...
  wildcards     INTEGER NOT NULL DEFAULT 0,   -- number of *.domain targets
  targets_count INTEGER NOT NULL DEFAULT 0,
  targets       TEXT NOT NULL DEFAULT '[]',   -- [[target, asset tag], ...]
  first_seen    TEXT NOT NULL,
  changed_at    TEXT,                         -- last scope or reward change; NULL since the first load
  active        INTEGER NOT NULL DEFAULT 1,
  hash          TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bounty_follow (
  program_id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
) WITHOUT ROWID;

-- Saved filters: `query` is the feed's URL hash (web/src/filters.ts).
CREATE TABLE IF NOT EXISTS saved_view (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  query      TEXT NOT NULL,
  alert      INTEGER NOT NULL DEFAULT 0,      -- Telegram message when new items match
  seen_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')), -- last opened: later items count as new
  alert_since TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')), -- when the alert was switched on
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

-- Priority is computed at query time from the materialized matches, so weight edits apply instantly.
-- Keep the scoring in sync with web/src/demoQuery.ts (decorate).
DROP VIEW IF EXISTS v_items;
CREATE VIEW v_items AS
SELECT b.*,
  ( CASE b.category WHEN 'cve' THEN 10 WHEN 'news' THEN 5 ELSE 0 END
    + CASE WHEN b.cvss >= 9 THEN 40 WHEN b.cvss >= 7 THEN 15 ELSE 0 END
    + b.in_kev * 50
    + b.has_exploit * 20
    + CASE WHEN b.epss >= 0.5 THEN 20 WHEN b.epss >= 0.1 THEN 5 ELSE 0 END
    + CASE json_extract(b.extra, '$.ssvc.e') WHEN 'active' THEN (1 - b.in_kev) * 40 WHEN 'poc' THEN 10 ELSE 0 END
    + CASE WHEN json_extract(b.extra, '$.ssvc.a') = 'yes' AND json_extract(b.extra, '$.ssvc.i') = 'total' THEN 10 ELSE 0 END
    + coalesce((SELECT max(w.weight) FROM item_watch iw JOIN watchlist w ON w.id = iw.watch_id
       WHERE iw.item_id = b.id), 0)
    + b.is_followed * 40
  ) AS priority,
  CASE WHEN b.in_kev = 1 OR b.cvss >= 9 OR json_extract(b.extra, '$.ssvc.e') = 'active' THEN 1 ELSE 0 END AS is_critical,
  CASE WHEN b.is_followed = 1 OR EXISTS (SELECT 1 FROM item_watch iw WHERE iw.item_id = b.id) THEN 1 ELSE 0 END AS is_watched
FROM (
  SELECT i.*, s.read_at, s.bookmarked_at,
    coalesce((SELECT json_group_array(w.term) FROM item_watch iw JOIN watchlist w ON w.id = iw.watch_id
       WHERE iw.item_id = i.id), '[]') AS watch_hits,
    coalesce((SELECT json_group_array(json_object('kind', e.kind, 'at', e.at, 'detail', e.detail))
       FROM item_event e WHERE e.item_id = i.id), '[]') AS events,
    -- Bug bounty items of a followed program: `bounty:<program>` or `bounty:<program>:<scope hash>`.
    CASE WHEN i.category = 'bounty' AND EXISTS (SELECT 1 FROM bounty_follow f
       WHERE i.id = 'bounty:' || f.program_id
          OR substr(i.id, 1, length(f.program_id) + 8) = 'bounty:' || f.program_id || ':') THEN 1 ELSE 0 END AS is_followed
  FROM items i LEFT JOIN item_state s ON s.item_id = i.id
) b;
