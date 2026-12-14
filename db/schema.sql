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

CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
  title, summary, tags, content='items', content_rowid='rowid'
);
CREATE TRIGGER IF NOT EXISTS items_ai AFTER INSERT ON items BEGIN
  INSERT INTO items_fts(rowid, title, summary, tags) VALUES (new.rowid, new.title, new.summary, new.tags);
END;
CREATE TRIGGER IF NOT EXISTS items_ad AFTER DELETE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, title, summary, tags) VALUES ('delete', old.rowid, old.title, old.summary, old.tags);
END;
CREATE TRIGGER IF NOT EXISTS items_au AFTER UPDATE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, title, summary, tags) VALUES ('delete', old.rowid, old.title, old.summary, old.tags);
  INSERT INTO items_fts(rowid, title, summary, tags) VALUES (new.rowid, new.title, new.summary, new.tags);
END;

CREATE TABLE IF NOT EXISTS item_state (
  item_id       TEXT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
  read_at       TEXT,
  bookmarked_at TEXT
);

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

CREATE TABLE IF NOT EXISTS fetch_state (
  source        TEXT PRIMARY KEY,
  last_run      TEXT,
  last_success  TEXT,
  last_status   TEXT,
  last_count    INTEGER,
  etag          TEXT,
  last_modified TEXT
);

-- Small key/value store for the Worker's ops jobs (e.g. last source-health alert sent).
CREATE TABLE IF NOT EXISTS alert_state (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Priority is computed at query time from the materialized matches, so weight edits apply instantly.
DROP VIEW IF EXISTS v_items;
CREATE VIEW v_items AS
SELECT i.*,
  s.read_at, s.bookmarked_at,
  coalesce((SELECT json_group_array(w.term) FROM item_watch iw JOIN watchlist w ON w.id = iw.watch_id
     WHERE iw.item_id = i.id), '[]') AS watch_hits,
  ( CASE i.category WHEN 'cve' THEN 10 WHEN 'news' THEN 5 ELSE 0 END
    + CASE WHEN i.cvss >= 9 THEN 40 WHEN i.cvss >= 7 THEN 15 ELSE 0 END
    + i.in_kev * 50
    + i.has_exploit * 20
    + CASE WHEN i.epss >= 0.5 THEN 20 WHEN i.epss >= 0.1 THEN 5 ELSE 0 END
    + coalesce((SELECT max(w.weight) FROM item_watch iw JOIN watchlist w ON w.id = iw.watch_id
       WHERE iw.item_id = i.id), 0)
  ) AS priority,
  CASE WHEN i.in_kev = 1 OR i.cvss >= 9 THEN 1 ELSE 0 END AS is_critical,
  EXISTS (SELECT 1 FROM item_watch iw WHERE iw.item_id = i.id) AS is_watched
FROM items i LEFT JOIN item_state s ON s.item_id = i.id;
