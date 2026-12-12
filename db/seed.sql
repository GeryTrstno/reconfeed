-- Default watchlist, inserted only when the watchlist is empty (so terms removed in the UI stay removed).
INSERT INTO watchlist (term, kind, weight)
SELECT term, kind, weight FROM (
  SELECT 'Fortinet' AS term, 'vendor' AS kind, 40 AS weight
  UNION ALL SELECT 'FortiOS', 'product', 40
  UNION ALL SELECT 'Android', 'product', 30
  UNION ALL SELECT 'Laravel', 'product', 30
  UNION ALL SELECT 'WordPress', 'product', 20
  UNION ALL SELECT 'Indonesia', 'keyword', 25
) WHERE NOT EXISTS (SELECT 1 FROM watchlist);
