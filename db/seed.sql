-- Default watchlist, inserted only when the watchlist is empty (so terms removed in the UI stay removed).
-- json_each instead of UNION ALL: D1 caps the number of terms in a compound SELECT.
INSERT INTO watchlist (term, kind, weight)
SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), json_extract(value, '$[2]')
FROM json_each('[["Fortinet","vendor",40],["FortiOS","product",40],["Android","product",30],
                 ["Laravel","product",30],["WordPress","product",20],["Indonesia","keyword",25]]')
WHERE NOT EXISTS (SELECT 1 FROM watchlist);
