import type { MiddlewareHandler } from "hono";
import type { Env } from "./env";

// Edge cache for aggregate endpoints (tags, facets, highlights). They scan many rows but change only
// when a fetch lands, so a few minutes of staleness is fine. The app sits behind Cloudflare Access with
// a single owner, so a shared key per URL is safe. Responses to the browser stay `no-store`.

const PREFIX = "/__edge-cache";
const hasCache = () => typeof caches !== "undefined" && "default" in caches;

function cacheKey(url: string): Request {
  const u = new URL(url);
  return new Request(`${u.origin}${PREFIX}${u.pathname}${u.search}`);
}

export const cached =
  (ttlSeconds: number): MiddlewareHandler<{ Bindings: Env }> =>
  async (c, next) => {
    if (!hasCache()) return next();
    const cache = (caches as unknown as { default: Cache }).default;
    const key = cacheKey(c.req.url);
    const hit = await cache.match(key);
    if (hit) {
      c.res = new Response(hit.body, { status: hit.status, headers: { "Content-Type": "application/json", "X-Edge-Cache": "HIT" } });
      return;
    }
    await next();
    if (c.res.status !== 200) return;
    const body = await c.res.clone().text();
    if (body === "[]" || body === "null") return; // nothing on file yet: the next fetch may change that any minute
    const put = cache.put(
      key,
      new Response(body, { headers: { "Content-Type": "application/json", "Cache-Control": `max-age=${ttlSeconds}` } }),
    );
    try {
      c.executionCtx.waitUntil(put);
    } catch {
      await put;
    }
    c.header("X-Edge-Cache", "MISS");
  };

/** Drop cached copies of the given API paths (no query string), e.g. after the watchlist changes. */
export async function invalidate(requestUrl: string, paths: string[]): Promise<void> {
  if (!hasCache()) return;
  const cache = (caches as unknown as { default: Cache }).default;
  const origin = new URL(requestUrl).origin;
  await Promise.all(paths.map((p) => cache.delete(cacheKey(origin + p))));
}
