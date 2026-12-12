import { createRemoteJWKSet, jwtVerify } from "jose";
import type { MiddlewareHandler } from "hono";
import type { Env } from "./env";

// Defense in depth: Cloudflare Access already gates the hostname, but the API also verifies the
// Access JWT itself so a misconfigured route or a direct *.workers.dev hit cannot bypass auth.
const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

export const accessAuth: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  const { ACCESS_TEAM_DOMAIN: team, ACCESS_AUD: aud, AUTH_DISABLED } = c.env;
  if (AUTH_DISABLED === "true") return next(); // local dev only (set in .dev.vars, never in production)
  if (!team || !aud) return c.json({ error: "auth not configured" }, 500);

  const token = c.req.header("Cf-Access-Jwt-Assertion");
  if (!token) return c.json({ error: "unauthorized" }, 401);
  const issuer = `https://${team}`;
  let jwks = jwksCache.get(issuer);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`));
    jwksCache.set(issuer, jwks);
  }
  try {
    const { payload } = await jwtVerify(token, jwks, { issuer, audience: aud });
    c.set("user" as never, (payload.email as string) ?? "user");
  } catch {
    return c.json({ error: "unauthorized" }, 401);
  }
  return next();
};
