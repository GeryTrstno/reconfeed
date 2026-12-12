import { createRemoteJWKSet, decodeJwt, jwtVerify } from "jose";
import type { MiddlewareHandler } from "hono";
import type { Env } from "./env";

// Defense in depth: Cloudflare Access already gates the hostname, but the API also verifies the
// Access JWT itself (signature via the team's JWKS, issuer, and audience) so a misconfigured route
// cannot bypass auth.
const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

const configured = (v?: string) => !!v && !v.includes("REPLACE");

function jwks(issuer: string) {
  let set = jwksCache.get(issuer);
  if (!set) {
    set = createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`));
    jwksCache.set(issuer, set);
  }
  return set;
}

export const accessAuth: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  const { ACCESS_TEAM_DOMAIN: team, ACCESS_AUD: aud, AUTH_DISABLED } = c.env;
  // Local-dev escape hatch only. It is honoured solely when Access is not configured, so a stray
  // AUTH_DISABLED=true can never disable auth on a real (Access-configured) deployment.
  if (AUTH_DISABLED === "true" && !configured(team) && !configured(aud)) return next();

  const token = c.req.header("Cf-Access-Jwt-Assertion");
  if (!token) return c.json({ error: "unauthorized" }, 401);

  if (configured(team) && configured(aud)) {
    const issuer = `https://${team}`;
    try {
      const { payload } = await jwtVerify(token, jwks(issuer), { issuer, audience: aud });
      c.set("user" as never, (payload.email as string) ?? "user");
    } catch {
      return c.json({ error: "unauthorized" }, 401);
    }
    return next();
  }

  // Setup mode: never serve data until both values are configured (fail closed), but help the owner
  // find them. The AUD tag and team domain are not secrets; they are read from the Access token that
  // Cloudflare attached to this request. When the team domain is already set, the token's signature
  // is verified first so the hint is trustworthy.
  let detected: { team_domain?: string; aud?: string } = {};
  let verified = false;
  try {
    const claims = decodeJwt(token);
    detected = {
      team_domain: typeof claims.iss === "string" ? new URL(claims.iss).host : undefined,
      aud: Array.isArray(claims.aud) ? claims.aud[0] : claims.aud,
    };
    if (configured(team)) {
      const issuer = `https://${team}`;
      await jwtVerify(token, jwks(issuer), { issuer });
      verified = true;
    }
  } catch {
    return c.json({ error: "unauthorized" }, 401);
  }
  return c.json({ error: "setup_required", detected, verified }, 503);
};
