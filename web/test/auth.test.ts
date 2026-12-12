import { Hono } from "hono";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { accessAuth } from "../worker/auth";

const TEAM = "team.cloudflareaccess.com";
const AUD = "aud-tag-123";
let sign: (claims: { iss?: string; aud?: string }) => Promise<string>;

beforeAll(async () => {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256" };
  vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ keys: [jwk] }), { headers: { "content-type": "application/json" } }));
  sign = ({ iss = `https://${TEAM}`, aud = AUD }) =>
    new SignJWT({ email: "me@example.com" }).setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(iss).setAudience([aud]).setIssuedAt().setExpirationTime("1h").sign(privateKey);
});

function app(env: Record<string, string>) {
  const a = new Hono<{ Bindings: any }>();
  a.use("*", accessAuth);
  a.get("/x", (c) => c.json({ ok: true }));
  return (token?: string) => a.request("/x", { headers: token ? { "Cf-Access-Jwt-Assertion": token } : {} }, env);
}

describe("accessAuth", () => {
  it("accepts a valid token when fully configured", async () => {
    const res = await app({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD })(await sign({}));
    expect(res.status).toBe(200);
  });
  it("rejects missing token, wrong audience and wrong issuer", async () => {
    const call = app({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD });
    expect((await call()).status).toBe(401);
    expect((await call(await sign({ aud: "other-app" }))).status).toBe(401);
    expect((await call(await sign({ iss: "https://evil.cloudflareaccess.com" }))).status).toBe(401);
  });
  it("fails closed in setup mode and reports the detected values", async () => {
    const res = await app({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: "REPLACE_WITH_ACCESS_AUD" })(await sign({}));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "setup_required", detected: { team_domain: TEAM, aud: AUD }, verified: true });
  });
  it("does not verify hints when the team domain is unknown, and rejects garbage", async () => {
    const call = app({});
    const res = await call(await sign({}));
    expect(res.status).toBe(503);
    expect(((await res.json()) as { verified: boolean }).verified).toBe(false);
    expect((await call("not-a-jwt")).status).toBe(401);
  });
});
