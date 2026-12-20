// Static server for the Playwright smoke test: serves the demo build with the production security headers
// from public/_headers (the ones Cloudflare applies), so a CSP regression fails the test instead of
// surfacing as a blank page in production.
import { createServer } from "node:http";
import { readFileSync, existsSync, statSync } from "node:fs";
import { extname, join, normalize, resolve } from "node:path";

const root = resolve(process.argv[2] ?? "dist-demo");
const port = Number(process.argv[3] ?? 4173);
const headers = Object.fromEntries(
  readFileSync(resolve("public/_headers"), "utf8")
    .split("\n")
    .filter((l) => /^\s+\S+:\s/.test(l))
    .map((l) => l.trim().split(/:\s(.*)/s).slice(0, 2)),
);
const TYPES = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".json": "application/json",
  ".svg": "image/svg+xml", ".png": "image/png", ".webmanifest": "application/manifest+json",
};

createServer((req, res) => {
  const path = normalize(decodeURIComponent(new URL(req.url, "http://x").pathname)).replace(/^(\.\.[/\\])+/, "");
  let file = join(root, path);
  if (!file.startsWith(root) || !existsSync(file) || statSync(file).isDirectory()) file = join(root, "index.html");
  res.writeHead(200, { ...headers, "Content-Type": TYPES[extname(file)] ?? "application/octet-stream" });
  res.end(readFileSync(file));
}).listen(port, () => console.log(`serving ${root} on http://localhost:${port}`));
