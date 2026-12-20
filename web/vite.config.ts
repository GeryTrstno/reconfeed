/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";
import { VitePWA } from "vite-plugin-pwa";

// VITE_DEMO=1: public read-only demo for GitHub Pages (static snapshot, no service worker, sub-path base).
const demo = process.env.VITE_DEMO === "1";

export default defineConfig({
  base: demo ? (process.env.DEMO_BASE ?? "/reconfeed/") : "/",
  build: { outDir: demo ? "dist-demo" : "dist" },
  plugins: [
    react(),
    tailwindcss(),
    VitePWA({
      disable: demo,
      registerType: "prompt",
      includeAssets: ["favicon.svg", "apple-touch-icon.png"],
      manifest: {
        name: "ReconFeed — IT & Security Intel",
        short_name: "ReconFeed",
        description: "Dashboard intel IT & security: CVE, berita, dan event CTF.",
        lang: "id",
        theme_color: "#0b1220",
        background_color: "#0b1220",
        display: "standalone",
        start_url: "/",
        icons: [
          { src: "pwa-192.png", sizes: "192x192", type: "image/png" },
          { src: "pwa-512.png", sizes: "512x512", type: "image/png" },
          { src: "pwa-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
        ],
      },
      workbox: {
        // Page loads go network-first instead of serving the precached index.html. The whole site sits
        // behind Cloudflare Access: when the Access session expires, a cached app shell would hide the
        // login redirect, so a normal reload showed an empty app while only a hard reload (which skips
        // the service worker) reached the login page. Network-first passes Access's redirect through
        // to the browser and always loads the current deploy; the precached shell is only the
        // offline fallback.
        navigateFallback: null,
        // Otherwise the precache route answers "/" with the cached index.html before any other route.
        directoryIndex: null,
        cleanupOutdatedCaches: true,
        runtimeCaching: [
          {
            urlPattern: ({ request, url }) =>
              request.mode === "navigate" && !url.pathname.startsWith("/api/") && !url.pathname.startsWith("/cdn-cgi/"),
            handler: "NetworkOnly",
            options: { precacheFallback: { fallbackURL: "index.html" } },
          },
          {
            // Show the last loaded feed offline; always try the network first.
            urlPattern: ({ url }) => url.pathname.startsWith("/api/items") || url.pathname.startsWith("/api/stats"),
            handler: "NetworkFirst",
            options: { cacheName: "api", networkTimeoutSeconds: 5, expiration: { maxEntries: 50, maxAgeSeconds: 86400 } },
          },
        ],
      },
    }),
  ],
  server: { proxy: { "/api": "http://localhost:8787" } },
  // e2e/ holds the Playwright smoke test (npm run e2e), not vitest suites.
  test: { exclude: ["node_modules/**", "dist/**", "dist-demo/**", "e2e/**"] },
});
