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
        navigateFallbackDenylist: [/^\/api\//, /^\/cdn-cgi\//],
        runtimeCaching: [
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
});
