import { registerSW } from "virtual:pwa-register";

// "prompt" mode: a new deploy is downloaded in the background, and the app shows a "new version"
// toast instead of silently serving the old bundle until every tab is closed.
const listeners = new Set<() => void>();
let pending = false;

export const updateSW = registerSW({
  immediate: true,
  onNeedRefresh() {
    pending = true;
    listeners.forEach((l) => l());
  },
  onRegisteredSW(_url, reg) {
    // An installed PWA can stay open for days: look for a new deploy every hour.
    if (reg) setInterval(() => reg.update().catch(() => undefined), 60 * 60 * 1000);
  },
});

export function onNeedRefresh(cb: () => void): () => void {
  if (pending) cb();
  listeners.add(cb);
  return () => listeners.delete(cb);
}
