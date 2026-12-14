// Remembers when the app was last left (localStorage), so items fetched after that can be marked "BARU".
const KEY = "rf:lastVisit";

function read(): number | null {
  try {
    const v = Number(localStorage.getItem(KEY));
    return Number.isFinite(v) && v > 0 ? v : null;
  } catch {
    return null;
  }
}

/** When the previous session ended (null on the very first visit). Fixed for this page load. */
export const previousVisit = read();

function save() {
  try {
    localStorage.setItem(KEY, String(Date.now()));
  } catch {
    /* private mode */
  }
}

window.addEventListener("pagehide", save);
document.addEventListener("visibilitychange", () => document.visibilityState === "hidden" && save());
