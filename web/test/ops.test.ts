import { describe, expect, it, vi } from "vitest";
import { assessHealth, dispatchFetch, formatHealthAlert, healthKey, type SourceRow } from "../worker/ops";

const NOW = Date.parse("2026-12-14T12:00:00Z");
const ago = (h: number) => new Date(NOW - h * 3600_000).toISOString();
const row = (source: string, runH: number | null, okH: number | null, status = "ok"): SourceRow => ({
  source, last_run: runH == null ? null : ago(runH), last_success: okH == null ? null : ago(okH), last_status: status,
});

describe("assessHealth", () => {
  it("is healthy when every source succeeded recently", () => {
    const h = assessHealth([row("nvd", 1, 1), row("rss", 1, 1)], NOW, 6);
    expect(h).toEqual({ stalled: false, failing: [] });
    expect(healthKey(h)).toBe("");
  });
  it("flags a source that runs but keeps failing", () => {
    const h = assessHealth([row("nvd", 1, 1), row("kev", 1, 9, "error: 503"), row("ghsa", 1, null, "error: 401")], NOW, 6);
    expect(h.stalled).toBe(false);
    expect(h.failing.map((f) => f.source)).toEqual(["ghsa", "kev"]);
    expect(healthKey(h)).toBe("ghsa,kev");
  });
  it("ignores sources that no longer run (disabled for > 7 days)", () => {
    expect(assessHealth([row("nvd", 1, 1), row("old", 24 * 10, 24 * 10)], NOW, 6).failing).toEqual([]);
  });
  it("detects a stalled pipeline when nothing ran within the window", () => {
    const h = assessHealth([row("nvd", 8, 8), row("rss", 9, 9)], NOW, 6);
    expect(h.stalled).toBe(true);
    expect(healthKey(h)).toBe("stalled;nvd,rss");
  });
  it("is not stalled with no sources yet (fresh install)", () => {
    expect(assessHealth([], NOW, 6).stalled).toBe(false);
  });
});

describe("formatHealthAlert", () => {
  it("escapes source status text", () => {
    const text = formatHealthAlert({ stalled: false, failing: [{ source: "rss", last_success: null, status: "error: <b>x</b>" }] }, 6);
    expect(text).toContain("&lt;b&gt;x&lt;/b&gt;");
    expect(text).not.toContain("<b>x</b>");
  });
  it("announces recovery", () => {
    expect(formatHealthAlert({ stalled: false, failing: [] }, 6)).toContain("normal");
  });
});

describe("dispatchFetch", () => {
  it("does nothing until token and repo are configured", async () => {
    const f = vi.fn();
    expect(await dispatchFetch({ GH_REPO: "a/b" } as never, f)).toMatchObject({ dispatched: false });
    expect(await dispatchFetch({ GH_DISPATCH_TOKEN: "t", GH_REPO: "REPLACE_WITH_GH_REPO" } as never, f)).toMatchObject({ dispatched: false });
    expect(f).not.toHaveBeenCalled();
  });
  it("calls the workflow_dispatch API for fetch.yml on main", async () => {
    const f = vi.fn(async () => new Response(null, { status: 204 }));
    const r = await dispatchFetch({ GH_DISPATCH_TOKEN: "t", GH_REPO: "GeryTrstno/reconfeed" } as never, f as never);
    expect(r).toEqual({ dispatched: true });
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://api.github.com/repos/GeryTrstno/reconfeed/actions/workflows/fetch.yml/dispatches");
    expect(JSON.parse(init.body as string)).toEqual({ ref: "main" });
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer t");
  });
  it("reports API errors", async () => {
    const f = vi.fn(async () => new Response("no", { status: 403 }));
    expect(await dispatchFetch({ GH_DISPATCH_TOKEN: "t", GH_REPO: "a/b" } as never, f as never)).toEqual({ dispatched: false, reason: "github 403" });
  });
});
