import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "./api";
import { buildIndex, type ProductIndex } from "./products";
import { checkStack, componentKeys, packKeys, type CheckResult, type Component, type KbResult } from "./stackCheck";

// Both stay in memory until the page is reloaded: the lists change once per fetch, and the stack itself is never sent.
let products: Promise<ProductIndex> | null = null;
const known = new Map<string, KbResult>();

const loadProducts = () =>
  (products ??= api.kbProducts().then(buildIndex).catch((e) => {
    products = null;
    throw e;
  }));

export function useProducts(): { index: ProductIndex | null; error: boolean; retry: () => void } {
  const [index, setIndex] = useState<ProductIndex | null>(null);
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let on = true;
    setError(false);
    loadProducts().then((i) => on && setIndex(i), () => on && setError(true));
    return () => {
      on = false;
    };
  }, [attempt]);
  return { index, error, retry: () => setAttempt((n) => n + 1) };
}

const PARALLEL = 4;
const EMPTY: CheckResult = { findings: [], ruledOut: 0, truncated: [] };

export interface StackCheck {
  result: CheckResult;
  /** Share of the CVE lists that has arrived, 0..1. */
  progress: number;
  busy: boolean;
  error: boolean;
  retry: () => void;
}

/** Fetches the CVEs of the products in the stack (only those not loaded before) and compares the versions. */
export function useStackCheck(components: readonly Component[], index: ProductIndex | null): StackCheck {
  const [loaded, setLoaded] = useState(0); // number of answers so far; the answers are in `known`
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const pending = useRef(new Set<string>());
  const keys = useMemo(() => componentKeys(components), [components]);

  useEffect(() => {
    if (!index) return;
    setError(false);
    const wanted = keys.filter((k) => !known.has(k.join("|")) && !pending.current.has(k.join("|")));
    const packs = packKeys(wanted, index);
    for (const k of wanted) pending.current.add(k.join("|"));
    const worker = async () => {
      for (let pack = packs.shift(); pack; pack = packs.shift()) {
        try {
          for (const r of await api.kbMatch(pack)) known.set(`${r.product}|${r.vendor}`, r);
        } catch {
          setError(true);
        }
        for (const k of pack) pending.current.delete(k.join("|"));
        setLoaded((n) => n + 1);
      }
    };
    for (let i = 0; i < PARALLEL; i++) void worker();
  }, [keys, index, attempt]);

  const have = keys.flatMap((k) => known.get(k.join("|")) ?? []);
  // eslint-disable-next-line react-hooks/exhaustive-deps -- `loaded` stands for the contents of `known`
  const result = useMemo(() => (have.length ? checkStack(components, have) : EMPTY), [components, loaded, have.length]);
  return { result, progress: keys.length ? have.length / keys.length : 1, busy: !error && have.length < keys.length, error, retry: () => setAttempt((n) => n + 1) };
}
