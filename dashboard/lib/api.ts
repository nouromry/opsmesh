"use client";

import { createContext, useContext, useEffect, useRef, useState } from "react";

/** The viewer token and a way to drop it, shared by every page (set by components/Shell.tsx). */
export const TokenContext = createContext<{ token: string | null; expired: () => void }>({
  token: null,
  expired: () => undefined,
});

export class Unauthorized extends Error {}

/** GET /api/<path> with the viewer token. Same origin, no cookies, no referrer, never cached. */
export async function getJson<T>(path: string, token: string): Promise<T> {
  const r = await fetch(`/api/${path}`, {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (r.status === 401) {
    throw new Unauthorized("The gateway refused the viewer token (missing, expired or not valid).");
  }
  const body = await r.json().catch(() => ({}));
  if (!r.ok) {
    throw new Error(typeof body.error === "string" ? body.error : `HTTP ${r.status}`);
  }
  return body as T;
}

export interface Loaded<T> {
  data: T | null;
  error: string | null;
  refreshedAt: Date | null;
}

/** Loads an API path, and again every `everyMs` milliseconds when given (live pages). */
export function useApi<T>(path: string | null, everyMs = 0): Loaded<T> {
  const { token, expired } = useContext(TokenContext);
  const [state, setState] = useState<Loaded<T>>({ data: null, error: null, refreshedAt: null });
  const current = useRef(path);
  current.current = path;

  useEffect(() => {
    if (!token || !path) {
      return;
    }
    let stopped = false;
    const load = () =>
      getJson<T>(path, token)
        .then((data) => !stopped && current.current === path && setState({ data, error: null, refreshedAt: new Date() }))
        .catch((e: unknown) => {
          if (e instanceof Unauthorized) {
            expired();
          } else if (!stopped) {
            setState((s) => ({ ...s, error: e instanceof Error ? e.message : String(e) }));
          }
        });
    setState((s) => ({ ...s, data: null, error: null }));
    load();
    const timer = everyMs > 0 ? setInterval(load, everyMs) : undefined;
    return () => {
      stopped = true;
      if (timer) clearInterval(timer);
    };
  }, [path, token, everyMs, expired]);

  return state;
}

/** A query parameter of the current page (static export: read in the browser, after the first render). */
export function useQueryParam(name: string): string | null | undefined {
  const [value, setValue] = useState<string | null | undefined>(undefined);
  useEffect(() => {
    const read = () => setValue(new URLSearchParams(window.location.search).get(name));
    read();
    window.addEventListener("popstate", read);
    return () => window.removeEventListener("popstate", read);
  }, [name]);
  return value;
}
