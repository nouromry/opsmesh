/**
 * The viewer token: read once from the URL fragment (#token=...), then kept in sessionStorage only.
 *
 * - The fragment is never sent to a server, and history.replaceState removes it from the address bar
 *   (and from this history entry) before anything else runs, so it does not stay visible, in the
 *   history, or in a bookmark or a screenshot.
 * - sessionStorage only, never a store that outlives the tab: closing the tab forgets the token.
 * - The token only reads (GET /api/*); the gateway refuses it everywhere else.
 *
 * No imports: tests/token.test.ts runs this file directly with node --test.
 */

export const STORAGE_KEY = "opsmesh.viewer-token";
const JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

export interface BrowserEnv {
  location: { hash: string; pathname: string; search: string };
  history: { replaceState(data: unknown, unused: string, url?: string | null): void };
  sessionStorage: { getItem(key: string): string | null; setItem(key: string, value: string): void; removeItem(key: string): void };
}

/** Moves a #token=... into sessionStorage and strips it from the URL. Returns the token in use, if any. */
export function takeToken(env: BrowserEnv): string | null {
  const params = new URLSearchParams(env.location.hash.replace(/^#/, ""));
  const fromUrl = params.get("token");
  if (fromUrl !== null) {
    params.delete("token");
    const rest = params.toString();
    env.history.replaceState(null, "", env.location.pathname + env.location.search + (rest ? `#${rest}` : ""));
    if (JWT.test(fromUrl)) {
      env.sessionStorage.setItem(STORAGE_KEY, fromUrl);
    }
  }
  return env.sessionStorage.getItem(STORAGE_KEY);
}

export function forgetToken(env: Pick<BrowserEnv, "sessionStorage">): void {
  env.sessionStorage.removeItem(STORAGE_KEY);
}

export interface TokenInfo {
  viewer: string | null;
  expiresAt: number | null; // epoch seconds
}

/** What the token says about itself (not verified here: the gateway verifies it on every request). */
export function tokenInfo(token: string): TokenInfo {
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const claims = JSON.parse(atob(part + "=".repeat((4 - (part.length % 4)) % 4)));
    return {
      viewer: typeof claims.sub === "string" ? claims.sub : null,
      expiresAt: typeof claims.exp === "number" ? claims.exp : null,
    };
  } catch {
    return { viewer: null, expiresAt: null };
  }
}
