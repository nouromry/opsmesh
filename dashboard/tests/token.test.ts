// Runs in the Docker build (node --test): the build fails if the token handling regresses.
import assert from "node:assert/strict";
import { test } from "node:test";

import { STORAGE_KEY, forgetToken, takeToken, tokenInfo } from "../lib/token.ts";

const TOKEN = [
  Buffer.from(JSON.stringify({ alg: "ES256" })).toString("base64url"),
  Buffer.from(JSON.stringify({ sub: "alice", exp: 1_900_000_000, kind: "viewer" })).toString("base64url"),
  "c2lnbmF0dXJl",
].join(".");

function browser(url: string) {
  const u = new URL(url);
  const session = new Map<string, string>();
  const local = new Map<string, string>();
  const replaced: (string | null | undefined)[] = [];
  const env = {
    location: { hash: u.hash, pathname: u.pathname, search: u.search },
    history: { replaceState: (_d: unknown, _t: string, next?: string | null) => void replaced.push(next) },
    sessionStorage: {
      getItem: (k: string) => session.get(k) ?? null,
      setItem: (k: string, v: string) => void session.set(k, v),
      removeItem: (k: string) => void session.delete(k),
    },
    localStorage: { setItem: (k: string, v: string) => void local.set(k, v) },
  };
  return { env, session, local, replaced };
}

test("the token moves from the fragment to sessionStorage and leaves the URL", () => {
  const b = browser(`http://localhost:8300/dashboard/approvals/?id=apr-1#token=${TOKEN}`);
  assert.equal(takeToken(b.env), TOKEN);
  assert.equal(b.session.get(STORAGE_KEY), TOKEN);
  assert.deepEqual(b.replaced, ["/dashboard/approvals/?id=apr-1"]);
  assert.equal(b.local.size, 0); // never localStorage
});

test("other fragment parameters are kept, only the token goes", () => {
  const b = browser(`http://localhost:8300/dashboard/#tab=diff&token=${TOKEN}`);
  takeToken(b.env);
  assert.deepEqual(b.replaced, ["/dashboard/#tab=diff"]);
});

test("a malformed token is removed from the URL and not stored", () => {
  const b = browser("http://localhost:8300/dashboard/#token=<script>alert(1)</script>");
  assert.equal(takeToken(b.env), null);
  assert.equal(b.replaced.length, 1);
  assert.equal(b.session.size, 0);
});

test("without a fragment the stored token is used and the URL is left alone", () => {
  const b = browser("http://localhost:8300/dashboard/decisions/");
  b.session.set(STORAGE_KEY, TOKEN);
  assert.equal(takeToken(b.env), TOKEN);
  assert.equal(b.replaced.length, 0);
  forgetToken(b.env);
  assert.equal(b.session.size, 0);
});

test("tokenInfo reads the viewer and expiry, and survives garbage", () => {
  assert.deepEqual(tokenInfo(TOKEN), { viewer: "alice", expiresAt: 1_900_000_000 });
  assert.deepEqual(tokenInfo("garbage"), { viewer: null, expiresAt: null });
});
