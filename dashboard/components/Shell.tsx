"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

import { TokenContext } from "@/lib/api";
import { forgetToken, takeToken, tokenInfo } from "@/lib/token";

const NAV = [
  { href: "/", label: "Overview" },
  { href: "/approvals/", label: "Approvals" },
  { href: "/decisions/", label: "Decision log" },
  { href: "/audit/", label: "Audit chain" },
];

export default function Shell({ children }: { children: React.ReactNode }) {
  const [token, setToken] = useState<string | null | undefined>(undefined);
  const [lapsed, setLapsed] = useState(false);
  const path = usePathname();

  useEffect(() => {
    setToken(takeToken(window)); // first thing: the token leaves the address bar
  }, []);

  const expired = useCallback(() => {
    forgetToken(window);
    setToken(null);
    setLapsed(true);
  }, []);

  const info = token ? tokenInfo(token) : null;
  return (
    <TokenContext.Provider value={{ token: token ?? null, expired }}>
      <header className="top">
        <div className="brand">
          <span className="logo" aria-hidden="true">◆</span> OpsMesh
          <span className="tag">read-only</span>
        </div>
        <nav aria-label="Pages">
          {NAV.map((n) => (
            <Link key={n.href} href={n.href} className={path === n.href ? "active" : undefined}>
              {n.label}
            </Link>
          ))}
        </nav>
        <div className="who">
          {info?.viewer ? (
            <>
              <span>Viewer: {info.viewer}</span>
              {info.expiresAt ? (
                <span className="muted">
                  until {new Date(info.expiresAt * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}
                </span>
              ) : null}
              <button type="button" className="link" onClick={expired}>
                Forget token
              </button>
            </>
          ) : null}
        </div>
      </header>
      <main>
        {token === undefined ? null : token === null ? <NoToken lapsed={lapsed} /> : children}
      </main>
      <footer className="foot">
        Read-only on purpose: approve in Slack or with <code>scripts/approve.py</code>; the kill switch is{" "}
        <code>scripts/approve.py kill-switch</code>.
      </footer>
    </TokenContext.Provider>
  );
}

function NoToken({ lapsed }: { lapsed: boolean }) {
  return (
    <section className="card empty">
      <h1>{lapsed ? "The gateway refused this viewer token (expired, or not valid)" : "A viewer token is needed"}</h1>
      <p>Open the link this prints (it holds a read-only token for 8 hours at most):</p>
      <pre>python scripts/dashboard.py</pre>
      <p className="muted">The token lives in this tab only (sessionStorage); closing the tab forgets it.</p>
    </section>
  );
}
