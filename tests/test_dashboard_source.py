"""Static checks on the dashboard's source (dashboard/). The Docker build runs the token tests and checks the
export (dashboard/scripts/check-build.mjs); these run in the normal suite, without Node, so CI enforces the
same rules even when no image is built."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
DASH = REPO / "dashboard"
SOURCE = sorted(p for d in ("app", "components", "lib") for p in (DASH / d).rglob("*") if p.suffix in (".ts", ".tsx"))


def text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_there_is_source_to_check():
    names = {p.relative_to(DASH).as_posix() for p in SOURCE}
    assert {"lib/token.ts", "lib/api.ts", "components/Shell.tsx", "app/page.tsx", "app/approvals/page.tsx",
            "app/incident/page.tsx", "app/decisions/page.tsx", "app/audit/page.tsx"} <= names


def test_the_token_leaves_the_url_and_lives_in_session_storage_only():
    token = text(DASH / "lib" / "token.ts")
    assert "history.replaceState" in token and "sessionStorage" in token
    assert "localStorage" not in token
    # Shell takes the token on load; nothing else reads the fragment or stores the token.
    assert "takeToken(window)" in text(DASH / "components" / "Shell.tsx")
    for path in SOURCE:
        if path.name != "token.ts":
            body = text(path)
            assert not re.search(r"\bsessionStorage\s*[.\[]|\.sessionStorage\b|location\.hash", body), path
    # the node tests that run in the Docker build check the behaviour itself
    tests = text(DASH / "tests" / "token.test.ts")
    assert "localStorage" in tests and "replaceState" in tests


@pytest.mark.parametrize("pattern, why", [
    (r"\blocalStorage\b", "the token must not outlive the tab"),
    (r"\bdocument\.cookie\b", "no cookies: the token is a bearer header"),
    (r"dangerouslySetInnerHTML|\.innerHTML\b|\bouterHTML\b|insertAdjacentHTML", "gateway data is never HTML"),
    (r"\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*['\"`]", "the CSP has no 'unsafe-eval'"),
    (r"https?://(?!localhost)", "everything comes from the gateway (connect-src 'self')"),
    (r"\bmethod:\s*['\"](POST|PUT|PATCH|DELETE)", "read-only: the dashboard only GETs"),
])
def test_the_source_never(pattern, why):
    hits = [f"{p.relative_to(DASH).as_posix()}:{n}" for p in SOURCE
            for n, line in enumerate(text(p).splitlines(), 1) if re.search(pattern, line)]
    assert not hits, f"{why}: {hits}"


def test_requests_send_the_token_as_a_header_only_and_are_not_cached():
    api = text(DASH / "lib" / "api.ts")
    for needed in ('credentials: "omit"', 'cache: "no-store"', 'referrerPolicy: "no-referrer"', "Authorization",
                   "`/api/"):
        assert needed in api, needed


def test_external_links_open_without_opener_or_referrer():
    for path in SOURCE:
        for tag in re.findall(r"<a\b[^>]*target=[^>]*>", text(path), re.S):
            assert 'rel="noopener noreferrer"' in tag, (path, tag)


def test_the_export_is_static_under_dashboard_without_source_maps():
    config = text(DASH / "next.config.mjs")
    for needed in ('output: "export"', 'basePath: "/dashboard"', "trailingSlash: true",
                   "productionBrowserSourceMaps: false", "poweredByHeader: false"):
        assert needed in config, needed


def test_dependencies_are_pinned_exactly_and_locked():
    package = json.loads(text(DASH / "package.json"))
    lock = json.loads(text(DASH / "package-lock.json"))
    wanted = package["dependencies"] | package["devDependencies"]
    assert all(re.fullmatch(r"\d+\.\d+\.\d+", v) for v in wanted.values()), wanted
    packages = lock["packages"]
    assert packages[""]["dependencies"] | packages[""]["devDependencies"] == wanted
    for name, version in wanted.items():
        assert packages[f"node_modules/{name}"]["version"] == version, name
    # every package is integrity-checked from the public registry, and none needs an install script
    for name, meta in packages.items():
        if name:
            assert meta.get("integrity", "").startswith("sha512-"), name
            assert meta["resolved"].startswith("https://registry.npmjs.org/"), name
            assert not meta.get("hasInstallScript"), name


def test_the_gateway_image_builds_the_dashboard_from_the_lock_with_a_pinned_node():
    dockerfile = text(REPO / "gateway" / "Dockerfile")
    assert re.search(r"FROM node:22-alpine@sha256:[0-9a-f]{64} AS dashboard", dockerfile)
    assert "npm ci --ignore-scripts" in dockerfile and "npm install" not in dockerfile
    assert "NEXT_TELEMETRY_DISABLED=1" in dockerfile
    build = next(line for line in dockerfile.splitlines() if "next build" in line)
    assert "node --test" in build and "check-build.mjs" in build
    assert "COPY --from=dashboard /build/out ./dashboard" in dockerfile and "DASHBOARD_DIR=/app/dashboard" in dockerfile
    # the runtime image has no Node: only the static files are copied over
    runtime = dockerfile.split("FROM python:", 1)[1]
    assert "node" not in runtime.replace("COPY --from=dashboard", "")


def test_build_output_and_modules_stay_out_of_git_and_the_build_context():
    ignored = text(DASH / ".gitignore").split()
    assert {"node_modules/", ".next/", "out/"} <= set(ignored)
    context = text(REPO / ".dockerignore").split()
    assert {"dashboard/node_modules", "dashboard/.next", "dashboard/out"} <= set(context)
