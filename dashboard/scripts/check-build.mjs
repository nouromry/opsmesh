// Runs in the Docker build after `next build`: fails the image if the export breaks a dashboard rule.
//   node scripts/check-build.mjs out
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = process.argv[2] ?? "out";
const files = [];
(function walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    statSync(path).isDirectory() ? walk(path) : files.push(path);
  }
})(root);

const problems = [];
const bad = (file, why) => problems.push(`${relative(root, file)}: ${why}`);
let inline = 0;

for (const file of files) {
  if (file.endsWith(".map")) bad(file, "source map in the export");
  if (!/\.(html|js|txt|css)$/.test(file)) continue;
  const text = readFileSync(file, "utf8");
  if (/\blocalStorage\b/.test(text)) bad(file, "uses localStorage (the token belongs in sessionStorage only)");
  if (/eyJ[\w-]{10,}\.[\w-]{10,}\./.test(text)) bad(file, "contains something that looks like a token");
  if (file.endsWith(".html")) {
    if (/<[^>]+\sstyle=/i.test(text)) bad(file, "inline style attribute (CSP style-src 'self' would block it)");
    if (/<script[^>]+\bsrc=["']?(?:https?:)?\/\//i.test(text)) bad(file, "script from another origin");
    inline += (text.match(/<script(?![^>]*\bsrc=)[^>]*>/gi) ?? []).length;
  }
}

const pages = files.filter((f) => f.endsWith("index.html")).map((f) => relative(root, f).replace(/\\/g, "/"));
for (const page of ["index.html", "approvals/index.html", "incident/index.html", "decisions/index.html", "audit/index.html"]) {
  if (!pages.includes(page)) problems.push(`missing page ${page}`);
}

if (problems.length) {
  console.error(`dashboard build check FAILED:\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log(`dashboard build check ok: ${files.length} files, ${pages.length} pages, ${inline} inline scripts (hashed into the CSP by the gateway)`);
