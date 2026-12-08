// Fails if any skill script imports something other than node: built-ins or relative files.
// Usage: node tools/lint.mjs [repoRoot]
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(process.argv[2] ?? ".");
const scriptsDir = path.join(root, "skills", "compliance-auditor", "scripts");

const SPECIFIER = [
  /\bimport\s+(?:[^'"();]*?\s+from\s+)?["']([^"']+)["']/g, // import x from "y" / import "y"
  /\bexport\s+[^'"();]*?\s+from\s+["']([^"']+)["']/g,      // export { x } from "y"
  /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g,                // import("y")
  /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g,               // require("y")
];
const allowed = (s) => s.startsWith("node:") || s.startsWith("./") || s.startsWith("../");

function* walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(full);
    else if (/\.(mjs|js|cjs)$/.test(entry.name)) yield full;
  }
}

const problems = [];
if (fs.existsSync(scriptsDir)) {
  for (const file of walk(scriptsDir)) {
    const src = fs.readFileSync(file, "utf8");
    for (const re of SPECIFIER) {
      for (const m of src.matchAll(re)) {
        if (!allowed(m[1])) problems.push(`${path.relative(root, file)}: disallowed import "${m[1]}"`);
      }
    }
  }
}

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log("lint ok");
