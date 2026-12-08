// Generates the .tsx and .js copies of every ast-grep rule written for TypeScript.
// A rule has exactly one language, and ast-grep treats .ts, .tsx and .js as separate languages.
// Usage: node tools/gen-rules.mjs          (write the copies)
//        node tools/gen-rules.mjs --check  (exit 1 if any copy is missing or stale)
// A .ts rule containing the line "# gen-rules: no-js" gets no generated .js copy
// (its .js rule is hand-written because the JavaScript grammar uses other node kinds).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const rulesDir = path.join(root, "skills", "compliance-auditor", "assets", "ast-grep", "rules");
const NO_JS = /^# gen-rules: no-js\b.*$/m;

const TARGETS = [
  { ext: "tsx", language: "tsx" },
  { ext: "js", language: "javascript" },
];

function* walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) yield* walk(full);
    else if (e.name.endsWith(".ts.yml")) yield full;
  }
}

export function generate(source, srcName, { ext, language }) {
  const body = source
    .replace(NO_JS, "")
    .replace(/^\n+/, "")
    .replace(/^id:\s*(\S+)-ts\s*$/gm, `id: $1-${ext}`)
    .replace(/^language:\s*typescript\s*$/gm, `language: ${language}`);
  return `# GENERATED from ${srcName} by tools/gen-rules.mjs. Do not edit; edit the .ts rule and rerun.\n${body}`;
}

export function plan() {
  const out = [];
  for (const src of walk(rulesDir)) {
    const text = fs.readFileSync(src, "utf8");
    if (!/^language:\s*typescript\s*$/m.test(text)) throw new Error(`${src}: expected language: typescript`);
    for (const t of TARGETS) {
      if (t.ext === "js" && NO_JS.test(text)) continue;
      out.push({ file: src.replace(/\.ts\.yml$/, `.${t.ext}.yml`), content: generate(text, path.basename(src), t) });
    }
  }
  return out;
}

function main(argv) {
  const check = argv.includes("--check");
  const stale = [];
  for (const { file, content } of plan()) {
    const current = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null;
    if (current === content) continue;
    if (check) stale.push(path.relative(root, file));
    else fs.writeFileSync(file, content);
  }
  if (stale.length) {
    console.error(`stale or missing generated rules (run node tools/gen-rules.mjs):\n${stale.join("\n")}`);
    return 1;
  }
  console.log(check ? "generated rules up to date" : "generated rules written");
  return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  process.exitCode = main(process.argv.slice(2));
}
