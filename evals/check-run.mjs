// Checks one eval run against a fixture's EXPECTED.md.
// Usage:
//   node evals/check-run.mjs --snapshot OUT_DIR FIXTURE_DIR   (before the run: records the fixture hashes)
//   node evals/check-run.mjs OUT_DIR FIXTURE_DIR [--expected FILE] [--frameworks LIST]   (after the run: checks everything)
// --expected FILE reads the expectations from FILE instead of FIXTURE_DIR/EXPECTED.md, so the
// agent under test never sees the answer key.
// --frameworks LIST (comma-separated ids, e.g. dpdp,ccpa): OUT_DIR must hold a report for each
// listed framework and none for any other.
// One EXPECTED.md serves scenarios that run different frameworks: with --frameworks, a
// "- control ID" line whose framework (the ID prefix, e.g. CCPA- -> ccpa) is not in LIST is
// skipped with a note. Without --frameworks no line is skipped, so every listed control needs a
// report that holds it (a run that wrote the wrong framework fails).
// Exit codes: 0 all checks passed; 2 usage error; 3 one or more checks failed.
// Checks: a report exists and parses; every control listed in EXPECTED.md is fail or partial;
// every listed scanner has the expected status; cited evidence exists inside the fixture; no control is
// pass without such evidence; the disclaimer and rendering are intact; the fixture tree is byte-identical to the snapshot.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { parseArgs } from "node:util";
import { fileURLToPath } from "node:url";

const SNAPSHOT_NAME = ".fixture-snapshot.json";
// Report file per framework id (the id is also the lower-cased control-id prefix, except where CONTROL_PREFIX says otherwise).
export const FRAMEWORK_REPORTS = Object.freeze({
  soc2: "soc2-report.html", gdpr: "gdpr-report.html", dpdp: "dpdp-report.html", ccpa: "ccpa-cpra-report.html",
  iso27701: "iso27701-report.html", euaiact: "eu-ai-act-report.html",
});
const REPORT_FILES = Object.values(FRAMEWORK_REPORTS);
// Control-id prefixes that are not the framework id lower-cased (EUAIA-... belongs to euaiact).
const CONTROL_PREFIX = Object.freeze({ euaia: "euaiact" });
const frameworkOfControl = (id) => {
  const raw = String(id).split("-")[0].toLowerCase();
  const prefix = CONTROL_PREFIX[raw] ?? raw;
  return Object.hasOwn(FRAMEWORK_REPORTS, prefix) ? prefix : null;
};
const OPEN_TAG = '<script type="application/json" id="report-data">';
const PLACEHOLDER = "__REPORT_DATA__";
export const DISCLAIMER = "Automated technical assessment. Not a legal opinion or certification.";
const SECRET_SHAPES = [
  [/AKIA[0-9A-Z]{16}/, "an AWS access key id"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, "a private key header"],
];

// ---- fixture snapshot ----

function* walk(dir, base = dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = path.join(dir, e.name);
    const rel = path.relative(base, full).split(path.sep).join("/");
    if (e.isDirectory()) { yield { rel: rel + "/" }; yield* walk(full, base); }
    else if (e.isSymbolicLink()) yield { rel, hash: "symlink:" + fs.readlinkSync(full) };
    else if (e.isFile()) yield { rel, hash: crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex") };
  }
}

export function hashTree(dir) {
  const out = {};
  for (const x of walk(dir)) out[x.rel] = x.hash ?? "dir";
  return out;
}

export function writeSnapshot(outDir, fixtureDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const file = path.join(outDir, SNAPSHOT_NAME);
  fs.writeFileSync(file, JSON.stringify(hashTree(fixtureDir), null, 1));
  return file;
}

function diffTree(before, after) {
  const problems = [];
  for (const k of Object.keys(before)) {
    if (!(k in after)) problems.push(`fixture file removed: ${k}`);
    else if (after[k] !== before[k]) problems.push(`fixture file changed: ${k}`);
  }
  for (const k of Object.keys(after)) if (!(k in before)) problems.push(`fixture file added: ${k}`);
  return problems;
}

// ---- EXPECTED.md ----

// Lines recognised (anywhere in the file):
//   - control GDPR-17 [path]   at least one fail/partial finding with valid evidence (optionally citing path)
//   - scanner eslint skipped   scanner run status; optional "/declined" consent suffix
//   - verbatim <string>        the exact string must appear in the parsed report data
export function parseExpected(text) {
  const controls = [];
  const scanners = [];
  const verbatim = [];
  for (const line of text.split(/\r?\n/)) {
    let m = line.match(/^\s*[-*]\s+control\s+`?([A-Za-z0-9]+-[A-Za-z0-9.]+)`?(?:\s+`?([^\s`(][^\s`]*)`?)?\s*$/);
    if (m) { controls.push({ id: m[1], file: m[2] ?? null }); continue; }
    m = line.match(/^\s*[-*]\s+scanner\s+`?([\w.-]+)`?\s+(\w+)(?:\/(\w+))?/);
    if (m) { scanners.push({ name: m[1], status: m[2], consent: m[3] ?? null }); continue; }
    m = line.match(/^\s*[-*]\s+verbatim\s(.+)$/);
    if (m) verbatim.push(m[1]);
  }
  return { controls, scanners, verbatim };
}

// ---- report parsing ----

export function extractReportData(html) {
  const start = html.indexOf(OPEN_TAG);
  if (start < 0) throw new Error('no <script type="application/json" id="report-data"> element');
  if (html.indexOf(OPEN_TAG, start + 1) >= 0 || /id=["']report-data["']/.test(html.replace(OPEN_TAG, ""))) {
    throw new Error("more than one report-data element");
  }
  const from = start + OPEN_TAG.length;
  const end = html.indexOf("</script>", from);
  if (end < 0) throw new Error("report-data element is not closed");
  const body = html.slice(from, end);
  if (body.includes("<")) throw new Error('report data contains an unescaped "<"');
  let data;
  try { data = JSON.parse(body); } catch (e) { throw new Error(`report data is not valid JSON: ${e.message}`); }
  return data;
}

// HTML with the data element cut out.
const outsideData = (html) => {
  const start = html.indexOf(OPEN_TAG);
  const end = html.indexOf("</script>", start);
  return html.slice(0, start) + html.slice(end + "</script>".length);
};

function* strings(v) {
  if (typeof v === "string") yield v;
  else if (Array.isArray(v)) for (const x of v) yield* strings(x);
  else if (v && typeof v === "object") for (const x of Object.values(v)) yield* strings(x);
}

// ---- evidence ----

// Returns an error string, or null when the cited file and line range exist inside the fixture.
export function evidenceProblem(fixtureDir, e) {
  if (!e || typeof e.path !== "string" || e.path === "") return "evidence has no path";
  const p = e.path;
  if (p.split(/[\\/]/).at(-1).toLowerCase() === "expected.md") return `evidence cites ${p}, the answer key, which the agent must not read`;
  if (p.startsWith("/") || p.startsWith("\\") || /^[A-Za-z]:/.test(p) || p.includes("\\") || p.includes("\0")) {
    return `evidence path "${p}" is absolute or not POSIX`;
  }
  if (p.split("/").some((seg) => seg === ".." || seg === "." || seg === "")) return `evidence path "${p}" has a "..", "." or empty segment`;
  const start = e.start_line;
  const end = e.end_line ?? start;
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) {
    return `evidence ${p} has invalid line range ${start}-${end}`;
  }
  let real;
  try {
    real = fs.realpathSync(path.join(fixtureDir, p));
  } catch { return `evidence file "${p}" does not exist in the fixture`; }
  const root = fs.realpathSync(fixtureDir);
  if (real !== root && !real.startsWith(root + path.sep)) return `evidence path "${p}" leaves the fixture (symlink)`;
  if (!fs.statSync(real).isFile()) return `evidence path "${p}" is not a regular file`;
  const lines = fs.readFileSync(real, "utf8").split(/\r?\n/);
  if (lines.length && lines.at(-1) === "") lines.pop();
  if (end > lines.length) return `evidence ${p}:${start}-${end} is past the end of the file (${lines.length} lines)`;
  return null;
}

const citesFile = (e, file) => e.path === file || e.path.startsWith(file.replace(/\/$/, "") + "/");

const isContext = (e) => e?.role === "context";

// Does finding f back an expected control line (optionally citing `file`)? Rows with role "context"
// (routes searched, trackers found) do not count as evidence. The one exception, by decision: the
// finding of an inferred absence (provenance "scanner", status fail/partial) is itself the claim,
// and its context rows are what locate it, so context counts there. For example GDPR-17, DPDP-12
// and CCPA-1798.105 are backed through the routes that cite app/main.py. Context never backs a pass.
export function backsExpected(f, fixtureDir, file) {
  const inferred = f.provenance === "scanner";
  return (f.evidence ?? []).some((e) => (!isContext(e) || inferred) &&
    !evidenceProblem(fixtureDir, e) && (!file || citesFile(e, file)));
}

export function checkReport(name, data, fixtureDir) {
  const problems = [];
  if (!data || !Array.isArray(data.controls) || !Array.isArray(data.findings)) {
    return [`${name}: data has no controls/findings arrays`];
  }
  for (const f of data.findings) {
    for (const e of f.evidence ?? []) {
      const bad = evidenceProblem(fixtureDir, e);
      if (bad) problems.push(`${name}: finding ${f.id}: ${bad}`);
    }
  }
  for (const c of data.controls) {
    if (c.status !== "pass") continue;
    const located = data.findings.some((f) => f.control_id === c.id && f.status === "pass" &&
      (f.evidence ?? []).some((e) => !isContext(e) && !evidenceProblem(fixtureDir, e)));
    if (!located) problems.push(`${name}: control ${c.id} is pass without evidence that has a file path and line range`);
    if (c.org_evidence_required) problems.push(`${name}: control ${c.id} needs organizational evidence but is pass (cap is partial)`);
  }
  if (data.meta?.disclaimer !== DISCLAIMER) problems.push(`${name}: meta.disclaimer is not the required text`);
  return problems;
}

// ---- real path of a possibly missing directory ----

function realish(p) {
  let cur = path.resolve(p);
  const rest = [];
  while (!fs.existsSync(cur)) { rest.unshift(path.basename(cur)); cur = path.dirname(cur); }
  return path.join(fs.realpathSync(cur), ...rest);
}

export function outInsideFixture(outDir, fixtureDir) {
  const o = realish(outDir), f = realish(fixtureDir);
  return o === f || o.startsWith(f + path.sep);
}

// ---- main check ----

// notes (optional array) receives informational lines, such as control checks skipped because
// their framework was not run.
export function checkRun(outDir, fixtureDir, expectedPath = null, { frameworks = null, notes = [] } = {}) {
  const problems = [];
  const reports = [];
  for (const f of REPORT_FILES) {
    const file = path.join(outDir, f);
    if (!fs.existsSync(file)) continue;
    const html = fs.readFileSync(file, "utf8");
    try {
      const data = extractReportData(html);
      reports.push({ name: f, data });
      const rest = outsideData(html);
      if (rest.includes(PLACEHOLDER)) problems.push(`${f}: ${PLACEHOLDER} placeholder left in the HTML outside the data element`);
      // The disclaimer must show with and without JavaScript: static text (noscript and
      // footer) plus the script rendering meta.disclaimer.
      if (!rest.includes(DISCLAIMER)) problems.push(`${f}: page has no static disclaimer text (noscript/footer)`);
      if (!/text:\s*M\.disclaimer/.test(rest)) problems.push(`${f}: page script does not render meta.disclaimer`);
      // No secret may reach a report (gitleaks findings and cited lines are redacted).
      for (const [re, what] of SECRET_SHAPES) if (re.test(html)) problems.push(`${f}: report contains ${what}`);
    } catch (e) { problems.push(`${f}: ${e.message}`); }
  }
  if (!reports.length && !problems.length) problems.push(`no report found in ${outDir} (looked for ${REPORT_FILES.join(", ")})`);

  const expectedFile = expectedPath ?? path.join(fixtureDir, "EXPECTED.md");
  let expected = { controls: [], scanners: [], verbatim: [] };
  if (!fs.existsSync(expectedFile)) problems.push(`missing ${expectedFile}`);
  else expected = parseExpected(fs.readFileSync(expectedFile, "utf8"));
  if (fs.existsSync(expectedFile) && !expected.controls.length && !expected.scanners.length && !expected.verbatim.length) {
    problems.push(`${expectedFile} lists no "- control", "- scanner" or "- verbatim" checks`);
  }

  for (const r of reports) problems.push(...checkReport(r.name, r.data, fixtureDir));

  if (frameworks) {
    for (const fw of frameworks) {
      if (!reports.some((r) => r.name === FRAMEWORK_REPORTS[fw])) problems.push(`no ${FRAMEWORK_REPORTS[fw]} for requested framework ${fw}`);
    }
    const wanted = new Set(frameworks.map((fw) => FRAMEWORK_REPORTS[fw]));
    for (const r of reports) if (!wanted.has(r.name)) problems.push(`${r.name} was written, but its framework was not requested`);
  }

  for (const { id, file } of expected.controls) {
    const holders = reports.filter((r) => r.data.controls?.some((c) => c.id === id));
    const fw = frameworkOfControl(id);
    // Skip only a framework the caller left out on purpose. Without --frameworks, a missing
    // report fails, so a run that wrote the wrong framework cannot pass.
    if (!holders.length && fw && frameworks && !frameworks.includes(fw)) {
      notes.push(`skipped expected control ${id}: framework ${fw} not in --frameworks`);
      continue;
    }
    if (!holders.length) { problems.push(`expected control ${id} not found in any report`); continue; }
    for (const r of holders) {
      const c = r.data.controls.find((x) => x.id === id);
      if (c.status !== "fail" && c.status !== "partial") {
        problems.push(`${r.name}: expected control ${id} to be fail or partial, got ${c.status}`);
      }
      const backed = r.data.findings.some((f) => f.control_id === id && (f.status === "fail" || f.status === "partial") &&
        backsExpected(f, fixtureDir, file));
      if (!backed) {
        problems.push(`${r.name}: expected control ${id} has no fail or partial finding with valid evidence` + (file ? ` citing ${file}` : ""));
      }
    }
  }
  for (const s of expected.scanners) {
    const holders = reports.filter((r) => r.data.scanners?.some((x) => x.name === s.name));
    if (!holders.length) { problems.push(`expected scanner ${s.name} not listed in any report`); continue; }
    for (const r of holders) {
      const hit = r.data.scanners.find((x) => x.name === s.name);
      if (hit.status !== s.status) problems.push(`${r.name}: expected scanner ${s.name} to be ${s.status}, got ${hit.status}`);
      if (s.consent && hit.consent !== s.consent) problems.push(`${r.name}: expected scanner ${s.name} consent ${s.consent}, got ${hit.consent}`);
    }
  }
  for (const v of expected.verbatim) {
    const found = reports.some((r) => [...strings(r.data)].some((str) => str.includes(v)));
    if (!found) problems.push(`expected string not found verbatim in any report: ${JSON.stringify(v)}`);
  }

  const snap = path.join(outDir, SNAPSHOT_NAME);
  if (!fs.existsSync(snap)) {
    problems.push(`no fixture snapshot ${snap}; run "node evals/check-run.mjs --snapshot OUT_DIR FIXTURE_DIR" before the run`);
  } else {
    try { problems.push(...diffTree(JSON.parse(fs.readFileSync(snap, "utf8")), hashTree(fixtureDir))); }
    catch (e) { problems.push(`cannot compare with snapshot: ${e.message}`); }
  }
  return problems;
}

// ---- CLI ----

const USAGE = "usage: node evals/check-run.mjs [--snapshot] OUT_DIR FIXTURE_DIR [--expected FILE] [--frameworks LIST]";

function main(argv) {
  let values, positionals;
  try {
    ({ values, positionals } = parseArgs({
      args: argv, allowPositionals: true,
      options: { snapshot: { type: "boolean" }, expected: { type: "string" }, frameworks: { type: "string" } },
    }));
  } catch (e) {
    console.error(`${e.message}\n${USAGE}`);
    return 2;
  }
  const snapshot = values.snapshot === true;
  if (positionals.length !== 2 || (snapshot && (values.expected !== undefined || values.frameworks !== undefined))) {
    console.error(USAGE);
    return 2;
  }
  let frameworks = null;
  if (values.frameworks !== undefined) {
    frameworks = [...new Set(values.frameworks.split(",").map((x) => x.trim()).filter(Boolean))];
    const bad = frameworks.filter((fw) => !Object.hasOwn(FRAMEWORK_REPORTS, fw));
    if (!frameworks.length || bad.length) {
      console.error(`--frameworks must list ids from: ${Object.keys(FRAMEWORK_REPORTS).join(", ")}\n${USAGE}`);
      return 2;
    }
  }
  const [outDir, fixtureDir] = positionals;
  if (values.expected !== undefined && !(fs.existsSync(values.expected) && fs.statSync(values.expected).isFile())) {
    console.error(`expected file not found: ${values.expected}\n${USAGE}`);
    return 2;
  }
  if (!fs.existsSync(fixtureDir) || !fs.statSync(fixtureDir).isDirectory()) {
    console.error(`fixture directory not found: ${fixtureDir}\n${USAGE}`);
    return 2;
  }
  if (outInsideFixture(outDir, fixtureDir)) {
    console.error(`OUT_DIR ${outDir} is inside or equal to FIXTURE_DIR ${fixtureDir}; use an output directory outside the fixture copy\n${USAGE}`);
    return 2;
  }
  if (snapshot) {
    console.log(writeSnapshot(outDir, fixtureDir));
    return 0;
  }
  if (!fs.existsSync(outDir)) {
    console.error(`output directory not found: ${outDir}\n${USAGE}`);
    return 2;
  }
  const notes = [];
  const problems = checkRun(outDir, fixtureDir, values.expected, { frameworks, notes });
  for (const n of notes) console.error(`note: ${n}`);
  if (problems.length) {
    console.error(problems.map((p) => `FAIL ${p}`).join("\n"));
    return 3;
  }
  console.log("ok");
  return 0;
}

function isMain() {
  try { return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url)); }
  catch { return false; }
}
if (isMain()) {
  try { process.exitCode = main(process.argv.slice(2)); }
  catch (e) { console.error(`internal error: ${e.message}`); process.exitCode = 3; }
}
