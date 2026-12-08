// Checks one eval run against a fixture's EXPECTED.md.
// Usage:
//   node evals/check-run.mjs --snapshot OUT_DIR FIXTURE_DIR   (before the run: records the fixture hashes)
//   node evals/check-run.mjs OUT_DIR FIXTURE_DIR              (after the run: checks everything)
// Exit codes: 0 all checks passed; 2 usage error; 3 one or more checks failed.
// Checks: a report exists and parses; every control listed in EXPECTED.md is fail or partial;
// every listed scanner has the expected status; no control is pass without a cited file and line
// range; the fixture tree is byte-identical to the snapshot.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const SNAPSHOT_NAME = ".fixture-snapshot.json";
const REPORT_FILES = ["soc2-report.html", "gdpr-report.html", "dpdp-report.html", "ccpa-cpra-report.html"];
const OPEN_TAG = '<script type="application/json" id="report-data">';
const UNAVAILABLE = "(source not available: ";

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

// Lines under any heading of the form:
//   - control GDPR-17        (must end as fail or partial)
//   - scanner eslint skipped (scanner run status; optional "/declined" consent suffix)
export function parseExpected(text) {
  const controls = [];
  const scanners = [];
  for (const line of text.split(/\r?\n/)) {
    let m = line.match(/^\s*[-*]\s+control\s+`?([A-Za-z0-9]+-[A-Za-z0-9.]+)`?/);
    if (m) { controls.push(m[1]); continue; }
    m = line.match(/^\s*[-*]\s+scanner\s+`?([\w.-]+)`?\s+(\w+)(?:\/(\w+))?/);
    if (m) scanners.push({ name: m[1], status: m[2], consent: m[3] ?? null });
  }
  return { controls, scanners };
}

// ---- report parsing ----

export function extractReportData(html) {
  const start = html.indexOf(OPEN_TAG);
  if (start < 0) throw new Error('no <script type="application/json" id="report-data"> element');
  if (html.indexOf(OPEN_TAG, start + 1) >= 0) throw new Error("more than one report-data element");
  const from = start + OPEN_TAG.length;
  const end = html.indexOf("</script>", from);
  if (end < 0) throw new Error("report-data element is not closed");
  const body = html.slice(from, end);
  if (body.includes("<")) throw new Error('report data contains an unescaped "<"');
  try { return JSON.parse(body); } catch (e) { throw new Error(`report data is not valid JSON: ${e.message}`); }
}

const hasLocatedEvidence = (f) =>
  Array.isArray(f.evidence) && f.evidence.some((e) =>
    e && typeof e.path === "string" && e.path !== "" && Number.isInteger(e.start_line) && e.start_line >= 1 &&
    !String(e.snippet ?? "").startsWith(UNAVAILABLE));

export function checkReport(name, data) {
  const problems = [];
  if (!data || !Array.isArray(data.controls) || !Array.isArray(data.findings)) {
    return [`${name}: data has no controls/findings arrays`];
  }
  for (const c of data.controls) {
    if (c.status !== "pass") continue;
    const located = data.findings.some((f) => f.control_id === c.id && f.status === "pass" && hasLocatedEvidence(f));
    if (!located) problems.push(`${name}: control ${c.id} is pass without evidence that has a file path and line range`);
    if (c.org_evidence_required) problems.push(`${name}: control ${c.id} needs organizational evidence but is pass (cap is partial)`);
  }
  if (typeof data.meta?.disclaimer !== "string" || data.meta.disclaimer === "") {
    problems.push(`${name}: meta.disclaimer is missing`);
  }
  return problems;
}

// ---- main check ----

export function checkRun(outDir, fixtureDir) {
  const problems = [];
  const reports = [];
  for (const f of REPORT_FILES) {
    const file = path.join(outDir, f);
    if (!fs.existsSync(file)) continue;
    try { reports.push({ name: f, data: extractReportData(fs.readFileSync(file, "utf8")) }); }
    catch (e) { problems.push(`${f}: ${e.message}`); }
  }
  if (!reports.length && !problems.length) problems.push(`no report found in ${outDir} (looked for ${REPORT_FILES.join(", ")})`);

  const expectedFile = path.join(fixtureDir, "EXPECTED.md");
  let expected = { controls: [], scanners: [] };
  if (!fs.existsSync(expectedFile)) problems.push(`missing ${expectedFile}`);
  else expected = parseExpected(fs.readFileSync(expectedFile, "utf8"));
  if (fs.existsSync(expectedFile) && !expected.controls.length && !expected.scanners.length) {
    problems.push(`${expectedFile} lists no "- control ID" or "- scanner NAME STATUS" checks`);
  }

  for (const r of reports) problems.push(...checkReport(r.name, r.data));

  for (const id of expected.controls) {
    const hit = reports.map((r) => r.data.controls?.find((c) => c.id === id)).find(Boolean);
    if (!hit) problems.push(`expected control ${id} not found in any report`);
    else if (hit.status !== "fail" && hit.status !== "partial") {
      problems.push(`expected control ${id} to be fail or partial, got ${hit.status}`);
    }
  }
  for (const s of expected.scanners) {
    const hit = reports.map((r) => r.data.scanners?.find((x) => x.name === s.name)).find(Boolean);
    if (!hit) problems.push(`expected scanner ${s.name} not listed in any report`);
    else {
      if (hit.status !== s.status) problems.push(`expected scanner ${s.name} to be ${s.status}, got ${hit.status}`);
      if (s.consent && hit.consent !== s.consent) problems.push(`expected scanner ${s.name} consent ${s.consent}, got ${hit.consent}`);
    }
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

const USAGE = "usage: node evals/check-run.mjs [--snapshot] OUT_DIR FIXTURE_DIR";

function main(argv) {
  const snapshot = argv[0] === "--snapshot";
  const args = snapshot ? argv.slice(1) : argv;
  if (args.length !== 2 || args.some((a) => a.startsWith("--"))) {
    console.error(USAGE);
    return 2;
  }
  const [outDir, fixtureDir] = args;
  if (!fs.existsSync(fixtureDir) || !fs.statSync(fixtureDir).isDirectory()) {
    console.error(`fixture directory not found: ${fixtureDir}\n${USAGE}`);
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
  const problems = checkRun(outDir, fixtureDir);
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
if (isMain()) process.exitCode = main(process.argv.slice(2));
