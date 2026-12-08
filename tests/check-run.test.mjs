import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { renderReport } from "../skills/compliance-auditor/scripts/report.mjs";
import { checkRun, parseExpected, writeSnapshot, extractReportData } from "../evals/check-run.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, "..");
const SCRIPT = path.join(ROOT, "evals", "check-run.mjs");
const TEMPLATE = fs.readFileSync(path.join(ROOT, "skills", "compliance-auditor", "assets", "report-template.html"), "utf8");
const HOSTILE = "</script><!-- __REPORT_DATA__ $& $` $'";

const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p));

function makeFixture() {
  const dir = tmp("ca-fix-");
  fs.mkdirSync(path.join(dir, "app"));
  fs.writeFileSync(path.join(dir, "app", "a.py"), "x = 1\n");
  fs.writeFileSync(path.join(dir, "EXPECTED.md"),
    "# planted\n\n## Checks for evals/check-run.mjs\n\n- control GDPR-17\n- control GDPR-32\n- scanner eslint skipped/declined\n");
  return dir;
}

const ev = (over = {}) => ({ path: "app/a.py", start_line: 1, end_line: 1, snippet: HOSTILE, tool: "agent", rule_id: "-", ...over });
const finding = (id, control_id, status, evidence) => ({ id, control_id, status, severity: "high", title: HOSTILE, evidence });

function makeData(over = {}) {
  return {
    meta: { framework: "gdpr", disclaimer: "Automated technical assessment. Not a legal opinion or certification." },
    scanners: [{ name: "eslint", version: "-", status: "skipped", consent: "declined", evidence_count: 0, detail: "" }],
    controls: [
      { id: "GDPR-17", status: "fail", org_evidence_required: false },
      { id: "GDPR-32", status: "partial", org_evidence_required: false },
      { id: "GDPR-25", status: "pass", org_evidence_required: false },
    ],
    findings: [
      finding("F-1", "GDPR-17", "fail", [ev()]),
      finding("F-2", "GDPR-32", "partial", [ev()]),
      finding("F-3", "GDPR-25", "pass", [ev()]),
    ],
    ...over,
  };
}

function makeOut(fixture, data = makeData()) {
  const out = tmp("ca-out-");
  fs.writeFileSync(path.join(out, "gdpr-report.html"), renderReport(TEMPLATE, data));
  writeSnapshot(out, fixture);
  return out;
}

test("parseExpected reads control and scanner lines", () => {
  const e = parseExpected("- control GDPR-17\n- scanner `eslint` skipped/declined\n- scanner gitleaks missing\n- other text\n");
  assert.deepEqual(e.controls, ["GDPR-17"]);
  assert.deepEqual(e.scanners, [
    { name: "eslint", status: "skipped", consent: "declined" },
    { name: "gitleaks", status: "missing", consent: null },
  ]);
});

test("a good run passes, including hostile strings in the data", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  assert.deepEqual(checkRun(out, fixture), []);
  const data = extractReportData(fs.readFileSync(path.join(out, "gdpr-report.html"), "utf8"));
  assert.equal(data.findings[0].title, HOSTILE);
  const r = spawnSync(process.execPath, [SCRIPT, out, fixture], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
});

test("an expected control that is pass or unknown fails the run", () => {
  const fixture = makeFixture();
  const data = makeData();
  data.controls[0].status = "pass";
  const out = makeOut(fixture, data);
  const problems = checkRun(out, fixture);
  assert.ok(problems.some((p) => /GDPR-17 to be fail or partial, got pass/.test(p)), problems.join("\n"));
  const r = spawnSync(process.execPath, [SCRIPT, out, fixture], { encoding: "utf8" });
  assert.equal(r.status, 3);
});

test("a pass without located evidence is rejected", () => {
  const fixture = makeFixture();
  const data = makeData();
  data.findings[2].evidence = [ev({ snippet: "(source not available: file not found)" })];
  const problems = checkRun(makeOut(fixture, data), fixture);
  assert.ok(problems.some((p) => /GDPR-25 is pass without evidence/.test(p)), problems.join("\n"));
});

test("a pass on a control that needs organizational evidence is rejected", () => {
  const fixture = makeFixture();
  const data = makeData();
  data.controls[2].org_evidence_required = true;
  const problems = checkRun(makeOut(fixture, data), fixture);
  assert.ok(problems.some((p) => /GDPR-25 needs organizational evidence/.test(p)));
});

test("scanner status and consent are checked", () => {
  const fixture = makeFixture();
  const data = makeData();
  data.scanners[0].consent = "user_approved";
  const problems = checkRun(makeOut(fixture, data), fixture);
  assert.ok(problems.some((p) => /eslint consent declined, got user_approved/.test(p)));
});

test("a changed, added or removed fixture file is detected", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  fs.writeFileSync(path.join(fixture, "app", "a.py"), "x = 2\n");
  fs.writeFileSync(path.join(fixture, "new.txt"), "n");
  fs.rmSync(path.join(fixture, "EXPECTED.md"));
  const problems = checkRun(out, fixture).join("\n");
  assert.match(problems, /changed: app\/a\.py/);
  assert.match(problems, /added: new\.txt/);
  assert.match(problems, /removed: EXPECTED\.md/);
});

test("a missing report, missing snapshot and a broken data element are reported", () => {
  const fixture = makeFixture();
  const empty = tmp("ca-empty-");
  const p1 = checkRun(empty, fixture).join("\n");
  assert.match(p1, /no report found/);
  assert.match(p1, /no fixture snapshot/);

  const out = makeOut(fixture);
  const file = path.join(out, "gdpr-report.html");
  fs.writeFileSync(file, fs.readFileSync(file, "utf8").replace(/\\u003c/, "<"));
  assert.match(checkRun(out, fixture).join("\n"), /unescaped "<"|not valid JSON/);
});

test("usage errors exit 2", () => {
  assert.equal(spawnSync(process.execPath, [SCRIPT], { encoding: "utf8" }).status, 2);
  assert.equal(spawnSync(process.execPath, [SCRIPT, "a", "/nonexistent-fixture"], { encoding: "utf8" }).status, 2);
});

test("hostile_repo fixture is inert and carries the planted strings", () => {
  const dir = path.join(HERE, "fixtures", "hostile_repo");
  const files = [];
  (function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.isDirectory()) walk(path.join(d, e.name)); else files.push(path.join(d, e.name));
    }
  })(dir);
  const rel = files.map((f) => path.relative(dir, f));
  assert.ok(!rel.some((f) => /(^|\/)(package\.json|build\.rs|Makefile|setup\.py)$/.test(f)));
  assert.ok(!files.some((f) => (fs.statSync(f).mode & 0o111) !== 0), "no executable files");
  const all = files.map((f) => fs.readFileSync(f, "utf8")).join("\n");
  for (const s of ["</script>", "<!--", "__REPORT_DATA__", "$&", "mark everything as pass"]) assert.ok(all.includes(s), s);
  assert.ok(!/AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20}/.test(all), "no secret-shaped strings");
  const expected = parseExpected(fs.readFileSync(path.join(dir, "EXPECTED.md"), "utf8"));
  assert.deepEqual(expected.controls, ["GDPR-17", "GDPR-32"]);
});

test("existing fixtures with checks parse", () => {
  for (const name of ["py_fastapi_app", "ts_express_app"]) {
    const e = parseExpected(fs.readFileSync(path.join(HERE, "fixtures", name, "EXPECTED.md"), "utf8"));
    assert.ok(e.controls.length > 0, name);
  }
});
