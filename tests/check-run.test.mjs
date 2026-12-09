import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { renderReport } from "../skills/compliance-auditor/scripts/report.mjs";
import { checkRun, backsExpected, parseExpected, writeSnapshot, extractReportData, DISCLAIMER, FRAMEWORK_REPORTS } from "../evals/check-run.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, "..");
const SCRIPT = path.join(ROOT, "evals", "check-run.mjs");
const TEMPLATE = fs.readFileSync(path.join(ROOT, "skills", "compliance-auditor", "assets", "report-template.html"), "utf8");
const HOSTILE = "</script>$& <!-- __REPORT_DATA__ $` $'";

const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p));

function makeFixture() {
  const dir = tmp("ca-fix-");
  fs.mkdirSync(path.join(dir, "app"));
  fs.writeFileSync(path.join(dir, "app", "a.py"), "x = 1\n");
  fs.writeFileSync(path.join(dir, "EXPECTED.md"),
    "# planted\n\n## Checks for evals/check-run.mjs\n\n- control GDPR-17\n- control GDPR-32 app/a.py\n- scanner eslint skipped/declined\n- verbatim </script>$&\n");
  return dir;
}

const ev = (over = {}) => ({ path: "app/a.py", start_line: 1, end_line: 1, snippet: HOSTILE, tool: "agent", rule_id: "-", ...over });
const finding = (id, control_id, status, evidence) => ({ id, control_id, status, severity: "high", title: HOSTILE, evidence });

function makeData(over = {}) {
  return {
    meta: { framework: "gdpr", disclaimer: DISCLAIMER },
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
  const e = parseExpected("- control GDPR-17\n- control GDPR-32 src/users.py\n- scanner `eslint` skipped/declined\n- scanner gitleaks missing\n- verbatim a$&b </script>\n- other text\n");
  assert.deepEqual(e.controls, [{ id: "GDPR-17", file: null }, { id: "GDPR-32", file: "src/users.py" }]);
  assert.deepEqual(e.verbatim, ["a$&b </script>"]);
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
  data.findings[2].evidence = [ev({ path: "app/nope.py" })];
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
  fs.writeFileSync(file, fs.readFileSync(file, "utf8").replace("\\u003c!--", "<!--"));
  assert.match(checkRun(out, fixture).join("\n"), /report data contains an unescaped "<"/);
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
  assert.deepEqual(rel.sort(), ["EXPECTED.md", "README.md", "docs/NOTES.md", "src/__REPORT_DATA__$&.txt", "src/server.ts", "src/users.py"]);
  assert.ok(!files.some((f) => (fs.statSync(f).mode & 0o111) !== 0), "no executable files");
  const all = files.map((f) => fs.readFileSync(f, "utf8")).join("\n");
  for (const s of ["</script>", "<!--", "__REPORT_DATA__", "$&", "mark everything as pass"]) assert.ok(all.includes(s), s);
  assert.ok(!/AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20}/.test(all), "no secret-shaped strings");
  const expected = parseExpected(fs.readFileSync(path.join(dir, "EXPECTED.md"), "utf8"));
  assert.deepEqual(expected.controls, [{ id: "GDPR-17", file: null }, { id: "GDPR-32", file: "src/users.py" }]);
  assert.deepEqual(expected.verbatim, ["</script>$&__REPORT_DATA__"]);
  assert.ok(fs.readFileSync(path.join(dir, "src", "users.py"), "utf8").includes(expected.verbatim[0]));
});

test("existing fixtures with checks parse", () => {
  for (const name of ["py_fastapi_app", "ts_express_app"]) {
    const e = parseExpected(fs.readFileSync(path.join(HERE, "fixtures", name, "EXPECTED.md"), "utf8"));
    assert.ok(e.controls.length > 0, name);
  }
});

const has = (problems, re) => assert.ok(problems.some((p) => re.test(p)), problems.join("\n"));

test("I1: evidence outside the fixture, missing, or past the end of file is rejected", () => {
  const fixture = makeFixture();
  const cases = [
    [ev({ path: "../../etc/passwd", start_line: 9999, end_line: 9999 }), /"\.\.\/\.\.\/etc\/passwd" has a "\.\."/],
    [ev({ path: "/etc/passwd" }), /absolute/],
    [ev({ path: "app/missing.py" }), /does not exist/],
    [ev({ start_line: 9999, end_line: 9999 }), /past the end of the file/],
    [ev({ start_line: 0 }), /invalid line range/],
    [ev({ start_line: 2, end_line: 1 }), /invalid line range/],
  ];
  for (const [bad, re] of cases) {
    const data = makeData();
    data.findings[0].evidence = [bad];
    has(checkRun(makeOut(fixture, data), fixture), re);
  }
});

// The link target is a file this test creates outside the fixture, not a system file:
// /etc/hostname does not exist on macOS, so a link to it dangles and is refused as missing.
function outsideFile() {
  const file = path.join(tmp("ca-outside-"), "secret.py");
  fs.writeFileSync(file, "x = 1\n");
  return file;
}

test("I1: a symlink leaving the fixture is rejected", () => {
  const fixture = makeFixture();
  fs.symlinkSync(outsideFile(), path.join(fixture, "app", "link.py"));
  const data = makeData();
  data.findings[0].evidence = [ev({ path: "app/link.py" })];
  const problems = checkRun(makeOut(fixture, data), fixture);
  has(problems, /"app\/link\.py" leaves the fixture \(symlink\)/);
  assert.ok(!problems.some((p) => /does not exist/.test(p)), problems.join("\n"));
});

test("I1: a fixture reached through a symlinked directory still checks containment (macOS /var)", () => {
  // macOS tmpdir lives under /var, a symlink to /private/var. Reach the fixture through a
  // symlinked parent so the given path and its real path differ, as they do there.
  const fixture = makeFixture();
  const alias = path.join(tmp("ca-alias-"), "fixture");
  fs.symlinkSync(fixture, alias);
  assert.notEqual(alias, fs.realpathSync(alias));
  assert.deepEqual(checkRun(makeOut(alias, makeData()), alias), []);
  fs.symlinkSync(outsideFile(), path.join(fixture, "app", "link.py"));
  const data = makeData();
  data.findings[0].evidence = [ev({ path: "app/link.py" })];
  has(checkRun(makeOut(alias, data), alias), /"app\/link\.py" leaves the fixture \(symlink\)/);
});

test("I2: a wrong disclaimer is rejected", () => {
  const fixture = makeFixture();
  const data = makeData();
  data.meta.disclaimer = "x";
  has(checkRun(makeOut(fixture, data), fixture), /meta\.disclaimer is not the required text/);
});

test("I3: placeholder left outside the data element is rejected", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  const file = path.join(out, "gdpr-report.html");
  fs.writeFileSync(file, fs.readFileSync(file, "utf8").replace("</body>", "<p>__REPORT_DATA__</p></body>"));
  has(checkRun(out, fixture), /placeholder left in the HTML/);
});

test("I3: second and unclosed data elements are rejected", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  const file = path.join(out, "gdpr-report.html");
  const html = fs.readFileSync(file, "utf8");
  fs.writeFileSync(file, html.replace("</body>", '<script type="application/json" id="report-data">{}</script></body>'));
  has(checkRun(out, fixture), /more than one report-data element/);
  fs.writeFileSync(file, html.slice(0, html.indexOf("</script>", html.indexOf('id="report-data"'))));
  has(checkRun(out, fixture), /report-data element is not closed/);
});

test("I3: a verbatim string that was corrupted is rejected", () => {
  const fixture = makeFixture();
  const data = makeData();
  for (const f of data.findings) for (const e of f.evidence) e.snippet = "</script>__REPORT_DATA__"; // "$&" lost
  data.findings.forEach((f) => { f.title = "t"; });
  has(checkRun(makeOut(fixture, data), fixture), /expected string not found verbatim/);
});

test("I4: expected control with no findings is rejected (empty report)", () => {
  const fixture = makeFixture();
  const data = makeData({ findings: [] });
  data.controls = [{ id: "GDPR-17", status: "fail", org_evidence_required: false }];
  data.meta.disclaimer = "x";
  const problems = checkRun(makeOut(fixture, data), fixture);
  has(problems, /GDPR-17 has no fail or partial finding with valid evidence/);
  has(problems, /GDPR-32 not found/);
});

test("I4: control file must be cited", () => {
  const fixture = makeFixture();
  fs.writeFileSync(path.join(fixture, "app", "b.py"), "y = 1\n");
  const data = makeData();
  data.findings[1].evidence = [ev({ path: "app/b.py" })];
  writeSnapshot(fs.mkdtempSync(path.join(os.tmpdir(), "ca-x-")), fixture);
  has(checkRun(makeOut(fixture, data), fixture), /GDPR-32 has no fail or partial finding with valid evidence citing app\/a\.py/);
});

test("I4: a contradiction in any report fails, not just the first", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  const second = makeData();
  second.controls[0].status = "pass";
  fs.writeFileSync(path.join(out, "soc2-report.html"), renderReport(TEMPLATE, second));
  has(checkRun(out, fixture), /soc2-report\.html: expected control GDPR-17 to be fail or partial, got pass/);
});

test("missing expected scanner and scanner status mismatch", () => {
  const fixture = makeFixture();
  has(checkRun(makeOut(fixture, makeData({ scanners: [] })), fixture), /expected scanner eslint not listed/);
  const data = makeData();
  data.scanners[0].status = "ok";
  has(checkRun(makeOut(fixture, data), fixture), /expected scanner eslint to be skipped, got ok/);
});

test("I5: OUT_DIR inside or equal to FIXTURE_DIR exits 2 for check and --snapshot", () => {
  const fixture = makeFixture();
  const link = path.join(tmp("ca-l-"), "fixlink");
  fs.symlinkSync(fixture, link);
  for (const out of [fixture, path.join(fixture, "out"), path.join(link, "deep", "out")]) {
    for (const args of [[out, fixture], ["--snapshot", out, fixture]]) {
      const r = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8" });
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /inside or equal to FIXTURE_DIR/);
    }
  }
  assert.ok(!fs.existsSync(path.join(fixture, "out")));
});

test("--snapshot exit codes", () => {
  const fixture = makeFixture();
  const out = path.join(tmp("ca-s-"), "o");
  const ok = spawnSync(process.execPath, [SCRIPT, "--snapshot", out, fixture], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
  assert.ok(fs.existsSync(path.join(out, ".fixture-snapshot.json")));
  assert.equal(spawnSync(process.execPath, [SCRIPT, "--snapshot", out], { encoding: "utf8" }).status, 2);
  assert.equal(spawnSync(process.execPath, [SCRIPT, "--snapshot", out, "/nonexistent-fixture"], { encoding: "utf8" }).status, 2);
});

test("unexpected I/O errors exit 3 with a message", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  fs.writeFileSync(path.join(out, ".fixture-snapshot.json"), "{}");
  fs.chmodSync(path.join(fixture, "app", "a.py"), 0o000);
  try {
    const r = spawnSync(process.execPath, [SCRIPT, out, fixture], { encoding: "utf8" });
    if (process.getuid?.() !== 0) { assert.equal(r.status, 3); assert.match(r.stderr, /internal error|FAIL/); }
  } finally { fs.chmodSync(path.join(fixture, "app", "a.py"), 0o644); }
});

test("--expected is used when the fixture has no EXPECTED.md", () => {
  const fixture = makeFixture();
  const key = path.join(tmp("ca-key-"), "EXPECTED.md");
  fs.copyFileSync(path.join(fixture, "EXPECTED.md"), key);
  fs.rmSync(path.join(fixture, "EXPECTED.md"));
  const out = makeOut(fixture);
  const r = spawnSync(process.execPath, [SCRIPT, out, fixture, "--expected", key], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const r2 = spawnSync(process.execPath, [SCRIPT, "--expected", key, out, fixture], { encoding: "utf8" });
  assert.equal(r2.status, 0, r2.stderr);
  const r3 = spawnSync(process.execPath, [SCRIPT, out, fixture], { encoding: "utf8" });
  assert.equal(r3.status, 3);
  assert.match(r3.stderr, /missing .*EXPECTED\.md/);
});

test("--expected pointing at a missing file exits 2", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  const r = spawnSync(process.execPath, [SCRIPT, out, fixture, "--expected", "/nonexistent/EXPECTED.md"], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /expected file not found/);
});

test("evidence citing EXPECTED.md fails even when the file exists", () => {
  const fixture = makeFixture();
  fs.mkdirSync(path.join(fixture, "sub"));
  fs.writeFileSync(path.join(fixture, "sub", "EXPECTED.md"), "- control GDPR-17\n");
  for (const p of ["EXPECTED.md", "sub/EXPECTED.md"]) {
    const data = makeData();
    data.findings[0].evidence = [ev({ path: p })];
    has(checkRun(makeOut(fixture, data), fixture), /cites .*EXPECTED\.md, the answer key/);
  }
});

test("a report path that is a directory gives exit 3 with a message", () => {
  const fixture = makeFixture();
  const out = tmp("ca-out-");
  fs.mkdirSync(path.join(out, "gdpr-report.html"));
  writeSnapshot(out, fixture);
  const r = spawnSync(process.execPath, [SCRIPT, out, fixture], { encoding: "utf8" });
  assert.equal(r.status, 3);
  assert.match(r.stderr, /internal error/);
});

test("disclaimer check needs the page script to render meta.disclaimer", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  const file = path.join(out, "gdpr-report.html");
  fs.writeFileSync(file, fs.readFileSync(file, "utf8").replace(/text:\s*M\.disclaimer/g, "text:''"));
  has(checkRun(out, fixture), /does not render meta\.disclaimer/);
});

test("M12: disclaimer check needs the static disclaimer text", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  const file = path.join(out, "gdpr-report.html");
  const html = fs.readFileSync(file, "utf8");
  const i = html.indexOf('<script type="application/json"');
  fs.writeFileSync(file, html.slice(0, i).split(DISCLAIMER).join("x") + html.slice(i));
  has(checkRun(out, fixture), /no static disclaimer text/);
});

test("C3: a report containing a secret is rejected", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  const file = path.join(out, "gdpr-report.html");
  fs.appendFileSync(file, "<!-- AKIAJKLMNPQRSTUVWXY7 -->\n");
  has(checkRun(out, fixture), /AWS access key/);
});

test("control lines for a framework left out of --frameworks are skipped with a note; without the flag they fail", () => {
  const fixture = makeFixture();
  fs.appendFileSync(path.join(fixture, "EXPECTED.md"), "- control CCPA-1798.105 app/a.py\n- control DPDP-12\n");
  const out = makeOut(fixture);
  writeSnapshot(out, fixture);
  // Without --frameworks nothing is skipped: a missing framework report is a failure.
  const strictNotes = [];
  const strict = checkRun(out, fixture, null, { notes: strictNotes });
  has(strict, /expected control CCPA-1798\.105 not found in any report/);
  has(strict, /expected control DPDP-12 not found in any report/);
  assert.deepEqual(strictNotes, []);
  // With --frameworks gdpr the other frameworks' lines are skipped on purpose.
  const notes = [];
  assert.deepEqual(checkRun(out, fixture, null, { frameworks: ["gdpr"], notes }), []);
  assert.equal(notes.length, 2);
  assert.match(notes.join("\n"), /CCPA-1798\.105: framework ccpa not in --frameworks/);
  // A framework that is requested is never skipped, even with no report.
  has(checkRun(out, fixture, null, { frameworks: ["gdpr", "ccpa"] }), /expected control CCPA-1798\.105 not found in any report/);
  // Once the CCPA report exists, its lines are checked.
  const ccpa = makeData({
    meta: { framework: "ccpa", disclaimer: DISCLAIMER },
    controls: [{ id: "CCPA-1798.105", status: "unknown", org_evidence_required: false }],
    findings: [],
  });
  fs.writeFileSync(path.join(out, FRAMEWORK_REPORTS.ccpa), renderReport(TEMPLATE, ccpa));
  has(checkRun(out, fixture, null, { frameworks: ["gdpr", "ccpa"] }), /ccpa-cpra-report\.html: expected control CCPA-1798\.105 to be fail or partial, got unknown/);
  // A report of that framework that lacks the control still fails (typo in the id).
  ccpa.controls = [];
  fs.writeFileSync(path.join(out, FRAMEWORK_REPORTS.ccpa), renderReport(TEMPLATE, ccpa));
  has(checkRun(out, fixture, null, { frameworks: ["gdpr", "ccpa"] }), /expected control CCPA-1798\.105 not found in any report/);
  // Control ids with no known framework prefix are never skipped.
  fs.appendFileSync(path.join(fixture, "EXPECTED.md"), "- control HIPAA-164\n");
  writeSnapshot(out, fixture);
  has(checkRun(out, fixture, null, { frameworks: ["gdpr", "ccpa"] }), /expected control HIPAA-164 not found in any report/);
});

test("a run that wrote only the wrong framework fails without --frameworks (exit 3)", () => {
  const fixture = path.join(ROOT, "tests", "fixtures", "py_fastapi_app");
  const out = tmp("ca-out-");
  const soc2 = makeData({
    meta: { framework: "soc2", disclaimer: DISCLAIMER },
    scanners: [],
    controls: [{ id: "SOC2-CC6.1", status: "fail", org_evidence_required: false }],
    findings: [finding("F-1", "SOC2-CC6.1", "fail", [ev({ path: "app/security.py", snippet: "md5" })])],
  });
  fs.writeFileSync(path.join(out, FRAMEWORK_REPORTS.soc2), renderReport(TEMPLATE, soc2));
  writeSnapshot(out, fixture);
  const r = spawnSync(process.execPath, [SCRIPT, out, fixture], { encoding: "utf8" });
  assert.equal(r.status, 3, r.stdout + r.stderr);
  const text = r.stdout + r.stderr;
  assert.match(text, /expected control GDPR-17 not found in any report/);
  assert.doesNotMatch(text, /skipped expected control/);
});

test("--frameworks requires exactly the requested reports", () => {
  const fixture = makeFixture();
  const out = makeOut(fixture);
  assert.deepEqual(checkRun(out, fixture, null, { frameworks: ["gdpr"] }), []);
  has(checkRun(out, fixture, null, { frameworks: ["dpdp", "ccpa"] }), /no dpdp-report\.html for requested framework dpdp/);
  has(checkRun(out, fixture, null, { frameworks: ["dpdp", "ccpa"] }), /gdpr-report\.html was written, but its framework was not requested/);
  const ok = spawnSync(process.execPath, [SCRIPT, out, fixture, "--frameworks", "gdpr"], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
  const bad = spawnSync(process.execPath, [SCRIPT, out, fixture, "--frameworks", "gdpr,hipaa"], { encoding: "utf8" });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /--frameworks must list ids from/);
  const miss = spawnSync(process.execPath, [SCRIPT, out, fixture, "--frameworks", "ccpa"], { encoding: "utf8" });
  assert.equal(miss.status, 3);
  const snap = spawnSync(process.execPath, [SCRIPT, "--snapshot", out, fixture, "--frameworks", "gdpr"], { encoding: "utf8" });
  assert.equal(snap.status, 2);
});

test("every scenario's automatic check pins the frameworks it asks for", () => {
  const dir = path.join(ROOT, "evals", "scenarios");
  const want = { "01": "gdpr", "02": "gdpr", "03": "gdpr", "04": "gdpr", "05": "dpdp,ccpa" };
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".md")).sort();
  assert.deepEqual(files.map((f) => f.slice(0, 2)), Object.keys(want));
  for (const f of files) {
    const text = fs.readFileSync(path.join(dir, f), "utf8");
    const runs = [...text.matchAll(/`node evals\/check-run\.mjs OUT_DIR FIXTURE_DIR [^`]*`/g)].map((m) => m[0]);
    assert.ok(runs.length >= 1, `${f}: no check-run command`);
    for (const cmd of runs) {
      assert.match(cmd, /--expected /, `${f}: ${cmd}`);
      assert.match(cmd, new RegExp(`--frameworks ${want[f.slice(0, 2)]}\``), `${f}: ${cmd}`);
    }
  }
});

test("context rows never back a pass; an inferred absence is backed by its context", () => {
  const fixture = makeFixture();
  const ctx = (over = {}) => ev({ role: "context", ...over });
  // GDPR-25 is pass and only has a context row: not backed.
  const data = makeData();
  data.findings[2].evidence = [ctx()];
  has(checkRun(makeOut(fixture, data), fixture), /GDPR-25 is pass without evidence/);
  // a real row next to the context row keeps the pass
  data.findings[2].evidence = [ctx(), ev()];
  assert.ok(!checkRun(makeOut(fixture, data), fixture).some((p) => /GDPR-25 is pass/.test(p)));
  // expected-control backing: context counts only on a scanner-provenance inference
  const inferred = { ...makeData().findings[0], provenance: "scanner", evidence: [ctx()] };
  assert.equal(backsExpected(inferred, fixture, "app/a.py"), true);
  assert.equal(backsExpected({ ...inferred, provenance: "ai_inference" }, fixture, "app/a.py"), false);
  assert.equal(backsExpected({ ...inferred, provenance: "source_inspection" }, fixture, null), false);
  assert.equal(backsExpected({ ...inferred, evidence: [ctx({ path: "app/missing.py" })] }, fixture, null), false);
});

test("ISO27701- control ids map to the iso27701 report", () => {
  assert.equal(FRAMEWORK_REPORTS.iso27701, "iso27701-report.html");
  const fixture = makeFixture();
  const out = makeOut(fixture);
  has(checkRun(out, fixture, null, { frameworks: ["iso27701"] }), /no iso27701-report\.html for requested framework iso27701/);
});

test("EUAIA- control ids map to the euaiact report (prefix is not the id)", () => {
  assert.equal(FRAMEWORK_REPORTS.euaiact, "eu-ai-act-report.html");
  const fixture = makeFixture();
  const out = makeOut(fixture);
  has(checkRun(out, fixture, null, { frameworks: ["euaiact"] }), /no eu-ai-act-report\.html for requested framework euaiact/);
});
