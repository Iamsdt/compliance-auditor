import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  STATUS, SEVERITY, CONFIDENCE, PROVENANCE, EVIDENCE_CATEGORY, SCANNER_STATUS, CONSENT,
  validateLocation, validateEvidence, validateProfile, validateScannerRun, validateFinding, evidenceId,
} from "../skills/compliance-auditor/scripts/lib/schema.mjs";
import { resolveInRoot } from "../skills/compliance-auditor/scripts/lib/paths.mjs";

const loc = { path: "src/a.js", startLine: 1, endLine: 2 };
const evidence = () => ({
  id: "EV-0123456789", tool: "semgrep", ruleId: "r1", category: "crypto", location: loc,
  message: "m", snippet: null, severity: "high", confidence: "high", provenance: "scanner",
});

test("enums are frozen with exact values", () => {
  assert.deepEqual([...STATUS], ["pass", "fail", "partial", "unknown", "not_applicable"]);
  assert.deepEqual([...SEVERITY], ["critical", "high", "medium", "low", "info"]);
  assert.deepEqual([...CONFIDENCE], ["high", "medium", "low"]);
  assert.deepEqual([...PROVENANCE], ["scanner", "source_inspection", "ai_inference"]);
  assert.deepEqual([...SCANNER_STATUS], ["ok", "missing", "failed", "timeout", "skipped"]);
  assert.deepEqual([...CONSENT], ["not_needed", "user_approved", "declined"]);
  assert.equal(EVIDENCE_CATEGORY.length, 15);
  for (const e of [STATUS, SEVERITY, CONFIDENCE, PROVENANCE, EVIDENCE_CATEGORY, SCANNER_STATUS, CONSENT]) {
    assert.ok(Object.isFrozen(e));
  }
});

test("evidence id is stable", () => {
  const a = evidenceId({ tool: "semgrep", ruleId: "r1", path: "a.js", startLine: 3 });
  assert.equal(a, evidenceId({ tool: "semgrep", ruleId: "r1", path: "a.js", startLine: 3 }));
  assert.match(a, /^EV-[0-9a-f]{10}$/);
  assert.notEqual(a, evidenceId({ tool: "semgrep", ruleId: "r1", path: "a.js", startLine: 4 }));
});

test("valid objects produce no errors", () => {
  assert.deepEqual(validateLocation(loc), []);
  assert.deepEqual(validateEvidence(evidence()), []);
  assert.deepEqual(validateEvidence({ ...evidence(), location: null, snippet: "x" }), []);
  assert.deepEqual(validateProfile({
    root: "/r", linesByLanguage: { js: 10 }, frameworks: [], packageManagers: ["npm"], datastores: [], gitSha: null, gitDirty: false,
  }), []);
  assert.deepEqual(validateScannerRun({
    name: "semgrep", version: null, status: "ok", detail: "", evidenceCount: 0, consent: "not_needed",
  }), []);
  assert.deepEqual(validateFinding({
    id: "F1", framework: "gdpr", controlId: "C1", title: "t", severity: "low", status: "pass", evidence: [loc],
    evidenceIds: ["EV-0123456789"], explanation: "e", recommendation: "r", confidence: "high",
    provenance: "scanner", missingOrgEvidence: [],
  }), []);
});

test("finding evidence role: optional, evidence or context only", () => {
  const base = {
    id: "F1", framework: "gdpr", controlId: "C1", title: "t", severity: "low", status: "fail", evidence: [],
    evidenceIds: [], explanation: "e", recommendation: "r", confidence: "high", provenance: "scanner", missingOrgEvidence: [],
  };
  const withRole = (role) => ({ ...base, evidence: [role === undefined ? { ...loc } : { ...loc, role }] });
  assert.deepEqual(validateFinding(withRole(undefined)), []);
  assert.deepEqual(validateFinding(withRole("evidence")), []);
  assert.deepEqual(validateFinding(withRole("context")), []);
  const bad = validateFinding(withRole("violation"));
  assert.ok(bad.some((m) => m.startsWith("$.evidence[0].role must be one of evidence | context")), bad.join("\n"));
  assert.ok(validateFinding(withRole(null)).some((m) => /role must be one of/.test(m)));
  // other location rules still apply alongside a role
  assert.ok(validateFinding({ ...base, evidence: [{ ...loc, role: "context", path: "/abs" }] }).some((m) => /repo-relative/.test(m)));
  assert.ok(validateFinding({ ...base, evidence: [{ ...loc, extra: 1 }] }).some((m) => /unknown key/.test(m)));
  // a bare location (validateLocation) takes no role
  assert.ok(validateLocation({ ...loc, role: "context" }).some((m) => /unknown key/.test(m)));
});

test("finding requires a string title", () => {
  const f = {
    id: "F1", framework: "gdpr", controlId: "C1", title: "MD5 password hash", severity: "low", status: "fail",
    evidence: [loc], evidenceIds: [], explanation: "e", recommendation: "r", confidence: "high",
    provenance: "scanner", missingOrgEvidence: [],
  };
  assert.deepEqual(validateFinding(f), []);
  const { title, ...noTitle } = f;
  assert.ok(validateFinding(noTitle).some((e) => e.startsWith("$.title")));
  assert.ok(validateFinding({ ...f, title: 3 }).some((e) => e.startsWith("$.title")));
});

test("unknown keys rejected", () => {
  const errs = validateEvidence({ ...evidence(), extra: 1 });
  assert.ok(errs.some((e) => e.includes("$.extra")), errs.join("\n"));
  assert.ok(validateLocation({ ...loc, x: 1 }).length > 0);
});

test("wrong types and enum values rejected with json path", () => {
  const errs = validateEvidence({ ...evidence(), severity: "huge", location: { ...loc, startLine: "1" } });
  assert.ok(errs.some((e) => e.startsWith("$.severity")));
  assert.ok(errs.some((e) => e.startsWith("$.location.startLine")));
  assert.ok(validateFinding({}).length > 0);
});

test("location rejects absolute path", () => {
  assert.ok(validateLocation({ ...loc, path: "/etc/passwd" }).length > 0);
  assert.ok(validateLocation({ ...loc, path: "C:/x" }).length > 0);
});

test("location rejects parent traversal", () => {
  assert.ok(validateLocation({ ...loc, path: "../x" }).length > 0);
  assert.ok(validateLocation({ ...loc, path: "a/../../x" }).length > 0);
  assert.ok(validateLocation({ ...loc, path: "a\\b" }).length > 0);
});

test("location rejects dot and empty segments", () => {
  for (const p of ["./src/a.js", "src/./a.js", ".", "src//a.js", "src/", "src/a.js/"]) {
    assert.ok(validateLocation({ ...loc, path: p }).length > 0, p);
  }
  assert.deepEqual(validateLocation({ ...loc, path: "src/.hidden/a.js" }), []);
  assert.deepEqual(validateLocation({ ...loc, path: ".env.example" }), []);
  assert.equal(validateLocation({ ...loc, path: "/etc/passwd" }).length, 1, "absolute path reported once");
});

test("end line >= start line >= 1", () => {
  assert.ok(validateLocation({ ...loc, startLine: 5, endLine: 4 }).length > 0);
  assert.ok(validateLocation({ ...loc, startLine: 0, endLine: 1 }).length > 0);
  assert.deepEqual(validateLocation({ ...loc, startLine: 5, endLine: 5 }), []);
});

test("resolveInRoot rejects symlink escape", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ca-"));
  const root = path.join(base, "root");
  const outside = path.join(base, "outside");
  fs.mkdirSync(root);
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, "s.txt"), "x");
  fs.writeFileSync(path.join(root, "ok.txt"), "x");
  fs.symlinkSync(outside, path.join(root, "link"));
  assert.ok(resolveInRoot(root, "ok.txt").endsWith("ok.txt"));
  assert.throws(() => resolveInRoot(root, "link/s.txt"), /outside/);
  assert.throws(() => resolveInRoot(root, "../outside/s.txt"), /outside/);
  fs.rmSync(base, { recursive: true });
});

test("inherited property names are rejected as unknown keys", () => {
  const ev = JSON.parse(`{"constructor": 1, "toString": 2, "hasOwnProperty": 3}`);
  for (const base of [evidence(), loc]) {
    const errs = (base === loc ? validateLocation : validateEvidence)({ ...base, ...ev });
    for (const k of ["constructor", "toString", "hasOwnProperty"]) {
      assert.ok(errs.some((e) => e.includes(`$.${k} is an unknown key`)), errs.join("\n"));
    }
  }
});

test("resolveInRoot rejects dangling symlink pointing outside", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ca-"));
  const root = path.join(base, "root");
  fs.mkdirSync(root);
  fs.symlinkSync(path.join(base, "nonexistent-outside"), path.join(root, "dangling"));
  fs.symlinkSync("inside-missing", path.join(root, "okdangle"));
  assert.throws(() => resolveInRoot(root, "dangling"), /outside/);
  assert.throws(() => resolveInRoot(root, "dangling/x"), /outside/);
  assert.ok(resolveInRoot(root, "okdangle").endsWith("inside-missing"));
  fs.rmSync(base, { recursive: true });
});

test("resolveInRoot rejects dangling link reached through an escaping parent symlink", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ca-"));
  const root = path.join(base, "root");
  const out = path.join(base, "OUT");
  fs.mkdirSync(root);
  fs.mkdirSync(path.join(out, "d"), { recursive: true });
  fs.symlinkSync(path.join(out, "d"), path.join(root, "link"));
  fs.symlinkSync("../zzz", path.join(out, "d", "dang"));
  assert.throws(() => resolveInRoot(root, "link/dang"), /outside/);
  fs.rmSync(base, { recursive: true });
});
