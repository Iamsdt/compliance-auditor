import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { detectProject, listSourceFiles, isExcluded } from "../skills/compliance-auditor/scripts/detect.mjs";
import { validateProfile } from "../skills/compliance-auditor/scripts/lib/schema.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const fx = (name) => path.join(here, "fixtures", name);
const script = path.join(here, "..", "skills", "compliance-auditor", "scripts", "detect.mjs");

test("detects python fastapi", () => {
  const p = detectProject(fx("py_fastapi_app"));
  assert.ok("python" in p.linesByLanguage);
  assert.ok(p.frameworks.includes("fastapi"));
  assert.ok(p.datastores.includes("postgresql"));
  assert.ok(p.packageManagers.includes("pip"));
  assert.deepEqual(validateProfile(p), []);
});

test("detects ts express", () => {
  const p = detectProject(fx("ts_express_app"));
  assert.ok(p.packageManagers.includes("npm"));
  assert.ok(p.frameworks.includes("express"));
  assert.ok("typescript" in p.linesByLanguage);
  assert.ok(p.datastores.includes("postgresql"));
});

test("detects rust axum", () => {
  const p = detectProject(fx("rust_axum_app"));
  assert.ok("rust" in p.linesByLanguage);
  assert.ok(p.frameworks.includes("axum"));
  assert.ok(p.frameworks.includes("sqlx"));
  assert.ok(p.packageManagers.includes("cargo"));
  assert.ok(p.datastores.includes("postgresql"));
});

test("monorepo detects both", () => {
  const p = detectProject(fx("react_fastapi_mono"));
  assert.ok(p.frameworks.includes("react"));
  assert.ok(p.frameworks.includes("fastapi"));
});

test("vendored dirs ignored", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "detect-"));
  try {
    fs.mkdirSync(path.join(dir, "node_modules", "lib"), { recursive: true });
    for (let i = 0; i < 500; i++) {
      fs.writeFileSync(path.join(dir, "node_modules", "lib", `f${i}.js`), "module.exports = 1;\n".repeat(50));
    }
    for (let i = 0; i < 3; i++) fs.writeFileSync(path.join(dir, `m${i}.py`), "x = 1\n");
    fs.writeFileSync(path.join(dir, "bundle.min.js"), "var a=1;");
    const p = detectProject(dir);
    assert.ok(!("javascript" in p.linesByLanguage));
    assert.ok("python" in p.linesByLanguage);
    assert.deepEqual(listSourceFiles(dir).sort(), ["m0.py", "m1.py", "m2.py"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("isExcluded and list filters", () => {
  assert.equal(isExcluded("a/node_modules/b.js"), true);
  assert.equal(isExcluded("target/debug/x.rs"), true);
  assert.equal(isExcluded("src/app.min.js"), true);
  assert.equal(isExcluded("src/app.js"), false);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "detect-"));
  try {
    fs.writeFileSync(path.join(dir, "big.py"), "x".repeat(1024 * 1024 + 1));
    fs.writeFileSync(path.join(dir, "bin.py"), Buffer.from([0x78, 0, 0x79]));
    fs.writeFileSync(path.join(dir, "ok.py"), "x = 1\n");
    assert.deepEqual(listSourceFiles(dir), ["ok.py"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("detect script outputs valid json", () => {
  const out = execFileSync("node", [script, fx("py_fastapi_app")], { encoding: "utf8" });
  assert.deepEqual(validateProfile(JSON.parse(out)), []);
});

test("detect script exits 2 without args", () => {
  assert.throws(() => execFileSync("node", [script], { stdio: "pipe" }), (e) => e.status === 2);
});

test("inherited property names do not leak into the profile", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "detect-"));
  try {
    fs.writeFileSync(path.join(dir, "constructor"), "x\n");
    fs.writeFileSync(path.join(dir, "toString"), "x\n");
    fs.writeFileSync(path.join(dir, "requirements.txt"), "constructor\ntoString==1\n");
    const p = detectProject(dir);
    assert.deepEqual(validateProfile(p), []);
    const out = execFileSync("node", [script, dir], { encoding: "utf8" });
    assert.deepEqual(validateProfile(JSON.parse(out)), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("BOM package.json is parsed", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "detect-"));
  try {
    fs.writeFileSync(path.join(dir, "package.json"), '﻿{"dependencies":{"react":"^18"}}');
    assert.ok(detectProject(dir).frameworks.includes("react"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("M8: unreadable files and directories are skipped, not fatal", { skip: process.getuid?.() === 0 && "root can read mode-000 files" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "detect-"));
  const locked = [path.join(dir, "secret.py"), path.join(dir, "package.json"), path.join(dir, "private")];
  try {
    fs.writeFileSync(path.join(dir, "app.py"), "print(1)\n");
    fs.writeFileSync(locked[0], "x = 1\n");
    fs.writeFileSync(locked[1], '{"dependencies":{"express":"^4"}}');
    fs.mkdirSync(locked[2]);
    fs.writeFileSync(path.join(locked[2], "inner.py"), "y = 2\n");
    for (const p of locked) fs.chmodSync(p, 0o000);
    const p = detectProject(dir);
    assert.deepEqual(validateProfile(p), []);
    assert.equal(p.linesByLanguage.python, 1, "only the readable file is counted");
    const out = execFileSync("node", [script, dir], { encoding: "utf8" });
    assert.equal(JSON.parse(out).linesByLanguage.python, 1);
  } finally {
    for (const p of locked) fs.chmodSync(p, 0o700);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
