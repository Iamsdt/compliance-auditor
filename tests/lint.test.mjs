import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const LINT = path.resolve("tools/lint.mjs");

function run(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lint-"));
  const scripts = path.join(dir, "skills/compliance-auditor/scripts");
  fs.mkdirSync(scripts, { recursive: true });
  for (const [name, src] of Object.entries(files)) fs.writeFileSync(path.join(scripts, name), src);
  const r = spawnSync(process.execPath, [LINT, dir], { encoding: "utf8" });
  fs.rmSync(dir, { recursive: true });
  return r;
}

test("lint rejects a non-node: import", () => {
  const r = run({ "bad.mjs": 'import yaml from "yaml";\n' });
  assert.equal(r.status, 1);
  assert.match(r.stderr + r.stdout, /bad\.mjs/);
});

test("lint rejects dynamic import and require of packages", () => {
  assert.equal(run({ "d.mjs": 'const y = await import("yaml");\n' }).status, 1);
  assert.equal(run({ "r.mjs": 'const y = require("yaml");\n' }).status, 1);
});

test("lint accepts node: and relative imports", () => {
  const r = run({ "good.mjs": 'import fs from "node:fs";\nimport { a } from "./lib/x.mjs";\nexport { b } from "../y.mjs";\n' });
  assert.equal(r.status, 0, r.stderr);
});
