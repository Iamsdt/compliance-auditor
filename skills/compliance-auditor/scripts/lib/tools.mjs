// Pinned scanner versions, supported platforms, install hints and PATH lookup.
import fs from "node:fs";
import path from "node:path";

// ast-grep CLI from npm, run through npx. Chosen 2026-12-08.
export const AST_GREP_VERSION = "0.51.3";
export const AST_GREP_PACKAGE = `@ast-grep/cli@${AST_GREP_VERSION}`;
// Semgrep used through `uvx` or docker when no `semgrep` is on PATH. Latest on PyPI on 2026-12-08.
export const SEMGREP_VERSION = "1.188.0";
export const SEMGREP_IMAGE = `semgrep/semgrep:${SEMGREP_VERSION}`;

// Platforms with a prebuilt @ast-grep/cli binary (optionalDependencies of 0.51.3).
export const AST_GREP_PLATFORMS = Object.freeze([
  "darwin-x64", "darwin-arm64", "linux-x64", "linux-arm64", "win32-x64", "win32-ia32", "win32-arm64",
]);

export const INSTALL_HINTS = Object.freeze({
  "ast-grep": "needs Node >= 22 with npx; the first run downloads @ast-grep/cli (network), later runs use the npx cache",
  semgrep: "optional: install semgrep (pipx install semgrep), or have uvx or docker on PATH",
  gitleaks: "optional: install gitleaks 8.x (https://github.com/gitleaks/gitleaks#installing)",
  "npm-audit": "needs npm on PATH; audits package-lock.json only (pnpm/yarn lockfiles in M2)",
  eslint: "runs the project's own node_modules/.bin/eslint, which may be any program; needs --allow-build",
  clippy: "needs cargo with clippy (rustup component add clippy); compiles the crate; needs --allow-build",
});

// Absolute path of an executable named `cmd` on PATH, or null. No shell involved.
export function which(cmd, envPath = process.env.PATH ?? "") {
  if (cmd.includes("/") || cmd.includes("\\")) return isExecutable(cmd) ? path.resolve(cmd) : null;
  for (const dir of envPath.split(path.delimiter)) {
    if (!dir || !path.isAbsolute(dir)) continue; // relative PATH entries would resolve inside the cwd
    const full = path.join(dir, cmd);
    if (isExecutable(full)) return full;
  }
  return null;
}

export function isExecutable(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile()) return false;
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}
