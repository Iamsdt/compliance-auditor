// cargo clippy adapter (needs consent): compiles the crate, which runs build.rs and proc
// macros. Build output goes to WORK/cargo-target; --locked stops cargo rewriting Cargo.lock.
import fs from "node:fs";
import path from "node:path";
import { runTool } from "../proc.mjs";
import { INSTALL_HINTS, which } from "../tools.mjs";
import { makeRun, tail, toRelPath, evidence as mkEvidence, isDir, clip, safeEnv } from "./common.mjs";

export const name = "clippy";
export const needsBuild = true;
export const installHint = INSTALL_HINTS.clippy;

// Default clippy lints are about style and correctness; keep only lints with a security angle.
const SECURITY_LINTS = new Set([
  "clippy::mem_forget", "clippy::transmute_ptr_to_ref", "clippy::not_unsafe_ptr_arg_deref",
  "clippy::undocumented_unsafe_blocks", "clippy::unwrap_used", "clippy::expect_used", "clippy::panic",
  "clippy::uninit_assumed_init", "clippy::uninit_vec", "clippy::cast_ptr_alignment",
]);

export const CONSENT_NOTE = "compiled the crate with cargo, honouring the repo's .cargo/config.toml and rust-toolchain.toml and running build.rs and proc macros (repo code), with credentials stripped from the environment";

export function appliesTo(profile) {
  return (profile?.linesByLanguage?.rust ?? 0) > 0 || (Boolean(profile?.root) && fs.existsSync(path.join(profile.root, "Cargo.toml")));
}

export async function available() {
  const cmd = which("cargo");
  return cmd ? { ok: true, runner: { cmd } } : { ok: false, detail: `cargo not found on PATH; ${installHint}` };
}

// cargo --message-format=json lines -> {evidence, ignored}. Non-JSON lines are skipped
// (cargo may print plain text from build scripts).
export function normalizeClippy(text, { root }) {
  const evidence = [];
  let ignored = 0;
  let messages = 0;
  let errors = 0;
  let lints = 0;
  for (const line of String(text).split("\n")) {
    if (!line.startsWith("{")) continue;
    let o;
    try { o = JSON.parse(line); } catch { continue; }
    if (o.reason !== "compiler-message") continue;
    messages++;
    if (o.message?.level === "error") errors++; else lints++;
    const code = o.message?.code?.code;
    const span = (o.message?.spans ?? []).find((s) => s.is_primary);
    const rel = span ? toRelPath(root, span.file_name) : null;
    if (!SECURITY_LINTS.has(code) || !rel || !(span.line_start >= 1)) { ignored++; continue; }
    evidence.push(mkEvidence({
      tool: name, ruleId: code, category: "input_validation",
      location: { path: rel, startLine: span.line_start, endLine: Math.max(span.line_start, span.line_end ?? span.line_start) },
      message: o.message.message, snippet: clip((span.text ?? []).map((t) => t.text).join("\n")),
      severity: o.message.level === "error" ? "medium" : "low", confidence: "medium",
    }));
  }
  return { evidence, ignored, messages, errors, lints };
}

export async function run({ root, work, timeoutMs = 600_000, offline = false, exec = runTool, runner }) {
  const done = (status, detail, evidence = [], version = null) =>
    ({ run: makeRun(name, status, { version, detail: ["ok", "failed", "timeout"].includes(status) ? `${detail}; ${CONSENT_NOTE}` : detail, evidenceCount: evidence.length, consent: "user_approved" }), evidence });
  if (!isDir(root)) return done("failed", `scan path is not a directory: ${root}`);
  const abs = path.resolve(root);
  if (!fs.existsSync(path.join(abs, "Cargo.toml"))) return done("skipped", "no Cargo.toml at the scan root");
  const cmd = runner?.cmd ?? which("cargo");
  if (!cmd) return done("missing", installHint);

  // cargo runs build.rs and proc macros (repo code): pass an allowlisted env only.
  const env = safeEnv({ CARGO_TARGET_DIR: path.join(work, "cargo-target"), CARGO_TERM_COLOR: "never" });
  const v = await exec({ cmd, args: ["clippy", "--version"], cwd: abs, env, inheritEnv: false, timeoutMs: 60_000 });
  if (v.notFound) return done("missing", installHint);
  if (v.code !== 0) return done("missing", `cargo clippy is not installed: ${tail(v.stderr, 200)}`);
  const version = v.stdout.trim().split(/\s+/)[1] ?? null;

  const args = ["clippy", "--message-format=json", "--locked", ...(offline ? ["--offline"] : [])];
  const r = await exec({ cmd, args, cwd: abs, env, inheritEnv: false, timeoutMs });
  if (r.timedOut) return done("timeout", `cargo clippy did not finish within ${Math.round(timeoutMs / 1000)} s`, [], version);
  const parsed = normalizeClippy(r.stdout, { root: abs });
  // A build error still yields lints for the crates that compiled; it is a failure when no
  // lint-level (non-error) message came out at all.
  if (r.code !== 0 && parsed.lints === 0) {
    return done("failed", `cargo clippy exited with ${r.code} with ${parsed.errors} build errors and no lints: ${tail(r.stderr)}`, [], version);
  }
  const exit = r.code !== 0 ? `cargo clippy exited with ${r.code} (partial results); ` : "";
  return done("ok", `${exit}${parsed.evidence.length} security lints kept; ${parsed.ignored} other compiler messages not kept`, parsed.evidence, version);
}
