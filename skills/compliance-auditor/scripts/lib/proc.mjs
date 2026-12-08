// Subprocess runner. Argument arrays only, never a shell. On timeout the whole process
// group is killed, so grandchildren (npx -> ast-grep, uvx -> semgrep) do not linger.
import { spawn } from "node:child_process";

const MAX_BUFFER = 256 * 1024 * 1024;
const isPosix = process.platform !== "win32";

// env: extra variables. inheritEnv=false passes only `env` (for tools that run repo code).
// unsetEnv: names removed from the inherited environment.
export function runTool({ cmd, args = [], cwd, env, timeoutMs = 600_000, maxBuffer = MAX_BUFFER, inheritEnv = true, unsetEnv = [] }) {
  return new Promise((resolve) => {
    const childEnv = inheritEnv ? { ...process.env, ...(env ?? {}) } : { ...(env ?? {}) };
    for (const k of unsetEnv) delete childEnv[k];
    let child;
    try {
      child = spawn(cmd, args, {
        cwd,
        env: childEnv,
        stdio: ["ignore", "pipe", "pipe"],
        shell: false,
        detached: isPosix, // own process group, so we can kill the tree
        windowsHide: true,
      });
    } catch (err) {
      return resolve({ code: null, stdout: "", stderr: String(err?.message ?? err), timedOut: false, notFound: err?.code === "ENOENT" });
    }

    const out = [];
    const errs = [];
    let outLen = 0;
    let errLen = 0;
    let timedOut = false;
    let overflow = false;
    let settled = false;

    const kill = () => {
      try {
        if (isPosix && child.pid) process.kill(-child.pid, "SIGKILL");
        else child.kill("SIGKILL");
      } catch { /* already gone */ }
    };
    const timer = setTimeout(() => { timedOut = true; kill(); }, timeoutMs);

    child.stdout.on("data", (d) => {
      outLen += d.length;
      if (outLen > maxBuffer) { overflow = true; kill(); } else out.push(d);
    });
    child.stderr.on("data", (d) => {
      errLen += d.length;
      if (errLen <= maxBuffer) errs.push(d);
    });

    const finish = (code, extra = {}) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      let stderr = Buffer.concat(errs).toString("utf8");
      if (overflow) stderr += `\noutput exceeded ${maxBuffer} bytes; process killed`;
      resolve({
        code: overflow ? null : code,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr,
        timedOut,
        notFound: false,
        ...extra,
      });
    };
    child.on("error", (err) => {
      if (err.code === "ENOENT" || err.code === "EACCES") finish(null, { notFound: true, stderr: err.message });
      else finish(null, { stderr: err.message });
    });
    child.on("close", (code) => finish(code));
  });
}
