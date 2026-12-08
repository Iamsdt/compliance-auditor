// Entry-point helpers shared by the scripts.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// True when the module at metaUrl is the script node was started with. Both sides go through
// realpath: ESM resolves import.meta.url to the real file, while argv[1] keeps the path as
// typed, which goes through a symlink when the skill directory is symlinked (the default
// `npx skills add` install).
export function isMain(metaUrl, argv1 = process.argv[1]) {
  if (!argv1) return false;
  try {
    return fs.realpathSync(fileURLToPath(metaUrl)) === fs.realpathSync(path.resolve(argv1));
  } catch {
    return false;
  }
}

export const UNSUPPORTED_PLATFORM = "Windows is not supported in 0.1.0-alpha; use Linux or macOS (WSL works).";

// Prints the platform message and returns exit code 2 on Windows, else null.
export function platformCheck(platform = process.platform) {
  if (platform !== "win32") return null;
  console.error(UNSUPPORTED_PLATFORM);
  return 2;
}
