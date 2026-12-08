// Ordered list of scanner adapters. Each exports
// {name, needsBuild, installHint, appliesTo(profile), available(), run({root, work, timeoutMs, offline})}.
import * as astgrep from "./astgrep.mjs";
import * as semgrep from "./semgrep.mjs";
import * as gitleaks from "./gitleaks.mjs";
import * as jsaudit from "./jsaudit.mjs";
import * as eslint from "./eslint.mjs";
import * as clippy from "./clippy.mjs";

export const SCANNERS = Object.freeze([astgrep, semgrep, gitleaks, jsaudit, eslint, clippy]);
