// Prints the controls the host agent must judge by reading code.
// Usage: node controls.mjs --framework NAME [--all]
import { isMain } from "./lib/main.mjs";
import { loadCatalog, listFrameworks, UsageError } from "./lib/catalog.mjs";

export function main(argv) {
  let framework = null;
  let all = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--framework" && argv[i + 1]) framework = argv[++i];
    else if (argv[i] === "--all") all = true;
    else {
      console.error(`Usage: node controls.mjs --framework NAME [--all]\nValid frameworks: ${listFrameworks().join(", ")}`);
      return 2;
    }
  }
  if (!framework) {
    console.error(`Usage: node controls.mjs --framework NAME [--all]\nValid frameworks: ${listFrameworks().join(", ")}`);
    return 2;
  }
  let catalog;
  try { catalog = loadCatalog(framework); } catch (err) {
    if (err instanceof UsageError) { console.error(err.message); return 2; }
    throw err;
  }
  const controls = catalog.controls.filter((c) => all || c.assessment === "agent");
  console.log(JSON.stringify({
    framework: catalog.framework, version: catalog.version,
    ...(catalog.scopeNote ? { scopeNote: catalog.scopeNote } : {}),
    controls: controls.map((c) => ({
      id: c.id, title: c.title, reference: c.reference, referenceUrl: c.referenceUrl, summary: c.summary,
      remediation: c.remediation,
      scannerCovers: c.rules.map((r) => ({ when: r.when, status: r.status, severity: r.severity, overridable: r.overridable ?? false })),
      evidenceCategories: c.evidenceCategories, agentQuestions: c.agentQuestions,
    })),
  }, null, 2));
  return 0;
}

if (isMain(import.meta.url)) {
  try { process.exitCode = main(process.argv.slice(2)); } catch (err) { console.error(err.stack ?? err); process.exitCode = 3; }
}
