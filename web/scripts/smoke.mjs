// Bundle scripts/smoke.tsx (which imports the real App) and run it in node
// with jsdom. Usage: `npm run smoke` from web/.
// Output is ESM, not CJS: noVNC 1.7 uses top-level await
// (core/util/browser.js), which esbuild cannot emit in a CJS bundle.
import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.join(root, ".smoke-tmp");
const out = path.join(outDir, "smoke.mjs");
await import("node:fs").then((fs) => fs.mkdirSync(outDir, { recursive: true }));
await build({
  entryPoints: [path.join(root, "smoke.tsx")],
  bundle: true,
  platform: "node",
  format: "esm",
  outfile: out,
  jsx: "automatic",
  loader: { ".css": "empty" },
  // jsdom stays external: it needs its own files (xhr-sync-worker.js)
  // resolved from node_modules at runtime.
  external: ["jsdom"],
  define: { "import.meta.env.VITE_NEXUS_API_URL": "undefined" },
  logLevel: "warning",
});
const res = spawnSync(process.execPath, [out], { stdio: "inherit" });
process.exit(res.status ?? 1);
