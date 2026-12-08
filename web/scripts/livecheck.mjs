// Bundle scripts/livecheck.ts and run it against a daemon base URL.
// Usage: `npm run livecheck -- http://127.0.0.1:<port>`
import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";

const root = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.join(root, ".smoke-tmp");
fs.mkdirSync(outDir, { recursive: true });
const out = path.join(outDir, "livecheck.cjs");
await build({
  entryPoints: [path.join(root, "livecheck.ts")],
  bundle: true,
  platform: "node",
  format: "cjs",
  outfile: out,
  jsx: "automatic",
  loader: { ".css": "empty" },
  define: { "import.meta.env.VITE_NEXUS_API_URL": "undefined" },
  logLevel: "warning",
});
const res = spawnSync(process.execPath, [out, ...process.argv.slice(2)], {
  stdio: "inherit",
});
process.exit(res.status ?? 1);
