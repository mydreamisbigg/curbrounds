import { build } from "esbuild";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";

// One file with everything inside, so users never run npm install.
const { metafile } = await build({
  entryPoints: ["src/main.ts"], outfile: "bundle/curbrounds.mjs", bundle: true, platform: "node", target: "node20", format: "esm", metafile: true, legalComments: "none",
  banner: { js: '#!/usr/bin/env node\nimport { createRequire as __cr } from "node:module"; const require = __cr(import.meta.url);' },
});
const dirs = new Set(Object.keys(metafile.inputs).map((f) => /^(?:.*\/)?node_modules\/(?:@[^/]+\/)?[^/]+/.exec(f)?.[0]).filter(Boolean));
const parts = [...dirs].sort().map((d) => {
  const p = JSON.parse(readFileSync(`${d}/package.json`, "utf8"));
  const file = readdirSync(d).find((f) => /^(licen[sc]e|copying)/i.test(f));
  return `${p.name} ${p.version} (${p.license})\n\n${file ? readFileSync(`${d}/${file}`, "utf8").trim() : "License text not shipped with the package."}`;
});
writeFileSync("THIRD_PARTY_NOTICES.txt", `CurbRounds includes the following packages.\n\n${parts.join("\n\n" + "-".repeat(70) + "\n\n")}\n`);
