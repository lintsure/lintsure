// Runs the built engine over a folder of project checkouts and compares the count of findings per rule with the last
// run, so a rule change is measured on the same code every time. The folder is yours: nothing in it is built or run,
// and the result file is written next to the checkouts, not into this repository.
//   node scripts/ecosystem.mjs <folder of checkouts> [--save] [--all]
// Exit code 1 when counts changed and --save was not given.
import { readdirSync, readFileSync, writeFileSync, statSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { scan } from "../packages/core/dist/src/index.js";

const [folder, ...flags] = process.argv.slice(2);
if (!folder) { console.error("usage: node scripts/ecosystem.mjs <folder of checkouts> [--save] [--all]"); process.exit(2); }
const root = resolve(folder), all = flags.includes("--all");
const file = join(root, all ? "lintsure-ecosystem-all.json" : "lintsure-ecosystem.json");
const now = {};
for (const name of readdirSync(root).sort()) {
  const dir = join(root, name);
  if (!statSync(dir).isDirectory()) continue;
  const r = await scan(dir, undefined, { all });
  now[name] = {};
  for (const f of r.findings) now[name][f.ruleId] = (now[name][f.ruleId] ?? 0) + 1;
}
const before = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : null;
let changes = 0;
if (before) for (const name of new Set([...Object.keys(before), ...Object.keys(now)])) {
  for (const id of new Set([...Object.keys(before[name] ?? {}), ...Object.keys(now[name] ?? {})])) {
    const a = before[name]?.[id] ?? 0, b = now[name]?.[id] ?? 0;
    if (a !== b) { changes++; console.log(`${name}  ${id}  ${a} -> ${b}`); }
  }
}
const total = Object.values(now).reduce((n, m) => n + Object.values(m).reduce((x, y) => x + y, 0), 0);
console.log(`${Object.keys(now).length} projects, ${total} findings${before ? `, ${changes} count${changes === 1 ? "" : "s"} changed since the saved run` : ", no saved run yet"}.`);
if (flags.includes("--save") || !before) { writeFileSync(file, JSON.stringify(now, null, 1)); console.log(`Saved to ${file}`); }
else if (changes) process.exitCode = 1;
