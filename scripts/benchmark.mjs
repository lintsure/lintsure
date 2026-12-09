// Scores every line rule against the labelled cases in benchmark/cases.json.
// Precision: of the lines a rule flags, how many it should. Recall: of the lines it should flag, how many it does.
// Fails if any rule scores below its recorded minimum in benchmark/scores.json, or gets a status wrong.
// Run: node scripts/benchmark.mjs        Record new minimums: node scripts/benchmark.mjs --record
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { rules } from "../packages/core/dist/src/index.js";

// Fake keys are stored split with {{}} so secret scanners (GitHub push protection) don't mistake them for real ones.
const cases = JSON.parse(readFileSync(new URL("../benchmark/cases.json", import.meta.url), "utf8").replaceAll("{{}}", ""));
const scoresUrl = new URL("../benchmark/scores.json", import.meta.url);
const recorded = (() => { try { return JSON.parse(readFileSync(scoresUrl, "utf8")); } catch { return {}; } })();
const pct = (n) => Math.round(n * 1000) / 10;

const out = {}; let failed = false, stale = 0;
for (const [id, c] of Object.entries(cases)) {
  if (id.startsWith("_")) continue;
  const rule = rules.find((r) => r.id === id);
  if (!rule?.test && !rule?.fileTest) { console.error(`FAIL ${id}: no rule with this id`); failed = true; continue; }
  // File rules get the case as a small file (a newline separates its lines); a hit is any flagged line.
  // A rule can have both: a line test and a file test for the cases that need the lines around them.
  const byFile = (line) => { const r = rule.fileTest(line.split("\n"), line, {}); return r.length ? (typeof r[0] === "object" && r[0].status === "partial" ? "partial" : true) : false; };
  const check = (line) => (rule.test ? rule.test(line) : false) || (rule.fileTest ? byFile(line) : false);
  let tp = 0, fp = 0, fn = 0; const problems = [];
  for (const item of c.flag) {
    const line = typeof item === "string" ? item : item.line;
    const hit = check(line);
    if (!hit) { fn++; problems.push(`missed: ${line}`); continue; }
    tp++;
    const want = typeof item === "string" ? null : item.status;
    const got = hit === "partial" ? "partial" : rule.status;
    if (want && want !== got) problems.push(`status ${got}, expected ${want}: ${line}`);
  }
  for (const line of c.pass) if (check(line)) { fp++; problems.push(`false alarm: ${line}`); }
  const precision = tp + fp ? tp / (tp + fp) : 1, recall = tp + fn ? tp / (tp + fn) : 1;
  // The recorded minimum only counts for the cases it was measured on: a changed case set makes it stale.
  const casesHash = createHash("sha256").update(JSON.stringify(c)).digest("hex").slice(0, 12);
  out[id] = { precision: pct(precision), recall: pct(recall), cases: c.flag.length + c.pass.length, casesHash };
  const min = recorded[id];
  const isStale = !!(min?.casesHash && min.casesHash !== casesHash);
  if (isStale) { stale++; problems.push("stale: the cases changed since the recorded minimum; review, then run with --record"); }
  const below = min && !isStale && (out[id].precision < min.precision || out[id].recall < min.recall);
  const statusWrong = problems.some((p) => p.startsWith("status"));
  if (below || statusWrong || isStale) failed = true;
  console.log(`${below || statusWrong ? "FAIL" : isStale ? "STALE" : "ok  "} ${id.padEnd(26)} precision ${String(out[id].precision).padStart(5)}%  recall ${String(out[id].recall).padStart(5)}%  (${out[id].cases} cases)`);
  for (const p of problems) console.log(`       ${p}`);
}

if (process.argv.includes("--record")) { writeFileSync(scoresUrl, JSON.stringify(out, null, 2) + "\n"); console.log("Recorded new minimums in benchmark/scores.json"); }
else if (failed) { console.error(`Benchmark failed: a rule got worse, gave the wrong status${stale ? `, or has ${stale} stale minimum(s)` : ""}.`); process.exit(1); }
else console.log("Benchmark passed.");
