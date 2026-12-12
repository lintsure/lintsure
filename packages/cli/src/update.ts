// Once a day, after a human-facing command, say when npm has a newer lintsure. Silent on any failure; never auto-updates.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { RULES_VERSION } from "@lintsure/core";
import { keyFile } from "./history.js";

const DAY = 86_400_000;
const newer = (a: string, b: string) => { const p = (v: string) => v.split(/[.-]/).slice(0, 3).map(Number); const [x, y] = [p(a), p(b)]; for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };

/** Starts the check; resolves to the line to print, or "" (never rejects). */
export function startUpdateCheck(argv: string[]): Promise<string> {
  const env = process.env;
  // LINTSURE_UPDATE_FORCE=1 is for tests only: it stands in for a terminal, which a test's piped stdout is not.
  const human = env.LINTSURE_UPDATE_FORCE === "1" || (!!process.stdout.isTTY && !env.CI);
  if (!human || argv.includes("--json") || env.LINTSURE_UPDATE_CHECK === "off") return Promise.resolve("");
  const cache = join(dirname(keyFile()), "update-check.json");
  try { if (Date.now() - JSON.parse(readFileSync(cache, "utf8")).at < DAY) return Promise.resolve(""); } catch { /* no cache yet */ }
  return fetch(env.LINTSURE_UPDATE_URL || "https://registry.npmjs.org/-/package/lintsure/dist-tags", { headers: { "user-agent": `lintsure-cli/${RULES_VERSION}` }, signal: AbortSignal.timeout(1500) })
    .then((r) => (r.ok ? r.json() : Promise.reject()))
    .then((j: { latest?: unknown }) => {
      const latest = typeof j?.latest === "string" ? j.latest : "";
      try { mkdirSync(dirname(cache), { recursive: true }); writeFileSync(cache, JSON.stringify({ at: Date.now(), latest }) + "\n"); } catch { /* read-only home */ }
      return latest && newer(latest, RULES_VERSION) ? `Lintsure ${latest} is out (you run ${RULES_VERSION}). Update: npm i -g lintsure@latest, or use npx lintsure@latest.` : "";
    })
    .catch(() => "");
}
