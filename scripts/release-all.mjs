// Bumps the engine and plugin pins in the sibling repos. Dry-run by default (prints every line it would change);
// --yes writes. Never publishes, pushes or tags: it prints those steps at the end.
// Usage: node scripts/release-all.mjs --engine 0.3.25 --plugin 0.3.14 [--yes] [--root <folder holding the repos>]
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2), arg = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const engine = arg("--engine"), plugin = arg("--plugin"), yes = args.includes("--yes");
const root = resolve(arg("--root") ?? join(fileURLToPath(new URL(".", import.meta.url)), "..", ".."));
const SEMVER = /^\d+\.\d+\.\d+$/;
if (!SEMVER.test(engine ?? "") || !SEMVER.test(plugin ?? "")) { console.error("Usage: node scripts/release-all.mjs --engine X.Y.Z --plugin X.Y.Z [--yes]"); process.exit(2); }

const V = String.raw`\d+\.\d+\.\d+`;
// [repo, file, line pattern, replacement]. Every matching occurrence on every line is changed.
const PINS = [
  ["plugin", "plugins/lintsure/.mcp.json", new RegExp(`(@lintsure/mcp@)${V}`, "g"), `$1${engine}`],
  ["plugin", "gemini-extension.json", new RegExp(`(@lintsure/mcp@)${V}`, "g"), `$1${engine}`],
  ["plugin", "gemini-extension.json", new RegExp(`^(\\s*"version":\\s*")${V}`, "g"), `$1${plugin}`],
  ["plugin", "plugins/lintsure/.claude-plugin/plugin.json", new RegExp(`^(\\s*"version":\\s*")${V}`, "g"), `$1${plugin}`],
  ["plugin", "plugins/lintsure/.codex-plugin/plugin.json", new RegExp(`^(\\s*"version":\\s*")${V}`, "g"), `$1${plugin}`],
  // ENGINE lives in end-of-task.mjs, or in lib.mjs once the plugin exports it from one place.
  ["plugin", existsSync(join(root, "plugin", "plugins/lintsure/hooks/lib.mjs")) && /ENGINE = "lintsure@/.test(readFileSync(join(root, "plugin", "plugins/lintsure/hooks/lib.mjs"), "utf8")) ? "plugins/lintsure/hooks/lib.mjs" : "plugins/lintsure/hooks/end-of-task.mjs", new RegExp(`(ENGINE = "lintsure@)${V}`, "g"), `$1${engine}`],
  ["checks", ".github/workflows/free-check.yml", new RegExp(`(@lintsure/core@)${V}`, "g"), `$1${engine}`],
  // The default ref appears more than once (the ref input, the update-notice step): change every copy of the ref input's default.
  ["action", "action.yml", () => { const old = /^\s*ref:.*default: "(v\d+\.\d+\.\d+)"/m.exec(readFileSync(join(root, "action", "action.yml"), "utf8"))?.[1]; return old ? new RegExp(`(?<![\\w.])${old.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w.])`, "g") : /(?!)/g; }, `v${engine}`],
  ["dashboard", "worker/versions.ts", new RegExp(`^(export const LATEST = \\{ engine: ")${V}(", plugin: ")${V}`, "g"), `$1${engine}$2${plugin}`],
];

const repos = [...new Set(PINS.map((p) => p[0]))].filter((r) => {
  if (existsSync(join(root, r))) return true;
  console.warn(`Warning: ../${r} is missing, skipped.`); return false;
});
// Untracked files (notes, scratch) are never edited by this script, so they do not block it.
const dirty = repos.filter((r) => execFileSync("git", ["-C", join(root, r), "status", "--porcelain", "--untracked-files=no"], { encoding: "utf8" }).trim());
if (dirty.length) {
  console.error(`Uncommitted changes in: ${dirty.map((r) => `../${r}`).join(", ")}. Commit or stash them first.`);
  if (yes) process.exit(1);
  console.error("(Dry-run continues; --yes would refuse.)\n");
}

const out = new Map(); let failed = false;
for (const [repo, file, pin, to] of PINS) {
  if (!repos.includes(repo)) continue;
  if (!existsSync(join(root, repo, file))) { console.error(`Missing: ${repo}/${file}`); failed = true; continue; }
  const re = typeof pin === "function" ? pin() : pin;
  const path = join(root, repo, file);
  if (!existsSync(path)) { console.error(`Missing: ${repo}/${file}`); failed = true; continue; }
  const lines = (out.get(path) ?? readFileSync(path, "utf8")).split("\n"); let n = 0;
  lines.forEach((line, i) => { const next = line.replace(re, to); if (re.test(line)) n++; re.lastIndex = 0; if (next !== line) { console.log(`${repo}/${file}:${i + 1}\n  - ${line.trim()}\n  + ${next.trim()}`); lines[i] = next; } });
  if (!n) { console.error(`No pin found in ${repo}/${file} for ${re}: the file changed shape, update this script.`); failed = true; }
  out.set(path, lines.join("\n"));
}
if (failed) process.exit(1);
if (yes) { for (const [p, t] of out) if (t !== readFileSync(p, "utf8")) writeFileSync(p, t); console.log("\nWritten. Review with git diff in each repo, then commit."); }
else console.log("\nDry run: nothing written. Add --yes to write.");

console.log(`
Manual steps left (this script never publishes, pushes or tags):
  1. engine: bump packages/*/package.json to ${engine}, then publish core, cli, mcp in order: pwsh scripts/publish.ps1 (npm publish --access public in each)
  2. engine: git tag v${engine} && git push origin v${engine}
  3. commit and push the plugin, checks, action and dashboard changes above
  4. action: git tag v${engine} && git push origin v${engine}; move v1: git tag -f v1 && git push -f origin v1
  5. website: add ${engine} (plugin ${plugin}) to the changelog`);
