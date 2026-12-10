// lintsure deps: asks a public database which of the project's pinned packages have known vulnerabilities.
// One of the three commands that use the network (with scan --send and plugin --yes). It sends package names and versions, never code, to api.osv.dev,
// and only after it has said so and been told to go ahead. A scan never does this.
import { readFile } from "node:fs/promises";
import { join } from "node:path";

export interface Pinned { name: string; version: string; ecosystem: "npm" | "PyPI" }

/** Every installed package in an npm lockfile (version 2 or 3), once per name and version. Pure. */
export function fromPackageLock(text: string): Pinned[] {
  const packages = (JSON.parse(text).packages ?? {}) as Record<string, { version?: string; link?: boolean }>;
  const out = new Map<string, Pinned>();
  for (const [path, p] of Object.entries(packages)) {
    const at = path.lastIndexOf("node_modules/");
    if (at < 0 || p.link || !p.version) continue; // the project itself, and links to its own workspaces
    const name = path.slice(at + 13);
    out.set(`${name}@${p.version}`, { name, version: p.version, ecosystem: "npm" });
  }
  return [...out.values()];
}
/** Packages pinned to one exact version in a requirements file. Ranges and unpinned lines can't be looked up. Pure. */
export function fromRequirements(text: string): Pinned[] {
  return text.split(/\r?\n/).flatMap((l) => { const m = /^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([\w.!+-]+)/.exec(l); return m ? [{ name: m[1], version: m[2], ecosystem: "PyPI" as const }] : []; });
}

/** The pinned packages of a project, and the files they came from.
 *  shortcut: reads package-lock.json and requirements.txt at the top of the folder only; add other lockfiles and nested
 *  folders when someone needs them. */
export async function pinned(root: string): Promise<{ found: Pinned[]; files: string[] }> {
  const found: Pinned[] = [], files: string[] = [];
  for (const [file, read] of [["package-lock.json", fromPackageLock], ["requirements.txt", fromRequirements]] as const) {
    const text = await readFile(join(root, file), "utf8").catch(() => null);
    if (text === null) continue;
    try { const list = read(text); if (list.length) { found.push(...list); files.push(file); } } catch { /* a lockfile that isn't JSON is skipped, not fatal */ }
  }
  return { found, files };
}

/** Known advisory ids per package, from OSV. One request per 500 packages. Throws when the service can't be reached. */
export async function advisories(pkgs: Pinned[], fetcher: typeof fetch = fetch): Promise<Map<Pinned, string[]>> {
  const out = new Map<Pinned, string[]>();
  for (let i = 0; i < pkgs.length; i += 500) {
    const batch = pkgs.slice(i, i + 500);
    const res = await fetcher("https://api.osv.dev/v1/querybatch", { method: "POST", headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(20000),
      body: JSON.stringify({ queries: batch.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }) });
    if (!res.ok) throw new Error(`api.osv.dev answered ${res.status}`);
    const { results = [] } = (await res.json()) as { results?: { vulns?: { id: string }[] }[] };
    batch.forEach((p, k) => { const ids = (results[k]?.vulns ?? []).map((v) => v.id); if (ids.length) out.set(p, ids); });
  }
  return out;
}

// Package names an agent is told to install. A model can invent a name that sounds right, and someone can then
// register it with code of their own. These are checked for existence only: names go out, nothing else.
export interface Named { name: string; ecosystem: "npm" | "PyPI"; file: string; line: number }
const INSTRUCTION_FILE = /(^|[\/])(SKILL\.md|AGENTS?\.md|CLAUDE\.md|GEMINI\.md)$|(^|[\/])\.(claude|agents?|cursor|grok|devin|windsurf|codex|gemini|clinerules)[\/].*\.mdc?$/i;
const NPM_INSTALL = /\b(?:npm\s+(?:install|i|add)|pnpm\s+(?:add|dlx)|yarn\s+(?:add|dlx)|bun\s+(?:add|x)|npx|bunx)\s+((?:-\S+\s+)*)(@[a-z0-9][\w.~-]*\/[a-z0-9][\w.~-]*|[a-z0-9][\w.~-]*)/g;
const PIP_INSTALL = /\b(?:pip3?\s+install|uv\s+(?:pip\s+install|add|tool\s+install)|uvx|pipx\s+(?:install|run))\s+((?:-\S+\s+)*)([A-Za-z0-9][\w.-]*)/g;

/** The packages that install commands in one text name: npm install x, npx -y x, pip install x, uvx x. Pure. */
export function namedPackages(text: string, file: string): Named[] {
  const out: Named[] = [];
  text.split(/\r?\n/).forEach((l, i) => {
    for (const [re, ecosystem] of [[NPM_INSTALL, "npm"], [PIP_INSTALL, "PyPI"]] as const)
      for (const m of l.matchAll(re)) {
        // -r file, -e path and -c file name a file, not a package; so does anything that ends like one.
        if (/(^|\s)(-[rec]|--requirement|--editable|--constraint)\s+$/.test(m[1]) || /\.(txt|toml|whl|gz|zip|md|json)$/i.test(m[2])) continue;
        out.push({ name: m[2], ecosystem, file, line: i + 1 });
      }
  });
  return out;
}

/** Install commands in the project's skill and instruction files.
 *  shortcut: walks at most six folders deep and 400 files, skipping node_modules and .git; raise both when a project needs it. */
export async function skillPackages(root: string): Promise<Named[]> {
  const { readdir } = await import("node:fs/promises");
  const out: Named[] = []; let seen = 0;
  const walk = async (dir: string, rel: string, depth: number): Promise<void> => {
    if (depth > 6 || seen > 400) return;
    for (const e of await readdir(dir, { withFileTypes: true }).catch(() => [])) {
      if (e.name === "node_modules" || e.name === ".git") continue;
      const path = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) await walk(join(dir, e.name), path, depth + 1);
      else if (INSTRUCTION_FILE.test(path) && ++seen <= 400) out.push(...namedPackages(await readFile(join(dir, e.name), "utf8").catch(() => ""), path));
    }
  };
  await walk(root, "", 0);
  return out;
}

/** The named packages their registry has never heard of. One request per distinct name. Throws when a registry can't be reached. */
export async function missing(named: Named[], fetcher: typeof fetch = fetch): Promise<Named[]> {
  const known = new Map<string, boolean>();
  for (const n of named) {
    const key = `${n.ecosystem}:${n.name}`;
    if (known.has(key)) continue;
    const url = n.ecosystem === "npm" ? `https://registry.npmjs.org/${encodeURIComponent(n.name).replace(/^%40/, "@")}` : `https://pypi.org/pypi/${encodeURIComponent(n.name)}/json`;
    const res = await fetcher(url, { method: "GET", headers: { accept: "application/json" }, signal: AbortSignal.timeout(15000) });
    if (res.status !== 404 && !res.ok) throw new Error(`${new URL(url).host} answered ${res.status}`);
    known.set(key, res.status !== 404);
  }
  return named.filter((n) => known.get(`${n.ecosystem}:${n.name}`) === false);
}
