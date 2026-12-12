// `lintsure send`: sends this project's facts and its local log (.lintsure/activity.jsonl) to your Lintsure workspace,
// so the dashboard shows what was caught and corrected before the project was connected. Nothing else does this:
// the guards and scans never send the local log. It runs only when you run it, shows what would go first, and sends
// with --yes and LINTSURE_API_KEY. What goes: the folder name, git remote, branch, languages, this engine's version,
// and each catch, correction, pass count, decision and end-of-task scan in the log (kind, rule, file, line, outcome,
// time, the agent product, and a scan's counts and policy code). Never code.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { RULES_VERSION } from "@lintsure/core";

type Row = { at: string; type: string; [k: string]: unknown };
const SENT = ["catch", "correction", "passes", "decision", "scan"];
// The only fields of a log row that are sent. Anything else a row holds stays on the machine.
const FIELDS = ["at", "id", "type", "kind", "rule", "file", "line", "outcome", "catch", "count", "agent", "scope", "open", "gap", "partial", "policy", "rules"];
const git = (cwd: string, args: string[]) => { try { return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { return ""; } };

/** What would be sent, read from the project. Rows come oldest first (the rolled-over file, then the current one),
 *  in the order they were written, because a correction has to arrive after its catch. Sends nothing. */
export function historyPlan(root: string, keepOutside = false) {
  const has = (f: string) => existsSync(join(root, f)), branch = git(root, ["rev-parse", "--abbrev-ref", "HEAD"]);
  const facts = {
    name: basename(root), repo: git(root, ["remote", "get-url", "origin"]).replace(/\.git$/, "").replace(/^.*[:/]([^/:]+\/[^/]+)$/, "$1"), branch: branch === "HEAD" ? "" : branch, engine: RULES_VERSION,
    languages: [has("tsconfig.json") && "typescript", has("package.json") && "javascript", (has("pyproject.toml") || has("requirements.txt")) && "python", has("Cargo.toml") && "rust"].filter(Boolean) as string[],
  };
  const rows: Row[] = [], seen = new Map<string, number>(), top = resolve(root);
  let outside = 0;
  // An entry from before the plugin gave each one an id gets the id the workspace would work out for it, from its
  // content. Entries that are the same in every field then get a number after it, so each one is stored and a second
  // send still adds nothing. Worked out before the path is taken off, so an entry sent earlier keeps its id.
  const oldId = (x: Row) => {
    const h = "h-" + createHash("sha256").update(JSON.stringify([x.at, x.type, x.kind, x.rule, x.file, x.line, x.outcome, undefined, x.count, x.catch])).digest("hex").slice(0, 32);
    const n = (seen.get(h) ?? 0) + 1; seen.set(h, n);
    return n === 1 ? h : `${h}-${n}`;
  };
  // A path outside the project says nothing about the project and can name the user's home folder: it stays home
  // unless the user asks for it with --outside-paths.
  const place = (x: Row) => {
    if (typeof x.file !== "string") return;
    const rel = relative(top, resolve(top, x.file)).replace(/\\/g, "/");
    if (!(rel.startsWith("..") || isAbsolute(rel))) x.file = rel;
    else { outside++; if (keepOutside) x.file = resolve(top, x.file).replace(/\\/g, "/"); else { delete x.file; delete x.line; } }
  };
  for (const f of ["activity.jsonl.1", "activity.jsonl"]) {
    let text = ""; try { text = readFileSync(join(root, ".lintsure", f), "utf8"); } catch { continue; }
    for (const l of text.split(/\r?\n/)) { try { const r = JSON.parse(l); if (!r?.at || !SENT.includes(r.type)) continue; const x = Object.fromEntries(FIELDS.filter((k) => r[k] !== undefined).map((k) => [k, r[k]])) as Row; if (typeof x.id !== "string") x.id = oldId(x); place(x); rows.push(x); } catch { /* a broken line */ } }
  }
  return { facts, rows, outside, keepOutside };
}

/** The lines `lintsure send` prints before anything goes. Pure. */
export function describePlan(p: ReturnType<typeof historyPlan>): string[] {
  const n = (t: string) => p.rows.filter((r) => r.type === t).length, f = p.facts;
  return [
    `Project        ${f.name}`,
    `Git remote     ${f.repo || "none"}`,
    `Branch         ${f.branch || "none"}`,
    `Languages      ${f.languages.join(", ") || "none found"}`,
    `Engine         ${f.engine}`,
    `Local log      ${p.rows.length ? `${n("catch")} catches, ${n("correction")} corrections, ${n("passes")} pass counts, ${n("decision")} decisions, ${n("scan")} scans${p.rows.length ? `, from ${p.rows[0].at.slice(0, 10)}` : ""}` : "nothing to send yet"}`,
    ...(p.outside ? [`Outside paths  ${p.outside} ${p.outside === 1 ? "entry names a file" : "entries name files"} outside the project. ${p.keepOutside ? `${p.outside === 1 ? "Its full path is" : "Their full paths are"} sent, because of --outside-paths.` : `${p.outside === 1 ? "Its path is" : "Their paths are"} not sent. To send ${p.outside === 1 ? "it" : "them"} too, add --outside-paths.`}`] : []),
    "",
    "For each log entry: the kind of catch, the rule, the file path, the line number, what happened and when, and the agent.",
    "For decisions, only the scope (standard, one-off or undo); for scans, only the counts and policy code.",
    "Not sent: your code, the reason text, prompts, or anything else in the project.",
  ];
}

/** Every entry that would go, one per line, for `lintsure send --list`. Pure. */
export function listPlan(p: ReturnType<typeof historyPlan>): string[] {
  return p.rows.map((r) => [r.at, r.type, r.kind ?? "", r.rule ?? "", r.file ? `${r.file}${r.line ? `:${r.line}` : ""}` : "", r.outcome ?? "", r.scope ?? "", r.count ?? "", r.type === "scan" ? `open ${r.open ?? 0}` : ""].filter((v) => v !== "").join("  "));
}

// Where a key that the workspace accepted is kept, so the agent hooks stay connected in every later session without
// LINTSURE_API_KEY in their shell. In the user's home folder, never in a project. LINTSURE_CONFIG_DIR moves it (tests).
export const keyFile = () => join(process.env.LINTSURE_CONFIG_DIR || join(homedir(), ".lintsure"), "credentials.json");
/** The saved key and address, or nothing. Never throws. */
export function savedKey(): { key?: string; url?: string } {
  try { const j = JSON.parse(readFileSync(keyFile(), "utf8")); return typeof j?.key === "string" ? { key: j.key, url: typeof j.url === "string" ? j.url : undefined } : {}; } catch { return {}; }
}
/** Deletes the saved key. Returns whether there was one. */
export function forgetKey(): boolean { const f = keyFile(), had = existsSync(f); rmSync(f, { force: true }); return had; }

/** Sends the plan. `say` gets one line per step. Returns the exit code; never throws. */
export async function sendHistory(p: ReturnType<typeof historyPlan>, say: (s: string) => void, wait = Number(process.env.LINTSURE_RETRY_MS) || 20_000): Promise<number> {
  const saved = savedKey(), key = process.env.LINTSURE_API_KEY || saved.key, api = (process.env.LINTSURE_URL || saved.url || "https://lintsure.com").replace(/\/$/, "");
  if (!key) { say("lintsure send needs LINTSURE_API_KEY (a key from Settings, API keys in your Lintsure workspace). Nothing was sent."); return 2; }
  // Only an answer that is JSON and says ok counts: a web page with status 200 is not the workspace agreeing.
  const post = async (path: string, body: unknown) => {
    try {
      const r = await fetch(`${api}${path}`, { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json", "user-agent": `lintsure-cli/${RULES_VERSION}`, "x-lintsure-client": `cli/${RULES_VERSION}` }, body: JSON.stringify(body), redirect: "error", signal: AbortSignal.timeout(15_000) });
      const j = await r.json().catch(() => null) as { ok?: boolean; added?: number; max?: number; historyRows?: number; message?: string } | null;
      return { status: r.status, ok: r.ok && j?.ok === true, added: j?.added ?? 0, max: Number(j?.max ?? j?.historyRows) || 0, message: j?.message };
    } catch { return { status: 0, ok: false, added: 0, max: 0, message: undefined }; }
  };
  const reg = await post("/api/v1/project", p.facts);
  if (reg.status === 401) { say("Lintsure didn't accept that API key. Nothing was sent."); return 1; }
  if (reg.status === 403) { say("This key is scan-only. Sending a project's history needs a full-access key. Nothing was sent."); return 1; }
  if (reg.status === 0) { say("Couldn't reach Lintsure. Nothing was sent."); return 1; }
  if (reg.status === 404) { say("This Lintsure workspace does not take project history yet. Nothing was sent."); return 1; }
  say(reg.ok ? `Project ${p.facts.name} is registered.` : `The project facts were not accepted (${reg.message || `HTTP ${reg.status}`}). Sending the log anyway.`);
  // The workspace took this key: keep it, so the agent stays connected from now on (only the owner can read the file).
  if (reg.ok && (key !== saved.key || api !== saved.url)) {
    try {
      mkdirSync(dirname(keyFile()), { recursive: true });
      writeFileSync(keyFile(), JSON.stringify({ key, url: api }) + "\n", { mode: 0o600 });
      say(`Your agent now stays connected to this workspace in every session. The key is kept in ${keyFile()}. To remove it: lintsure send --forget`);
    } catch { say(`Couldn't save the key in ${keyFile()}, so the agent is connected only while LINTSURE_API_KEY is set.`); }
  }
  const size = reg.max || 40, deadline = Date.now() + 10 * 60_000;
  let added = 0, i = 0;
  while (i < p.rows.length) {
    if (Date.now() > deadline) break;
    const r = await post("/api/v1/history", { project: p.facts.name, rows: p.rows.slice(i, i + size) });
    if (r.status === 429) { say("The workspace asked to slow down. Waiting, then carrying on."); await new Promise((d) => setTimeout(d, wait)); continue; }
    if (!r.ok) break;
    added += r.added; i += size;
  }
  if (i < p.rows.length) { say(`Stopped after ${Math.min(i, p.rows.length)} of ${p.rows.length} log entries. Run it again to send the rest: entries already sent are not stored twice.`); return 1; }
  say(p.rows.length ? `Sent ${p.rows.length} log entries (${added} new to the workspace). No code was sent.` : "The local log has nothing to send yet.");
  return 0;
}
