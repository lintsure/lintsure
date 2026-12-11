// `lintsure send`: sends this project's facts and its local log (.lintsure/activity.jsonl) to your Lintsure workspace,
// so the dashboard shows what was caught and corrected before the project was connected. Nothing else does this:
// the guards and scans never send the local log. It runs only when you run it, shows what would go first, and sends
// with --yes and LINTSURE_API_KEY. What goes: the folder name, git remote, branch, languages, this engine's version,
// and each catch, correction and pass count in the log (kind, rule, file, line, outcome, time). Never code.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { RULES_VERSION } from "@lintsure/core";

type Row = { at: string; type: string; [k: string]: unknown };
const SENT = ["catch", "correction", "passes"];
// The only fields of a log row that are sent. Anything else a row holds stays on the machine.
const FIELDS = ["at", "id", "type", "kind", "rule", "file", "line", "outcome", "catch", "count", "session"];
const git = (cwd: string, args: string[]) => { try { return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { return ""; } };

/** What would be sent, read from the project. Rows come oldest first (the rolled-over file, then the current one),
 *  in the order they were written, because a correction has to arrive after its catch. Sends nothing. */
export function historyPlan(root: string) {
  const has = (f: string) => existsSync(join(root, f)), branch = git(root, ["rev-parse", "--abbrev-ref", "HEAD"]);
  const facts = {
    name: basename(root), repo: git(root, ["remote", "get-url", "origin"]).replace(/\.git$/, "").replace(/^.*[:/]([^/:]+\/[^/]+)$/, "$1"), branch: branch === "HEAD" ? "" : branch, engine: RULES_VERSION,
    languages: [has("tsconfig.json") && "typescript", has("package.json") && "javascript", (has("pyproject.toml") || has("requirements.txt")) && "python", has("Cargo.toml") && "rust"].filter(Boolean) as string[],
  };
  const rows: Row[] = [];
  for (const f of ["activity.jsonl.1", "activity.jsonl"]) {
    let text = ""; try { text = readFileSync(join(root, ".lintsure", f), "utf8"); } catch { continue; }
    for (const l of text.split(/\r?\n/)) { try { const r = JSON.parse(l); if (r?.at && SENT.includes(r.type)) rows.push(Object.fromEntries(FIELDS.filter((k) => r[k] !== undefined).map((k) => [k, r[k]])) as Row); } catch { /* a broken line */ } }
  }
  return { facts, rows };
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
    `Local log      ${p.rows.length ? `${n("catch")} catches, ${n("correction")} corrections, ${n("passes")} pass counts${p.rows.length ? `, from ${p.rows[0].at.slice(0, 10)}` : ""}` : "nothing to send yet"}`,
    "",
    "For each log entry: the kind of catch, the rule, the file path, the line number, what happened, when, and a short id for the agent session.",
    "Not sent: your code, the reason text, prompts, or anything else in the project.",
  ];
}

/** Sends the plan. `say` gets one line per step. Returns the exit code; never throws. */
export async function sendHistory(p: ReturnType<typeof historyPlan>, say: (s: string) => void, wait = Number(process.env.LINTSURE_RETRY_MS) || 20_000): Promise<number> {
  const key = process.env.LINTSURE_API_KEY, api = (process.env.LINTSURE_URL || "https://lintsure.com").replace(/\/$/, "");
  if (!key) { say("lintsure send needs LINTSURE_API_KEY (a key from Settings, API keys in your Lintsure workspace). Nothing was sent."); return 2; }
  // Only an answer that is JSON and says ok counts: a web page with status 200 is not the workspace agreeing.
  const post = async (path: string, body: unknown) => {
    try {
      const r = await fetch(`${api}${path}`, { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json", "user-agent": `lintsure-cli/${RULES_VERSION}` }, body: JSON.stringify(body), redirect: "error", signal: AbortSignal.timeout(15_000) });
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
