// `lintsure scan --send`: send this run's summary to your Lintsure workspace, so CI and agents other than Claude Code
// show up on the dashboard. Off unless you pass --send AND set LINTSURE_API_KEY. What is sent: the project name,
// commit, branch and pull request link, rule ids, titles, file paths and line numbers, severity, the fix text, each finding's
// fingerprint and labels, the policy code and counts. Never code, never who confirmed or accepted a finding.
import { execFileSync } from "node:child_process";
import { basename } from "node:path";
import { isOpen, RULES_VERSION, type Report } from "@lintsure/core";

/** The body POST /api/v1/runs takes. Pure, so the smoke test can check that no code is in it. */
export function runPayload(report: Report, o: { project: string; source: "ci" | "agent"; commit?: string; branch?: string; pr?: { number: number; url: string } }) {
  const open = report.findings.filter(isOpen);
  return {
    project: o.project, source: o.source, version: RULES_VERSION,
    ...(o.commit && /^[0-9a-f]{7,64}$/i.test(o.commit) ? { commit: o.commit } : {}), ...(o.branch ? { branch: o.branch } : {}),
    ...(o.pr ? { pr: o.pr } : {}),
    checks: [...new Set([...report.met.map((m) => m.ruleId), ...report.findings.map((f) => f.ruleId)])],
    filesChecked: report.filesChecked, held: report.held ?? 0,
    findings: open.map((f) => ({ ruleId: f.ruleId, title: f.title, severity: f.severity, status: f.status, file: f.file, line: f.line, fix: f.fix, why: f.proposal?.why?.slice(0, 300), controls: f.controls,
      // What the dashboard needs to tell a new finding from a known one and how far it reaches. Ids and labels, no code or names.
      fingerprint: f.fingerprint, ...(f.change ? { change: f.change } : {}), ...(f.reach ? { reach: f.reach.status } : {}), ...(f.category ? { category: f.category } : {}), ...(f.confirmed ? { confirmed: true } : {}) })),
    ...(report.policy ? { policy: report.policy.fingerprint } : {}),
    ...(report.baseline ? { baseline: { newCount: report.baseline.newCount, unchanged: report.baseline.unchangedCount, fixed: report.baseline.fixed.length } } : {}),
    accepted: report.findings.filter((f) => f.accepted && !f.accepted.expired).length, met: report.met.length,
    scope: {
      notCovered: report.notCovered ?? [], rulesOff: report.rulesOff ?? [],
      skipped: report.filesSkipped ? [{ why: "over 1 MB, binary or unreadable", n: report.filesSkipped }] : [],
      ...(report.diffBase ? { diffBase: report.diffBase } : {}),
    },
  };
}

/** The pull request a GitHub Actions run is checking, from refs/pull/<n>/merge. Nothing outside a pull request run. */
export function prOf(env: NodeJS.ProcessEnv): { number: number; url: string } | undefined {
  const n = Number(/^refs\/pull\/(\d+)\//.exec(env.GITHUB_REF ?? "")?.[1]);
  if (!n || !env.GITHUB_REPOSITORY) return undefined;
  return { number: n, url: `${(env.GITHUB_SERVER_URL || "https://github.com").replace(/\/$/, "")}/${env.GITHUB_REPOSITORY}/pull/${n}` };
}

const git = (cwd: string, args: string[]) => { try { return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { return ""; } };

/** Sends the summary. Returns a line to print; never throws, so a network problem can't fail a CI job on its own. */
export async function sendRun(report: Report, path: string, project?: string): Promise<{ ok: boolean; say: string }> {
  const key = process.env.LINTSURE_API_KEY, api = (process.env.LINTSURE_URL || "https://lintsure.com").replace(/\/$/, "");
  if (!key) return { ok: false, say: "--send needs LINTSURE_API_KEY (a key from Settings, API keys in your Lintsure workspace). Nothing was sent." };
  const ci = !!(process.env.GITHUB_ACTIONS || process.env.CI);
  const branch = process.env.GITHUB_HEAD_REF || process.env.GITHUB_REF_NAME || git(path, ["rev-parse", "--abbrev-ref", "HEAD"]);
  const body = runPayload(report, { project: project || basename(path), source: ci ? "ci" : "agent", commit: process.env.GITHUB_SHA || git(path, ["rev-parse", "HEAD"]), branch: branch === "HEAD" ? "" : branch, pr: prOf(process.env) });
  try {
    const r = await fetch(`${api}/api/v1/runs`, { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json", "user-agent": `lintsure-cli/${RULES_VERSION}`, "x-lintsure-client": `cli/${RULES_VERSION}` }, body: JSON.stringify(body), redirect: "error", signal: AbortSignal.timeout(15000) });
    if (r.status === 401) return { ok: false, say: "Lintsure didn't accept that API key. Nothing was sent." };
    if (!r.ok) return { ok: false, say: `Couldn't send the summary to Lintsure (HTTP ${r.status}). The scan itself is unaffected.` };
    const d = await r.json().catch(() => ({})) as { unchanged?: boolean };
    return { ok: true, say: d.unchanged ? "Same as the last run sent for this commit, so Lintsure kept that one." : `Sent the summary (${body.findings.length} open finding${body.findings.length === 1 ? "" : "s"}, no code) to your Lintsure workspace.` };
  } catch { return { ok: false, say: "Couldn't reach Lintsure to send the summary. The scan itself is unaffected." }; }
}
