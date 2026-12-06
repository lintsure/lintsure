// Baseline and accepted findings, read from the repo's own .lintsure/ folder. Nothing is sent anywhere:
// these are files in the user's folder, and the user decides whether to commit them.
// Neither file contains code: only rule ids, file paths, fingerprints (one-way hashes) and people's reasons.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { Acceptance, Finding, Report } from "./types.js";
import { AGENT_DIRS } from "./rules/owasp.js";

export const BASELINE_FILE = ".lintsure/baseline.json";
export const ACCEPTED_FILE = ".lintsure/accepted.yaml";
// Findings a reviewer read against the code and found real. Same list form as accepted.yaml, so a verdict is not lost
// when the conversation that reached it ends.
export const CONFIRMED_FILE = ".lintsure/confirmed.yaml";
// Fingerprints of the project's skill files as a person last reviewed them, written by `lintsure skills --record`.
// A scan then reports any skill file that differs from it. No record, no check.
export const SKILLS_RECORD = ".lintsure/skills.json";
/** Every file inside an agent's skills folder: the instructions and the helper scripts beside them. */
export const SKILL_TREE = new RegExp(String.raw`(^|\/)${AGENT_DIRS}\/skills\/.+`, "i");
/** Line endings are evened out first, so a checkout on Windows gives the same fingerprint. */
export const skillHash = (text: string) => createHash("sha256").update(text.replace(/\r\n/g, "\n")).digest("hex");
/** The record's path-to-fingerprint map, or null when the file is missing or not ours. */
export function parseSkillRecord(text: string | null): Record<string, string> | null {
  try { const f = JSON.parse(text ?? "").files; return f && typeof f === "object" && !Array.isArray(f) ? f : null; } catch { return null; }
}

/** A short one-way hash of the rule, file and the flagged line with spacing normalised. Moving the line keeps it; editing it changes it. */
export function fingerprint(ruleId: string, file: string, lineText: string): string {
  return createHash("sha256").update(`${ruleId}\n${file}\n${lineText.trim().replace(/\s+/g, " ")}`).digest("hex").slice(0, 16);
}

export interface Baseline { version: 1; created: string; findings: { ruleId: string; file: string; fingerprint: string }[] }
export interface AcceptedEntry { rule: string; where: string; fingerprint: string; reason: string; accepted_by: string; date: string; review_by?: string }

/** The baseline to write for a report: every open finding, without code. Accepted findings are left out. */
export function toBaseline(r: Report, created: string): Baseline {
  return { version: 1, created, findings: r.findings.filter((f) => !f.accepted || f.accepted.expired).map(({ ruleId, file, fingerprint }) => ({ ruleId, file, fingerprint })) };
}

/** Reads the simple list form of accepted.yaml: "- key: value" items with indented "key: value" lines. */
export function parseAccepted(text: string): AcceptedEntry[] {
  const out: Record<string, string>[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const hash = raw.search(/(^|\s)#/); // linear: a long run of spaces can't make it backtrack
    const line = hash < 0 ? raw : raw.slice(0, hash);
    const m = line.match(/^([ \t]*)(-[ \t]+)?([a-z_]+)[ \t]*:(.*)$/);
    if (!m) continue;
    if (m[2]) out.push({});
    if (!out.length) continue;
    out[out.length - 1][m[3]] = m[4].trim().replace(/^["']|["']$/g, "");
  }
  return out.filter((e) => e.rule && e.fingerprint && e.reason && e.accepted_by) as unknown as AcceptedEntry[];
}
/** confirmed.yaml: the same list form as accepted.yaml. Each entry needs rule, fingerprint and confirmed_by; date and
 *  note are optional. Pure. */
export function parseConfirmed(text: string): { rule: string; fingerprint: string; confirmed_by: string; date?: string; note?: string }[] {
  const out: Record<string, string>[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const hash = raw.search(/(^|\s)#/);
    const m = (hash < 0 ? raw : raw.slice(0, hash)).match(/^([ \t]*)(-[ \t]+)?([a-z_]+)[ \t]*:(.*)$/);
    if (!m) continue;
    if (m[2]) out.push({});
    if (out.length) out[out.length - 1][m[3]] = m[4].trim().replace(/^["']|["']$/g, "");
  }
  return out.filter((e) => e.rule && e.fingerprint && e.confirmed_by) as unknown as { rule: string; fingerprint: string; confirmed_by: string; date?: string; note?: string }[];
}

async function readText(path: string) { try { return await readFile(path, "utf8"); } catch { return null; } }

/** Adds acceptances, new/unchanged marks and the list of fixed findings, from the repo's .lintsure/ files. */
export async function applyReview(r: Report, root: string, today: string): Promise<Report> {
  const acceptedText = await readText(join(root, ACCEPTED_FILE));
  const accepted = acceptedText ? parseAccepted(acceptedText) : [];
  for (const f of r.findings) {
    const a = accepted.find((e) => e.rule === f.ruleId && e.fingerprint === f.fingerprint);
    if (a) f.accepted = { reason: a.reason, by: a.accepted_by, date: a.date, reviewBy: a.review_by, expired: !!a.review_by && a.review_by < today } satisfies Acceptance;
  }
  const confirmedText = await readText(join(root, CONFIRMED_FILE));
  for (const c of confirmedText ? parseConfirmed(confirmedText) : []) {
    const f = r.findings.find((x) => x.ruleId === c.rule && x.fingerprint === c.fingerprint);
    if (f) f.confirmed = { by: c.confirmed_by, date: c.date ?? "", ...(c.note ? { note: c.note } : {}) };
  }
  const baseText = await readText(join(root, BASELINE_FILE));
  if (baseText) {
    let base: Baseline | null = null;
    try { base = JSON.parse(baseText); } catch { /* unreadable baseline: treat as none */ }
    if (base?.findings) {
      const known = new Set(base.findings.map((b) => b.fingerprint));
      const now = new Set(r.findings.map((f) => f.fingerprint));
      for (const f of r.findings) f.change = known.has(f.fingerprint) ? "unchanged" : "new";
      r.baseline = {
        created: base.created,
        newCount: r.findings.filter((f) => f.change === "new" && !(f.accepted && !f.accepted.expired)).length,
        unchangedCount: r.findings.filter((f) => f.change === "unchanged").length,
        fixed: base.findings.filter((b) => !now.has(b.fingerprint)),
      };
    }
  }
  return r;
}

/** Findings still needing a decision: not accepted, or accepted but past the review date. */
export const isOpen = (f: Finding) => !f.accepted || f.accepted.expired;
