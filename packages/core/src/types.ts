// The finding schema. Every rule must fill every field: the site promises file, line,
// rules broken, a fix and an auditor note for each finding.

export type Status = "met" | "partial" | "gap" | "outside";
export type Severity = "high" | "medium" | "low";
/** Built-in frameworks. Rule packs can add more, so FrameworkId is open to other strings. */
export type BuiltinFrameworkId = "gdpr" | "eu-ai-act" | "owasp-top10" | "cra" | "owasp-llm" | "cwe-top25" | "owasp-ast" | "owasp-api" | "owasp-agentic";
export type FrameworkId = BuiltinFrameworkId | (string & {});

export interface Control { framework: FrameworkId; id: string; title: string }

export interface Rule {
  id: string;
  title: string;
  /** Statuses a rule can produce. Only the Checker may produce "met". */
  status: Exclude<Status, "met" | "outside">;
  severity: Severity;
  controls: Control[];
  fix: string;
  note: string;
  /** Files this rule reads, by extension. */
  extensions: string[];
  /** Optional: what a Partial finding from this rule can't show, in plain words ("where the value comes from").
   *  Partial findings without it get a general line. */
  unseen?: string;
  /** Optional: public incidents where this kind of problem was exploited, with a primary source.
   *  `node scripts/check-sources.mjs` checks every link still answers. */
  seenIn?: { title: string; url: string; expect: string[]; check?: string }[];
  // expect: words the source must contain (checked by scripts/check-sources.mjs, which fails on a miss); check: a
  // machine-readable copy to read instead of url, for pages built by JavaScript.
  /** Optional: the fixed version of a flagged line, when the fix is unambiguous; null when this line can't be fixed
   *  mechanically. Shown as a proposed change; Lintsure never writes it. Pure. */
  patch?(line: string): string | null;
  /** Optional: lines to insert before the flagged line (for file rules that point at line 1, like .gitignore). */
  insert?: string;
  /** Optional: only files whose name matches, e.g. /^package\.json$/ so lockfiles are skipped. */
  fileName?: RegExp;
  /** Optional: only files whose path (relative to the scanned folder) matches, e.g. /(^|\/)supabase\//. */
  pathMatch?: RegExp;
  /** Optional: skip files whose relative path matches, e.g. example folders or library adapters. */
  unlessPath?: RegExp;
  /** Optional: a line hit is dropped when this appears within 8 lines above or 3 below
   *  (e.g. an exp claim set in the payload just before jwt.encode). */
  unlessNear?: RegExp;
  /** Lines the line test leaves alone, worked out once per file: true at an index means skip that line. */
  skipLines?: (lines: string[]) => boolean[];
  /** Optional: a hit is dropped when the nearest enclosing JSON key above it matches
   *  (e.g. "peerDependencies", where "*" is the normal range). */
  unlessInKey?: RegExp;
  /** Line rule: true when the line breaks the rule. Must be pure: same line, same answer. */
  test?(line: string): boolean | "partial";
  /** Optional: a different check for one kind of file, keyed by file name ("Cargo.toml") or extension (".rs"). There it
   *  replaces test and fileTest (and fileName, when given), so a language that reads differently keeps the same rule id. */
  variants?: Record<string, Pick<Rule, "test" | "fileTest" | "fileName">>;
  /** File rule, for checks that need context (e.g. "an AI call with no logging in this file").
   *  Returns 1-based line numbers to flag. Must be pure. */
  fileTest?(lines: string[], shared?: string, files?: Record<string, string>): Array<number | { line: number; status: Status }>;
  /** Optional: fileTest also gets the text of every file this rule reads, joined (for example all Supabase
   *  migrations, so row level security switched on in a later file counts). */
  sharedContext?: boolean;
  /** Optional: fileTest also gets these other files by path ("/"-separated, relative to the scanned folder),
   *  for checks that need two files read together, such as a config entry and the code it points to. */
  sharedFiles?: RegExp;
  /** Repository check: returns the path of a file the repo should have but doesn't (e.g. "SECURITY.md"),
   *  or null. Gets every file path relative to the scanned folder, "/"-separated. Must be pure. */
  repoTest?(files: string[]): string | null;
  /** How often this rule's findings were real in samples reviewed one by one against the code. Medium-confidence findings are only shown
   *  with --all (show: all), and the report says how many were held back. Default: high. */
  confidence?: "high" | "medium";
  mappedBy: string;
  reviewedAt: string;
}

/** A change Lintsure suggests. It is only ever a proposal: a person must approve it first. */
export interface Proposal {
  /** Exactly where: "file:line". */
  where: string;
  /** What would change. */
  what: string;
  /** Why: the problem and the controls it relates to. */
  why: string;
  /** What the person gains if they approve it. */
  benefit: string;
  /** Always true. Nothing changes without an explicit yes. */
  needsApproval: true;
}

export interface Finding {
  /** Finding number within this run, for example F-003. */
  id: string;
  ruleId: string;
  file: string;
  line: number;
  status: Status;
  severity: Severity;
  title: string;
  controls: Control[];
  fix: string;
  note: string;
  /** The suggested change, laid out for a person to approve or decline. */
  proposal: Proposal;
  /** Stable id: rule, file and the flagged line's content (not its number). Contains no code. */
  fingerprint: string;
  /** Partial findings only: what Lintsure couldn't see, so a person knows what to check. */
  unseen?: string;
  /** A change Lintsure can state exactly: replace line `line` (whose text was `old`) with `text`, or insert `text`
   *  before it when `old` is null. It still needs a person's approval. */
  patch?: Patch;
  /** JS/TS files: whether an entry point (route, API handler, middleware, server action, function) reaches this file
   *  through the project's imports, with the chain. "unknown" when an import Lintsure couldn't resolve might lead here. */
  reach?: { status: "entry" | "reachable" | "unreachable" | "unknown"; via?: string[] };
  /** What kind of finding this is: a flaw someone could use, a protective step that is missing, or repo housekeeping. */
  category?: "vulnerability" | "hardening" | "hygiene";
  /** Where the request value on the flagged line was read, when Lintsure followed it there. A line number, never code. */
  evidence?: { valueFromLine: number };
  /** Set when .lintsure/baseline.json exists: whether the finding is new since then. */
  change?: "new" | "unchanged";
  /** Set when a person accepted this finding in .lintsure/accepted.yaml. */
  accepted?: Acceptance;
  /** Set when a reviewer read the code and recorded this finding as real in .lintsure/confirmed.yaml. */
  confirmed?: { by: string; date: string; note?: string };
}

/** A person's decision to accept a finding, with their reason. Expired acceptances count as open again. */
export interface Acceptance { reason: string; by: string; date: string; reviewBy?: string; expired: boolean }

/** What changed since the baseline: findings that were in the baseline and are now gone. */
export interface BaselineDiff { created: string; newCount: number; unchangedCount: number; fixed: { ruleId: string; file: string; fingerprint: string }[] }

export interface OutsideItem { framework: FrameworkId; control: string; title: string; evidence: string }

export interface Report {
  /** Bump when output format or rule behavior changes. */
  rulesVersion: string;
  frameworks: FrameworkId[];
  /** The policy this run used: rules version, frameworks, active rules with their risk levels, rules switched off,
   *  ignore paths, the show setting and the repo's .lintsure/rules.yml, hashed. Same code = same policy. Set by scan(). */
  policy?: { fingerprint: string; sha256: string; rulesActive: number; /** Whether .lintsure/rules.yml was part of it. */ repoRules: boolean; /** Whether account (workspace) rules were passed in. */ workspaceRules: boolean };
  findings: Finding[];
  /** Rule ids that ran and found nothing: those controls are Met for the code checked. */
  met: { ruleId: string; title: string; controls: Control[] }[];
  outside: OutsideItem[];
  /** Always present: what the report is and isn't. */
  disclaimer: string;
  /** Files the rules actually read (after skipping folders, large and binary files). */
  filesChecked: number;
  /** Files a rule wanted but couldn't read: over 1 MB, binary or unreadable. */
  filesSkipped?: number;
  /** Present when the repo has a .lintsure/baseline.json. */
  baseline?: BaselineDiff;
  /** Medium-confidence findings not shown because --all (show: all) was off. */
  held?: number;
  /** Rules switched off in lintsure.config.yaml. They did not run. */
  rulesOff?: string[];
  /** Set for --diff scans: the base the changes were compared with. Only findings on changed lines are listed. */
  diffBase?: string;
  /** Set when most of the code is in a language that gets secret and settings checks only: its name. */
  thinCoverage?: string;
  /** What this run did not look at, in plain words, so nobody reads silence as a pass. */
  notCovered?: string[];
  /** The dated record of this run: scope, what applies and why, check points, results by control, counts. */
  record?: import("./record.js").CheckRecord;
}

export interface Patch { line: number; old: string | null; text: string }
