#!/usr/bin/env node
// Lintsure MCP server over stdio. Works with any MCP client (Claude Code, Grok Build, Codex, Devin Desktop).
// Read-only: it never writes files. The Fixer's suggestions come back as text for your agent to apply.
// Every response carries the disclaimer, and the server tells the calling agent how to talk about results.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { resolve } from "node:path";
import { z } from "zod";
import { AGENT_GUIDANCE, APPROVAL_RULES, TRIAGE_GUIDE, ALL_FRAMEWORKS, DISCLAIMER, classify, isHygiene, nextSteps, readConfig, rules, scan, toMarkdown, type FrameworkId, QUESTIONS, classifyAnswer, explainFramework, explainRule, planAnswer } from "@lintsure/core";

const server = new McpServer({ name: "lintsure", version: "0.3.20" }, { instructions: AGENT_GUIDANCE });
// Every tool only reads. Clients can show this; none of them may treat a Lintsure tool as making changes.
const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
// Checked in the handler, not a startup enum, so frameworks from a repo's rule packs are accepted too.
const fw = z.array(z.string()).optional()
  .describe("Frameworks to check, for example [\"gdpr\", \"owasp-top10\"]. Leave out to use lintsure.config.yaml in the repo, or all six if there is none.");
// Every answer ends with the same disclaimer, so no tool output can be read as a verdict.
const reply = (...texts: string[]) => ({ content: [...texts, `---\n${DISCLAIMER}`].map((text) => ({ type: "text" as const, text })) });

server.tool("scan",
  "Scan a repository's source code for compliance and security gaps against the chosen frameworks. Use when the user asks things like 'is this ready to ship?', 'are we GDPR ready?' or 'check this repo for security issues'. By default returns a short list: Gaps first, each with file, line, rule, risk level and a one-line fix, plus counts and what was not covered. To check a fix, call it again with files and rules set to the file and rule you changed. Set format to \"full\" for the whole Markdown report and JSON. Read-only: it never changes files. Call classify first if you don't know which frameworks apply. Results are for a person to review, never a pass, certification or decision.",
  {
    path: z.string().default(".").describe("Folder to scan, absolute or relative to where the server runs. Example: \".\" for the current project, or \"apps/web\"."),
    frameworks: fw,
    files: z.array(z.string()).optional().describe("Only list findings in these files or folders, relative to path. Example: [\"src/api/users.ts\"]. Use after a fix to re-check just that file."),
    rules: z.array(z.string()).optional().describe("Only list findings from these rule ids, for example [\"pii.logged\"]. Use with files to confirm one fix."),
    status: z.enum(["gap", "partial", "all"]).default("all").describe("\"gap\" for findings the code itself shows, \"partial\" for ones that need a person to confirm context, or \"all\"."),
    limit: z.number().int().min(1).max(500).default(25).describe("Most findings to list. The counts always cover everything."),
    all: z.boolean().default(false).describe("Also include medium-confidence findings, which are held back by default because they are often not real."),
    format: z.enum(["summary", "full"]).default("summary").describe("\"summary\" keeps the reply small; \"full\" returns the Markdown report and the JSON."),
  }, RO,
  async ({ path, frameworks, files, rules: only, status, limit, all, format }) => {
    const root = resolve(path);
    const config = await readConfig(root), cfg = config.frameworks;
    // Same as the CLI: a typo in the config must not quietly widen or narrow the scan.
    if (config.problems.length) return { isError: true, content: [{ type: "text" as const, text: `Fix lintsure.config.yaml first, so the scan checks what was meant:\n${config.problems.map((p) => `- ${p}`).join("\n")}` }] };
    const unknown = (frameworks ?? []).filter((f) => !ALL_FRAMEWORKS.includes(f as FrameworkId));
    if (unknown.length) return { isError: true, content: [{ type: "text" as const, text: `Unknown framework: ${unknown.join(", ")}. Known: ${ALL_FRAMEWORKS.join(", ")}.` }] };
    const why = frameworks ? "Chosen by the user through their coding agent." : cfg ? "Listed in lintsure.config.yaml." : undefined;
    const report = await scan(root, (frameworks as FrameworkId[] | undefined) ?? cfg ?? ALL_FRAMEWORKS, { why, source: "mcp", all });
    const steps = nextSteps(report).map((s, i) => `${i + 1}. ${s}`).join("\n");
    if (format === "full") return reply(toMarkdown(report), JSON.stringify(report),
      `${APPROVAL_RULES}\n\nEach finding above already has its proposal (where, what, why, benefit). Ask the user which one to work on first.\n\nNext steps for the user:\n${steps}`);
    const norm = (p: string) => p.replace(/\\/g, "/").replace(/^\.?\//, "").replace(/\/+$/, "");
    const scope = files?.map(norm);
    const picked = report.findings.filter((f) => (!scope || scope.some((p) => f.file === p || f.file.startsWith(p + "/")))
      && (!only || only.includes(f.ruleId)) && (status === "all" || f.status === status) && !(f.accepted && !f.accepted.expired));
    const rank = (f: (typeof picked)[number]) => (isHygiene(f) ? 6 : 0) + (f.status === "gap" ? 0 : 3) + ({ high: 0, medium: 1, low: 2 } as const)[f.severity] + (f.reach?.status === "unreachable" ? 0.5 : 0);
    const shown = [...picked].sort((a, b) => rank(a) - rank(b)).slice(0, limit);
    const gaps = picked.filter((f) => f.status === "gap").length;
    const hygiene = picked.filter(isHygiene).length; // sorted last, so the limit drops these first
    return reply([
      `Lintsure ${report.rulesVersion}: ${picked.length} open finding${picked.length === 1 ? "" : "s"} (${gaps} gap, ${picked.length - gaps} partial${hygiene && hygiene < picked.length ? `; ${hygiene} are repo hygiene, listed last` : ""})${scope || only ? " in the files and rules asked for" : ""}, ${report.filesChecked} files read${report.filesSkipped ? `, ${report.filesSkipped} skipped (over 1 MB, binary or unreadable)` : ""}.`,
      ...(picked.length > shown.length ? [`Showing the first ${shown.length}; raise limit or narrow with files to see more.`] : []),
      "",
      ...shown.map((f) => `- ${f.id} ${f.status === "gap" ? "Gap" : "Partial"} · ${f.severity} · ${f.file}:${f.line} · ${f.ruleId}: ${f.title}. Fix: ${f.fix}`),
      ...(picked.length ? [] : [scope || only ? "No open findings for these files and rules. If you just fixed one, it is no longer reported." : "No open findings from the rules that ran."]),
      "", "Not covered:", ...(report.notCovered ?? []).map((s) => `- ${s}`),
      "", `${APPROVAL_RULES}\n\nAsk the user which finding to work on first. Call explain_rule for detail on a rule, or format "full" for the complete report.`,
    ].join("\n"));
  });

server.tool("explain_rule",
  "Explain one Lintsure rule in plain words: what it looks for, which framework controls it relates to (for example GDPR Art. 32 or OWASP A05), why it matters, how to fix it, and what to check before calling a finding real. Use after scan, when the user asks about a finding ('what does pii.logged mean?', 'why is this a problem?'). Returns text; read-only.",
  { ruleId: z.string().describe("The rule id shown on a scan finding. Examples: \"pii.logged\" (personal data in logs), \"secret.in-source\", \"supabase.rls-disabled\". The full list is at lintsure.com/rules.") }, RO,
  async ({ ruleId }) => reply(explainRule(ruleId)));

const yes = (k: keyof typeof QUESTIONS) => z.boolean().optional().describe(`${QUESTIONS[k]} True or false; leave out if unknown.`);
server.tool("classify",
  "Suggest which compliance frameworks may apply to a product, with a short reason for each, from a few yes/no answers about it. Use when the user asks 'which rules apply to us?' or before a first scan. Call it with no answers to get the questions to ask the user; then call it again with what you know and leave the rest out. Returns a list of frameworks to confirm with the user before running scan. Suggestions only: the user decides, ideally with a compliance professional. Read-only.",
  {
    euUsers: yes("euUsers"),
    personalData: yes("personalData"),
    specialCategoryData: yes("specialCategoryData"),
    usesAI: yes("usesAI"),
    generativeAI: yes("generativeAI"),
    interactsWithPeople: yes("interactsWithPeople"),
    decisionArea: z.enum(["none", "credit", "employment", "education", "essential-services", "insurance", "biometrics", "law-enforcement", "migration", "justice", "critical-infrastructure"]).optional()
      .describe(QUESTIONS.decisionArea),
    b2bCustomers: yes("b2bCustomers"),
    wantsCertification: yes("wantsCertification"),
    digitalProductEU: yes("digitalProductEU"),
    mobileApp: yes("mobileApp"),
    healthDataUS: yes("healthDataUS"),
    governmentCustomers: yes("governmentCustomers"),
    euConsumers: yes("euConsumers"),
    cardPayments: yes("cardPayments"),
    usMarket: yes("usMarket"),
  }, RO,
  async (profile) => reply(classifyAnswer(profile)));

server.tool("plan_checks",
  "Before writing a feature, list the Lintsure checks it is most likely to run into, with what each looks for and how to avoid it. Use when the user describes something to build ('add a file upload', 'a login page with Supabase', 'a chat with Claude'). Word matching, not a code review: it reads only the description. Returns text; read-only.",
  { feature: z.string().min(3).max(2000).describe("The feature in plain words, for example \"users upload a profile picture that we store in Supabase\".") }, RO,
  async ({ feature }) => reply(planAnswer(feature)));

server.tool("explain_framework",
  "Explain a compliance framework in plain words: what it is, who it applies to, key dates (marked as already applying or upcoming), what it asks for, which parts Lintsure can check in code and which need work outside code. Use when the user asks 'what is the EU AI Act?', 'does the Cyber Resilience Act apply to us?', 'when does it apply?' or 'what does SOC 2 need from our code?', often before a scan. Returns text; read-only.",
  { framework: z.string().describe("Which framework to explain: \"eu-ai-act\", \"gdpr\", \"owasp-top10\", \"cra\" (EU Cyber Resilience Act), \"owasp-llm\", \"owasp-ast\" (agent skills), \"owasp-api\", \"owasp-agentic\" (AI agents) or \"cwe-top25\". Rule packs installed with Lintsure add more.") }, RO,
  async ({ framework }) => {
    const text = explainFramework(framework);
    return text ? reply(text) : { isError: true, content: [{ type: "text" as const, text: `Unknown framework: ${framework}. Known: ${ALL_FRAMEWORKS.join(", ")}.` }] };
  });

// The triage method as an MCP prompt, so every client gets it without installing anything
// (in Claude Code it shows as /mcp__lintsure__triage). Same text as skills/lintsure-triage/SKILL.md.
server.registerPrompt("triage", {
  title: "Triage Lintsure findings",
  description: "Sort each Lintsure finding into confirmed, not a problem, or needs a person, by reading the code around it. Read-only.",
  argsSchema: { path: z.string().optional().describe("Folder to scan and triage. Default: the current project."),
    files: z.string().optional().describe("Optional: comma-separated files or folders to focus on, for example \"src/api\".") },
}, ({ path, files }) => ({ messages: [{ role: "user" as const, content: { type: "text" as const, text:
  `${TRIAGE_GUIDE}\n\nStart now: run the Lintsure scan tool on ${path ? `"${path}"` : "this project"}${files ? ` with files ${JSON.stringify(files.split(",").map((s) => s.trim()).filter(Boolean))}` : ""}, then triage the findings as described above.` } }] }));

await server.connect(new StdioServerTransport());
