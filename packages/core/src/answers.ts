// The text answers behind the MCP tools and the CLI commands of the same name (explain, classify, plan), so an agent
// with only a terminal reads exactly what an agent with the MCP server reads.
import { APPROVAL_RULES } from "./guidance.js";
import { classify, getKnowledge } from "./knowledge/index.js";
import type { Profile } from "./knowledge/types.js";
import { checksFor } from "./plan.js";
import { rules } from "./rules/index.js";
import type { FrameworkId } from "./types.js";
import { crossStandardLinks, verifyText } from "./verify.js";

/** One rule in plain words, with what to check before calling a finding real. An unknown id gets a line saying so. */
export function explainRule(ruleId: string): string {
  // Built from the project's own config at scan time, so it is not in the rule list.
  if (ruleId === "project.banned-call") return `Call this project has banned\nThe name and the reason come from the banned list in this project's lintsure.config.yaml. It maps to no standard. The finding's fix line carries the reason the project gave.\n\n${APPROVAL_RULES}`;
  const r = rules.find((x) => x.id === ruleId);
  return r ? `${r.title}\nControls: ${r.controls.map((c) => `${c.framework} ${c.id}`).join(", ")}\nSuggested fix: ${r.fix}\nNote: ${r.note}${(r.seenIn ?? []).map((s) => `\nSeen in a real incident: ${s.title} (${s.url})`).join("")}${crossStandardLinks(r).length ? `\nThe same weakness in other standards: ${crossStandardLinks(r).join(" ")}` : ""}\n\n${verifyText(r.id)}\n\n${APPROVAL_RULES}` : `No rule named ${ruleId}. Rule ids look like "pii.logged"; see lintsure.com/rules.`;
}

// One list of questions: it describes the inputs and is what the agent asks when it has no answers yet.
export const QUESTIONS = {
  euUsers: "Do you have users or customers in the EU?",
  personalData: "Do you store or process data about people (names, emails, addresses, IP addresses)?",
  specialCategoryData: "Any sensitive data, such as health, biometrics, ethnicity, religion, politics, sexual orientation or union membership?",
  usesAI: "Does any feature use an AI model, including third-party ones like OpenAI or Gemini?",
  generativeAI: "Does the AI create text, images, audio or video that people see?",
  interactsWithPeople: "Do people talk or chat with the AI directly, for example a chatbot or voice assistant?",
  decisionArea: "Does the AI help decide something important about people? If so, which area (for example \"employment\" for screening job applicants, \"credit\" for loan scoring), otherwise \"none\".",
  b2bCustomers: "Do you sell to businesses, whose security teams may ask for SOC 2 or ISO 27001?",
  wantsCertification: "Do customers or partners ask for a security certificate or report, such as ISO 27001 or a SOC 2 report?",
  digitalProductEU: "Do you sell or supply software, an app or a connected device in the EU as a business?",
  mobileApp: "Do you have a mobile app (iOS, Android, React Native, Expo or Flutter)?",
  healthDataUS: "Do you handle health information for US patients, as a healthcare provider or for one (business associate)?",
  governmentCustomers: "Do you sell software to US government agencies or their suppliers?",
  euConsumers: "Do you sell to consumers in the EU, for example an online shop, banking, travel booking, e-books or a messaging service?",
  cardPayments: "Do you take card payments?",
  usMarket: "Do you sell in the United States?",
} as const;

/** Which frameworks may apply, from yes/no answers. With no answers it returns the questions to ask. */
export function classifyAnswer(profile: Profile): string {
  // No answers yet: hand back the questions, so the agent asks the user instead of guessing.
  if (!Object.values(profile).some((v) => v !== undefined)) return ([
    "Ask the user these questions, then call classify again with their answers (leave out anything they don't know):",
    ...Object.entries(QUESTIONS).map(([k, q]) => `- ${k}: ${q}`),
  ].join("\n"));
  const s = classify(profile);
  return (s.length
    ? `These frameworks may apply, based on the answers given:\n${s.map((x) => `- ${x.name}: ${x.reason}`).join("\n")}\n\nThis is a suggestion, not a legal determination. Ask the user to confirm the list before running scan.`
    : "None of the available frameworks clearly apply from these answers. That is not a conclusion that no rules apply; ask the user, or a compliance professional, to confirm.");
}

/** The checks a feature is likely to meet, from its description in plain words. */
export function planAnswer(feature: string): string {
  const found = checksFor(feature);
  if (!found.length) return ("No Lintsure check matches this description. Run the scan tool after writing the code.");
  return ([`Checks this feature is likely to meet (${found.length}), best match first. Build it so these don't fire:`, "",
    ...found.map((r) => `- ${r.id}: ${r.title}. Avoid it: ${r.fix}`), "", "Run the scan tool when the code is written. These are hints from the description, not findings."].join("\n"));
}

/** One framework in plain words, or null when the id is not known. */
export function explainFramework(framework: string): string | null {
  const k = getKnowledge(framework as FrameworkId);
  if (!k) return null;
  const today = new Date().toISOString().slice(0, 10);
  return ([
    `# ${k.name}`, k.summary, "", `Applies to: ${k.whoItAppliesTo}`,
    ...(k.timeline ? ["", "Key dates:", ...k.timeline.map((m) => `- ${m.date} (${m.date <= today ? "already applies" : "upcoming"}): ${m.what}`)] : []),
    "", "What it asks:", ...k.obligations.map((o) => `- ${o.ref} ${o.title} [${o.inCode === "yes" ? "checked in code" : o.inCode === "partly" ? "partly in code" : "outside code"}]: ${o.plain}`),
    "", "Watch out:", ...k.watchOut.map((w) => `- ${w}`),
    "", `Summary in our own words, checked on ${k.checkedOn}. Read the official text for anything you rely on.`,
  ].join("\n"));
}
