// Agent knowledge: Classifier uses applies(), Officer uses obligations that code can't prove.
import type { FrameworkId, OutsideItem } from "../types.js";
import { euAiAct } from "./eu-ai-act.js";
import { gdpr } from "./gdpr.js";
import { owaspTop10 } from "./owasp-top10.js";
import { cra } from "./cra.js";
import { cweTop25, owaspAgentic, owaspApi, owaspAst, owaspLlm } from "./more.js";
import type { FrameworkKnowledge, Profile } from "./types.js";
import { LIKE, NOT } from "../rules/extra.js";

export * from "./types.js";
export const knowledge: FrameworkKnowledge[] = [euAiAct, gdpr, owaspTop10, cra, owaspLlm, cweTop25, owaspAst, owaspApi, owaspAgentic];
// A rule added beside an older one is explained by the same obligations.
for (const k of knowledge) for (const o of k.obligations) for (const [id, like] of Object.entries(LIKE)) if (o.rules?.includes(like) && !o.rules.includes(id) && !NOT[id]?.includes(k.id)) o.rules.push(id);
export const getKnowledge = (id: FrameworkId) => knowledge.find((k) => k.id === id);

/** Classifier: suggest frameworks with a reason. The user confirms; nothing is auto-applied. */
export function classify(p: Profile): { framework: FrameworkId; name: string; reason: string }[] {
  return knowledge.flatMap((k) => { const reason = k.applies(p); return reason ? [{ framework: k.id, name: k.name, reason }] : []; });
}

/** Officer: everything code can't prove, with the evidence an auditor will ask for. */
export function outsideFor(frameworks: FrameworkId[]): OutsideItem[] {
  return knowledge.filter((k) => frameworks.includes(k.id)).flatMap((k) =>
    k.obligations.filter((o) => o.inCode === "no").map((o) => ({ framework: k.id, control: o.ref, title: o.title, evidence: o.evidence ?? o.plain })));
}
