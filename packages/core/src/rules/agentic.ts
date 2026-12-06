// OWASP Top 10 for Agentic Applications (2026): no checks of its own. Existing checks on agent config files, skills,
// MCP servers and LLM calls are mapped to its entries, the same way the API list is.
import type { Control } from "../types.js";

const TITLES: Record<string, string> = { "01": "Agent Goal Hijack", "02": "Tool Misuse and Exploitation", "03": "Identity and Privilege Abuse", "04": "Agentic Supply Chain Vulnerabilities", "05": "Unexpected Code Execution (RCE)", "06": "Memory & Context Poisoning", "07": "Insecure Inter-Agent Communication", "08": "Cascading Failures", "09": "Human-Agent Trust Exploitation", "10": "Rogue Agents" };
const ASI = (n: string): Control => ({ framework: "owasp-agentic", id: `ASI${n}`, title: TITLES[n] });

export const agenticForExisting: Record<string, Control[]> = {
  "mcp.tool-description-poisoned": [ASI("01")],
  "llm.retrieved-text-in-system-prompt": [ASI("01"), ASI("06")],
  "llm.user-input-in-system-prompt": [ASI("01")],
  "llm.client-controls-system": [ASI("01")],
  "agent.instructions-unsafe": [ASI("01")],
  "skill.fetches-remote-instructions": [ASI("01"), ASI("04")],
  "mcp.tool-runs-shell": [ASI("02"), ASI("05")],
  "skill.unrestricted-shell": [ASI("02"), ASI("05")],
  "agent.permissions-allow-all": [ASI("02"), ASI("03")],
  "mcp.tool-uses-secret": [ASI("03")],
  "mcp.config-token-over-http": [ASI("03"), ASI("07")],
  "mcp.config-unsafe-server": [ASI("04")],
  "mcp.config-legacy-sse": [ASI("04")],
  "agent.config-runs-remote-code": [ASI("04"), ASI("05")],
  "skill.changed-since-recorded": [ASI("04")],
  "skill.writes-agent-memory": [ASI("06")],
  "mcp.server-binds-all-interfaces": [ASI("07")],
  "llm.unbounded-agent-loop": [ASI("08")],
  "agent.approval-author-alone": [ASI("09")],
  "agent.approval-rule-files-open": [ASI("09")],
  "ai.hides-being-ai": [ASI("09")],
};
