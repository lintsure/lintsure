// Checks added after reading how mature linters cover Python and how teams keep ignore marks honest. Each new rule
// names an older rule it sits beside (LIKE): it takes that rule's framework mappings and its place in the knowledge
// lists, so a mapping is written once.
import type { Rule } from "../types.js";

const DRAFT = { mappedBy: "beta", reviewedAt: "pending" };
const rule = (r: Omit<Rule, "mappedBy" | "reviewedAt" | "controls">): Rule => ({ ...r, controls: [], ...DRAFT });
const CODE = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"];

/** New rule id -> the rule whose mappings it shares. */
export const LIKE: Record<string, string> = {
  "http.no-timeout": "llm.no-output-limit",
  "ssh.host-key-unchecked": "transport.tls-verify-off",
  "tls.old-version": "crypto.weak-cipher",
  "fs.temp-file-predictable": "fs.world-writable",
  "server.binds-all-interfaces": "cloud.network-open",
  "transport.cleartext-protocol": "transport.plain-http",
  "authz.assert-as-check": "authz.no-owner-check",
  "ignore.unused": "ci.scan-cannot-fail",
  "agent.destructive-command-preapproved": "agent.permissions-allow-all",
  "ci.agent-can-merge": "agent.approval-author-alone",
  "rust.memory-unchecked": "rust.unsafe-unexplained",
  "rust.unsafe-fn-undocumented": "rust.unsafe-unexplained",
  "rust.unfinished-code": "error.empty-catch",
  "rust.panic-in-handler": "error.empty-catch",
  "rust.lock-held-across-await": "error.empty-catch",
  "web.token-in-browser-storage": "session.cookie-insecure",
  "webhook.no-replay-check": "jwt.no-expiry",
};

/** Frameworks of the older rule that do not fit the new one, so they are not carried over. */
export const NOT: Record<string, string[]> = {
  "http.no-timeout": ["owasp-llm"], "ssh.host-key-unchecked": ["owasp-api"], "transport.cleartext-protocol": ["owasp-api"],
  "authz.assert-as-check": ["owasp-api"], "ignore.unused": ["owasp-top10"],
};

/** The call that opens on line i, joined until its brackets close (at most 15 lines). One pass over the text. Pure. */
function callText(lines: string[], i: number, from: number): string {
  let depth = 0, out = "";
  for (let j = i; j < lines.length && j - i < 15; j++) {
    const l = j === i ? lines[j].slice(from) : lines[j];
    out += " " + l;
    for (const c of l) { if (c === "(") depth++; else if (c === ")" && --depth <= 0) return out; }
  }
  return out;
}
/** An HTTP call that waits for ever when the other side stops answering: requests and urlopen have no default
 *  timeout. A call that passes its options on (**kwargs) may carry one, so it is not reported. Pure. */
export function noTimeout(lines: string[]): number[] {
  return lines.flatMap((l, i) => {
    const m = /\brequests\.(get|post|put|patch|delete|head|options|request)\(|\burlopen\(/.exec(l);
    if (!m || /^\s*(def|class)\s/.test(l)) return [];
    const call = callText(lines, i, m.index);
    return /\btimeout\s*=|\*\*\s*\w+/.test(call) ? [] : [i + 1];
  });
}

const LIST_KEY = /"(allow|deny|ask|allowedTools|disallowedTools|autoApprove)"\s*:/;
const DESTRUCTIVE = /\b(terraform\s+(destroy|apply)|tofu\s+(destroy|apply)|pulumi\s+(destroy|up)|kubectl\s+delete|helm\s+uninstall|git\s+push\s+(--force|-f)\b|git\s+reset\s+--hard|rm\s+-rf?\s*(:?\*|\/|~|\$|\.\.|\)|")|gh\s+repo\s+delete|dropdb|aws\s+\S+\s+(delete|terminate)[\w-]*|gcloud\s+[\w\s-]*\bdelete|az\s+[\w\s-]*\bdelete)/;
/** Agent settings that approve a command up front which deletes or replaces things outside the working copy. Only
 *  the allow lists are read: the same command under deny or ask is the project saying no, or asking first. Pure. */
export function destructiveAllowed(lines: string[]): number[] {
  let key = "";
  return lines.flatMap((l, i) => {
    let rest = l, hit = false;
    for (;;) {
      const m = LIST_KEY.exec(rest);
      // The list ends at its closing bracket: a hook command further down the file is not an allow entry.
      const seg = rest.slice(0, m ? m.index : rest.length), end = seg.indexOf("]");
      if (/^(allow|allowedTools|autoApprove)$/.test(key) && DESTRUCTIVE.test(end < 0 ? seg : seg.slice(0, end))) hit = true;
      if (end >= 0) key = "";
      if (!m) break;
      key = m[1]; rest = rest.slice(m.index + m[0].length);
    }
    return hit ? [i + 1] : [];
  });
}

const AGENT_STEP = /\buses:\s*["']?(anthropics\/claude-code-(base-)?action|openai\/codex-action|google-github-actions\/run-gemini-cli)\b|\b(claude\s+(-p|--print)|codex\s+exec|gemini\s+(-p|--prompt)|aider\s+--(yes|message))\b/;
const MERGES = /\bgh\s+pr\s+merge\b|\bgh\s+pr\s+review\b[^#\n]*--approve\b|\/pulls\/[^\s"']+\/merge\b|\buses:\s*["']?[\w.-]+\/[\w.-]*(auto-?merge|auto-?approve)[\w.-]*@/i;
/** A workflow that runs a coding agent and also approves or merges pull requests: the agent's change can land with no
 *  person in between. Reported at the merge step, once per file. Comment lines are already blank here. Pure. */
export function agentCanMerge(lines: string[]): { line: number; status: "partial" }[] {
  if (!lines.some((l) => AGENT_STEP.test(l))) return [];
  const i = lines.findIndex((l) => MERGES.test(l));
  return i < 0 ? [] : [{ line: i + 1, status: "partial" }];
}

export const extraRules: Rule[] = [
  rule({ id: "ci.agent-can-merge", title: "Workflow runs a coding agent and also approves or merges", status: "partial", severity: "high",
    fix: "Let the agent open or update the pull request and stop there. Keep approval and merge with a person, or in a separate workflow that runs only after a person's review and uses its own token.",
    note: "The token that lets an agent push a branch also lets it merge, so 'the agent only opens pull requests' holds only if nothing in the workflow merges. Here the same workflow does both, so a change written from a poisoned issue or file can reach the main branch without anyone reading it (CWE-284, OWASP LLM03 Excessive Agency). Marked Partial: a branch rule that needs a person's approval stops the merge.",
    unseen: "Lintsure reads this file, not your branch rules. A rule on the branch that needs approval from a person other than the bot covers this.",
    extensions: [".yml", ".yaml"], pathMatch: /(^|\/)\.github\/workflows\//, fileTest: agentCanMerge }),
  rule({ id: "agent.destructive-command-preapproved", title: "Agent settings approve a destructive command up front", status: "gap", severity: "high",
    fix: "Take the command out of the allow list, or move it to ask, so a person sees it each time. Let the agent prepare the change (a plan, a pull request) and keep the step that deletes or applies with a person or with CI.",
    note: "A command on the allow list runs with no prompt for everyone who opens the repo with that agent. For a command that deletes infrastructure, rewrites history or removes files, one wrong instruction or a poisoned file is enough, and there is no step where a person could have stopped it (CWE-250, OWASP LLM03 Excessive Agency).",
    unseen: "whether the credentials on the machine can reach anything that matters",
    extensions: [".json"], pathMatch: /(^|\/)\.claude\/settings\.json$/, fileTest: destructiveAllowed }), // shortcut: one agent's settings format, add others when their allow lists are tested
  rule({ id: "http.no-timeout", title: "HTTP call with no timeout", status: "gap", severity: "low",
    fix: "Pass a timeout, for example requests.get(url, timeout=10). Pick a value the caller can wait for, and handle the timeout error.",
    note: "With no timeout the call waits for as long as the other side stays silent. One slow service can then hold every worker and take the app down with it (CWE-400).",
    extensions: [".py"], fileTest: noTimeout }),
  // Both came from apps three coding agents built from one brief: every app had them and no rule saw them (0.3.22 review).
  rule({ id: "web.token-in-browser-storage", title: "Sign-in token kept in browser storage", status: "partial", severity: "medium",
    fix: "Keep the session in a cookie the server sets with HttpOnly, Secure and SameSite, so page scripts cannot read it. If the token has to live in the page, keep it in memory and make it short-lived.",
    note: "Every script on the page can read localStorage and sessionStorage. One cross-site scripting bug, or one bad third-party script, then hands over the session (CWE-922). Marked Partial: a short-lived token on a page with a strict content policy is a smaller risk.",
    unseen: "how long the token lives, and whether the page limits which scripts may run",
    extensions: [...CODE, ".html", ".vue", ".svelte"],
    test: (l) => !/csrf|xsrf/i.test(l) && (/\b(local|session)Storage\.setItem\(\s*["'`][^"'`]*(token|jwt|bearer|(?<![a-z])auth(?![a-z]))[^"'`]*["'`]/i.test(l)
      || /\b(local|session)Storage(\.|\[["'])\w*(token|jwt)\w*(["']\])?\s*=(?!=)/i.test(l)) }),
  rule({ id: "webhook.no-replay-check", title: "Webhook signature checked with nothing to stop a replay", status: "partial", severity: "low",
    fix: "Sign and check a timestamp with the body and refuse anything older than a few minutes, and record each event id so the same event is acted on once. The provider's own verify helper does the first part.",
    note: "A signature proves who sent the request, not when. Anyone who captures one valid request can send it again later and repeat its effect, such as marking an account as paid (CWE-294). Marked Partial: the check may sit in a shared helper.",
    unseen: "a timestamp or event-id check made in another file",
    extensions: CODE,
    fileTest: (lines) => { const t = lines.join("\n");
      if (!/webhook/i.test(t) || !/createHmac|hmac\.new\(|compare_digest/.test(t)) return [];
      if (/timestamp|tolerance|max_?age|event\.?_?id|eventId|idempoten|processed|replay|constructEvent|construct_event|svix|standardwebhooks/i.test(t)) return [];
      const i = lines.findIndex((l) => /createHmac|hmac\.new\(/.test(l)); return i < 0 ? [] : [i + 1]; } }),
  rule({ id: "ssh.host-key-unchecked", title: "SSH host key check turned off", status: "gap", severity: "medium",
    fix: "Keep the host key check: load known_hosts (or pin the server's key) and use RejectPolicy. In a script, add the key with ssh-keyscan once, review it, and commit it.",
    note: "The host key is how SSH knows it reached the right server. With the check off, anyone between the two machines can pose as the server and read or change what is sent, including deploy credentials (CWE-295).",
    extensions: [...CODE, ".sh", ".yml", ".yaml"],
    test: (l) => /\b(AutoAddPolicy|WarningPolicy)\b|\bStrictHostKeyChecking[= ]+no\b|\bUserKnownHostsFile[= ]+\/dev\/null\b/.test(l) }),
  rule({ id: "tls.old-version", title: "Old TLS or SSL version allowed", status: "gap", severity: "medium",
    fix: "Set the lowest version to TLS 1.2 or newer (ssl.TLSVersion.TLSv1_2, minVersion: 'TLSv1.2'), or leave the default, which already is.",
    note: "SSL 3, TLS 1.0 and TLS 1.1 have known attacks and are switched off in current browsers and libraries. Naming one of them lets a connection be pushed down to it (CWE-326).",
    extensions: CODE,
    test: (l) => /\bPROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b|\bTLSVersion\.(SSLv3|TLSv1|TLSv1_1)\b|\bsecureProtocol\s*:\s*["'](SSLv[23]|TLSv1(_1)?)_method["']|\bminVersion\s*:\s*["']TLSv1(\.1)?["']/.test(l) }),
  rule({ id: "fs.temp-file-predictable", title: "Temporary file with a name others can guess", status: "gap", severity: "low",
    fix: "Use tempfile.mkstemp, NamedTemporaryFile or TemporaryDirectory, which create the file for you with a random name and private permissions.",
    note: "Another user on the machine can create the file first, or put a link there, and the program then writes to a place the attacker chose (CWE-377). Marked Partial for a fixed path under /tmp: on a single-user container it is harmless.",
    unseen: "whether other users or processes can write to the same folder",
    extensions: [".py"],
    test: (l) => (/\btempfile\.mktemp\(|\bos\.(tempnam|tmpnam)\(/.test(l) ? true : /\bopen\(\s*f?["']\/(var\/)?tmp\/[^"']*["']\s*,\s*["'][wax]/.test(l) ? "partial" : false) }),
  rule({ id: "server.binds-all-interfaces", title: "Server listens on every network interface", status: "partial", severity: "low",
    fix: "Listen on 127.0.0.1 unless other machines must reach the server, and take the address from configuration so production and a laptop can differ.",
    note: "On 0.0.0.0 the server answers on every network the machine is on, including shared Wi-Fi and a cloud host's public address (CWE-668). Marked Partial: inside a container this is the normal setting, and a firewall or load balancer may be the real edge.",
    unseen: "whether the machine is reachable from networks you don't trust",
    extensions: CODE,
    // An agent's tool server has its own rule (mcp.server-binds-all-interfaces), so it is left to that one.
    // A check that a port is free binds and lets go: a listen closed two lines on, or a bind in a file that never serves.
    fileTest: (lines) => (/registerTool|McpServer|FastMCP|modelcontextprotocol|@mcp\.tool/.test(lines.join("\n")) ? [] : lines.flatMap((l, i) =>
      /\.listen\(/.test(l) && /\.close\(/.test(lines.slice(i, i + 3).join(" ")) || /\.bind\(/.test(l) && !/\.listen\(|\.accept\(|recvfrom|serve_forever/.test(lines.join("\n")) ? [] :
      (/\.run\([^)]*\bhost\s*=\s*["']0\.0\.0\.0["']|\.listen\([^)]*["']0\.0\.0\.0["']|\.bind\(\s*\(\s*["'](0\.0\.0\.0)?["']\s*,/.test(l) ? [i + 1] : []))) }),
  rule({ id: "transport.cleartext-protocol", title: "Telnet or FTP connection", status: "gap", severity: "medium",
    fix: "Use SSH in place of Telnet, and SFTP or FTP over TLS (ftplib.FTP_TLS) in place of FTP.",
    note: "Telnet and plain FTP send the password and everything after it as readable text to anyone on the path (CWE-319). Marked Partial for FTP: an anonymous download from a public mirror carries no secret.",
    unseen: "whether a login or private data is sent over the connection",
    extensions: [".py"],
    test: (l) => (/\btelnetlib\.Telnet\(|^\s*from\s+telnetlib\s+import\b/.test(l) ? true : /\bftplib\.FTP\(|^\s*from\s+ftplib\s+import\s+FTP\b(?!_TLS)/.test(l) ? "partial" : false) }),
  rule({ id: "authz.assert-as-check", title: "Access check written as an assert", status: "gap", severity: "medium",
    fix: "Use an if that raises (or your framework's permission decorator): if not user.is_admin: raise PermissionDenied.",
    note: "Python drops every assert when it runs with -O, which some production setups use. The check is then gone and the code under it runs for everyone (CWE-617, CWE-862).",
    extensions: [".py"],
    // Under a login or permission decorator the assert only tells the type checker what the decorator already enforced.
    unlessNear: /@[\w.]*\(?(login_required|permission_required|requires_auth|authenticated|user_passes_test)\b|permission_classes/,
    test: (l) => !/^\s*assert\s+[\w.]+\s+is\s+not\s+None\s*(,|#|$)/.test(l) && /^\s*assert\s+[^#]*\b(is_admin|is_staff|is_superuser|is_authenticated|is_owner|has_perm\w*|has_role|current_user|request\.user|authori[sz]ed|permissions?)\b/.test(l.replace(/(["'])(?:\.|(?!\1).)*\1/g, '""')) }),
  // Raised inside scan(): it needs to know which marks hid a finding.
  rule({ id: "ignore.unused", title: "Ignore mark that hides nothing", status: "partial", severity: "low",
    fix: "Remove the lintsure-ignore comment. If the line still needs one later, the finding will show up and you can decide again.",
    note: "A mark left behind after the code changed looks like a reviewed exception but covers nothing today, and it will hide the next finding on that line without anyone looking. Marked Partial: the rule it once covered may be switched off in this project's config.",
    unseen: "whether a rule that is switched off here would have reported the line",
    extensions: [], test: () => false }),
];
