<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Lintsure logo">
</p>

<h1 align="center">Lintsure</h1>

<p align="center"><strong>Keep your AI coding agents on track and in context.</strong><br>
Lintsure is an open-source guardrail and static analysis tool for AI coding agents. It holds Claude Code, Grok Build, Codex and Gemini CLI to your project's rules and checks the code they write. It finds secrets in source, databases left open and unsafe agent settings, and links each finding to the matching OWASP, CWE, GDPR and EU AI Act controls. It runs on your machine and never sends your code anywhere.</p>

<p align="center">
  <a href="https://lintsure.com/docs/quickstart">Quickstart</a> ·
  <a href="https://lintsure.com/docs">Docs</a> ·
  <a href="https://lintsure.com/rules">All 137 rules</a> ·
  <a href="https://lintsure.com/research/689-projects">How accurate it is</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <a href="https://github.com/lintsure/lintsure/actions/workflows/ci.yml"><img src="https://github.com/lintsure/lintsure/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-141413" alt="License: Apache-2.0"></a>
  <a href="https://lintsure.com/docs"><img src="https://img.shields.io/badge/docs-lintsure.com%2Fdocs-0B6E4F" alt="Docs"></a>
  <a href="https://www.npmjs.com/package/lintsure"><img src="https://img.shields.io/npm/v/lintsure?label=npm&color=141413" alt="npm version"></a>
  <a href="https://github.com/lintsure/lintsure/releases"><img src="https://img.shields.io/github/v/release/lintsure/lintsure?color=141413" alt="Latest release"></a>
  <a href="https://www.npmjs.com/package/@lintsure/mcp"><img src="https://img.shields.io/badge/MCP-@lintsure%2Fmcp-0B6E4F" alt="MCP server"></a>
  <img src="https://img.shields.io/node/v/lintsure?color=141413" alt="Node version">
  <img src="https://img.shields.io/badge/rules-Beta-B45309" alt="Rules: Beta">
</p>

## Get started

Connect Lintsure to the coding agents this project uses. It asks a few questions (which agents, this project or every project), shows the change first and backs up any file it edits. After that, your coding agents check their own work before they say they're done:

```bash
npx lintsure setup
```

Run it in your project's folder, the one with your code in it. Somewhere else? Name the folder: `npx lintsure setup path/to/your/project`. To connect Lintsure for every project on this machine, use `npx lintsure setup --everywhere`.

Asking your agent to install it? Open your project in the agent first. If the agent starts in an empty or temporary folder, Lintsure has nothing to connect to, and it will say so.

Want a report right away instead? `npx lintsure scan` checks the project in the current folder and prints what it finds. Nothing to install, and nothing leaves your machine:

```bash
npx lintsure scan
```

```text
! 3 open findings · 2 gap · 1 partial · 61 rules met · 30 outside code
  Read 214 files
partial  src/billing.ts:4  Data sent over plain HTTP
gap      src/config.ts:2   Secret or private key committed to source
gap      src/users.ts:5    Personal data written to logs
```

The plugin adds guards that work while the agent edits: Drift Guard (your project's rules, made-up imports), Danger Guard (risky shell commands), Loop Guard and Threat Guard. One command sets it up for Claude Code, Codex and Gemini CLI, and prints the one step Grok Build needs, since Grok Build runs the Claude Code plugin as it is. It shows what it will write first:

```bash
npx lintsure plugin
```

In Claude Code you can also add it from inside the agent:

```text
/plugin marketplace add lintsure/plugin
/plugin install lintsure@lintsure
```

### With Docker

Scan a project with Node's official image, using the published package:

```bash
docker run --rm -v "$PWD:/work" -w /work node:22-slim npx -y lintsure scan
```

The report (`lintsure-report.md`) is written into the mounted folder. Add `--fail-on gap` to fail a CI job on clear problems.

Where `npx` is not allowed, use the Lintsure image. It holds the CLI and the MCP server and reads the code mounted at `/workspace`. The first line runs a scan, the second starts the MCP server over stdio for an agent:

```bash
docker run --rm -v "$PWD:/workspace" --entrypoint lintsure ghcr.io/lintsure/lintsure scan
docker run -i --rm -v "$PWD:/workspace:ro" ghcr.io/lintsure/lintsure
```

Pin a release with a tag such as `ghcr.io/lintsure/lintsure:0.3.26`. To build the image yourself: `docker build -t lintsure https://github.com/lintsure/lintsure.git`.

> **Important: Lintsure is a readiness tool, not an audit, a certification or legal advice.**
> Its rules reflect our reading of the publicly available text of each framework, and they check **code only**. Work outside code, such as policies, training, contracts and evidence, still has to be done. Have a qualified person review the results before any audit, certification or decision. See [DISCLAIMER.md](DISCLAIMER.md).

## What it does

Lintsure sits between your AI coding agent and your codebase. It does three things:

1. **Checks the code your agent writes.** 137 rules look for problems that AI-written code often has: secrets committed to source, databases without row level security, personal data written to logs, AI output used without a human check, agent configs that run remote code, and more. JavaScript, TypeScript and Python get the full rule set. Rust gets a smaller one and is in beta. Every other file gets the secret and config checks.
2. **Links each finding to the standards you connect.** Nine frameworks are built in: OWASP Top 10, the OWASP Top 10 for Agentic Applications, the OWASP API Security Top 10, OWASP LLM Top 10, the OWASP Agentic Skills Top 10, CWE Top 25, GDPR, the EU AI Act and the EU Cyber Resilience Act. You pick which ones apply in `lintsure.config.yaml`.
3. **Keeps your agent on your rules.** The MCP server lets the agent ask which checks apply before it writes code (`plan_checks`) and scan its own work before it says it's done. The [Claude Code plugin](https://github.com/lintsure/plugin) adds Drift Guard, which holds the agent to the rules you write in `.lintsure/rules.yml`.

Every finding shows:

- the **file and line**
- a **status**: Gap, Partial, Met or Outside code
- **every control it touches**, across every framework you check
- a **suggested fix** and a plain **auditor note**

It also lists what code can't prove (access reviews, training records, contracts), and it can write a multi-page **assessment report** with a human review and sign-off page (`--report`).

**Common questions it answers:** Is there a security scanner for code written by Claude Code or Grok Build? How do I stop my AI agent from committing secrets? Is there an MCP server that checks code against OWASP or GDPR? How do I make my coding agent follow project rules?

## What it works with

| Coding agent | Checks (MCP server) | Guards (plugin) | Status |
|---|---|---|---|
| Claude Code | Yes | Yes | Tested |
| Grok Build | Yes | Yes, it runs the Claude Code plugin | Tested |
| Codex | Yes | Yes, through a hooks file | Tested |
| Gemini CLI | Yes | Yes, through a hooks file | Tested |
| VS Code (Copilot), Devin Desktop, Zed, Cline and other MCP clients | Yes | No | Beta |

Tested means we run that setup ourselves. Beta means the setup is written down and we have not finished testing it.

| Language | What is checked |
|---|---|
| JavaScript and TypeScript | The full set, including a few rules written for them alone |
| Python | The full set, including a few rules written for it alone |
| Rust (beta) | A smaller set: six rules of its own, such as unsafe code with no safety note, a panic in a handler and a lock held across an await, plus shared rules such as SQL built from strings, shell commands built from input, secrets, weak crypto and TLS checks switched off |
| Everything else | Secrets and config files, such as Dockerfiles, CI workflows, agent settings and `.env` files |

## How it connects

There are five ways to use Lintsure. They all run the same engine, on your machine or your own CI runner, and none of them sends your code anywhere. Start with the first and add the others when you want the agent to do the checking itself.

| Way | What you run | What you get |
|---|---|---|
| **CLI** | `npx lintsure scan` | A report in your terminal and in a file. It runs when you ask. |
| **MCP server** | `npx lintsure setup` | Your agent can call Lintsure itself: ask which checks apply before it writes code, scan its own work, and explain a finding. |
| **Skills** | `npx lintsure skills` | Short instructions that tell the agent when to use Lintsure and how to read what it finds. |
| **Plugin** | `npx lintsure plugin` | Guards that run on every edit and command, without anyone asking. The code lives in [lintsure/plugin](https://github.com/lintsure/plugin). |
| **GitHub Action** | `uses: lintsure/action@v1` | The same check on every pull request, with findings on the changed lines. The code lives in [lintsure/action](https://github.com/lintsure/action). |

The MCP server gives the agent a tool it can choose to use. The plugin is what makes checking happen every time.

### Set up once, then it stays on

You don't switch Lintsure on for each session. Every setup command writes files that stay in place:

| What you set up | When it runs after that | What makes it stop |
|---|---|---|
| **Plugin** (`lintsure plugin`) | By itself, on every edit and command, in every session | `lintsure plugin --undo`, or turning the plugin off in your agent |
| **MCP server** (`lintsure setup`) | Starts with every session. The agent decides when to call it | `lintsure setup --undo` |
| **Skills** (`lintsure skills`) | The agent loads them when a task fits. They are instructions, so the agent can skip them | `lintsure skills --undo` |
| **Commit check** (`lintsure hook`) | On every `git commit` in this copy of the repository. A fresh clone needs it again | `lintsure hook --undo` |
| **GitHub Action** | On every pull request | Removing the workflow file |
| **CLI** (`lintsure scan`) | Only when you run it | |

Three things to know:

- The MCP entry names the version you installed. After you update Lintsure, run `lintsure setup` again so the agent gets the new rules. A scan tells you when the entry is behind.
- Some agents ask you to approve a new MCP server or plugin the first time they see it. That approval is one time too.
- `lintsure status` shows what is in place for this project.

### Rules per project and per agent

Your own rules live in `.lintsure/rules.yml` inside the project, so each project keeps its own. When several agents work on one project, a rule holds for all of them unless it names some:

```yaml
rules:
  - note: "Use our logger, never console.log."
  - protect: "db/migrations/**"
    say: "Ask before changing a migration."
    agents: "codex, gemini"
```

The guards hold each agent to its own rules. The rules skill also writes them into the file each agent reads: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, the Copilot instructions and the Grok Build rules file. For Claude Code and Copilot, a rule tied to files becomes a path-scoped file that loads only when a matching file is touched.

Some agents commit and push for you without running git hooks. A check that must never be skipped belongs in CI, which is what the Action is for.

## Built to inform, not to decide

- **Never uploads your code.** A scan makes no network calls, and a test fails the build if the engine gains any. Four commands go online, and only when you run them: `deps --yes`, `scan --send`, `send --yes` and `plugin --yes`. Apart from those, once a day after a command in a terminal (not CI, not `--json`), the CLI asks npm for the latest version number and says when a newer one is out; `LINTSURE_UPDATE_CHECK=off` turns that off.
- **Same input, same result.** The Checker is a fixed rule engine, not a language model.
- **No fake green ticks.** Only the Checker can mark a control Met, and Met only means the rules found no problem in the files they read.
- **Never decides for you.** Every report and every MCP result ends with the disclaimer and the next steps a person still needs to take. The MCP server tells coding agents not to call you compliant, certified or ready, not to make decisions, and to ask before changing anything. Tests check that Lintsure's own wording never claims a verdict.

## What it doesn't do

We'd rather say this up front than have you find out later:

- **Not a pentest.** It reads source files. It doesn't run your app, send requests to a live site or test a deployed server.
- **Not a full code analyzer.** Rules are pattern checks on lines and statements, plus a few checks across files. They don't follow data through your whole program, so some findings are marked Partial for a person to confirm.
- **Not a dependency scanner.** A scan flags risky install patterns and unpinned versions, not known vulnerabilities in the packages you use. `lintsure deps` looks your pinned packages up on OSV and on the npm and PyPI registries, and only when you ask, because it uses the network.
- **Not an audit or legal advice.** A Met control means the rules found no problem in the files they read, nothing more.

**Using it with an AI agent:** Lintsure is a defensive review of code you own. If you ask an agent to run it, say that ("review my own repo against OWASP Top 10 and fix what you find"), which describes the work accurately.

## More ways to run it

> **Status: Beta.** All rules are in Beta: their control links are our own reading of the public texts, not independently reviewed. 

Add it to the coding agents this project uses (Claude Code, Grok Build, Codex and Gemini CLI, plus VS Code in beta). It shows the change first and backs up any file it edits:

```bash
npx lintsure setup          # asks: every project, or only this one
npx lintsure setup --here   # preview for this folder
npx lintsure setup --yes    # write it
npx lintsure setup --everywhere --yes   # your own agent settings, for every project
npx lintsure skills         # add skills that tell the agent when to use Lintsure
npx lintsure status         # check Node, config, rules and agents
npx lintsure deps           # look up pinned packages for known vulnerabilities (asks first: this one uses the network)
```

Or add it yourself in Claude Code: `claude mcp add lintsure -- npx -y @lintsure/mcp`.

From source: `git clone`, `npm install`, `npm test`, then `node packages/cli/dist/src/index.js scan /path/to/your-app`.

Then ask: *check this repo for compliance*. Setup for Grok Build, Codex and Gemini CLI, beta setups for other MCP clients, every CLI flag, the report format and the full rules reference are in the **[docs](https://lintsure.com/docs)**.

Run it on every pull request with **[lintsure/action](https://github.com/lintsure/action)**.

**Docs offline:** the `@lintsure/core` package includes plain Markdown docs (`docs/rules.md`, `docs/frameworks.md`, `docs/agents.md`), generated from the rules themselves, so a coding agent can read them from `node_modules/@lintsure/core/docs` without going online.

## Questions people ask

### What is Lintsure?

Lintsure is a free, open-source tool that keeps AI coding agents to a project's rules and checks the code they write. It has 137 rules, linked to controls in nine frameworks: five OWASP lists, the CWE Top 25, GDPR, the EU AI Act and the EU Cyber Resilience Act. It runs as a CLI, an MCP server, a plugin for coding agents, a GitHub Action and a Docker image.

### Does Lintsure send my code anywhere?

No. A scan makes no network calls. Four commands go online, and only when you run them: `deps --yes` sends package names and versions, `scan --send` sends a summary with no code to your own workspace, `send --yes` sends the project's facts and its local log of catches, corrections, decisions and scans, with no code, to your own workspace (it keeps an accepted key in `~/.lintsure/credentials.json` so your agent stays connected; `send --forget` removes it), and `plugin --yes` downloads the plugin from GitHub. Separately, once a day in a terminal the CLI asks the npm registry for the latest version number (nothing about your project is sent) and prints one line when a newer one is out; `LINTSURE_UPDATE_CHECK=off` turns it off.

### How accurate is Lintsure?

In our December 2026 study on 604 public projects built mostly with AI coding tools, 83% of findings were judged true, counting each rule by how often it fires. Counting every sampled finding once, the figure was 54%, because the sample takes the same number from every rule. The [full study](https://lintsure.com/research/689-projects) has the method and every table.

### Is a Lintsure report an audit?

No. Lintsure is a readiness tool. It points at code that may not meet the code-related parts of a standard, and a person decides what to do about each finding. It is not an audit, a certification or legal advice.

### How is Lintsure different from an AI code reviewer?

Lintsure's rules are pattern checks, so the same code gives the same result every time and no model reads your code. It works alongside an AI reviewer: the rules catch the known problems early, while the agent is still writing.

## What's inside

| Path | What |
|---|---|
| `packages/core` | Finding schema, 137 rules, framework knowledge, scan, config reader, report writer, policy fingerprint, pack loader, safety wording |
| `packages/cli` | The `lintsure` command: `scan`, `fix`, `setup`, `plugin`, `skills`, `rules`, `deps`, `status` and the rest. `lintsure --help` lists them all |
| `packages/mcp` | MCP server: `scan`, `plan_checks`, `classify`, `explain_framework`, `explain_rule` |
| `fixtures/` | Planted problems, near misses and a config example used by the tests |
| `scripts/mcp-smoke.mjs` | Starts the MCP server: every reply carries the disclaimer, bad input is rejected, the tool list stays small |
| `scripts/cli-smoke.mjs` | `setup` and `status` in a temporary project |
| `scripts/check-sources.mjs` | Checks the real-incident links on rules still answer (run before a release) |

## Get it from the official places only

Lintsure is published only as `lintsure`, `@lintsure/core` and `@lintsure/mcp` on npm, from [github.com/lintsure](https://github.com/lintsure), and at [lintsure.com](https://lintsure.com). A security tool is a good target for lookalikes: a repo or package with a similar name is not ours.

## Help Lintsure grow

Lintsure is free and built in the open. If it helped you:

- ⭐ **Star this repo**, so more teams can find it
- **Share it** with a founder or engineer who's facing an audit
- **[Send a review](https://lintsure.com/review)** if you run it at your company. Good or bad, we read every one
- **[Request a demo](https://lintsure.com/demo)** of the team platform (history, PR checks, evidence log, expert review)

## Get help

- Questions: [hello@lintsure.com](mailto:hello@lintsure.com)
- Support: [support@lintsure.com](mailto:support@lintsure.com)
- Security issues: see [SECURITY.md](SECURITY.md). Please don't open a public issue.
- Bugs and ideas: [open an issue](https://github.com/lintsure/lintsure/issues)

## What's new

See [CHANGELOG.md](CHANGELOG.md) or [lintsure.com/changelog](https://lintsure.com/changelog).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every rule needs a planted example, a near miss, and a link from the framework knowledge; `npm test` checks all of it.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Our accessibility commitment, and how to report a barrier, is in [ACCESSIBILITY.md](ACCESSIBILITY.md).

## License

[Apache-2.0](LICENSE). Contributions are accepted under the [DCO](https://developercertificate.org/): sign off your commits with `git commit -s`.
