// lintsure send against a stand-in workspace on localhost: the preview sends nothing, --yes sends the project's facts
// and its log in order, and what is sent is what the dashboard's import reads (when that repo is beside this one).
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import assert from "node:assert/strict";
const CLI = fileURLToPath(new URL("../packages/cli/dist/src/index.js", import.meta.url)), run = promisify(execFile);

const calls = []; let slow = 0, page = false;
const srv = createServer((req, res) => { let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => {
  calls.push({ path: req.url, body: JSON.parse(raw || "{}"), auth: req.headers.authorization, client: req.headers["x-lintsure-client"] });
  if (page) { res.writeHead(200, { "content-type": "text/html" }); return res.end("<html>hello</html>"); }
  if (req.url === "/api/v1/history" && slow-- > 0) { res.writeHead(429, { "content-type": "application/json" }); return res.end('{"error":"slow_down"}'); }
  res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(req.url === "/api/v1/history" ? { ok: true, added: JSON.parse(raw).rows.length, max: 40 } : { ok: true, historyRows: 40 }));
}); });
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
// The saved key goes to a scratch folder, never the real home folder.
const cfg = mkdtempSync(join(tmpdir(), "ls-cfg-")), saved = join(cfg, "credentials.json");
const url = `http://127.0.0.1:${srv.address().port}`, env = (key) => ({ ...process.env, LINTSURE_API_KEY: key, LINTSURE_URL: url, LINTSURE_RETRY_MS: "30", LINTSURE_CONFIG_DIR: cfg });
const send = async (root, key, ...a) => { try { return { code: 0, out: (await run(process.execPath, [CLI, "send", root, ...a], { env: env(key) })).stdout }; } catch (e) { return { code: e.code, out: String(e.stdout) }; } };

const root = join(mkdtempSync(join(tmpdir(), "ls-send-")), "shop"), rows = [];
mkdirSync(join(root, ".lintsure"), { recursive: true }); writeFileSync(join(root, "package.json"), "{}");
for (let i = 0; i < 95; i++) rows.push({ at: new Date(Date.UTC(2026, 10, 1, 9, 0, i)).toISOString(), id: `id-${String(i).padStart(6, "0")}`, type: i % 10 === 9 ? "correction" : "catch", ...(i % 10 === 9 ? { catch: `id-${String(i - 1).padStart(6, "0")}` } : { kind: "made_up", file: `src/f${i}.ts`, line: i + 1, outcome: "caught" }), project: "shop", note: "stays-home" });
rows.push({ at: "2026-11-01T10:00:00.000Z", id: "scan-0001", type: "scan", open: 1, gap: 1, policy: "F4B1-E33C", agent: "codex", note: "stays-home" }, { at: "2026-11-01T10:00:01.000Z", id: "dec-00001", type: "decision", scope: "one-off", file: "src/a.ts", agent: "claude" });
// An older plugin wrote no ids: three entries the same in every field, one with a path outside the project, one absolute path inside it.
const old = { at: "2026-10-01T08:00:00.000Z", type: "catch", kind: "made_up", file: "src/old.ts", line: 3, outcome: "caught", session: "ae0e64ace5f63698" };
const away = { at: "2026-10-01T08:01:00.000Z", type: "catch", kind: "made_up", file: join(root, "..", "..", "elsewhere", "secret-name.cjs").replace(/\\/g, "/"), line: 9, outcome: "caught" };
const inside = { at: "2026-10-01T08:02:00.000Z", type: "catch", kind: "made_up", file: join(root, "src", "abs.ts"), line: 4, outcome: "caught" };
writeFileSync(join(root, ".lintsure", "activity.jsonl.1"), [old, old, old, away, inside].map((r) => JSON.stringify(r)).join("\n") + "\n");
writeFileSync(join(root, ".lintsure", "activity.jsonl"), rows.map((r) => JSON.stringify(r)).join("\n") + "\nnot json\n");

// The preview says what would go and sends nothing, with or without a key.
let r = await send(root, "lsk_test_key");
assert.match(r.out, /91 catches, 9 corrections, 0 pass counts, 1 decisions, 1 scans/); assert.match(r.out, /1 entry names a file outside the project\. Its path is not sent\. To send it too, add --outside-paths/);
r = await send(root, "", "--outside-paths"); assert.match(r.out, /Its full path is sent, because of --outside-paths/); assert.match(r.out, /--outside-paths --yes/);
r = await send(root, "", "--list", "--outside-paths"); assert.match(r.out, /elsewhere\/secret-name\.cjs:9/);
r = await send(root, "", "--list"); assert.match(r.out, /src\/old\.ts:3/); assert.match(r.out, /src\/abs\.ts:4/); assert.ok(!r.out.includes("secret-name")); assert.match(r.out, /102 entries would be sent\. Nothing has been sent/);
r = await send(root, "lsk_test_key"); assert.match(r.out, /Nothing has been sent/); assert.match(r.out, /Not sent: your code/);
r = await send(root, ""); assert.match(r.out, /needs LINTSURE_API_KEY/);
assert.equal(calls.length, 0, "the preview must not send");
// --yes with no key sends nothing and says so.
r = await send(root, "", "--yes"); assert.equal(r.code, 2); assert.equal(calls.length, 0);
// --yes with a key: one registration, then the log in file order, 40 at a time, through one "slow down".
slow = 1; r = await send(root, "lsk_test_key", "--yes");
assert.equal(r.code, 0, r.out); assert.match(r.out, /Sent 102 log entries \(102 new/);
// The accepted key is kept, so the agent stays connected in later sessions.
assert.match(r.out, /stays connected to this workspace in every session/);
assert.deepEqual(JSON.parse(readFileSync(saved, "utf8")), { key: "lsk_test_key", url });
assert.equal(existsSync(join(root, ".lintsure", "credentials.json")), false, "never inside the project");
const reg = calls.filter((c) => c.path === "/api/v1/project"), hist = calls.filter((c) => c.path === "/api/v1/history");
assert.equal(reg.length, 1); assert.equal(reg[0].auth, "Bearer lsk_test_key");
assert.deepEqual(Object.keys(reg[0].body).sort(), ["branch", "engine", "languages", "name", "repo"]);
assert.deepEqual([reg[0].body.name, reg[0].body.languages], ["shop", ["javascript"]]);
assert.deepEqual(hist.map((c) => c.body.rows.length), [40, 40, 40, 22], "the refused part goes again");
const first = hist[0].body.rows.slice(0, 5);
assert.equal(new Set(first.map((x) => x.id)).size, 5, "entries the same in every field each get their own id");
assert.deepEqual([first[1].id, first[2].id], [`${first[0].id}-2`, `${first[0].id}-3`]);
assert.deepEqual([first[3].file, first[3].line, first[4].file], [undefined, undefined, "src/abs.ts"]);
assert.ok(!JSON.stringify(calls).includes("secret-name"), "a path outside the project is not sent");
assert.deepEqual([...hist.slice(0, 1), ...hist.slice(2)].flatMap((c) => c.body.rows).map((x) => x.id).slice(5), [...Array.from({ length: 95 }, (_, i) => `id-${String(i).padStart(6, "0")}`), "scan-0001", "dec-00001"], "file order, scan and decision rows too");
assert.ok(!JSON.stringify(calls).includes("stays-home"), "a field outside the list is not sent");
assert.ok(!JSON.stringify(calls).includes(root.replace(/\\/g, "/").split("/").slice(0, -1).join("/")), "no folder path beyond the project's own name");

// What was sent goes through the dashboard's own import code: field names are the only contract between the repos.
const DASH = fileURLToPath(new URL("../../dashboard/", import.meta.url));
if (existsSync(join(DASH, "worker", "history.ts"))) {
  const { DatabaseSync } = await import("node:sqlite"), { importRows, registerProject } = await import(pathToFileURL(join(DASH, "worker", "history.ts")).href);
  const sql = new DatabaseSync(":memory:"); sql.exec("CREATE TABLE workspaces (id TEXT PRIMARY KEY); INSERT INTO workspaces VALUES ('w1')");
  for (const m of ["0015_rules_drift", "0017_repos", "0023_agent_followthrough", "0036_local_history", "0038_agent_product_local_log"]) for (const st of readFileSync(join(DASH, "migrations", `${m}.sql`), "utf8").split(/;\s*$/m)) { try { sql.exec(st); } catch { /* a table this check has no use for */ } }
  const stmt = (q, args = []) => ({ bind: (...a) => stmt(q, a), run: () => ({ meta: { changes: Number(sql.prepare(q).run(...args).changes) } }) });
  const db = { prepare: (q) => stmt(q), batch: async (l) => l.map((s) => s.run()) }, who = { ws: "w1", keyId: "k1", agent: "laptop" };
  for (const c of calls) { if (c.path === "/api/v1/project") assert.equal(await registerProject(db, who, c.body), null); else await importRows(db, who, c.body.project, c.body.rows, ["made_up"], { made_up: "used code that doesn't exist" }); }
  assert.deepEqual({ ...sql.prepare("SELECT name, languages, engine_version FROM repos").get() }, { name: "shop", languages: "javascript", engine_version: reg[0].body.engine });
  assert.deepEqual(sql.prepare("SELECT outcome, COUNT(*) AS n FROM drift_events GROUP BY outcome ORDER BY outcome").all().map((x) => ({ ...x })), [{ outcome: "logged", n: 82 }, { outcome: "returned", n: 9 }]);
  // Decisions and scans land in local_log as history, with the agent product and labels only.
  assert.deepEqual(sql.prepare("SELECT type, product, data FROM local_log ORDER BY type").all().map((x) => ({ ...x })), [
    { type: "decision", product: "claude", data: JSON.stringify({ scope: "one-off", file: "src/a.ts" }) },
    { type: "scan", product: "codex", data: JSON.stringify({ open: 1, gap: 1, policy: "F4B1-E33C" }) }]);
}

// An answer that is not the workspace saying ok: the command reports it did not finish.
// Asked for, the outside path goes whole, and the entry keeps the id it had without it.
calls.length = 0; r = await send(root, "lsk_test_key", "--yes", "--outside-paths"); assert.equal(r.code, 0, r.out);
const kept = calls.find((c) => c.path === "/api/v1/history").body.rows[3];
assert.match(kept.file, /elsewhere\/secret-name\.cjs$/); assert.deepEqual([kept.line, kept.id], [9, first[3].id]);
page = true; calls.length = 0; r = await send(root, "lsk_test_key", "--yes");
assert.equal(r.code, 1); assert.match(r.out, /Stopped after 0 of 102/);
// With no key in the shell, the saved one is used; --forget removes it and send needs a key again.
page = false; calls.length = 0; r = await send(root, "", "--yes");
assert.equal(r.code, 0, r.out); assert.equal(calls[0].auth, "Bearer lsk_test_key"); assert.ok(!/stays connected/.test(r.out), "saved once, not every time");
r = await send(root, "", "--forget"); assert.match(r.out, /Removed the saved key/); assert.equal(existsSync(saved), false);
r = await send(root, "", "--forget"); assert.match(r.out, /There was no saved key/);
r = await send(root, "", "--yes"); assert.equal(r.code, 2); assert.match(r.out, /needs LINTSURE_API_KEY/);
assert.match(calls[0].client, /^cli\/\d+\.\d+\.\d+/, "the CLI names itself to the workspace");
srv.close();

// Update notice: a stand-in registry with a newer dist-tag. LINTSURE_UPDATE_FORCE stands in for a terminal (tests only).
let tagHits = 0;
const reg2 = createServer((req, res) => { tagHits++; res.writeHead(200, { "content-type": "application/json" }); res.end('{"latest":"99.0.0"}'); });
await new Promise((r) => reg2.listen(0, "127.0.0.1", r));
const ucfg = mkdtempSync(join(tmpdir(), "ls-upd-")), uenv = (extra = {}) => ({ ...process.env, CI: "", LINTSURE_CONFIG_DIR: ucfg, LINTSURE_UPDATE_URL: `http://127.0.0.1:${reg2.address().port}`, ...extra });
const list = (extra) => new Promise((ok) => execFile(process.execPath, [CLI, "send", root, "--list"], { env: uenv(extra) }, (e, stdout, stderr) => ok(String(stderr))));
assert.doesNotMatch(await list(), /is out/); assert.equal(tagHits, 0, "no check when stdout is not a terminal");
assert.doesNotMatch(await list({ LINTSURE_UPDATE_FORCE: "1", LINTSURE_UPDATE_CHECK: "off" }), /is out/); assert.equal(tagHits, 0);
assert.match(await list({ LINTSURE_UPDATE_FORCE: "1" }), /Lintsure 99\.0\.0 is out \(you run [\d.]+\)\. Update: npm i -g lintsure@latest/);
assert.doesNotMatch(await list({ LINTSURE_UPDATE_FORCE: "1" }), /is out/); assert.equal(tagHits, 1, "once a day");
reg2.close();
console.log("send: ok");
