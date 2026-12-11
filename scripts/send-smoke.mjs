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
  calls.push({ path: req.url, body: JSON.parse(raw || "{}"), auth: req.headers.authorization });
  if (page) { res.writeHead(200, { "content-type": "text/html" }); return res.end("<html>hello</html>"); }
  if (req.url === "/api/v1/history" && slow-- > 0) { res.writeHead(429, { "content-type": "application/json" }); return res.end('{"error":"slow_down"}'); }
  res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(req.url === "/api/v1/history" ? { ok: true, added: JSON.parse(raw).rows.length, max: 40 } : { ok: true, historyRows: 40 }));
}); });
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const url = `http://127.0.0.1:${srv.address().port}`, env = (key) => ({ ...process.env, LINTSURE_API_KEY: key, LINTSURE_URL: url, LINTSURE_RETRY_MS: "30" });
const send = async (root, key, ...a) => { try { return { code: 0, out: (await run(process.execPath, [CLI, "send", root, ...a], { env: env(key) })).stdout }; } catch (e) { return { code: e.code, out: String(e.stdout) }; } };

const root = join(mkdtempSync(join(tmpdir(), "ls-send-")), "shop"), rows = [];
mkdirSync(join(root, ".lintsure"), { recursive: true }); writeFileSync(join(root, "package.json"), "{}");
for (let i = 0; i < 95; i++) rows.push({ at: new Date(Date.UTC(2026, 10, 1, 9, 0, i)).toISOString(), id: `id-${String(i).padStart(6, "0")}`, type: i % 10 === 9 ? "correction" : "catch", ...(i % 10 === 9 ? { catch: `id-${String(i - 1).padStart(6, "0")}` } : { kind: "made_up", file: `src/f${i}.ts`, line: i + 1, outcome: "caught" }), project: "shop", note: "stays-home" });
rows.push({ at: "2026-11-01T10:00:00.000Z", id: "scan-0001", type: "scan", open: 1 }, { at: "2026-11-01T10:00:01.000Z", id: "dec-00001", type: "decision", scope: "one-off" });
writeFileSync(join(root, ".lintsure", "activity.jsonl"), rows.map((r) => JSON.stringify(r)).join("\n") + "\nnot json\n");

// The preview says what would go and sends nothing, with or without a key.
let r = await send(root, "lsk_test_key");
assert.match(r.out, /86 catches, 9 corrections, 0 pass counts/); assert.match(r.out, /Nothing has been sent/); assert.match(r.out, /Not sent: your code/);
r = await send(root, ""); assert.match(r.out, /needs LINTSURE_API_KEY/);
assert.equal(calls.length, 0, "the preview must not send");
// --yes with no key sends nothing and says so.
r = await send(root, "", "--yes"); assert.equal(r.code, 2); assert.equal(calls.length, 0);
// --yes with a key: one registration, then the log in file order, 40 at a time, through one "slow down".
slow = 1; r = await send(root, "lsk_test_key", "--yes");
assert.equal(r.code, 0, r.out); assert.match(r.out, /Sent 95 log entries \(95 new/);
const reg = calls.filter((c) => c.path === "/api/v1/project"), hist = calls.filter((c) => c.path === "/api/v1/history");
assert.equal(reg.length, 1); assert.equal(reg[0].auth, "Bearer lsk_test_key");
assert.deepEqual(Object.keys(reg[0].body).sort(), ["branch", "engine", "languages", "name", "repo"]);
assert.deepEqual([reg[0].body.name, reg[0].body.languages], ["shop", ["javascript"]]);
assert.deepEqual(hist.map((c) => c.body.rows.length), [40, 40, 40, 15], "the refused part goes again");
assert.deepEqual([...hist.slice(0, 1), ...hist.slice(2)].flatMap((c) => c.body.rows).map((x) => x.id), Array.from({ length: 95 }, (_, i) => `id-${String(i).padStart(6, "0")}`), "file order; scan and decision rows left out");
assert.ok(!JSON.stringify(calls).includes("stays-home"), "a field outside the list is not sent");
assert.ok(!JSON.stringify(calls).includes(root.replace(/\\/g, "/").split("/").slice(0, -1).join("/")), "no folder path beyond the project's own name");

// What was sent goes through the dashboard's own import code: field names are the only contract between the repos.
const DASH = fileURLToPath(new URL("../../dashboard/", import.meta.url));
if (existsSync(join(DASH, "worker", "history.ts"))) {
  const { DatabaseSync } = await import("node:sqlite"), { importRows, registerProject } = await import(pathToFileURL(join(DASH, "worker", "history.ts")).href);
  const sql = new DatabaseSync(":memory:"); sql.exec("CREATE TABLE workspaces (id TEXT PRIMARY KEY); INSERT INTO workspaces VALUES ('w1')");
  for (const m of ["0015_rules_drift", "0017_repos", "0023_agent_followthrough", "0036_local_history"]) for (const st of readFileSync(join(DASH, "migrations", `${m}.sql`), "utf8").split(/;\s*$/m)) { try { sql.exec(st); } catch { /* a table this check has no use for */ } }
  const stmt = (q, args = []) => ({ bind: (...a) => stmt(q, a), run: () => ({ meta: { changes: Number(sql.prepare(q).run(...args).changes) } }) });
  const db = { prepare: (q) => stmt(q), batch: async (l) => l.map((s) => s.run()) }, who = { ws: "w1", keyId: "k1", agent: "laptop" };
  for (const c of calls) { if (c.path === "/api/v1/project") assert.equal(await registerProject(db, who, c.body), null); else await importRows(db, who, c.body.project, c.body.rows, ["made_up"], { made_up: "used code that doesn't exist" }); }
  assert.deepEqual({ ...sql.prepare("SELECT name, languages, engine_version FROM repos").get() }, { name: "shop", languages: "javascript", engine_version: reg[0].body.engine });
  assert.deepEqual(sql.prepare("SELECT outcome, COUNT(*) AS n FROM drift_events GROUP BY outcome ORDER BY outcome").all().map((x) => ({ ...x })), [{ outcome: "logged", n: 77 }, { outcome: "returned", n: 9 }]);
}

// An answer that is not the workspace saying ok: the command reports it did not finish.
page = true; calls.length = 0; r = await send(root, "lsk_test_key", "--yes");
assert.equal(r.code, 1); assert.match(r.out, /Stopped after 0 of 95/);
srv.close();
console.log("send: ok");
