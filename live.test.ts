import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, renameSync, writeFileSync, rmSync, symlinkSync } from "node:fs";
import { createServer } from "node:http";
import { createServer as tcpServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

test("live Pi RPC: manual commands, fail-closed decisions, FIFO, and prompt interception", { timeout: 45_000 }, async (t) => {
  const temp = mkdtempSync(join(tmpdir(), "bs-live-"));
  const cwd = join(temp, "checkout");
  const remote = join(temp, "origin");
  const env = { PATH: process.env.PATH, HOME: temp, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" };
  const git = (where: string, ...args: string[]) => execFileSync("git", ["-C", where, ...args], { stdio: "pipe", env });
  git(temp, "init", "--initial-branch=main", remote);
  git(remote, "config", "user.name", "Bash Secure Test");
  git(remote, "config", "user.email", "test@example.invalid");
  git(remote, "config", "commit.gpgsign", "false");
  writeFileSync(join(remote, "tracked.txt"), "v1");
  git(remote, "add", "tracked.txt");
  git(remote, "commit", "-m", "initial");
  git(temp, "clone", remote, cwd);
  writeFileSync(join(remote, "tracked.txt"), "v2");
  git(remote, "commit", "-am", "update");

  const file = (name: string) => join(cwd, name);
  const read = (name: string) => readFileSync(file(name), "utf8");
  for (const name of [".env", "settings.json", "copy.bak", "data.sql.gz", "ordinary.txt", "seq1.txt", "seq2.txt", "seq3.txt", "seq4.txt"]) {
    writeFileSync(file(name), `fixture ${name}`);
  }
  symlinkSync(".env", file("alias.txt"));
  const db = (name: string) => execFileSync("sqlite3", [file(name), "CREATE TABLE items(name); INSERT INTO items VALUES('DB_TEST_ROW');"]);
  db("data.db");
  db("other.db");
  renameSync(file("other.db"), file("renamed-data"));

  let httpHits = 0;
  let sshHits = 0;
  const http = createServer((_req, res) => { httpHits++; res.end("HTTP_TEST_REPLY"); });
  const ssh = tcpServer((socket) => { sshHits++; socket.end("SSH-2.0-test-probe\r\n"); });
  for (const server of [http, ssh]) {
    await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
    t.after(() => server.close());
  }
  const port = (server: typeof http | typeof ssh) => (server.address() as { port: number }).port;
  const child = spawn("pi", ["--mode", "rpc", "--offline", "--agent-dir", join(temp, "pi"), "--no-session", "--no-extensions", "--no-skills", "-e", fileURLToPath(new URL("index.ts", import.meta.url))], {
    cwd, env: { ...env, BASH_SECURE_APPROVAL_MS: "800" }, stdio: "pipe",
  });
  t.after(() => { child.stdin.end(); child.kill(); rmSync(temp, { recursive: true, force: true }); });
  let stderr = "";
  child.stderr.setEncoding("utf8").on("data", (text) => { stderr += text; });
  // RPC envelopes cover multiple Pi message types, only the assertions below interpret their payloads.
  const inbox: Record<string, any>[] = [];
  createInterface({ input: child.stdout }).on("line", (line) => inbox.push(JSON.parse(line)));
  async function next(predicate: (msg: Record<string, any>) => boolean) {
    for (let i = 0; i < 500; i++) {
      const index = inbox.findIndex(predicate);
      if (index >= 0) return inbox.splice(index, 1)[0];
      if (child.exitCode !== null) break;
      await sleep(10);
    }
    assert.fail(`Missing RPC event; stderr=${stderr}; inbox=${JSON.stringify(inbox)}`);
  }
  const send = (msg: object) => child.stdin.write(`${JSON.stringify(msg)}\n`);
  const reply = (id: string) => next((m) => m.type === "response" && m.id === id);
  const dialog = () => next((m) => m.type === "extension_ui_request" && m.method === "select");
  const choose = (id: string, allow: boolean) => send({ type: "extension_ui_response", id, ...(allow ? { value: "Allow once" } : { cancelled: true }) });
  const bash = (id: string, command: string, excludeFromContext = false) => send({ type: "bash", id, command, excludeFromContext });
  const bashResult = async (id: string) => {
    const response = await reply(id);
    assert.equal(response.success, true, JSON.stringify(response));
    return response.data;
  };
  const noDialog = () => assert.equal(inbox.some((m) => m.type === "extension_ui_request" && m.method === "select"), false);
  const decide = async (id: string, command: string, allow: boolean, exclude = false) => {
    bash(id, command, exclude);
    const approval = await dialog();
    assert.ok(approval.title.includes(JSON.stringify(command)), approval.title);
    assert.deepEqual(approval.options, ["Deny", "Allow once"]);
    choose(approval.id, allow);
    const result = await bashResult(id);
    assert.equal(result.cancelled, !allow, JSON.stringify(result));
    return result;
  };

  for (const [i, command] of ["cat .env", "cat settings.json", "echo replaced > .env", "echo replaced > settings.json", "grep fixture .env", "sqlite3 data.db .dump", "rm data.db", "rm renamed-data", "rm copy.bak", "rm data.sql.gz", "rm alias.txt"].entries()) {
    const id = `blocked-${i}`;
    bash(id, command);
    choose(id, true); // A blind approval does not grant anything; prohibited commands never request one.
    const result = await bashResult(id);
    assert.equal(result.cancelled, true, command);
    assert.doesNotMatch(result.output, /DB_TEST_ROW|fixture/);
    noDialog();
  }
  for (const name of [".env", "settings.json", "copy.bak", "data.sql.gz"]) assert.equal(read(name), `fixture ${name}`);
  assert.ok(existsSync(file("data.db")) && existsSync(file("renamed-data")));

  const sql = "sqlite3 data.db 'SELECT name FROM items;'";
  const curl = `curl http://127.0.0.1:${port(http)}/`;
  const connect = `ssh -p ${port(ssh)} 127.0.0.1`;
  for (const [i, command] of [sql, curl, connect, "git pull"].entries()) {
    const id = `timeout-${i}`;
    bash(id, command);
    const approval = await dialog();
    assert.ok(approval.timeout > 0);
    assert.equal((await bashResult(id)).cancelled, true);
    choose(approval.id, true);
  }
  assert.equal(httpHits + sshHits, 0);
  assert.equal(read("tracked.txt"), "v1");
  assert.doesNotMatch((await decide("db-no", sql, false)).output, /DB_TEST_ROW/);
  assert.match((await decide("db-yes", sql, true, true)).output, /DB_TEST_ROW/);
  await decide("rm-no", "rm ordinary.txt", false);
  assert.ok(existsSync(file("ordinary.txt")));
  await decide("rm-yes", "rm ordinary.txt", true);
  assert.equal(existsSync(file("ordinary.txt")), false);

  await decide("keychain-no", `curl --keychain test-fixture https://127.0.0.1:${port(http)}/`, false);
  await decide("curl-no", curl, false);
  assert.equal(httpHits, 0);
  assert.match((await decide("curl-yes", curl, true)).output, /HTTP_TEST_REPLY/);
  assert.equal(httpHits, 1);
  await decide("ssh-no", connect, false);
  assert.equal(sshHits, 0);
  const probe = await decide("ssh-yes", connect, true);
  assert.equal(sshHits, 1);
  assert.notEqual(probe.exitCode, 0); // The loopback probe is not a trusted SSH server.
  await decide("git-no", "git pull", false);
  assert.equal(read("tracked.txt"), "v1");
  assert.equal((await decide("git-yes", "git pull", true)).exitCode, 0);
  assert.equal(read("tracked.txt"), "v2");
  writeFileSync(join(remote, ".env"), "incoming protected change");
  git(remote, "add", ".env");
  git(remote, "commit", "-m", "protected update");
  bash("git-protected", "git pull");
  choose((await dialog()).id, true);
  const protectedPull = await reply("git-protected");
  assert.equal(protectedPull.success, false);
  assert.equal(read(".env"), "fixture .env");

  for (let i = 1; i <= 4; i++) bash(`seq${i}`, `rm seq${i}.txt`);
  const seen = new Set<string>();
  for (const [i, allow] of [false, true, undefined, true].entries()) {
    const id = `seq${i + 1}`;
    const prompt = await dialog();
    assert.match(prompt.title, new RegExp(`rm ${id}\\.txt`));
    assert.ok(!seen.has(prompt.id));
    seen.add(prompt.id);
    noDialog();
    if (allow !== undefined) choose(prompt.id, allow);
    const result = await bashResult(id);
    assert.equal(result.cancelled, allow !== true);
    if (allow === undefined) choose(prompt.id, true); // A late approval must not resurrect the request.
  }
  assert.deepEqual([1, 2, 3, 4].map((i) => existsSync(file(`seq${i}.txt`))), [true, false, true, false]);

  const secrets = ["password=FAKE_RPC_PASSWORD", "Bearer FAKE_RPC_TOKEN", "postgresql://test:FAKE_RPC_CREDENTIAL@localhost/db", "from the vault: password=FAKE_RPC_VAULT"];
  for (const [i, message] of secrets.entries()) {
    send({ type: "prompt", id: `secret-${i}`, message });
    await next((m) => m.type === "extension_ui_request" && m.method === "notify" && m.message.includes("Prompt withheld"));
    const response = await reply(`secret-${i}`);
    assert.equal(response.data?.disposition, "handled", JSON.stringify(response));
  }
  bash("manual-secret", "echo password=FAKE_MANUAL_PASSWORD");
  assert.equal((await reply("manual-secret")).success, false);
  send({ type: "get_messages", id: "history" });
  const history = await reply("history");
  assert.doesNotMatch(JSON.stringify(history.data), /FAKE_(?:RPC|MANUAL)/);
});
