import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, writeFileSync, rmSync, symlinkSync } from "node:fs";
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
  git(cwd, "config", "user.name", "Bash Secure Test");
  git(cwd, "config", "user.email", "test@example.invalid");
  const publish = join(temp, "publish.git");
  git(temp, "init", "--bare", "--initial-branch=main", publish);
  git(cwd, "remote", "add", "publish", publish);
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
  // Drive the actual registered tool and input hooks without sending anything to a model.
  const harmlessPrompt = "How does a bearer token work?";
  const approvedPrompt = "password=FAKE_RPC_w7AZv9qPJ6nH2f";
  const bridge = join(temp, "test-bridge.ts");
  writeFileSync(bridge, `
    import load from ${JSON.stringify(fileURLToPath(new URL("index.ts", import.meta.url)))};
    export default function (pi) {
      let tool;
      pi.on("user_bash", async (event, ctx) => {
        if (!event.command.startsWith("agent-test: ")) return;
        try {
          const answer = await tool.execute("test", { command: event.command.slice(12) }, ctx.signal, undefined, ctx);
          return { result: { output: answer.content.map((part) => part.text).join("\\n"), exitCode: 0, cancelled: false, truncated: false } };
        } catch (error) {
          return { result: { output: error.message, exitCode: undefined, cancelled: true, truncated: false } };
        }
      });
      load(Object.assign(Object.create(pi), { registerTool(definition) { tool = definition; pi.registerTool(definition); } }));
      pi.on("input", (event, ctx) => {
        if (!${JSON.stringify([harmlessPrompt, approvedPrompt])}.includes(event.text)) return;
        ctx.ui.notify("Test bridge received the unchanged prompt", "info");
        return { action: "handled" };
      });
    }
  `);
  const child = spawn("pi", ["--mode", "rpc", "--offline", "--agent-dir", join(temp, "pi"), "--no-session", "--no-extensions", "--no-skills", "-e", bridge], {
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
    assert.ok(approval.title.includes(JSON.stringify(command.replace(/^agent-test: /, ""))), approval.title);
    assert.deepEqual(approval.options, ["Deny", "Allow once"]);
    choose(approval.id, allow);
    const result = await bashResult(id);
    assert.equal(result.cancelled, !allow, JSON.stringify(result));
    return result;
  };

  for (const [i, [command, output]] of [
    ['mkdir -p "work tree/empty"', ""], ['cd "work tree"', "work tree"],
    ["pwd", "work tree"], ["git rev-parse --show-prefix", "work tree/"],
    ["rmdir empty", ""], ["agent-test: pwd", "checkout"], ["cd", temp.split("/").at(-1)!],
    ["cd -", "work tree"], ["cd ..", "checkout"], ['rmdir "work tree"', ""],
  ].entries()) {
    const id = `manual-directory-${i}`;
    bash(id, command, i % 2 === 0);
    const result = await bashResult(id);
    assert.equal(result.exitCode, 0, JSON.stringify(result));
    assert.equal(result.cancelled, false);
    assert.ok(result.output.trim().endsWith(output), JSON.stringify(result));
    noDialog();
  }
  symlinkSync(".git", file("directory-alias"));
  for (const [i, command] of ["cd missing", "cd .git", "cd directory-alias", "mkdir .ssh", "mkdir -p directory-alias/new", "rmdir ."].entries()) {
    const id = `manual-directory-failed-${i}`;
    bash(id, command);
    const result = await bashResult(id);
    assert.equal(result.exitCode, 1, JSON.stringify(result));
    assert.equal(result.cancelled, false);
    noDialog();
  }
  bash("agent-cd", "agent-test: cd ..");
  assert.equal((await bashResult("agent-cd")).cancelled, true);

  writeFileSync(file(".hidden-note"), "not listed as content");
  bash("ls-all", `agent-test: ls -a "${cwd}"`);
  const listing = await bashResult("ls-all");
  assert.match(listing.output, /\.hidden-note/);
  assert.doesNotMatch(listing.output, /not listed as content/);
  noDialog();
  for (const [i, path] of [".git", "directory-alias", "ordinary.txt"].entries()) {
    bash(`ls-blocked-${i}`, `ls -a ${path}`);
    const response = await reply(`ls-blocked-${i}`);
    assert.equal(response.success, false);
    assert.match(response.error, /Protected (?:or unsupported )?directory/);
    noDialog();
  }
  await decide("pi-update-no", "agent-test: pi update --extensions", false);
  await decide("pi-install-no", "pi install npm:@example/skills", false);

  writeFileSync(file("review.test.mjs"), 'import { test } from "node:test"; test("clean fixture", () => {});');
  bash("clean-node-test", "node --test review.test.mjs");
  assert.equal((await bashResult("clean-node-test")).exitCode, 0);
  noDialog();
  writeFileSync(file("review.mjs"), '// curl https://example.invalid\nconsole.log("NODE_REVIEW_FIXTURE");');
  assert.doesNotMatch((await decide("flagged-node-no", "node review.mjs", false)).output, /NODE_REVIEW_FIXTURE/);
  assert.match((await decide("flagged-node-yes", "node review.mjs", true)).output, /NODE_REVIEW_FIXTURE/);
  bash("flagged-node-inline", "node -e 'console.log(\"SELECT name FROM customers;\")'");
  const inlineApproval = await dialog();
  assert.match(inlineApproval.title, /inline source withheld/);
  assert.doesNotMatch(inlineApproval.title, /customers/);
  assert.equal((await bashResult("flagged-node-inline")).cancelled, true);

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
  for (const [i, command] of [sql, curl, connect, "agent-test: git pull"].entries()) {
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

  const stored = `curl --secret test-fixture https://127.0.0.1:${port(http)}/`;
  if (process.platform === "darwin" || process.platform === "win32") {
    await decide("secret-no", stored, false);
  } else {
    bash("secret-unavailable", stored);
    const result = await bashResult("secret-unavailable");
    assert.equal(result.cancelled, true);
    assert.match(result.output, /only on macOS and native Windows/);
    noDialog();
  }
  await decide("curl-no", curl, false);
  assert.equal(httpHits, 0);
  assert.match((await decide("curl-yes", curl, true)).output, /HTTP_TEST_REPLY/);
  assert.equal(httpHits, 1);
  await decide("ssh-no", connect, false);
  assert.equal(sshHits, 0);
  const probe = await decide("ssh-yes", connect, true);
  assert.equal(sshHits, 1);
  assert.notEqual(probe.exitCode, 0); // The loopback probe is not a trusted SSH server.
  await decide("git-no", "agent-test: git pull", false);
  assert.equal(read("tracked.txt"), "v1");
  assert.equal((await decide("git-yes", "agent-test: git pull", true)).exitCode, 0);
  assert.equal(read("tracked.txt"), "v2");

  writeFileSync(join(remote, "only-origin.txt"), "alternate Git working directory fixture");
  const alternateStatus = "agent-test: git -C ../origin status --short";
  await decide("git-directory-no", alternateStatus, false);
  bash("git-directory-yes", alternateStatus);
  const directoryApproval = await dialog();
  assert.ok(directoryApproval.title.includes(`Working directory: ${JSON.stringify(realpathSync(remote))}`));
  choose(directoryApproval.id, true);
  assert.match((await bashResult("git-directory-yes")).output, /\?\? only-origin\.txt/);
  bash("git-directory-protected", "agent-test: git -C directory-alias status");
  assert.match((await bashResult("git-directory-protected")).output, /Protected or unsupported Git directory/);
  noDialog();

  writeFileSync(file("agent.txt"), "agent fixture");
  for (const [i, command] of ["git status --short", "git add agent.txt", 'git commit -m "agent Git commit"',
    "git push publish main", `git clone ${publish} agent-clone`].entries()) {
    await decide(`agent-git-no-${i}`, `agent-test: ${command}`, false);
    await decide(`agent-git-yes-${i}`, `agent-test: ${command}`, true);
  }
  assert.equal(read("agent-clone/agent.txt"), "agent fixture");
  bash("agent-protected-add", "agent-test: git add .env");
  choose((await dialog()).id, true);
  assert.match((await bashResult("agent-protected-add")).output, /protected file/);

  writeFileSync(file("manual.txt"), "manual fixture");
  git(cwd, "config", "branch.main.remote", "publish");
  git(cwd, "config", "branch.main.merge", "refs/heads/main");
  const multilineMessage = "manual Git commit\n\nPreserve the body.";
  for (const [i, command] of ["git status --short", "git add manual.txt", `git commit -m "${multilineMessage}" --\n  manual.txt`,
    "git push publish main", "git pull", `git clone ${publish} manual-clone`].entries()) {
    bash(`manual-git-${i}`, command, i % 2 === 0);
    const result = await bashResult(`manual-git-${i}`);
    assert.equal(result.exitCode, 0, result.output);
    noDialog();
  }
  assert.equal(read("manual-clone/manual.txt"), "manual fixture");
  assert.equal(git(cwd, "log", "-1", "--format=%B").toString().trim(), multilineMessage);
  writeFileSync(file("manual-clone/manual.txt"), "review this diff\n");
  bash("manual-diff", 'git -C "manual-clone" --no-pager diff HEAD', true);
  const diff = await bashResult("manual-diff");
  assert.equal(diff.exitCode, 0, diff.output);
  assert.match(diff.output, /\+review this diff/);
  noDialog();
  writeFileSync(file("manual-clone/manual.txt"), "password=FAKE_MANUAL_DIFF\n");
  bash("manual-diff-sensitive", 'git -C "manual-clone" diff HEAD');
  const withheld = await bashResult("manual-diff-sensitive");
  assert.equal(withheld.exitCode, 1);
  assert.match(withheld.output, /possible credential/);
  assert.doesNotMatch(withheld.output, /FAKE_MANUAL_DIFF/);
  noDialog();
  bash("agent-diff", "agent-test: git diff HEAD");
  assert.equal((await bashResult("agent-diff")).cancelled, true);
  noDialog();
  git(cwd, "config", "branch.main.remote", "origin");
  writeFileSync(join(remote, ".env"), "incoming protected change");
  git(remote, "add", ".env");
  git(remote, "commit", "-m", "protected update");
  bash("git-protected", "agent-test: git pull");
  choose((await dialog()).id, true);
  assert.match((await bashResult("git-protected")).output, /protected file/);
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

  const notice = (text: string) => next((m) => m.type === "extension_ui_request" && m.method === "notify" && m.message.includes(text));
  send({ type: "prompt", id: "harmless", message: harmlessPrompt });
  await notice("Test bridge received the unchanged prompt");
  assert.equal((await reply("harmless")).data?.disposition, "handled");
  noDialog();
  const prompts = [approvedPrompt, `Fake example: ghp_${"A".repeat(24)}`, "SELECT name FROM FAKE_RPC_TABLE;"];
  for (const [i, message] of prompts.entries()) {
    const id = `secret-${i}`;
    send({ type: "prompt", id, message });
    const approval = await dialog();
    assert.match(approval.title, /Send the original prompt to the model/);
    assert.ok(!approval.title.includes(message));
    assert.deepEqual(approval.options, ["Deny", "Allow once"]);
    if (i !== 2) choose(approval.id, i === 0);
    await notice(i === 0 ? "Test bridge received the unchanged prompt" : "Prompt withheld");
    assert.equal((await reply(id)).data?.disposition, "handled");
    if (i === 2) choose(approval.id, true);
  }
  bash("manual-secret", "echo password=FAKE_MANUAL_PASSWORD");
  assert.equal((await reply("manual-secret")).success, false);
  send({ type: "get_messages", id: "history" });
  const history = await reply("history");
  assert.doesNotMatch(JSON.stringify(history.data), /FAKE_(?:RPC|MANUAL)/);
});
