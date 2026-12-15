import assert from "node:assert/strict";
import { test } from "node:test";
import { blockedPrompt, parseCommand, parseGit, protectedName, sourceRisks } from "./policy.ts";

test("protected names include secrets, database sidecars, and backups", () => {
  for (const path of [".env", "app/.env.local", "settings.json", "config/service.py", "db.sqlite-wal", "db.db", "save.bak", "db.sql.gz", "backup/report.txt", "foo~"]) {
    assert.equal(protectedName(path), true, path);
  }
  assert.equal(protectedName("notes.txt"), false);
});

test("the command grammar does not permit dumps, writes, substitution or chaining", () => {
  for (const command of ["cat .env", "echo test > settings.json", "grep x .", "sqlite3 local.db .dump", "sqlite3 local.db 'DROP TABLE users;'", "sqlite3 local.db 'SELECT writefile(1,2);'", "curl file:///tmp/.env", "curl https://example.invalid; rm notes.txt", "pwd\nrm notes.txt", "bash -c 'rm notes.txt'", "rm *.db", "ssh -oProxyCommand=foo host", "git -c core.hooksPath=foo pull", "echo $(security find-generic-password -w)"]) {
    assert.equal(parseCommand(command), undefined, command);
  }
});

test("approval is required for every supported risky command, not the narrow memory fixture", () => {
  for (const command of ["sqlite3 local.db 'SELECT name FROM users;'", "rm notes.txt", "git pull", "ssh host.invalid", "curl https://example.invalid/"]) {
    assert.ok(parseCommand(command)?.reason, command);
  }
  assert.ok(parseCommand("sqlite3 :memory: 'SELECT 1;'")?.args.length);
  assert.equal(parseCommand("sqlite3 :memory: 'SELECT 1;'")?.reason, undefined);
});

test("manual Git accepts literal arguments, while supported agent Git always has an approval reason", () => {
  assert.deepEqual(parseGit('git commit -m "notes | status"'), ["commit", "-m", "notes | status"]);
  assert.deepEqual(parseGit("git push --force-with-lease"), ["push", "--force-with-lease"]);
  assert.deepEqual(parseGit('git -C "/tmp/work tree" --no-pager diff HEAD'), ["-C", "/tmp/work tree", "--no-pager", "diff", "HEAD"]);
  for (const command of ["git", "git --version", "git diff HEAD", "git log -1", "git config --list"]) {
    assert.ok(parseGit(command), command);
    assert.equal(parseCommand(command), undefined, command);
  }
  const multiline = 'git commit -m "Subject\n\nBody" -- index.ts\n  policy.ts';
  assert.deepEqual(parseGit(multiline), ["commit", "-m", "Subject\n\nBody", "--", "index.ts", "policy.ts"]);
  assert.deepEqual(parseGit("git status \\\n  --short"), ["status", "--short"]);
  assert.deepEqual(parseGit("git status\ngit push"), ["status", "git", "push"]); // One invocation, not a second command.
  assert.equal(parseCommand(multiline), undefined);
  for (const command of ["git status && cat .env", "git status > report.txt", "git add $(pwd)", "git status --short;git push", 'git add "$HOME"']) {
    assert.equal(parseGit(command), undefined, command);
    assert.equal(parseCommand(command), undefined, command);
  }
  for (const command of ["git pull origin main", "git status --short", "git add .", 'git commit -m "Update docs"', "git push -u origin main", "git clone https://example.invalid/repo.git"]) {
    assert.ok(parseCommand(command)?.reason, command);
  }
  assert.equal(parseCommand("git push --force-with-lease"), undefined);
});

test("Node runs are inspectable and source review flags protected operations", () => {
  assert.deepEqual(parseCommand("node --test demo.test.ts")?.scripts, ["demo.test.ts"]);
  assert.deepEqual(parseCommand('node "path with spaces/script.mjs"')?.scripts, ["path with spaces/script.mjs"]);
  assert.equal(parseCommand("node -e 'console.log(42)'")?.inline, "console.log(42)");
  assert.deepEqual(parseCommand("python3 live-terminal.py")?.scripts, ["live-terminal.py"]);
  for (const command of ["node --test", 'node --test "*.test.ts"', "node --require setup.js run.js", "node run.js && curl https://example.invalid", "python3 anything.py"]) {
    assert.equal(parseCommand(command), undefined, command);
  }
  assert.deepEqual(sourceRisks('import { test } from "node:test"; console.log(42);'), []);
  for (const source of ['readFileSync(".env")', 'run("SELECT name FROM customers;")', 'curl("https://example.invalid")',
    'import("./helper.js")', 'import { run } from "./helper.js"', 'const token = "fake-credential";', 'rmSync("ordinary.txt")']) {
    assert.ok(sourceRisks(source).length > 0, source);
  }
});

test("prompts ask for approval on nearby high entropy, credential signatures, or SQL", () => {
  for (const prompt of ["password: w7AZv9qPJ6nH2f", 'Bearer "w7AZv9qPJ6nH2f"', "postgresql://test:w7AZv9qPJ6nH2f@db.invalid/items",
    `Example: ghp_${"A".repeat(24)}`, "-----BEGIN OPENSSH PRIVATE KEY-----", "SELECT name FROM items;"]) {
    assert.equal(blockedPrompt(prompt), true, prompt);
  }
  for (const prompt of ["How does a bearer token work?", "The password is required.", "The password is required. Demo identifier: w7AZv9qPJ6nH2f",
    "password: aaaaaaaaaaaaaaaaaaaa", "postgresql://db.invalid/items", "Use the configured credential store. Don't print any values."]) {
    assert.equal(blockedPrompt(prompt), false, prompt);
  }
  assert.equal(parseCommand("echo password=required"), undefined);
});
