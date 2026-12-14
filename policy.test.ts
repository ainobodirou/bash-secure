import assert from "node:assert/strict";
import { test } from "node:test";
import { blockedPrompt, parseCommand, parseGit, protectedName } from "./policy.ts";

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
  for (const command of ["git status && cat .env", "git status > report.txt", "git add $(pwd)", "git status\ngit push", "git status --short;git push", 'git add "$HOME"']) {
    assert.equal(parseGit(command), undefined, command);
    assert.equal(parseCommand(command), undefined, command);
  }
  for (const command of ["git pull origin main", "git status --short", "git add .", 'git commit -m "Update docs"', "git push -u origin main", "git clone https://example.invalid/repo.git"]) {
    assert.ok(parseCommand(command)?.reason, command);
  }
  assert.equal(parseCommand("git push --force-with-lease"), undefined);
});

test("raw passwords, tokens, SQL, and database connection strings are withheld", () => {
  for (const prompt of ["password: synthetic-test", "Bearer synthetic-test", "postgresql://db.invalid/items", "connection string: Server=local;Database=items", "SELECT name FROM items;", "This came from a vault: password=synthetic-test"]) {
    assert.equal(blockedPrompt(prompt), true, prompt);
  }
  assert.equal(blockedPrompt("Use the configured credential store. Don't print any values."), false);
});
