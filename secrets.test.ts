import assert from "node:assert/strict";
import { test } from "node:test";
import { credentialCommand, secretGet } from "./secrets.ts";
import { blockedPrompt, parseCommand } from "./policy.ts";

const endpoint = new URL("https://api.example.invalid:8443/check");
const signal = new AbortController().signal;

test("the guarded command accepts an alias, not a credential or insecure destination", () => {
  for (const flag of ["--secret", "--keychain"]) {
    const command = `curl ${flag} integrations ${endpoint}`;
    const action = parseCommand(command);
    assert.deepEqual(action?.secret, { alias: "integrations", url: endpoint });
    assert.ok(action?.reason?.includes(endpoint.origin));
    assert.equal(blockedPrompt(`Run ${command}`), false);
  }
  assert.equal(blockedPrompt("Use --secret synthetic-value"), true);
  for (const command of ["curl --secret integrations http://api.example.invalid/", "curl --secret integrations https://user:token@api.example.invalid/", "curl --secret integrations https://api.example.invalid/#fragment", "curl --secret ghp_A1234567890123456789012345 https://api.example.invalid/", "security find-generic-password -s example -w"]) {
    assert.equal(parseCommand(command), undefined, command);
  }
});

test("platform adapters bind the alias to the exact origin", () => {
  const mac = credentialCommand(endpoint.origin, "integrations", "darwin");
  assert.equal(mac.file, "/usr/bin/security");
  assert.deepEqual(mac.args, ["find-generic-password", "-s", `bash-secure:${endpoint.origin}`, "-a", "integrations", "-w"]);
  const windows = credentialCommand(endpoint.origin, "integrations", "win32", "C:\\Windows");
  assert.equal(windows.file, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  assert.deepEqual(windows.args.slice(0, 4), ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"]);
  assert.equal(windows.env?.BASH_SECURE_CREDENTIAL_TARGET, `bash-secure:${endpoint.origin}/integrations`);
  const other = credentialCommand("https://other.invalid", "integrations", "win32", "C:\\Windows");
  assert.notEqual(windows.env?.BASH_SECURE_CREDENTIAL_TARGET, other.env?.BASH_SECURE_CREDENTIAL_TARGET);
  assert.deepEqual(windows.args, other.args);
  assert.throws(() => credentialCommand(endpoint.origin, "integrations", "linux"), /unavailable/);
});

test("the mock stored token is bound to the exact HTTPS origin and only the status returns", async () => {
  const token = "fake.bearer-token";
  let requests = 0;
  const status = await secretGet(endpoint, "integrations", signal, async (origin, alias, lookupSignal) => {
    assert.equal(origin, "https://api.example.invalid:8443");
    assert.equal(alias, "integrations");
    assert.equal(lookupSignal, signal);
    return token;
  }, async (url, bearer, requestSignal) => {
    assert.equal(url.href, endpoint.href);
    assert.equal(bearer, token);
    assert.equal(requestSignal, signal);
    requests++;
    return 302;
  });
  assert.equal(status, 302);
  assert.equal(requests, 1);
});

test("abort, invalid tokens, and lookup errors never issue requests or leak error details", async () => {
  let calls = 0;
  const never = async () => { calls++; throw new Error("unexpected call"); };
  const failed = /^Error: bash-secure: Credential lookup or authenticated HTTPS request failed\.$/;
  await assert.rejects(secretGet(endpoint, "integrations", AbortSignal.abort(), never, never), failed);
  await assert.rejects(secretGet(endpoint, "integrations", signal, async () => "fake-token\n", never), failed);
  await assert.rejects(secretGet(endpoint, "integrations", signal, async () => { throw new Error("private fake-token data"); }, never), failed);
  await assert.rejects(secretGet(endpoint, "integrations", signal, async () => "fake-token", async () => { throw new Error("private fake-token data"); }), failed);
  assert.equal(calls, 0);
});
