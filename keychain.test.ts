import assert from "node:assert/strict";
import { test } from "node:test";
import { keychainGet } from "./keychain.ts";
import { parseCommand } from "./policy.ts";

const endpoint = new URL("https://api.example.invalid:8443/check");
const signal = new AbortController().signal;

test("the guarded command accepts a Keychain reference, not a credential or insecure destination", () => {
  const action = parseCommand(`curl --keychain integrations ${endpoint}`);
  assert.deepEqual(action?.keychain, { account: "integrations", url: endpoint });
  assert.ok(action?.reason?.includes(endpoint.origin));
  for (const command of ["curl --keychain integrations http://api.example.invalid/", "curl --keychain integrations https://user:token@api.example.invalid/", "curl --keychain integrations https://api.example.invalid/#fragment", "security find-generic-password -s example -w"]) {
    assert.equal(parseCommand(command), undefined, command);
  }
});

test("the mock Keychain token is bound to the exact HTTPS origin and only the status returns", async () => {
  const token = "fake.bearer-token";
  let requests = 0;
  const status = await keychainGet(endpoint, "integrations", signal, async (service, account, lookupSignal) => {
    assert.equal(service, "bash-secure:https://api.example.invalid:8443");
    assert.equal(account, "integrations");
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
  const never = async () => assert.fail("unexpected request");
  const failed = /^Error: bash-secure: Keychain lookup or authenticated HTTPS request failed\.$/;
  await assert.rejects(keychainGet(endpoint, "integrations", AbortSignal.abort(), never, never), failed);
  await assert.rejects(keychainGet(endpoint, "integrations", signal, async () => "fake-token\n", never), failed);
  await assert.rejects(keychainGet(endpoint, "integrations", signal, async () => { throw new Error("private fake-token data"); }, never), failed);
  await assert.rejects(keychainGet(endpoint, "integrations", signal, async () => "fake-token", async () => { throw new Error("private fake-token data"); }), failed);
});
