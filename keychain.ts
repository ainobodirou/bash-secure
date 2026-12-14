import { execFile } from "node:child_process";
import { request } from "node:https";
import { promisify } from "node:util";

async function lookup(service: string, account: string, signal: AbortSignal) {
  const { stdout } = await promisify(execFile)("/usr/bin/security", ["find-generic-password", "-s", service, "-a", account, "-w"], {
    signal, maxBuffer: 8 * 1024, encoding: "utf8",
  });
  return stdout.replace(/\r?\n$/, "");
}

function getStatus(url: URL, token: string, signal: AbortSignal): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request(url, { signal, rejectUnauthorized: true, headers: { Authorization: `Bearer ${token}` } }, (res) => {
      resolve(res.statusCode ?? 0);
      // Do not expose a body or redirect target that might reflect the credential.
      res.destroy();
    });
    req.once("error", reject);
    req.end();
  });
}

export async function keychainGet(url: URL, account: string, signal: AbortSignal, read = lookup, get = getStatus): Promise<number> {
  if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new Error("bash-secure: Invalid Keychain HTTPS destination.");
  try {
    signal.throwIfAborted();
    const token = await read(`bash-secure:${url.origin}`, account, signal);
    if (!/^[A-Za-z0-9._~+/-]+=*$/.test(token) || /[\r\n]/.test(token)) throw new Error();
    signal.throwIfAborted();
    return await get(url, token, signal);
  } catch {
    // Native errors may carry subprocess stdout or request detail. Never forward them.
    throw new Error("bash-secure: Keychain lookup or authenticated HTTPS request failed.");
  }
}
