import { execFile } from "node:child_process";
import { request } from "node:https";
import { win32 } from "node:path";
import { promisify } from "node:util";

// Only the target name crosses into the fixed helper; it is never evaluated as PowerShell code.
const windowsLookup = Buffer.from(`
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class BashSecureCredential {
    [StructLayout(LayoutKind.Sequential)]
    struct Credential {
        public uint Flags, Type;
        public IntPtr TargetName, Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint BlobSize;
        public IntPtr Blob;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);

    [DllImport("advapi32.dll")]
    static extern void CredFree(IntPtr credential);

    public static string Read(string target) {
        IntPtr ptr;
        if (!CredRead(target, 1, 0, out ptr)) throw new InvalidOperationException("Credential lookup failed");
        try {
            var value = (Credential)Marshal.PtrToStructure(ptr, typeof(Credential));
            if (value.Blob == IntPtr.Zero || value.BlobSize == 0 || value.BlobSize > 2560 || value.BlobSize % 2 != 0)
                throw new InvalidOperationException("Invalid credential blob");
            return Marshal.PtrToStringUni(value.Blob, (int)value.BlobSize / 2);
        } finally { CredFree(ptr); }
    }
}
'@
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::Write([BashSecureCredential]::Read($env:BASH_SECURE_CREDENTIAL_TARGET))
`, "utf16le").toString("base64");

export function credentialCommand(origin: string, alias: string, platform = process.platform, systemRoot = process.env.SystemRoot) {
  const service = `bash-secure:${origin}`;
  if (platform === "darwin") {
    return { file: "/usr/bin/security", args: ["find-generic-password", "-s", service, "-a", alias, "-w"] };
  }
  if (platform === "win32" && systemRoot && win32.isAbsolute(systemRoot)) {
    return {
      file: win32.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
      args: ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", windowsLookup],
      env: { ...process.env, BASH_SECURE_CREDENTIAL_TARGET: `${service}/${alias}` },
    };
  }
  throw new Error("Credential store unavailable");
}

async function lookup(origin: string, alias: string, signal: AbortSignal) {
  const { file, args, env } = credentialCommand(origin, alias);
  const { stdout } = await promisify(execFile)(file, args, { env, signal, maxBuffer: 8 * 1024, encoding: "utf8", windowsHide: true });
  return process.platform === "win32" ? stdout.replace(/\0$/, "") : stdout.replace(/\r?\n$/, "");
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

export async function secretGet(url: URL, alias: string, signal: AbortSignal, read = lookup, get = getStatus): Promise<number> {
  if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new Error("bash-secure: Invalid credential HTTPS destination.");
  try {
    signal.throwIfAborted();
    const token = await read(url.origin, alias, signal);
    if (!/^[A-Za-z0-9._~+/-]+=*$/.test(token) || /[\r\n]/.test(token)) throw new Error();
    signal.throwIfAborted();
    return await get(url, token, signal);
  } catch {
    // Native errors may carry subprocess stdout or request detail. Never forward them.
    throw new Error("bash-secure: Credential lookup or authenticated HTTPS request failed.");
  }
}
