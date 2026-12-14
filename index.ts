import { createBashToolDefinition, type BashOperations, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import { execFile } from "node:child_process";
import { lstat, open, realpath, unlink } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { blockedPrompt, hasCredential, parseCommand, protectedName, sensitiveName } from "./policy.ts";
import { keychainGet } from "./keychain.ts";

const deny = (reason: string) => `bash-secure: ${reason}.`;
const sqliteHeader = Buffer.from("SQLite format 3\0");
const gitExec = promisify(execFile);

async function canonicalTarget(path: string): Promise<string> {
  try {
    return await realpath(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT" || dirname(path) === path) throw error;
    // Do not mistake a dangling symlink for a new file.
    const entry = await lstat(path).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "ENOENT") throw error;
    });
    if (entry) throw error;
    return join(await canonicalTarget(dirname(path)), basename(path));
  }
}

async function inspectFile(path: string) {
  const stat = await lstat(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
  });
  if (!stat?.isFile()) return { stat, sqlite: false };
  const file = await open(path, "r");
  try {
    const header = Buffer.alloc(sqliteHeader.length);
    const { bytesRead } = await file.read(header, 0, header.length, 0);
    return { stat, sqlite: bytesRead === header.length && header.equals(sqliteHeader) };
  } finally {
    await file.close();
  }
}

async function shellFile(file: string, cwd: string, removing?: true) {
  const root = await realpath(cwd);
  const path = resolve(root, file);
  const local = relative(root, path);
  if (!local || local === ".." || local.startsWith("../") || isAbsolute(local) || path !== await realpath(path)) {
    throw new Error(deny("Only regular files inside the working directory are supported"));
  }
  if (sensitiveName(path) || (removing && protectedName(path))) throw new Error(deny("Protected file"));
  const { stat, sqlite } = await inspectFile(path);
  if (!stat?.isFile() || stat.nlink !== 1 || (removing ? sqlite : !sqlite)) throw new Error(deny("Protected or unsupported file"));
  return path;
}

async function guardedPull(args: string[], cwd: string, signal?: AbortSignal) {
  const env = { PATH: process.env.PATH, HOME: process.env.HOME, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0" };
  const run = async (...argv: string[]) => (await gitExec("git", [...args, "-c", "core.fsmonitor=false", ...argv],
    { cwd, env, signal, timeout: 15_000, maxBuffer: 1024 * 1024 })).stdout;
  try {
    const config = await run("config", "--local", "--no-includes", "--name-only", "--list", "-z");
    if (config.split("\0").some((key) => /^(?:include(?:if)?\.|filter\.|credential\.|url\.|core\.(?:sshcommand|gitproxy|worktree)$|remote\..+\.(?:uploadpack|receivepack|vcs)$)/i.test(key))) {
      throw new Error(deny("Git configuration requires review outside Pi"));
    }
    const root = (await run("rev-parse", "--show-toplevel")).trim();
    await run("fetch", "--no-recurse-submodules", "--no-auto-gc");
    const upstream = (await run("rev-parse", "--verify", "@{upstream}^{commit}")).trim();
    if (!/^[0-9a-f]{40,64}$/.test(upstream)) throw new Error("Invalid upstream");
    const changed = await run("diff", "--no-ext-diff", "--no-textconv", "--name-only", "--no-renames", "-z", "HEAD", upstream, "--");
    for (const file of changed.split("\0").filter(Boolean)) {
      const path = resolve(root, file);
      if (protectedName(path)) throw new Error(deny("Git update touches a protected file"));
      const target = await canonicalTarget(path);
      const { stat, sqlite } = await inspectFile(target);
      if (path !== target || sqlite || (stat && (!stat.isFile() || stat.nlink !== 1))) {
        throw new Error(deny("Git update touches a protected or unsupported file"));
      }
    }
    return await run("merge", "--ff-only", "--no-autostash", "--no-overwrite-ignore", "--no-rerere-autoupdate", upstream);
  } catch (error) {
    // Git errors may embed URLs or other repository configuration. Do not copy them into the transcript.
    if ((error as Error).message.startsWith("bash-secure:")) throw error;
    throw new Error(deny("Git fetch or fast-forward failed"));
  }
}

const display = (text: string) => JSON.stringify(text).replace(/[\p{Cf}\u007f-\u009f\u2028\u2029]/gu,
  (char) => `\\u{${char.codePointAt(0)!.toString(16)}}`);

export default function (pi: ExtensionAPI) {
  const configuredTimeout = Number(process.env.BASH_SECURE_APPROVAL_MS);
  const timeout = Number.isSafeInteger(configuredTimeout) && configuredTimeout > 0 && configuredTimeout <= 60_000
    ? configuredTimeout : 30_000;
  let pending = Promise.resolve();

  function authorize(command: string, cwd: string, ctx: ExtensionContext, signal = ctx.signal) {
    const decision = pending.then(async (): Promise<BashOperations> => {
      signal?.throwIfAborted();
      const action = parseCommand(command);
      if (!action) throw new Error(deny("Protected or unsupported command"));
      const path = action.file && await shellFile(action.file, cwd, action.remove);
      if (action.reason) {
        if (!ctx.hasUI) throw new Error(deny("Interactive approval required"));
        const deadline = AbortSignal.timeout(timeout);
        const approvalSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;
        const expires = performance.now() + timeout;
        const choice = await ctx.ui.select(
          `bash-secure: ${action.reason}\nWorking directory: ${display(cwd)}\nCommand: ${display(command)}`,
          ["Deny", "Allow once"],
          { blockedKind: "permission", signal: approvalSignal, timeout },
        );
        if (choice !== "Allow once" || approvalSignal.aborted || performance.now() >= expires) {
          throw new Error(deny("Cancelled or not approved"));
        }
      }
      return { async exec(_command, _cwd, options) {
        // Ignore Pi's shell prefix: execute only the literal argument vector that was reviewed.
        options.signal?.throwIfAborted();
        if (action.file) await shellFile(action.file, cwd, action.remove);
        options.signal?.throwIfAborted();
        if (action.remove) {
          await unlink(path!);
          return { exitCode: 0 };
        }
        if (action.keychain) {
          const deadline = AbortSignal.timeout((options.timeout ?? 30) * 1000);
          const signal = options.signal ? AbortSignal.any([options.signal, deadline]) : deadline;
          const { url, account } = action.keychain;
          const status = await keychainGet(url, account, signal);
          options.onData(Buffer.from(`HTTP ${status} (response body withheld)\n`));
          return { exitCode: status >= 200 && status < 300 ? 0 : 1 };
        }
        const [program, ...args] = action.args;
        if (program === "git") {
          options.onData(Buffer.from(await guardedPull(args, cwd, options.signal)));
          return { exitCode: 0 };
        }
        if (program === "sqlite3") {
          args.unshift("-safe");
          if (path) args[4] = path;
        }
        return new Promise((resolve, reject) => {
          const child = execFile(program, args, { cwd, encoding: "buffer", signal: options.signal,
            timeout: (options.timeout ?? 30) * 1000, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
            if (stdout.length) options.onData(stdout);
            if (stderr.length) options.onData(stderr);
            if (error && typeof error.code !== "number") reject(error);
            else resolve({ exitCode: typeof error?.code === "number" ? error.code : 0 });
          });
          child.stdin?.end();
        });
      } };
    });
    pending = decision.then(() => {}, () => {});
    return decision;
  }

  const bash = createBashToolDefinition(process.cwd());
  pi.registerTool({
    ...bash,
    description: "Run a literal guarded command: pwd, ls, rm FILE, read-only sqlite3 FILE 'SELECT ...', git pull, ssh HOST, curl URL, or curl --keychain ACCOUNT HTTPS_URL (macOS, status only). No shell expansion, scripts, pipes, or redirects.",
    async execute(id, params, signal, onUpdate, ctx) {
      const operations = await authorize(params.command, ctx.cwd, ctx, signal);
      return createBashToolDefinition(ctx.cwd, { operations, exposeSessionEnvironment: false }).execute(id, params, signal, onUpdate, ctx);
    },
  });

  pi.on("user_bash", async (event, ctx) => {
    // Returning a result would make Pi record the original command, including the credential.
    if (hasCredential(event.command)) throw new Error(deny("Manual command withheld: possible credential"));
    try {
      return { operations: await authorize(event.command, event.cwd, ctx) };
    } catch (error) {
      return { result: { output: (error as Error).message, exitCode: undefined, cancelled: true, truncated: false } };
    }
  });

  pi.on("input", (event, ctx) => {
    if (!blockedPrompt(event.text)) return;
    ctx.ui.notify(deny("Prompt withheld; remove the credential, connection string, or raw SQL and resubmit"), "warning");
    return { action: "handled" };
  });

  pi.on("tool_call", async (event, ctx) => {
    const block = (reason: string) => ({ block: true, reason: deny(reason), terminate: true });
    if (event.toolName === "grep" || event.toolName === "powershell") return block("Unrestricted search or shell is disabled");
    if (!["read", "write", "edit"].includes(event.toolName)) return;
    if (typeof event.input.path !== "string") return block("Invalid file path");
    let path = event.input.path.replace(/^@/, "").replace(/[\u00a0\u2000-\u200a\u202f\u205f\u3000]/g, " ");
    try {
      if (path.startsWith("file://")) path = fileURLToPath(path);
      else if (path === "~" || path.startsWith("~/")) path = join(homedir(), path.slice(2));
      path = resolve(ctx.cwd, path);
      if (protectedName(path)) return block("Protected file");
      const target = await canonicalTarget(path);
      if (protectedName(target)) return block("Protected file");
      const { stat, sqlite } = await inspectFile(target);
      if (sqlite || (stat && (!stat.isFile() || stat.nlink !== 1)) || (!stat && event.toolName === "read")) {
        return block("Protected or unsupported file");
      }
    } catch {
      return block("Cannot verify the file path");
    }
  });
}
