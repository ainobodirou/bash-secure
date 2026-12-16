import { createBashToolDefinition, type BashOperations, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import { execFile } from "node:child_process";
import { constants } from "node:fs";
import { access, lstat, mkdir, open, realpath, rmdir, unlink } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { blockedPrompt, hasCredential, parseCommand, parseGit, parseManualDirectory, protectedName, sensitiveName, sourceRisks } from "./policy.ts";
import { secretGet } from "./secrets.ts";

const deny = (reason: string) => `bash-secure: ${reason}.`;
const sqliteHeader = Buffer.from("SQLite format 3\0");
const gitExec = promisify(execFile);
const skillDir = dirname(fileURLToPath(import.meta.url));
const maxScriptBytes = 1024 * 1024;

async function reviewSource(name: string, cwd: string, program: string): Promise<string> {
  const root = await realpath(cwd);
  const path = resolve(root, name);
  const location = relative(root, path);
  const installed = await realpath(skillDir);
  if ((location === ".." || location.startsWith(`..${sep}`) || isAbsolute(location)) && dirname(path) !== installed) {
    throw new Error(deny("Scripts must be in the workspace or Bash Secure directory"));
  }
  if (program === "python3" && path !== join(installed, "live-terminal.py")) throw new Error(deny("Only the Bash Secure Python smoke test is supported"));
  // The installed credential tests contain mock data, not a credential store.
  if (protectedName(path) && path !== join(installed, "secrets.test.ts")) throw new Error(deny("Protected script path"));
  if (await realpath(path) !== path) throw new Error(deny("Cannot review a linked script"));
  const entry = await lstat(path);
  if (!entry.isFile() || entry.nlink !== 1 || entry.size > maxScriptBytes) throw new Error(deny("Script must be a regular file under 1 MiB"));
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const source = Buffer.alloc(maxScriptBytes + 1);
    const { bytesRead } = await handle.read(source, 0, source.length, 0);
    if (bytesRead !== entry.size || source.subarray(0, bytesRead).includes(0)) throw new Error(deny("Cannot review script as text"));
    return source.toString("utf8", 0, bytesRead);
  } finally {
    await handle.close();
  }
}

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

async function guardedGit([command, ...args]: string[], cwd: string, signal?: AbortSignal) {
  const env = { PATH: process.env.PATH, HOME: process.env.HOME, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0" };
  const run = async (...argv: string[]) => (await gitExec("git", ["--literal-pathspecs", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
    "-c", "protocol.ext.allow=never", "-c", "commit.gpgsign=false", "-c", "push.followTags=false", ...argv],
    { cwd, env, signal, timeout: 15_000, maxBuffer: 1024 * 1024 })).stdout;
  function paths(root: string, listing: string) {
    return listing.split("\0").filter(Boolean).map((file) => {
      const target = resolve(root, file);
      if (protectedName(target)) throw new Error(deny("Git operation touches a protected file"));
      return target;
    });
  }
  async function checkFiles(root: string, listing: string) {
    for (const path of paths(root, listing)) {
      const target = await canonicalTarget(path);
      const { stat, sqlite } = await inspectFile(target);
      if (path !== target || sqlite || (stat && (!stat.isFile() || stat.nlink !== 1))) {
        throw new Error(deny("Git operation touches a protected or unsupported file"));
      }
    }
  }
  try {
    if (command === "clone") {
      const [source, directory] = args;
      const name = directory ?? basename(source.replace(/\/$/, "").split(":").at(-1)!).replace(/\.git$/, "");
      if (!/^[\w][\w.-]*$/.test(name) || protectedName(name)) throw new Error(deny("Unsupported Git clone destination"));
      const existing = await lstat(resolve(cwd, name)).catch((error: NodeJS.ErrnoException) => {
        if (error.code !== "ENOENT") throw error;
      });
      if (existing) throw new Error(deny("Git clone requires a new destination"));
      await run("clone", "--no-checkout", "--", source, name);
      const files = await run("-C", name, "ls-tree", "-r", "--name-only", "-z", "HEAD");
      paths(resolve(cwd, name), files);
      return await run("-C", name, "reset", "--hard", "HEAD");
    }
    const config = (await run("config", "--local", "--no-includes", "--name-only", "--list", "-z")).split("\0");
    const githubHelper = "credential.https://github.com.helper";
    if (config.some((key) => key !== githubHelper && /^(?:include(?:if)?\.|filter\.|credential\.|url\.|core\.(?:sshcommand|gitproxy|worktree)$|extensions\.worktreeconfig$|remote\..+\.(?:uploadpack|receivepack|vcs)$)/i.test(key))) {
      throw new Error(deny("Git configuration requires review outside Pi"));
    }
    if (config.includes(githubHelper) && await run("config", "--local", "--no-includes", "--get-all", "-z", githubHelper) !== "!gh auth git-credential\0") {
      throw new Error(deny("Unsupported Git credential helper"));
    }
    const root = (await run("rev-parse", "--show-toplevel")).trim();
    if (command === "status") return await run("status", ...args);
    if (command === "add") {
      const list = ["ls-files", "--full-name", "--cached", "--others", "--exclude-standard", "-z", "--"];
      if (["-A", "--all"].includes(args[0]) && args.length === 1) await checkFiles(root, await run("-C", root, ...list));
      else await checkFiles(root, await run(...list, ...args.filter((arg) => !["--all", "-A", "--"].includes(arg))));
      return await run("add", ...args);
    }
    if (command === "commit") {
      paths(root, await run("diff", "--cached", "--name-only", "--no-renames", "-z", "--"));
      // Retain the user's Git identity without enabling global hooks, filters, or other Git config.
      const identity = await Promise.all(["user.name", "user.email"].map(async (key) => {
        const { stdout } = await gitExec("git", ["config", "--get", key], { cwd, signal, timeout: 5000 });
        return `${key}=${stdout.trim()}`;
      }));
      return await run("-c", identity[0], "-c", identity[1], "commit", ...args);
    }
    if (command === "push") {
      const upstream = ["-u", "--set-upstream"].includes(args[0]);
      const [remote = "origin", branch = (await run("branch", "--show-current")).trim()] = args.slice(upstream ? 1 : 0);
      if (!branch) throw new Error(deny("Git push requires a branch"));
      const ref = `refs/heads/${branch}`;
      paths(root, await run("log", "--format=", "--name-only", "-z", ref, "--"));
      return await run("push", ...(upstream ? ["--set-upstream"] : []), "--", remote, `${ref}:${ref}`);
    }
    const remoteBranch = args[0] === "--ff-only" ? args.slice(1) : args;
    await run("fetch", "--no-recurse-submodules", "--no-auto-gc", ...remoteBranch);
    const targetRef = remoteBranch.length ? "FETCH_HEAD" : "@{upstream}";
    const upstream = (await run("rev-parse", "--verify", `${targetRef}^{commit}`)).trim();
    if (!/^[0-9a-f]{40,64}$/.test(upstream)) throw new Error("Invalid upstream");
    const changed = await run("diff", "--no-ext-diff", "--no-textconv", "--name-only", "--no-renames", "-z", "HEAD", upstream, "--");
    await checkFiles(root, changed);
    return await run("merge", "--ff-only", "--no-autostash", "--no-overwrite-ignore", "--no-rerere-autoupdate", upstream);
  } catch (error) {
    // Git errors may embed URLs or other repository configuration. Do not copy them into the transcript.
    if ((error as Error).message.startsWith("bash-secure:")) throw error;
    throw new Error(deny(`Git ${command} failed`));
  }
}

function runCommand(program: string, args: string[], cwd: string, options: Parameters<BashOperations["exec"]>[2], checkOutput = false): ReturnType<BashOperations["exec"]> {
  const env = program === "node" ? { ...process.env } : undefined;
  if (env) {
    delete env.NODE_OPTIONS;
    delete env.NODE_PATH;
  }
  return new Promise((resolve, reject) => {
    const child = execFile(program, args, { cwd, env, encoding: "buffer", signal: options.signal,
      timeout: (options.timeout ?? 30) * 1000, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
      if (checkOutput && hasCredential(`${stdout}\n${stderr}`)) {
        options.onData(Buffer.from(deny("Git output withheld: possible credential")));
        resolve({ exitCode: 1 });
        return;
      }
      if (stdout.length) options.onData(stdout);
      if (stderr.length) options.onData(stderr);
      if (error && typeof error.code !== "number") reject(error);
      else resolve({ exitCode: typeof error?.code === "number" ? error.code : 0 });
    });
    child.stdin?.end();
  });
}

const display = (text: string) => JSON.stringify(text).replace(/[\p{Cf}\u007f-\u009f\u2028\u2029]/gu,
  (char) => `\\u{${char.codePointAt(0)!.toString(16)}}`);

export default function (pi: ExtensionAPI) {
  function showStatus(ctx: ExtensionContext, running: boolean) {
    if (ctx.mode !== "tui") return;
    const circle = running ? ctx.ui.theme.fg("accent", "●") : ctx.ui.theme.fg("dim", "○");
    ctx.ui.setStatus("bash-secure", `${circle} 🛡️ Bash Secure: ON`);
  }

  pi.on("session_start", (_event, ctx) => showStatus(ctx, false));
  pi.on("agent_start", (_event, ctx) => showStatus(ctx, true));
  pi.on("agent_end", (_event, ctx) => showStatus(ctx, false));
  pi.on("session_shutdown", (_event, ctx) => {
    if (ctx.mode === "tui") ctx.ui.setStatus("bash-secure", undefined);
  });

  const configuredTimeout = Number(process.env.BASH_SECURE_APPROVAL_MS);
  const timeout = Number.isSafeInteger(configuredTimeout) && configuredTimeout > 0 && configuredTimeout <= 60_000
    ? configuredTimeout : 30_000;
  let pending = Promise.resolve();

  function queue<T>(task: () => Promise<T>): Promise<T> {
    const decision = pending.then(task);
    pending = decision.then(() => {}, () => {});
    return decision;
  }

  async function allowOnce(ctx: ExtensionContext, title: string, signal = ctx.signal): Promise<boolean> {
    if (!ctx.hasUI || signal?.aborted) return false;
    const expires = performance.now() + timeout;
    const deadline = AbortSignal.timeout(timeout);
    const approvalSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;
    const choice = await ctx.ui.select(title, ["Deny", "Allow once"], { blockedKind: "permission", signal: approvalSignal, timeout });
    return choice === "Allow once" && !approvalSignal.aborted && performance.now() < expires;
  }

  async function checkManualCwd(cwd: string) {
    if (await realpath(cwd) !== cwd) throw new Error(deny("Manual directory changed; run cd again"));
  }

  function authorize(command: string, cwd: string, ctx: ExtensionContext, signal = ctx.signal, verifyManualCwd = false) {
    return queue(async (): Promise<BashOperations> => {
      signal?.throwIfAborted();
      if (verifyManualCwd) await checkManualCwd(cwd);
      const action = parseCommand(command);
      if (!action) throw new Error(deny("Protected or unsupported command"));
      if (action.gitDirectory) {
        const path = resolve(cwd, action.gitDirectory);
        if (protectedName(path) || hasCredential(path)) throw new Error(deny("Protected Git directory"));
        cwd = await realpath(path);
        if (protectedName(cwd) || hasCredential(cwd) || !(await lstat(cwd)).isDirectory()) {
          throw new Error(deny("Protected or unsupported Git directory"));
        }
      }
      if (action.secret && process.platform !== "darwin" && process.platform !== "win32") {
        throw new Error(deny("Stored credentials are supported only on macOS and native Windows"));
      }
      const path = action.file && await shellFile(action.file, cwd, action.remove);
      const files = action.scripts ?? [];
      const readSources = () => Promise.all(files.map((file) => reviewSource(file, cwd, action.args[0])));
      const sources = files.length ? await readSources() : [];
      const risks = [...new Set([action.inline ?? "", ...sources].flatMap(sourceRisks))];
      const reason = action.reason ?? (risks.length ? `Source review flagged ${risks.join("; ")}` : undefined);
      if (reason) {
        if (!ctx.hasUI) throw new Error(deny("Interactive approval required"));
        const shownCommand = action.inline !== undefined ? "node --eval (inline source withheld)" : display(command);
        if (!await allowOnce(ctx, `bash-secure: ${reason}\nWorking directory: ${display(cwd)}\nCommand: ${shownCommand}`, signal)) {
          throw new Error(deny("Cancelled or not approved"));
        }
      }
      return { async exec(_command, _cwd, options) {
        // Ignore Pi's shell prefix: execute only the literal argument vector that was reviewed.
        options.signal?.throwIfAborted();
        if (action.file) await shellFile(action.file, cwd, action.remove);
        if (files.length && (await readSources()).some((source, i) => source !== sources[i])) {
          throw new Error(deny("Script changed after review; rerun the command"));
        }
        options.signal?.throwIfAborted();
        if (action.remove) {
          await unlink(path!);
          return { exitCode: 0 };
        }
        if (action.secret) {
          const deadline = AbortSignal.timeout((options.timeout ?? 30) * 1000);
          const signal = options.signal ? AbortSignal.any([options.signal, deadline]) : deadline;
          const { url, alias } = action.secret;
          const status = await secretGet(url, alias, signal);
          options.onData(Buffer.from(`HTTP ${status} (response body withheld)\n`));
          return { exitCode: status >= 200 && status < 300 ? 0 : 1 };
        }
        const [program, ...args] = action.args;
        if (program === "ls") {
          const all = args[0] === "-a";
          const path = resolve(cwd, args[all ? 1 : 0] ?? ".");
          if (protectedName(path)) throw new Error(deny("Protected directory"));
          const target = await realpath(path);
          if (protectedName(target) || !(await lstat(target)).isDirectory()) throw new Error(deny("Protected or unsupported directory"));
          return runCommand(program, ["-q", ...(all ? ["-a"] : []), "--", target], cwd, options);
        }
        if (program === "git") {
          if (action.gitDirectory && await realpath(cwd) !== cwd) throw new Error(deny("Git directory changed after approval"));
          options.onData(Buffer.from(await guardedGit(args, cwd, options.signal)));
          return { exitCode: 0 };
        }
        if (program === "sqlite3") {
          args.unshift("-safe");
          if (path) args[4] = path;
        }
        return runCommand(program, args, cwd, options);
      } };
    });
  }

  const bash = createBashToolDefinition(process.cwd());
  pi.registerTool({
    ...bash,
    description: "Run a literal guarded command: pwd, ls [-a] [DIR], rm FILE, read-only sqlite3 FILE 'SELECT ...', git [-C DIR] pull/status/add/commit/push/clone (approval required), pi update --extensions or pi update/install SOURCE (npm:/git:/HTTPS, approval required), ssh HOST, curl URL, curl --secret ALIAS HTTPS_URL (macOS/Windows, status only), or source-reviewed Node scripts/tests and the Bash Secure Python smoke test. No shell expansion, pipes, or redirects.",
    async execute(id, params, signal, onUpdate, ctx) {
      const operations = await authorize(params.command, ctx.cwd, ctx, signal);
      return createBashToolDefinition(ctx.cwd, { operations, exposeSessionEnvironment: false }).execute(id, params, signal, onUpdate, ctx);
    },
  });

  // Keep manual navigation separate from Pi's project trust and the agent's working directory.
  let manualCwd: string | undefined;
  let previousCwd: string | undefined;
  pi.on("user_bash", async (event, ctx) => {
    // Returning a result would make Pi record the original command, including the credential.
    if (hasCredential(event.command)) throw new Error(deny("Manual command withheld: possible credential"));
    const cwd = manualCwd ?? event.cwd;
    const directory = parseManualDirectory(event.command);
    if (directory) {
      const { verb, path: requested, recursive } = directory;
      try {
        const name = requested === "-" ? previousCwd : requested ?? homedir();
        if (!name) throw new Error(deny("No previous manual directory"));
        const path = resolve(cwd, name === "~" || name.startsWith("~/") ? join(homedir(), name.slice(1)) : name);
        if (protectedName(path) || hasCredential(path)) throw new Error(deny("Protected directory"));
        const target = await (verb === "mkdir" ? canonicalTarget(path) : realpath(path));
        if (protectedName(target) || hasCredential(target)) throw new Error(deny("Protected directory"));
        if (verb === "cd") {
          if (!(await lstat(target)).isDirectory()) throw new Error(deny("Not a directory"));
          await access(target, constants.X_OK);
          previousCwd = cwd;
          manualCwd = target;
        } else if (verb === "mkdir") await mkdir(path, { recursive });
        else {
          if (target === await realpath(cwd)) throw new Error(deny("Cannot remove the current directory"));
          await rmdir(path);
        }
        return { result: { output: verb === "cd" ? `${target}\n` : "", exitCode: 0, cancelled: false, truncated: false } };
      } catch (error) {
        const failure = error as NodeJS.ErrnoException;
        return { result: { output: failure.code ? `${verb}: ${failure.code}` : failure.message, exitCode: 1, cancelled: false, truncated: false } };
      }
    }
    const git = parseGit(event.command);
    try {
      if (git) {
        if (manualCwd) await checkManualCwd(cwd);
        return { operations: { exec: (_command, _cwd, options) => runCommand("git", git, cwd, options, true) } };
      }
      return { operations: await authorize(event.command, cwd, ctx, ctx.signal, manualCwd !== undefined) };
    } catch (error) {
      return { result: { output: (error as Error).message, exitCode: undefined, cancelled: true, truncated: false } };
    }
  });

  pi.on("input", async (event, ctx) => {
    if (!blockedPrompt(event.text)) return;
    const signal = ctx.signal;
    const approved = await queue(() => allowOnce(ctx,
      "bash-secure: Possible credential or raw SQL. Send the original prompt to the model? It may be saved in session history.",
      signal,
    )).catch(() => false);
    if (approved) return;
    ctx.ui.notify(deny("Prompt withheld; cancelled or not approved"), "warning");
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
