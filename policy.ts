// shortcut: plaintext credential and backup recognition is heuristic; use OS isolation for a security boundary.
const sensitive = /(?:^|[^\w.-])(?:\.env(?:[._-][\w.-]+|rc)?|\.?config(?:urations?)?(?:[._-][\w.-]+)?|settings(?:[._-][\w.-]+)|(?:secrets?|credentials?)(?:[._-][\w.-]+)?|\.ssh|\.aws|\.npmrc|\.netrc|\.gitconfig|\.git-credentials|\.gitmodules|\.gitattributes|keychains|[\w.-]+\.keychain(?:-db)?|auth\.json|id_(?:rsa|ed25519)|[\w.-]+\.(?:pem|key|p12))(?![\w.-])/i;
const database = /\.(?:db(?:3)?|sqlite(?:3)?)(?:-(?:wal|shm|journal))?(?=$|[/\\])/i;
const backup = /(?:^|[/\\._-])(?:backups?|dumps?)(?=$|[/\\._-])|(?:\.(?:bak|bkp|backup|dump|old|orig|sql)(?:\.(?:gz|xz|zip|bz2|zst))?|~)(?=$|[/\\])/i;
const connection = /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|mssql|sqlserver|oracle):\/\/[^\s]+|\b(?:jdbc:[\w:]+:|(?:connection[_ -]?string|database[_ -]?url|dsn)["']?\s*[:=]\s*)\S+|\b(?:server|host|data source)\s*=\s*[^;\r\n]+;\s*(?:database|initial catalog|user id|uid)\s*=|\bhost\s*=\s*\S+\s+(?:port\s*=\s*\d+\s+)?(?:dbname|user)\s*=/i;
const credentials = /\b(?:[\w-]*(?:password|passwd|passphrase|secret|token)|api[_ -]?key|private[_ -]?key)["']?\s*(?:[:=]|\bis\b)\s*\S|--(?:password|passwd|api-key|token|secret)\s+\S|\bbearer\s+\S+|\b[a-z][\w+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/i;
const credentialSignature = /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{20,})\b/i;
const labelledValue = /(?:\b(?:[\w-]*(?:password|passwd|passphrase|secret|token)|api[_ -]?key|private[_ -]?key)["']?\s*(?:[:=]|\bis\b)\s*|(?:--(?:password|passwd|api-key|token|secret)|\bbearer)\s+)["'`]?([^\s"'`,;<>]+)/gi;
const urlPassword = /\b[a-z][\w+.-]*:\/\/[^\s/:@]+:([^\s/@]+)@/gi;
const sql = /\b(?:select\s+[^;]{1,2048}?\s+from\s+[\w"`\[]|select\s+(?:\d+|\*)\s*;|insert\s+into\s+\w+|update\s+\w+\s+set\b|delete\s+from\s+\w+|(?:drop|alter|create)\s+(?:table|database)\s+\w+|attach\s+database\b)/i;

// In this syntax --secret takes an alias, not a value supplied to the request.
const storedAliasFlag = /(\bcurl[ \t]+)--secret[ \t]+(?=[a-z0-9][a-z0-9_.-]{0,63}[ \t]+https:\/\/)/gi;

export function hasCredential(text: string): boolean {
  const input = text.replace(storedAliasFlag, "$1");
  return credentials.test(input) || credentialSignature.test(input) || connection.test(input);
}

function highEntropy(value: string): boolean {
  if (value.length < 12) return false;
  const counts = new Map<string, number>();
  const chars = Array.from(value);
  for (const char of chars) counts.set(char, (counts.get(char) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / chars.length;
    entropy -= p * Math.log2(p);
  }
  return entropy >= 3.3;
}

export function blockedPrompt(text: string): boolean {
  if (credentialSignature.test(text) || sql.test(text)) return true;
  const input = text.replace(storedAliasFlag, "$1");
  for (const pattern of [labelledValue, urlPassword]) {
    for (const [, value] of input.matchAll(pattern)) {
      if (highEntropy(value.replace(/[.!?]+$/, ""))) return true;
    }
  }
  return false;
}

export function protectedName(path: string): boolean {
  return sensitive.test(path) || database.test(path) || backup.test(path) || /(?:^|[/\\])\.git(?:[/\\]|$)/i.test(path);
}

export function sensitiveName(path: string): boolean {
  return sensitive.test(path);
}

type Action = {
  args: string[];
  gitDirectory?: string;
  reason?: string;
  file?: string;
  remove?: true;
  secret?: { url: URL; alias: string };
  scripts?: string[];
  inline?: string;
};

function literalArgs(raw: string, program: string): string[] | undefined {
  const command = raw.trim();
  if (!command.startsWith(program) || !/^[ \t\r\n]?$/.test(command[program.length] ?? "")) return;
  const args: string[] = [];
  // Line breaks between arguments never start a second process.
  const word = /(?:[ \t\r\n]|\\\r?\n)+(?:"([^"\\$`]*)"|'([^']*)'|([^\s'"\\$`|;&<>()]+))/y;
  word.lastIndex = program.length;
  while (word.lastIndex < command.length) {
    const match = word.exec(command);
    if (!match) return;
    args.push(match[1] ?? match[2] ?? match[3]);
  }
  return args;
}

export function parseGit(raw: string): string[] | undefined {
  if (raw.includes("\0") || hasCredential(raw)) return;
  return literalArgs(raw, "git");
}

export function parseManualDirectory(raw: string) {
  if (/[\r\n\x00]/.test(raw) || hasCredential(raw)) return;
  const verb = /^(cd|mkdir|rmdir)\b/.exec(raw.trim())?.[1];
  if (!verb) return;
  const words = literalArgs(raw, verb);
  if (!words) return;
  const recursive = verb === "mkdir" && words[0] === "-p";
  const args = recursive ? words.slice(1) : words;
  if (verb === "cd" && (!args.length || (args.length === 1 && args[0] === "-"))) return { verb, path: args[0], recursive };
  if (args.length === 1 && /^(?!-)[^*?\[\]{}]+$/.test(args[0])) return { verb, path: args[0], recursive };
}

const sourceFile = /^(?!-)[^*?\[\]{}]+\.(?:[cm]?[jt]s)$/i;

function developmentCommand(command: string): Action | undefined {
  const node = literalArgs(command, "node");
  if (node) {
    const [option, ...rest] = node;
    const args = ["node", ...node];
    if (node.length === 1 && ["--version", "-v"].includes(option)) return { args };
    if (["-e", "--eval"].includes(option) && rest.length === 1) return { args, inline: rest[0] };
    if (option === "--test" && rest.length && rest.every((path) => sourceFile.test(path))) return { args, scripts: rest };
    if (sourceFile.test(option ?? "")) return { args, scripts: [option] };
  }
  const python = literalArgs(command, "python3");
  if (python?.length === 1 && /(?:^|[/\\])live-terminal\.py$/.test(python[0])) {
    return { args: ["python3", "-I", python[0]], scripts: python };
  }
}

// shortcut: scans source text, not what it loads or does at runtime; use process isolation to enforce those actions.
export function sourceRisks(source: string): string[] {
  const risks: string[] = [];
  if (hasCredential(source) || blockedPrompt(source)) risks.push("possible credentials or SQL");
  if (source.split(/[\s'"`,;=()[\]{}]+/).some(protectedName)) risks.push("protected-file reference");
  if (/\b(?:curl|fetch|wget|ssh|https?|net|tls|XMLHttpRequest|WebSocket|sqlite3?|psql|mysql|child_process|subprocess)\b|\b(?:exec(?:File)?(?:Sync)?|spawn(?:Sync)?|unlink(?:Sync)?|rmdir(?:Sync)?|rm(?:Sync)?)\s*\(|\bprocess\.env\b/i.test(source)) {
    risks.push("network, database, subprocess, deletion, or environment access");
  }
  const modules = source.matchAll(/\b(?:from\s*|import\s*)(["'])([^"']+)\1/g);
  if (/\b(?:require|import|eval|Function)\s*\(/.test(source) || Array.from(modules).some(([, , module]) => !/^node:(?:assert(?:\/strict)?|test|path|url|util)$/.test(module))) {
    risks.push("unreviewed imports or dynamic code");
  }
  return risks;
}

export function supportedAgentGit([command, ...args]: string[]): boolean {
  switch (command) {
    case "pull": {
      const positional = args[0] === "--ff-only" ? args.slice(1) : args;
      return positional.length === 0 || (positional.length === 2 && positional.every((arg) => /^[\w][\w./-]*$/.test(arg)));
    }
    case "status": return args.every((arg) => ["--short", "-s", "--branch", "-b", "--porcelain"].includes(arg));
    case "add": return args.length > 0 && args.every((arg, i) =>
      (i === 0 && ["--", "--all", "-A"].includes(arg)) || /^[\w.][\w./ -]*$/.test(arg));
    case "commit": return args.length === 2 && args[0] === "-m" && !!args[1].trim();
    case "push": {
      const positional = ["-u", "--set-upstream"].includes(args[0]) ? args.slice(1) : args;
      return positional.length <= 2 && positional.every((arg) => /^[\w][\w./-]*$/.test(arg));
    }
    case "clone": return (args.length === 1 || args.length === 2) &&
      /^(?:https:\/\/[^\s]+|ssh:\/\/[^\s]+|[\w.-]+@[\w.-]+:[\w./-]+|[\w./-]+)$/.test(args[0]) && !args[0].startsWith("-") &&
      (args.length === 1 || /^[\w][\w.-]*$/.test(args[1]));
    default: return false;
  }
}

// Parse only literal supported forms; nothing here is executed through a shell.
export function parseCommand(raw: string): Action | undefined {
  if (/[\r\n\x00]/.test(raw) || hasCredential(raw)) return;
  const command = raw.trim();
  if (command === "pwd") return { args: [command] };
  const ls = literalArgs(command, "ls");
  if (ls) {
    const paths = ls[0] === "-a" ? ls.slice(1) : ls;
    if (paths.length === 0 || (paths.length === 1 && /^(?!-)[^*?\[\]{}]+$/.test(paths[0]))) return { args: ["ls", ...ls] };
  }
  const pi = literalArgs(command, "pi");
  if (pi) {
    const [verb, source, scope] = pi;
    const packageSource = /^(?:npm:(?:@[\w.-]+\/)?[a-z\d][\w.-]*(?:@[\w.^~+-]+)?|(?:git:(?:https:\/\/)?|https:\/\/)[a-z\d][\w.-]*\/\S+)$/i;
    if (verb === "update" && (
      (pi.length === 2 && (source === "--extensions" || packageSource.test(source))) ||
      (pi.length === 3 && source === "--extension" && packageSource.test(scope)))) {
      return { args: ["pi", ...pi], reason: "Update Pi packages (may run package code)" };
    }
    if (verb === "install" && packageSource.test(source) && (pi.length === 2 || (pi.length === 3 && ["--local", "-l"].includes(scope)))) {
      return { args: ["pi", ...pi], reason: "Install Pi package (may run package code)" };
    }
  }
  const git = parseGit(command);
  if (git) {
    const [flag, directory] = git;
    if (flag !== "-C" && supportedAgentGit(git)) return { args: ["git", ...git], reason: `Git ${git[0]}` };
    if (flag === "-C" && directory && /^(?!-)[^*?\[\]{}]+$/.test(directory) && supportedAgentGit(git.slice(2))) {
      return { args: ["git", ...git.slice(2)], gitDirectory: directory, reason: `Git ${git[2]}` };
    }
  }
  const development = developmentCommand(command);
  if (development) return development;
  const curl = /^curl[ \t]+(?:(?:--secret|--keychain)[ \t]+([a-z0-9][a-z0-9_.-]{0,63})[ \t]+)?(https?:\/\/[^\s'"`$\\|;&<>]+)$/i.exec(command);
  if (curl) {
    try {
      const [, alias, rawUrl] = curl;
      const url = new URL(rawUrl);
      if (url.username || url.password) return;
      if (alias) {
        if (url.protocol !== "https:" || url.hash) return;
        return { args: [], secret: { url, alias }, reason: `Stored bearer token for ${url.origin}` };
      }
      return { args: ["curl", "-q", "--globoff", "--proto", "=http,https", "--", rawUrl], reason: "HTTP GET" };
    } catch { return; }
  }
  const ssh = /^ssh(?:[ \t]+-p[ \t]+([0-9]{1,5}))?[ \t]+((?:[\w.-]+@)?[a-z0-9][a-z0-9.-]*)$/i.exec(command);
  if (ssh && (!ssh[1] || (+ssh[1] > 0 && +ssh[1] <= 65535))) {
    return { args: ["ssh", "-F", "/dev/null", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=5", "-T", ...(ssh[1] ? ["-p", ssh[1]] : []), "--", ssh[2]], reason: "SSH connection" };
  }
  const remove = /^rm(?:[ \t]+-f)?(?:[ \t]+--)?[ \t]+((?:\.\/)?[a-z0-9_.][a-z0-9_./-]*)$/i.exec(command);
  if (remove) return { args: [], file: remove[1], remove: true, reason: "Remove a file" };
  const query = /^sqlite3(?:[ \t]+-readonly)?(?:[ \t]+-init[ \t]+\/dev\/null)?[ \t]+(:memory:|(?:\.\/)?[a-z0-9_.][a-z0-9_./-]*)[ \t]+(['"])(SELECT[ \t]+(?:[0-9]+|(?:\*|[a-z_]\w*(?:[ \t]*,[ \t]*[a-z_]\w*)*)[ \t]+FROM[ \t]+[a-z_]\w*(?:[ \t]+LIMIT[ \t]+[0-9]+)?);?)\2$/i.exec(command);
  if (query) {
    const [, file, , sqlText] = query;
    if (file === ":memory:") {
      if (/^SELECT[ \t]+[0-9]+;?$/i.test(sqlText)) return { args: ["sqlite3", "-init", "/dev/null", file, sqlText] };
      return;
    }
    return { args: ["sqlite3", "-readonly", "-init", "/dev/null", file, sqlText], reason: "Read-only SQLite query", file };
  }
}
