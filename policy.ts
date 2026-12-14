// shortcut: plaintext credential and backup recognition is heuristic; use OS isolation for a security boundary.
const sensitive = /(?:^|[^\w.-])(?:\.env(?:[._-][\w.-]+|rc)?|\.?config(?:urations?)?(?:[._-][\w.-]+)?|settings(?:[._-][\w.-]+)|(?:secrets?|credentials?)(?:[._-][\w.-]+)?|\.ssh|\.aws|\.npmrc|\.netrc|\.gitconfig|\.git-credentials|\.gitmodules|\.gitattributes|keychains|[\w.-]+\.keychain(?:-db)?|auth\.json|id_(?:rsa|ed25519)|[\w.-]+\.(?:pem|key|p12))(?![\w.-])/i;
const database = /\.(?:db(?:3)?|sqlite(?:3)?)(?:-(?:wal|shm|journal))?(?=$|[/\\])/i;
const backup = /(?:^|[/\\._-])(?:backups?|dumps?)(?=$|[/\\._-])|(?:\.(?:bak|bkp|backup|dump|old|orig|sql)(?:\.(?:gz|xz|zip|bz2|zst))?|~)(?=$|[/\\])/i;
const connection = /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|mssql|sqlserver|oracle):\/\/[^\s]+|\b(?:jdbc:[\w:]+:|(?:connection[_ -]?string|database[_ -]?url|dsn)["']?\s*[:=]\s*)\S+|\b(?:server|host|data source)\s*=\s*[^;\r\n]+;\s*(?:database|initial catalog|user id|uid)\s*=|\bhost\s*=\s*\S+\s+(?:port\s*=\s*\d+\s+)?(?:dbname|user)\s*=/i;
const credentials = /\b(?:[\w-]*(?:password|passwd|passphrase|secret|token)|api[_ -]?key|private[_ -]?key)["']?\s*(?:[:=]|\bis\b)\s*\S|--(?:password|passwd|api-key|token|secret)\s+\S|\bbearer\s+\S+|\b[a-z][\w+.-]*:\/\/[^\s/:@]+:[^\s/@]+@|-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{20,})\b/i;
const sql = /\b(?:select\s+[^;]{1,2048}?\s+from\s+[\w"`\[]|select\s+(?:\d+|\*)\s*;|insert\s+into\s+\w+|update\s+\w+\s+set\b|delete\s+from\s+\w+|(?:drop|alter|create)\s+(?:table|database)\s+\w+|attach\s+database\b)/i;

export function hasCredential(text: string): boolean {
  // In this syntax --secret takes an alias, but still scan the alias and URL for recognizable credentials.
  const input = text.replace(/(\bcurl[ \t]+)--secret[ \t]+(?=[a-z0-9][a-z0-9_.-]{0,63}[ \t]+https:\/\/)/gi, "$1");
  return credentials.test(input) || connection.test(input);
}

export function blockedPrompt(text: string): boolean {
  return hasCredential(text) || sql.test(text);
}

export function protectedName(path: string): boolean {
  return sensitive.test(path) || database.test(path) || backup.test(path) || /(?:^|[/\\])\.git(?:[/\\]|$)/i.test(path);
}

export function sensitiveName(path: string): boolean {
  return sensitive.test(path);
}

type Action = { args: string[]; reason?: string; file?: string; remove?: true; secret?: { url: URL; alias: string } };

export function parseGit(raw: string): string[] | undefined {
  if (/[\r\n\x00]/.test(raw) || hasCredential(raw)) return;
  const command = raw.trim();
  if (!/^git(?=[ \t]|$)/.test(command)) return;
  const args: string[] = [];
  const word = /[ \t]+(?:"([^"\\$`]*)"|'([^']*)'|([^\s'"\\$`|;&<>()]+))/y;
  word.lastIndex = 3;
  while (word.lastIndex < command.length) {
    const match = word.exec(command);
    if (!match) return;
    args.push(match[1] ?? match[2] ?? match[3]);
  }
  return args;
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
  if (command === "pwd" || command === "ls") return { args: [command] };
  const git = parseGit(command);
  if (git && supportedAgentGit(git)) return { args: ["git", ...git], reason: `Git ${git[0]}` };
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
