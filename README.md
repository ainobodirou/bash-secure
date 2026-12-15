# bash-secure

Bash-secure is an extension for Pi harness that guards agents from executing malicious bash commands:

The guard allows: 
* 'pwd' & 'ls',
* Read-only SQL queries
* Ordinary file removal
* Git commands from user input

The guard requires one-time approval for:
* Git commands executed by agent
* Establishing SSH connections
* Sending HTTP(S) requests

Denial or timeout cancels the command. Bash-secure also recognized sensitive files such as environment or settings files, database dumps and deletions, recognized backups - access cannot be unlocked by approval and unsupported shell forms are denied.

Pi loads the bash-secure  from `~/.pi/agent/extensions/bash-secure.ts` in every normal session. Run `/reload` in an open session to pick it up. Use `/skill:bash-secure` for guidance; the skill itself does not enforce approvals.

For a fresh Pi installation, clone this repo into `~/.pi/agent/skills/bash-secure`. Then create `~/.pi/agent/extensions/bash-secure.ts` with:

```ts
export { default } from "../skills/bash-secure/index.ts";
```


## macOS Keychain

For an authenticated HTTPS , add a **generic password** item in Keychain Access. Set its item name (service) to `bash-secure:https://api.example.com`, account to an alias such as `project-api`, and password to the bearer token. Use the exact HTTPS origin, including any non-default port, with no path or trailing slash. Enter the token in Keychain Access, not in Pi or a setup command.

Inside Pi:

```text
!curl --keychain project-api https://api.example.com/health
```
This is a custom command understood by the guard, not a stock `curl` flag. Pi asks for approval before looking up the item. If macOS prompts for Keychain access, use **Allow** for that request rather than **Always Allow**. The token is sent only in the HTTPS Authorization header to that origin. There are no redirects, and only the HTTP status is returned to Pi. Plaintext credentials in prompts and direct Keychain extraction commands are still blocked when recognized.

## Checks

```sh
cd ~/.pi/agent/skills/bash-secure
node --test policy.test.ts keychain.test.ts live.test.ts
python3 live-terminal.py
```
Secret and backup detection is heuristic; use OS isolation when you need an enforcement boundary.
