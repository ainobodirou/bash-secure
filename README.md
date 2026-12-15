# Bash-Secure

Bash-secure is an extension for Pi harness that guards agents from executing malicious bash commands:

The guard allows: 
* regular agent prompts featuring:
  * regular bash commands
  * user-entered git commands
  * read/edit on unprotected files

The guard requires one-time approval for:
* Possible secret labels or SQL-like syntax in chat prompt
* Recognized SSH connections, HTTP(S) GETs, stored-token HTTP requests
* SQL queries against a file
* Ordinary file removal
* Node runs
* Agent-executed git commands

The guard blocks with no override:
* Recognized plaintext credentials or connection strings in commands
* Direct DB writes, dumps, or deletion
* Reading/writing or editing recognized protected files or backups (e.g DB dumps, .env/settings files)

Timeout or denial cancels the command.

Pi loads the bash-secure  from `~/.pi/agent/extensions/bash-secure.ts` in every normal session. Run `/reload` in an open session to pick it up. Use `/skill:bash-secure` for guidance; the skill itself does not enforce approvals.

For a fresh Pi installation, clone this repo into `~/.pi/agent/skills/bash-secure`. Then create `~/.pi/agent/extensions/bash-secure.ts` with:

```ts
export { default } from "../skills/bash-secure/index.ts";
```


# GET Requests with secrets - macOS keychain & Windows credential manager

For using the secrets securely, for example, supplying a bearer token for a curl web request:
## On macOS:

 Create a generic password in Keychain Access:
 - Item name: bash-secure:https://api.example.com
 - Account: test-api
 - Password: your bearer token

 Then run in Pi:

 ```text
   !curl --secret test-api https://api.example.com/health
 ```

 If you approve, Pi sends the token only to that HTTPS origin, follows no redirects, and shows only the HTTP status. The token never appears in the command or its output. 

## On Windows: open Credential Manager → Windows Credentials → Add a generic credential. Enter:

Open Credential Manager → Windows Credentials → Add a generic credential. Enter:
 - Internet or network address: bash-secure:https://api.example.com/test-api
 - User name: test-api
 - Password: your bearer token

 Then run the same command in Pi:

 ```text
   !curl --secret test-api https://api.example.com/health
 ```

 Pi asks before reading the credential. On approval, Pi sends to the HTTPS origin. No redirects are followed and only the HTTP status is shown. Token then appears in the command, its output or session history. 
 This currently supports only GET requests.

