# KeyProxy

KeyProxy lets a local agent call selected HTTPS endpoints using a revocable bearer token. Run it under a separate Windows account. Anyone who can run code as that account can access its credentials. Keep the agent under your normal account, without elevated privileges or the service account password.

## Can a tool use an API without getting my key?

Follow a request from a local tool through the route check and quota counter to the provider. The provider key stays out of the tool’s settings.

[Explore the project notebook](https://kassiis.github.io/project-portfolio/#KeyProxy)

## Install in a private directory

1. In Windows Settings → Accounts → Other users, add a **local standard user** named KeyProxySvc. Give it a unique password and sign in once. Use a trusted, machine-wide Python 3.11 or newer installation. Avoid interpreters, scripts and dependencies writable by the agent.
2. From an administrator PowerShell window, create a **new** directory under Program Files with this ACL. Stop if any command fails. Do not reuse a folder owned by your normal account.

```powershell
$dir = 'C:\Program Files\KeyProxy'
$svc = "$env:COMPUTERNAME\KeyProxySvc"
New-Item -ItemType Directory -Path $dir -ErrorAction Stop
icacls $dir /grant:r "${svc}:(OI)(CI)M" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
if ($LASTEXITCODE) { throw 'Grant failed' }
icacls $dir /inheritance:r
if ($LASTEXITCODE) { throw 'ACL protection failed' }
icacls $dir
```

3. Check that only KeyProxySvc has Modify and SYSTEM and Administrators have Full Control. Copy the reviewed project files into that folder as administrator, letting new files inherit the folder permissions. Avoid moving files with existing ACLs. Check `icacls $dir /T` and Properties → Security → Advanced → Effective Access. Your normal non-elevated account must have no write, delete, ownership or permission-change rights. An administrator with elevation can override this isolation. See [Microsoft's icacls reference](https://learn.microsoft.com/windows-server/administration/windows-commands/icacls).
4. Sign in as **KeyProxySvc** and use PowerShell in its own desktop session. Keep the profile, virtual environment and program private. Run these commands from the trusted installation directory.

```powershell
Set-Location 'C:\Program Files\KeyProxy'
python -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install --keyring-provider disabled -r requirements.txt
```

## Configure and run

Edit the private copy of `apis.json` before entering credentials. Both sample destinations are placeholders. Never use real keys with them. Each lowercase name identifies one vault entry. Use an HTTPS origin with an optional port and simple path prefix, without a trailing slash. Each allowed method applies to every listed path. Use exact relative paths like `v1/generate`, without a leading slash, wildcard, escaping or query. Use a separate name for a different permission set. Set the provider's authentication header and include exactly one `{key}` in the format. Restart after configuration changes. Remove old keys before renaming or removing entries.

```powershell
& $py manage.py add weather
& $py manage.py list
& $py manage.py token
& $py proxy.py
```

Enter a printable ASCII provider key at the hidden prompt. Repeat `add` to replace it. Use `manage.py remove weather` to delete it. The CLI and server use [keyring](https://keyring.readthedocs.io/en/stable/) with the Windows vault backend directly. Listing checks only configured names and prints only names with credentials.

The token command prints a new **local token** once. Use a private console without recording or transcription. Give only this token to your agent through a private secret setting. Keep it out of chat, URLs and logs. A SHA-256 digest and SQLite counters live in the service profile under `%LOCALAPPDATA%\KeyProxy`. Rerun the token command to invalidate the previous token for new requests immediately. Existing streams continue.

Leave the server running and switch users without signing out. Start it only with `proxy.py`. It binds to IPv4 loopback port 8000 with access logging disabled. Stop with Ctrl+C. Confirm the trusted service owns the port before giving an agent the token. Local HTTP does not authenticate the server. Another local process could impersonate a stopped proxy. Never expose the port through a tunnel or port forward.

## Scope and tests

- The token grants all configured operations. Anyone with it can consume quota. SQLite counts attempts before forwarding, including upstream failures. Limits reset at UTC midnight and survive restarts.
- Choose trusted providers and narrowly scoped keys. Query parameters and request bodies are agent-controlled. Avoid endpoints that fetch arbitrary URLs, manage credentials, echo secrets or perform unintended actions. Paths alone cannot constrain those operations.
- Only Accept and Content-Type pass from the client. The proxy buffers uploads up to 16 MiB (413 above that), streams responses, refuses redirects and compressed responses, and drops upstream headers except selected media types. It masks literal occurrences of the active key across chunk boundaries. Encoded, transformed or partial secrets can still leak. Rewriting bytes can corrupt binary content. Prefer JSON, plain text and SSE.
- Tests use fake credentials and loopback only. Run from the project directory in a development environment.

```powershell
& $py -m pip install --keyring-provider disabled -r requirements-test.txt
& $py -m pytest -q
```
