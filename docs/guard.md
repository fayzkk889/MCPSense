# MCPSense Guard (preview)

Scanning tells you what is risky before you install it. The guard blocks attacks while your AI app is working. It sits between the app and each stdio MCP server and enforces rules that hold whatever text the model has read:

| Rule | What it stops |
|---|---|
| I1 Identity | Only the tool definitions and launch command you approved can be used. A tool that changes (rug pull), a poisoned definition, or a server whose command was swapped is hidden until you approve it |
| I2 Secrets never leave | A secret visible to the guard (`*_TOKEN`, `*_KEY` and similar variables, raw or base64/URL-encoded) or a known credential format never goes out in tool arguments |
| I3 No exit after untrusted input | Once the session has read web pages, issues, email or other outside content, running commands, destructive actions and sending data to unlisted hosts need your approval. This holds across servers in the same app |
| I4 Read-only means read-only | A tool that claims `readOnlyHint` cannot be given statements that write |
| I5 Least authority | Servers start with a minimal environment plus the variables their entry declares |
| I6 People approve | Only someone at an interactive terminal can approve; an agent's shell tool cannot |
| I7 Unknown is untrusted | Unparseable, oversized or unclassified traffic takes the stricter path |

Commands that fetch and run code, decode into an interpreter, read credential stores, add git remotes or push every ref, or change agent settings are held for approval in any session. Results that contain instructions aimed at the assistant are withheld.

## Use it

```
mcpsense guard install          # wrap every stdio server in your detected apps (backups kept)
mcpsense guard status           # guarded servers, waiting approvals, recent blocks
mcpsense guard approve <id>     # approve one blocked item, in your own terminal
mcpsense guard uninstall        # restore original commands
```

Restart each app after install or uninstall. `--client` and `--server` limit the change. `--mode observe` logs what would be blocked without blocking, which is a good first week.

When something is blocked, the AI app sees a short explanation with an approval id. Call approvals last one hour by default (`--for 24h` or `--for always`). Definition approvals cover that exact definition only.

## Policy

Optional `~/.mcpsense/guard/policy.json`:

```json
{
  "mode": "balanced",
  "allow_hosts": ["github.com", "api.mycompany.com"],
  "env": ["HTTPS_PROXY"],
  "trusted_tools": ["claude-code/docs/*"],
  "deny_tools": ["*/delete_repository"],
  "allow_sampling": false
}
```

## Limits

- The guard sees MCP traffic only. It does not see an app's built-in shell, file or web tools. Client hooks for those are planned.
- Remote (HTTP) servers and Codex/OpenCode settings are not wrapped yet.
- A local program that can write files under `~/.mcpsense/guard` can change approvals. Keep your app's own file-write approvals on.
- Detectors can mark normal content as untrusted, which only adds approvals after it; report noisy cases.
- Network and filesystem sandboxing of server processes is not in this preview.

Audit records are in `~/.mcpsense/guard/audit.jsonl`. They contain decisions and rule IDs, never argument values, results or secrets.
