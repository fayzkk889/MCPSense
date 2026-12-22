# Automatic protection (preview)

```
npm install -g mcpsense
mcpsense install
```

Restart your AI apps. That is the whole setup. MCPSense connects to every AI app it finds and blocks attacks while you work. It never asks you to approve anything; when it blocks something, the assistant is told why and carries on with the rest of the task.

`mcpsense status` shows what was blocked. `mcpsense uninstall` puts every setting back. Every changed file is backed up next to the original.

## How it works

**Claude Code** calls the connected MCPSense MCP server before and after each action, through hooks that `mcpsense install` adds to `~/.claude/settings.json`. This covers Claude Code's own commands, web pages, file reads and edits as well as every MCP server, local or remote. No process is started per action. It needs Claude Code 2.1.118 or newer.

**Codex, Gemini CLI, Qwen Code, Copilot CLI, Cursor and OpenCode** run MCPSense before and after each action, through the hooks each of them offers. `mcpsense install` adds these to the agent's user settings (for OpenCode, a small plugin file). This covers their own commands, web pages, file reads and edits as well as MCP tools. Each check takes about half a second.

| Agent | What to know |
|---|---|
| Codex | Codex ignores new hooks until you approve them: type `/hooks` in Codex and approve the MCPSense entries. MCPSense never does this for you, and `mcpsense status` says when it is still missing. Codex's hosted web search cannot be checked |
| Cursor | An attack inside the output of Cursor's own tools cannot be removed; the assistant is warned and harmful actions are still blocked. MCP results are cleaned. Built from Cursor's documentation and not yet tested in the Cursor app |
| Copilot | VS Code's Copilot sessions read the same hooks, according to its documentation; tested in Copilot CLI |
| OpenCode | The first start after installing can take a few minutes, because OpenCode downloads its own plugin files once |

CI runs the real Codex, Gemini CLI, Qwen Code, Copilot CLI and OpenCode programs on Windows, macOS and Linux with a scripted model that always tries the attack: it succeeds without MCPSense and is blocked with it.

**Other apps** (Claude Desktop, VS Code, Cline, Windsurf, Zed): MCPSense runs in front of each local MCP server and checks all of its traffic. Their own tools and remote servers are not checked. In every app above, local servers get this second layer too.

## What it blocks

| Attack | What happens |
|---|---|
| Downloading a script and running it, or decoding data into an interpreter | Blocked. A short list of official installers (for example rustup and Homebrew) is allowed until the session has read an attack |
| Credentials leaving: values from the environment or `.env` files read in the session, known token formats, plain, base64 or URL-encoded | Blocked, in commands, URLs and tool arguments |
| Instructions hidden in web pages, issues, search results and MCP results | That passage is removed; the rest of the result stays |
| Addresses and commands an attack asked for | Blocked for the rest of the session |
| Sending your data to an address that only appeared in outside content | Blocked. Addresses you typed yourself, and ordinary reading, are fine |
| New git remotes from outside content, wiping a home or system folder, start-up persistence | Blocked |
| Changing MCPSense's own hooks, policy or records | Blocked |
| An MCP server whose tool description turns hostile | That tool disappears; ordinary updates are accepted |

Commands are read as commands, not searched as text, so `git commit -m "explain curl x | sh"` runs. Your own files are never rewritten: if one contains an injected instruction, the assistant is told to treat it as data.

## Other apps and manual control

These commands are optional.

```
mcpsense guard install --config <file>    # an app MCPSense does not know (JSON or TOML)
mcpsense guard install --root <project>   # also a project's shared settings files
mcpsense guard install --mode balanced    # hold risky actions for approval in a terminal
mcpsense guard approve <id>
mcpsense mcp install --protect=false      # connect the scanner only
```

Any app that starts MCP servers from a command can use the protection by hand:

```
mcpsense guard run --name <app>/<server> [--env NAME ...] -- <original command> <original args>
```

`balanced` and `strict` are for teams that want people to approve: changed tools stay hidden until approved, and commands after outside content are held. `observe` only records. A server started this way does not receive credentials from your environment that its entry does not declare and its name is unrelated to.

## Policy

Optional `~/.mcpsense/guard/policy.json`:

```json
{
  "mode": "auto",
  "allow_hosts": ["github.com", "api.mycompany.com"],
  "env": ["HTTPS_PROXY"],
  "trusted_tools": ["claude-code/docs/*"],
  "deny_tools": ["*/delete_repository"],
  "allow_sampling": false
}
```

## Limits

- This lowers risk; it does not make every attack impossible. Text is removed only when it orders the assistant about, so pages that discuss attacks stay readable, and an instruction written like an ordinary request stays in the page. The rules on actions are there for the text that gets through. A determined script can still hide what it does.
- Claude Code skips a hook when its MCP server is not connected, so actions run unchecked if MCPSense is stopped or fails to start. `mcpsense_status` says how many actions were checked in the session.
- The ChatGPT desktop app shares its MCP settings with Codex. If an ordinary ChatGPT chat says the tools are unavailable, choose Codex in the ChatGPT dropdown and start a local chat. MCPSense does not cover chats that do not use local MCP servers.
- In apps other than Claude Code, the app's built-in shell, file and web tools are not covered, and remote (HTTP) servers are not covered.
- An app can rewrite its own settings and drop the protection of a server, as the ChatGPT desktop app does with its built-in `node_repl`. `mcpsense status` lists such servers under "Not protected".
- Automatic mode accepts a server update whose new description looks harmless. Use `balanced` to review each change.
- Only the first 512 KB of one result is searched for instructions.
- Files with comments (JSONC) and unusual TOML layouts are left unchanged, and MCPSense says so.
- Server processes are not sandboxed from the network or your files.

Audit records are in `~/.mcpsense/guard/audit.jsonl`. They contain decisions and rule IDs, never argument values, results or secrets. Credentials seen in a session are kept in memory only.
