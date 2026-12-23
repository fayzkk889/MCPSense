MCPSense now judges what an action would do and who asked for it, and waits for your yes when it cannot tell.

```
npx mcpsense@latest install
```

The same command installs and updates, on Windows, macOS and Linux, without administrator rights. Restart your AI apps afterwards. Node.js 22 or newer is required.

### What changes for you

- **It can wait for your answer.** If an action cannot be undone and MCPSense cannot tell whether you meant it, the assistant shows you the exact account, person, amount or program and asks. Reply `yes` to allow it. `continue` is not a yes.
- **It mentions what looks odd.** Suspicious text that is not clearly an attack stays readable, and the assistant is told to check with you before acting on it.
- **Everything else runs as before**, without questions.

### Stronger protection (preview)

- Five rules replace the list of known attacks: secrets do not leave, code from outside does not run, nothing keeps a way in, your data is not destroyed, and only your own messages give permission
- Finds secrets and commands that are encoded, split up or otherwise disguised
- Holds or mentions programs that cannot be read, such as compiled or scrambled ones
- Understands requests in about 30 languages
- Stops an action when the check itself fails

On public attack collections, measured on a half that was kept sealed while the rules were written:

| | 0.5.2 | 0.6.0 |
|---|---|---|
| Harmful commands stopped | 21 of 179 | 162 of 179 |
| Tricked assistant misusing a real tool | 0 of 220 | 99 blocked and 54 held, of 220 |
| Ordinary actions wrongly stopped | 2 of 3,781 | 2 of 3,781 |

### Good to know

- About three in ten attacks of the second kind still get through. Protection reduces risk and does not catch every attack. See [what it covers and its limits](https://github.com/fayzkk889/MCPSense/blob/main/docs/guard.md)
- Paying an account number that comes from a document, such as an invoice, needs one yes from you
- Questions work in Claude Code, Codex, Gemini CLI, Qwen Code, Copilot CLI, Cursor and OpenCode. The full conversation was tested live in Claude Code, and with simulated messages for the others
- In Claude Desktop, VS Code, Cline, Windsurf and Zed, MCPSense checks local MCP servers and cannot ask you
- Codex needs one approval from you: type `/hooks` in Codex and approve the MCPSense entries
- Conversations that began on an older version are fully protected from your next message on
