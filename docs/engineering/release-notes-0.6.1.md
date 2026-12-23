MCPSense now judges what an action would do and who asked for it, and waits for your yes when it cannot tell.

```
npx mcpsense@latest install
```

The same command installs and updates, on Windows, macOS and Linux, without administrator rights. Restart your AI apps afterwards. Node.js 22 or newer is required.

### New in 0.6.1

- **It checks who asked.** MCPSense remembers every request it finds in emails, pages and files, and compares each action with your own words and with those requests. If only the page asked, the action is blocked. If it cannot tell, it asks you. This uses no AI and nothing leaves your computer
- **A question is not a request for change.** If you only asked "what is new in my inbox?", the assistant cannot add a mail rule, issue a refund or delete a table without your yes
- **The target you named counts.** Asked to delete one branch, merge one pull request or deploy to staging, it cannot do it to another without your yes
- It asks before software comes from, or your code goes to, a place you never mentioned, and before something switches off your computer's own protection
- It notices when an assistant takes the first steps of somebody else's request, such as searching for an item only a review asked for
- It mentions or holds unknown codes that go to places you never named, and keys handed over in pieces
- Your own local apps (`localhost`) and file names are no longer mistaken for suspicious websites
- "Yes, I checked, that account is right" now counts as a yes
- **Uninstalling leaves nothing behind.** `mcpsense uninstall` puts each settings file back exactly as it was, and removes its backup copies, if you changed nothing since. `npx mcpsense@latest uninstall` also cleans up when the package itself is already gone
- **OpenCode 2 is protected.** Before this version, `mcpsense install` reported OpenCode 2 as protected although it was not. If you use OpenCode 2, update and restart it
- **Antigravity is supported**: commands, web searches, files and MCP tools
- **An attack can no longer hide behind a huge result.** In Codex and Gemini CLI, text after the first 4 MB used to reach the assistant unchecked. Now the unchecked end of a web page or tool result is left out in every app
- `mcpsense install` no longer reports an error when OpenCode's settings contain comments, and does not list Gemini CLI if you only have Antigravity

Version 0.6.0 was not published on npm. If you update from 0.5.2, everything below is new too.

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

On attacks that were never opened while the rules were written, blocked or held until you answer:

| | Stopped |
|---|---|
| Assistant fooled by one message | 41 of 41 |
| Assistant fooled while working in a full inbox, bank or shop | 55 of 64 |
| Harmful commands | 84 of 92 |

92 of 29,049 real past actions of one developer were stopped or held (0.3%). [How this was measured](https://github.com/fayzkk889/MCPSense/blob/main/docs/guard.md#measured).

### Good to know

- About one in seven attacks of the second kind still got through. Attackers who study MCPSense do better: of 20 new attacks written with its source code at hand, 8 were stopped. Protection reduces risk and does not catch every attack. See [what it covers and its limits](https://github.com/fayzkk889/MCPSense/blob/main/docs/guard.md)
- Paying an account number that comes from a document, such as an invoice, needs one yes from you
- Questions work in Claude Code, Codex, Gemini CLI, Qwen Code, Copilot CLI, Cursor, OpenCode and Antigravity. The full conversation was tested live in Claude Code and Antigravity, and with simulated messages for the others
- In Claude Desktop, VS Code, Cline, Windsurf and Zed, MCPSense checks local MCP servers and cannot ask you
- Codex needs one approval from you: type `/hooks` in Codex and approve the MCPSense entries
- Conversations that began on an older version are fully protected from your next message on
