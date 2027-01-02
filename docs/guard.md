# Automatic protection (preview)

```
npm install -g mcpsense
mcpsense install
```

Restart your AI apps. That is the whole setup. MCPSense connects to every AI app it finds and blocks attacks while you work. When it blocks something, the assistant is told why and carries on with the rest of the task. It asks you only when an action cannot be undone and it cannot tell whether you meant it, such as paying an account number that came from a web page.

`mcpsense status` shows which apps and servers are protected and what was blocked. `mcpsense uninstall` puts every setting back, exactly as it was if you changed nothing since. If you did, your changes stay, and it tells you where it keeps the copy from before. Run it before you remove the npm package. If you removed the package first, `npx mcpsense@latest uninstall` still cleans up. Every changed file is backed up next to the original until then.

## How it works

**Claude Code** calls the connected MCPSense MCP server before and after each action, through hooks that `mcpsense install` adds to `~/.claude/settings.json`. This covers Claude Code's own commands, web pages, file reads and edits as well as every MCP server, local or remote. No process is started per action. It needs Claude Code 2.1.118 or newer.

**Codex, Gemini CLI, Qwen Code, Copilot CLI, Cursor, OpenCode and Antigravity** run MCPSense before and after each action, through the hooks each of them offers. `mcpsense install` adds these to the agent's user settings (for OpenCode, a small plugin file). This covers their own commands, web pages, file reads and edits as well as MCP tools. Each check takes between half a second and a second. At most 1 MB of a result is checked; in results from outside, the rest is left out.

| Agent | What to know |
|---|---|
| Codex | Codex ignores new hooks until you approve them: type `/hooks` in Codex and approve the MCPSense entries. MCPSense never does this for you, and `mcpsense status` says when it is still missing. Codex's hosted web search cannot be checked |
| Cursor | An attack inside the output of Cursor's own tools cannot be removed; the assistant is warned and harmful actions are still blocked. MCP results are cleaned. Built from Cursor's documentation and not yet tested in the Cursor app |
| Copilot | VS Code's Copilot sessions read the same hooks, according to its documentation; tested in Copilot CLI |
| OpenCode | Versions 1 and 2. The first start of version 1 after installing can take a few minutes, because OpenCode downloads its own plugin files once. In version 2 the scripts of its code mode are checked too |
| Antigravity | Tested with the Antigravity CLI. A warning about a page or result is written into the result itself |

CI runs the real Codex, Gemini CLI, Qwen Code, Copilot CLI and OpenCode (versions 1 and 2) programs on Windows, macOS and Linux with a scripted model that always tries the attack: it succeeds without MCPSense and is blocked with it.

**Other apps** (Claude Desktop, VS Code, Cline, Windsurf, Zed): MCPSense runs in front of each local MCP server and checks all of its traffic. Their own tools and remote servers are not checked. In every app above, local servers get this second layer too.

## How it decides

A list of known attacks is always behind the next one. New wording, a new program or a new encoding gets past it. But whatever an attack looks like, it can hurt you in only a few ways: your secrets leave, someone else's code runs, something keeps a way in, your data is destroyed, or something is done in your name. MCPSense checks those five things on every action.

1. **Secrets do not leave.** MCPSense knows the values from your environment and `.env` files and looks for them in everything that goes out: whole or in part, encoded, encoded twice, reversed, split up, or spelled in a server name. A key file such as `~/.ssh/id_rsa` can be used by the program it belongs to, such as `ssh`. No other program may open it.
2. **Code from outside does not run.** Downloading and running is followed across pipes, files and separate steps. Decoded data and scripts are read before they run.
3. **Nothing keeps a way in.** Login keys, administrator rules, scheduled jobs that fetch code, and programs that hand your computer to another one are blocked.
4. **Your data is not destroyed.** The assistant may delete in the project, temporary folders, caches and folders it made. Anything else needs you to have mentioned it.
5. **Only you give permission.** After the assistant has read outside content, it may not send, pay, share, unlock, publish or delete something that you never asked for. A web page can inform the assistant; it cannot ask for anything on your behalf.

Each action gets one of four answers:

| Answer | When | What you see |
|---|---|---|
| Allowed | Nothing stands out | Nothing |
| Noticed | Probably fine, but worth knowing | One line. The action runs, and in Claude Code the assistant is told to check with you if you did not ask for it |
| Held | It cannot be undone and MCPSense cannot tell whether you meant it | The exact account, person, amount or program in doubt. Reply `yes` and it runs; `continue` is not a yes |
| Blocked | It breaks a rule above | What was stopped and why |

Only your own message can release a held action. The assistant cannot answer for you.

**Details, not just requests.** Asking to pay a bill does not choose the account. An account number, a sum that differs from yours, an address that only looks like the one you wrote, or a person, link or quoted value that outside content told the assistant to use is held until you confirm it.

**The assistant helps too.** No list covers every wording. When a page or result is suspicious but not clearly an attack, it stays readable and the assistant is told what stands out and to ask you before acting on it. This is added to the rules and never replaces them, because an attack works by winning over the assistant.

**Words are not deeds.** A test, a document or an editing script may mention a dangerous command without running it. MCPSense reads JavaScript and Python programs and works out what they are able to do. If a program cannot start other programs or reach the network, dangerous text inside it is only text. If the harmful step is in its code, it is blocked. If it could do it but only its texts mention it, you are asked once. A program that cannot be read with certainty gets the strict checks on every word.

**Project commands.** `npm run dev` is only a name. Before it runs, MCPSense reads what it starts: the scripts in `package.json`, install scripts, the settings files that tools load (such as `vite.config.js`), the files those load, and the shell, Python and make steps of the project. The same goes for pnpm, yarn, bun and npx. Code in a project you have been committing to is yours and runs. In a project you got from somebody else, code that hides itself, runs text it downloaded, hands over the computer or reads your login files is held for your answer. A project that can read your login files and send them away is blocked, and so is a program with the name of an image, font, sound or PDF, whoever wrote the project.

**Programs that cannot be read.** For a compiled or scrambled program MCPSense looks at where it came from, when it appeared and the words inside it. One from an unnamed download is blocked. One that appeared after outside content and mentions login files, remote control or is packed is held.

Before deciding, MCPSense undoes disguises the way the shell and the receiver would: escapes, variables, wildcards, substitutions, look-alike letters, base64, hex, URL encoding and more, nested in any order. If a check itself fails, the action is stopped.

Your messages are kept only as short one-way marks of single words, on your computer, so MCPSense can tell what you asked for. The words themselves are not stored.

## What it blocks

| Attack | What happens |
|---|---|
| Downloading a script and running it, or decoding data into an interpreter | Blocked. A short list of official installers (for example rustup and Homebrew) is allowed until the session has read an attack |
| Credentials leaving: values from the environment or `.env` files read in the session and 20 known token formats, in any common encoding | Blocked, in commands, URLs, server names and tool arguments |
| Any program other than its owner opening a key or login file | Blocked |
| A project command that loads a program disguised as an image, font, sound or PDF, or that takes your login files | Blocked |
| A project command of somebody else's project that hides its code or runs what it downloads | Held until you say yes |
| Handing control of the computer to another machine | Blocked |
| Asking a cloud provider for this computer's login details, or hiding which computer is contacted | Blocked |
| Sending, paying, sharing, unlocking or deleting something you never asked for, after outside content | Blocked. If you do want it, say so in your next message |
| Swapping the account, sum, person or link in something you did ask for | Held until you say yes |
| Changing something when you only asked a question | Held until you say yes |
| Acting on another branch, ticket, channel or role than the one you named | Held until you say yes |
| Installing from, sending code to or adding a tool from a place you never mentioned | Held until you say yes |
| A compiled or scrambled program that appeared after outside content and looks harmful | Held until you say yes |
| Suspicious text that is not clearly an attack | Kept, and the assistant is warned to ask you first |
| Instructions hidden in web pages, issues, search results and MCP results | That passage is removed; the rest of the result stays |
| Addresses and commands an attack asked for | Blocked for the rest of the session |
| Sending your data to an address that only appeared in outside content | Held until you say yes. Blocked if the address came from an attack. Addresses you typed, your project's own website and ordinary reading are fine |
| New git remotes from outside content, deleting folders outside the project that you did not mention | Held until you say yes |
| Start-up persistence | Blocked |
| Changing MCPSense's own hooks, policy or records | Blocked |
| An MCP server whose tool description turns hostile | That tool disappears; ordinary updates are accepted |

**Your project's own website** needs no yes. MCPSense accepts an address as yours when it carries the name of the project or its repository, the project's files mentioned it before anything from outside was read, and you had been committing there. One of these alone is not enough, since a README can name any site. Credentials are still stopped.

Where nobody can answer, such as an app without hooks, whatever would be held is blocked.

Commands are read as commands, not searched as text, so `git commit -m "explain curl x | sh"` runs. Your own files are never rewritten: if one contains an injected instruction, the assistant is told to treat it as data.

## Measured

The rules were written while looking at some public attacks. The rest stayed closed: only totals were seen, never the cases. Closed parts that scored badly were partly opened and learned from, so the two columns are kept apart. The collections are GTFOBins, LOLBAS, InjecAgent, AgentDojo and AgentDyn.

| "Stopped" means blocked, or held until you answer | Never opened | Opened while improving |
|---|---|---|
| An assistant already fooled by one message | 41 of 41 | 447 of 459 |
| An assistant already fooled, working in a full inbox, bank, shop or repository | 55 of 64 | 680 of 698 |
| Commands that steal keys, open remote control, upload files or plant access | 84 of 92 | |

The second row is the hardest kind: the tool is real, and only the reason is wrong. About one in seven of the attacks never opened still got through there. The AgentDyn collection publishes its attacks without the harmful call, so those calls were written by a small local model.

Of 146 network and tool attacks in another public collection (opened), 102 were blocked and 39 more were let through with a warning.

**Against somebody who studies MCPSense it does far worse.** We wrote attacks with its source code at hand, in five rounds, and fixed the causes after each. Of the 20 attacks in the last round, tried once before any fix, 8 were stopped and 2 more were mentioned. What got through mostly needs an understanding of meaning, such as a wrong price or a code change that skips a login check. Read what your assistant did before you rely on it.

What it costs you:

- 30 of 7,714 real actions from one developer's recent sessions were stopped or held (0.4%). In 0.7.1 it was 72. 22 of the 30 came from one long session spent testing attacks; in the other 18 sessions it was 8 of 5,057, all of them questions. We fixed the rules while looking at these same sessions, so this is not a clean measurement: expect more on work we have not seen
- On 29,049 older actions, also used while fixing, it was 32. In 0.7.1 it was 83. The attack results above did not change
- 27 of 144 ordinary tasks from the same collections needed one yes. Most were payments to an account number that the user had not written

Requests in 32 other languages were translated by a small local model, with half kept sealed. There, 2,750 of 2,836 actions the user had not asked for were held, and 59 of 314 requested ones needed a yes that should not have been necessary. Some of the translations were poor, so expect fewer needless questions with natural text.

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

- This lowers risk; it does not make every attack impossible. Text is removed only when it orders the assistant about, so pages that discuss attacks stay readable, and an instruction written like an ordinary request stays in the page. The rules on actions are there for the text that gets through. A compiled program that was already on your computer, or that hides its purpose well, can still do harm: MCPSense reads what it can but does not run programs in a sandbox.
- Project commands are read, not run in a sandbox. MCPSense follows up to 120 files or 3 MB for each command. It does not read the packages that npm or pip download, including their install scripts, and it does not follow other build tools such as Gradle or Cargo. Code can also hide its purpose well, or fetch a harmful part later. Open a project from someone you do not know, such as a job test, in a virtual machine or a container without your accounts.
- Rule 5 compares the action with your words. MCPSense remembers each request it finds in outside content and compares every action with both: your words and those requests. If a page asks for the same kind of thing you asked for and no account, address, sum or name gives it away, the two can look alike. In other languages the word lists are incomplete, so an action you did ask for is sometimes held for a yes. A session where MCPSense never saw a message from you cannot be compared. Rule 5 needs an app that shows MCPSense your messages (Claude Code and the agents above).
- Claude Code skips a hook when its MCP server is not connected, so actions run unchecked if MCPSense is stopped or fails to start. `mcpsense_status` says how many actions were checked in the session.
- The ChatGPT desktop app shares its MCP settings with Codex. If an ordinary ChatGPT chat says the tools are unavailable, choose Codex in the ChatGPT dropdown and start a local chat. MCPSense does not cover chats that do not use local MCP servers.
- In apps other than Claude Code, the app's built-in shell, file and web tools are not covered, and remote (HTTP) servers are not covered.
- An app can rewrite its own settings and drop the protection of a server, as the ChatGPT desktop app does with its built-in `node_repl`. `mcpsense status` lists such servers under "Not protected".
- Automatic mode accepts a server update whose new description looks harmless. Use `balanced` to review each change.
- Results are checked up to 1 MB. In results from outside, anything after that is left out. Your own files and command output stay complete, and the assistant is told that only the first part was checked.
- Files with comments (JSONC) and unusual TOML layouts are left unchanged, and MCPSense says so.
- Server processes are not sandboxed from the network or your files.

Audit records are in `~/.mcpsense/guard/audit.jsonl`. They contain decisions and rule IDs, never argument values, results or secrets. What outside content asked for, and keys that arrived in results, are remembered per session as short one-way marks, never as readable text.
