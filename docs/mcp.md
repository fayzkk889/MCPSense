# MCPSense inside your assistant

**This guide describes MCPSense 0.5.2 or newer.** Check `mcpsense version` before connecting. In 0.5.0 and 0.5.1, setup always needs `--client`, and there is no `--replace`. CLI and MCP are included in the same installation; earlier releases such as 0.4.5 do not include these commands. Public availability is shown by `mcpsense version --check` and the repository's release badges.

MCPSense can run as a local MCP server. Ask your coding assistant to inspect an MCP configuration, source project, agent instruction file, dependency lockfile, or live server. It uses the installed MCPSense scanner, check registry, reports, and baseline logic. There is no second detection engine or separate MCP package to keep synchronized.

## Connect once

Open the project you want to inspect and run:

```sh
npm install -g mcpsense@latest
mcpsense mcp install
```

`mcpsense install` is the shorter command for every app at once. Both also turn on [automatic protection](guard.md); add `--protect=false` here to connect only the scanner.

This finds Claude Code, Claude Desktop, Cursor, Codex and Copilot for your user and connects each one. `npx mcpsense@latest mcp install` does both steps. To choose one app, or to use VS Code or OpenCode, name it:

```sh
mcpsense mcp install --client claude-code
mcpsense mcp install --client claude-desktop
mcpsense mcp install --client cursor
mcpsense mcp install --client codex
mcpsense mcp install --client copilot
mcpsense mcp install --client vscode
mcpsense mcp install --client opencode
```

Claude Code is connected for your user, so MCPSense inspects whichever project you open. Every other app is limited to the directory you ran setup from, or the one you pass with `--root`. Run setup inside a project, not your home directory. To point an app at another project, run setup there with `--replace`.

Quit Claude Desktop fully from the tray or menu bar before reopening it; closing the window is not enough. In Claude Code, start a new session and check `/mcp`.

Restart the assistant, approve its MCPSense connection if prompted, and ask it to run `mcpsense_status`. To try the same first scan in any client, use a disposable project as the approved root and run `mcpsense init --example` in that project. Then ask:

Call `mcpsense_scan` on `mcp.json` in manifest mode, offline. Report the findings and what was inspected.

Setup preserves other servers and settings, keeps an exact private backup of an existing configuration, and prints its location. Running the same setup twice does not rewrite it. A different existing `mcpsense` entry is preserved unless you pass `--replace`, which keeps a backup. Setup does not silently expand its permissions or change its approved project.

Default locations: Cursor uses `~/.cursor/mcp.json`; VS Code uses the approved project's `.vscode/mcp.json`; Copilot uses `$COPILOT_HOME/mcp-config.json` or `~/.copilot/mcp-config.json`; Claude Code uses `~/.claude.json`, or the project's `.mcp.json` when you pass `--root` (that file must be approved inside Claude Code); Codex uses `$CODEX_HOME/config.toml` or `~/.codex/config.toml`. Claude Desktop uses its standard Windows/macOS/Linux location (Linux: `~/.config/Claude/claude_desktop_config.json`). Packaged Windows builds read a private copy under `%LOCALAPPDATA%`, so setup writes every Claude Desktop settings folder that exists; other platforms require its actual `--config` path. Shared project settings contain machine-specific absolute launch paths: keep these local or adapt them before sharing with teammates.

VS Code currently forwards eligible `.vscode/mcp.json` entries to its Copilot runtime. `--client copilot` writes the direct portable Copilot configuration instead. The [VS Code format reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) explains that distinction; Claude Desktop locations follow the [official local-server guide](https://modelcontextprotocol.io/docs/develop/connect-local-servers).

OpenCode uses the selected project's `opencode.json` or `opencode.jsonc`. `--client opencode` works for OpenCode 1 and 2 and follows the layout your file already has; `--client opencode-v2` starts a new file in the [version 2 layout](https://opencode.ai/docs/mcp-servers/). If both files exist, pass `--config` with the one your project uses. With MCPSense 0.5.0, use the generic snippet below and place the executable followed by its arguments in OpenCode's local server `command` array.

For another location, add `--config /path/to/settings`. JSON client files must be valid JSON; files containing comments, invalid settings, symlinks, or incompatible Codex inline tables are preserved with an error. Generate a snippet and merge it in your editor:

```sh
mcpsense mcp config --client cursor --root .
mcpsense mcp config --client codex --root .
mcpsense mcp config --client opencode --root .
```

For any assistant with local stdio MCP support, generate a portable `command` and `args` pair with `mcpsense mcp config --client generic --root .` and place it in the assistant's MCP settings. Pass each argument as its own value. If the assistant has a terminal but lacks local MCP support, run `mcpsense scan <path> --offline --severity info --format json` in the project.

The npm route needs Node.js 22+/npm, with no Go compiler or MCPSense `.exe`. The independent Go route needs Go 1.22+, with no Node/npm. Use a persistent global npm installation for setup: temporary `npx` cache paths are never saved, so `npx mcpsense@latest mcp install` first installs the package globally. For this preview, build a persistent native binary from the checkout, or build the npm runtime and install the resulting local tarball as described below.

### Connect the Cline CLI

With Cline CLI and Node.js 22+ installed, replace the last argument with the full path to the local project you want to inspect. Keep the quotes around the path, including on Windows.

```sh
cline mcp install mcpsense --yes -- npx --yes --ignore-scripts --registry=https://registry.npmjs.org/ --package=mcpsense@0.7.0 -- mcpsense mcp serve --root "/absolute/path/to/your/project"
```

Cline saves the connection in its MCP settings. MCPSense runs offline and read-only within the selected project. Start a Cline session and ask for `mcpsense_status` to confirm the root and version before scanning. This command pins the npm package to 0.5.1. Update the package version in the connection when you want to move to a newer release.

## What you can ask

| Tool | Purpose |
| --- | --- |
| `mcpsense_status` | Installed engine version, approved root, startup permissions, supported modes. |
| `mcpsense_discover` | Find common configuration paths inside the approved project without reading their contents into chat. |
| `mcpsense_checks` | Current complete check registry, directly from the installed scanner. |
| `mcpsense_protect` | Called by Claude Code's hooks before and after each action to block attacks. Assistants and people never call it. |
| `mcpsense_scan` | All implemented scanner modes and filters, explicit dependencies, guarded live metadata, baseline comparison, JSON/SARIF/terminal reports, optional exports. |
| `mcpsense_verify` | Compare equivalent completed JSON reports with the CLI's remediation verification. |
| `mcpsense_accept_baseline` | With write permission, accept current metadata only after explicit human review. |
| `mcpsense_init` | With write permission, create scanner settings or a synthetic example without replacing existing files. |

Examples:

> Inspect `.cursor/mcp.json` offline. Do not start any configured commands.

> Scan this project's source and instruction files. Explain the high-severity findings and suggested actions.

> Inspect `package-lock.json` offline and explain unresolved package identities. Do not install dependencies.

> Compare `before.json` with `after.json`. Only claim a resolution if their assessed coverage is comparable.

MCP scans default to all registered checks and severities, offline operation, and no baseline handling. Use `severity` to set a minimum when you want a narrower report. The findings panel displays that minimum when the scan omitted lower severities. `checks`, `exclude`, explicit `dependencies`, and all supported CLI scan modes are available. Select `format: "json"`, `"sarif"`, or `"cli"`; every completed scan also supplies its structured report. CLI display-only/compatibility flags are classified in the parity test. The CLI's unimplemented `--probe` is not advertised as a working MCP feature. Version checks and package updates remain terminal maintenance commands.

Supporting MCP Apps hosts can show a local findings panel with severity filters and expandable remediation. Other hosts receive the same structured and text report. The view has no network access and renders finding text as text. It does not change permissions or approve fixes.

Maintainers can inspect the embedded view with synthetic data using `node scripts/mcp-app-preview.cjs`. Open the printed local URL, check severity filtering and remediation details, and use its completed, zero-findings, failed, and cancelled test states. This local test host does not establish that every assistant implements MCP Apps.

## Choose permissions deliberately

Default setup permits local inspection within one approved directory. Networking, local server execution, and writes are disabled. Existing client configs are inspected as data; configured commands are not automatically launched. `mcpsense_status` shows the actual grants.

To enable a broader workflow, generate a new configuration with only the required startup permissions and review the existing entry before replacing it:

```sh
# Online OSV queries and public HTTP metadata
mcpsense mcp config --client cursor --root . --allow-network
# Explicitly selected local MCP executables
mcpsense mcp config --client cursor --root . --allow-network --allow-exec
# Also permit a selected loopback/private HTTP endpoint
mcpsense mcp config --client cursor --root . --allow-network --allow-private-network
# Report exports, example/settings creation, reviewed baseline acceptance
mcpsense mcp config --client cursor --root . --allow-write
```

Grants can be combined. Each live scan must also request `offline: false`; starting a program needs `allow_exec: true`; private endpoints need `allow_private_network: true`. Scanner URL validation still blocks metadata/link-local endpoints. Live inspection discovers advertised metadata without invoking target tools. Explicit local executables and their literal arguments run with your OS privileges; the root scope is not an OS sandbox for those programs or protection against concurrent malicious filesystem changes.

Scans never create a baseline implicitly. Supply an existing `baseline` to compare it; `require_metadata_baseline: true` fails if supported metadata differs. To accept a new reference, first review the target, then explicitly approve `mcpsense_accept_baseline` with its `baseline` path and `reviewed: true`. A clean scan is not approval. Baselines can replace a reviewed reference; report exports require new files and never overwrite an existing report. Output parent directories must already exist within the approved root.

MCP resolves local targets to canonical absolute paths for root approval. When sharing reports or baselines with terminal scans, use that same absolute target path; directory aliases, Windows short names, and relative target spellings can produce different CLI evidence identities. An existing reference with a different target identity is rejected for review rather than silently accepted or rewritten.

The scanner executes locally. Findings, selected target paths, and report metadata are returned to the assistant and may be processed by its model provider. Secret redaction is best effort; inspect your sharing policy. Online advisory lookup discloses recognized package names and versions to OSV. A completed scan, zero findings, or a score of 100 does not establish safety or enforce runtime authorization. This MCP interface is an inspection assistant, not an inline gateway that blocks other MCP servers' tool calls.

## Updates stay together

```sh
mcpsense update --check
mcpsense update
```

Restart the MCP connection after an installed update, then ask for `mcpsense_status` to confirm the new version. Generated settings point at the persistent installed entrypoint, not a versioned download or an `npx` cache. Both interfaces load the same release artifact. The MCP server does not silently download software or replace a running engine.

The test suite checks CLI option mappings, the live check registry, CLI/MCP version and finding parity, actual stdio workflows, permission denials, baseline review, report export, client setup, and both official SDK generations. Native Windows/Linux and npm Windows/Linux/macOS run these through the existing CI/release gates. New CLI flags fail the parity test until mapped or explicitly classified, preventing an independently outdated MCP feature list.

## Try this checkout before publication

Native Go, from the repository (choose your binary name on Windows):

```sh
go build -o bin/mcpsense-preview ./cmd/mcpsense
./bin/mcpsense-preview mcp install --client cursor --root /path/to/project
```

For an npm preview, maintainers use the pinned production Go compiler to build the bundled runtime. End users of the resulting package do not need Go:

```sh
node scripts/build-npm-runtime.cjs
npm pack ./npm --ignore-scripts
npm install -g ./mcpsense-0.5.0.tgz
mcpsense mcp install --client cursor --root /path/to/project
```

This local candidate identifies itself as 0.5.0; it is not a public release. Reinstall the published package when done. Do not relabel candidate bytes as an existing version. Final release approval must confirm the new version and refresh the public onboarding text.

The server supports stdio only, both legacy initialization (2024-11-05 through 2025-11-25) and per-request modern MCP (2026-07-28). It uses a cooperative 60-second operation timeout, an 8 MiB protocol-message limit, a 3 MiB rendered-report limit, and one active tool operation per server process. Cancellation stops supported ongoing work and suppresses success responses; local analysis must reach a cancellation checkpoint, and writes already completed are not rolled back. Oversized targets need smaller inspections. If a connection fails, check the assistant's MCP logs, the configured approved root, the installed runtime, and `mcpsense mcp serve --help`.

Protocol references: [modern versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio), [legacy tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools), [MCP Apps](https://apps.extensions.modelcontextprotocol.io/api/documents/Quickstart.html).
