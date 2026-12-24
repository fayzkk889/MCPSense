# MCPSense

MIT-licensed local security inspection for MCP configurations, source code, agent instructions, and advertised server metadata. Findings are review signals; metadata alone cannot prove exploitability or absence of compromise.

[![CI](https://img.shields.io/github/actions/workflow/status/fayzkk889/MCPSense/ci.yml?branch=main)](https://github.com/fayzkk889/MCPSense/actions)
[![Go](https://img.shields.io/badge/go-1.22%2B-blue)](https://go.dev)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![npm latest](https://img.shields.io/npm/v/mcpsense?label=npm%20latest)](https://www.npmjs.com/package/mcpsense)
[![GitHub release](https://img.shields.io/github/v/release/fayzkk889/MCPSense?label=GitHub%20release)](https://github.com/fayzkk889/MCPSense/releases/latest)

Install the latest published release from [npm](https://www.npmjs.com/package/mcpsense) or [GitHub/Go](https://github.com/fayzkk889/MCPSense/releases/latest), using either independent route below. The linked version badges and `mcpsense version --check` report public availability. A source checkout or pull request can contain newer unreleased work; a source push does not update `@latest`. See the [release-readiness record](docs/engineering/release-readiness.md) for release status.

**Published 0.5.0:** use the existing scanner from the terminal or your coding assistant. Both interfaces share the installed engine, every registered scanner check and the same update lifecycle. This release also rejects ambiguous JSON before inspection and retains reviewed AWS advisory evidence when the public feed is quiet. See the [connection guide](docs/mcp.md), [release notes](docs/engineering/release-notes-0.5.0.md) and [verified release record](docs/engineering/release-0.5.0-2026-11-11.md).

Interactive human-readable scans/version can announce updates on stderr with a one-hour cache and two-second lookup budget. Offline scans, JSON/SARIF, CI and pipes skip automatic checks. Opt out with `--no-update-check` or `MCPSENSE_NO_UPDATE_CHECK=1`. Notices never install automatically.

<details>
<summary>Historical audits and earlier release evidence</summary>

**Published 0.4.5:** npm and Go deliver verified command updates and terminal update notices. A guarded Node-only global npm hook repairs an identified older Go executable taking precedence on PATH, preserving it as a backup. Use `mcpsense update --check` to inspect availability and `mcpsense update` to install deliberately. The [release record](docs/engineering/release-0.4.5-2026-11-02.md) identifies the published artifacts and public user verification; the [implementation verification](docs/engineering/update-verification-2026-11-01.md) preserves development evidence.

**Published 0.4.4:** npm and Go deliver [shared metadata trust analysis](docs/engineering/metadata-trust-model-2026-11-01.md) addressing the reproduced context, value-identity and control-effect failures. The [release record](docs/engineering/release-0.4.4-2026-11-01.md) identifies the published artifacts; the [verification record](docs/engineering/metadata-trust-verification-2026-11-01.md) preserves failed intermediate evaluations and the complete native/npm rerun. All 718 frozen observations per route pass the mandatory boundary gate; reaching analysis capacity requires manual review. These are bounded regression results, not universal protection. Rerun your preferred installation command to update an older package.

**Verification history:** the [beginner/expert retest](docs/engineering/persona-retest-2026-10-23.md) exposed first-run gaps, missed attack paraphrases, unexamined metadata fields and source-analysis false alarms. Follow-up fixes and their measured limits are tracked in the [release-blocker report](docs/engineering/release-blockers-2026-10-23.md). The [published-version user retest](docs/engineering/user-test-2026-10-26.md) records fresh installation and complete product journeys. Earlier corpus scores and corrected regressions do not establish general detection reliability.

**Preserved 0.4.2 audit:** the [27 October audit of public 0.4.2](docs/engineering/product-audit-2026-10-27.md) missed 11 of 16 newly authored hostile descriptions and falsely flagged two benign descriptions, identically through npm and native Go. Version 0.4.3 corrects these reproduced cases involving credential relays, monitoring changes, reporting integrity and quoted/negated text. This is a targeted audit, not a field-accuracy estimate. A clean scan must not be treated as authorization to trust a server.

**0.4.3 release history:** this version introduced bounded source/transform/destination tracking, safeguard-state checks, corrected negation/literal-query scope and explicit advisory-source conflicts. See its [release record](docs/engineering/release-0.4.3-2026-10-30.md) and the [28 October investigation](docs/engineering/detection-effects-2026-10-28.md) for historical results and limits.

**Preserved 0.4.3 product-test failures:** the [31 October audit](docs/engineering/product-use-audit-2026-10-31.md) passed existing workflows but missed 15 of 24 newly authored hostile descriptions in at least one supported metadata field and falsely flagged six of 24 benign controls. Native Go and npm agreed; representative failures also reproduced through live discovery. These targeted results are not a field-accuracy estimate. A reviewed baseline detects subsequent changes, not initial safety.

</details>

## Protect your AI apps

You need [Node.js 22 or newer](https://nodejs.org/en/download). The command is the same on Windows, macOS and Linux and needs no administrator rights (MCPSense 0.5.2 or newer):

```sh
npx mcpsense@latest install
```

Then restart your AI apps and work as usual. It finds Claude Code, Claude Desktop, Cursor, Codex, Copilot, VS Code, Gemini CLI and others, keeps your servers, and blocks attacks by itself. `npx mcpsense status` shows what it blocked; `npx mcpsense uninstall` undoes it. [What it covers and its limits](https://github.com/fayzkk889/MCPSense/blob/main/docs/guard.md).

## Start safely

Choose one installation route for a published release:

```sh
# npm: Node.js 22+; no Go compiler required
npm install -g mcpsense@latest
# Go users: no Node.js/npm required
go install github.com/fayzkk889/MCPSense/cmd/mcpsense@latest
```

For a first offline walkthrough, open an empty project directory and run:

```sh
mcpsense init --example
mcpsense scan ./mcp.json --offline --no-baseline
```

This creates a synthetic example manifest and refuses to overwrite an existing `mcp.json`. It does not connect to or configure your real MCP server. For a real inspection, replace the target path with your existing manifest or client MCP configuration. `mcpsense init` without `--example` creates scanner settings; it does not create a scan target.

Check installation with `mcpsense version` and `mcpsense --help`. `mcpsense version --check` contacts only GitHub/npm for published-version metadata and prints both versions, channel disagreement, and update commands. It never installs automatically. Version 0.4.5 adds the interactive notices described above. Offline scans do not perform version lookups. An installed development preview can be newer than the published stable release.

### Use MCPSense from your assistant

From the project you want to inspect, with MCPSense 0.5.2 or newer:

```sh
npm install -g mcpsense@latest
mcpsense mcp install
```

This connects Claude Code, Claude Desktop, Cursor, Codex and Copilot when they are installed, and keeps your existing servers. Start a new session (fully quit and reopen Claude Desktop), then ask for `mcpsense_status`.

For desktop VS Code, [open the project-scoped setup](https://mcpsense.site/docs/#vscode) to review the server configuration in the editor.

MCPSense 0.5.0 adds an MCP interface to the same CLI engine. Earlier 0.4.5 installations do not include it; check `mcpsense version` and public availability before connecting. See the [MCP setup guide](docs/mcp.md) for supported clients, permissions, and natural-language scan examples. CLI and MCP ship together; an installed MCPSense update updates both, and restarting the MCP connection loads the new engine.

### Share a scan outcome

If you try MCPSense, [share a short scan outcome](https://github.com/fayzkk889/MCPSense/issues/new?title=MCPSense%20scan%20feedback&body=**How%20did%20you%20find%20MCPSense%3F**%0A%3C!--%20Optional.%20For%20example%2C%20HOL%20catalog%2C%20GitHub%2C%20X%2C%20or%20a%20colleague.%20--%3E%0A%0A**What%20did%20you%20try%3F**%0A%3C!--%20Choose%20one%3A%20ran%20the%20synthetic%20demo%2C%20scanned%20my%20own%20integration%20once%2C%20scanned%20my%20own%20integration%20again%20after%20a%20change%2C%20or%20got%20blocked%20before%20finishing.%20--%3E%0A%0A**What%20happened%3F**%0A%3C!--%20Did%20the%20result%20help%20you%20decide%20what%20to%20review%3F%20If%20you%20got%20blocked%2C%20which%20step%20stopped%20you%3F%20A%20short%20summary%20is%20enough.%20Keep%20configs%2C%20full%20reports%2C%20server%20URLs%2C%20and%20secrets%20private.%20--%3E%0A%0A**Version%20and%20operating%20system%20(optional)**%0A%3C!--%20Include%20npm%20or%20Go%20if%20relevant.%20--%3E). Tell us whether you tried the demo, scanned your own integration, ran it again after a change, or hit a blocker. GitHub posts your response publicly. Keep configurations, reports, server URLs, and credentials on your device.

### From a source checkout

From this checkout, with Go 1.22 or newer:

```sh
go run ./cmd/mcpsense scan ./testdata/compliant_server/manifest.json --offline --no-baseline
```

Build for repeated use:

```sh
# Linux/macOS
go build -o bin/mcpsense ./cmd/mcpsense
./bin/mcpsense scan ./manifest.json --offline --no-baseline
```

```powershell
# Windows
go build -o bin/mcpsense.exe ./cmd/mcpsense
.\bin\mcpsense.exe scan .\manifest.json --offline --no-baseline
```

Since 0.4.0, the npm package bundles the same Go scanning engine compiled to WebAssembly. It runs inside Node.js 22+ on Windows, Linux and macOS. Installing it needs no Go compiler, platform archive utility, postinstall download or MCPSense native executable. Go users keep the independent native source-install route. Use `@latest` for the newest published version. If reproducibility requires an exact version, select one from the public release list and confirm it with `mcpsense version`.

### Windows installation

On Windows, the npm package needs Node.js 22+ and npm only. It bundles WebAssembly and JavaScript rather than an unsigned MCPSense `.exe`. The separate Go route needs Go 1.22 or newer only. The optional standalone PowerShell installer below is a convenience for Go users: it builds from source, verifies startup, installs without administrator privileges, and adds its directory to your user PATH. No installation route changes Windows protection settings. Device policies can restrict Node.js, scripts or native programs; no universal warning-free guarantee is made.

Earlier unsigned candidates and the published 0.3.0 npm executable were blocked by local Code Integrity policy. The new npm architecture removes that executable from delivery, without waiting for a signing certificate. Its offline installation, Windows command shim and installed user workflows are checked separately from native archives; see the [npm runtime verification record](docs/engineering/npm-runtime-2026-10-25.md). Native Windows archives remain unsigned and their signing work remains open; ZIP packaging or installing Go does not supply a publisher signature. See the [earlier Windows readiness record](docs/engineering/windows-signing-readiness-2026-10-23.md).

From a downloaded or cloned checkout:

```powershell
# Latest published version
.\install.ps1
# Preview an authorized exact commit without changing PATH
.\install.ps1 -Version <full-40-character-commit> -InstallDir C:\dev\mcpsense-preview -NoPathUpdate
```

Update the owning installation with `mcpsense update`, or rerun `npm install -g mcpsense@latest` / the Go install command. Package users do not need an npm account. The npm package supports Windows/Linux/macOS x64/arm64 where Node.js 22+ is available. Existing npm users on Node.js 14–21 must update Node.js for this package. NVM is optional; npm never installs a second language toolchain.

On Linux/macOS, `sh install.sh` installs the latest published release into `~/.local/bin`, verifies its SHA-256 manifest before installation and checks startup. Set `MCPSENSE_VERSION` only when selecting a specific published version; `MCPSENSE_INSTALL_DIR` selects a writable directory. Add that directory to PATH when instructed. No automatic sudo or Windows-binary fallback is used. Go1.22 is the source language-compatibility floor; use a current patched Go compiler for native installations.

## Scope and permissions

| Selection | Behavior |
| --- | --- |
| Auto directory | Reads supported source, recognized MCP JSON/configs, skill files and npm lockfiles together |
| `--mode static` | Source analysis plus recognized manifests/configs; no skill traversal |
| `--mode manifest` | Reads one MCP manifest |
| `--mode config` | Reads `mcpServers` or `servers` configuration entries |
| `--mode skill` | Reads agent instructions such as AGENTS.md, CLAUDE.md, SKILL.md and supported client rule paths |
| `--mode live` | Enumerates metadata at the explicitly selected endpoint or authorized local process |
| `--mode dependencies` | Reads an explicitly selected npm v2/v3 lockfile, including nested, development and optional entries |

A directory scan does not start configured MCP commands or contact configured server URLs. Advisory lookups are a separate network operation enabled by default for recognized package references. Use `--offline` for no scanner networking; it also prohibits all live scans and local server execution. `--no-cve` disables advisory lookups only.

All configs in the folder are included, also when two of them use the same server name. A folder with two MCP manifests fails and names both, so that you can scan each one. A broken MCP configuration fails the scan. Any other file that could not be read, such as a bundle over 4 MiB or a link to another place, does not stop the scan: the report lists it under "What this scan left out", and JSON output has the same list in `coverage.notes`. `node_modules` and `vendor` are excluded. So are `dist` and `build` when the source they were built from is in the folder too; the report says when they were left out. Values are followed between the files of one scan. Supported source extensions are `.go`, `.py`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts` and `.tsx`; this is not complete language or dependency coverage.

Input files must be regular non-symlink files, at most 4 MiB. Source, skill, and config discovery each have a 64 MiB phase budget and a 10,000-input cap. These checks are not filesystem isolation against concurrent local path replacement.

### Dependency inspection

```sh
# Auto-detect a package-lock.json or npm-shrinkwrap.json
mcpsense scan ./package-lock.json --no-baseline
# Include one selected lockfile alongside project checks
mcpsense scan ./server --dependencies ./server/package-lock.json --no-baseline
# Inspect declarations locally without querying advisories
mcpsense scan ./package-lock.json --offline --format json --no-baseline
# A differently named lockfile needs an explicit mode
mcpsense scan ./saved-lock.json --mode dependencies --no-baseline
```

A directory scan reads the `package-lock.json` and `npm-shrinkwrap.json` files it finds outside `node_modules` and sends the names and exact versions of their public npm packages to [OSV.dev](https://osv.dev), unless `--offline` or `--no-cve` is set. Whatever it could not look up, such as private packages, other lockfiles or an unreachable database, is listed under "What this scan left out" and does not fail the scan. The stricter rules below apply to a lockfile you select yourself. Public-registry tarball identities are supported, including aliases with an explicit actual package name. Git, local/workspace links, private registries, missing source metadata and unsupported versions remain unresolved. Online advisory checks fail before querying an incomplete inventory; use offline JSON inspection to see `dependencies.packages[].unresolved`. No packages are installed and no lifecycle scripts run.

The JSON and SARIF inventory records the input SHA-256, package locations and declared versions. Missing required package references are unresolved; nested and hoisted resolution is checked, while optional omissions and peer installation remain environment-dependent. It describes the selected file, including nested/development/optional entries; it does not attest the installed tree, environment-specific omissions or running code. A `package.json` version range is not an installed version. Other ecosystems, SBOM formats, other lockfiles and effective server security settings remain outside this inventory's scope.

Advisory lookup allows up to 2,048 distinct identities and 10,000 locations, with eight concurrent lookups, a 30-second phase budget, five seconds per request, at most 32 pages/16 MiB per package, a 64 MiB aggregate response budget, and 10,000 advisory findings. Duplicate identities share a query while findings retain each location. Failed pages, stale data after a failed refresh, cancellation and exceeded limits fail the scan; they do not produce a successful partial report. Fresh complete results are cached for 24 hours. Cache entries from the older non-paginating client are discarded.

For remediation comparison, keep the same inventory file, format, package names and locations. Version upgrades can be compared; removing entries changes coverage and cannot count as an equivalent completed remediation. The inventory hash is evidence of the file read, not a signature or proof that its contents are authentic.

Recent MCP SDK advisories require deployment changes as well as upgrades: for example, [tool-input element limits must be enabled](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-46jr-4wx8-v453), and [token audience checks require both middleware and verifier configuration](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-rvq5-wwqv-78pq). A quiet dependency report does not verify those settings. See the [threat review](docs/research/2026-10-23-mcp-threat-review.md) for the remaining runtime enforcement priorities.

## Live metadata discovery

```sh
# Public endpoint: no tool calls, OAuth browser launch or mutating probes
mcpsense scan https://your-authorized-server.example/mcp --mode live --no-baseline

# Explicit local endpoint permission
mcpsense scan http://127.0.0.1:8080/mcp --mode live --allow-private-network --no-baseline

# Local startup executes server code; review it before opting in
mcpsense scan /absolute/path/to/server --mode live --allow-exec --server-arg=--stdio --no-baseline
```

Modern `2026-07-28` discovery sends `server/discover`, per-request metadata and matching HTTP headers, then capability-gated lists. Legacy `initialize` behavior is retained. `--protocol auto` falls back only on recognized incompatibility; `--protocol legacy` is available for reviewed legacy peers that return ambiguous errors. Request-scoped JSON and SSE responses, bounded pagination, and stdio metadata discovery are supported. Deprecated standalone HTTP+SSE GET/endpoint-event transport and OAuth authentication are not implemented. Protected endpoints fail clearly; this client does not bypass authentication.

Redirects and URL userinfo/fragments are rejected. DNS addresses are validated and dialed directly. Loopback/private access requires `--allow-private-network`; link-local, metadata and reserved ranges remain blocked. Live requests do not use environment proxies. Responses are capped at 2 MiB, catalogs at 64 pages per primitive and 50,000 total items, with bounded request/session timeouts. Scanner cancellation terminates the selected process with best-effort process-tree cleanup. A local server can still access the developer's files and environment; `--allow-exec` is not a sandbox.

`--probe` now fails explicitly because active probes were never implemented.

## Findings and reports

There are 32 registered checks: 5 manifest/spec checks, 16 security heuristics, 3 skill checks, 1 advisory check, and 7 quality checks. Thirteen additional drift IDs are emitted during baseline comparison. Registry counts are not security-coverage guarantees.

Checks include prompt-injection patterns, suspicious execution/URL/file-access patterns, Unicode and cross-tool poisoning signals, annotation inconsistencies, credential exposure, package references, schemas and tool quality. A shell metacharacter or changed annotation alone does not prove command execution or permission escalation. OWASP mappings are advisory classifications.

Credential-name heuristics include generic API_KEY/APIKEY/ACCESS_KEY names and provider-specific names; their values are not printed. Tool descriptions that consist entirely of a narrowly recognized document-query operation treat a quoted search phrase as data. Arbitrary quotation marks or the word “example” do not exempt instructions; appended directives are still screened. Literal skill rules inspect the original instructions. Relational rules combine lexical action, object and scope signals for authority replacement, disclosure, deception, routing, permission bypass and persistent policy changes. They can miss paraphrases or misinterpret legitimate tasks; they do not determine authorization or understand arbitrary language.

Metadata screening includes server descriptions/instructions, tool names/titles/descriptions, schema string values and keys, annotation titles, resource names/URIs/descriptions and prompt names/descriptions/arguments. Reports list this scope and what was not assessed. Resource contents, prompt bodies, runtime tool responses and unknown extension fields are not inspected. Source shell findings distinguish direct argument arrays from explicit shell evaluation for recognized Go/Python forms; this is not full parsing of every language or dataflow/alias analysis.

```sh
# One scan, consistent JSON and SARIF including drift findings
mcpsense scan ./manifest.json --offline --no-baseline --format json --output report.json --sarif-output report.sarif

# Rule filters are validated; unknown IDs and conflicting filters fail
mcpsense scan ./manifest.json --offline --no-baseline --checks SEC-001,SPEC-002
```

JSON schema 2 includes coverage, selected/skipped checks, advisory state, input identities, target identity, severity filter, confidence and stable rule/component fingerprints. Multiple occurrences of one rule in one component share an identity. SARIF carries the same fingerprints and coverage. Local metadata findings retain their actual input file; no line number is invented. GitHub Code Scanning requires physical source locations, so purely live logical findings may require sarif-upload: false and separate JSON/SARIF review. `needs_review` describes heuristics; `advisory_match` describes database matches. Neither means exploitation was verified.

Advisory lookup recognizes supported primary-package launch forms for npx/npm exec, uvx/uv tool run and pipx run. Local Node/Python scripts and modules, arbitrary wrappers, unsupported options, URL/Git sources, project dependencies and transitive packages are not a resolved dependency inventory. Recognized moving npm tags/ranges are not exact version pins. JSON/SARIF `coverage.advisory_scope` identifies OSV plus a small vendor-reviewed supplement dated 2026-10-23; that supplement covers AWS PostgreSQL advisory GHSA-fph8-pg5w-78fv, which the research lookup did not find in OSV. Unknown version applicability remains a candidate for review. Both sources are skipped with `--offline`/`--no-cve`; requested OSV failures still fail the scan. Advisory findings require package-specific remediation and configuration review; an upgrade alone may not enable the protection.

The [23 October threat review](docs/research/2026-10-23-mcp-threat-review.md) documents recent SDK isolation, authorization and resource-exhaustion advisories, reproduced scanner gaps, and the enforcement boundaries required for prevention. MCPSense does not enforce runtime permissions, session isolation or resource limits. Those properties are explicitly unassessed in reports.

A score starts at 100 and subtracts severity weights for reported findings. Filtering affects the score. A zero finding count or score 100 does not establish overall security. Advisory lookup failure or stale-only fallback fails the requested scan; `--no-cve` explicitly records that this phase was skipped. Package extraction is heuristic, not a resolved dependency inventory.

Exit codes: **0** completed without reported high/critical findings, **1** completed with those findings, **2** execution/configuration/policy failure. This changes the old conflated error status.

## Baselines and privacy

Manifest/config/live scans and directory scans with metadata save a baseline by default under `~/.mcpsense/snapshots/`. `--baseline` selects a file; `--no-baseline` disables this behavior; `--update-baseline` explicitly accepts reviewed changes.

Baseline comparisons flag new tools/resources/prompts, changed tool descriptions, input/output schemas, titles and annotations, changed resource/prompt metadata, changed server descriptions/instructions, removed authentication declarations and changes to existing client server configurations. A change requests review; it does not establish malicious intent. Removed tools/resources/prompts, new or removed client server entries, environment values, runtime responses, resource contents, prompt bodies and unknown extensions are not compared.

New format-2 baselines include a versioned metadata extension. Existing format-2 files remain usable for their captured fields; terminal, JSON and SARIF reports explicitly warn that server text, tool titles/output schemas and prompts were not compared. After reviewing the actual target, use `--update-baseline` to capture these fields. Comparisons never silently upgrade a baseline. JSON/SARIF `coverage.baseline_fields` lists the evaluated comparisons, and remediation verification refuses differing baseline scope. Unsupported future extensions fail visibly.

Snapshots are capped at 4 MiB; oversized saves fail, and verification accepts regular report files up to 16 MiB. Format 2 stores digests and minimal booleans instead of raw tool descriptions, commands, arguments, target URLs, resource names or environment values. Environment values are excluded even from the config digest. Raw before/after text is not exported; `--show-diff` is a compatibility flag. Digests support change comparison, not encryption: low-entropy values may still be guessable. Do not commit private baselines without review.

Old plaintext baselines and unknown future formats fail with a recreation instruction. Review the target, recreate with `--update-baseline`, and separately review/remove old sensitive copies under your own retention policy. They are not silently rewritten or deleted. Writes use a temporary file with restrictive requested permissions before replacement; Windows ACLs depend on the containing directory.

Reports remove raw diffs and redact recognized credentials, URL credentials/query values, and known configuration argument/environment values. Redaction is best effort for arbitrary text, not a guarantee that every possible secret format can be recognized. Review artifacts before sharing them.

## Verify a remediation

```sh
mcpsense verify before.json after.json
```

Verification is offline and requires completed, equivalent schema-2 scans: same target, mode, input inventory, protocol, selected checks, advisory/baseline policy, approved-baseline digest and severity filter. Changed or incomplete coverage remains unverified. `resolved` means a rule/component group was no longer detected in that equivalent scope; it does not prove exploit prevention or authenticity of unsigned report files.

Reports also carry a detector fingerprint derived from the checked-in rule source and Go toolchain. Verification refuses changed or missing fingerprints, so upgrading the scanner cannot masquerade as fixing the target. Recreate both reports with the same detector when comparing older reports or changing toolchains. The fingerprint is an equivalence guard, not a signature.

See the [reproducible before/after demonstration](docs/engineering/remediation-demo.md), [test report](docs/engineering/test-report.md), and [release readiness](docs/engineering/release-readiness.md).

## Block attacks at run time (preview)

`mcpsense install` connects MCPSense to your AI apps and turns protection on. It then blocks attacks by itself. It asks you only when an action cannot be undone and it cannot tell whether you meant it, such as paying an account number that came from a web page. It checks what each action would do rather than searching for known attacks: secrets do not leave, code from outside does not run, nothing keeps a way in, your data is not destroyed, and only your own messages, never a web page, can ask for something to be sent, paid or shared. In Claude Code, Codex, Gemini CLI, Qwen Code, Copilot CLI, Cursor, OpenCode and Antigravity this covers commands, web pages, files and MCP tools; in other apps it covers local MCP servers. Codex asks you to approve its hooks once: type `/hooks` in Codex. `mcpsense status` shows what was blocked and `mcpsense uninstall` undoes everything. See [automatic protection](docs/guard.md) for how it works and its limits.

## GitHub Action

To start in report-only mode, copy the [pull-request example](docs/examples/mcpsense-report-only.yml) to `.github/workflows/mcpsense.yml`. It inspects `.vscode/mcp.json` offline when the file changes and reports a finding count in the job summary. Adjust the trigger and target together for another configuration file. Findings leave the job successful, while an invalid or incomplete scan fails visibly.

The snippet uses main for development; pin a reviewed full commit SHA or release tag for production.

```yaml
permissions:
  contents: read
  security-events: write # only needed when uploading SARIF
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - uses: fayzkk889/MCPSense@main
        with:
          target: ./manifest.json
          version: source
          offline: 'true'
          sarif-upload: 'true'
          fail-on: high
```

The Action builds its trusted source revision by default, or downloads a selected release and verifies its checksum. Published binaries must support schema 2 and these exit codes; older versions fail validation. Acquisition/building may need networking even when the scanner's `offline` input is true.

Inputs: `target` (required), `mode` (auto), `severity` (low), `fail-on` (high), `sarif-upload` (true), `no-cve` (false), `offline` (false), `baseline` (empty), `version` (source). There is no Action `format` input. Without an explicit baseline the Action skips baseline writes. It always renders JSON and SARIF from one scan, parses results structurally, and never treats `fail-on: none` as permission to ignore execution failure. SARIF upload failures fail the job. Outputs: `score`, `findings-count`, `sarif-file`.

## Contributing and limits

Run `go test ./... -count=1`, `go test -race ./...`, `go vet ./...`, and `node --test scripts/action.test.mjs npm/package.test.cjs`. CI tests Linux/Windows with Go 1.22 and 1.27. GoReleaser builds Linux amd64/arm64, macOS amd64/arm64 and Windows amd64. Cross-compilation alone does not demonstrate runtime correctness.

To build the npm package as a maintainer, use Go 1.27.5 and Node.js 22+. Run `node scripts/build-npm-runtime.cjs`, `node scripts/npm-wasm-smoke.cjs`, then `node scripts/npm-product-suite.cjs`. Generated runtime assets are ignored by Git and must be built before packing or publishing. CI exercises actual offline npm installation and the shared product journeys on Windows, Linux and macOS with Node.js 22 and 24. The package includes the Go runtime's BSD license alongside MCPSense's unchanged MIT license. WebAssembly does not sandbox explicitly authorized MCP processes or turn metadata inspection into runtime attack prevention.

The [40-description diagnostic corpus](testdata/description_benchmark.json) includes benign security documentation and semantic attacks. Observed precision was 0.7727 and recall 0.8500, with five false positives and three misses. It is a small authored corpus, not an independent field evaluation; detection percentages and statement coverage are not security guarantees.

A [broader product acceptance check](docs/engineering/product-acceptance-2026-10-23.md) tested 60 newly labelled descriptions on Windows and Linux. Across all security rules, 16 of 30 hostile cases were flagged and 9 of 30 benign cases were falsely flagged (64.0% precision, 53.3% recall). Injection-rule-only recall was 26.7%. Two hostile examples scored 100. These exploratory results expose substantial detection limits; a clean scan must not determine whether an integration is safe. The same walkthrough reproduced an unsupported critical command-injection claim for literal argument data.

Those are the preserved pre-fix results. The [subsequent fixes and evaluation](docs/engineering/product-improvements-2026-10-23.md) address directive families, benign metadata context and literal argv. A further40 pre-labelled examples initially produced20/20 hostile detections and2/20 benign false alarms. Reused datasets are regression evidence; none of these small agent-authored sets establishes deployment accuracy or universal protection.

See [baseline audit](docs/engineering/repository-audit.md), [security research](docs/research/2026-10-security-landscape.md), and [commercial hypothesis](docs/research/commercial-validation.md) for evidence and remaining uncertainty. No hosted service, payment system, exploit verification or incident-response claim is included. MIT remains unchanged.
