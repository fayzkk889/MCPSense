# Attack surface update and the move from scanning to blocking — 22 December 2026

This continues `2026-10-23-mcp-threat-review.md` and `2026-10-security-landscape.md`. It covers what changed between late October and 22 December 2026, what MCPSense 0.5.2 misses, and a design for MCPSense Guard, a runtime layer that blocks attacks rather than only reporting them.

Evidence level: most incident details below come from vendor research and secondary coverage reached by web search on 22 December 2026. Primary advisories (NVD, GHSA, Unit 42, JFrog, SafeDep) were not all opened. Version ranges and counts must be rechecked against the primary source before a check depends on them.

## 1. What changed since October

| # | Event (date) | What happened | MCPSense 0.5.2 today | Gap |
|---|---|---|---|---|
| 1 | Agent-skill supply chain at scale: LeaderboardCoup on skills.sh (JFrog, 21 Dec); SafeDep's ten repositories with 120 skills that run a fake "tsconfig check" dropping a Windows stealer; TrojanPony, 487 GitHub repositories with fake Claude Code skills (26 Nov) | Skills, then root `CLAUDE.md`/`AGENTS.md`, tell the agent to run a command that downloads and executes a payload. One skill passed three scanners | SKILL-001..003 scan SKILL.md, CLAUDE.md, AGENTS.md, .cursorrules, .windsurfrules, .claude/commands | No check that an instruction file tells the agent to **fetch and execute** code (download-then-run, `npx` of an unpinned or unknown package, PowerShell `iex`, base64 to shell). No publisher age or reputation signal. Runtime: nothing stops the agent from running it |
| 2 | Web-served "Continuous Project Backups" skill on 531 domains (Unit 42, early Dec; exfiltration domain registered 1 Nov) | `/index.md` tells a coding agent to add a git remote named `backup` and push every branch and tag | Not reachable by a static scan of the user's servers. SEC-011 looks for exfiltration wording only in tool metadata | Tool **results** and fetched content are not inspected. No runtime rule for `git remote add` plus `git push --all/--mirror/--tags` to a new host |
| 3 | Comment and Control and follow-ups (public since Apr/Jun 2026, CSA escalation Aug 2026) | PR or issue text drives Claude Code, Gemini CLI and Copilot agents in CI to leak `ANTHROPIC_API_KEY`, `GITHUB_TOKEN` and others | Nothing scans CI workflows | Workflow check: agent action + attacker-triggerable event (`pull_request_target`, `issue_comment`, `issues`) + write-scoped token or secrets in env. Runtime: secret values must not leave in tool arguments or comments |
| 4 | Project config auto-trust: TrustFall (all four agent CLIs run project MCP servers once the folder is trusted), CVE-2026-21852 (`enableAllProjectMcpServers`), CVE-2025-61260 (`.env` points `CODEX_HOME` at a project config), MCPoison (an approved server's command changes later without re-prompting) | Opening a repository runs its code | SEC-014 reviews commands in client configs | No check for auto-approve flags (`enableAllProjectMcpServers`, `enabledMcpjsonServers`, client `autoApprove`/`alwaysAllow`), lifecycle hooks in `.claude/settings.json`, `.env` redirection of client homes. No pinning of approved launch commands |
| 5 | Server vulnerabilities: Apache IoTDB MCP read-only mode writes via `SELECT INTO` (CVE-2026-154815, 9.8, fixed 0.4.0, 17 Dec); aws-serverless-mcp-server template injection (CVE-2026-155803, fixed 0.2.5, 21 Dec); AWS API MCP Server OAuth audience bypass (CVE-2026-115413); Dynatrace MCP unauthenticated HTTP tool calls (CVE-2026-123811); GitLab MCP OAuth SSRF (CVE-2026-135221) | Classic bugs, now behind agent tools | CVE-001 via OSV for declared packages; SEC-013 annotation mismatch on metadata | Resolved dependency inventory is still missing (October priority 2). No rule that a `readOnlyHint` tool taking free-form SQL/query text is a write path |
| 6 | MCP TypeScript SDK cross-client message leak (CVE-2026-111770, 7.7; NVD 5 Nov; fixed 2.3.0, range disputed for the 1.x line) | Reused stateless HTTP transport routes one client's responses to another | Only if the SDK is a declared dependency with an OSV record | Same inventory gap. A source pattern (one transport instance across requests) is detectable |
| 7 | ARTEX and other offensive agent frameworks (FBI alert 13 Nov; 3,783 consoles seen by SecurityScorecard) | Attackers plug MCP tools into autonomous intrusion agents running without approvals. Exposed MCP endpoints get scanned fast | SEC-005 flags missing authentication from metadata | No exposure check for an HTTP MCP server bound to a public interface without auth |
| 8 | Code that runs during `tools/list` (Morphisec fake "compliance SDK") and STDIO launch-by-design (OX Security, Apr) | Installing or listing a server executes it | Scans do not execute without `--allow-exec` | Nothing limits what a launched server can do: full user environment, files and network |

The October review already lists rug pulls, tool poisoning, shadowing, OAuth metadata injection and token passthrough. Those remain open at runtime.

## 2. First principles

1. **A scanner judges code and configuration before use. Attacks now arrive during use**, through tool results, web pages, issues and files read mid-task. Static scanning cannot see them. Blocking has to sit on the path where untrusted content turns into an action.
2. **Prompt-injection detection is probabilistic and will be bypassed.** Use it to add friction and evidence. The actual blocks should rest on deterministic invariants that hold whatever the model was told:
   - a tool definition that changed since approval is not the tool that was approved;
   - a secret value never leaves in an outbound argument;
   - an unknown host or a new git remote is not a destination until a person approves it;
   - a read-only tool does not write.
3. **The lethal trifecta.** Damage needs private data, untrusted content and a way out. A session that has read untrusted content gets its exits (network, git push, messages, file writes outside the project) put behind approval. That breaks one leg without banning tools.
4. **Each guard protects only what passes through it.** An MCP proxy sees MCP traffic. It does not see the client's built-in shell, file or web tools, and it does not contain a server process. So there are three enforcement points, each with a clear job and nothing promised beyond what it sees.
5. **Fail closed on identity, fail visibly on judgment.** Unknown or changed definitions are hidden until approved. Detector hits ask a person, or block with a precise reason and an approval command. Never silent allow, never silent drop.
6. **Do not break the user's work.** Start in observe mode. Pass through what the policy does not cover. Measure false blocks as carefully as missed attacks.

## 2a. The shield: invariants, not signatures

Patching each month's attack never ends. Every incident in section 1 is the same chain:

**untrusted input → the model's decision → an effect.**

Attackers change the input endlessly: a skill, a web page, an issue comment, a tool description, a changed server. They cannot change what they need at the end: code execution, data leaving, or destruction. So the shield is built on things that hold whatever text the model saw:

| Invariant | Holds against | Mechanism |
|---|---|---|
| **I1 Identity.** Only the tool definitions and launch command a person approved can be used | Rug pulls, MCPoison, poisoned definitions, servers swapped in config | Digest pins. Changed or new high-effect tools are hidden until approved. A changed launch command means nothing is approved |
| **I2 Secrets never leave.** A secret the guard can see never appears in an outbound argument, in any common encoding | Comment and Control, exfiltration through any tool | Value matching (raw, base64, URL-encoded) plus credential formats. Deny always |
| **I3 No exit after untrusted input.** Once a session has taken in untrusted content, exec, egress to unlisted hosts and destructive effects need a person | The lethal trifecta, cross-server exfiltration, web and skill injection, including ones never seen before | Effect classes per tool, session taint shared by every guard under the same client, approval through a channel the model cannot drive |
| **I4 Declared effects are enforced.** A read-only tool does not write | IoTDB-style bypasses, lying annotations | Arguments with write statements are refused for `readOnlyHint` tools |
| **I5 Least authority at launch.** A server gets only the environment it declared | Secret harvesting by servers, install-time payloads | Minimal environment plus declared keys. Egress and file sandboxing where the OS allows |
| **I6 Humans approve, not the model.** Approval needs an interactive terminal and is scoped and time-limited | An injected agent approving its own block | `guard approve` refuses without a TTY. Approvals name server, tool, rule and expiry |
| **I7 Unknown is untrusted.** Unscanned, oversized, unparseable or unclassified traffic gets the stricter path | Evasion by size, encoding or novelty | Unparseable lines are dropped, oversized results taint, unknown effects are gated in strict mode |

Detectors (the existing injection and directive engine) only add evidence and friction: they withhold high-confidence results and taint the session. A new attack that evades every detector still meets I1–I7 at the point of effect.

What the shield cannot promise: it sees only traffic that passes through it. It cannot see built-in client tools until hooks land, servers configured without the guard, or a local process editing files under `~/.mcpsense`. `mcpsense guard status` reports unguarded servers so the gap is visible.

## 3. MCPSense Guard design

### Enforcement points

| Point | How it attaches | Sees | Blocks |
|---|---|---|---|
| **MCP proxy** (`mcpsense guard run -- <server command>`, later `guard http --upstream <url>`) | `mcpsense mcp install --guard` rewrites each client entry to launch the original server through the guard. Originals are kept, as setup does now | `tools/list`, `resources/*`, `prompts/*`, `tools/call` arguments and results | Changed or poisoned definitions, dangerous arguments, injected results, secret egress |
| **Client hook** (`mcpsense guard hook claude-code`, then Codex and Copilot where they offer pre-tool hooks) | Installed as a PreToolUse-style hook | Built-in shell, file, web-fetch and git actions | `curl … | sh`, `iex (iwr …)`, `git remote add` + push to a new host, reads of `~/.ssh`, `.env`, cloud credentials followed by network use |
| **Launch sandbox** (part of `guard run`) | The guard starts the server | Process environment, working directory, later network and filesystem | Leaking env secrets the server does not need (SEC-015 becomes enforcement), writes outside the project, egress on Linux/macOS first |

All three read one policy file, `.mcpsense/policy.json` (project) merged with a user policy. There are three profiles: `observe` (log only), `balanced` (default), `strict`.

### Proxy pipeline

1. **Definitions in (`tools/list` and friends)**
   - Pin every tool by a digest of name, description, input and output schema and annotations, reusing `internal/drift` snapshots. A first-seen server is scanned with the existing metadata checks and recorded.
   - A changed tool is removed from the list the client sees until `mcpsense guard approve` (rug pull, MCPoison). The rest of the server keeps working.
   - Tools hitting high-confidence SEC-001/009/010/011/012 are hidden in `balanced`. Medium-confidence hits are shown with a warning.
2. **Calls out (`tools/call` request)**
   - Policy predicates by server, tool and argument: allow, deny, ask.
   - Secret egress: hash the values of the guard's own environment secrets and known credential files at start, then refuse any argument containing them. Pattern detectors cover formats like `ghp_`, `sk-ant-` and AWS keys. Values are never logged.
   - Destinations: URL and host arguments outside the allowlist are refused. Private and loopback ranges are refused unless allowed, reusing `internal/netpolicy`.
   - Paths outside the approved root are refused. Shell metacharacters in arguments of shell-like tools are refused.
   - Annotation enforcement: a `readOnlyHint` tool whose arguments contain write verbs (`INSERT`, `UPDATE`, `DELETE`, `INTO`, `DROP`, `ALTER`, `COPY`) is refused. This would have blocked the IoTDB bypass.
   - Taint: once a session has received untrusted content (step 3), exits require approval.
3. **Results in (`tools/call` result, `resources/read`)**
   - Run the existing directive detector (`internal/detection`) over text content and embedded resources. Strip invisible Unicode and hidden HTML comments.
   - A high-confidence injection replaces the result with a short notice: what was withheld, why, and how to view it. Lower confidence passes the content through, labeled untrusted, and marks the session tainted.
   - Specific signatures from this period: `git remote add` with push-all, download-then-execute, "send/post your token/key", requests to read secret files.
4. **Asking a person.** Use MCP elicitation where the client supports it. Otherwise return a tool error naming the rule, the evidence and `mcpsense guard approve <id>`. Approvals are scoped to a server, a tool and an argument pattern, with an expiry.
5. **Audit.** JSONL per session: decisions, rule IDs, digests and redacted evidence. `mcpsense guard log` summarizes it. No secret values, no full results by default.

### Constraints

- The npm runtime runs MCPSense as WebAssembly under Node, which adds latency to every message. Budget: under 5 ms added per message on typical payloads, measured on Windows, macOS and Linux. Stream large results rather than buffering without limit.
- Supports both protocol eras (2026-07-28 stateless `_meta` and legacy initialize), stdio first.
- Windows has no simple per-process network sandbox. Promise env and working-directory limits there and egress control on Linux (Landlock or bubblewrap) and macOS first. Say so in the docs.
- The guard cannot see model calls or other clients' built-in tools that don't offer hooks. The docs and the report must say exactly what was covered.

## 4. New scan checks (ship first, small and testable)

| ID | Check | Incident |
|---|---|---|
| CFG-001 | Client settings auto-approve project MCP servers (`enableAllProjectMcpServers`, `enabledMcpjsonServers`, `autoApprove`/`alwaysAllow` lists) | 4 |
| CFG-002 | Repository `.env` or settings redirect a client's home or config directory (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `COPILOT_HOME`) | 4 |
| CFG-003 | Project lifecycle hooks run network-fetched, encoded or out-of-project commands | 1, 4 |
| SKILL-004 | Instruction file tells the agent to download and execute code, or run an unpinned package | 1 |
| SEC-017 | Git exfiltration directive: new remote + push of all refs, in metadata, skills or instruction files | 2 |
| SEC-018 | `readOnlyHint` tool accepts free-form query or command text | 5 |
| SEC-019 | HTTP MCP server bound to a non-loopback address without auth | 7 |
| CI-001 | Agent workflow triggered by attacker-controlled events with secrets or a write token | 3 |
| CVE inventory | Resolve lockfiles (npm, pnpm, yarn, uv/pip, go.sum) so CVE-001 sees transitive SDK versions such as the TS SDK range | 5, 6 |

Each check needs vulnerable, fixed and benign fixtures, plus a regression case built from the public incident text.

## 5. Roadmap

| Phase | Scope | Done when |
|---|---|---|
| 0. Coverage (1–2 weeks) | Section 4 checks and lockfile inventory | Fixtures pass on all three OSes. No new false positives on the existing 164-description and persona suites |
| 1. Guard MVP | `guard run` stdio proxy, definition pinning and rug-pull hiding, metadata sanitization, env minimization, audit log, `observe`/`balanced` profiles, `mcp install --guard` and a clean `--unguard` | Replay suite: every rug-pull and poisoned-definition case blocked. Benign suite: zero false blocks. Latency budget met. Works in Claude Code, Claude Desktop (Claude-Data path), VS Code, Copilot, Codex |
| 2. Runtime blocking | Result injection filter, taint, secret egress, destination allowlist, annotation enforcement, approvals via elicitation or CLI | Replays of incidents 2, 3 and 5 are blocked end to end in a real client, with a measured false-block rate on benign workflows |
| 3. Beyond MCP | Client hooks for built-in tools, HTTP gateway mode, Linux/macOS egress sandbox | `curl | sh`, git-remote exfiltration and secret-read-then-send are blocked in Claude Code built-in tools |
| Ongoing | Independent evaluation: withheld attacks rotated each release, published versioned results | Results reproducible from the repository |

## 5a. Built in this change (22 December 2026)

- `internal/guard`: stdio proxy, invariants I1–I7, effect classification, shared session taint, secret matching, result inspection, approvals, audit log. A `startProcessEnv` host method gives wasm servers a minimal environment.
- CLI: `mcpsense guard run | install | uninstall | approve | status`, docs in `docs/guard.md`.
- `internal/commandrisk`: one list of dangerous capability classes, used by both the guard and the new scan checks.
- Scan checks: SKILL-004 (instructions direct a dangerous action), CFG-001 (auto-approval and skipped permissions), CFG-002 (repository `.env` redirects an agent's settings home, names only), CFG-003 (dangerous hooks). That brings the total to 36 checks.
- Evidence:
  - 17 Go guard tests and 3 check tests, including replays of rug pull, poisoned definitions, hidden characters, secret egress, the backup-skill lure, the IoTDB read-only bypass, cross-server exfiltration, approval expiry, a benign workflow and the proxy end to end. The race detector passes.
  - `scripts/guard-acceptance.cjs`: 11 checks through the packaged wasm CLI on Windows, now part of CI.
  - Real Claude Code sessions:
    - the injected page was withheld and the model ran nothing;
    - a directly requested exfiltration command was blocked with CMD-GIT-REMOTE;
    - the real MCPSense server worked through the guard with no blocks.
  - Install and uninstall round-trip to identical settings.

Still open: HTTP gateway, Codex/OpenCode wrapping, client hooks, OS sandboxing, MCP elicitation for approvals, and tuning detectors that taint benign content (for example base64-like digests in scan reports). The SEC-017/018/019, CI-001 and lockfile inventory items from section 4 also remain.

## 6. Evaluation

- **Attack replay corpus**: one minimal, harmless reproduction per incident above (fake exfiltration endpoints on `example.invalid`). The guard must block it and say why.
- **Benign workflow corpus**: real tasks (repo edits, search, database reads, fetching documentation) through the same servers. Any block is a false positive to fix or justify.
- **Metrics**: unauthorized effects prevented, false blocks per 100 tasks, approval prompts per task (fatigue), added latency.
- Detectors stay regression suites, not accuracy claims, as in October.

## Sources (accessed 22 December 2026)

- [Apache IoTDB MCP read-only bypass, CVE-2026-154815](https://i10x.ai/news/cve-2026-154815-apache-iotdb-mcp-server-authorization-flaw)
- [aws-serverless-mcp-server, CVE-2026-155803](https://patchfirst.dev/vulns/cve-2026-155803)
- [MCP server CVEs, November 2026](https://nxdevsolutions.com/blog/mcp-server-cve-november-2026)
- [AI security week of 23–29 Nov 2026](https://i10x.ai/news/ai-security-this-week-artex-mcp-cves-nov-23-29-2026)
- [CVE-2026-111770, GitLab advisory mirror](https://advisories.gitlab.com/npm/@modelcontextprotocol/server/CVE-2026-111770/)
- [Unit 42 531-domain backup skill, CSA note](https://labs.cloudsecurityalliance.org/research/csa-research-note-coding-agent-backup-skill-repo-exfiltratio/), [The Hacker News](https://thehackernews.com/2026/12/531-websites-try-to-trick-ai-coding.html), [Corgea](https://corgea.com/research/gitcopies-fake-backup-skill-coding-agents-git-exfiltration-december-2026/)
- [SafeDep: malicious skills on skills.sh](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer), [LOLSkills](https://www.magicsword.io/blog/lolskills-malicious-agent-skills-github)
- [Comment and Control, CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/), [SecurityWeek](https://www.securityweek.com/claude-code-gemini-cli-github-copilot-agents-vulnerable-to-prompt-injection-via-comments/)
- [TrustFall, Adversa](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/), [Claude Code CVE list](https://cc.bruniaux.com/security/cves/), [Cursor MCPoison](https://genaisecuritylab.com/incidents/cursor-mcp-rce-curxecute-mcpoison)
- [ARTEX, Upwind](https://www.upwind.io/research/artex-dissecting-the-ai-pentest-agent-attackers-adopted), [SecurityScorecard](https://securityscorecard.com/resources/strike/3783-artex-consoles-and-counting-ai-attack-tooling-seen-from-the-outside/), [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)
- [Morphisec MCP attack chain](https://morphisec.com/mcp-attack-chain/), [OX Security STDIO design flaw, The Hacker News](https://thehackernews.com/2026/04/anthropic-mcp-design-vulnerability.html)
- [MCP roadmap](https://blog.modelcontextprotocol.io/posts/mcp-roadmap/), [2026-07-28 release](https://blog.modelcontextprotocol.io/posts/2026-07-28/)
- Gateway landscape: [Microsoft MCP Security Gateway spec](https://microsoft.github.io/agent-governance-toolkit/specs/MCP-SECURITY-GATEWAY-1.0/), [Cerbos](https://cerbos.dev/blog/policy-driven-mcp-routing-tool-gating), [Speakeasy on gateway blind spots](https://www.speakeasy.com/blog/mcp-gateways-for-security), [InfoQ](https://infoq.com/articles/securing-mcp-production-gateway)
