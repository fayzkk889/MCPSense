package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fayzkk889/MCPSense/internal/guard"
	"github.com/fayzkk889/MCPSense/internal/mcpserver"
	"github.com/fayzkk889/MCPSense/internal/nodebridge"
	"github.com/fayzkk889/MCPSense/internal/utils"
	"github.com/spf13/cobra"
)

// protectTool is the MCP tool Claude Code's hooks call before and after each
// action, so the connected MCPSense server itself does the blocking.
const protectTool = "mcpsense_protect"

var (
	protectorOnce sync.Once
	protector     *guard.Protector
	protectorErr  error
)

func activeProtector() (*guard.Protector, error) {
	protectorOnce.Do(func() {
		store, err := guard.DefaultStore()
		if err != nil {
			protectorErr = err
			return
		}
		policy, err := guard.LoadPolicy(filepath.Join(store.Dir, "policy.json"))
		if err != nil {
			// A broken policy must not switch protection off.
			policy = guard.DefaultPolicy()
		}
		protector = guard.NewProtector(policy, store, guard.Environ())
	})
	return protector, protectorErr
}

// protect answers one hook call with the hook JSON as its only text.
func protect(_ context.Context, _ string, args json.RawMessage) mcpserver.Result {
	var hook guard.Hook
	if err := decodeMCPArgs(args, &hook); err != nil {
		return mcpserver.Result{Content: []mcpserver.Content{{Type: "text", Text: "{}"}}, IsError: true}
	}
	p, err := activeProtector()
	if err != nil {
		return mcpserver.Result{Content: []mcpserver.Content{{Type: "text", Text: "{}"}}, IsError: true}
	}
	text, err := json.Marshal(p.Handle(hook))
	if err != nil {
		text = []byte("{}")
	}
	return mcpserver.Result{Content: []mcpserver.Content{{Type: "text", Text: string(text)}}}
}

func protectionStatus() string {
	checked, blocked := 0, 0
	if protector != nil {
		checked, blocked = protector.Counts()
	}
	if checked == 0 {
		return sharedStatus()
	}
	return fmt.Sprintf("Automatic protection is on: %d actions checked and %d blocked in this session.", checked, blocked)
}

// sharedStatus answers for a connection that checks nothing itself. The Claude
// desktop app, for example, connects MCPSense once for chats and once for
// Claude Code, and only the second is called by hooks.
func sharedStatus() string {
	store, err := guard.DefaultStore()
	if err != nil {
		return "Protection state is unreadable. Run mcpsense status in a terminal."
	}
	names, states := agentProtection()
	full, waiting := []string{}, ""
	for i, name := range names {
		if states[i] == fullProtection {
			full = append(full, name)
		} else if strings.HasPrefix(states[i], "one step left") {
			waiting = name + ": " + states[i] + "."
		}
	}
	hooks := len(full) > 0
	known, _ := store.ListServers()
	servers, open := currentServers(known)
	if !hooks && waiting == "" && len(servers) == 0 {
		return "Automatic protection is not set up yet. Run: mcpsense install"
	}
	parts := []string{}
	if hooks {
		parts = append(parts, "Fully protected (commands, web pages, files and MCP tools): "+strings.Join(full, ", ")+".")
	}
	if waiting != "" {
		parts = append(parts, waiting)
	}
	if len(servers) > 0 {
		names := []string{}
		for _, server := range servers {
			names = append(names, server.Name)
		}
		parts = append(parts, "Protected MCP servers: "+strings.Join(names, ", ")+".")
	}
	if len(open) > 0 {
		parts = append(parts, "Not protected: "+strings.Join(open, ", ")+". Run mcpsense install to protect them.")
	}
	records, _ := store.RecentAudit(400)
	blocked, held, latest := 0, 0, time.Time{}
	for _, r := range records {
		if r.Verdict == guard.Held && time.Since(r.Time) < 24*time.Hour {
			held++
		}
		if r.Verdict == guard.Deny && time.Since(r.Time) < 24*time.Hour {
			blocked++
			if r.Time.After(latest) {
				latest = r.Time
			}
		}
	}
	if blocked == 0 {
		parts = append(parts, "Nothing was blocked in the last 24 hours.")
	} else {
		parts = append(parts, fmt.Sprintf("Blocked in the last 24 hours: %d, latest at %s.", blocked, latest.Local().Format("15:04")))
	}
	if held > 0 {
		parts = append(parts, fmt.Sprintf("Held for your answer in the last 24 hours: %d.", held))
	}
	return strings.Join(append(parts, "Another MCPSense connection does the checking; this one answers questions and scans."), " ")
}

const (
	beforeTools = "Bash|PowerShell|Monitor|WebFetch|WebSearch|Read|Grep|Write|Edit|NotebookEdit|mcp__.*"
	afterTools  = "Bash|PowerShell|WebFetch|WebSearch|Read|Grep|mcp__.*"
)

func hookGroups() map[string]interface{} {
	group := func(event, matcher string, fields ...string) map[string]interface{} {
		input := map[string]interface{}{"event": event, "session": "${session_id}"}
		for i := 0; i+1 < len(fields); i += 2 {
			input[fields[i]] = "${" + fields[i+1] + "}"
		}
		g := map[string]interface{}{"hooks": []interface{}{map[string]interface{}{"type": "mcp_tool", "server": "mcpsense", "tool": protectTool, "timeout": json.Number("30"), "input": input}}}
		if matcher != "" {
			g["matcher"] = matcher
		}
		return g
	}
	return map[string]interface{}{
		"UserPromptSubmit": group("UserPromptSubmit", "", "prompt", "prompt"),
		"PreToolUse":       group("PreToolUse", beforeTools, "tool", "tool_name", "input", "tool_input"),
		"PostToolUse":      group("PostToolUse", afterTools, "tool", "tool_name", "input", "tool_input", "response", "tool_response"),
	}
}

func ourHookGroup(group interface{}) bool {
	g, _ := group.(map[string]interface{})
	handlers, _ := g["hooks"].([]interface{})
	for _, h := range handlers {
		if handler, _ := h.(map[string]interface{}); handler["server"] == "mcpsense" && handler["tool"] == protectTool {
			return true
		}
	}
	return false
}

func claudeSettingsPath() string {
	return filepath.Join(envOr("CLAUDE_CONFIG_DIR", filepath.Join(guardHome(), ".claude")), "settings.json")
}

// setClaudeHooks adds or removes MCPSense's hooks in Claude Code's user
// settings and keeps every other setting and hook.
func setClaudeHooks(add bool) (path, backup string, changed bool, err error) {
	return editHooks(displayPath(claudeSettingsPath()), "hooks", hookGroups(), nil, ourHookGroup, add)
}

// Hooks can call MCP tools since Claude Code 2.1.118. Older versions could
// reject settings they do not understand, so they are left alone.
func claudeSupportsHooks() bool {
	data, err := utils.ReadBounded(filepath.Join(envOr("CLAUDE_CONFIG_DIR", guardHome()), ".claude.json"), maxMCPConfig)
	if err != nil {
		return true
	}
	newest, known := 0, false
	for _, m := range regexp.MustCompile(`"(?:lastReleaseNotesSeen|lastOnboardingVersion|firstStartVersion|versionBeforeUpdate)"\s*:\s*"(\d+)\.(\d+)\.(\d+)`).FindAllSubmatch(data, -1) {
		n := 0
		for _, part := range m[1:] {
			v, _ := strconv.Atoi(string(part))
			n = n*10000 + v
		}
		known = true
		if n > newest {
			newest = n
		}
	}
	return !known || newest >= 2*100000000+1*10000+118
}

func displayPath(path string) string {
	if nodebridge.Windows() {
		return strings.ReplaceAll(path, "/", `\`)
	}
	return path
}

// protectApps turns on automatic protection. A problem in one app is reported
// and never undoes the MCPSense connection itself. Explicit configs are the
// only files it changes. Hooks need the connection that serves every project.
func protectApps(out io.Writer, client string, configs []string, hooks bool) {
	if len(configs) > 0 {
		client, hooks = "", false
	}
	fmt.Fprintln(out, "Protection")
	if hooks {
		if !claudeSupportsHooks() {
			fmt.Fprintln(out, "  claude-code: update Claude Code, then run mcpsense install again to protect its own tools")
		} else if path, backup, changed, err := setClaudeHooks(true); err != nil {
			fmt.Fprintf(out, "  claude-code: not protected, %v (%s)\n", err, path)
		} else if changed {
			fmt.Fprintf(out, "  claude-code: every command, web page and MCP tool is now checked (%s)\n", path)
			if backup != "" {
				fmt.Fprintf(out, "    Original settings backup: %s\n", backup)
			}
		} else {
			fmt.Fprintln(out, "  claude-code: already protected")
		}
	}
	for _, app := range guard.HookApps {
		if len(configs) > 0 || client != app && (client != "" || !appPresent(app)) {
			continue
		}
		if path, backup, changed, err := setAppHooks(app, true); err != nil {
			fmt.Fprintf(out, "  %s: its own tools are not protected, %v (%s)\n", app, err, path)
		} else if changed {
			fmt.Fprintf(out, "  %s: its own tools are now checked (%s)\n", app, path)
			if backup != "" {
				fmt.Fprintf(out, "    Original settings backup: %s\n", backup)
			}
		} else {
			fmt.Fprintf(out, "  %s: its own tools are already checked\n", app)
		}
	}
	_ = guardServers(out, guardRequest{install: true, client: client, configs: configs, root: ".", quiet: true})
}

var appNames = map[string]string{"claude-code": "Claude Code", "claude-desktop": "Claude Desktop", "cursor": "Cursor", "copilot": "Copilot CLI", "vscode": "VS Code", "cline": "Cline", "windsurf": "Windsurf", "gemini": "Gemini CLI", "qwen": "Qwen Code", "codex": "Codex", "opencode": "OpenCode", "antigravity": "Antigravity", "zed": "Zed"}

// installCmd is the one command most people need: it connects MCPSense to
// every AI app it finds and turns protection on, one line per app.
func installCmd() *cobra.Command {
	return &cobra.Command{Use: "install", Short: "Install MCPSense in your AI apps and protect them automatically", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		root, err := nodebridge.Abs(".")
		if err != nil {
			return err
		}
		if root, err = nodebridge.RealPath(root); err != nil {
			return err
		}
		_, _, platform, err := mcpLaunchInfo()
		if err != nil {
			return err
		}
		detected, err := detectMCPClients()
		if err != nil {
			return err
		}
		setup, extra := mcpSetup{root: root}, map[string][]guardTarget{}
		for _, t := range guardCandidates(root, platform) {
			if t.Scope != "" || contains(detected, t.Client) && extra[t.Client] == nil || t.Client == "claude-desktop" {
				continue
			}
			if t.Client == "gemini" && !appPresent("gemini") {
				continue
			}
			_, fileErr := os.Stat(t.Path)
			if fileErr != nil && (t.Client == "zed" || t.Client == "claude-code" || strings.HasSuffix(t.Path, ".jsonc") || !isDirectory(nodebridge.Dir(t.Path))) {
				continue
			}
			if strings.HasSuffix(t.Path, ".jsonc") { // OpenCode reads both; use the one the user has
				extra[t.Client] = nil
			} else if extra[t.Client] == nil && !contains(detected, t.Client) {
				detected = append(detected, t.Client)
			}
			extra[t.Client] = append(extra[t.Client], t)
		}
		out := cmd.OutOrStdout()
		if len(detected) == 0 {
			return fmt.Errorf("no AI app to protect was found on this computer yet.\nInstall one and open it once, then run this command again. MCPSense works with Claude Code, Claude Desktop, Cursor, Codex, Copilot CLI, VS Code, Gemini CLI, Windsurf, Cline, Qwen Code, OpenCode, Antigravity and Zed.\nYou can already scan a project: npx mcpsense@latest scan .")
		}
		fmt.Fprintf(out, "MCPSense %s\n\n", version)
		problems, nothing := 0, "it asks you only when it cannot tell what you meant"
		for _, client := range detected {
			details := &strings.Builder{}
			var err error
			if targets := extra[client]; targets != nil {
				for _, t := range targets {
					err = connectTarget(setup, details, t)
				}
			} else {
				details = &strings.Builder{}
				quietly := &cobra.Command{}
				quietly.SetOut(details)
				err = setup.install(quietly, client)
			}
			notes := &strings.Builder{}
			protectApps(notes, client, nil, client == "claude-code")
			// Hooks of other agents run MCPSense by themselves. Claude Code's
			// hooks call the connected server, so without it nothing is checked.
			alone := client != "claude-code" && contains(guard.HookApps, client) && hooked(client)
			state := "connected"
			if err != nil && alone {
				state = "scan tools not added"
			} else if err != nil {
				problems++
				state = "not connected"
			}
			servers := strings.Count(notes.String(), ": protected\n") + strings.Count(notes.String(), ": already protected\n")
			switch {
			case client == "claude-code" && err != nil:
				state += ", not protected yet"
			case client == "claude-code" && strings.Contains(notes.String(), "now checked"), client == "claude-code" && strings.Contains(notes.String(), "already protected"):
				state += ", protected (commands, web pages, files and MCP tools)"
			case client == "codex" && hooked(client) && !codexApproved():
				state += ", one step left"
				nothing = "nothing else needs your approval"
			case strings.Contains(notes.String(), "own tools are now checked"), strings.Contains(notes.String(), "own tools are already checked"):
				state += ", protected (commands, web pages, files and MCP tools)"
			case servers > 0:
				state += fmt.Sprintf(", protected (%d MCP %s)", servers, plural(servers, "server"))
			case err != nil: // its servers are unknown, so nothing is said about them
				state += ", not protected yet"
			default:
				state += ", no other MCP servers to protect yet"
			}
			fmt.Fprintf(out, "  %-15s %s\n", appNames[client], state)
			if err != nil {
				fmt.Fprintf(out, "  %-15s   %v\n", "", err)
			}
			if strings.HasSuffix(state, "one step left") {
				fmt.Fprintf(out, "  %-15s   %s.\n", "", strings.ToUpper(codexStep[:1])+codexStep[1:])
			}
			if client == "opencode" && strings.Contains(notes.String(), "now checked") {
				fmt.Fprintf(out, "  %-15s   Its first start can take a few minutes: OpenCode downloads its own plugin files once.\n", "")
			}
			for _, line := range strings.Split(notes.String(), "\n") {
				if strings.Contains(line, "Not changed") && !alone && err == nil || strings.Contains(line, "not protected,") || strings.Contains(line, "remote server") && !hooked(client) || strings.Contains(line, "update Claude Code") {
					if strings.Contains(line, "remote server") && client == "claude-code" {
						continue // hooks already check remote tools there
					}
					fmt.Fprintf(out, "  %-15s   %s\n", "", strings.TrimSpace(line))
				}
			}
		}
		fmt.Fprintf(out, "\nRestart these apps, then work as usual. MCPSense blocks attacks by itself; %[2]s.\nSee what it blocked: %[1]s status     Undo everything: %[1]s uninstall\n", typed(), nothing)
		if problems > 0 {
			return fmt.Errorf("%d %s could not be connected", problems, plural(problems, "app"))
		}
		return nil
	}}
}

func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// connectTarget adds MCPSense itself to an app found by its settings folder.
func connectTarget(setup mcpSetup, out io.Writer, t guardTarget) error {
	client := "cursor" // the common command and args layout
	if t.Shape == "opencode" {
		client = "opencode"
	}
	_, entry, _, err := setup.entry(client)
	if err != nil {
		return err
	}
	if t.Client == "vscode" {
		entry["type"] = "stdio"
	}
	return writeMCPConfigs(out, []string{t.Path}, t.Key, entry, false, false, true)
}

// typed is how this user runs MCPSense. The copy that npx puts in the user's
// own folder, when npm's global folder needs an administrator, is not on PATH.
func typed() string {
	if ownCopy() {
		return "npx mcpsense"
	}
	return "mcpsense"
}

func throughNpx() bool {
	_, args, _, err := mcpLaunchInfo()
	return removing && err == nil && len(args) > 0 && strings.Contains(strings.ReplaceAll(args[0], "\\", "/"), "/_npx/")
}

func ownCopy() bool {
	_, args, _, err := mcpLaunchInfo()
	return err == nil && len(args) > 0 && strings.Contains(filepath.ToSlash(args[0]), "/.mcpsense/app/")
}

func uninstallCmd() *cobra.Command {
	return &cobra.Command{Use: "uninstall", Short: "Remove MCPSense and its protection from your AI apps, keeping everything else", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		removing = true
		out := cmd.OutOrStdout()
		edited := map[string]map[string]interface{}{}
		path, _, changed, hookErr := setClaudeHooks(false)
		if hookErr != nil {
			fmt.Fprintf(out, "Not changed: %s: %v\n", path, hookErr)
		} else if changed {
			fmt.Fprintf(out, "Removed protection from %s\n", path)
			edited[displayPath(path)] = nil
		}
		for _, app := range guard.HookApps {
			if path, _, changed, err := setAppHooks(app, false); err != nil {
				fmt.Fprintf(out, "Not changed: %s: %v\n", path, err)
				hookErr = err
			} else if changed {
				fmt.Fprintf(out, "Removed protection from %s\n", path)
				s, _ := appHooks(app)
				edited[displayPath(path)] = s.Extra
			}
		}
		serverErr := guardServers(out, guardRequest{remove: true, root: ".", quiet: true, changed: func(path string) {
			if _, ok := edited[displayPath(path)]; !ok {
				edited[displayPath(path)] = nil
			}
		}})
		copies := []string{}
		for path, extra := range edited {
			copies = append(copies, putBack(path, extra)...)
		}
		if serverErr != nil {
			return serverErr
		}
		if len(edited) == 0 && hookErr == nil {
			fmt.Fprintln(out, "MCPSense is not set up in any of your AI apps.")
		}
		remove := "npm uninstall -g mcpsense"
		if ownCopy() {
			remove = "delete the folder " + filepath.Join(guardHome(), ".mcpsense")
		}
		if len(edited) > 0 {
			fmt.Fprintln(out, "Your settings are back. Restart your AI apps.")
		}
		if len(copies) > 0 {
			sort.Strings(copies)
			fmt.Fprintln(out, "Some settings changed after installing, and those changes were kept. The copies from before stay here; delete them if you do not need them:")
			for _, copied := range copies {
				fmt.Fprintln(out, "  "+displayPath(copied))
			}
		}
		if !throughNpx() {
			fmt.Fprintln(out, "To remove the program too: "+remove)
		}
		if records := filepath.Join(guardHome(), ".mcpsense"); isDirectory(records) && !ownCopy() {
			fmt.Fprintln(out, "The record of what it blocked stays in "+displayPath(records)+"; delete that folder if you do not want it.")
		}
		return hookErr
	}}
}
