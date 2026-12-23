package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/guard"
	"github.com/fayzkk889/MCPSense/internal/nodebridge"
	"github.com/fayzkk889/MCPSense/internal/utils"
	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
)

const maxHookInput = 32 << 20

// guardHookCmd is what other agents run before and after each action.
func guardHookCmd() *cobra.Command {
	return &cobra.Command{Use: "hook APP", Short: "Check one action for an agent (used in agent settings)", Hidden: true, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if !contains(guard.HookApps, args[0]) {
			return fmt.Errorf("unknown agent; use one of: %s", strings.Join(guard.HookApps, ", "))
		}
		payload, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookInput))
		if err != nil {
			return err
		}
		p, err := activeProtector()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), string(p.AnswerApp(args[0], payload)))
		return err
	}}
}

// hookSettings is where one agent keeps its hooks and how they look there.
type hookSettings struct {
	App     string
	Path    string
	Section string                 // the top-level key that holds them, "hooks" if empty
	Groups  map[string]interface{} // event -> our entry
	Extra   map[string]interface{} // top-level fields a new file needs
	Plugin  string                 // OpenCode loads a file of code instead
}

// hookCommand runs MCPSense from an agent's settings. It does nothing, instead
// of failing every action, when MCPSense was deleted without uninstalling.
func hookCommand(shell, app string) (string, error) {
	command, args, _, err := mcpLaunchInfo()
	if err != nil {
		return "", err
	}
	words := append(append([]string{command}, args...), "guard", "hook", app)
	target := command
	if len(args) > 0 {
		target = args[0]
	}
	quoted := make([]string, len(words))
	for i, w := range words {
		switch shell {
		case "powershell":
			quoted[i] = "'" + strings.ReplaceAll(w, "'", "''") + "'"
		default:
			quoted[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
		}
	}
	line := strings.Join(quoted, " ")
	if shell == "powershell" {
		return "if (Test-Path -LiteralPath '" + strings.ReplaceAll(target, "'", "''") + "') { & " + line + " }", nil
	}
	return "if [ -f '" + strings.ReplaceAll(target, "'", `'\''`) + "' ]; then " + line + "; fi", nil
}

// cmdLine is hookCommand for apps that run their hooks in the Windows cmd.
func cmdLine(app string) (string, error) {
	command, args, _, err := mcpLaunchInfo()
	if err != nil {
		return "", err
	}
	target, line := command, ""
	if len(args) > 0 {
		target = args[0]
	}
	for _, w := range append([]string{command}, args...) {
		line += `"` + w + `" `
	}
	return `if exist "` + target + `" ` + line + "guard hook " + app, nil
}

func opencodeHome() string {
	xdg := managementEnv("XDG_CONFIG_HOME")
	if xdg == "" {
		xdg = filepath.Join(guardHome(), ".config")
	}
	return filepath.Join(xdg, "opencode")
}

// appHooks describes the hooks of one agent on this computer.
func appHooks(app string) (hookSettings, error) {
	home := guardHome()
	shell := func(windows string) string {
		if nodebridge.Windows() {
			return windows
		}
		return "sh"
	}
	nested := func(kind string, timeout int, matcher string) (map[string]interface{}, error) {
		line, err := hookCommand(kind, app)
		handler := map[string]interface{}{"type": "command", "command": line, "timeout": json.Number(fmt.Sprint(timeout))}
		if kind == "direct" { // no shell in between, whichever one the user has
			command, args, _, infoErr := mcpLaunchInfo()
			words := []interface{}{}
			for _, a := range append(append([]string{}, args...), "guard", "hook", app) {
				words = append(words, a)
			}
			handler["command"], handler["args"], err = command, words, infoErr
		}
		group := map[string]interface{}{"hooks": []interface{}{handler}}
		if matcher != "" {
			group["matcher"] = matcher
		}
		return group, err
	}
	three := func(kind string, timeout int, prompt, before, after, matcher string) (map[string]interface{}, error) {
		plain, err := nested(kind, timeout, "")
		if err != nil {
			return nil, err
		}
		matched, err := nested(kind, timeout, matcher)
		return map[string]interface{}{prompt: plain, before: matched, after: matched}, err
	}
	s := hookSettings{App: app}
	var err error
	switch app {
	case "codex":
		s.Path = filepath.Join(envOr("CODEX_HOME", filepath.Join(home, ".codex")), "hooks.json")
		s.Groups, err = three(shell("powershell"), 30, "UserPromptSubmit", "PreToolUse", "PostToolUse", "^(Bash|apply_patch|mcp__.*)$")
	case "gemini":
		s.Path = filepath.Join(home, ".gemini", "settings.json")
		s.Groups, err = three(shell("powershell"), 30000, "BeforeAgent", "BeforeTool", "AfterTool", "^(run_shell_command|web_fetch|google_web_search|read_file|read_many_files|grep_search|search_file_content|write_file|replace|mcp_.*)$")
	case "qwen":
		s.Path = filepath.Join(home, ".qwen", "settings.json")
		s.Groups, err = three("direct", 30, "UserPromptSubmit", "PreToolUse", "PostToolUse", "^(run_shell_command|monitor|web_fetch|web_search|read_file|read_many_files|grep_search|write_file|edit|mcp__.*)$")
	case "antigravity":
		s.Path = filepath.Join(home, ".gemini", "config", "hooks.json")
		s.Section = "mcpsense" // Antigravity keeps named sets of hooks
		var line string
		if line, err = hookCommand("sh", app); nodebridge.Windows() && err == nil {
			line, err = cmdLine(app)
		}
		handler := map[string]interface{}{"type": "command", "command": line, "timeout": json.Number("30")}
		const outside = "^(run_command|manage_task|search_web|read_.*|view_.*|write_.*|edit_file|.*replace_file_content|grep_search|call_mcp_tool|mcp_.*)$"
		tools := map[string]interface{}{"matcher": outside, "hooks": []interface{}{handler}}
		s.Groups = map[string]interface{}{"PreInvocation": handler, "PreToolUse": tools, "PostToolUse": tools}
	case "copilot":
		s.Path = filepath.Join(envOr("COPILOT_HOME", filepath.Join(home, ".copilot")), "hooks", "mcpsense.json")
		s.Extra = map[string]interface{}{"version": json.Number("1")}
		var bash, powershell string
		if bash, err = hookCommand("sh", app); err == nil {
			powershell, err = hookCommand("powershell", app)
		}
		entry := func(matcher string) map[string]interface{} {
			e := map[string]interface{}{"type": "command", "bash": bash, "powershell": powershell, "timeoutSec": json.Number("30")}
			if matcher != "" {
				e["matcher"] = matcher
			}
			return e
		}
		const outside = "(?!(?:update_todo|report_intent|ask_user|glob|task|skill|sql)$).*"
		s.Groups = map[string]interface{}{"userPromptSubmitted": entry(""), "preToolUse": entry(outside), "postToolUse": entry(outside)}
	case "cursor":
		s.Path = filepath.Join(home, ".cursor", "hooks.json")
		s.Extra = map[string]interface{}{"version": json.Number("1")}
		var line string
		if line, err = hookCommand("sh", app); nodebridge.Windows() && err == nil {
			// Cursor pipes the event into this line, so it must be one plain
			// command. These quotes work in PowerShell and in cmd.
			_, args, _, infoErr := mcpLaunchInfo()
			if err = infoErr; err == nil && len(args) > 0 {
				line = `node "` + strings.ReplaceAll(args[0], `\`, "/") + `" guard hook cursor`
			}
		}
		entry := func(matcher string) map[string]interface{} {
			e := map[string]interface{}{"command": line, "timeout": json.Number("30")}
			if matcher != "" {
				e["matcher"] = matcher
			}
			return e
		}
		const tools = "Shell|Read|Write|Edit|Delete|Grep|WebFetch|WebSearch|MCP:.*"
		s.Groups = map[string]interface{}{"beforeSubmitPrompt": entry(""), "preToolUse": entry(tools), "postToolUse": entry(tools)}
	case "opencode":
		s.Path = filepath.Join(opencodeHome(), "plugins", "mcpsense.js")
		var command string
		var args []string
		if command, args, _, err = mcpLaunchInfo(); err == nil {
			line, _ := json.Marshal(append(append([]string{command}, args...), "guard", "hook", app))
			s.Plugin = strings.Replace(opencodePlugin, "COMMAND", string(line), 1)
		}
	default:
		err = fmt.Errorf("%s has no hooks", app)
	}
	s.Path = displayPath(s.Path)
	return s, err
}

// opencodePlugin is the file OpenCode loads. OpenCode has no command hooks.
const opencodePlugin = `// Added by "mcpsense install". It checks each action and blocks attacks.
// Remove it with "mcpsense uninstall".
import { spawn } from "node:child_process"
import { existsSync } from "node:fs"

const [program, ...args] = COMMAND

function ask(event) {
  return new Promise((resolve) => {
    if (!existsSync(args[0] === "guard" ? program : args[0])) return resolve({})
    const child = spawn(program, args, { stdio: ["pipe", "pipe", "ignore"], windowsHide: true })
    const timer = setTimeout(() => child.kill(), 30000)
    const chunks = []
    child.stdout.on("data", (chunk) => chunks.push(chunk))
    child.stdin.on("error", () => {})
    child.on("error", () => { clearTimeout(timer); resolve({}) })
    child.on("close", () => {
      clearTimeout(timer)
      try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))) } catch { resolve({}) }
    })
    child.stdin.end(JSON.stringify(event))
  })
}

// OpenCode 1 calls this function.
export const MCPSense = async ({ directory }) => ({
  "chat.message": async (input, output) => {
    const prompt = (output.parts || []).map((part) => (part.type === "text" ? part.text : "")).join("\n")
    await ask({ event: "UserPromptSubmit", sessionId: input.sessionID, cwd: directory, prompt })
  },
  "tool.execute.before": async (input, output) => {
    const answer = await ask({ event: "PreToolUse", sessionId: input.sessionID, cwd: directory, toolName: input.tool, toolArgs: output.args })
    if (answer.deny) throw new Error(answer.deny)
  },
  "tool.execute.after": async (input, output) => {
    if (!output) return
    const parts = Array.isArray(output.content) ? output.content : null
    const text = parts ? parts.map((part) => part.text || "").join("\n") : output.output
    if (typeof text !== "string") return
    const answer = await ask({ event: "PostToolUse", sessionId: input.sessionID, cwd: directory, toolName: input.tool, toolArgs: input.args, toolResult: text })
    if (answer.output === undefined && !answer.note) return
    const safe = [answer.note, answer.output ?? text].filter(Boolean).join("\n\n")
    if (parts) output.content = [...parts.filter((part) => part.type !== "text"), { type: "text", text: safe }]
    else output.output = safe
    if (output.metadata && typeof output.metadata.output === "string") output.metadata.output = safe
  },
})

// OpenCode 2 reads id and setup. Later releases of OpenCode 1 read server.
export default {
  id: "mcpsense",
  server: MCPSense,
  async setup(ctx) {
    const directory = ctx.location && ctx.location.directory
    await ctx.session.hook("prompt", async (event) => {
      await ask({ event: "UserPromptSubmit", sessionId: event.sessionID, cwd: directory, prompt: (event.prompt && event.prompt.text) || "" })
    })
    await ctx.tool.hook("execute.before", async (event) => {
      const answer = await ask({ event: "PreToolUse", sessionId: event.sessionID, cwd: directory, toolName: event.tool, toolArgs: event.input })
      if (answer.deny) throw new Error(answer.deny)
    })
    await ctx.tool.hook("execute.after", async (event) => {
      if (event.status !== "completed" || !event.result) return
      const { content, output } = event.result
      const parts = Array.isArray(content) ? content : null
      const shown = parts ? parts.map((part) => part.text || "").join("\n") : content
      const text = typeof shown === "string" && shown ? shown : typeof output === "string" ? output : output === undefined ? "" : JSON.stringify(output)
      if (!text) return
      const answer = await ask({ event: "PostToolUse", sessionId: event.sessionID, cwd: directory, toolName: event.tool, toolArgs: event.input, toolResult: text })
      if (answer.output === undefined && !answer.note) return
      const safe = [answer.note, answer.output ?? text].filter(Boolean).join("\n\n")
      event.result = { ...event.result, content: parts ? [...parts.filter((part) => part.type !== "text"), { type: "text", text: safe }] : safe }
    })
  },
}
`

var ourCommand = regexp.MustCompile(`guard["']? ["']?hook["']? ["']?(?:codex|gemini|qwen|copilot|cursor|antigravity)\b`)

// ourAppHook recognizes an entry MCPSense wrote, in any of the layouts.
func ourAppHook(entry interface{}) bool {
	m, _ := entry.(map[string]interface{})
	for _, key := range []string{"command", "bash", "powershell"} {
		if line, _ := m[key].(string); ourCommand.MatchString(line) {
			return true
		}
	}
	if words, _ := m["args"].([]interface{}); len(words) >= 3 && words[len(words)-3] == "guard" && words[len(words)-2] == "hook" {
		return true
	}
	handlers, _ := m["hooks"].([]interface{})
	return len(handlers) == 1 && ourAppHook(handlers[0])
}

func (s hookSettings) section() string {
	if s.Section != "" {
		return s.Section
	}
	return "hooks"
}

// setAppHooks adds or removes MCPSense's hooks for one agent.
func setAppHooks(app string, add bool) (path, backup string, changed bool, err error) {
	s, err := appHooks(app)
	if err != nil {
		return s.Path, "", false, err
	}
	if s.Plugin != "" {
		current, readErr := os.ReadFile(s.Path)
		if !add {
			if readErr != nil || !strings.Contains(string(current), `Added by "mcpsense install"`) {
				return s.Path, "", false, nil
			}
			return s.Path, "", true, os.Remove(s.Path)
		}
		if readErr == nil && string(current) == s.Plugin {
			return s.Path, "", false, nil
		}
		if err = os.MkdirAll(nodebridge.Dir(s.Path), 0700); err == nil {
			err = os.WriteFile(s.Path, []byte(s.Plugin), 0600)
		}
		return s.Path, "", err == nil, err
	}
	path, backup, changed, err = editHooks(s.Path, s.section(), s.Groups, s.Extra, ourAppHook, add)
	if (app == "copilot" || app == "antigravity") && !add && err == nil && changed {
		// Leave nothing behind in a file that held only our entries.
		if data, readErr := os.ReadFile(path); readErr == nil && (app == "copilot" && !bytes.Contains(data, []byte(`"hooks"`)) || strings.TrimSpace(string(data)) == "{}") {
			_ = os.Remove(path)
			if backup != "" {
				_ = os.Remove(backup)
				backup = ""
			}
		}
	}
	return path, backup, changed, err
}

// editHooks changes only MCPSense's entries in a JSON settings file and keeps
// every other setting and hook. The original is saved beside it.
func editHooks(path, section string, groups, extra map[string]interface{}, ours func(interface{}) bool, add bool) (_, backup string, changed bool, err error) {
	original, readErr := utils.ReadBounded(path, maxMCPConfig)
	exists := readErr == nil
	if _, statErr := os.Lstat(path); !exists && !os.IsNotExist(statErr) {
		return path, "", false, fmt.Errorf("settings are not a readable regular file")
	}
	if !exists && !add {
		return path, "", false, nil
	}
	if !add && !mentionsUs(original) {
		return path, "", false, nil
	}
	document := map[string]interface{}{}
	if exists && len(bytes.TrimSpace(original)) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(original))
		decoder.UseNumber()
		if !json.Valid(original) || decoder.Decode(&document) != nil || document == nil {
			return path, "", false, fmt.Errorf("existing settings are not valid JSON; they were preserved")
		}
	}
	hooks := map[string]interface{}{}
	if value, ok := document[section]; ok {
		var valid bool
		if hooks, valid = value.(map[string]interface{}); !valid {
			return path, "", false, fmt.Errorf("existing hooks are not an object; they were preserved")
		}
	}
	for event, group := range groups {
		current, isList := hooks[event].([]interface{})
		if hooks[event] != nil && !isList {
			return path, "", false, fmt.Errorf("existing %s hooks are not a list; they were preserved", event)
		}
		kept, present := []interface{}{}, false
		for _, g := range current {
			if !ours(g) {
				kept = append(kept, g)
			} else if add && !present && reflect.DeepEqual(g, group) {
				kept, present = append(kept, g), true
			}
		}
		if add && !present {
			kept = append(kept, group)
		}
		if len(kept) != len(current) || add && !present {
			changed = true
		}
		if len(kept) == 0 {
			delete(hooks, event)
		} else {
			hooks[event] = kept
		}
	}
	if !changed {
		return path, "", false, nil
	}
	if len(hooks) == 0 {
		delete(document, section)
	} else {
		document[section] = hooks
	}
	for key, value := range extra {
		if _, ok := document[key]; !ok && add {
			document[key] = value
		}
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out) // keeps & and < readable in commands
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(document); err != nil {
		return path, "", false, err
	}
	if !exists {
		if err = nodebridge.MkdirAll(nodebridge.Dir(path), 0700); err == nil {
			err = os.WriteFile(path, out.Bytes(), 0600)
		}
		return path, "", err == nil, err
	}
	backup, err = replaceConfig(path, original, out.Bytes())
	return path, displayPath(backup), err == nil, err
}

// hooked reports whether an agent's current settings call this MCPSense.
func hooked(app string) bool {
	s, err := appHooks(app)
	if err != nil {
		return false
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return false
	}
	if s.Plugin != "" {
		return string(data) == s.Plugin
	}
	var document map[string]interface{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(&document) != nil {
		return false
	}
	hooks, _ := document[s.section()].(map[string]interface{})
	if on, ok := hooks["enabled"].(bool); ok && !on {
		return false
	}
	for event, group := range s.Groups {
		current, _ := hooks[event].([]interface{})
		found := false
		for _, g := range current {
			found = found || reflect.DeepEqual(g, group)
		}
		if !found {
			return false
		}
	}
	return true
}

// appPresent reports whether the agent has been used on this computer.
func appPresent(app string) bool {
	s, err := appHooks(app)
	if err != nil {
		return false
	}
	folder := nodebridge.Dir(s.Path)
	if app == "gemini" { // Antigravity keeps its settings in the same folder
		_, err := os.Stat(s.Path)
		return err == nil || isDirectory(folder) && !isDirectory(filepath.Join(folder, "config")) && !isDirectory(filepath.Join(folder, "antigravity-cli"))
	}
	if app == "copilot" || app == "opencode" {
		folder = nodebridge.Dir(folder)
	}
	return isDirectory(folder)
}

const (
	fullProtection = "protected (commands, web pages, files and MCP tools)"
	codexStep      = "open Codex, type /hooks and approve the MCPSense entries. Until then Codex checks only its MCP servers"
)

// codexApproved reports whether the user has approved MCPSense's hooks inside
// Codex. Codex skips new hooks until then. That approval is the user's to
// give, so MCPSense reads it and never writes it.
func codexApproved() bool {
	s, err := appHooks("codex")
	if err != nil {
		return false
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return false
	}
	var document struct {
		Hooks map[string][]interface{} `json:"hooks"`
	}
	if json.Unmarshal(data, &document) != nil {
		return false
	}
	settings, err := os.ReadFile(filepath.Join(nodebridge.Dir(s.Path), "config.toml"))
	if err != nil {
		return false
	}
	var config struct {
		Hooks struct {
			State map[string]struct {
				Hash    string `toml:"trusted_hash"`
				Enabled *bool  `toml:"enabled"`
			} `toml:"state"`
		} `toml:"hooks"`
	}
	if toml.Unmarshal(settings, &config) != nil {
		return false
	}
	names := map[string]string{"PreToolUse": "pre_tool_use", "PostToolUse": "post_tool_use", "UserPromptSubmit": "user_prompt_submit"}
	for event, name := range names {
		approved := false
		for i, group := range document.Hooks[event] {
			if !ourAppHook(group) {
				continue
			}
			for key, state := range config.Hooks.State {
				same := strings.EqualFold(filepath.ToSlash(strings.ReplaceAll(key, `\`, "/")), strings.ReplaceAll(s.Path, `\`, "/")+fmt.Sprintf(":%s:%d:0", name, i))
				approved = approved || same && state.Hash != "" && (state.Enabled == nil || *state.Enabled)
			}
		}
		if !approved {
			return false
		}
	}
	return true
}

// agentProtection describes every agent on this computer whose own tools can
// be checked, as its settings are now.
func agentProtection() (names, states []string) {
	if claude := claudeProtection(); strings.HasPrefix(claude, "protected") || isDirectory(nodebridge.Dir(displayPath(claudeSettingsPath()))) {
		names, states = append(names, "Claude Code"), append(states, claude)
	}
	for _, app := range guard.HookApps {
		if !appPresent(app) {
			continue
		}
		state := "not protected yet; run " + typed() + " install"
		if hooked(app) {
			state = fullProtection
			if app == "codex" && !codexApproved() {
				state = "one step left: " + codexStep
			}
		}
		names, states = append(names, appNames[app]), append(states, state)
	}
	return names, states
}
