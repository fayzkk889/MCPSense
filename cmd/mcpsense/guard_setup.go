package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/guard"
	"github.com/fayzkk889/MCPSense/internal/nodebridge"
	"github.com/fayzkk889/MCPSense/internal/utils"
	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
)

// guardSetupCmd wraps (install) or unwraps (uninstall) the stdio servers in
// every AI app's settings so they run behind the guard. The guard is a plain
// stdio command, so any app that launches MCP servers from a command works;
// this command only automates the edit for the settings layouts it knows.
// Every other setting is kept and each changed file gets an exact backup.
func guardSetupCmd(install bool) *cobra.Command {
	var client, mode, root string
	var only, configs []string
	use, short := "uninstall", "Remove the guard from your AI apps' servers, restoring their original commands"
	if install {
		use, short = "install", "Put every stdio MCP server in your AI apps behind the guard"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return guardServers(cmd.OutOrStdout(), guardRequest{install: install, client: client, mode: mode, root: root, projects: cmd.Flags().Changed("root"), only: only, configs: configs})
	}}
	command.Flags().StringVar(&client, "client", "", "Only this app: "+guardClients+" (default: every app found)")
	command.Flags().StringArrayVar(&configs, "config", nil, "Also this settings file of any other app (JSON or TOML; repeatable)")
	command.Flags().StringArrayVar(&only, "server", nil, "Only this server name (repeatable)")
	command.Flags().StringVar(&root, "root", ".", "Also change project-level settings in this folder (.mcp.json, .vscode, .cursor, .gemini, .codex, opencode.json)")
	if install {
		command.Flags().StringVar(&mode, "mode", "", "Pin a mode in each entry: observe, balanced or strict (default: policy file, else balanced)")
	}
	return command
}

type guardRequest struct {
	install, remove, projects, quiet bool
	client, mode, root               string
	only, configs                    []string
	changed                          func(path string)
}

// removeEntry asks editServerConfig to delete a server.
var removeEntry = &launch{}

func guardServers(out io.Writer, r guardRequest) error {
	if r.mode != "" {
		if _, err := guard.ParseMode(r.mode); err != nil {
			return err
		}
	}
	program, programArgs, platform, err := mcpLaunchInfo()
	if err != nil {
		return err
	}
	absolute, err := nodebridge.Abs(r.root)
	if err != nil {
		return err
	}
	targets := []guardTarget{}
	for _, c := range r.configs {
		path, err := nodebridge.Abs(c)
		if err != nil {
			return err
		}
		targets = append(targets, genericTarget(displayPath(path)))
	}
	if len(r.configs) == 0 || r.client != "" {
		found, err := guardTargets(r.client, absolute, platform)
		if err != nil {
			return err
		}
		for _, t := range found {
			if t.Scope != "" && !r.projects {
				continue // project files are shared with a team; only on request
			}
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		if !r.quiet {
			fmt.Fprintln(out, "No AI app settings with MCP servers were found. Pass --config <file> for another app, or wrap a server by hand:")
			fmt.Fprintf(out, "  command: %s\n  args:    %s guard run --name <app>/<server> -- <original command> <original args>\n", program, strings.Join(programArgs, " "))
		}
		return nil
	}
	failed := 0
	for _, t := range targets {
		rewrite := func(scope, server string, l launch) (*launch, string) {
			if len(r.only) > 0 && !contains(r.only, server) {
				return nil, ""
			}
			if r.remove && server == "mcpsense" {
				return removeEntry, server + ": removed"
			}
			if r.install {
				if t.Scope != "" {
					scope = strings.TrimSpace(t.Scope + " " + scope)
				}
				return wrapLaunch(program, programArgs, t.Client+"/"+scopeName(scope, server), r.mode, server, l)
			}
			return unwrapLaunch(server, l)
		}
		if r.remove {
			if data, readErr := utils.ReadBounded(t.Path, maxMCPConfig); readErr == nil && !mentionsUs(data) {
				continue
			}
		}
		backup, notes, err := editServerConfig(t, rewrite)
		if r.changed != nil && err == nil && backup != "" {
			r.changed(t.Path)
			backup = ""
		}
		if r.quiet {
			quiet := []string{}
			for _, n := range notes {
				if !strings.Contains(n, "MCPSense itself") && !strings.HasPrefix(n, "no stdio servers") && (r.install || !strings.Contains(n, "remote server")) {
					quiet = append(quiet, strings.Replace(n, ": guarded", ": protected", 1))
				}
			}
			if notes = quiet; len(notes) == 0 && err == nil {
				continue
			}
		}
		fmt.Fprintf(out, "  %s: %s\n", t.Client, t.Path)
		for _, n := range notes {
			fmt.Fprintf(out, "    %s\n", n)
		}
		if err != nil {
			failed++
			fmt.Fprintf(out, "    Not changed: %v\n", err)
		}
		if backup != "" {
			fmt.Fprintf(out, "    Original configuration backup: %s\n", displayPath(backup))
		}
	}
	if !r.quiet {
		fmt.Fprintln(out, "Restart your AI apps to apply the change.")
	}
	if failed > 0 {
		return fmt.Errorf("%d settings files were not changed", failed)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func scopeName(scope, server string) string {
	if scope == "" {
		return server
	}
	return scope + "/" + server
}

// launch is a server's start command, independent of each app's layout.
type launch struct {
	Command string
	Args    []string
	Env     []string // declared variable names
}

func stringList(v interface{}) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	raw, ok := v.([]interface{})
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(raw))
	for _, a := range raw {
		s, ok := a.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func mapKeys(v interface{}) []string {
	m, _ := v.(map[string]interface{})
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func remoteEntry(entry map[string]interface{}) bool {
	for _, k := range []string{"url", "serverUrl", "httpUrl"} {
		if _, ok := entry[k]; ok {
			return true
		}
	}
	switch strings.ToLower(fmt.Sprint(entry["type"])) {
	case "http", "sse", "streamable-http", "streamablehttp", "ws", "websocket", "remote":
		return true
	}
	return false
}

const remoteNote = "remote server, not guarded yet (HTTP gateway is planned)"

// readLaunch extracts the start command from one server entry. A non-empty
// reason means the entry is left as it is.
func readLaunch(shape string, entry map[string]interface{}) (launch, string) {
	if remoteEntry(entry) {
		return launch{}, remoteNote
	}
	var l launch
	switch shape {
	case "opencode":
		parts, ok := stringList(entry["command"])
		if !ok || len(parts) == 0 {
			return l, "no command, left as is"
		}
		l = launch{Command: parts[0], Args: parts[1:], Env: mapKeys(entry["environment"])}
		return l, ""
	case "zed":
		if nested, ok := entry["command"].(map[string]interface{}); ok {
			args, ok := stringList(nested["args"])
			path, _ := nested["path"].(string)
			if !ok || path == "" {
				return l, "no command, left as is"
			}
			return launch{Command: path, Args: args, Env: mapKeys(nested["env"])}, ""
		}
		if _, ok := entry["command"]; !ok && entry["source"] == "extension" {
			return l, "managed by a Zed extension, not guarded yet"
		}
	}
	command, _ := entry["command"].(string)
	if command == "" {
		return l, "no command, left as is"
	}
	args, ok := stringList(entry["args"])
	if !ok {
		return l, "non-text arguments, left as is"
	}
	env := mapKeys(entry["env"])
	if passed, ok := stringList(entry["env_vars"]); ok { // Codex pass-through names
		env = append(env, passed...)
	}
	return launch{Command: command, Args: args, Env: env}, ""
}

// writeLaunch returns a copy of entry that starts l, in the same layout.
func writeLaunch(shape string, entry map[string]interface{}, l launch) map[string]interface{} {
	next := map[string]interface{}{}
	for k, v := range entry {
		next[k] = v
	}
	switch shape {
	case "opencode":
		next["command"] = toInterfaces(append([]string{l.Command}, l.Args...))
		return next
	case "zed":
		if nested, ok := entry["command"].(map[string]interface{}); ok {
			copied := map[string]interface{}{}
			for k, v := range nested {
				copied[k] = v
			}
			copied["path"] = l.Command
			copied["args"] = toInterfaces(l.Args)
			next["command"] = copied
			return next
		}
	}
	next["command"] = l.Command
	next["args"] = toInterfaces(l.Args)
	return next
}

// guardedAt returns the index of "--" that ends a guard run prefix, or -1.
func guardedAt(args []string) int {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "guard" && args[i+1] == "run" {
			for j := i + 2; j < len(args); j++ {
				if args[j] == "--" {
					return j
				}
			}
		}
	}
	return -1
}

func wrapLaunch(program string, programArgs []string, identity, mode, server string, l launch) (*launch, string) {
	if server == "mcpsense" || l.Command == "mcpsense" || strings.Contains(strings.Join(l.Args, " "), "mcpsense mcp serve") || len(l.Args) > 1 && l.Args[len(l.Args)-2] == "mcp" && l.Args[len(l.Args)-1] == "serve" {
		return nil, server + ": MCPSense itself, left as is"
	}
	if at := guardedAt(l.Args); at >= 0 {
		// Installing again repairs a server whose Node.js or MCPSense has moved.
		start := 0
		for start < at && (l.Args[start] != "guard" || l.Args[start+1] != "run") {
			start++
		}
		if args := append(append([]string{}, programArgs...), l.Args[start:]...); l.Command != program || !reflect.DeepEqual(args, l.Args) {
			return &launch{Command: program, Args: args}, server + ": already protected"
		}
		return nil, server + ": already protected"
	}
	wrapped := append([]string{}, programArgs...)
	wrapped = append(wrapped, "guard", "run", "--name", identity)
	if mode != "" {
		wrapped = append(wrapped, "--mode", mode)
	}
	seen := map[string]bool{}
	for _, k := range l.Env {
		if !seen[k] {
			seen[k] = true
			wrapped = append(wrapped, "--env", k)
		}
	}
	wrapped = append(wrapped, "--", l.Command)
	wrapped = append(wrapped, l.Args...)
	return &launch{Command: program, Args: wrapped}, server + ": guarded"
}

func unwrapLaunch(server string, l launch) (*launch, string) {
	at := guardedAt(l.Args)
	if at < 0 {
		return nil, ""
	}
	if at+1 >= len(l.Args) {
		return nil, server + ": guarded entry has no original command, left as is"
	}
	return &launch{Command: l.Args[at+1], Args: append([]string{}, l.Args[at+2:]...)}, server + ": guard removed"
}

func toInterfaces(values []string) []interface{} {
	out := make([]interface{}, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

type launchRewrite func(scope, server string, l launch) (*launch, string)

var serverKeys = []struct{ key, shape string }{{"mcpServers", "standard"}, {"servers", "standard"}, {"mcp_servers", "standard"}, {"context_servers", "zed"}, {"mcp", "opencode"}}

// editServerConfig applies rewrite to every server in one settings file (and,
// for Claude Code, every project's servers) under the same lock, change
// detection and backup rules as mcp install. TOML files are edited in place,
// server table by server table, so comments and layout survive; the result
// must parse to exactly the intended settings or nothing is written.
func editServerConfig(t guardTarget, rewrite launchRewrite) (backup string, notes []string, err error) {
	lockPath := t.Path + ".mcpsense.lock"
	lock, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", nil, fmt.Errorf("configuration is locked by another setup; retry after it completes")
	}
	defer func() { _ = lock.Close(); _ = os.Remove(lockPath) }()
	if info, statErr := os.Lstat(t.Path); statErr != nil || !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("client configuration must be a regular non-symlink file")
	}
	original, err := utils.ReadBounded(t.Path, maxMCPConfig)
	if err != nil {
		return "", nil, fmt.Errorf("client configuration is not readable")
	}
	var document map[string]interface{}
	if t.Format == "toml" {
		if toml.Unmarshal(original, &document) != nil || document == nil {
			return "", nil, fmt.Errorf("existing client configuration is invalid; it was preserved")
		}
	} else if len(bytes.TrimSpace(original)) == 0 {
		return "", []string{"no stdio servers to change"}, nil
	} else {
		decoder := json.NewDecoder(bytes.NewReader(original))
		decoder.UseNumber()
		if decoder.Decode(&document) != nil || document == nil || !json.Valid(original) {
			if commentedJSON(original) {
				return "", nil, fmt.Errorf("this file has comments, which MCPSense does not rewrite; put \"guard run --name <app>/<server> --\" before each server's command by hand (see mcpsense guard install --help)")
			}
			return "", nil, fmt.Errorf("existing client configuration is invalid; it was preserved")
		}
	}
	key, shape := t.Key, t.Shape
	if key == "" {
		for _, k := range serverKeys {
			if _, ok := document[k.key].(map[string]interface{}); ok {
				key, shape = k.key, k.shape
				break
			}
		}
	}
	changed := map[string]map[string]interface{}{} // top-level server name -> new entry (TOML)
	apply := func(scope string, servers map[string]interface{}) {
		names := make([]string, 0, len(servers))
		for n := range servers {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			entry, ok := servers[n].(map[string]interface{})
			if !ok {
				continue
			}
			current, why := readLaunch(shape, entry)
			if why != "" {
				if why != "no command, left as is" || len(notes) < 50 {
					notes = append(notes, scopeName(scope, n)+": "+why)
				}
				continue
			}
			next, note := rewrite(scope, n, current)
			if note != "" {
				notes = append(notes, scopeName(scope, n)+strings.TrimPrefix(note, n))
			}
			if next == removeEntry {
				delete(servers, n)
				changed[scopeName(scope, n)] = nil
			} else if next != nil {
				servers[n] = writeLaunch(shape, entry, *next)
				if scope == "" {
					changed[n] = servers[n].(map[string]interface{})
				} else {
					changed["\x00"+scope+"/"+n] = nil
				}
			}
		}
	}
	if servers, ok := document[key].(map[string]interface{}); ok && key != "" {
		if nested := openCodeServers(servers); shape == "opencode" && nested != nil {
			apply("", nested)
			delete(servers, "servers")
			apply("", servers)
			servers["servers"] = nested
		} else {
			apply("", servers)
		}
	}
	if t.Projects {
		if all, ok := document["projects"].(map[string]interface{}); ok {
			keys := make([]string, 0, len(all))
			for k := range all {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, project := range keys {
				if p, ok := all[project].(map[string]interface{}); ok {
					if servers, ok := p["mcpServers"].(map[string]interface{}); ok {
						apply("project "+project, servers)
					}
				}
			}
		}
	}
	if len(notes) == 0 {
		notes = append(notes, "no stdio servers to change")
	}
	if len(changed) == 0 {
		return "", notes, nil
	}
	var data []byte
	if t.Format == "toml" {
		if data, err = rewriteTOMLServers(original, key, changed, document); err != nil {
			return "", notes, err
		}
	} else {
		encoded, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			return "", notes, err
		}
		data = append(encoded, '\n')
	}
	backup, err = replaceConfig(t.Path, original, data)
	return backup, notes, err
}

// commentedJSON reports JSON that is valid once // and /* */ comments and
// trailing commas are removed (JSONC, as Zed and OpenCode allow).
func commentedJSON(data []byte) bool {
	var out bytes.Buffer
	inString, escaped := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
		} else if c == '/' && i+1 < len(data) && data[i+1] == '/' {
			for i < len(data) && data[i] != '\n' {
				i++
			}
			continue
		} else if c == '/' && i+1 < len(data) && data[i+1] == '*' {
			end := bytes.Index(data[i+2:], []byte("*/"))
			if end < 0 {
				return false
			}
			i += end + 3
			continue
		}
		out.WriteByte(c)
	}
	cleaned := regexp.MustCompile(`,\s*([}\]])`).ReplaceAll(out.Bytes(), []byte("$1"))
	return json.Valid(cleaned) && !bytes.Equal(cleaned, data)
}

var tomlKeyLine = regexp.MustCompile(`^\s*(command|args)\s*=`)

// rewriteTOMLServers replaces command and args in each changed
// [key.<server>] table, keeping every other line, then checks the result
// parses to want exactly.
func rewriteTOMLServers(original []byte, key string, changed map[string]map[string]interface{}, want map[string]interface{}) ([]byte, error) {
	refuse := fmt.Errorf("this TOML layout is not one MCPSense rewrites safely; put \"guard run --name <app>/<server> --\" before each server's command by hand")
	lines := strings.SplitAfter(string(original), "\n")
	if entry, ok := changed["mcpsense"]; ok && entry == nil {
		lines = strings.SplitAfter(string(codexEntry.ReplaceAllLiteral(original, nil)), "\n")
	}
	for name, entry := range changed {
		if name == "mcpsense" && entry == nil {
			continue
		}
		if entry == nil {
			return nil, refuse
		}
		header := regexp.MustCompile(`^\s*\[\s*` + regexp.QuoteMeta(key) + `\s*\.\s*(` + regexp.QuoteMeta(name) + `|"` + regexp.QuoteMeta(name) + `"|'` + regexp.QuoteMeta(name) + `')\s*\]\s*(#.*)?$`)
		start := -1
		for i, line := range lines {
			if header.MatchString(strings.TrimRight(line, "\r\n")) {
				start = i
				break
			}
		}
		if start < 0 {
			return nil, refuse
		}
		end := len(lines)
		for i := start + 1; i < len(lines); i++ {
			if strings.HasPrefix(strings.TrimSpace(lines[i]), "[") {
				end = i
				break
			}
		}
		body := []string{}
		for i := start + 1; i < end; i++ {
			if !tomlKeyLine.MatchString(lines[i]) {
				body = append(body, lines[i])
				continue
			}
			depth := strings.Count(lines[i], "[") - strings.Count(lines[i], "]")
			for depth > 0 && i+1 < end {
				i++
				depth += strings.Count(lines[i], "[") - strings.Count(lines[i], "]")
			}
		}
		encoded, err := toml.Marshal(map[string]interface{}{"command": entry["command"], "args": entry["args"]})
		if err != nil {
			return nil, err
		}
		newline := "\n"
		if strings.HasSuffix(lines[start], "\r\n") {
			newline = "\r\n"
			encoded = bytes.ReplaceAll(encoded, []byte("\n"), []byte("\r\n"))
		}
		if !strings.HasSuffix(lines[start], "\n") {
			lines[start] += newline
		}
		replaced := append([]string{}, lines[:start+1]...)
		replaced = append(replaced, string(encoded))
		replaced = append(replaced, body...)
		lines = append(replaced, lines[end:]...)
	}
	data := []byte(strings.Join(lines, ""))
	var got map[string]interface{}
	if toml.Unmarshal(data, &got) != nil {
		return nil, refuse
	}
	dropEmpty(got) // taking out the only server leaves no table behind
	dropEmpty(want)
	if !reflect.DeepEqual(got, want) {
		return nil, refuse
	}
	return data, nil
}

// replaceConfig keeps an exact backup, then atomically replaces path, refusing
// if another program changed the file while we worked.
func replaceConfig(path string, original, data []byte) (string, error) {
	dir := nodebridge.Dir(path)
	temp, err := os.CreateTemp(dir, ".mcpsense-config-*")
	if err != nil {
		return "", err
	}
	tempName := temp.Name()
	defer func() { _ = os.Remove(tempName) }()
	if _, err = temp.Write(data); err != nil {
		_ = temp.Close()
		return "", err
	}
	if err = temp.Close(); err != nil {
		return "", err
	}
	current, err := utils.ReadBounded(path, maxMCPConfig)
	if err != nil || !bytes.Equal(original, current) {
		return "", fmt.Errorf("client settings changed during setup; retry with the current file")
	}
	copied, err := os.CreateTemp(dir, saved(path))
	if err != nil {
		return "", err
	}
	backup := copied.Name()
	_, writeErr := io.Copy(copied, bytes.NewReader(original))
	if closeErr := copied.Close(); writeErr != nil || closeErr != nil {
		return backup, fmt.Errorf("could not complete configuration backup")
	}
	if err = os.Rename(tempName, path); err != nil {
		return backup, fmt.Errorf("could not replace the client configuration; close the client and retry: %w", err)
	}
	return backup, nil
}
