package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/nodebridge"
	"github.com/fayzkk889/MCPSense/internal/utils"
	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
)

const mcpClients = "cursor, vscode, copilot, claude-code, claude-desktop, codex, opencode, opencode-v2 or generic"

// Claude Code keeps project history beside its servers, so its file can be large.
const maxMCPConfig = 32 << 20

var codexEntry = regexp.MustCompile(`(?m)^\[mcp_servers\.mcpsense\][^\n]*\n(?:[^\[\n][^\n]*(?:\n|\z)|\n)*`)

type mcpSetup struct {
	config                                    string
	root                                      string
	rootSelected                              bool
	network, execute, private, write, replace bool
}

func mcpSetupCmd(install bool) *cobra.Command {
	var setup mcpSetup
	client := ""
	protect := true
	use, short := "config", "Print a client configuration for this exact installed CLI/MCP version"
	if install {
		use, short = "install", "Add MCPSense to your AI apps while preserving their existing MCP servers and settings"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		absolute, err := nodebridge.Abs(setup.root)
		if err != nil {
			return err
		}
		absolute, err = nodebridge.RealPath(absolute)
		if err != nil {
			return fmt.Errorf("root must be an existing project directory")
		}
		info, err := os.Stat(absolute)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("root must be an existing project directory")
		}
		if (setup.execute || setup.private) && !setup.network {
			return fmt.Errorf("live execution and private endpoints also require --allow-network")
		}
		setup.root = absolute
		setup.rootSelected = cmd.Flags().Changed("root")
		if !install {
			if client == "" {
				client = "generic"
			}
			return setup.print(cmd, client)
		}
		if client == "" && setup.config != "" {
			client = "generic"
		}
		finish := func(err error) error {
			// A named file that setup refused stays exactly as it was.
			if protect && (err == nil || setup.config == "") {
				configs := []string{}
				if setup.config != "" {
					configs = append(configs, setup.config)
				}
				fmt.Fprintln(cmd.OutOrStdout())
				protectApps(cmd.OutOrStdout(), client, configs, client == "" || setup.followsProject(client))
			}
			if err == nil {
				fmt.Fprintln(cmd.OutOrStdout(), "\nDone. Restart your AI apps and work as usual; MCPSense blocks attacks by itself. See what it did: mcpsense status")
			}
			return err
		}
		if client != "" {
			return finish(setup.install(cmd, client))
		}
		detected, err := detectMCPClients()
		if err != nil {
			return err
		}
		if len(detected) == 0 {
			return fmt.Errorf("no supported AI app was found for this user; choose one with --client: %s", mcpClients)
		}
		failed := []string{}
		for _, name := range detected {
			fmt.Fprintf(cmd.OutOrStdout(), "== %s\n", name)
			if err := setup.install(cmd, name); err != nil {
				failed = append(failed, name)
				fmt.Fprintf(cmd.OutOrStdout(), "Not configured: %v\n", err)
			}
			fmt.Fprintln(cmd.OutOrStdout())
		}
		fmt.Fprintln(cmd.OutOrStdout(), "VS Code and OpenCode use project settings; add them with --client vscode or --client opencode.")
		if len(failed) > 0 {
			return finish(fmt.Errorf("setup did not complete for: %s", strings.Join(failed, ", ")))
		}
		return finish(nil)
	}}
	clientHelp := mcpClients
	if install {
		clientHelp += " (default: every detected app)"
	}
	command.Flags().StringVar(&client, "client", "", clientHelp)
	command.Flags().StringVar(&setup.root, "root", ".", "Project directory the assistant is permitted to inspect; without it, Claude Code uses whichever project is open")
	if install {
		command.Flags().StringVar(&setup.config, "config", "", "Override the client's configuration file path")
		command.Flags().BoolVar(&protect, "protect", true, "Block attacks automatically in the same apps; --protect=false only connects the scanner")
		command.Flags().BoolVar(&setup.replace, "replace", false, "Replace an existing mcpsense entry, for example to change its project; a backup is kept")
	}
	command.Flags().BoolVar(&setup.network, "allow-network", false, "Grant optional live metadata and OSV advisory lookups")
	command.Flags().BoolVar(&setup.execute, "allow-exec", false, "Grant optional execution of explicitly selected MCP programs")
	command.Flags().BoolVar(&setup.private, "allow-private-network", false, "Grant optional private/loopback endpoints")
	command.Flags().BoolVar(&setup.write, "allow-write", false, "Grant explicit report exports and reviewed baseline changes")
	return command
}

// followsProject reports a Claude Code connection for all projects. The server
// resolves its root from the project Claude Code opened, so none is pinned.
func (s mcpSetup) followsProject(client string) bool {
	return client == "claude-code" && !s.rootSelected && s.config == ""
}

func (s mcpSetup) entry(client string) (key string, entry map[string]interface{}, platform string, err error) {
	program, args, platform, err := mcpLaunchInfo()
	if err != nil {
		return "", nil, "", err
	}
	args = append(args, "mcp", "serve")
	if !s.followsProject(client) {
		args = append(args, "--root", s.root)
	}
	for _, option := range []struct {
		enabled bool
		flag    string
	}{
		{s.network, "--allow-network"}, {s.execute, "--allow-exec"}, {s.private, "--allow-private-network"}, {s.write, "--allow-write"},
	} {
		if option.enabled {
			args = append(args, option.flag)
		}
	}
	entry = map[string]interface{}{"command": program, "args": args}
	key = "mcpServers"
	switch client {
	case "generic", "cursor", "claude-desktop", "claude-code", "copilot":
	case "vscode":
		key = "servers"
		entry["type"] = "stdio"
	case "codex":
		key = "mcp_servers"
	case "opencode", "opencode-v2":
		key = "mcp"
		if client == "opencode-v2" {
			key = "mcp.servers"
		}
		entry = map[string]interface{}{"type": "local", "command": append([]string{program}, args...)}
	default:
		return "", nil, "", fmt.Errorf("client must be %s", mcpClients)
	}
	return key, entry, platform, nil
}

func (s mcpSetup) print(cmd *cobra.Command, client string) error {
	key, entry, _, err := s.entry(client)
	if err != nil {
		return err
	}
	servers := map[string]interface{}{"mcpsense": entry}
	document := map[string]interface{}{key: servers}
	if key == "mcp.servers" {
		document = map[string]interface{}{"mcp": map[string]interface{}{"servers": servers}}
	}
	if client == "codex" {
		encoded, err := toml.Marshal(document)
		if err != nil {
			return err
		}
		_, err = cmd.OutOrStdout().Write(encoded)
		return err
	}
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	return encoder.Encode(document)
}

func (s mcpSetup) install(cmd *cobra.Command, client string) error {
	key, entry, platform, err := s.entry(client)
	if err != nil {
		return err
	}
	configs := []string{s.config}
	if s.config == "" {
		configs, err = s.configPaths(client, platform)
		if err != nil {
			return err
		}
	}
	out := cmd.OutOrStdout()
	refresh := !s.rootSelected && !s.replace && !s.network && !s.execute && !s.private && !s.write && s.config == ""
	if err := writeMCPConfigs(out, configs, key, entry, client == "codex", s.replace, refresh); err != nil {
		return err
	}
	if s.followsProject(client) {
		fmt.Fprintln(out, "Approved project: whichever project you open in Claude Code")
	} else {
		fmt.Fprintf(out, "Scans can read: %s (an earlier choice is kept; change it with --root <folder> --replace)\n", s.root)
	}
	switch client {
	case "claude-code":
		if !s.followsProject(client) && s.config == "" {
			fmt.Fprintln(out, "This connection works only in that project, after you run claude there and approve it. Omit --root to connect every project.")
		}
		fmt.Fprintln(out, "Next: start a new Claude Code session.")
	case "claude-desktop":
		fmt.Fprintln(out, "Next: fully quit Claude Desktop (tray or menu bar icon, then Quit) and reopen it.")
	default:
		fmt.Fprintln(out, "Next: restart the app, and approve the mcpsense connection if it asks.")
	}
	return nil
}

// refreshedEntry points an existing MCPSense entry at this installation and
// keeps the project and permissions it was approved with. It returns nil when
// the entry is not one MCPSense wrote.
func refreshedEntry(existing interface{}, entry map[string]interface{}) map[string]interface{} {
	old, _ := existing.(map[string]interface{})
	split := func(v interface{}) ([]interface{}, []interface{}) {
		data, _ := json.Marshal(v)
		var list []interface{}
		_ = json.Unmarshal(data, &list)
		for i := 0; i+1 < len(list); i++ {
			if list[i] == "mcp" && list[i+1] == "serve" {
				return list[:i+2], list[i+2:]
			}
		}
		return nil, nil
	}
	next := map[string]interface{}{}
	for k, v := range old {
		next[k] = v
	}
	field := "args"
	if _, ok := entry["args"]; !ok {
		field = "command"
	} else {
		next["command"] = entry["command"]
	}
	launch, _ := split(entry[field])
	was, options := split(old[field])
	if launch == nil || was == nil {
		return nil
	}
	next[field] = append(append([]interface{}{}, launch...), options...)
	return next
}

// writeMCPConfigs installs the entry in every settings file of one client. A
// file that cannot be updated, such as one holding an older mcpsense entry,
// must not stop the others: packaged Claude Desktop reads only one of several
// candidate files, and an earlier one may still hold a previous setup.
func writeMCPConfigs(out io.Writer, configs []string, key string, entry map[string]interface{}, isTOML, replace, refresh bool) error {
	failures := []string{}
	for _, config := range configs {
		config, err := nodebridge.Abs(config)
		if err != nil {
			return err
		}
		backup, changed, err := installMCPConfig(config, key, entry, isTOML, replace, refresh)
		switch {
		case err != nil:
			fmt.Fprintf(out, "Not changed: %s\n", config)
			failures = append(failures, fmt.Sprintf("%s: %v", config, err))
		case changed:
			fmt.Fprintf(out, "Configured MCPSense %s in %s\n", version, config)
		default:
			fmt.Fprintf(out, "MCPSense already has this configuration in %s\n", config)
		}
		if backup != "" {
			fmt.Fprintf(out, "Original configuration backup: %s\n", backup)
		}
	}
	if len(failures) == 1 {
		return errors.New(failures[0])
	}
	if len(failures) > 1 {
		return fmt.Errorf("%d settings files were not changed:\n  %s", len(failures), strings.Join(failures, "\n  "))
	}
	return nil
}

func (s mcpSetup) configPaths(client, platform string) ([]string, error) {
	switch client {
	case "opencode", "opencode-v2":
		path, err := openCodeProjectConfig(s.root)
		return []string{path}, err
	case "vscode":
		return []string{filepath.Join(s.root, ".vscode", "mcp.json")}, nil
	case "generic":
		return nil, fmt.Errorf("generic installation needs an explicit --config path")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	switch client {
	case "cursor":
		return []string{filepath.Join(home, ".cursor", "mcp.json")}, nil
	case "copilot":
		return []string{filepath.Join(envOr("COPILOT_HOME", filepath.Join(home, ".copilot")), "mcp-config.json")}, nil
	case "codex":
		return []string{filepath.Join(envOr("CODEX_HOME", filepath.Join(home, ".codex")), "config.toml")}, nil
	case "claude-code":
		if !s.followsProject(client) {
			return []string{filepath.Join(s.root, ".mcp.json")}, nil
		}
		return []string{filepath.Join(envOr("CLAUDE_CONFIG_DIR", home), ".claude.json")}, nil
	case "claude-desktop":
		directories, err := claudeDesktopDirs(platform, home)
		if err != nil {
			return nil, err
		}
		paths := []string{}
		for _, directory := range directories {
			if isDirectory(directory) {
				paths = append(paths, filepath.Join(directory, "claude_desktop_config.json"))
			}
		}
		if len(paths) == 0 {
			paths = append(paths, filepath.Join(directories[0], "claude_desktop_config.json"))
		}
		return paths, nil
	}
	return nil, fmt.Errorf("client must be %s", mcpClients)
}

// claudeDesktopDirs lists settings directories, conventional location first.
// Packaged Windows builds read a private copy instead of %APPDATA%\Claude, and
// its location changed between builds, so setup covers every one that exists.
func claudeDesktopDirs(platform, home string) ([]string, error) {
	switch platform {
	case "win32", "windows":
		appdata, local := managementEnv("APPDATA"), managementEnv("LOCALAPPDATA")
		if appdata == "" {
			return nil, fmt.Errorf("APPDATA unavailable; pass --config explicitly")
		}
		directories := []string{filepath.Join(appdata, "Claude")}
		if local != "" {
			directories = append(directories,
				filepath.Join(local, "Claude-Data", "claude_pzs8sxrjxfjjc"),
				filepath.Join(local, "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude"))
		}
		return directories, nil
	case "darwin":
		return []string{filepath.Join(home, "Library", "Application Support", "Claude")}, nil
	case "linux":
		return []string{filepath.Join(home, ".config", "Claude")}, nil
	}
	return nil, fmt.Errorf("pass the actual Claude Desktop --config path on this platform")
}

func detectMCPClients() ([]string, error) {
	_, _, platform, err := mcpLaunchInfo()
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	found := []string{}
	claude := envOr("CLAUDE_CONFIG_DIR", home)
	if _, err := os.Stat(filepath.Join(claude, ".claude.json")); err == nil || isDirectory(filepath.Join(home, ".claude")) {
		found = append(found, "claude-code")
	}
	if directories, err := claudeDesktopDirs(platform, home); err == nil {
		for _, directory := range directories {
			if isDirectory(directory) {
				found = append(found, "claude-desktop")
				break
			}
		}
	}
	for _, app := range []struct{ name, directory string }{
		{"cursor", filepath.Join(home, ".cursor")},
		{"codex", envOr("CODEX_HOME", filepath.Join(home, ".codex"))},
		{"copilot", envOr("COPILOT_HOME", filepath.Join(home, ".copilot"))},
	} {
		if isDirectory(app.directory) {
			found = append(found, app.name)
		}
	}
	return found, nil
}

func envOr(name, fallback string) string {
	if value := managementEnv(name); value != "" {
		return value
	}
	return fallback
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// openCodeServers returns the servers OpenCode 2 keeps under mcp.servers, or
// nil. OpenCode 2 also reads version 1's layout, with servers right under mcp,
// where "servers" could be the name of one.
func openCodeServers(mcp map[string]interface{}) map[string]interface{} {
	nested, ok := mcp["servers"].(map[string]interface{})
	if !ok {
		return nil
	}
	_, kind := nested["type"].(string)
	_, enabled := nested["enabled"].(bool)
	if kind || enabled {
		return nil
	}
	return nested
}

func openCodeProjectConfig(root string) (string, error) {
	jsonPath := filepath.Join(root, "opencode.json")
	jsoncPath := filepath.Join(root, "opencode.jsonc")
	_, jsonErr := os.Lstat(jsonPath)
	_, jsoncErr := os.Lstat(jsoncPath)
	if jsonErr != nil && !os.IsNotExist(jsonErr) || jsoncErr != nil && !os.IsNotExist(jsoncErr) {
		return "", fmt.Errorf("could not check the OpenCode project settings paths")
	}
	if jsoncErr == nil {
		if jsonErr == nil {
			return "", fmt.Errorf("both OpenCode settings files exist; select the active file explicitly with --config")
		}
		return jsoncPath, nil
	}
	return jsonPath, nil
}

// installMCPConfig serializes our installers with an exclusive lock, validates
// existing settings and keeps an exact private backup before atomic replacement.
// Codex settings are appended so comments and all existing TOML remain intact.
func installMCPConfig(path, key string, entry map[string]interface{}, isTOML, replace, refresh bool) (backup string, changed bool, err error) {
	if err = nodebridge.MkdirAll(nodebridge.Dir(path), 0700); err != nil {
		return "", false, err
	}
	lockPath := path + ".mcpsense.lock"
	lock, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", false, fmt.Errorf("configuration is locked by another setup; retry after it completes")
	}
	defer func() { _ = lock.Close(); _ = os.Remove(lockPath) }()
	original, readErr := utils.ReadBounded(path, maxMCPConfig)
	exists := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return "", false, fmt.Errorf("client configuration is not a readable regular file")
	}
	if _, statErr := os.Lstat(path); !exists && !os.IsNotExist(statErr) {
		return "", false, fmt.Errorf("client configuration must be a regular non-symlink file")
	}
	var document map[string]interface{}
	if exists && (isTOML || len(bytes.TrimSpace(original)) > 0) { // some apps create an empty file
		if isTOML {
			err = toml.Unmarshal(original, &document)
		} else {
			decoder := json.NewDecoder(bytes.NewReader(original))
			decoder.UseNumber()
			err = decoder.Decode(&document)
			if err == nil && !json.Valid(original) {
				err = fmt.Errorf("invalid JSON configuration")
			}
		}
		if err != nil && !isTOML && commentedJSON(original) {
			return "", false, fmt.Errorf("this file has comments, and MCPSense will not risk losing them. Remove the comments and run the install command again")
		}
		if err != nil || document == nil {
			return "", false, fmt.Errorf("existing client configuration is invalid; it was preserved. Use mcp config for a manual snippet")
		}
	} else {
		document = map[string]interface{}{}
	}
	parent := document
	if key == "mcp.servers" {
		key = "servers"
		if value, ok := document["mcp"]; ok {
			var valid bool
			parent, valid = value.(map[string]interface{})
			if !valid {
				return "", false, fmt.Errorf("existing OpenCode MCP section is invalid; configuration preserved")
			}
			if _, nested := parent[key]; !nested && len(parent) > 0 {
				return "", false, fmt.Errorf("existing OpenCode MCP settings do not use mcp.servers; review the client version before modifying them")
			}
		} else {
			parent = map[string]interface{}{}
			document["mcp"] = parent
		}
	}
	servers := map[string]interface{}{}
	if value, ok := parent[key]; ok {
		var valid bool
		servers, valid = value.(map[string]interface{})
		if !valid {
			return "", false, fmt.Errorf("existing server section is invalid; configuration preserved")
		}
	}
	if key == "mcp" {
		if nested := openCodeServers(servers); nested != nil {
			parent, key, servers = servers, "servers", nested
		}
	}
	if value, ok := servers["mcpsense"]; ok {
		if current := refreshedEntry(value, entry); refresh && current != nil {
			entry, replace = current, true
		}
		before, _ := json.Marshal(value)
		after, _ := json.Marshal(entry)
		if bytes.Equal(before, after) {
			return "", false, nil
		}
		if !replace {
			return "", false, fmt.Errorf("a different mcpsense entry already exists and was preserved; rerun with --replace to update it, or use mcp config to see the proposed entry")
		}
	}
	var data []byte
	if isTOML {
		addition, encodeErr := toml.Marshal(entry)
		if encodeErr != nil {
			return "", false, encodeErr
		}
		kept := original
		if _, ok := servers["mcpsense"]; ok {
			kept = codexEntry.ReplaceAllLiteral(original, nil)
		}
		data = append(append([]byte{}, kept...), []byte("\n[mcp_servers.mcpsense]\n")...)
		data = append(data, addition...)
		var verified map[string]interface{}
		if toml.Unmarshal(data, &verified) != nil {
			return "", false, fmt.Errorf("cannot append a valid Codex server table; configuration preserved")
		}
		// Reject unusual inline tables that cannot be extended without changing
		// their surrounding syntax, rather than rewriting the user's settings.
		servers["mcpsense"] = entry
		document[key] = servers
		wanted, _ := json.Marshal(document)
		actual, _ := json.Marshal(verified)
		if !bytes.Equal(wanted, actual) {
			return "", false, fmt.Errorf("Codex settings would change outside the server entry; configuration preserved")
		}
	} else {
		servers["mcpsense"] = entry
		parent[key] = servers
		data, err = json.MarshalIndent(document, "", "  ")
		if err != nil {
			return "", false, err
		}
		data = append(data, '\n')
	}
	temp, err := os.CreateTemp(nodebridge.Dir(path), ".mcpsense-config-*")
	if err != nil {
		return "", false, err
	}
	tempName := temp.Name()
	defer func() { _ = os.Remove(tempName) }()
	if _, err = temp.Write(data); err != nil {
		_ = temp.Close()
		return "", false, err
	}
	if err = temp.Close(); err != nil {
		return "", false, err
	}
	if exists {
		current, currentErr := utils.ReadBounded(path, maxMCPConfig)
		if currentErr != nil || !bytes.Equal(original, current) {
			return "", false, fmt.Errorf("client settings changed during setup; retry with the current file")
		}
		copied, saveErr := os.CreateTemp(nodebridge.Dir(path), saved(path))
		if saveErr != nil {
			return "", false, saveErr
		}
		backup = copied.Name()
		_, writeErr := copied.Write(original)
		closeErr := copied.Close()
		if writeErr != nil || closeErr != nil {
			return backup, false, fmt.Errorf("could not complete configuration backup")
		}
	} else {
		// Reserve a new destination without replacing a file created by an editor.
		placeholder, createErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr != nil {
			return "", false, fmt.Errorf("client settings appeared during setup; retry")
		}
		if closeErr := placeholder.Close(); closeErr != nil {
			return "", false, closeErr
		}
	}
	if err = os.Rename(tempName, path); err != nil {
		return backup, false, fmt.Errorf("could not replace the client configuration; close the client and retry: %w", err)
	}
	return backup, true, nil
}
