package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/guard"
	"github.com/fayzkk889/MCPSense/internal/nodebridge"
	"github.com/fayzkk889/MCPSense/internal/utils"
	"github.com/spf13/cobra"
)

// guardSetupCmd wraps (install) or unwraps (uninstall) the stdio servers in
// each detected app so they run behind the guard. Every other setting is kept
// and each changed file gets an exact private backup.
func guardSetupCmd(install bool) *cobra.Command {
	var client, mode, root string
	var only []string
	use, short := "uninstall", "Remove the guard from your AI apps' servers, restoring their original commands"
	if install {
		use, short = "install", "Put every stdio MCP server in your AI apps behind the guard"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if mode != "" {
			if _, err := guard.ParseMode(mode); err != nil {
				return err
			}
		}
		program, programArgs, platform, err := mcpLaunchInfo()
		if err != nil {
			return err
		}
		clients := []string{client}
		if client == "" {
			if clients, err = detectMCPClients(); err != nil {
				return err
			}
		}
		absolute, err := nodebridge.Abs(root)
		if err != nil {
			return err
		}
		setup := mcpSetup{root: absolute}
		out := cmd.OutOrStdout()
		failed := false
		for _, name := range clients {
			fmt.Fprintf(out, "== %s\n", name)
			key := "mcpServers"
			switch name {
			case "vscode":
				key = "servers"
			case "codex", "opencode", "opencode-v2", "generic":
				fmt.Fprintln(out, "Not supported by the guard yet; its servers run unguarded.")
				continue
			}
			paths, err := setup.configPaths(name, platform)
			if err != nil {
				return err
			}
			for _, path := range paths {
				if _, err := os.Stat(path); os.IsNotExist(err) {
					continue
				}
				rewrite := func(scope, server string, entry map[string]interface{}) (map[string]interface{}, string) {
					if len(only) > 0 && !contains(only, server) {
						return nil, ""
					}
					if install {
						return wrapEntry(program, programArgs, name+"/"+scopeName(scope, server), mode, server, entry)
					}
					return unwrapEntry(server, entry)
				}
				backup, notes, err := editServerConfig(path, key, name == "claude-code", rewrite)
				fmt.Fprintf(out, "%s\n", path)
				for _, n := range notes {
					fmt.Fprintf(out, "  %s\n", n)
				}
				if err != nil {
					failed = true
					fmt.Fprintf(out, "  Not changed: %v\n", err)
				}
				if backup != "" {
					fmt.Fprintf(out, "  Original configuration backup: %s\n", backup)
				}
			}
			fmt.Fprintln(out)
		}
		if install {
			fmt.Fprintln(out, "Restart each app so it starts its servers through the guard. Check with: mcpsense guard status")
		} else {
			fmt.Fprintln(out, "Restart each app so it starts its servers directly again.")
		}
		if failed {
			return fmt.Errorf("some settings files were not changed")
		}
		return nil
	}}
	command.Flags().StringVar(&client, "client", "", "Only this app: claude-code, claude-desktop, cursor, copilot or vscode (default: every detected app)")
	command.Flags().StringArrayVar(&only, "server", nil, "Only this server name (repeatable)")
	command.Flags().StringVar(&root, "root", ".", "Project directory for project-scoped apps such as VS Code")
	if install {
		command.Flags().StringVar(&mode, "mode", "", "Pin a mode in each entry: observe, balanced or strict (default: policy file, else balanced)")
	}
	return command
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

func guardedArgs(entry map[string]interface{}) ([]string, int, bool) {
	raw, _ := entry["args"].([]interface{})
	args := make([]string, 0, len(raw))
	for _, a := range raw {
		s, ok := a.(string)
		if !ok {
			return nil, -1, false
		}
		args = append(args, s)
	}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "guard" && args[i+1] == "run" {
			for j := i + 2; j < len(args); j++ {
				if args[j] == "--" {
					return args, j, true
				}
			}
		}
	}
	return args, -1, true
}

func remoteEntry(entry map[string]interface{}) bool {
	if _, ok := entry["url"]; ok {
		return true
	}
	if _, ok := entry["serverUrl"]; ok {
		return true
	}
	switch strings.ToLower(fmt.Sprint(entry["type"])) {
	case "http", "sse", "streamable-http", "streamablehttp", "ws", "websocket":
		return true
	}
	return false
}

func wrapEntry(program string, programArgs []string, identity, mode, server string, entry map[string]interface{}) (map[string]interface{}, string) {
	if server == "mcpsense" {
		return nil, server + ": MCPSense itself, left as is"
	}
	if remoteEntry(entry) {
		return nil, server + ": remote server, not guarded yet (HTTP gateway is planned)"
	}
	command, _ := entry["command"].(string)
	if command == "" {
		return nil, server + ": no command, left as is"
	}
	args, at, valid := guardedArgs(entry)
	if !valid {
		return nil, server + ": non-text arguments, left as is"
	}
	if at >= 0 {
		return nil, server + ": already guarded"
	}
	wrapped := append([]string{}, programArgs...)
	wrapped = append(wrapped, "guard", "run", "--name", identity)
	if mode != "" {
		wrapped = append(wrapped, "--mode", mode)
	}
	if env, ok := entry["env"].(map[string]interface{}); ok {
		names := make([]string, 0, len(env))
		for k := range env {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			wrapped = append(wrapped, "--env", k)
		}
	}
	wrapped = append(wrapped, "--")
	wrapped = append(wrapped, command)
	wrapped = append(wrapped, args...)
	next := map[string]interface{}{}
	for k, v := range entry {
		next[k] = v
	}
	next["command"] = program
	next["args"] = toInterfaces(wrapped)
	return next, server + ": guarded"
}

func unwrapEntry(server string, entry map[string]interface{}) (map[string]interface{}, string) {
	args, at, valid := guardedArgs(entry)
	if !valid || at < 0 {
		return nil, ""
	}
	if at+1 >= len(args) {
		return nil, server + ": guarded entry has no original command, left as is"
	}
	next := map[string]interface{}{}
	for k, v := range entry {
		next[k] = v
	}
	next["command"] = args[at+1]
	next["args"] = toInterfaces(args[at+2:])
	return next, server + ": guard removed"
}

func toInterfaces(values []string) []interface{} {
	out := make([]interface{}, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

type entryRewrite func(scope, server string, entry map[string]interface{}) (map[string]interface{}, string)

// editServerConfig applies rewrite to every server in one JSON settings file
// (and, for Claude Code, every project's servers) under the same lock, change
// detection and backup rules as mcp install.
func editServerConfig(path, key string, projects bool, rewrite entryRewrite) (backup string, notes []string, err error) {
	lockPath := path + ".mcpsense.lock"
	lock, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", nil, fmt.Errorf("configuration is locked by another setup; retry after it completes")
	}
	defer func() { _ = lock.Close(); _ = os.Remove(lockPath) }()
	if info, statErr := os.Lstat(path); statErr != nil || !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("client configuration must be a regular non-symlink file")
	}
	original, err := utils.ReadBounded(path, maxMCPConfig)
	if err != nil {
		return "", nil, fmt.Errorf("client configuration is not readable")
	}
	var document map[string]interface{}
	decoder := json.NewDecoder(bytes.NewReader(original))
	decoder.UseNumber()
	if decoder.Decode(&document) != nil || document == nil || !json.Valid(original) {
		return "", nil, fmt.Errorf("existing client configuration is invalid; it was preserved")
	}
	changed := false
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
			next, note := rewrite(scope, n, entry)
			if note != "" {
				notes = append(notes, scopeName(scope, n)+strings.TrimPrefix(note, n))
			}
			if next != nil {
				servers[n] = next
				changed = true
			}
		}
	}
	if servers, ok := document[key].(map[string]interface{}); ok {
		apply("", servers)
	}
	if projects {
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
	if !changed {
		return "", notes, nil
	}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return "", notes, err
	}
	backup, err = replaceConfig(path, original, append(data, '\n'))
	return backup, notes, err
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
	saved, err := os.CreateTemp(dir, ".mcpsense-original-*")
	if err != nil {
		return "", err
	}
	backup := saved.Name()
	_, writeErr := io.Copy(saved, bytes.NewReader(original))
	if closeErr := saved.Close(); writeErr != nil || closeErr != nil {
		return backup, fmt.Errorf("could not complete configuration backup")
	}
	if err = os.Rename(tempName, path); err != nil {
		return backup, fmt.Errorf("could not replace the client configuration; close the client and retry: %w", err)
	}
	return backup, nil
}
