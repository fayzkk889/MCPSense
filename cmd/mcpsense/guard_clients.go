package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/guard"
)

// guardTarget is one settings file that can hold MCP servers, in one of the
// layouts AI apps use. The guard wraps stdio servers in every layout the same
// way, so any app that launches a configured command gets the same protection.
type guardTarget struct {
	Client   string
	Path     string
	Format   string // "json" or "toml"
	Key      string // section holding servers
	Shape    string // "standard", "opencode" or "zed"
	Projects bool   // Claude Code: also every project's servers
	Scope    string // identity prefix for project-level files
}

// guardClients lists every app the guard knows, for --client help.
const guardClients = "claude-code, claude-desktop, cursor, copilot, vscode, cline, windsurf, gemini, qwen, codex, opencode, antigravity, zed"

func guardHome() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	return managementEnv("USERPROFILE")
}

// guardCandidates lists every place an app may keep its MCP servers.
func guardCandidates(root, platform string) []guardTarget {
	home := guardHome()
	appdata := managementEnv("APPDATA")
	xdg := managementEnv("XDG_CONFIG_HOME")
	if xdg == "" {
		xdg = filepath.Join(home, ".config")
	}
	var userConfig string // VS Code family and Zed user settings root
	switch platform {
	case "win32", "windows":
		userConfig = appdata
	case "darwin":
		userConfig = filepath.Join(home, "Library", "Application Support")
	default:
		userConfig = xdg
	}
	project := "project " + root
	candidates := []guardTarget{
		{Client: "claude-code", Path: filepath.Join(envOr("CLAUDE_CONFIG_DIR", home), ".claude.json"), Format: "json", Key: "mcpServers", Shape: "standard", Projects: true},
		{Client: "claude-code", Path: filepath.Join(root, ".mcp.json"), Format: "json", Key: "mcpServers", Shape: "standard", Scope: project},
		{Client: "cursor", Path: filepath.Join(home, ".cursor", "mcp.json"), Format: "json", Key: "mcpServers", Shape: "standard"},
		{Client: "cursor", Path: filepath.Join(root, ".cursor", "mcp.json"), Format: "json", Key: "mcpServers", Shape: "standard", Scope: project},
		{Client: "copilot", Path: filepath.Join(envOr("COPILOT_HOME", filepath.Join(home, ".copilot")), "mcp-config.json"), Format: "json", Key: "mcpServers", Shape: "standard"},
		{Client: "windsurf", Path: filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), Format: "json", Key: "mcpServers", Shape: "standard"},
		{Client: "gemini", Path: filepath.Join(home, ".gemini", "settings.json"), Format: "json", Key: "mcpServers", Shape: "standard"},
		{Client: "gemini", Path: filepath.Join(root, ".gemini", "settings.json"), Format: "json", Key: "mcpServers", Shape: "standard", Scope: project},
		{Client: "antigravity", Path: filepath.Join(home, ".gemini", "config", "mcp_config.json"), Format: "json", Key: "mcpServers", Shape: "standard"},
		{Client: "antigravity", Path: filepath.Join(root, ".agents", "mcp_config.json"), Format: "json", Key: "mcpServers", Shape: "standard", Scope: project},
		{Client: "qwen", Path: filepath.Join(home, ".qwen", "settings.json"), Format: "json", Key: "mcpServers", Shape: "standard"},
		{Client: "qwen", Path: filepath.Join(root, ".qwen", "settings.json"), Format: "json", Key: "mcpServers", Shape: "standard", Scope: project},
		{Client: "codex", Path: filepath.Join(envOr("CODEX_HOME", filepath.Join(home, ".codex")), "config.toml"), Format: "toml", Key: "mcp_servers", Shape: "standard"},
		{Client: "codex", Path: filepath.Join(root, ".codex", "config.toml"), Format: "toml", Key: "mcp_servers", Shape: "standard", Scope: project},
		{Client: "opencode", Path: filepath.Join(xdg, "opencode", "opencode.json"), Format: "json", Key: "mcp", Shape: "opencode"},
		{Client: "opencode", Path: filepath.Join(xdg, "opencode", "opencode.jsonc"), Format: "json", Key: "mcp", Shape: "opencode"},
		{Client: "opencode", Path: filepath.Join(root, "opencode.json"), Format: "json", Key: "mcp", Shape: "opencode", Scope: project},
		{Client: "opencode", Path: filepath.Join(root, "opencode.jsonc"), Format: "json", Key: "mcp", Shape: "opencode", Scope: project},
		{Client: "vscode", Path: filepath.Join(root, ".vscode", "mcp.json"), Format: "json", Key: "servers", Shape: "standard", Scope: project},
	}
	for _, edition := range []string{"Code", "Code - Insiders", "VSCodium", "Cursor"} {
		if userConfig == "" {
			break
		}
		if edition != "Cursor" {
			candidates = append(candidates, guardTarget{Client: "vscode", Path: filepath.Join(userConfig, edition, "User", "mcp.json"), Format: "json", Key: "servers", Shape: "standard"})
		}
		candidates = append(candidates, guardTarget{Client: "cline", Path: filepath.Join(userConfig, edition, "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), Format: "json", Key: "mcpServers", Shape: "standard"})
	}
	if userConfig != "" {
		zed := filepath.Join(xdg, "zed", "settings.json")
		if platform == "win32" || platform == "windows" {
			zed = filepath.Join(appdata, "Zed", "settings.json")
		}
		candidates = append(candidates, guardTarget{Client: "zed", Path: zed, Format: "json", Key: "context_servers", Shape: "zed"})
	}
	if directories, err := claudeDesktopDirs(platform, home); err == nil {
		for _, d := range directories {
			candidates = append(candidates, guardTarget{Client: "claude-desktop", Path: filepath.Join(d, "claude_desktop_config.json"), Format: "json", Key: "mcpServers", Shape: "standard"})
		}
	}
	for i := range candidates {
		candidates[i].Path = displayPath(candidates[i].Path)
	}
	return candidates
}

// guardTargets returns the settings files that exist for the chosen app (or
// all apps), including project-level files under root.
func guardTargets(client, root, platform string) ([]guardTarget, error) {
	seen := map[string]bool{}
	out := []guardTarget{}
	for _, c := range guardCandidates(root, platform) {
		if client != "" && c.Client != client {
			continue
		}
		key := strings.ToLower(filepath.Clean(c.Path))
		if seen[key] {
			continue
		}
		if info, err := os.Stat(c.Path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out, nil
}

// genericTarget describes a settings file given with --config.
func genericTarget(path string) guardTarget {
	t := guardTarget{Client: "custom", Path: path, Format: "json", Key: "", Shape: "standard"}
	if strings.EqualFold(filepath.Ext(path), ".toml") {
		t.Format, t.Key = "toml", "mcp_servers"
	}
	return t
}

// currentServers compares what MCPSense has seen with what the apps' settings
// say now. An app can rewrite its settings and drop the protection, so memory
// alone is not proof. It returns the servers protected today, including those
// no app has started yet, and the local ones that are not.
func currentServers(known []*guard.ServerPins) (protected []*guard.ServerPins, open []string) {
	_, _, platform, err := mcpLaunchInfo()
	if err != nil {
		return known, nil
	}
	targets, err := guardTargets("", ".", platform)
	if err != nil {
		return known, nil
	}
	now, unread := map[string]bool{}, map[string]bool{}
	for _, t := range targets {
		if t.Scope != "" {
			continue
		}
		_, _, err := editServerConfig(t, func(scope, server string, l launch) (*launch, string) {
			if at := guardedAt(l.Args); at >= 0 {
				for i := 0; i+1 < at; i++ {
					if l.Args[i] == "--name" {
						now[l.Args[i+1]] = true
					}
				}
			} else if _, note := wrapLaunch("mcpsense", nil, "x", "", server, l); !strings.Contains(note, "MCPSense itself") {
				if name := t.Client + "/" + scopeName(scope, server); !contains(open, name) {
					open = append(open, name)
				}
			}
			return nil, ""
		})
		if err != nil {
			unread[t.Client] = true
		}
	}
	apps := map[string]bool{}
	for _, c := range guardCandidates(".", platform) {
		apps[c.Client] = true
	}
	for _, s := range known {
		app, rest, _ := strings.Cut(s.Name, "/")
		// Servers wrapped by hand or in project files are not in these settings.
		if now[s.Name] || !apps[app] || unread[app] || strings.HasPrefix(rest, "project ") {
			protected = append(protected, s)
			delete(now, s.Name)
		}
	}
	for name := range now {
		protected = append(protected, &guard.ServerPins{Name: name})
	}
	sort.Slice(protected, func(i, j int) bool { return protected[i].Name < protected[j].Name })
	return protected, open
}

// connectedApps describes the apps without hooks, where MCPSense checks what
// goes to and from their MCP servers. Without this, status would not mention
// an app that install has just connected.
func connectedApps() (names, states []string) {
	_, _, platform, err := mcpLaunchInfo()
	if err != nil {
		return nil, nil
	}
	targets, err := guardTargets("", ".", platform)
	if err != nil {
		return nil, nil
	}
	type app struct {
		connected, unread bool
		checked           int
	}
	apps, order := map[string]*app{}, []string{}
	for _, t := range targets {
		if t.Scope != "" || t.Client == "claude-code" || contains(guard.HookApps, t.Client) {
			continue
		}
		a := apps[t.Client]
		if a == nil {
			a = &app{}
			apps[t.Client], order = a, append(order, t.Client)
		}
		if _, _, err := editServerConfig(t, func(_, server string, l launch) (*launch, string) {
			if guardedAt(l.Args) >= 0 {
				a.checked++
			} else if _, note := wrapLaunch("mcpsense", nil, "x", "", server, l); strings.Contains(note, "MCPSense itself") {
				a.connected = true
			}
			return nil, ""
		}); err != nil {
			a.unread = true
		}
	}
	for _, client := range order {
		a, state := apps[client], "not protected yet; run "+typed()+" install"
		switch {
		case a.checked > 0:
			state = fmt.Sprintf("protected (%d MCP %s)", a.checked, plural(a.checked, "server"))
		case a.connected:
			state = "connected, no other MCP servers to protect yet"
		case a.unread:
			state = "its settings could not be read"
		}
		names, states = append(names, appNames[client]), append(states, state)
	}
	return names, states
}
