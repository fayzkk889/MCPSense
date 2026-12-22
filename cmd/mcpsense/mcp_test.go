package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fayzkk889/MCPSense/internal/checks"
	"github.com/fayzkk889/MCPSense/internal/nodebridge"
	"github.com/spf13/pflag"
)

func TestCancelledMCPCallsDoNotCreateFiles(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	policy := mcpPolicy{Root: t.TempDir(), Write: true}
	if _, err := policy.operation(ctx, "mcpsense_init", json.RawMessage(`{"example":true}`)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled operation was executed: %v", err)
	}
	if _, _, err := runMCPCommand(ctx, []string{"init", "--example"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled CLI operation was executed: %v", err)
	}
}

func TestMCPScanFeatureParity(t *testing.T) {
	// Every new CLI option must be deliberately mapped or classified here. This
	// release gate prevents a new scanner feature silently missing from MCP.
	mapped := map[string]string{
		"mode": "mode", "dependencies": "dependencies", "format": "format", "severity": "severity",
		"checks": "checks", "exclude": "exclude", "output": "output", "sarif-output": "sarif_output",
		"baseline": "baseline", "require-metadata-baseline": "require_metadata_baseline",
		"no-cve": "no_cve", "offline": "offline", "allow-exec": "allow_exec", "server-arg": "server_args",
		"protocol": "protocol", "allow-private-network": "allow_private_network",
	}
	classified := map[string]string{
		"probe":           "unimplemented in both interfaces",
		"no-color":        "MCP formatted reports always disable terminal color",
		"no-baseline":     "MCP skips baseline handling unless an explicit existing baseline is supplied",
		"update-baseline": "separate reviewed mcpsense_accept_baseline tool",
		"show-diff":       "CLI compatibility flag; protected snapshots omit raw before/after text",
	}
	var properties map[string]interface{}
	for _, tool := range mcpTools(mcpPolicy{}) {
		if tool.Name == "mcpsense_scan" {
			properties = tool.InputSchema["properties"].(map[string]interface{})
		}
	}
	scanCmd().Flags().VisitAll(func(flag *pflag.Flag) {
		property, ok := mapped[flag.Name]
		if ok && properties[property] == nil {
			t.Errorf("CLI flag %s has no MCP property", flag.Name)
		}
		if !ok && classified[flag.Name] == "" {
			t.Errorf("new CLI flag %s needs an MCP mapping or explicit classification", flag.Name)
		}
	})
	policy := mcpPolicy{Root: t.TempDir()}
	result, err := policy.operation(context.Background(), "mcpsense_checks", json.RawMessage("{}"))
	if err != nil {
		t.Fatal(err)
	}
	catalog := result.StructuredContent.(map[string]interface{})["checks"].([]map[string]interface{})
	if len(catalog) != len(checks.NewRegistry().AllChecks()) {
		t.Fatal("MCP and CLI check catalogs differ")
	}
}

func TestMCPPathsRejectTraversalAndSymlinkEscapes(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	root, err := nodebridge.RealPath(root)
	if err != nil {
		t.Fatal(err)
	}
	policy := mcpPolicy{Root: root}
	secret := filepath.Join(outside, "private.json")
	if err := os.WriteFile(secret, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{secret, filepath.Join("..", filepath.Base(outside), "private.json"), ""} {
		if _, err := policy.path(path, false); err == nil {
			t.Fatalf("outside target accepted: %s", path)
		}
	}
	link := filepath.Join(root, "escape.json")
	if err := os.Symlink(secret, link); err != nil {
		t.Log("symlink creation unavailable on this platform")
	} else if _, err := policy.path(link, false); err == nil {
		t.Fatal("symlink escaped the approved root")
	}
	target := filepath.Join(root, "new.json")
	if _, err := policy.path(target, true); err != nil {
		t.Fatal(err)
	}
}

func TestMCPSetupPreservesConflictingEntriesAndComments(t *testing.T) {
	for _, isTOML := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "settings")
		key, text := "mcpServers", `{"theme":"dark","mcpServers":{"mcpsense":{"command":"other"}}}`
		if isTOML {
			key, text = "mcp_servers", "# personal settings\n[mcp_servers.mcpsense]\ncommand = \"other\"\n"
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := installMCPConfig(path, key, map[string]interface{}{"command": "mcpsense"}, isTOML, false, false); err == nil {
			t.Fatal("conflicting existing entry overwritten")
		}
		current, _ := os.ReadFile(path)
		if string(current) != text {
			t.Fatal("existing client settings changed")
		}
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	original := "# keep the user's comments\nmodel = \"custom\"\n[mcp_servers.'an existing server']\ncommand = \"something\"\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	backup, changed, err := installMCPConfig(path, "mcp_servers", map[string]interface{}{"command": "mcpsense", "args": []string{"mcp", "serve"}}, true, false, false)
	if err != nil || !changed {
		t.Fatal(backup, changed, err)
	}
	stored, _ := os.ReadFile(path)
	saved, _ := os.ReadFile(backup)
	if !strings.HasPrefix(string(stored), original) || string(saved) != original {
		t.Fatal("comments or exact backup lost")
	}
}

func TestMCPSetupPreservesLargeJSONNumbers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	original := `{"custom_integer":9007199254740993,"custom_decimal":1.2300,"mcpServers":{"other":{"command":"keep"}}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	backup, changed, err := installMCPConfig(path, "mcpServers", map[string]interface{}{"command": "mcpsense"}, false, false, false)
	if err != nil || !changed {
		t.Fatal(backup, changed, err)
	}
	stored, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(stored), "9007199254740993") || !strings.Contains(string(stored), "1.2300") {
		t.Fatal("unrelated numeric settings changed", string(stored), err)
	}
	saved, _ := os.ReadFile(backup)
	if string(saved) != original {
		t.Fatal("original backup changed")
	}
}

func TestMCPSetupReplacesOnlyItsOwnEntry(t *testing.T) {
	entry := map[string]interface{}{"command": "new", "args": []string{"mcp", "serve"}}
	for _, test := range []struct {
		key, text string
		isTOML    bool
	}{
		{"mcpServers", `{"theme":"dark","mcpServers":{"other":{"command":"keep"},"mcpsense":{"command":"old"}}}`, false},
		{"mcp_servers", "# mine\n[mcp_servers.mcpsense]\ncommand = \"old\"\nargs = [\"mcp\"]\n\n# keep this\n[mcp_servers.other]\ncommand = \"keep\"\n", true},
	} {
		path := filepath.Join(t.TempDir(), "settings")
		if err := os.WriteFile(path, []byte(test.text), 0600); err != nil {
			t.Fatal(err)
		}
		backup, changed, err := installMCPConfig(path, test.key, entry, test.isTOML, true, false)
		if err != nil || !changed {
			t.Fatal(changed, err)
		}
		stored, _ := os.ReadFile(path)
		saved, _ := os.ReadFile(backup)
		if strings.Contains(string(stored), "old") || !strings.Contains(string(stored), "new") || !strings.Contains(string(stored), "keep") || string(saved) != test.text {
			t.Fatal(string(stored))
		}
	}
}

func isolateMCPClients(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "Local"))
	for _, name := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME"} {
		t.Setenv(name, "")
	}
	return home
}

func TestMCPInstallDetectsAppsAndFollowsClaudeProjects(t *testing.T) {
	home := isolateMCPClients(t)
	run := func(args ...string) (string, error) {
		command, output := rootCmd(), &strings.Builder{}
		command.SetOut(output)
		command.SetErr(output)
		command.SetArgs(append([]string{"mcp", "install"}, args...))
		err := command.Execute()
		return output.String(), err
	}
	if _, err := run(); err == nil || !strings.Contains(err.Error(), "--client") {
		t.Fatal("missing apps need actionable guidance", err)
	}
	for _, directory := range []string{".claude", ".cursor"} {
		if err := os.Mkdir(filepath.Join(home, directory), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if output, err := run(); err != nil {
		t.Fatal(output, err)
	}
	claude, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil || !strings.Contains(string(claude), `"serve"`) || strings.Contains(string(claude), "--root") {
		t.Fatal("Claude Code must follow the opened project", string(claude), err)
	}
	cursor, err := os.ReadFile(filepath.Join(home, ".cursor", "mcp.json"))
	if err != nil || !strings.Contains(string(cursor), "--root") {
		t.Fatal(string(cursor), err)
	}
	project := t.TempDir()
	if output, err := run("--client", "claude-code", "--root", project); err != nil {
		t.Fatal(output, err)
	}
	if _, err := os.Stat(filepath.Join(project, ".mcp.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := run("--client", "cursor", "--root", project); err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatal("conflict must name the remedy", err)
	}
	if output, err := run("--client", "cursor", "--root", project, "--replace"); err != nil {
		t.Fatal(output, err)
	}
}

// An older mcpsense entry in one Claude Desktop settings file (for example the
// unused %APPDATA%\Claude copy left by 0.5.1) must not stop setup from adding
// MCPSense to the packaged copy the app actually reads.
func TestMCPInstallContinuesPastStaleEntryInOneSettingsFile(t *testing.T) {
	directory := t.TempDir()
	stale := filepath.Join(directory, "stale", "claude_desktop_config.json")
	active := filepath.Join(directory, "active", "claude_desktop_config.json")
	for path, body := range map[string]string{
		stale:  `{"mcpServers":{"mcpsense":{"command":"old","args":["mcp","serve","--root","elsewhere"]}}}`,
		active: `{"mcpServers":{"lore":{"command":"lore"}},"preferences":{"keep":true}}`,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	entry := map[string]interface{}{"command": "node", "args": []string{"mcp", "serve", "--root", directory}}
	output := &strings.Builder{}
	err := writeMCPConfigs(output, []string{stale, active}, "mcpServers", entry, false, false, false)
	if err == nil || !strings.Contains(err.Error(), "--replace") || !strings.Contains(err.Error(), stale) || strings.Contains(err.Error(), active) {
		t.Fatal("only the stale file should be reported, with the remedy", err)
	}
	if !strings.Contains(output.String(), "Configured MCPSense") {
		t.Fatal("the active file must still be configured", output.String())
	}
	var document struct {
		MCPServers  map[string]json.RawMessage `json:"mcpServers"`
		Preferences map[string]bool            `json:"preferences"`
	}
	body, err := os.ReadFile(active)
	if err != nil || json.Unmarshal(body, &document) != nil || document.MCPServers["mcpsense"] == nil || document.MCPServers["lore"] == nil || !document.Preferences["keep"] {
		t.Fatal("active settings must gain mcpsense and keep everything else", string(body), err)
	}
	if body, err := os.ReadFile(stale); err != nil || !strings.Contains(string(body), `"old"`) {
		t.Fatal("the stale entry must be preserved without --replace", string(body), err)
	}
	if err := writeMCPConfigs(&strings.Builder{}, []string{stale, active}, "mcpServers", entry, false, true, false); err != nil {
		t.Fatal("--replace must update the stale file", err)
	}
	if body, err := os.ReadFile(stale); err != nil || strings.Contains(string(body), `"old"`) {
		t.Fatal(string(body), err)
	}
}

func TestClaudeDesktopCoversPackagedWindowsSettings(t *testing.T) {
	home := isolateMCPClients(t)
	setup := mcpSetup{root: home}
	paths, err := setup.configPaths("claude-desktop", "win32")
	if err != nil || len(paths) != 1 || !strings.HasPrefix(paths[0], filepath.Join(home, "Roaming")) {
		t.Fatal(paths, err)
	}
	packaged := []string{
		filepath.Join(home, "Local", "Claude-Data", "claude_pzs8sxrjxfjjc"),
		filepath.Join(home, "Local", "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude"),
	}
	for _, directory := range packaged {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	paths, err = setup.configPaths("claude-desktop", "win32")
	if err != nil || len(paths) != 2 || filepath.Dir(paths[0]) != packaged[0] || filepath.Dir(paths[1]) != packaged[1] {
		t.Fatal(paths, err)
	}
}

// Naming a settings file must never change an app's own settings.
func TestMCPInstallConfigChangesOnlyThatFile(t *testing.T) {
	home := isolateMCPClients(t)
	standard := map[string]string{
		filepath.Join(home, ".claude.json"):             `{"mcpServers":{"mine":{"command":"mine"}}}`,
		filepath.Join(home, ".claude", "settings.json"): `{"model":"opus"}`,
		filepath.Join(home, ".cursor", "mcp.json"):      `{"mcpServers":{"mine":{"command":"mine"}}}`,
		filepath.Join(home, ".codex", "config.toml"):    "[mcp_servers.mine]\ncommand = \"mine\"\n",
	}
	for path, body := range standard {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, client := range []string{"claude-code", "cursor", "codex", "generic"} {
		named := filepath.Join(t.TempDir(), "named.json")
		if client == "codex" {
			named = filepath.Join(filepath.Dir(named), "named.toml")
		} else if err := os.WriteFile(named, []byte(`{"mcpServers":{"other":{"command":"other"}}}`), 0600); err != nil {
			t.Fatal(err)
		}
		command, output := rootCmd(), &strings.Builder{}
		command.SetOut(output)
		command.SetErr(output)
		command.SetArgs([]string{"mcp", "install", "--client", client, "--config", named})
		if err := command.Execute(); err != nil {
			t.Fatal(client, output, err)
		}
		if body, err := os.ReadFile(named); err != nil || !strings.Contains(string(body), "mcpsense") {
			t.Fatal(client, string(body), err)
		}
		for path, want := range standard {
			if body, err := os.ReadFile(path); err != nil || string(body) != want {
				t.Fatalf("%s with --config changed %s: %s", client, path, body)
			}
		}
	}
}
