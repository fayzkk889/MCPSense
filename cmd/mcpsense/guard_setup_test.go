package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func guardRoundTrip(t *testing.T, target guardTarget, content string) (wrapped, restored []byte, notes []string) {
	t.Helper()
	if err := os.WriteFile(target.Path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	wrap := func(scope, server string, l launch) (*launch, string) {
		return wrapLaunch("/opt/node", []string{"/opt/mcpsense/run.js"}, "app/"+scopeName(scope, server), "", server, l)
	}
	_, notes, err := editServerConfig(target, wrap)
	if err != nil {
		t.Fatalf("install: %v (%v)", err, notes)
	}
	wrapped, _ = os.ReadFile(target.Path)
	again, _, err := editServerConfig(target, wrap)
	if err != nil || again != "" {
		t.Fatalf("second install must change nothing: %v %q", err, again)
	}
	if _, _, err := editServerConfig(target, func(_, server string, l launch) (*launch, string) { return unwrapLaunch(server, l) }); err != nil {
		t.Fatal("uninstall:", err)
	}
	restored, _ = os.ReadFile(target.Path)
	return wrapped, restored, notes
}

func sameJSON(t *testing.T, a, b []byte) {
	t.Helper()
	var x, y interface{}
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil || !reflect.DeepEqual(x, y) {
		t.Fatalf("not restored:\n%s\n%s", a, b)
	}
}

func TestGuardWrapsEveryJSONLayout(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name, shape, key, content, guardedIn string
	}{
		{"claude", "standard", "mcpServers", `{"theme":"dark","mcpServers":{"lore":{"command":"uvx","args":["lore-mcp"],"env":{"LORE_TOKEN":"x"}},"web":{"type":"http","url":"https://x"}},"projects":{"/w":{"mcpServers":{"db":{"command":"npx","args":["db"]}}}}}`, `"--env","LORE_TOKEN","--","uvx","lore-mcp"`},
		{"opencode", "opencode", "mcp", `{"$schema":"https://opencode.ai/config.json","mcp":{"fs":{"type":"local","command":["npx","-y","fs-mcp"],"environment":{"API_KEY":"k"},"enabled":true},"r":{"type":"remote","url":"https://x"}}}`, `"command":["/opt/node","/opt/mcpsense/run.js","guard","run","--name","app/fs","--env","API_KEY","--","npx","-y","fs-mcp"]`},
		{"opencode-2", "opencode", "mcp", `{"mcp":{"servers":{"fs":{"type":"local","command":["npx","-y","fs-mcp"],"codemode":false}},"old":{"type":"local","command":["old-mcp"]}}}`, `"--","npx","-y","fs-mcp"`},
		{"opencode-named", "opencode", "mcp", `{"mcp":{"servers":{"type":"local","command":["npx","servers"]}}}`, `"--","npx","servers"`},
		{"zed", "zed", "context_servers", `{"theme":"One","context_servers":{"nested":{"command":{"path":"node","args":["s.js"],"env":{"T":"1"}}},"flat":{"command":"uvx","args":["x"]},"ext":{"source":"extension","settings":{}}}}`, `"path":"/opt/node"`},
		{"vscode", "standard", "servers", `{"inputs":[],"servers":{"gh":{"type":"stdio","command":"docker","args":["run","-i","ghcr.io/github/github-mcp-server"]}}}`, `"--","docker","run"`},
		{"generic", "standard", "", `{"mcpServers":{"a":{"command":"python","args":["-m","a"]}}}`, `"--","python","-m","a"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			target := guardTarget{Client: c.name, Path: filepath.Join(dir, c.name+".json"), Format: "json", Key: c.key, Shape: c.shape, Projects: c.name == "claude"}
			wrapped, restored, notes := guardRoundTrip(t, target, c.content)
			compact := strings.Join(strings.Fields(string(wrapped)), "")
			if !strings.Contains(compact, strings.ReplaceAll(c.guardedIn, " ", "")) {
				t.Fatalf("not wrapped as expected:\n%s", compact)
			}
			sameJSON(t, []byte(c.content), restored)
			if c.name == "opencode-2" && !strings.Contains(compact, `"--","old-mcp"`) {
				t.Fatal("a server in the first layout was left out:", compact)
			}
			joined := strings.Join(notes, "\n")
			if c.name == "opencode" && !strings.Contains(joined, "r: remote server") || c.name == "zed" && !strings.Contains(joined, "ext: managed by a Zed extension") || c.name == "claude" && !strings.Contains(joined, "project /w/db: guarded") {
				t.Fatal("missing note:", joined)
			}
		})
	}
}

func TestGuardEditsCodexTOMLInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	content := "# my codex settings\nmodel = \"gpt-5\"\n\n[mcp_servers.github]\n# keep this comment\ncommand = \"npx\"\nargs = [\n  \"-y\",\n  \"@modelcontextprotocol/server-github\",\n]\nenv_vars = [\"GITHUB_TOKEN\"]\nstartup_timeout_sec = 20\n\n[mcp_servers.github.env]\nLOG = \"1\"\n\n[mcp_servers.\"my docs\"]\ncommand = 'uvx'\nargs = ['docs-mcp']\n\n[profiles.fast]\nmodel = \"o4\"\n"
	target := guardTarget{Client: "codex", Path: path, Format: "toml", Key: "mcp_servers", Shape: "standard"}
	wrapped, restored, _ := guardRoundTrip(t, target, content)
	for _, keep := range []string{"# my codex settings", "# keep this comment", "startup_timeout_sec = 20", "[profiles.fast]", "LOG = \"1\""} {
		if !strings.Contains(string(wrapped), keep) || !strings.Contains(string(restored), keep) {
			t.Fatalf("lost %q:\n%s", keep, wrapped)
		}
	}
	var doc map[string]interface{}
	if err := toml.Unmarshal(wrapped, &doc); err != nil {
		t.Fatal(err)
	}
	args := doc["mcp_servers"].(map[string]interface{})["github"].(map[string]interface{})["args"]
	if !strings.Contains(strings.Join(func() []string { s, _ := stringList(args); return s }(), " "), "--env LOG --env GITHUB_TOKEN -- npx -y @modelcontextprotocol/server-github") {
		t.Fatal("codex entry not wrapped:", args)
	}
	var a, b map[string]interface{}
	_ = toml.Unmarshal([]byte(content), &a)
	_ = toml.Unmarshal(restored, &b)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("not restored:\n%s", restored)
	}
}

func TestGuardRefusesLayoutsItCannotRewriteSafely(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]guardTarget{
		"// my zed settings\n{\"context_servers\":{\"a\":{\"command\":\"x\",\"args\":[]}},}\n": {Path: filepath.Join(dir, "zed.json"), Format: "json", Key: "context_servers", Shape: "zed"},
		"mcp_servers.a.command = \"x\"\nmcp_servers.a.args = []\n":                             {Path: filepath.Join(dir, "dotted.toml"), Format: "toml", Key: "mcp_servers", Shape: "standard"},
	}
	for content, target := range cases {
		if err := os.WriteFile(target.Path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		_, _, err := editServerConfig(target, func(scope, server string, l launch) (*launch, string) {
			return wrapLaunch("/opt/node", nil, "app/"+server, "", server, l)
		})
		after, _ := os.ReadFile(target.Path)
		if err == nil || string(after) != content || !strings.Contains(err.Error(), "by hand") {
			t.Fatalf("%s: must refuse and keep the file: %v\n%s", target.Path, err, after)
		}
	}
}

func TestGuardLeavesMCPSenseItselfAlone(t *testing.T) {
	for _, l := range []launch{{Command: "mcpsense", Args: []string{"mcp", "serve"}}, {Command: "node", Args: []string{"/x/run.js", "mcp", "serve"}}} {
		if next, note := wrapLaunch("/opt/node", nil, "a/b", "", "scanner", l); next != nil || !strings.Contains(note, "MCPSense itself") {
			t.Fatal("must not wrap MCPSense:", l, note)
		}
	}
}

// Antigravity starts with an empty settings file, and keeps the hooks of
// others beside ours. Uninstalling puts everything back.
func TestAntigravityInstallAndUninstall(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "mcp_config.json")
	if err := os.WriteFile(config, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := installMCPConfig(config, "mcpServers", map[string]interface{}{"command": "node"}, false, false, false); err != nil || !changed {
		t.Fatal("an empty settings file was refused:", err)
	}
	if data, _ := os.ReadFile(config); !strings.Contains(string(data), "mcpsense") {
		t.Fatalf("not connected: %s", data)
	}
	path := filepath.Join(dir, "hooks.json")
	theirs := `{"lint":{"enabled":true,"PreToolUse":[{"matcher":"write_file","hooks":[{"type":"command","command":"lint"}]}]}}`
	if err := os.WriteFile(path, []byte(theirs), 0600); err != nil {
		t.Fatal(err)
	}
	groups := map[string]interface{}{"PreInvocation": map[string]interface{}{"type": "command", "command": "'node' '/x/mcpsense/run.js' 'guard' 'hook' 'antigravity'"}}
	for _, add := range []bool{true, false} {
		if _, _, changed, err := editHooks(path, "mcpsense", groups, nil, ourAppHook, add); err != nil || !changed {
			t.Fatal(add, changed, err)
		}
		data, _ := os.ReadFile(path)
		if strings.Contains(string(data), "guard") != add || !strings.Contains(string(data), "lint") {
			t.Fatalf("add=%v: %s", add, data)
		}
	}
	data, _ := os.ReadFile(path)
	sameJSON(t, []byte(theirs), data)
}
