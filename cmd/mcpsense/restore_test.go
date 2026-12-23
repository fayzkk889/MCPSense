package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPutBack(t *testing.T) {
	const wired = `{"hooks":{"x":["mcpsense guard hook gemini"]}}`
	for name, c := range map[string]struct {
		file, now string
		copies    map[string]string
		want      string // "" when the file should be gone
		left      int    // copies that stay
	}{
		"nothing else changed":        {"settings.json", `{"theme":"dark","mcpServers":{}}`, map[string]string{"settings.json-1": "{ \"theme\": \"dark\" }\n", "settings.json-2": wired}, "{ \"theme\": \"dark\" }\n", 0},
		"the user changed it since":   {"settings.json", `{"theme":"light"}`, map[string]string{"settings.json-1": `{"theme":"dark"}`, "settings.json-2": wired}, `{"theme":"light"}`, 1},
		"MCPSense made the file":      {"hooks.json", `{"version":1}`, map[string]string{"hooks.json-1": wired}, "", 0},
		"it was an empty file":        {"settings.json", `{}`, map[string]string{"settings.json-1": ""}, "", 0},
		"the user's file was empty":   {"mcp.json", `{"mcpServers":{}}`, map[string]string{"mcp.json-1": `{"mcpServers": {}}`}, `{"mcpServers": {}}`, 0},
		"a copy from before 0.6.1":    {"config.toml", "a = 1\n[mcp_servers.f]\nargs = []\ncommand = 'f'\n", map[string]string{"123": "a = 1 # note\n[mcp_servers.f]\ncommand = \"f\"\n", "124": `{"b":2}`}, "a = 1 # note\n[mcp_servers.f]\ncommand = \"f\"\n", 1},
		"an old copy of unknown file": {"hooks.json", `{}`, map[string]string{"123": ""}, `{}`, 1},
		"the original names MCPSense": {"settings.json", `{"note":"try mcpsense"}`, map[string]string{"settings.json-1": "{\"note\": \"try mcpsense\"}"}, "{\"note\": \"try mcpsense\"}", 0},
		"another file's copy":         {"mcp.json", `{"a":1}`, map[string]string{"hooks.json-1": `{"a": 1}`}, `{"a":1}`, 1},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, c.file)
		if err := os.WriteFile(path, []byte(c.now), 0600); err != nil {
			t.Fatal(err)
		}
		for suffix, text := range c.copies {
			if err := os.WriteFile(filepath.Join(dir, savedPrefix+suffix), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		putBack(path, map[string]interface{}{"version": json.Number("1")})
		got, err := os.ReadFile(path)
		if name == "it was an empty file" {
			if err != nil || len(got) != 0 {
				t.Errorf("%s: got %q, %v", name, got, err)
			}
		} else if string(got) != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
		copies, _ := filepath.Glob(filepath.Join(dir, savedPrefix+"*"))
		if len(copies) != c.left {
			t.Errorf("%s: %d copies stay, want %d", name, len(copies), c.left)
		}
	}
}
