package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHomebrewNodeKeepsWorkingAfterAnUpdate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Homebrew does not run on Windows")
	}
	brew, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"node", "node@22"} {
		keg := filepath.Join(brew, "Cellar", name, "22.24.0")
		node := filepath.Join(keg, "bin", "node")
		if err := os.MkdirAll(filepath.Dir(node), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(node, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := lastingNode(node); got != node {
			t.Fatalf("no link yet, but got %s", got)
		}
		if err := os.MkdirAll(filepath.Join(brew, "opt"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(keg, filepath.Join(brew, "opt", name)); err != nil {
			t.Fatal(err)
		}
		if got, want := lastingNode(node), filepath.Join(brew, "opt", name, "bin", "node"); got != want {
			t.Fatalf("%s, not %s", got, want)
		}
	}
	for _, other := range []string{"/usr/bin/node", "/home/me/.nvm/versions/node/v22.24.0/bin/node", `C:\Program Files\nodejs\node.exe`} {
		if got := lastingNode(other); got != other {
			t.Errorf("%s became %s", other, got)
		}
	}
}

func TestRemovingTheOnlyCodexServer(t *testing.T) {
	const mine = "# mine\nmodel = \"gpt-5\"\n"
	original := []byte(mine + "\n[mcp_servers.mcpsense]\nargs = ['run.js', 'mcp', 'serve']\ncommand = 'node'\n")
	want := map[string]interface{}{"model": "gpt-5", "mcp_servers": map[string]interface{}{}}
	got, err := rewriteTOMLServers(original, "mcp_servers", map[string]map[string]interface{}{"mcpsense": nil}, want)
	if err != nil || strings.TrimSpace(string(got)) != strings.TrimSpace(mine) {
		t.Fatalf("%v\n%s", err, got)
	}
}

func TestInstallingAgainRepairsAMovedNode(t *testing.T) {
	old := launch{Command: "/brew/Cellar/node/22.24.0/bin/node", Args: []string{"/old/run.js", "guard", "run", "--name", "cursor/notes", "--mode", "ask", "--", "node", "notes.js", "guard", "run"}}
	got, note := wrapLaunch("/brew/opt/node/bin/node", []string{"/new/run.js"}, "cursor/notes", "", "notes", old)
	if got == nil || note != "notes: already protected" || got.Command != "/brew/opt/node/bin/node" ||
		strings.Join(got.Args, " ") != "/new/run.js guard run --name cursor/notes --mode ask -- node notes.js guard run" {
		t.Fatalf("%+v %s", got, note)
	}
	if again, _ := wrapLaunch("/brew/opt/node/bin/node", []string{"/new/run.js"}, "cursor/notes", "", "notes", *got); again != nil {
		t.Fatalf("changed twice: %+v", again)
	}
}
