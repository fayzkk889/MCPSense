package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fayzkk889/MCPSense/internal/models"
)

func TestExplicitDependencyInventoryOfflineAndScope(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "package-lock.json")
	lock := `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}`
	if err := os.WriteFile(file, []byte(lock), 0600); err != nil {
		t.Fatal(err)
	}
	r, _, err := New(Options{Offline: true}).Scan(file)
	if err != nil {
		t.Fatal(err)
	}
	if r.ScanMode != "dependencies" || r.Coverage.Advisories != "skipped" || r.Dependencies == nil || len(r.Dependencies.Packages) != 1 {
		t.Fatalf("incorrect scope: %+v", r)
	}
	r2, _, err := New(Options{Offline: true, Mode: ModeDependencies}).Scan(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := models.VerifyReports(r, r2); err != nil {
		t.Fatal(err)
	}
	// Updating a version retains comparable scope. Removing a package does not.
	r2.Coverage.DependencyScope = r2.Coverage.DependencyScope[:1]
	if _, err := models.VerifyReports(r, r2); err == nil {
		t.Fatal("removal counted as remediation")
	}
	if _, _, err := New(Options{Offline: true, DependencyFile: file}).Scan(file); err == nil {
		t.Fatal("two selected inventories accepted")
	}
}

func TestUnresolvedInventoryFailsBeforeNetworkButCanBeInspectedOffline(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "npm-shrinkwrap.json")
	if err := os.WriteFile(file, []byte(`{"lockfileVersion":3,"packages":{"node_modules/private":{"version":"1.0.0","resolved":"https://secret.invalid/tarball"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := New(Options{CheckIDs: []string{"CVE-001"}}).Scan(file); err == nil {
		t.Fatal("unresolved identity queried/ignored")
	}
	r, _, err := New(Options{Offline: true}).Scan(file)
	if err != nil || r.Dependencies == nil || r.Dependencies.Packages[0].Unresolved == "" {
		t.Fatalf("offline inspection lost unknown: %v %+v", err, r)
	}
}

func scanFolder(t *testing.T, opts Options, files map[string]string) (*models.Report, error) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, _, err := New(opts).Scan(dir)
	return r, err
}

// A folder must never look clean while nobody looked at its packages.
func TestFolderScanCoversPackagesOrSaysSo(t *testing.T) {
	const lock = `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}`
	const code = "export const server = {};"
	for _, tc := range []struct {
		name  string
		files map[string]string
		found int
		note  string
	}{
		{"offline", map[string]string{"a.js": code, "package-lock.json": lock}, 1, "NOT checked"},
		{"only a lockfile", map[string]string{"package-lock.json": lock}, 1, "NOT checked"},
		{"two lockfiles", map[string]string{"a/package-lock.json": lock, "b/npm-shrinkwrap.json": lock}, 2, "NOT checked"},
		{"installed copies are not the project", map[string]string{"a.js": code, "node_modules/x/package-lock.json": lock}, 0, ""},
		{"yarn", map[string]string{"a.js": code, "package.json": "{}", "yarn.lock": ""}, 0, "yarn.lock"},
		{"python", map[string]string{"a.py": "x = 1", "requirements.txt": "x==1"}, 0, "requirements.txt"},
		{"old lockfile", map[string]string{"a.js": code, "package-lock.json": `{"lockfileVersion":1}`}, 0, "could not be read"},
		{"no lockfile", map[string]string{"a.js": code, "package.json": "{}"}, 0, "has no lockfile"},
		{"workspace", map[string]string{"a.js": code, "package.json": "{}", "package-lock.json": `{"lockfileVersion":3,"packages":{}}`, "packages/one/package.json": "{}"}, 0, "offline or nothing"},
		{"plain code", map[string]string{"a.js": code}, 0, ""},
	} {
		r, err := scanFolder(t, Options{Offline: true}, tc.files)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		got := 0
		if r.Dependencies != nil {
			got = len(r.Dependencies.Packages)
		}
		notes := strings.Join(r.Coverage.Notes, "\n")
		if tc.name == "workspace" {
			if strings.Contains(notes, "has no lockfile") {
				t.Errorf("a workspace shares the lockfile above it: %s", notes)
			}
			continue
		}
		if got != tc.found || (tc.note == "") != (notes == "") || !strings.Contains(notes, tc.note) {
			t.Errorf("%s: %d packages, notes %q", tc.name, got, notes)
		}
	}
	if r, err := scanFolder(t, Options{CheckIDs: []string{"SEC-001"}}, map[string]string{"a.js": code, "package-lock.json": lock}); err != nil || r.Dependencies != nil {
		t.Errorf("a scan for one other rule needs no packages: %v", err)
	}
}

func TestWrongTargetsAreExplained(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"x"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]string{
		"./your-project": "no file or folder", "missing": "no file or folder", "./missing.json": "no file or folder", "../my project": "no file or folder", "": "nothing to scan",
		"node server.js": "--allow-exec", filepath.Join(dir, "package.json"): "Scan its folder", dir: "has no lockfile",
	} {
		if _, _, err := New(Options{}).Scan(target); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", target, err)
		}
	}
}
