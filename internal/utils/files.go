package utils

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/nodebridge"
)

// SupportedExtensions lists the source file extensions that mcpsense analyzes.
var SupportedExtensions = []string{".go", ".py", ".ts", ".js", ".mjs", ".cjs", ".mts", ".cts", ".tsx", ".jsx"}

// ErrTooLarge is a file over the size limit.
var ErrTooLarge = errors.New("exceeds the file limit")

const MaxInputBytes = 4 << 20
const MaxScanBytes = 64 << 20

func SkipDirectory(name string) bool {
	return name == "vendor" || name == "node_modules" || name == ".git" || name == "__pycache__" || name == "dist" || name == "build" || name == "bin"
}

// ReadInput rejects special files and symlinks and bounds even a growing file.
// It is not filesystem isolation against concurrent local path replacement.
func ReadInput(path string) ([]byte, error) {
	return ReadBounded(path, MaxInputBytes)
}
func ReadBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is a link or a special file, and MCPSense reads ordinary files only", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s %w of %d MB", path, ErrTooLarge, limit>>20)
	}
	return b, nil
}

// Discovery is what a walk through a folder found.
type Discovery struct {
	Files  map[string]string // path to contents
	Large  []string          // over the size limit
	Closed []string          // links to somewhere else, or not readable
	Built  []string          // dist, build and bin folders with code in them
}

func isSource(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	for _, supported := range SupportedExtensions {
		if ext == supported {
			return true
		}
	}
	return false
}

// DiscoverSourceFiles walks the given directory and returns all source files
// with supported extensions. One file that cannot be read does not stop the
// others from being checked; the caller must say which ones were not. Folders
// with built files are left out if what they are built from is there too,
// unless built is set.
func DiscoverSourceFiles(root string, built bool) (*Discovery, error) {
	found := &Discovery{Files: map[string]string{}}
	total := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			found.Closed = append(found.Closed, path)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if path == root || !SkipDirectory(name) {
				return nil
			}
			if name == "dist" || name == "build" || name == "bin" {
				if built || name == "bin" || !hasOriginal(filepath.Dir(path)) {
					return nil
				}
				if hasSource(path) {
					found.Built = append(found.Built, path)
				}
			}
			return filepath.SkipDir
		}
		if !isSource(path) {
			return nil
		}
		if !d.Type().IsRegular() {
			if !linksInside(root, path) { // what it links to is read by its own name
				found.Closed = append(found.Closed, path)
			}
			return nil
		}
		content, err := ReadInput(path)
		switch {
		case errors.Is(err, ErrTooLarge):
			found.Large = append(found.Large, path)
			return nil
		case err != nil:
			found.Closed = append(found.Closed, path)
			return nil
		}
		found.Files[path] = string(content)
		total += len(content)
		if total > MaxScanBytes || len(found.Files) > 10000 {
			return fmt.Errorf("this folder has too much code for one scan (the limit is 64 MB or 10,000 files); scan its subfolders one at a time")
		}
		return nil
	})
	return found, err
}

// hasSource looks for code in a folder, without looking for long.
// hasOriginal reports that a folder holds the code its dist or build folder is
// made from. A published package often has only the built files, and those run.
func hasOriginal(dir string) bool {
	for _, name := range []string{"src", "source", "lib", "app", "server", "packages"} {
		if hasSource(filepath.Join(dir, name)) {
			return true
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if ext := filepath.Ext(name); !entry.IsDir() && (ext == ".ts" || ext == ".tsx" || ext == ".mts" || ext == ".py" || ext == ".go") && !strings.HasSuffix(name, ".d.ts") && !strings.Contains(name, ".config.") {
			return true
		}
	}
	return false
}

func hasSource(root string) bool {
	found, left := false, 2000
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if left--; err != nil || left < 0 {
			return filepath.SkipAll
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if !d.IsDir() && isSource(path) && !strings.HasSuffix(path, ".d.ts") {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// LinksInside reports a link to a file in the same folder tree, such as
// CLAUDE.md pointing at AGENTS.md.
func LinksInside(root, path string) bool { return linksInside(root, path) }

func linksInside(root, path string) bool {
	to, err := nodebridge.RealPath(path)
	if err != nil {
		return false
	}
	base, err := nodebridge.RealPath(root)
	if err != nil {
		return false
	}
	to, base = nodebridge.ToSlash(to), strings.TrimSuffix(nodebridge.ToSlash(base), "/")+"/"
	if !strings.HasPrefix(to, base) {
		return false
	}
	for _, part := range strings.Split(to[len(base):], "/") {
		if SkipDirectory(part) {
			return false
		}
	}
	return true
}

// FindManifestFiles looks for MCP manifest/config files in the given directory.
func FindManifestFiles(root string) []string {
	candidates := []string{
		"mcp.json",
		"mcp-config.json",
		"mcpconfig.json",
		".mcp.json",
	}

	var found []string
	for _, candidate := range candidates {
		path := filepath.Join(root, candidate)
		if _, err := os.Stat(path); err == nil {
			found = append(found, path)
		}
	}

	// Also look one level deep.
	entries, err := os.ReadDir(root)
	if err != nil {
		return found
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		for _, candidate := range candidates {
			path := filepath.Join(root, entry.Name(), candidate)
			if _, err := os.Stat(path); err == nil {
				found = append(found, path)
			}
		}
	}
	return found
}

// ReadFile reads and returns the contents of a file.
func ReadFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// IsDirectory returns true if the given path is a directory.
func IsDirectory(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return info.IsDir(), nil
}

// FileExists returns true if a file or directory exists at the given path.
func FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
