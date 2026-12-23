package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/checks"
	"github.com/fayzkk889/MCPSense/internal/inventory"
	"github.com/fayzkk889/MCPSense/internal/models"
	"github.com/fayzkk889/MCPSense/internal/nodebridge"
	"github.com/fayzkk889/MCPSense/internal/utils"
)

// otherPackageFiles list packages in ways MCPSense does not read yet.
var otherPackageFiles = map[string]bool{"yarn.lock": true, "pnpm-lock.yaml": true, "bun.lock": true, "bun.lockb": true, "requirements.txt": true, "poetry.lock": true, "uv.lock": true, "pipfile.lock": true, "go.sum": true, "cargo.lock": true, "gemfile.lock": true, "composer.lock": true}

var errTooManyLocks = errors.New("too many package files")

// scanPackages reads the npm lockfiles in a folder, so that a folder scan
// never looks clean while its packages have known vulnerabilities. What it
// cannot check, it says.
func (s *Scanner) scanPackages(target string, ctx *checks.ScanContext) error {
	found, others, bad := []*models.DependencyInventory{}, []string{}, []string{}
	manifests, locked, entries, seen := map[string]bool{}, map[string]bool{}, 0, 0
	err := filepath.WalkDir(target, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if utils.SkipDirectory(d.Name()) && path != target {
				return filepath.SkipDir
			}
			return nil
		}
		name, folder := strings.ToLower(d.Name()), nodebridge.Dir(path)
		switch {
		case name == "package.json":
			manifests[folder] = true
		case name == "package-lock.json" || name == "npm-shrinkwrap.json":
			locked[folder] = true
			inv, err := inventory.ReadNPM(path)
			if err != nil {
				bad = append(bad, s.short(target, path))
				return nil
			}
			found, entries = append(found, inv), entries+len(inv.Packages)
		case otherPackageFiles[name]:
			locked[folder] = true
			others = append(others, s.short(target, path))
		}
		if seen++; entries > 10000 || len(found) > 200 {
			return errTooManyLocks
		}
		return nil
	})
	if err != nil && !errors.Is(err, errTooManyLocks) {
		return err
	}
	if err != nil {
		ctx.Notes = append(ctx.Notes, "This folder lists too many packages to check together, so its packages were NOT checked for known vulnerabilities. Scan each package-lock.json directly.")
		return nil
	}
	if len(others) > 0 {
		ctx.Notes = append(ctx.Notes, fmt.Sprintf("Packages listed in %s were NOT checked for known vulnerabilities. MCPSense reads npm lockfiles only.", some(others)))
	}
	if len(bad) > 0 {
		ctx.Notes = append(ctx.Notes, fmt.Sprintf("%s could not be read as an npm lockfile (version 2 or 3), so its packages were NOT checked for known vulnerabilities.", some(bad)))
	}
	open := []string{}
	for folder := range manifests {
		if !locked[folder] && !lockedAbove(folder, locked) {
			open = append(open, s.short(target, filepath.Join(folder, "package.json")))
		}
	}
	if len(open) > 0 {
		sort.Strings(open)
		ctx.Notes = append(ctx.Notes, fmt.Sprintf("%s has no lockfile, so the packages it uses were NOT checked for known vulnerabilities. Run npm install, then scan again.", some(open)))
	}
	if len(found) == 0 {
		return nil
	}
	if s.opts.DisableCVE || s.opts.Offline {
		ctx.Notes = append(ctx.Notes, "The packages in your lockfile were NOT checked for known vulnerabilities, because this scan was told not to look anything up online.")
	}
	ctx.Dependencies, ctx.Discovered = inventory.Merge(found), true
	for _, inv := range found[1:] {
		ctx.InputPaths = append(ctx.InputPaths, inv.Input)
	}
	return nil
}

// lockedAbove is true for a workspace, whose lockfile is in a parent folder.
func lockedAbove(folder string, locked map[string]bool) bool {
	for i := 0; i < 64; i++ {
		parent := nodebridge.Dir(folder)
		if parent == folder {
			return false
		}
		if folder = parent; locked[folder] {
			return true
		}
	}
	return false
}

func (s *Scanner) short(target, path string) string {
	if rel, err := nodebridge.Relative(target, path); err == nil {
		return nodebridge.ToSlash(rel)
	}
	return path
}

func some(list []string) string {
	if len(list) > 3 {
		return fmt.Sprintf("%s and %d more", strings.Join(list[:3], ", "), len(list)-3)
	}
	return strings.Join(list, ", ")
}
