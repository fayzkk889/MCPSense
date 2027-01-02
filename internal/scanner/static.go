package scanner

import (
	"encoding/json"
	"fmt"
	"github.com/fayzkk889/MCPSense/internal/checks"
	"github.com/fayzkk889/MCPSense/internal/guard"
	"github.com/fayzkk889/MCPSense/internal/jsonpolicy"
	"github.com/fayzkk889/MCPSense/internal/models"
	"github.com/fayzkk889/MCPSense/internal/utils"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
)

func (s *Scanner) scanStatic(target string, ctx *checks.ScanContext) error {
	found, err := utils.DiscoverSourceFiles(target, false)
	if err != nil {
		return err
	}
	if len(found.Files) == 0 && len(found.Built) > 0 { // a published package has only built files
		if found, err = utils.DiscoverSourceFiles(target, true); err != nil {
			return err
		}
	}
	ctx.SourceFiles = found.Files
	note := func(paths []string, text string) {
		if len(paths) == 0 {
			return
		}
		names := []string{}
		for _, path := range paths {
			names = append(names, s.short(target, path))
		}
		verb := " was "
		if len(names) > 1 {
			verb = " were "
		}
		ctx.Notes = append(ctx.Notes, some(names)+verb+text)
	}
	note(found.Large, "NOT checked, because MCPSense reads files up to 4 MB.")
	note(found.Closed, "NOT checked, because MCPSense could not open it or it links to somewhere else.")
	note(found.Built, "NOT checked, because it holds built files. To check them, scan that folder itself.")
	total := 0
	count := 0
	editors := []string{} // folders that VS Code starts something in
	defer func() {
		for _, dir := range editors {
			if len(ctx.Packages) < 200 && !slices.Contains(ctx.Packages, dir) {
				ctx.Packages = append(ctx.Packages, dir)
			}
		}
	}()
	return filepath.WalkDir(target, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if utils.SkipDirectory(d.Name()) && path != target {
				if n := d.Name(); n == "dist" || n == "build" || n == "bin" {
					s.disguisedIn(target, path, ctx)
				}
				return filepath.SkipDir
			}
			return nil
		}
		s.disguised(path, d, ctx)
		if d.Name() == "tasks.json" && filepath.Base(filepath.Dir(path)) == ".vscode" {
			editors = append(editors, filepath.Dir(filepath.Dir(path)))
		}
		switch d.Name() {
		case "manifest.json", "mcp.json", "mcp-config.json", "mcpconfig.json", ".mcp.json", "claude_desktop_config.json", "package.json":
		default:
			return nil
		}
		count++
		if count > 10000 {
			return fmt.Errorf("configuration file count limit exceeded")
		}
		if !d.Type().IsRegular() && utils.LinksInside(target, path) {
			return nil // read by its own name
		}
		name := s.short(target, path)
		b, err := utils.ReadInput(path)
		if err != nil {
			return err
		}
		total += len(b)
		if total > utils.MaxScanBytes {
			return fmt.Errorf("configuration byte budget exceeded")
		}
		b = []byte(stripBOM(string(b)))
		var raw map[string]json.RawMessage
		// These names belong to MCP. The others are used for many things.
		ours := d.Name() != "manifest.json" && d.Name() != "package.json"
		if jsonpolicy.Unmarshal(b, &raw) != nil {
			if ours {
				b = jsonpolicy.Plain(b)
			}
			if err := jsonpolicy.Unmarshal(b, &raw); err != nil {
				if !ours && !mentionsMCP.Match(b) {
					ctx.Notes = append(ctx.Notes, name+" was NOT checked, because it is not valid JSON.")
					return nil
				}
				return fmt.Errorf("%s is not valid JSON, so it could not be checked: %v", name, err)
			}
		}
		if d.Name() == "package.json" {
			if raw["scripts"] != nil && len(ctx.Packages) < 200 {
				ctx.Packages = append(ctx.Packages, filepath.Dir(path))
			}
			embedded, ok := raw["mcp"]
			if !ok {
				return nil
			}
			b = embedded
			if jsonpolicy.Unmarshal(b, &raw) != nil {
				return fmt.Errorf("the \"mcp\" part of %s could not be read", name)
			}
		}
		if _, ok := raw["mcpServers"]; ok {
			return mergeConfig(b, path, name, ctx)
		}
		if _, ok := raw["servers"]; ok {
			return mergeConfig(b, path, name, ctx)
		}
		if raw["tools"] == nil && raw["resources"] == nil && raw["prompts"] == nil && (raw["name"] == nil || otherManifest(raw)) {
			if ours && len(raw) > 0 && d.Name() != "claude_desktop_config.json" {
				ctx.Notes = append(ctx.Notes, name+" lists no MCP servers or tools, so there was nothing in it to check.")
			}
			return nil // a manifest.json of a web app, a browser extension or a build tool
		}
		if ctx.Manifest != nil {
			return fmt.Errorf("this folder describes two MCP servers, in %s and %s. Scan each file by itself", s.short(target, ctx.ManifestFile), name)
		}
		var m models.MCPManifest
		if jsonpolicy.Unmarshal(b, &m) != nil {
			return fmt.Errorf("%s could not be read as an MCP manifest", name)
		}
		ctx.Manifest = &m
		ctx.ManifestFile = path
		ctx.InputPaths = append(ctx.InputPaths, path)
		return nil
	})
}

// disguised notes a program that has the name of an image or other data.
func (s *Scanner) disguised(path string, d os.DirEntry, ctx *checks.ScanContext) {
	if !d.Type().IsRegular() || !s.selected("SEC-017") {
		return
	}
	if kind := guard.Disguised(path); kind != "" {
		if ctx.Disguised == nil {
			ctx.Disguised = map[string]string{}
		}
		ctx.Disguised[path] = kind
		ctx.InputPaths = append(ctx.InputPaths, path)
	}
}

// disguisedIn looks for such programs in a folder of built files. The rest of
// the folder is not checked here, and what cannot be opened is passed over.
func (s *Scanner) disguisedIn(target, dir string, ctx *checks.ScanContext) {
	left := 20000
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if left--; left < 0 {
			ctx.Notes = append(ctx.Notes, s.short(target, dir)+" was only partly checked for programs disguised as images, because it holds too many files.")
			return filepath.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if n := d.Name(); n == "node_modules" || n == ".git" || n == "vendor" || n == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		s.disguised(path, d, ctx)
		return nil
	})
}

var mentionsMCP = regexp.MustCompile(`"(?:mcpServers|tools|resources|prompts|inputSchema)"`)

// otherManifest reports a manifest.json that is not about MCP.
func otherManifest(raw map[string]json.RawMessage) bool {
	if raw["manifest_version"] != nil && raw["server"] == nil {
		return true
	}
	for _, key := range []string{"start_url", "icons", "display", "short_name", "theme_color", "background_color"} {
		if raw[key] != nil && raw["server"] == nil {
			return true
		}
	}
	return false
}

func parseConfig(b []byte) (*models.MCPClientConfig, error) {
	var raw map[string]json.RawMessage
	if jsonpolicy.Unmarshal(b, &raw) != nil {
		b = jsonpolicy.Plain(b)
		if err := jsonpolicy.Unmarshal(b, &raw); err != nil {
			return nil, fmt.Errorf("these MCP settings are not valid JSON: %v", err)
		}
	}
	entries, ok := raw["mcpServers"]
	if !ok {
		entries, ok = raw["servers"]
	}
	if !ok {
		return nil, fmt.Errorf("configuration must contain mcpServers or servers")
	}
	var servers map[string]models.MCPServerEntry
	if jsonpolicy.Unmarshal(entries, &servers) != nil || servers == nil {
		return nil, fmt.Errorf("invalid server map")
	}
	return &models.MCPClientConfig{MCPServers: servers}, nil
}
func mergeConfig(b []byte, path, short string, ctx *checks.ScanContext) error {
	c, err := parseConfig(b)
	if err != nil {
		return fmt.Errorf("%s: %w", short, err)
	}
	if ctx.ClientConfig == nil {
		ctx.ClientConfig = &models.MCPClientConfig{MCPServers: map[string]models.MCPServerEntry{}}
	}
	for name, e := range c.MCPServers {
		if same, ok := ctx.ClientConfig.MCPServers[name]; ok {
			if reflect.DeepEqual(same, e) {
				continue // set up the same way for two apps
			}
			name += " (" + short + ")"
		}
		ctx.ClientConfig.MCPServers[name] = e
		if ctx.ComponentFiles == nil {
			ctx.ComponentFiles = map[string]string{}
		}
		ctx.ComponentFiles[name] = path
	}
	ctx.InputPaths = append(ctx.InputPaths, path)
	return nil
}
func (s *Scanner) scanConfig(target string, ctx *checks.ScanContext) error {
	b, err := utils.ReadInput(target)
	if err != nil {
		return err
	}
	c, err := parseConfig([]byte(stripBOM(string(b))))
	if err != nil {
		return err
	}
	ctx.ClientConfig = c
	ctx.ComponentFiles = map[string]string{}
	for name := range c.MCPServers {
		ctx.ComponentFiles[name] = target
	}
	return nil
}
