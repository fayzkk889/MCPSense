// Package guard is the MCPSense runtime shield. It sits between an MCP client
// and one stdio server and enforces invariants that hold whatever text the
// model has seen: approved identity, no secret egress, no exit after untrusted
// input, enforced read-only claims, least authority at launch and human-only
// approval. Detectors add evidence; they are never the only line of defence.
package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// Mode selects how decisions are applied.
type Mode string

const (
	// Auto blocks harmful actions and removes injected text without ever asking.
	Auto Mode = "auto"
	// Observe logs every decision but blocks nothing.
	Observe Mode = "observe"
	// Balanced blocks identity changes, secret egress and exits after untrusted input.
	Balanced Mode = "balanced"
	// Strict also gates unknown effects, writes after untrusted input and first-seen servers.
	Strict Mode = "strict"
)

// Policy is the user's guard configuration. Later files extend earlier ones.
type Policy struct {
	Mode Mode `json:"mode,omitempty"`
	// AllowHosts are destinations that never need approval (suffix match, e.g. "github.com").
	AllowHosts []string `json:"allow_hosts,omitempty"`
	// Env lists extra environment variable names passed to every guarded server.
	Env []string `json:"env,omitempty"`
	// TrustedTools are "server/tool" (or "server/*") whose results do not taint a session.
	TrustedTools []string `json:"trusted_tools,omitempty"`
	// DenyTools are "server/tool" (or "server/*") that are never callable.
	DenyTools []string `json:"deny_tools,omitempty"`
	// AllowSampling lets servers ask the client's model to generate text.
	AllowSampling bool `json:"allow_sampling,omitempty"`
}

// DefaultPolicy is used when no policy file exists.
func DefaultPolicy() Policy { return Policy{Mode: Auto} }

// notThere reports that a file cannot exist: it is not there, or part of its
// path is a file instead of a folder. Windows says the same for both; Mac and
// Linux do not.
func notThere(err error) bool {
	return os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR)
}

// LoadPolicy reads each existing file in order. Missing files are skipped;
// unreadable or invalid files are errors so a broken policy never silently
// weakens protection.
func LoadPolicy(paths ...string) (Policy, error) {
	p := DefaultPolicy()
	for _, path := range paths {
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if notThere(err) {
			continue
		}
		if err != nil {
			return p, fmt.Errorf("guard policy %s: %w", path, err)
		}
		var next Policy
		if err := json.Unmarshal(data, &next); err != nil {
			return p, fmt.Errorf("guard policy %s is not valid JSON: %w", path, err)
		}
		if next.Mode != "" {
			if !validMode(next.Mode) {
				return p, fmt.Errorf("guard policy %s: mode must be auto, observe, balanced or strict", path)
			}
			p.Mode = next.Mode
		}
		p.AllowHosts = append(p.AllowHosts, next.AllowHosts...)
		p.Env = append(p.Env, next.Env...)
		p.TrustedTools = append(p.TrustedTools, next.TrustedTools...)
		p.DenyTools = append(p.DenyTools, next.DenyTools...)
		p.AllowSampling = p.AllowSampling || next.AllowSampling
	}
	return p, nil
}

func validMode(m Mode) bool { return m == Auto || m == Observe || m == Balanced || m == Strict }

// ParseMode validates a mode given on the command line.
func ParseMode(s string) (Mode, error) {
	m := Mode(strings.ToLower(strings.TrimSpace(s)))
	if !validMode(m) {
		return "", fmt.Errorf("mode must be auto, observe, balanced or strict")
	}
	return m, nil
}

func matchesTool(patterns []string, server, tool string) bool {
	for _, p := range patterns {
		s, t, ok := strings.Cut(p, "/")
		if !ok {
			continue
		}
		if (s == "*" || strings.EqualFold(s, server)) && (t == "*" || t == tool) {
			return true
		}
	}
	return false
}

func hostAllowed(patterns []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(p), "*."))
		if p != "" && (host == p || strings.HasSuffix(host, "."+p)) {
			return true
		}
	}
	return false
}
