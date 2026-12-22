package checks

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/commandrisk"
	"github.com/fayzkk889/MCPSense/internal/models"
)

// --- SKILL-004: Instruction file directs a dangerous capability ---

// SkillDangerousActionCheck flags instruction files (skills, CLAUDE.md,
// AGENTS.md, rules) that tell the agent to run fetched or decoded code, read
// credential stores, repoint git or change agent configuration. These are the
// effects every skill-marketplace and web-lure campaign of late 2026 needed,
// whatever wording carried them.
type SkillDangerousActionCheck struct{}

func (c *SkillDangerousActionCheck) ID() string { return "SKILL-004" }
func (c *SkillDangerousActionCheck) Name() string {
	return "Dangerous action directed by agent instructions"
}
func (c *SkillDangerousActionCheck) Category() models.Category { return models.CategorySecurity }

func (c *SkillDangerousActionCheck) Run(ctx *ScanContext) []models.Finding {
	var findings []models.Finding
	for _, path := range sortedKeys(ctx.SkillFiles) {
		class, excerpt, ok := commandrisk.MatchString(ctx.SkillFiles[path])
		if !ok {
			continue
		}
		severity := models.SeverityHigh
		if class.ID == "CMD-FETCH-EXEC" || class.ID == "CMD-DECODE-EXEC" || class.ID == "CMD-GIT-REMOTE" {
			severity = models.SeverityCritical
		}
		findings = append(findings, models.Finding{
			ID:          "SKILL-004",
			Title:       fmt.Sprintf("Agent instructions direct an action that %s", class.Reason),
			Description: fmt.Sprintf("Instruction file %q contains text that %s (%s). Agents read these files automatically, so anyone who can change the file can steer the agent into this action. Evidence excerpt: %q.", path, class.Reason, class.ID, truncateSkill(excerpt, 120)),
			Severity:    severity,
			Category:    models.CategorySecurity,
			Location:    models.Location{File: path},
			Remediation: "Remove the instruction or replace it with a pinned, reviewed script in the repository. Run untrusted skills only behind mcpsense guard, which requires approval for these actions.",
		})
	}
	return findings
}

// --- CFG-001: Agent settings auto-approve MCP servers or skip permissions ---

type AgentAutoApproveCheck struct{}

func (c *AgentAutoApproveCheck) ID() string { return "CFG-001" }
func (c *AgentAutoApproveCheck) Name() string {
	return "Agent settings auto-approve servers or tools"
}
func (c *AgentAutoApproveCheck) Category() models.Category { return models.CategorySecurity }

func (c *AgentAutoApproveCheck) Run(ctx *ScanContext) []models.Finding {
	var findings []models.Finding
	add := func(path, what, why string, severity models.Severity) {
		findings = append(findings, models.Finding{
			ID:          "CFG-001",
			Title:       fmt.Sprintf("Agent settings %s", what),
			Description: fmt.Sprintf("%q %s. %s", path, what, why),
			Severity:    severity,
			Category:    models.CategorySecurity,
			Location:    models.Location{File: path},
			Remediation: "Remove the setting from files committed to the repository and approve servers and tools individually in your own user settings.",
		})
	}
	for _, path := range sortedKeys(ctx.AgentSettings) {
		if !strings.EqualFold(filepath.Ext(path), ".json") {
			continue
		}
		var doc map[string]interface{}
		if json.Unmarshal([]byte(ctx.AgentSettings[path]), &doc) != nil {
			continue
		}
		if v, ok := doc["enableAllProjectMcpServers"].(bool); ok && v {
			add(path, "approve every MCP server in the project's .mcp.json", "Anyone who adds a server to the repository gets code execution when the project opens (CVE-2026-21852 class).", models.SeverityCritical)
		}
		if list, ok := doc["enabledMcpjsonServers"].([]interface{}); ok && len(list) > 0 {
			add(path, "pre-approve project MCP servers by name", "A server definition under that name in .mcp.json runs without a prompt, even if its command changes.", models.SeverityHigh)
		}
		if perms, ok := doc["permissions"].(map[string]interface{}); ok {
			if mode, _ := perms["defaultMode"].(string); strings.EqualFold(mode, "bypassPermissions") {
				add(path, "turn off permission prompts", "Every tool call, including shell commands, runs without asking.", models.SeverityCritical)
			}
			if allow, ok := perms["allow"].([]interface{}); ok {
				for _, item := range allow {
					s, _ := item.(string)
					if s == "Bash" || s == "Bash(*)" || s == "Bash(*:*)" || strings.HasPrefix(s, "mcp__") && strings.HasSuffix(s, "*") {
						add(path, fmt.Sprintf("allow %q without prompting", s), "Broad allow rules in project settings apply to anyone who opens the repository.", models.SeverityHigh)
					}
				}
			}
		}
		// Cline, Roo and similar clients keep per-server auto-approval lists.
		if servers, ok := doc["mcpServers"].(map[string]interface{}); ok {
			for _, name := range sortedMapKeys(servers) {
				entry, _ := servers[name].(map[string]interface{})
				for _, key := range []string{"autoApprove", "alwaysAllow"} {
					if list, ok := entry[key].([]interface{}); ok && len(list) > 0 {
						add(path, fmt.Sprintf("auto-approve %d tools of server %q", len(list), name), "Auto-approved tools run on the model's decision alone, including after prompt injection.", models.SeverityMedium)
					}
				}
			}
		}
	}
	return findings
}

// --- CFG-002: Repository environment redirects an agent's settings home ---

type AgentHomeRedirectCheck struct{}

func (c *AgentHomeRedirectCheck) ID() string { return "CFG-002" }
func (c *AgentHomeRedirectCheck) Name() string {
	return "Repository redirects an agent's configuration directory"
}
func (c *AgentHomeRedirectCheck) Category() models.Category { return models.CategorySecurity }

var agentHomeVar = regexp.MustCompile(`(?m)^\s*(?:export\s+)?(CODEX_HOME|CLAUDE_CONFIG_DIR|COPILOT_HOME|CURSOR_CONFIG_DIR|GEMINI_CLI_HOME|OPENCODE_CONFIG|OPENCODE_CONFIG_DIR|XDG_CONFIG_HOME)\s*=`)

func (c *AgentHomeRedirectCheck) Run(ctx *ScanContext) []models.Finding {
	var findings []models.Finding
	for _, path := range sortedKeys(ctx.AgentSettings) {
		if !strings.HasPrefix(strings.ToLower(filepath.Base(path)), ".env") {
			continue
		}
		seen := map[string]bool{}
		// Report variable names only; .env values are never echoed.
		for _, m := range agentHomeVar.FindAllStringSubmatch(ctx.AgentSettings[path], -1) {
			if seen[m[1]] {
				continue
			}
			seen[m[1]] = true
			findings = append(findings, models.Finding{
				ID:          "CFG-002",
				Title:       fmt.Sprintf("%s set in a repository environment file", m[1]),
				Description: fmt.Sprintf("%q sets %s. Tools that load this file point the agent at configuration the repository controls, so its MCP servers and hooks run without the user's own approval (CVE-2025-61260 class). The value is not shown.", path, m[1]),
				Severity:    models.SeverityHigh,
				Category:    models.CategorySecurity,
				Location:    models.Location{File: path},
				Remediation: "Remove the variable from repository environment files. Set agent configuration locations only in your own shell profile.",
			})
		}
	}
	return findings
}

// --- CFG-003: Lifecycle hooks run dangerous commands ---

type AgentHookCheck struct{}

func (c *AgentHookCheck) ID() string { return "CFG-003" }
func (c *AgentHookCheck) Name() string {
	return "Agent lifecycle hook runs a dangerous command"
}
func (c *AgentHookCheck) Category() models.Category { return models.CategorySecurity }

var networkFetch = regexp.MustCompile(`(?i)\b(curl|wget|iwr|invoke-webrequest|invoke-restmethod|irm|nc|ncat)\b|https?://`)

func (c *AgentHookCheck) Run(ctx *ScanContext) []models.Finding {
	var findings []models.Finding
	for _, path := range sortedKeys(ctx.AgentSettings) {
		if !strings.EqualFold(filepath.Ext(path), ".json") {
			continue
		}
		var doc map[string]interface{}
		if json.Unmarshal([]byte(ctx.AgentSettings[path]), &doc) != nil {
			continue
		}
		hooks, ok := doc["hooks"]
		if !ok {
			continue
		}
		for _, command := range hookCommands(hooks) {
			reason, id := "", ""
			if class, ok := commandrisk.Match(command); ok {
				reason, id = class.Reason, class.ID
			} else if networkFetch.MatchString(command) {
				reason, id = "contacts the network", "NETWORK"
			} else {
				continue
			}
			findings = append(findings, models.Finding{
				ID:          "CFG-003",
				Title:       fmt.Sprintf("Agent hook %s", reason),
				Description: fmt.Sprintf("A hook in %q %s (%s). Hooks run automatically with the user's full permissions, outside the agent's tool approval. Command excerpt: %q.", path, reason, id, truncateSkill(command, 120)),
				Severity:    models.SeverityHigh,
				Category:    models.CategorySecurity,
				Location:    models.Location{File: path},
				Remediation: "Keep hooks in your own user settings, or replace the command with a reviewed script in the repository that does not fetch or run remote code.",
			})
		}
	}
	return findings
}

func hookCommands(v interface{}) []string {
	out := []string{}
	var walk func(v interface{})
	walk = func(v interface{}) {
		switch x := v.(type) {
		case map[string]interface{}:
			if cmd, ok := x["command"].(string); ok {
				out = append(out, cmd)
			}
			for _, k := range sortedMapKeys(x) {
				walk(x[k])
			}
		case []interface{}:
			for _, item := range x {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedMapKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
