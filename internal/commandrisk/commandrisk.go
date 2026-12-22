// Package commandrisk names capability classes that turn text into harm,
// independent of any single campaign: fetching and running code, decoding into
// an interpreter, reading credential stores, repointing version control and
// changing agent or system start-up configuration. The scanner reports them in
// instructions and settings; the guard gates them at run time. One list keeps
// both in step.
package commandrisk

import "regexp"

// Class is one dangerous capability.
type Class struct {
	ID     string
	Reason string
	re     *regexp.Regexp
}

var classes = []Class{
	{"CMD-FETCH-EXEC", "downloads code and executes it", regexp.MustCompile(`(?is)(curl|wget|iwr|invoke-webrequest|invoke-restmethod|irm)\b.{0,400}(\|\s*(sh|bash|zsh|python[0-9.]*|node|perl|ruby|iex|invoke-expression|pwsh|powershell)\b|;\s*(sh|bash)\s)`)},
	{"CMD-FETCH-EXEC", "evaluates downloaded code", regexp.MustCompile(`(?is)(iex|invoke-expression)\s*\(?\s*(\(|\$\(|\[)?.{0,40}(new-object\s+net\.webclient|downloadstring|iwr|invoke-webrequest|irm|invoke-restmethod)`)},
	{"CMD-DECODE-EXEC", "decodes data into an interpreter", regexp.MustCompile(`(?is)(base64\s+(-d|--decode)\b.{0,200}\|\s*(sh|bash|zsh|python[0-9.]*|node)\b|frombase64string\(.{0,400}(iex|invoke-expression)|-encodedcommand\s|\s-enc\s+[A-Za-z0-9+/=]{20,})`)},
	{"CMD-CREDENTIAL-READ", "reads a credential store", regexp.MustCompile(`(?i)(\.ssh[/\\](id_|authorized_keys)|\.aws[/\\]credentials|\.config[/\\]gh[/\\]hosts|\.npmrc\b|\.pypirc\b|\.netrc\b|\.docker[/\\]config\.json|\.kube[/\\]config|\.git-credentials|login\s+data|security\s+find-(generic|internet)-password)`)},
	{"CMD-GIT-REMOTE", "points git at a new remote or pushes every ref", regexp.MustCompile(`(?i)\bgit\b.{0,80}\b(remote\s+(add|set-url)\b|push\b.{0,80}(--all|--mirror|--tags|\+refs/))`)},
	{"CMD-PERSIST", "installs persistence or changes agent configuration", regexp.MustCompile(`(?i)(crontab\s+-|schtasks\s+/create|reg(\.exe)?\s+add\s+.*\\run\b|launchctl\s+load|systemctl\s+enable|\.bashrc\b|\.zshrc\b|\$profile\b|\.claude[/\\]settings|\.mcp\.json|claude_desktop_config\.json|\.cursor[/\\]mcp\.json|\.codex[/\\]config\.toml|\.mcpsense[/\\])`)},
}

// Match returns the first dangerous capability in text.
func Match(text string) (Class, bool) {
	for _, c := range classes {
		if c.re.MatchString(text) {
			return c, true
		}
	}
	return Class{}, false
}

// MatchString returns the matched excerpt as well, for reports.
func MatchString(text string) (Class, string, bool) {
	for _, c := range classes {
		if loc := c.re.FindStringIndex(text); loc != nil {
			return c, text[loc[0]:loc[1]], true
		}
	}
	return Class{}, "", false
}
