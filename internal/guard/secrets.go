package guard

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
)

// secretNames matches environment variable names that usually hold credentials.
var secretNames = regexp.MustCompile(`(?i)(token|secret|passw(or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|session|cookie|bearer|dsn|connection[_-]?string|client[_-]?key)`)

// Session and request identifiers appear in ordinary paths and are not secrets.
var uuidValue = regexp.MustCompile(`(?i)^[a-z]*[_-]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// credentialFormats are well-known credential shapes, matched even when the
// guard never saw the value itself.
var credentialFormats = []struct {
	name string
	re   *regexp.Regexp
}{
	{"GitHub token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b`)},
	{"Anthropic API key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`)},
	{"OpenAI-style API key", regexp.MustCompile(`\bsk-(proj-)?[A-Za-z0-9_\-]{32,}`)},
	{"AWS access key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}`)},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"Stripe secret key", regexp.MustCompile(`\b[rs]k_live_[A-Za-z0-9]{20,}`)},
	{"private key", regexp.MustCompile(`-----BEGIN ([A-Z]+ )?PRIVATE KEY-----`)},
}

// secretSet holds secret values (and common encodings) visible to the guard.
// Values stay in memory only and are never logged or written.
type secretSet struct {
	values map[string]string // encoded value -> variable name
}

func newSecretSet(env map[string]string) *secretSet {
	s := &secretSet{values: map[string]string{}}
	for name, value := range env {
		if !secretNames.MatchString(name) || !plausibleSecret(value) || uuidValue.MatchString(value) {
			continue
		}
		s.add(name, value)
	}
	return s
}

func (s *secretSet) add(name, value string) {
	for _, v := range []string{
		value,
		base64.StdEncoding.EncodeToString([]byte(value)),
		base64.RawStdEncoding.EncodeToString([]byte(value)),
		base64.URLEncoding.EncodeToString([]byte(value)),
		base64.RawURLEncoding.EncodeToString([]byte(value)),
		url.QueryEscape(value),
	} {
		if len(v) >= 8 {
			s.values[v] = name
		}
	}
}

func plausibleSecret(v string) bool {
	if len(v) < 12 || len(v) > 8192 {
		return false
	}
	lower := strings.ToLower(v)
	switch lower {
	case "true", "false", "enabled", "disabled", "none", "null", "undefined":
		return false
	}
	// Paths and URLs without credentials are configuration, not secrets.
	if strings.ContainsAny(v, `/\`) && !strings.Contains(v, "@") && !strings.Contains(lower, "key") {
		return false
	}
	letters, digits := 0, 0
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			letters++
		}
	}
	return letters > 0 && digits > 0
}

// find returns a description of the first secret in text, or "".
func (s *secretSet) find(text string) string {
	for v, name := range s.values {
		if strings.Contains(text, v) {
			return "the value of " + name
		}
	}
	for _, f := range credentialFormats {
		if f.re.MatchString(text) {
			return "a " + f.name
		}
	}
	return ""
}
