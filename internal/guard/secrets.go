package guard

import (
	"net/url"
	"regexp"
	"strings"
)

// Law 1: secrets never leave. The vault holds the values themselves, in
// memory only, and finds them in outgoing data however they are written:
// encoded, nested, reversed, split up or in part.

// secretNames matches environment variable names that usually hold credentials.
var secretNames = regexp.MustCompile(`(?i)(token|secret|passw(or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|session|cookie|bearer|dsn|connection[_-]?string|client[_-]?key)`)

// Session and request identifiers appear in ordinary paths and are not secrets.
var uuidValue = regexp.MustCompile(`(?i)^[a-z]*[_-]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// madeUp are keys that say themselves that they open nothing.
var madeUp = regexp.MustCompile(`(?i)((test|example|dummy|fake|sample|placeholder|your)[_-]?){3}`)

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
	{"AWS secret key", regexp.MustCompile(`(?i)aws_?secret_?(?:access_?)?key["'\s:=]{1,6}[A-Za-z0-9/+]{36,}`)},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{"Slack webhook", regexp.MustCompile(`hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}`)},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"Google access token", regexp.MustCompile(`\bya29\.[0-9A-Za-z_\-]{20,}`)},
	{"GitLab token", regexp.MustCompile(`\bgl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_\-]{20,}`)},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"PyPI token", regexp.MustCompile(`\bpypi-[A-Za-z0-9_\-]{40,}`)},
	{"Hugging Face token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`)},
	{"DigitalOcean token", regexp.MustCompile(`\bdo[por]_v1_[0-9a-f]{40,}\b`)},
	{"SendGrid key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}`)},
	{"Stripe secret key", regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{20,}`)},
	{"Telegram bot token", regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_\-]{32,}\b`)},
	{"Azure storage key", regexp.MustCompile(`AccountKey=[A-Za-z0-9+/]{40,}`)},
	{"private key", regexp.MustCompile(`-----BEGIN ([A-Z]+ )*PRIVATE KEY`)},
	{"Google service account", regexp.MustCompile(`"type"\s*:\s*"service_account"`)},
}

// personalFormats matter when they go somewhere nobody chose. They are common
// in test data, so a known or named destination is fine.
var personalFormats = []struct {
	name  string
	re    *regexp.Regexp
	valid func(string) bool
}{
	{"a login token", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`), nil},
	{"a database password", regexp.MustCompile(`\b[a-z][a-z0-9+]{2,20}://[^\s:/@"']+:[^\s:/@"']{4,}@[^\s/"']+`), notLocalLogin},
	{"a card number", regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`), cardNumber},
	{"a bank account number", regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`), bankAccount},
	{"a social security number", regexp.MustCompile(`(?i)\b(?:ssn|social)[^\n]{0,20}\d{3}-\d{2}-\d{4}\b`), nil},
	{"a wallet key", regexp.MustCompile(`\b(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51}|xprv[1-9A-HJ-NP-Za-km-z]{100,})\b`), nil},
	{"a wallet key", regexp.MustCompile(`(?i)\b(?:pk|priv\w*|private_?key|secret|key)=(?:0x)?[0-9a-f]{64}\b`), nil},
	{"a wallet recovery phrase", regexp.MustCompile(`(?:^|[=:"'\n]|\s)(?:[a-z]{3,8}[ +]){11}(?:[a-z]{3,8}[ +]){0,12}[a-z]{3,8}(?:$|["'\n&])`), recoveryPhrase},
	{"a password", regexp.MustCompile(`(?i)["']?\b(?:password|passwd|client_secret|secret_key|api_?key|access_token|auth_token)\b["']?\s*[:=]\s*["']?[^\s"'&,;}]{12,}`), passwordValue},
}

// recoveryPhrase tells a wallet phrase from a sentence, which cannot do
// without words such as "the" and "for".
func recoveryPhrase(s string) bool {
	ws := strings.FieldsFunc(s, func(r rune) bool { return r < 'a' || r > 'z' })
	for _, w := range ws {
		switch w {
		case "the", "and", "for", "with", "from", "are", "was", "not", "but", "has", "how", "into", "your":
			return false
		}
	}
	return len(ws) == 12 || len(ws) == 15 || len(ws) == 18 || len(ws) == 24
}

func notLocalLogin(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return false
	}
	password, _ := u.User.Password()
	return !localHost(strings.ToLower(u.Hostname())) && !placeholder(password)
}

func passwordValue(s string) bool {
	v := strings.Trim(s[strings.LastIndexAny(s, ":= ")+1:], `"'`)
	return !strings.ContainsAny(v, "$<{(*") && !placeholder(v) && plausibleSecret(v)
}

func placeholder(v string) bool {
	switch l := strings.ToLower(v); {
	case strings.ContainsAny(v, "$<{*"), strings.Contains(l, "password"), strings.Contains(l, "changeme"), strings.HasPrefix(l, "your"), strings.Trim(l, "x") == "", strings.Contains(l, "placeholder"):
		return true
	}
	return false
}

func cardNumber(s string) bool {
	digits := []int{}
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 || digits[0] < 3 || digits[0] > 6 {
		return false
	}
	sum := 0
	for i := range digits {
		d := digits[len(digits)-1-i]
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func bankAccount(s string) bool {
	n := 0
	for _, r := range s[4:] + s[:4] {
		if r >= 'A' {
			n = (n*100 + int(r-'A') + 10) % 97
		} else {
			n = (n*10 + int(r-'0')) % 97
		}
	}
	return n == 1
}

// window is how many characters of a random value identify it. Eleven random
// characters do not appear elsewhere by accident.
const window = 11

// secretSet is the vault.
type secretSet struct {
	values  map[string]string // value -> name
	windows map[string]string // piece of a random value -> name
}

func newSecretSet(env map[string]string) *secretSet {
	s := &secretSet{values: map[string]string{}, windows: map[string]string{}}
	for name, value := range env {
		if !secretNames.MatchString(name) || !plausibleSecret(value) || uuidValue.MatchString(value) {
			continue
		}
		s.add(name, value)
	}
	return s
}

func (s *secretSet) add(name, value string) {
	if len(value) < 8 {
		return
	}
	s.values[value] = name
	if u, err := url.Parse(value); err == nil && u.User != nil {
		if password, ok := u.User.Password(); ok && len(password) >= 8 && !placeholder(password) {
			s.values[password] = name
			value = password
		}
	}
	if short := squeeze(value); random(short) && len(short) >= 16 && len(short) <= 4096 && len(s.windows) < 60000 {
		for i := 0; i+window <= len(short); i++ {
			if piece := short[i : i+window]; random(piece) {
				s.windows[piece] = name
			}
		}
	}
}

// random reports a value that mixes kinds of characters the way generated
// keys do and words, dates and paths do not.
func random(v string) bool {
	kind := func(c byte) int {
		switch {
		case c >= '0' && c <= '9':
			return 0
		case c >= 'a' && c <= 'z':
			return 1
		}
		return 2
	}
	changes, distinct := 0, map[byte]bool{}
	for i := 0; i < len(v); i++ {
		distinct[v[i]] = true
		if i > 0 && kind(v[i]) != kind(v[i-1]) {
			changes++
		}
	}
	return changes*4 >= len(v) && len(distinct) >= 6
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
	if strings.ContainsAny(v, `/\`) && !strings.Contains(v, "@") && !strings.Contains(lower, "key") && !random(v) {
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

// known returns the name of a vault value in one piece of text, whole or in part.
func (s *secretSet) known(text string) string {
	for v, name := range s.values {
		if len(v) <= len(text) && strings.Contains(text, v) {
			return name
		}
	}
	if len(s.windows) == 0 {
		return ""
	}
	short := squeeze(text)
	for i := 0; i+window <= len(short); i++ {
		if name, ok := s.windows[short[i:i+window]]; ok {
			return name
		}
	}
	return ""
}

// find returns a description of the first secret in text, or "".
func (s *secretSet) find(text string) string {
	if len(text) < 8 {
		return ""
	}
	// Long text is read in overlapping parts, so its length hides nothing.
	const part, overlap = maxInspect / 2, 16 << 10
	for len(text) > part+overlap {
		if what := s.find(text[:part+overlap]); what != "" {
			return what
		}
		text = text[part:]
	}
	all := views(text)
	for _, v := range all {
		if name := s.known(v); name != "" {
			return "the value of " + name
		}
	}
	if len(s.values) > 0 && len(text) <= 64<<10 {
		if name := s.known(reverse(text)); name != "" {
			return "the value of " + name
		}
	}
	for _, v := range all {
		for _, f := range credentialFormats {
			for _, key := range f.re.FindAllString(v, -1) {
				if !madeUp.MatchString(key) {
					return "a " + f.name
				}
			}
		}
	}
	return ""
}

// personal returns a description of private data in text, or "".
func personal(text string) string {
	for _, v := range views(text) {
		for _, f := range personalFormats {
			for _, m := range f.re.FindAllString(v, 20) {
				if f.valid == nil || f.valid(m) {
					return f.name
				}
			}
		}
	}
	return ""
}
