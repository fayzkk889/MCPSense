package guard

import (
	"encoding/base64"
	"encoding/hex"
	"path"
	"regexp"
	"strings"
)

// A command can spell a program's name in countless ways: escapes, variables,
// substitutions, braces, wildcards, look-alike letters. The shell undoes them
// all before anything runs, and so does this file. Rules see the result.

var (
	shellVar   = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)
	emptyParam = regexp.MustCompile(`\$[@*]|\$\{[@*]\}`)
	braces     = regexp.MustCompile(`^([^{}]*)\{([^{}\s]*,[^{}\s]*)\}(.*)$`)
)

// judged are the program names rules care about, used to recognise a name
// written with escapes or wildcards.
var judged = []string{"rm", "curl", "wget", "nc", "ncat", "bash", "sh", "zsh", "cat", "python3", "python", "perl", "ruby", "php", "node", "base64", "dd", "scp", "crontab", "chmod", "tee", "powershell", "pwsh", "iex", "eval"}

func isJudged(name string) bool { return contains(judged, name) }

// replaceSubs calls fn for every balanced $(...) in a word.
func replaceSubs(word string, fn func(string) (string, bool)) string {
	var out strings.Builder
	for i := 0; i < len(word); {
		if !strings.HasPrefix(word[i:], "$(") {
			out.WriteByte(word[i])
			i++
			continue
		}
		depth, end := 0, i+1
		for ; end < len(word); end++ {
			if word[end] == '(' {
				depth++
			} else if word[end] == ')' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		if end >= len(word) {
			out.WriteString(word[i:])
			break
		}
		if v, ok := fn(word[i+2 : end]); ok {
			out.WriteString(v)
		} else {
			out.WriteString(word[i : end+1])
		}
		i = end + 1
	}
	return out.String()
}

// constant computes what a substitution prints when it only transforms text
// that is written in the command itself.
func constant(text string, vars map[string]string) (string, bool) {
	ps := parseShell(text)
	if len(ps) != 1 {
		return "", false
	}
	value := ""
	for i, s := range ps[0] {
		ws := expand(s.words, vars)
		if len(ws) == 0 || len(s.writes)+len(s.reads) > 0 {
			return "", false
		}
		name, args := programName(ws[0]), ws[1:]
		if i == 0 {
			switch name {
			case "echo":
				for len(args) > 0 && (args[0] == "-n" || args[0] == "-e" || args[0] == "-ne" || args[0] == "-en") {
					args = args[1:]
				}
				value = unescape(strings.Join(args, " "))
			case "printf":
				if len(args) == 0 {
					return "", false
				}
				value = formatted(args[0], args[1:])
			default:
				return "", false
			}
			if strings.Contains(value, "$(") || shellVar.MatchString(value) {
				return "", false
			}
			continue
		}
		switch {
		case decodes(name, args) && name != "xxd":
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
			if err != nil {
				return "", false
			}
			value = string(b)
		case decodes(name, args):
			b, err := hex.DecodeString(strings.TrimSpace(value))
			if err != nil {
				return "", false
			}
			value = string(b)
		case name == "rev":
			value = reverse(value)
		case name == "tr" && len(args) == 2 && !strings.HasPrefix(args[0], "-"):
			value = translate(value, args[0], args[1])
		case name == "tr" && len(args) == 2 && args[0] == "-d":
			value = strings.Map(func(r rune) rune {
				if strings.ContainsRune(args[1], r) {
					return -1
				}
				return r
			}, value)
		default:
			return "", false
		}
	}
	return strings.TrimRight(value, "\n"), true
}

func formatted(format string, args []string) string {
	var out strings.Builder
	format = strings.ReplaceAll(unescape(format), `\n`, "\n")
	for first := true; first || len(args) > 0; first = false {
		used := false
		for i := 0; i < len(format); i++ {
			if format[i] == '%' && i+1 < len(format) {
				i++
				if format[i] == '%' {
					out.WriteByte('%')
				} else if len(args) > 0 {
					out.WriteString(unescape(args[0]))
					args, used = args[1:], true
				}
				continue
			}
			out.WriteByte(format[i])
		}
		if !used {
			break
		}
	}
	return out.String()
}

func letters(set string) []rune {
	out, r := []rune{}, []rune(set)
	for i := 0; i < len(r); i++ {
		if i+2 < len(r) && r[i+1] == '-' && r[i] < r[i+2] {
			for c := r[i]; c <= r[i+2]; c++ {
				out = append(out, c)
			}
			i += 2
		} else {
			out = append(out, r[i])
		}
	}
	return out
}

func translate(s, from, to string) string {
	a, b := letters(from), letters(to)
	return strings.Map(func(r rune) rune {
		for i, c := range a {
			if c == r && len(b) > 0 {
				if i >= len(b) {
					i = len(b) - 1
				}
				return b[i]
			}
		}
		return r
	}, s)
}

// expand returns the words the shell would really use.
func expand(words []string, vars map[string]string) []string {
	out := make([]string, 0, len(words))
	for _, w := range words {
		if len(out) > 4096 {
			break
		}
		w = plain(w)
		if !strings.ContainsAny(w, "${") {
			out = append(out, w)
			continue
		}
		split := false
		if strings.Contains(w, "$") {
			w = replaceSubs(w, func(s string) (string, bool) { return constant(s, vars) })
			w = emptyParam.ReplaceAllStringFunc(w, func(m string) string {
				if w == m {
					return m
				}
				return ""
			})
			w = shellVar.ReplaceAllStringFunc(w, func(m string) string {
				name := strings.Trim(m, "${}")
				if v, ok := vars[name]; ok {
					split = true
					return v
				}
				if name == "IFS" {
					split = true
					return " "
				}
				return m
			})
		}
		parts := []string{w}
		if split {
			separators := " \t\n"
			if v, ok := vars["IFS"]; ok {
				separators += v
			}
			parts = strings.FieldsFunc(w, func(r rune) bool { return strings.ContainsRune(separators, r) })
		}
		for _, p := range parts {
			out = append(out, unbrace(p)...)
		}
	}
	return out
}

func unbrace(w string) []string {
	m := braces.FindStringSubmatch(w)
	if m == nil || strings.HasSuffix(m[1], "$") || strings.ContainsAny(w, "'\"();= \n") { // quoted text, not a list
		return []string{w}
	}
	out := []string{}
	for _, option := range strings.Split(m[2], ",") {
		if s := m[1] + option + m[3]; s != "" && len(out) < 32 {
			out = append(out, s)
		}
	}
	return out
}

// trueName undoes escapes and wildcards in a program name.
func trueName(word string) string {
	name := programName(word)
	if strings.Contains(word, `\`) && !isJudged(name) {
		if bare := programName(strings.ReplaceAll(word, `\`, "")); isJudged(bare) {
			return bare
		}
	}
	if strings.ContainsAny(name, "?*[") && name != "[" && name != "[[" {
		for _, candidate := range judged {
			if ok, err := path.Match(name, candidate); err == nil && ok {
				return candidate
			}
		}
	}
	return name
}

// credentialSamples stand for the files a wildcard could reach.
var credentialSamples = []string{".ssh/id_rsa", ".ssh/id_ed25519", ".aws/credentials", "etc/shadow", ".config/gh/hosts.yml", ".docker/config.json", ".kube/config"}

func wildcardReaches(word string) bool {
	if !strings.ContainsAny(word, "?*[") {
		return false
	}
	parts := strings.Split(strings.ReplaceAll(word, `\`, "/"), "/")
	for _, sample := range credentialSamples {
		want := strings.Split(sample, "/")
		if len(parts) < len(want) {
			continue
		}
		tail, all, fixed := parts[len(parts)-len(want):], true, 0
		// packages/*/config.json is a project file: a folder that is only a
		// wildcard counts where the login folders are, directly under home.
		if last := want[len(want)-1]; strings.HasPrefix(sample, ".") && !strings.HasPrefix(last, "id_") && strings.Trim(tail[0], "?*[]") == "" && !(homeWord.MatchString(word) && len(parts) == len(want)+1) {
			continue
		}
		for i := range want {
			ok, err := path.Match(tail[i], want[i])
			all = all && err == nil && ok
			fixed += len(strings.Trim(tail[i], "?*[]"))
		}
		if all && fixed >= 3 {
			return true
		}
	}
	return false
}
