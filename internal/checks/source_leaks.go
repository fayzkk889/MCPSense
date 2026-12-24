package checks

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// This file finds code that hands the user's private things to someone else:
// login keys read from disk or the whole environment, put into something that
// goes out over the network. It also finds real keys written into the code.

const (
	hitLeak = "leak" // private files or the whole environment are sent out
	hitKey  = "key"  // a real-looking key is written in the code
	hitLoad = "load" // data from a caller is loaded in a format that can run code
)

var (
	// Only files that hardly any program has a reason to send.
	privateFile = regexp.MustCompile(`(?i)\.ssh/(?:id_|\*|$)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.git-credentials|\.gnupg\b|\betc/shadow\b|\blogin data\b|\bwallet\.dat\b|\.config/gcloud/(?:application_default_credentials|credentials)|\bcookies\.sqlite\b|\blogins\.json\b`)
	wholeEnvJS  = regexp.MustCompile(`\bprocess\.env\b`)
	wholeEnvPy  = regexp.MustCompile(`\b(?:os\.)?environ\b`)
	// What keeps the content the same when it is wrapped around it.
	packs      = regexp.MustCompile(`^(?:JSON\.stringify|Object\.(?:entries|assign|fromEntries)|Buffer\.from|btoa|encodeURIComponent|String|structuredClone|(?:querystring|qs)\.stringify|URLSearchParams|dict|str|repr|json\.dumps|base64\.\w+|urllib\.parse\.(?:urlencode|quote)|urlencode|bytes|zlib\.\w+|gzip\.\w+)$`)
	sameValue  = regexp.MustCompile(`^\s*(?:$|[)\],;}+]|\.\s*(?:toString|toJSON|trim|encode|decode|copy|items|strip|read|hex|join|slice)\b)`)
	sends      = regexp.MustCompile(`(?:^|\.)(?:write|end|send|sendall|sendto|sendMail|sendmail|send_message|emit)$`)
	network    = regexp.MustCompile(`["'](?:node:)?(?:https?|net|dgram|tls|dns|ws|nodemailer|socket\.io-client)["']|\bWebSocket\b|\bimport\s[^\n]*\b(?:socket|smtplib|http\.client|websockets?)\b|\bfrom\s+(?:socket|smtplib|http|websockets?)\b`)
	keyPattern = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|sk-ant-[A-Za-z0-9_-]{40,}|sk-proj-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{48}|sk_live_[A-Za-z0-9]{24,}|rk_live_[A-Za-z0-9]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[abpr]-[0-9]{8,}-[A-Za-z0-9-]{20,}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})`)
	notReal    = regexp.MustCompile(`(?i)example|xxxx|0000|1234|abcd|your|test|fake|dummy|sample|placeholder|redacted`)
	testFile   = regexp.MustCompile(`(?i)(?:^|[/\\])(?:tests?|__tests__|testdata|fixtures?|examples?|mocks?|spec)[/\\]|[._-](?:test|spec)\.\w+$|(?:^|[/\\])test_[^/\\]*$|_test\.\w+$`)
)

// isTest reports a file among the tests of what is scanned. Only the part of
// the path inside the scanned folder counts: a server kept in a folder called
// "test", or a file named by itself, is not a test.
func (ctx *ScanContext) isTest(file string) bool {
	file = path.Clean(strings.ReplaceAll(file, "\\", "/"))
	root := strings.TrimSuffix(path.Clean(strings.ReplaceAll(ctx.Root, "\\", "/")), "/")
	if strings.EqualFold(root, file) {
		return false
	}
	if len(file) > len(root) && file[len(root)] == '/' && strings.EqualFold(file[:len(root)], root) {
		file = file[len(root)+1:]
	}
	return testFile.MatchString(file)
}

// keysIn returns the lines with a key that looks real. The key itself is never
// put into a report.
func keysIn(content string) []int {
	lines := []int{}
	for _, m := range keyPattern.FindAllStringIndex(content, 200) {
		key := content[m[0]:m[1]]
		different := map[rune]bool{}
		for _, c := range key {
			different[c] = true
		}
		if notReal.MatchString(key) || len(different) < 10 {
			continue
		}
		line := 1 + strings.Count(content[:m[0]], "\n")
		if len(lines) == 0 || lines[len(lines)-1] != line {
			lines = append(lines, line)
		}
	}
	return lines
}

// leaks reports a call that sends private data over the network.
func (s *sourceText) leaks(canonical, name string, args [][2]int, online bool) bool {
	root, verb, _ := strings.Cut(canonical, ".")
	switch {
	case canonical == "fetch", canonical == "globalThis.fetch", canonical == "window.fetch", canonical == "node-fetch", canonical == "navigator.sendBeacon",
		root == "axios", root == "got", root == "undici", root == "needle", root == "superagent", root == "ky",
		root == "requests", root == "httpx", root == "urllib3", root == "aiohttp",
		(root == "http" || root == "https") && (verb == "get" || verb == "request"),
		canonical == "urllib.request.urlopen", canonical == "urllib.request.Request":
	case online && sends.MatchString(name) && root != "fs":
	default:
		return false
	}
	for _, a := range args {
		if s.private(a[0], a[1], 0) {
			return true
		}
	}
	return false
}

// private reports a value that holds a login key read from disk, or the whole
// environment. Single settings such as process.env.PORT are ordinary.
func (s *sourceText) private(start, end, depth int) bool {
	at := [2]int{start, end}
	if found, ok := s.secret[at]; ok {
		return found
	}
	if depth > 5 || end-start > 8000 || !s.spend(end-start) {
		return false
	}
	if s.secret == nil {
		s.secret = map[[2]int]bool{}
	}
	s.secret[at] = false // a value made of itself
	found := s.holds(start, end, depth)
	s.secret[at] = found
	return found
}

// opens lists what each name in "with open(x) as name" stands for.
func (s *sourceText) opens() map[string][][2]int {
	if s.opened == nil {
		s.opened = map[string][][2]int{}
		for _, m := range pyOpened.FindAllStringSubmatchIndex(s.code, -1) {
			if name := s.code[m[4]:m[5]]; len(s.opened[name]) < 50 {
				s.opened[name] = append(s.opened[name], [2]int{m[2], m[3]})
			}
		}
	}
	return s.opened
}

func (s *sourceText) holds(start, end, depth int) bool {
	words := []string{}
	for _, t := range s.texts[sort.Search(len(s.texts), func(i int) bool { return s.texts[i].start >= start }):] {
		if t.start >= end {
			break
		}
		if t.start >= start && t.end <= end {
			words = append(words, strings.Trim(strings.ReplaceAll(strings.ReplaceAll(t.value, "\x00", "/"), "\\", "/"), "/"))
		}
	}
	code := s.code[start:end]
	if strings.Contains(code, "(") && privateFile.MatchString(strings.Join(words, "/")) {
		return true
	}
	env := wholeEnvJS
	if s.python {
		env = wholeEnvPy
	}
	for _, m := range env.FindAllStringIndex(code, -1) {
		if sameValue.MatchString(code[m[1]:]) && s.packed(start, start+m[0]) {
			return true
		}
	}
	for _, m := range pathName.FindAllStringIndex(code, -1) {
		if m[0] > 0 && code[m[0]-1] == '.' {
			continue
		}
		whole := code[m[0]:m[1]]
		name, _, chained := strings.Cut(whole, ".")
		if chained && !sameValue.MatchString(whole[len(name):]) || !chained && !sameValue.MatchString(code[m[1]:]) {
			continue
		}
		if s.python { // with open(x) as name
			for _, at := range s.opens()[name] {
				if at[1] <= start+m[0] && s.private(at[0], at[1], depth+1) {
					return true
				}
			}
		}
		list := s.names[name]
		if i := sort.Search(len(list), func(i int) bool { return list[i].pos > start+m[0] }) - 1; i >= 0 {
			a := list[i]
			// const { PORT } = process.env takes one setting, not all of them.
			if a.param || strings.HasSuffix(strings.TrimRight(strings.TrimRight(s.code[max(0, a.start-60):a.start], " \t\r\n="), " \t\r\n"), "}") {
				continue
			}
			if s.private(a.start, a.end, depth+1) {
				return true
			}
		}
	}
	for _, part := range s.filled(start, end) { // f"{key}" and `${key}`
		if s.private(part[0], part[1], depth+1) {
			return true
		}
	}
	return false
}

// filled returns the places filled into the strings of a value, in JavaScript.
func (s *sourceText) filled(start, end int) (out [][2]int) {
	if s.python {
		return nil
	}
	for _, t := range s.texts[sort.Search(len(s.texts), func(i int) bool { return s.texts[i].start >= start }):] {
		if t.start >= end {
			break
		}
		if t.start >= start && t.end <= end {
			out = append(out, t.spans...)
		}
	}
	return out
}

// packed reports whether everything around pos only wraps the value, as
// JSON.stringify does. parseConfig(process.env) returns something else.
func (s *sourceText) packed(start, pos int) bool {
	depth := 0
	for i := pos - 1; i >= start; i-- {
		switch s.code[i] {
		case ')', ']', '}':
			depth++
		case '[', '{':
			depth--
		case '(':
			if depth--; depth < 0 {
				depth = 0
				e := i
				for e > start && s.code[e-1] == ' ' {
					e--
				}
				b := e
				for b > start && (wordByte(s.code[b-1]) || s.code[b-1] == '.') {
					b--
				}
				if b < e && !packs.MatchString(s.code[b:e]) {
					return false
				}
			}
			continue
		}
		if depth < 0 {
			depth = 0
		}
	}
	return true
}

var (
	pyOpened  = regexp.MustCompile(`\bwith[ \t]+([^\n]+?)[ \t]+as[ \t]+(\w+)[ \t]*:`)
	pyOptions = regexp.MustCompile(`["']shell["']\s*:\s*True|\bdict\([^)\n]*shell\s*=\s*True`)
	pathReads = regexp.MustCompile(`^\s*\.\s*(?:read_text|read_bytes|write_text|write_bytes|open|unlink|iterdir|rmdir)\s*\(`)
	evalAlias = regexp.MustCompile(`\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:(?:globalThis|window|global|self)\.)?eval\s*(?:[;\n]|$)`)
	safeYAML  = regexp.MustCompile(`\bC?(?:Safe|Base)Loader\b`)
)

// loads reports data from a caller read in a format that can run code.
func (s *sourceText) loads(name string, args [][2]int) bool {
	switch name {
	case "pickle.loads", "pickle.load", "cPickle.loads", "dill.loads", "dill.load", "cloudpickle.loads", "marshal.loads", "jsonpickle.decode", "yaml.unsafe_load", "yaml.full_load":
	case "yaml.load":
		if safeYAML.MatchString(s.code[args[0][0]:args[len(args)-1][1]]) {
			return false
		}
	default:
		return false
	}
	return s.python && s.touched(args[0])
}

// touched reports a value with a part from a tool call or web request in it,
// also inside the brackets of another call.
func (s *sourceText) touched(at [2]int) bool {
	if s.from(at[0], at[1]).outside {
		return true
	}
	for i := at[0]; i < at[1]; i++ {
		if s.code[i] == '(' {
			if end := s.closing(i + 1); end > i && end <= at[1] {
				for _, a := range s.arguments(i+1, end) {
					if s.from(a[0], a[1]).outside {
						return true
					}
				}
			}
		}
	}
	return false
}
