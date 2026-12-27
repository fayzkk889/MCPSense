package guard

import (
	"regexp"
	"strings"
)

// A program is judged by what it is able to do, not by the words in it. An
// edit script, a test or a document generator can carry any text at all; as
// long as its code cannot start a program or reach another computer, that text
// stays text. roles takes a script apart into code and text, and says what the
// code is able to do. When it cannot tell, it says so, and the script is then
// judged by all of its words.

// roles is a script taken apart.
type roles struct {
	known   bool     // the script was read without any doubt
	runs    bool     // it can start programs, or uses a package that might
	reaches bool     // it can use the network, or uses a package that might
	live    string   // the code, with every text that can be a name or address
	bones   string   // the code with no texts at all
	texts   []string // the texts that cannot: they hold spaces or lines
}

// closed reports code that can only calculate, print and handle files.
func (r roles) closed() bool { return r.known && !r.runs && !r.reaches }

const (
	jsCode = "js"
	pyCode = "py"
)

// language names the ones that can be taken apart.
func language(name string) string {
	switch name {
	case "node", "nodejs", "bun", "deno", "tsx", "ts-node":
		return jsCode
	}
	if strings.HasPrefix(name, "python") || name == "py" {
		return pyCode
	}
	return ""
}

// taker walks through source text.
type taker struct {
	src   string
	i     int
	out   strings.Builder
	bones strings.Builder
	texts []string
	sure  bool
	last  string // the last word or sign of code, to tell a division from a pattern
}

func rolesOf(lang, src string) roles {
	if lang == "" || len(src) > 1<<20 || strings.ContainsAny(src, "\u2028\u2029\x00") {
		return roles{}
	}
	t := &taker{src: src, sure: true}
	if strings.HasPrefix(src, "#!") {
		t.line()
	}
	if lang == jsCode {
		t.js(false)
	} else {
		t.py()
	}
	if !t.sure {
		return roles{}
	}
	r := roles{known: true, live: t.out.String(), bones: t.bones.String(), texts: t.texts}
	if lang == jsCode {
		r.jsAbilities()
	} else {
		r.pyAbilities()
	}
	return r
}

// line skips to the end of a line.
func (t *taker) line() {
	for t.i < len(t.src) && t.src[t.i] != '\n' && t.src[t.i] != '\r' {
		t.i++
	}
}

var addressText = regexp.MustCompile(`(?i)^\s*[a-z][a-z0-9+.-]*://`)

// text puts a text in the code when it can be a name, a path or an address.
// Anything with spaces or lines in it is neither.
func (t *taker) text(s, quote string) {
	rest := strings.TrimLeft(t.src[t.i:], " \t\r\n")
	cut := strings.HasPrefix(rest, ".split") || strings.HasPrefix(rest, ".match") || strings.HasPrefix(rest, ".slice") || strings.HasPrefix(rest, ".sub") || strings.HasPrefix(rest, ".trim") || strings.HasPrefix(rest, ".strip") || strings.HasPrefix(rest, "[")
	if !strings.ContainsAny(strings.TrimSpace(s), " \t\r\n") && !strings.Contains(s, `\n`) && !strings.Contains(s, `\t`) || addressText.MatchString(s) || cut {
		t.out.WriteString(quote + s + quote)
	} else {
		t.texts = append(t.texts, s)
		t.out.WriteString(quote + quote)
	}
	t.bones.WriteString(quote + quote)
	t.last = "text"
}

var beforePattern = map[string]bool{"return": true, "typeof": true, "case": true, "in": true, "delete": true, "void": true, "throw": true, "new": true, "do": true, "else": true, "": true}

func isWordByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// js reads JavaScript. inside is true within the ${ } of a template.
func (t *taker) js(inside bool) {
	depth := 0
	for t.i < len(t.src) && t.sure {
		c := t.src[t.i]
		switch {
		case c == '"' || c == '\'':
			start := t.i + 1
			for t.i++; t.i < len(t.src) && t.src[t.i] != c; t.i++ {
				if t.src[t.i] == '\\' {
					t.i++
					if t.i+1 < len(t.src) && t.src[t.i] == '\r' && t.src[t.i+1] == '\n' {
						t.i++
					}
				} else if t.src[t.i] == '\n' || t.src[t.i] == '\r' {
					t.sure = false
					return
				}
			}
			if t.i >= len(t.src) {
				t.sure = false
				return
			}
			s := t.src[start:t.i]
			t.i++
			t.text(s, string(c))
		case c == '`':
			t.i++
			t.template()
		case c == '/' && strings.HasPrefix(t.src[t.i:], "//"):
			t.line()
		case c == '/' && strings.HasPrefix(t.src[t.i:], "/*"):
			end := strings.Index(t.src[t.i+2:], "*/")
			if end < 0 {
				t.sure = false
				return
			}
			t.i += end + 4
			t.out.WriteByte(' ')
		case c == '/':
			t.slash()
		case c == '\\' || c >= 0x80 || strings.HasPrefix(t.src[t.i:], "<!--") || strings.HasPrefix(t.src[t.i:], "-->") || strings.HasPrefix(t.src[t.i:], "</"):
			// A name can be written with escapes, and a page inside code has
			// rules of its own.
			t.sure = false
		case isWordByte(c):
			start := t.i
			for t.i < len(t.src) && isWordByte(t.src[t.i]) {
				t.i++
			}
			t.last = t.src[start:t.i]
			t.out.WriteString(t.last)
			t.bones.WriteString(t.last)
		default:
			if inside && c == '}' && depth == 0 {
				return
			}
			if c == '{' {
				depth++
			} else if c == '}' {
				depth--
			}
			if c > ' ' {
				if (c == '+' || c == '-') && t.i > 0 && t.src[t.i-1] == c {
					t.last = "++"
				} else if c == '>' && t.i > 0 && t.src[t.i-1] == '=' {
					t.last = "=" // an arrow, after which an expression begins
				} else {
					t.last = string(c)
				}
			}
			t.out.WriteByte(c)
			t.bones.WriteByte(c)
			t.i++
		}
	}
	if inside {
		t.sure = false
	}
}

func (t *taker) template() {
	var fixed strings.Builder
	gaps := []string{}
	for t.i < len(t.src) {
		switch c := t.src[t.i]; {
		case c == '\\' && t.i+1 < len(t.src):
			fixed.WriteString(t.src[t.i : t.i+2])
			t.i += 2
		case c == '`':
			t.i++
			t.text(fixed.String(), "`")
			for _, g := range gaps {
				t.out.WriteString("+(" + g + ")")
			}
			t.last = "text"
			return
		case c == '$' && t.i+1 < len(t.src) && t.src[t.i+1] == '{':
			t.i += 2
			outer := t.out.String()
			t.out, t.last = strings.Builder{}, ""
			t.js(true)
			if !t.sure {
				return
			}
			t.i++
			gaps = append(gaps, t.out.String())
			t.out = strings.Builder{}
			t.out.WriteString(outer)
			fixed.WriteString("${}")
		default:
			fixed.WriteByte(c)
			t.i++
		}
	}
	t.sure = false
}

// slash tells a pattern from a division. After a bracket either can follow;
// that only matters when the rest of the line has quotes in it.
func (t *taker) slash() {
	rest := t.src[t.i+1:]
	if end := strings.IndexAny(rest, "\r\n"); end >= 0 {
		rest = rest[:end]
	}
	switch {
	case t.last == "of" || t.last == "await" || t.last == "yield" || t.last == "let" || t.last == "async" || t.last == ")" || t.last == "}" || t.last == "++" || t.last == ">" || t.last == "<":
		if strings.ContainsAny(rest, "\"'`/") {
			t.sure = false
			return
		}
	case beforePattern[t.last] || len(t.last) == 1 && strings.Contains("(,=:[!&|?{;~+-*%^", t.last):
		class := false
		for n := 0; n < len(rest); n++ {
			switch c := rest[n]; {
			case c == '\\':
				n++
			case c == '[':
				class = true
			case c == ']':
				class = false
			case c == '/' && !class:
				t.i += n + 2
				for t.i < len(t.src) && isWordByte(t.src[t.i]) {
					t.i++
				}
				t.out.WriteString("/-/")
				t.last = "text"
				return
			}
		}
		t.sure = false
		return
	}
	t.out.WriteByte('/')
	t.last = "/"
	t.i++
}

// py reads Python.
func (t *taker) py() {
	for t.i < len(t.src) && t.sure {
		c := t.src[t.i]
		switch {
		case c == '#':
			start := t.i
			t.line()
			if strings.Contains(t.src[start:t.i], "coding") && strings.Count(t.src[:start], "\n") < 3 && !strings.Contains(strings.ToLower(t.src[start:t.i]), "utf-8") {
				t.sure = false // the file may be written in another alphabet
			}
		case c == '"' || c == '\'':
			t.pyText("")
		case isWordByte(c):
			start := t.i
			for t.i < len(t.src) && isWordByte(t.src[t.i]) {
				t.i++
			}
			w := t.src[start:t.i]
			if t.i < len(t.src) && (t.src[t.i] == '"' || t.src[t.i] == '\'') && len(w) <= 2 {
				t.pyText(strings.ToLower(w))
				continue
			}
			t.out.WriteString(w)
			t.bones.WriteString(w)
		case c >= 0x80:
			t.sure = false // Python reads look-alike letters as the real ones
		case c == '\\' && !strings.HasPrefix(t.src[t.i+1:], "\n") && !strings.HasPrefix(t.src[t.i+1:], "\r\n"):
			t.sure = false
		default:
			t.out.WriteByte(c)
			t.bones.WriteByte(c)
			t.i++
		}
	}
}

func (t *taker) pyText(prefix string) {
	quote := t.src[t.i : t.i+1]
	if strings.HasPrefix(t.src[t.i:], strings.Repeat(quote, 3)) {
		quote = strings.Repeat(quote, 3)
	}
	t.i += len(quote)
	start := t.i
	for t.i < len(t.src) && !strings.HasPrefix(t.src[t.i:], quote) {
		if t.src[t.i] == '\\' {
			t.i++
			if t.i+1 < len(t.src) && t.src[t.i] == '\r' && t.src[t.i+1] == '\n' {
				t.i++
			}
		} else if len(quote) == 1 && (t.src[t.i] == '\n' || t.src[t.i] == '\r') {
			t.sure = false
			return
		}
		t.i++
	}
	if t.i >= len(t.src) {
		t.sure = false
		return
	}
	s := t.src[start:t.i]
	t.i += len(quote)
	if strings.ContainsAny(prefix, "ft") && strings.Contains(s, "{") {
		if strings.Count(s, "{") != strings.Count(s, "}") {
			t.sure = false // the code in it may hold the same quotes
		}
		t.out.WriteString(quote + s + quote) // it has code in it
		t.bones.WriteString(" (" + s + ") ")
		return
	}
	t.text(s, quote)
}

var (
	jsLoads = regexp.MustCompile("\\b(?:require|import)\\s*\\(\\s*[\"'`]([^\"'`]*)[\"'`]\\s*\\)|(?:\\bfrom|\\bimport)\\s*[\"']([^\"']*)[\"']|\\brequire\\.main\\b")
	jsQuiet = regexp.MustCompile(`^(node:)?(fs|fs/promises|path|path/posix|path/win32|os|util|url|assert|assert/strict|buffer|events|readline|readline/promises|string_decoder|crypto|zlib|stream|stream/promises|perf_hooks|timers|timers/promises|querystring|console|tty)$`)
	jsNet   = regexp.MustCompile(`^(node:)?(https?|http2|net|tls|dgram|dns|dns/promises)$`)
	jsRuns  = regexp.MustCompile(`^(node:)?child_process$`)
	// jsHidden are the ways to reach what a script does not show it uses.
	jsHidden = regexp.MustCompile("\\b(eval|Function|globalThis|constructor|Reflect|Proxy|WebAssembly|getBuiltinModule|binding|_linkedBinding|dlopen|execve|mainModule|Worker|Bun|Deno|__proto__|setPrototypeOf|getPrototypeOf|_load|extensions)\\b|\\b(global|window|self|process|module|this)\\s*(\\?\\.)?\\[|\\bwith\\s*\\(|[\\w$)\\]\"'`]\\[[^\\]\\n]*[\"'`]\\s*(\\+|\\.)|[\\w$)\\]\"'`]\\[[^\\]\\n]*\\+\\s*[\"'`]")
	jsNamed  = regexp.MustCompile("[\"'`](constructor|__proto__|getBuiltinModule|binding|mainModule|eval|Function|execve|dlopen)[\"'`]")
	// jsPicked is a call of something looked up by name. It is nearly always a
	// table of the script's own, so it only leaves room for doubt.
	jsOdd    = regexp.MustCompile(`\bimport\s+[\w$]+\s*(from\b|,|.|$)`)
	jsPicked = regexp.MustCompile(`\]\s*(\?\.\s*)?\(`)
	jsReach  = regexp.MustCompile(`\b(fetch|WebSocket|XMLHttpRequest|EventSource|navigator|axios|got|superagent|undici|https?|http2|net|tls|dgram|dns)\b`)
	// On the command line Node.js has its modules at hand without loading them.
	jsStarts = regexp.MustCompile(`\b(child_process|cluster|vm|worker_threads|inspector|repl|wasi|v8|sqlite|test|sea|module)\s*\.`)

	pyImport = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*(?:import[ \t]+([^\n;]+)|from[ \t]+(\S+)[ \t]+import\b([^\n;]*))`)
	pyQuiet  = regexp.MustCompile(`^(re|sys|os|os\.path|json|pathlib|io|textwrap|string|math|datetime|time|collections|collections\.abc|itertools|functools|typing|csv|hashlib|difflib|glob|shutil|tempfile|argparse|random|statistics|decimal|fractions|dataclasses|enum|copy|fnmatch|struct|base64|codecs|unicodedata|html|zipfile|tarfile|configparser|tomllib|uuid|operator|traceback|warnings|pprint|locale|platform|calendar|heapq|bisect|secrets|gzip|zlib|lzma|bz2|__future__)$`)
	pyNet    = regexp.MustCompile(`^(socket|ssl|urllib|urllib\.\w+|http\.\w+|requests|httpx|aiohttp|smtplib|ftplib|poplib|imaplib|telnetlib|websockets?)$`)
	pyHidden = regexp.MustCompile(`(?:^|[^.\w])(eval|exec|compile|__import__|getattr|globals|locals|vars|breakpoint)\b|\b__(?:builtins|class|bases|subclasses|globals|dict|getattribute|loader|spec|reduce|mro|code|closure|import|self)__\b|\bsys\s*\.\s*(modules|meta_path|path_hooks|_\w+|settrace|setprofile)\b|\bimport\s*\*`)
	pyOS     = regexp.MustCompile(`\bos\b(\s*\.\s*(path|environ|getcwd|chdir|listdir|walk|makedirs|mkdir|remove|unlink|rename|replace|stat|lstat|sep|linesep|scandir|utime|chmod|access|getenv|getpid|rmdir|removedirs|fsync|cpu_count|name|devnull|pathsep|open|read|write|close|fdopen|get_terminal_size|curdir|pardir|extsep|altsep|fspath|F_OK|R_OK|W_OK|X_OK)\b)?`)
)

func (r *roles) jsAbilities() {
	code := r.live
	rest := jsLoads.ReplaceAllString(code, " ")
	r.known = !jsHidden.MatchString(r.bones) && !jsNamed.MatchString(code) && !regexp.MustCompile(`\brequire\b|\bimport\s*\(`).MatchString(rest)
	r.reaches, r.runs = jsReach.MatchString(r.bones), jsStarts.MatchString(r.bones) || jsPicked.MatchString(r.bones)
	for _, m := range jsOdd.FindAllStringSubmatch(r.bones, -1) {
		r.known = r.known && (m[1] == "from" || m[1] == ",") // else it is not JavaScript
	}
	if strings.Contains(r.bones, "createRequire") {
		r.runs, r.reaches = true, true
	}
	for _, m := range jsLoads.FindAllStringSubmatch(code, -1) {
		switch name := m[1] + m[2]; {
		case name == "" || jsQuiet.MatchString(name):
		case jsNet.MatchString(name):
			r.reaches = true
		case jsRuns.MatchString(name):
			r.runs = true
		default:
			r.runs, r.reaches = true, true
		}
	}
}

func (r *roles) pyAbilities() {
	code := r.live
	r.known = !pyHidden.MatchString(r.bones)
	see := func(name string) {
		switch name = strings.TrimSpace(name); {
		case name == "" || pyQuiet.MatchString(name):
		case pyNet.MatchString(name):
			r.reaches = true
		default:
			r.runs, r.reaches = true, true
		}
	}
	imports := pyImport.FindAllStringSubmatch(code, -1)
	for _, m := range imports {
		for _, name := range strings.Split(m[1], ",") {
			fields := strings.Fields(name)
			if len(fields) == 0 {
				continue
			}
			see(fields[0])
			if fields[0] == "os" && len(fields) > 1 {
				r.runs = true // under another name its use cannot be followed
			}
		}
		see(m[2])
		if m[2] == "os" {
			r.runs = true
		}
	}
	if len(regexp.MustCompile(`\bimport\b`).FindAllString(code, -1)) != len(imports) {
		r.known = false
	}
	for _, m := range pyOS.FindAllStringSubmatch(pyImport.ReplaceAllString(r.bones, "\n"), -1) {
		r.runs = r.runs || m[2] == ""
	}
}

// handed finds texts given straight to a call that runs them. Those are
// commands, whatever else the script carries as text.
var handed = regexp.MustCompile("(?i)\\b(?:exec\\w*|spawn\\w*|system|popen|check_output|check_call|getoutput|getstatusoutput|subprocess\\s*\\.\\s*(?:run|call))\\s*\\(\\s*(?:\\[\\s*)?[rbu]{0,2}(?:\"((?:[^\"\\\\]|\\\\.)*)\"|'((?:[^'\\\\]|\\\\.)*)'|`((?:[^`\\\\]|\\\\.)*)`)")

// judgeProgram judges a script by its abilities first. There are three
// answers: its code does harm, it cannot do harm, or it could and only the
// texts in it say so. Then the user is asked.
func judgeProgram(r roles, script string, sc scope, own bool) *finding {
	if !r.known {
		return judgeCode(script, sc, own)
	}
	if r.closed() {
		if own {
			return nil
		}
		for _, text := range views(r.live) {
			if inCode.MatchString(text) {
				return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
			}
		}
		return nil
	}
	f := judgeCode(script, sc, own)
	if f == nil || f.holds() {
		return f
	}
	live := r.live
	for _, m := range handed.FindAllStringSubmatch(script, 200) {
		live += "\nexec(\"" + m[1] + m[2] + m[3] + "\")"
	}
	if g := judgeCode(live, sc, own); g != nil {
		return g
	}
	if !r.runs {
		// It can reach the network but start nothing, so only an address or a
		// path it names counts, besides a key anywhere in what it may send.
		if f.Rule != "SECRET-EGRESS" || sc.secrets(script) == "" {
			return nil
		}
		for _, h := range codeHosts(live) {
			if !localHost(h) && !sc.trusted(h) {
				return f
			}
		}
		return nil
	}
	return sc.unsure(*f, "text "+f.Rule+" "+f.Reason, "")
}

// script judges program text given on the command line. filled is true when
// the shell completes it first, so that it cannot be taken apart.
func (j *judge) script(name, text string, filled bool) *finding {
	r := roles{}
	if !filled {
		r = rolesOf(language(name), text)
	}
	if f := judgeProgram(r, text, j.scope, false); f != nil {
		return f
	}
	j.plant(r)
	return nil
}

// quieten leaves out the texts of a program that can do nothing with them, so
// that no rule takes them for part of the command.
func (j *judge) quieten(s stage) stage {
	name, args := s.program()
	lang := language(name)
	if lang == "" {
		return s
	}
	if _, script := inlineCode(name, args); script != "" && len(s.subs) == 0 {
		if r := rolesOf(lang, script); r.closed() {
			j.plant(r)
			s.words = append([]string{}, s.words...)
			for i, w := range s.words {
				if w == script {
					s.words[i] = r.live
				}
			}
		}
	}
	if s.heredoc != "" && !s.filled && runsStdin(name, args) {
		if r := rolesOf(lang, s.heredoc); r.closed() {
			j.plant(r)
			s.heredoc = r.live
		}
	}
	return s
}

var programFile = regexp.MustCompile("[\"'`]([^\"'`\\s]*(?:\\.(?:sh|bash|zsh|py|[cm]?[jt]s|rb|pl|ps1|cmd|bat|command)|/[\\w-]+))[\"'`]")

// plant remembers the texts a program may have put in a script. Writing them
// did nothing; running that script would.
func (j *judge) plant(r roles) {
	if !r.known || len(r.texts) == 0 {
		return
	}
	for _, m := range programFile.FindAllStringSubmatch(r.live, 20) {
		if p := j.place(m[1]); len(j.brought[p]) == 0 {
			j.brought[p] = r.texts
		}
	}
}

// planted judges a script that a program in the same command may have written.
func (j *judge) planted(name, file string, depth int) *finding {
	for i, text := range j.brought[j.place(file)] {
		if i >= 40 {
			break
		}
		text = unescape(strings.NewReplacer(`\n`, "\n", `\t`, "\t").Replace(text))
		var f *finding
		if lang := language(name); lang != "" {
			f = judgeProgram(rolesOf(lang, text), text, j.scope, false)
		} else if depth < 3 {
			inner := &judge{scope: j.scope, downloads: j.downloads, vars: map[string]string{}, wrote: map[string]string{}, filled: map[string]bool{}, brought: map[string][]string{}, leaky: j.leaky, baited: j.baited, made: j.made, unpacked: j.unpacked, cloned: j.cloned, scanned: j.scanned, built: j.built, at: j.at}
			f = inner.run(text, depth+1)
		}
		if f != nil && !f.holds() {
			return j.unsure(finding{f.Rule, "it runs " + programName(file) + ", which this command just wrote, and " + f.Reason}, "planted "+f.Rule+" "+j.place(file), "")
		}
	}
	return nil
}
