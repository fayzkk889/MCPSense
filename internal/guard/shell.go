package guard

import (
	"path"
	"regexp"
	"strings"
)

// Commands are judged by structure, not by searching text, so quoting a
// dangerous command (in a commit message, a search or a document) is not
// mistaken for running it.

// stage is one program in a pipeline.
type stage struct {
	disguised bool // its name is written with look-alike letters
	words     []string
	subs      []string // command substitutions and PowerShell groups
	writes    []string // output redirect targets
	reads     []string // input redirect sources
	heredoc   string
	filled    bool // the shell fills in parts of the heredoc before it is used
}

type pipeline []stage

type shellLexer struct {
	src       []rune
	i         int
	pipelines []pipeline
	current   pipeline
	st        stage
	word      strings.Builder
	inWord    bool
	redirect  rune
	heredocs  []string
	fills     []bool
}

// parseShell splits POSIX shell or PowerShell text into pipelines. It is a
// recogniser for analysis, not a full grammar; what it cannot parse simply
// yields more or fewer words.
func parseShell(src string) []pipeline {
	l := &shellLexer{src: []rune(src)}
	l.run()
	return l.pipelines
}

func (l *shellLexer) endWord() {
	if !l.inWord {
		return
	}
	w := l.word.String()
	l.word.Reset()
	l.inWord = false
	switch l.redirect {
	case '>':
		l.st.writes = append(l.st.writes, w)
	case '<':
		l.st.reads = append(l.st.reads, w)
	case 'h':
		l.heredocs = append(l.heredocs, strings.TrimPrefix(w, "-"))
	default:
		l.st.words = append(l.st.words, w)
	}
	l.redirect = 0
}

func (l *shellLexer) endStage() {
	l.endWord()
	if len(l.st.words)+len(l.st.subs)+len(l.st.writes)+len(l.st.reads) > 0 {
		l.current = append(l.current, l.st)
	}
	l.st = stage{}
}

func (l *shellLexer) endPipeline() {
	l.endStage()
	if len(l.current) > 0 {
		l.pipelines = append(l.pipelines, l.current)
	}
	l.current = nil
}

func (l *shellLexer) put(r rune) { l.word.WriteRune(r); l.inWord = true }

func (l *shellLexer) peek(n int) rune {
	if l.i+n < len(l.src) {
		return l.src[l.i+n]
	}
	return 0
}

// group returns the text of a balanced (...) whose "(" is at l.i and moves
// past it.
func (l *shellLexer) group() string {
	depth, start := 0, l.i+1
	var quote rune
	for ; l.i < len(l.src); l.i++ {
		c := l.src[l.i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				l.i++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				text := string(l.src[start:l.i])
				l.i++
				return text
			}
		}
	}
	if start > len(l.src) {
		return ""
	}
	return string(l.src[start:])
}

// braceList reports {a,b} at the cursor: a list of words, not a block.
func (l *shellLexer) braceList() bool {
	comma := false
	for i := l.i + 1; i < len(l.src); i++ {
		switch l.src[i] {
		case ' ', '\n', '\t', ';', '"', '\'', '(', '{', ':':
			return false
		case ',':
			comma = true
		case '}':
			return comma
		}
	}
	return false
}

func (l *shellLexer) sub() {
	text := l.group()
	l.st.subs = append(l.st.subs, text)
	for _, r := range "$(" + text + ")" {
		l.put(r)
	}
}

// backticks reads a `command` at the cursor.
func (l *shellLexer) backticks() bool {
	end := l.i + 1
	for end < len(l.src) && l.src[end] != '`' && l.src[end] != '\n' {
		end++
	}
	if end >= len(l.src) || l.src[end] != '`' {
		return false
	}
	text := string(l.src[l.i+1 : end])
	l.st.subs = append(l.st.subs, text)
	for _, r := range "$(" + text + ")" {
		l.put(r)
	}
	l.i = end + 1
	return true
}

func (l *shellLexer) skipHeredocs() {
	for at, delimiter := range l.heredocs {
		body := strings.Builder{}
		for l.i < len(l.src) {
			start := l.i
			for l.i < len(l.src) && l.src[l.i] != '\n' {
				l.i++
			}
			line := string(l.src[start:l.i])
			if l.i < len(l.src) {
				l.i++
			}
			if strings.TrimSpace(line) == delimiter {
				break
			}
			body.WriteString(line + "\n")
		}
		// Attach to the most recent stage that is still reachable.
		if n := len(l.pipelines); n > 0 {
			p := l.pipelines[n-1]
			p[0].heredoc += body.String()
			p[0].filled = p[0].filled || at < len(l.fills) && l.fills[at] && strings.ContainsAny(body.String(), "$`")
		}
	}
	l.heredocs, l.fills = nil, nil
}

func (l *shellLexer) run() {
	for l.i < len(l.src) {
		c := l.src[l.i]
		switch {
		case c == '\\':
			next := l.peek(1)
			switch {
			case next == '\n':
				l.i += 2
			case next == '\r' && l.peek(2) == '\n':
				l.i += 3
			case next == 0:
				l.i++
			default:
				// Keep the backslash of Windows paths, drop it from escapes.
				if next == '.' || next == '_' || next >= '0' && next <= '9' || next >= 'a' && next <= 'z' || next >= 'A' && next <= 'Z' {
					l.put('\\')
				}
				l.put(next)
				l.i += 2
			}
		case c == '\'':
			l.inWord = true
			l.i++
			for l.i < len(l.src) && l.src[l.i] != '\'' {
				l.put(l.src[l.i])
				l.i++
			}
			l.i++
		case c == '"':
			l.inWord = true
			l.i++
			for l.i < len(l.src) && l.src[l.i] != '"' {
				d := l.src[l.i]
				if d == '\\' && (l.peek(1) == '"' || l.peek(1) == '\\' || l.peek(1) == '$' || l.peek(1) == '`') {
					l.put(l.peek(1))
					l.i += 2
					continue
				}
				if d == '$' && l.peek(1) == '(' {
					l.i++
					l.sub()
					continue
				}
				if d == '`' && l.backticks() {
					continue
				}
				l.put(d)
				l.i++
			}
			l.i++
		case c == '$' && l.peek(1) == '\'': // $'...' spells characters by number
			end := l.i + 2
			for end < len(l.src) && l.src[end] != '\'' {
				if l.src[end] == '\\' {
					end++
				}
				end++
			}
			l.inWord = true
			if l.i+2 <= end && end <= len(l.src) {
				for _, r := range unescape(string(l.src[l.i+2 : end])) {
					l.put(r)
				}
			}
			l.i = end + 1
		case c == '$' && l.peek(1) == '(':
			l.i++
			l.sub()
		case c == '{' && l.peek(1) == '}': // find's placeholder
			l.put(c)
			l.put('}')
			l.i += 2
		case c == '{' && !l.inWord && l.braceList():
			l.put(c)
			l.i++
		case (c == '<' || c == '>') && l.peek(1) == '(':
			l.i++
			l.sub()
		case c == '`':
			if l.backticks() {
				continue
			} else if l.peek(1) == '\n' || l.peek(1) == '\r' { // PowerShell continuation
				l.i += 2
			} else {
				l.i++
			}
		case c == '(':
			if l.inWord || len(l.st.words) > 0 {
				l.sub()
			} else {
				l.i++
			}
		case c == ')' || c == '{' && !l.inWord || c == '}' && !l.inWord:
			l.endPipeline()
			l.i++
		case c == '#' && !l.inWord:
			for l.i < len(l.src) && l.src[l.i] != '\n' {
				l.i++
			}
		case c == '|':
			if l.peek(1) == '|' {
				l.endPipeline()
				l.i += 2
			} else {
				l.endStage()
				l.i++
				if l.i < len(l.src) && l.src[l.i] == '&' {
					l.i++
				}
			}
		case c == '&':
			if l.peek(1) == '>' {
				l.i++ // &> file
				continue
			}
			if l.peek(1) != '&' && len(l.st.words) == 0 && !l.inWord { // PowerShell call operator
				l.i++
				continue
			}
			l.endPipeline()
			l.i++
			if l.i < len(l.src) && l.src[l.i] == '&' {
				l.i++
			}
		case c == ';':
			l.endPipeline()
			l.i++
		case c == '\n':
			l.endPipeline()
			l.i++
			if len(l.heredocs) > 0 {
				l.skipHeredocs()
			}
		case c == '>':
			if w := l.word.String(); w == "1" || w == "2" { // descriptor, not a word
				l.word.Reset()
				l.inWord = false
			}
			l.endWord()
			l.i++
			if l.i < len(l.src) && l.src[l.i] == '>' {
				l.i++
			}
			if l.i < len(l.src) && l.src[l.i] == '&' { // 2>&1
				l.i++
				for l.i < len(l.src) && (l.src[l.i] >= '0' && l.src[l.i] <= '9' || l.src[l.i] == '-') {
					l.i++
				}
				continue
			}
			l.redirect = '>'
		case c == '<':
			l.endWord()
			switch {
			case l.peek(1) == '<' && l.peek(2) == '<':
				l.i += 3
			case l.peek(1) == '<':
				l.i += 2
				l.redirect = 'h'
				at := l.i
				for at < len(l.src) && (l.src[at] == '-' || l.src[at] == ' ' || l.src[at] == '\t') {
					at++
				}
				l.fills = append(l.fills, at < len(l.src) && !strings.ContainsRune(`'"\`, l.src[at]))
			default:
				l.i++
				l.redirect = '<'
			}
		case c == ' ' || c == '\t' || c == '\r':
			l.endWord()
			l.i++
		default:
			l.put(c)
			l.i++
		}
	}
	l.endPipeline()
}

// wrapperValues are the options of programs that start another program whose
// value is a word of its own, so it is not taken for that program's name.
var wrapperValues = map[string][]string{
	"sudo":     {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-r", "-t", "-U", "--user", "--group", "--host", "--prompt", "--chdir"},
	"doas":     {"-u", "-C"},
	"env":      {"-u", "-C", "--unset", "--chdir"},
	"wsl":      {"-d", "--distribution", "-u", "--user", "--cd", "--shell-type", "--distribution-id"},
	"xargs":    {"-I", "-n", "-P", "-L", "-d", "-a", "-s", "-E", "--max-args", "--max-procs", "--max-lines", "--delimiter", "--arg-file", "--max-chars"},
	"nice":     {"-n", "--adjustment"},
	"ionice":   {"-c", "-n", "--class", "--classdata"},
	"timeout":  {"-k", "-s", "--kill-after", "--signal"},
	"gtimeout": {"-k", "-s", "--kill-after", "--signal"},
	"stdbuf":   {"-i", "-o", "-e", "--input", "--output", "--error"},
	"time":     {"-f", "-o", "--format", "--output"},
	"exec":     {"-a"},
	"parallel": {"-j", "-a", "-S", "-N", "-n", "-d", "-L", "-I", "-C", "--jobs", "--arg-file", "--sshlogin", "--delay", "--timeout", "--retries", "--joblog", "--colsep", "--results", "--workdir", "--tmpdir"},
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// program returns a stage's effective program name and arguments, looking
// through prefixes such as sudo, env and variable assignments.
func (s stage) program() (string, []string) {
	words := s.words
	for len(words) > 0 {
		w := trueName(words[0])
		switch {
		case assignment.MatchString(words[0]):
			words = words[1:]
		case w == "sudo" || w == "doas" || w == "env" || w == "nohup" || w == "time" || w == "command" || w == "exec" || w == "nice" || w == "xargs" || w == "stdbuf" || w == "builtin" || w == "setsid" || w == "busybox" || w == "toybox" || w == "ionice" || w == "caffeinate" || w == "unbuffer" || w == "chronic" || w == "timeout" || w == "gtimeout" || w == "parallel" || w == "unshare":
			if w == "env" && len(words) == 1 {
				return w, nil
			}
			words = words[1:]
			for len(words) > 0 && strings.HasPrefix(words[0], "-") {
				if w == "env" && (words[0] == "-S" || words[0] == "--split-string") && len(words) > 1 { // its value is the command
					words = append(strings.Fields(words[1]), words[2:]...)
					break
				}
				takesValue := contains(wrapperValues[w], words[0])
				words = words[1:]
				if takesValue && len(words) > 0 {
					words = words[1:]
				}
			}
			if (w == "timeout" || w == "gtimeout") && len(words) > 0 {
				words = words[1:]
			}
		case w == "wsl" || w == "then" || w == "do" || w == "else" || w == "if" || w == "while" || w == "until" || w == "elif" || w == "!":
			words = words[1:]
			for w == "wsl" && len(words) > 0 && strings.HasPrefix(words[0], "-") {
				if contains(wrapperValues[w], words[0]) && len(words) > 1 {
					words = words[1:]
				}
				words = words[1:]
			}
		default:
			return w, words[1:]
		}
	}
	return "", nil
}

func programName(word string) string {
	name := strings.ToLower(path.Base(strings.ReplaceAll(word, `\`, "/")))
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}

func isShell(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "pwsh", "powershell", "cmd":
		return true
	}
	return false
}

func isEval(name string) bool {
	return name == "eval" || name == "iex" || name == "invoke-expression" || name == "source" || name == "."
}

func isScriptRuntime(name string) bool {
	switch name {
	case "node", "perl", "ruby", "php", "deno", "bun", "osascript", "lua", "luajit", "julia", "rscript", "tclsh", "nodejs", "tsx", "ts-node", "groovy", "elixir", "raku", "jjs", "jrunscript":
		return true
	}
	return strings.HasPrefix(name, "python")
}

// runsStdin reports a program that executes whatever is piped into it.
func runsStdin(name string, args []string) bool {
	if name == "iex" || name == "invoke-expression" {
		return true
	}
	if !isShell(name) && !isScriptRuntime(name) {
		return false
	}
	for _, a := range args {
		switch {
		case a == "-" || a == "-s" || a == "/dev/stdin":
			return true
		case strings.HasPrefix(a, "-c") || a == "-e" || strings.HasPrefix(a, "-m") || a == "-p" || a == "--eval" || a == "--print" || strings.EqualFold(a, "-Command") && name != "":
			return strings.EqualFold(a, "-Command") && args[len(args)-1] == "-"
		case !strings.HasPrefix(a, "-"):
			return false // a script file; stdin is its data
		}
	}
	return true
}

// inlineCode returns shell text given as an argument, and script text for
// other runtimes.
func inlineCode(name string, args []string) (shell, script string) {
	if isEval(name) && name != "source" && name != "." {
		return strings.Join(args, " "), ""
	}
	for i, a := range args {
		if i+1 >= len(args) {
			break
		}
		lower := strings.ToLower(a)
		switch {
		case isShell(name) && (name == "cmd" && (lower == "/c" || lower == "/k") || lower == "-command" || lower == "-c" || strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c") && len(a) <= 5 && name != "pwsh" && name != "powershell"):
			return strings.Join(args[i+1:], " "), ""
		case isScriptRuntime(name) && (lower == "-c" || lower == "-e" || lower == "--eval" || lower == "-p" || lower == "-pe"):
			return "", args[i+1]
		}
	}
	return "", ""
}
