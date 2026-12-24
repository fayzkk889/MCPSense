package checks

import (
	"regexp"
	"sort"
	"strings"
)

// sourceText is a JavaScript, TypeScript or Python file with its comments and
// strings set apart. It lets the source checks ask where a value comes from
// instead of only which words are on a line. It follows assignments inside one
// file. It is screening, not a proof of dataflow.
type sourceText struct {
	python   bool
	content  string
	code     string // content with comments and string contents blanked, same length
	texts    []textLiteral
	names    map[string][]assigned
	pair     []int32
	within   []int32
	rows     []int // where each line starts
	work     int
	known    map[[2]int]origin
	called   map[string][][2]int // function name -> the brackets of its calls
	opened   map[string][][2]int // Python: with open(x) as name -> x
	secret   map[[2]int]bool     // values already looked at for private data
	local    map[string]string   // imported name -> what it stands for
	handed   map[handoff]lax     // what other functions pass in
	calls    [][]int             // every name followed by a bracket
	busy     map[[2]int]bool     // values being worked out
	unsure   int                 // answers that rested on such a value
	named    map[string][2]int   // the first function of each name
	compared map[[2]int]lax
	sql      int8 // 1 if the file writes a database query, -1 if not
	bodies   []functionBody
	path     string
	links    *sourceLinks
	checks   []pathCheck
	laxAt    map[[2]int]lax
	checked  bool // checks is filled in
}

// textLiteral is one string. parts are the expressions filled into it.
type textLiteral struct {
	start, end int
	value      string
	parts      []string
	spans      [][2]int // where the parts are, in JavaScript
	tagged     bool     // sql`...` hands the parts over separately
}

type assigned struct {
	pos, start, end int // the value is code[start:end]
	until           int // 0, or where this name stops meaning this
	param, adds     bool
	fn              string // the function this is parameter number index of
	method          string // the same for a method, whose name others may share
	field           string // the property of that parameter it is taken from
	index           int
	received        bool // a tool or web handler gets it from the caller
}

// origin says where a value comes from.
type origin struct {
	dynamic bool   // some part is not known from the file
	own     bool   // every unknown part is the program's own setting
	joined  bool   // an unknown part is put into a longer text
	outside bool   // a part comes from a tool call or web request
	raw     lax    // what nothing on the way checked it as
	head    string // the fixed text it starts with
	led     bool   // it starts with something the program chose
	tagged  bool   // filled in by a function that keeps the parts apart
	text    string // the literal text around the parts
}

func isJavaScript(path string) bool {
	path = strings.ToLower(path)
	if strings.HasSuffix(path, ".d.ts") || strings.HasSuffix(path, ".d.mts") || strings.HasSuffix(path, ".d.cts") {
		return false // types only, nothing in it runs
	}
	for _, ext := range []string{".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx"} {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

var compiledCall = regexp.MustCompile(`\(\s*0\s*,\s*([\w$.]+)\s*\)`)

func isPython(path string) bool { return strings.HasSuffix(strings.ToLower(path), ".py") }

func newSourceText(path, content string) *sourceText {
	s := &sourceText{python: isPython(path), content: content, names: map[string][]assigned{}, known: map[[2]int]origin{}}
	s.rows = append(s.rows, 0)
	for i := 0; i < len(content); i++ {
		if content[i] == '\n' {
			s.rows = append(s.rows, i+1)
		}
	}
	code := []byte(content)
	if s.python {
		s.lexPython(code)
	} else {
		s.lexJavaScript(code, 0, len(code), 0)
		sort.Slice(s.texts, func(i, j int) bool { return s.texts[i].start < s.texts[j].start })
	}
	if !s.python {
		for _, m := range compiledCall.FindAllSubmatchIndex(code, -1) { // (0, child_process_1.exec)(x)
			blank(code, m[0], m[2])
			blank(code, m[3], m[1])
		}
	}
	s.code = string(code)
	s.brackets()
	s.collect()
	return s
}

func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
}

func blank(code []byte, start, end int) {
	for i := start; i < end && i < len(code); i++ {
		if code[i] != '\n' && code[i] != '\r' {
			code[i] = ' '
		}
	}
}

var beforeRegex = regexp.MustCompile(`(?:^|[^\w$.])(?:return|typeof|case|in|of|delete|void|throw|new|do|else)$`)

// lexJavaScript blanks comments and text from one place on. Inside a template
// (depth > 0) it stops at the brace that closes the ${ and returns where.
func (s *sourceText) lexJavaScript(code []byte, from, to, depth int) int {
	text := s.content
	last := byte(0) // the last meaningful character before i
	lastAt := from
	braces := 0
	for i := from; i < to; {
		c := text[i]
		switch {
		case c == '{':
			braces++
		case c == '}':
			if braces--; braces < 0 {
				if depth > 0 {
					return i
				}
				braces = 0
			}
		case c == '/' && i+1 < to && text[i+1] == '/':
			end := strings.IndexByte(text[i:to], '\n')
			if end < 0 {
				end = to - i
			}
			blank(code, i, i+end)
			i += end
			continue
		case c == '/' && i+1 < to && text[i+1] == '*':
			end := strings.Index(text[i+2:to], "*/")
			if end < 0 {
				end = to
			} else {
				end += i + 4
			}
			blank(code, i, end)
			i = end
			continue
		case c == '/' && (last == 0 || strings.IndexByte("(,=:[!&|?{};+-*%~^<>", last) >= 0 || wordByte(last) && beforeRegex.MatchString(text[max(from, lastAt-9):lastAt+1])):
			end, class := i+1, false
			for ; end < to && text[end] != '\n'; end++ {
				if text[end] == '\\' {
					end++
				} else if text[end] == '[' {
					class = true
				} else if text[end] == ']' {
					class = false
				} else if text[end] == '/' && !class {
					break
				}
			}
			if end < to && text[end] == '/' {
				blank(code, i, end+1)
				code[i], code[end] = '0', '0' // a fixed value
				last, lastAt = ')', end
				i = end + 1
				continue
			}
		case c == '\'' || c == '"':
			end := i + 1
			for end < to && text[end] != c && text[end] != '\n' {
				if text[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end, to)
			s.texts = append(s.texts, textLiteral{start: i, end: min(end+1, to), value: text[i+1 : max(i+1, end)]})
			blank(code, i+1, end)
			last, lastAt = c, end
			i = end + 1
			continue
		case c == '`':
			lit := textLiteral{start: i, tagged: wordByte(last) && lastAt == i-1}
			var value strings.Builder
			j := i + 1
			for j < to && text[j] != '`' {
				if text[j] == '\\' {
					j += 2
					continue
				}
				if text[j] == '$' && j+1 < to && text[j+1] == '{' {
					end := to
					if depth < 200 { // what is inside is code too
						end = s.lexJavaScript(code, j+2, to, depth+1)
					}
					lit.parts = append(lit.parts, text[j+2:end])
					lit.spans = append(lit.spans, [2]int{j + 2, end})
					value.WriteString("\x00")
					j = end + 1
					continue
				}
				value.WriteByte(text[j])
				code[j] = blanked(text[j])
				j++
			}
			lit.end, lit.value = min(j+1, to), value.String()
			s.texts = append(s.texts, lit)
			last, lastAt = '`', j
			i = j + 1
			continue
		}
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			last, lastAt = c, i
		}
		i++
	}
	return to
}

func blanked(c byte) byte {
	if c == '\n' || c == '\r' {
		return c
	}
	return ' '
}

var pythonHole = regexp.MustCompile(`\{([^{}]+)\}`)

func (s *sourceText) lexPython(code []byte) {
	text := s.content
	for i := 0; i < len(text); {
		c := text[i]
		if c == '#' {
			end := i
			for end < len(text) && text[end] != '\n' {
				end++
			}
			blank(code, i, end)
			i = end
			continue
		}
		if c != '\'' && c != '"' {
			i++
			continue
		}
		start, width := i, 1
		for start > 0 && wordByte(text[start-1]) && i-start < 3 {
			start--
		}
		prefix := strings.ToLower(text[start:i])
		if strings.Trim(prefix, "rbuf") != "" {
			start, prefix = i, ""
		}
		if i+2 < len(text) && text[i+1] == c && text[i+2] == c {
			width = 3
		}
		j := i + width
		for j < len(text) {
			if text[j] == '\\' {
				j += 2
				continue
			}
			if width == 1 && (text[j] == c || text[j] == '\n') || width == 3 && strings.HasPrefix(text[j:], text[i:i+3]) {
				break
			}
			j++
		}
		j = min(j, len(text))
		lit := textLiteral{start: start, end: min(j+width, len(text)), value: text[min(i+width, j):j]}
		if strings.Contains(prefix, "f") {
			for _, m := range pythonHole.FindAllStringSubmatch(lit.value, -1) {
				part, _, _ := strings.Cut(m[1], ":")
				part, _, _ = strings.Cut(part, "!")
				lit.parts = append(lit.parts, part)
			}
			lit.value = pythonHole.ReplaceAllString(lit.value, "\x00")
		}
		s.texts = append(s.texts, lit)
		blank(code, start, i)
		blank(code, i+1, lit.end)
		code[i] = '"'
		if lit.end-1 > i {
			code[lit.end-1] = '"'
		}
		i = lit.end
	}
}

var pyAssign = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_]\w*)[ \t]*(?::[^=\n]{1,80})?(\+?=)`)
var jsUnpack = regexp.MustCompile(`\b(?:const|let|var)\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*(?::[^=;]{1,200})?=\s*\(?\s*(?:await\s+)?([A-Za-z_$][\w$.]*)`)
var registersTool = map[string]bool{"tool": true, "registerTool": true, "addTool": true, "defineTool": true, "createTool": true}
var registersRoute = map[string]bool{"setRequestHandler": true, "get": true, "post": true, "put": true, "patch": true, "delete": true, "all": true, "use": true}
var jsToolField = regexp.MustCompile(`\b(?:execute|handler)\s*(?:[:=]\s*(?:async\s*)?(?:function\s*)?)?$`)
var handlerTable = regexp.MustCompile(`(?i)\b(?:\w*handlers|tools)\s*(?::[^=;{}]{1,40})?[:=]\s*$`) // handlers: { async save(a) {} }
var pyTool = regexp.MustCompile(`(?m)^[ \t]*@[\w.]*(?:\btool|\bresource|\.get|\.post|\.route|call_tool)\b[^\n]*(?:\n[ \t]*@[^\n]*|\n[ \t]+[^\n]*|\n[ \t]*\)[^\n]*)*?\n[ \t]*(?:async[ \t]+)?def[ \t]+\w+[ \t]*\(`)
var pyDef = regexp.MustCompile(`\bdef[ \t]+\w+[ \t]*\(`)
var nameOnly = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

func (s *sourceText) collect() {
	if s.python {
		for _, m := range pyAssign.FindAllStringSubmatchIndex(s.code, -1) {
			if in := s.within[m[2]]; in >= 0 && s.code[in] == '(' {
				continue // save(path=path), with each argument on its own line
			}
			s.assigns(m[2], m[3], m[4], m[5])
		}
	} else {
		for at := 0; ; at++ {
			next := strings.IndexByte(s.code[at:], '=')
			if next < 0 {
				break
			}
			at += next
			s.jsAssign(at)
		}
	}
	if s.python {
		handlers := map[int]bool{}
		for _, m := range pyTool.FindAllStringIndex(s.code, -1) {
			handlers[m[1]] = true
		}
		for _, m := range pyDef.FindAllStringIndex(s.code, -1) {
			end := s.closing(m[1])
			if end < 0 {
				continue
			}
			s.params(m[1], end, s.pythonBlockEnd(m[0], end), handlers[m[1]])
		}
	} else {
		s.jsParams()
		for _, m := range jsUnpack.FindAllStringSubmatchIndex(s.code, -1) {
			for _, field := range strings.Split(s.code[m[2]:m[3]], ",") {
				if at := strings.IndexByte(field, ':'); at >= 0 {
					field = field[at+1:]
				}
				if name := nameOnly.FindString(field); name != "" {
					s.names[name] = append(s.names[name], assigned{pos: m[3], start: m[4], end: max(m[5], s.statementEnd(m[4]))})
				}
			}
		}
	}
	for name := range s.names {
		list := s.names[name]
		sort.SliceStable(list, func(i, j int) bool { return list[i].pos < list[j].pos })
	}
}

// assigns notes that the name at code[from:to] gets the value after its =.
func (s *sourceText) assigns(from, to, sign, end int) {
	if from > 0 && (s.code[from-1] == '.' || wordByte(s.code[from-1])) || end < len(s.code) && (s.code[end] == '=' || s.code[end] == '>') {
		return
	}
	name := s.code[from:to]
	s.names[name] = append(s.names[name], assigned{pos: end, start: end, end: s.statementEnd(end), adds: s.code[sign] == '+'})
}

// jsAssign reads the name before the = at i, with or without a type.
func (s *sourceText) jsAssign(i int) {
	sign := i
	if i > 0 && s.code[i-1] == '+' {
		sign--
	} else if i > 0 && strings.IndexByte("=!<>*-/%&|^?", s.code[i-1]) >= 0 {
		return
	}
	wordBefore := func(end int) (int, int) {
		for end > 0 && (s.code[end-1] == ' ' || s.code[end-1] == '\t') {
			end--
		}
		start := end
		for start > 0 && wordByte(s.code[start-1]) {
			start--
		}
		for start < end && s.code[start] >= '0' && s.code[start] <= '9' {
			start++
		}
		return start, end
	}
	from, to := wordBefore(sign)
	for k := sign - 1; k > 0 && sign-k <= 81 && strings.IndexByte("=;,(){}\n", s.code[k]) < 0; k-- {
		if s.code[k] == ':' && k < sign-1 { // name: Type =
			if a, b := wordBefore(k); a < b {
				from, to = a, b
			}
		}
	}
	if from < to {
		s.assigns(from, to, sign, i+1)
	}
}

// jsParams finds what functions receive.
func (s *sourceText) jsParams() {
	handlers := map[int]bool{} // the brackets of calls that register a handler
	for _, m := range s.everyCall() {
		name := s.code[m[2]:m[3]]
		last := strings.TrimSpace(name[strings.LastIndexByte(name, '.')+1:])
		if registersTool[last] || registersRoute[last] && (len(last) < len(name) || m[2] > 0 && s.code[m[2]-1] == '.') {
			handlers[m[1]-1] = true
		}
	}
	for i := 0; i < len(s.code); i++ {
		if s.code[i] != '(' {
			continue
		}
		end := s.closing(i + 1)
		if end < 0 || end-i > 4000 {
			continue
		}
		after := strings.TrimLeft(s.code[end+1:min(len(s.code), end+300)], " \t\r\n")
		if strings.HasPrefix(after, ":") { // a return type
			if at := strings.IndexAny(after, "{;\n)"); at >= 0 {
				if arrow := strings.Index(after[:at], "=>"); arrow >= 0 {
					after = after[arrow:]
				} else if after[at] == '{' && s.defines(i) {
					after = after[at:]
				}
			}
		}
		if !strings.HasPrefix(after, "=>") && !(strings.HasPrefix(after, "{") && s.defines(i)) {
			continue
		}
		until := len(s.code)
		if brace := strings.IndexByte(s.code[end:], '{'); brace >= 0 && brace < 300 {
			if e := s.closing(end + brace + 1); e > 0 {
				until = e
			}
		}
		// A handler is an argument of the call that registers it.
		before := s.code[max(0, i-40):i]
		received := (strings.Contains(before, "execute") || strings.Contains(before, "handler")) && jsToolField.MatchString(before) || handlers[int(s.within[i])] || s.inHandlerTable(int(s.within[i]))
		s.params(i+1, end, until, received)
	}
}

// inHandlerTable reports a method written in handlers: { ... }.
func (s *sourceText) inHandlerTable(open int) bool {
	if open <= 0 || s.code[open] != '{' {
		return false
	}
	before := strings.TrimRight(s.code[max(0, open-60):open], " \t\r\n")
	return (strings.HasSuffix(before, ":") || strings.HasSuffix(before, "=")) && handlerTable.MatchString(before)
}

var notDefinition = regexp.MustCompile(`(?:^|[^\w$.])(?:if|for|while|switch|catch|with|return|await)\s*$`)

// defines reports that the bracket at i opens parameters, not arguments.
func (s *sourceText) defines(i int) bool {
	return !notDefinition.MatchString(s.code[max(0, i-20):i])
}

func (s *sourceText) params(start, end, until int, received bool) {
	depth, from, index := 0, start, 0
	fn, method := "", ""
	if before := s.code[max(0, start-120):start]; !strings.Contains(before, "function") && !strings.Contains(before, "def") && !strings.Contains(before, "async") && !strings.Contains(before, "=") {
		if m := methodName.FindStringSubmatch(before[max(0, len(before)-60):]); m != nil {
			method = m[1]
		}
	} else if m := functionName.FindStringSubmatch(before); m != nil {
		fn = m[1] + m[2] + m[3] + m[4]
	} else if m := methodName.FindStringSubmatch(s.code[max(0, start-120):start]); m != nil {
		method = m[1]
	}
	s.bodies = append(s.bodies, functionBody{fn + method, [2]int{start, until}})
	if _, ok := s.named[fn+method]; !ok {
		if s.named == nil {
			s.named = map[string][2]int{}
		}
		s.named[fn+method] = [2]int{start, until}
	}
	add := func(part string) {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "{") { // ({ path, url: u }) or ({ path }: Args)
			if e := strings.IndexByte(part, '}'); e > 0 {
				part = part[1:e]
			}
			for _, field := range strings.Split(part, ",") {
				key := nameOnly.FindString(field)
				if at := strings.IndexByte(field, ':'); at >= 0 {
					field = field[at+1:]
				}
				s.param(nameOnly.FindString(field), start, until, received, "", fn+method, key, index)
			}
			index++
			return
		}
		s.param(nameOnly.FindString(part), start, until, received, fn, method, "", index)
		if name := nameOnly.FindString(part); name != "self" && name != "this" {
			index++
		}
	}
	for i := start; i <= end; i++ {
		switch s.code[i] {
		case '(', '{', '[', '<':
			depth++
		case ')', '}', ']', '>':
			depth--
		}
		if i == end || s.code[i] == ',' && depth == 0 {
			add(s.code[from:i])
			from = i + 1
		}
	}
}

func (s *sourceText) param(name string, pos, until int, received bool, fn, method, field string, index int) {
	if name == "" || name == "self" || name == "this" {
		return
	}
	received = received && !(s.python && (name == "ctx" || name == "context"))
	s.names[name] = append(s.names[name], assigned{pos: pos, until: until, param: true, fn: fn, method: method, field: field, index: index, received: received})
}

func (s *sourceText) pythonBlockEnd(def, from int) int {
	line := strings.LastIndexByte(s.code[:def], '\n') + 1
	indent := len(s.code[line:def]) - len(strings.TrimLeft(s.code[line:def], " \t"))
	at := strings.IndexByte(s.code[from:], '\n')
	for i := from + at + 1; at >= 0 && i < len(s.code); {
		end := strings.IndexByte(s.code[i:], '\n')
		if end < 0 {
			break
		}
		row := s.code[i : i+end]
		if trimmed := strings.TrimLeft(row, " \t"); strings.TrimSpace(trimmed) != "" && len(row)-len(trimmed) <= indent {
			return i
		}
		i += end + 1
	}
	return len(s.code)
}

// nameBefore finds the name, such as fs.promises.readFile, written before i.
func (s *sourceText) nameBefore(i int) (int, int) {
	space := func(k int) int {
		for k > 0 && (s.code[k-1] == ' ' || s.code[k-1] == '\t' || s.code[k-1] == '\n' || s.code[k-1] == '\r') {
			k--
		}
		return k
	}
	end := space(i)
	from := end
	for k := end; ; {
		start := k
		for start > 0 && wordByte(s.code[start-1]) {
			start--
		}
		for start < k && s.code[start] >= '0' && s.code[start] <= '9' {
			start++
		}
		if start == k {
			break
		}
		from = start
		if k = space(start); k == 0 || s.code[k-1] != '.' {
			break
		}
		k--
		if k > 0 && s.code[k-1] == '?' {
			k--
		}
		k = space(k)
	}
	return from, end
}

func (s *sourceText) everyCall() [][]int {
	if s.calls == nil {
		s.calls = [][]int{}
		for at := 0; ; at++ {
			next := strings.IndexByte(s.code[at:], '(')
			if next < 0 {
				break
			}
			at += next
			if from, to := s.nameBefore(at); from < to {
				s.calls = append(s.calls, []int{from, at + 1, from, to})
			}
		}
	}
	return s.calls
}

// brackets pairs every bracket with the one that closes it, and notes which
// bracket each one sits in, in one pass.
func (s *sourceText) brackets() {
	s.pair, s.within = make([]int32, len(s.code)), make([]int32, len(s.code))
	open := []int32{}
	for i := 0; i < len(s.code); i++ {
		s.pair[i], s.within[i] = -1, -1
		if len(open) > 0 {
			s.within[i] = open[len(open)-1]
		}
		switch s.code[i] {
		case '(', '{', '[':
			open = append(open, int32(i))
		case ')', '}', ']':
			if len(open) > 0 {
				s.pair[open[len(open)-1]] = int32(i)
				open = open[:len(open)-1]
			}
		}
	}
}

// closing returns where the bracket opened just before i closes, or -1.
func (s *sourceText) closing(i int) int { return int(s.pair[i-1]) }

// maxSourceWork bounds what one file may cost, whatever is written in it.
const maxSourceWork = 60 << 20

// spend reports whether there is work left for n more characters.
func (s *sourceText) spend(n int) bool {
	s.work += n + 16
	return s.work < maxSourceWork
}

func (s *sourceText) statementEnd(i int) int {
	depth, start := 0, i
	defer func() { s.spend(i - start) }()
	if !s.spend(0) {
		return i
	}
	for ; i < len(s.code) && i-start < 1<<13; i++ {
		switch c := s.code[i]; c {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			if depth--; depth < 0 {
				return i
			}
		case ';', ',':
			if depth == 0 {
				return i
			}
		case '\n':
			if depth > 0 {
				continue
			}
			before := strings.TrimRight(s.code[start:i], " \t\r")
			if before == "" || strings.IndexByte("+?:&|=\\", before[len(before)-1]) >= 0 {
				continue
			}
			next := strings.TrimLeft(s.code[i:min(len(s.code), i+200)], " \t\r\n")
			if !s.python && next != "" && strings.IndexByte(".+?:&|", next[0]) >= 0 {
				continue
			}
			return i
		}
	}
	return i
}

func (s *sourceText) line(pos int) int { return sort.SearchInts(s.rows, pos+1) }

// arguments splits what is inside a call's brackets.
func (s *sourceText) arguments(start, end int) [][2]int {
	out, depth, from := [][2]int{}, 0, start
	if !s.spend(end - start) {
		return out
	}
	for i := start; i <= end; i++ {
		if i == end || s.code[i] == ',' && depth == 0 {
			if strings.TrimSpace(s.code[from:i]) != "" {
				out = append(out, [2]int{from, i})
			}
			from = i + 1
			continue
		}
		switch s.code[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		}
	}
	return out
}

var pathName = regexp.MustCompile(`[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*`)
var shouting = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$`)
var safePart = regexp.MustCompile(`\b(?:shlex\.quote|shlex\.join|quote|int|float|len|bool)\([^()]*\)`)
var safeCalls = map[string]bool{}
var plainWords = map[string]bool{}
var quietCalls = map[string]bool{}
var ownRoots = map[string]bool{}
var requestRoots = map[string]bool{}

func init() {
	for set, words := range map[*map[string]bool]string{
		&plainWords:   "new await async true false null undefined typeof as string number boolean any unknown const None True False str int and or not if else in is for lambda return Buffer void",
		&quietCalls:   "path.join path.resolve path.normalize path.dirname join resolve normalize dirname String encodeURIComponent encodeURI JSON.stringify URL URLSearchParams os.tmpdir os.homedir tmpdir homedir process.cwd fileURLToPath os.path.join os.path.dirname os.path.abspath os.path.expanduser Path str repr os.getcwd os.getenv os.environ.get toString trim strip urljoin urlencode urllib.parse.quote urllib.parse.urljoin json.dumps",
		&safeCalls:    "shlex.quote shlex.join shellQuote.quote shellescape int float len bool Number parseInt parseFloat Boolean",
		&ownRoots:     "this self cls config settings options opts env cfg process os sys import __dirname __filename __file__ __name__",
		&requestRoots: "args arguments params req request toolArgs tool_args",
	} {
		for _, w := range strings.Fields(words) {
			(*set)[w] = true
		}
	}
}

// from describes the value written in code[start:end].
func (s *sourceText) from(start, end int) origin { return s.follow(start, end, 0) }

func (s *sourceText) follow(start, end, depth int) origin {
	at := [2]int{start, end}
	if o, ok := s.known[at]; ok {
		if s.busy[at] {
			s.unsure++
		}
		return o
	}
	if !s.spend(end - start) {
		return origin{dynamic: true}
	}
	s.known[at] = origin{dynamic: true} // a value made of itself
	if s.busy == nil {
		s.busy = map[[2]int]bool{}
	}
	s.busy[at] = true
	before := s.unsure
	o := s.study(start, end, depth)
	delete(s.busy, at)
	if s.unsure == before || len(s.busy) == 0 || s.unsure > 20000 {
		s.known[at] = o
	} else { // it rests on a value still being worked out, so ask again later
		delete(s.known, at)
	}
	return o
}

func (s *sourceText) study(start, end, depth int) origin {
	o := origin{own: true}
	if end-start > 8000 {
		return origin{dynamic: true}
	}
	if depth > 8 {
		s.unsure++
		return origin{dynamic: true}
	}
	first := true
	texts, unknown := 0, 0
	at := sort.Search(len(s.texts), func(i int) bool { return s.texts[i].start >= start })
	addText := func(text string) { // values made of values would grow without end
		if room := 4000 - len(o.text); room > 0 {
			o.text += text[:min(room, len(text))]
		}
	}
	take := func(v origin, head string) {
		if first {
			o.head, o.led = head, v.led || !v.dynamic || v.own
			first = false
		}
		if v.dynamic {
			unknown++
			o.dynamic = true
			o.own = o.own && v.own
		}
		o.joined = o.joined || v.joined
		o.outside, o.raw = o.outside || v.outside, o.raw|v.raw
		o.tagged = o.tagged || v.tagged
		addText(v.text)
	}
	next := func() (textLiteral, bool) {
		if at < len(s.texts) && s.texts[at].end <= end {
			return s.texts[at], true
		}
		return textLiteral{}, false
	}
	literal := func(l textLiteral) {
		head, _, _ := strings.Cut(l.value, "\x00")
		v := origin{own: true}
		for i, part := range l.parts {
			var p origin
			if s.python {
				p = s.expression(part, l.start, depth)
			} else {
				p = s.follow(l.spans[i][0], l.spans[i][1], depth+1)
			}
			if i == 0 && head == "" {
				head = p.head
			}
			if p.dynamic {
				v.own = v.own && p.own
				v.dynamic = true
				if strings.Trim(l.value, "\x00") != "" || len(l.parts) > 1 {
					v.joined = true
				}
			}
			if i == 0 && strings.HasPrefix(l.value, "\x00") {
				v.led = !p.dynamic || p.own || p.led
			}
			v.outside, v.raw = v.outside || p.outside, v.raw|p.raw
		}
		if l.value != "" && l.value[0] != 0 {
			v.led = true
		}
		o.tagged = o.tagged || l.tagged && len(l.parts) > 0
		addText(strings.ReplaceAll(l.value, "\x00", " "))
		if strings.Trim(l.value, "\x00") != "" {
			texts++
		}
		take(v, head)
	}
	code := s.code[start:end]
	skip := 0
	for _, m := range pathName.FindAllStringIndex(code, -1) {
		if m[0] < skip {
			continue
		}
		for l, ok := next(); ok && l.start < start+m[0]; l, ok = next() {
			literal(l)
			at++
			for at < len(s.texts) && s.texts[at].start < l.end { // strings inside its parts
				at++
			}
		}
		if at > 0 && s.texts[at-1].start >= start && s.texts[at-1].end > start+m[0] && s.texts[at-1].start <= start+m[0] {
			continue // inside a template, already counted
		}
		if m[0] > 0 && (code[m[0]-1] == '.' || code[m[0]-1] >= '0' && code[m[0]-1] <= '9') {
			// a method or field of the value before it, or 0xff
			continue
		}
		name := strings.Join(strings.Fields(strings.ReplaceAll(code[m[0]:m[1]], "?.", ".")), "")
		rest := strings.TrimLeft(code[m[1]:], " \t\r\n")
		if plainWords[name] {
			continue
		}
		if strings.HasPrefix(rest, "(") {
			root, _, chained := strings.Cut(name, ".")
			if quietCalls[compiledName.ReplaceAllString(name, ".")] {
				continue
			}
			if safeCalls[name] {
				if e := s.closing(start + m[1] + strings.IndexByte(code[m[1]:], '(') + 1); e > 0 {
					skip = e - start
				}
				continue
			}
			if chained { // args.file.trim()
				if v := s.name(root, name[:strings.LastIndexByte(name, '.')], start+m[0], depth); v.dynamic {
					take(v, v.head)
					continue
				}
			}
			take(origin{dynamic: true, led: ownAddress.MatchString(name)}, "")
			continue
		}
		if strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==") && s.python { // keyword=
			continue
		}
		root, _, _ := strings.Cut(name, ".")
		v := s.name(root, name, start+m[0], depth)
		take(v, v.head)
	}
	for l, ok := next(); ok; l, ok = next() {
		literal(l)
		at++
		for at < len(s.texts) && s.texts[at].start < l.end {
			at++
		}
	}
	if unknown > 0 && (texts > 0 || unknown > 1) && (strings.ContainsAny(code, "+%") || strings.Contains(code, ".format") || strings.Contains(code, ".join") || strings.Contains(code, ".concat")) {
		o.joined = true
	}
	return o
}

// expression describes a part filled into a Python string at pos.
func (s *sourceText) expression(part string, pos, depth int) origin {
	if depth > 5 {
		return origin{dynamic: true}
	}
	o := origin{own: true}
	for _, m := range pathName.FindAllString(safePart.ReplaceAllString(part, ""), -1) {
		if plainWords[m] || quietCalls[m] {
			continue
		}
		root, _, _ := strings.Cut(m, ".")
		v := s.name(root, m, pos, depth+1)
		if o.head == "" {
			o.head = v.head
		}
		if v.dynamic {
			o.dynamic, o.own = true, o.own && v.own
		}
		o.led = o.led || v.led
		o.outside, o.raw = o.outside || v.outside, o.raw|v.raw
	}
	return o
}

// given asks the function's own callers in this file what they pass.
func (s *sourceText) given(a assigned, name string, unknown origin, depth int) origin {
	if s.called == nil {
		s.called = map[string][][2]int{}
		for _, m := range s.everyCall() {
			end := s.closing(m[1])
			name := s.code[m[2]:m[3]]
			name = strings.TrimSpace(name[strings.LastIndexByte(name, '.')+1:])
			if end > 0 && !s.definition(m[2], end) {
				s.called[name] = append(s.called[name], [2]int{m[1], end})
			}
		}
	}
	calls := s.called[a.fn]
	if len(calls) == 0 || len(calls) > 200 {
		return unknown
	}
	all := origin{own: true, led: true}
	for i, call := range calls {
		args := s.arguments(call[0], call[1])
		at := [2]int{}
		if a.index < len(args) {
			at = args[a.index]
		}
		if s.python {
			for k, arg := range args {
				if key, value := s.keyword(arg); key == name {
					at = value
				} else if key != "" && k == a.index {
					at = [2]int{}
				}
			}
		}
		if at[1] == 0 {
			continue // left out, so the function's own default
		}
		o := s.follow(at[0], at[1], depth+1)
		all.dynamic, all.outside, all.joined = all.dynamic || o.dynamic, all.outside || o.outside, all.joined || o.joined
		all.raw |= s.lax(o, at)
		all.own, all.led = all.own && (o.own || !o.dynamic), all.led && o.led
		if i == 0 {
			all.head = o.head
		} else if !fixedHost.MatchString(o.head) {
			all.head = ""
		}
	}
	return all
}

// ownAddress matches helpers such as resolveApiBaseUrl().
var ownAddress = regexp.MustCompile(`(?i)(?:base|endpoint|origin|apiurl|serverurl|apihost)`)

var compiledName = regexp.MustCompile(`_\d+\.(?:default\.)?`) // path_1.default.join
var methodName = regexp.MustCompile(`(?:^|[^\w$.])([\w$]+)\s*(?:<[^()]*>)?\($`)
var functionName = regexp.MustCompile(`(?:\bfunction\s*\*?\s*([\w$]+)|\bdef\s+(\w+)|\b([\w$]+)\s*(?::[^=\n]{1,60})?=\s*(?:async\s*)?(?:function\s*)?|\basync\s+([\w$]+))\s*(?:<[^()]*>)?\($`)

// name describes a variable or field at a place in the file.
func (s *sourceText) name(root, whole string, pos, depth int) origin {
	list := s.names[root]
	for i := sort.Search(len(list), func(i int) bool { return list[i].pos > pos }) - 1; i >= 0 && s.spend(0); i-- {
		a := list[i]
		if a.pos > pos || a.until > 0 && pos > a.until || a.start <= pos && pos < a.end && !a.param {
			continue
		}
		if a.param {
			o := origin{dynamic: true, outside: a.received || fromCaller(root, whole)}
			if o.outside {
				o.raw = laxPath | laxAddress
			}
			if raw, ok := s.passed(a, root, whole); ok {
				o.outside, o.raw = true, o.raw|raw
			}
			if o.outside || a.fn == "" || depth > 3 {
				return o
			}
			return s.given(a, root, o, depth)
		}
		v := s.follow(a.start, a.end, depth+1)
		if a.adds {
			v.dynamic, v.joined, v.own, v.head = true, true, false, ""
		}
		if words := s.code[a.start:a.end]; strings.Contains(words, "argv") || strings.Contains(words, "parse_args") {
			v.outside, v.raw, v.own = false, 0, true
		}
		if whole != root && v.dynamic {
			v.joined, v.head, v.led = false, "", false
		}
		return v
	}
	if shouting.MatchString(root) && len(root) > 1 {
		return origin{own: true}
	}
	if ownRoots[root] {
		if strings.HasPrefix(whole, "process.") || strings.HasPrefix(whole, "os.") || strings.HasPrefix(whole, "import.") || strings.HasPrefix(whole, "__") || strings.HasPrefix(whole, "sys.") {
			return origin{own: true, dynamic: strings.Contains(whole, "argv")}
		}
		return origin{own: true, dynamic: true}
	}
	from := fromCaller(root, whole)
	if from {
		return origin{dynamic: true, outside: true, raw: laxPath | laxAddress}
	}
	return origin{dynamic: true}
}

// fromCaller goes by the usual names for what a tool call or web request
// brings. A whole request object is not an address or a path itself.
func fromCaller(root, whole string) bool {
	return requestRoots[root] && (whole != root || root != "req" && root != "request")
}
