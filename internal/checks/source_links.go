package checks

import (
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Most servers receive a value in one file and use it in another. sourceLinks
// follows a caller's value along the calls between the files of one scan.
type sourceLinks struct {
	files map[string]*sourceText // by path with forward slashes
	defs  map[string][]string    // function name -> the files that define it
}

// handoff is one value passed to a function: a parameter, or a field of it.
type handoff struct {
	name  string
	index int
	field string
}

// lax says what a caller's value was not checked as.
type lax uint8

const (
	laxPath    lax = 1 << iota // it may lead out of the folder
	laxAddress                 // it may lead to any server
)

// pathCheck is a place where a path is compared with a folder, or an address
// with what is allowed.
type pathCheck struct {
	rules lax
	names map[string]bool
	scope [2]int // the function the check is in
}

type functionBody struct {
	name string
	span [2]int
}

// maxLinkedBytes bounds the memory that following values between files takes.
const maxLinkedBytes = 12 << 20

// link reads the source files together, once per scan.
func (ctx *ScanContext) link() {
	ctx.linked = &sourceLinks{files: map[string]*sourceText{}, defs: map[string][]string{}}
	names, total := []string{}, 0
	for name := range ctx.SourceFiles {
		names = append(names, name)
	}
	// Small files first: a huge bundle must not push the server's own code out.
	sort.Slice(names, func(i, j int) bool {
		a, b := len(ctx.SourceFiles[names[i]]), len(ctx.SourceFiles[names[j]])
		return a < b || a == b && names[i] < names[j]
	})
	order := []string{}
	for _, name := range names {
		if content := ctx.SourceFiles[name]; screened(name) && len(content) <= 1<<20 {
			if total += len(content); total > maxLinkedBytes {
				break
			}
			key := filepath.ToSlash(name)
			s := newSourceText(name, content)
			s.path, s.links = key, ctx.linked
			ctx.linked.files[key] = s
			order = append(order, key)
			seen := map[string]bool{}
			for _, body := range s.bodies {
				if body.name != "" && !seen[body.name] {
					seen[body.name] = true
					ctx.linked.defs[body.name] = append(ctx.linked.defs[body.name], key)
				}
			}
		}
	}
	waiting := map[string]bool{}
	for _, key := range order {
		waiting[key] = true
	}
	for round := 0; round < 5 && len(waiting) > 0; round++ {
		changed := map[string]bool{}
		for _, key := range order {
			if waiting[key] {
				ctx.linked.files[key].handOver(changed)
			}
		}
		for key := range changed {
			s := ctx.linked.files[key]
			s.known, s.laxAt = map[[2]int]origin{}, map[[2]int]lax{}
		}
		waiting = changed
	}
}

// everyday methods share their names with functions in any program.
var everydayMethod = map[string]bool{}

func init() {
	for _, name := range strings.Fields("push then catch find filter forEach replace split join test match send json text parse write read open close resolve reject error warn info debug create update delete apply call bind keys values entries includes slice concat reduce some every sort trim toString append insert remove execute query start stop connect") {
		everydayMethod[name] = true
	}
}

// handOver notes what this file passes to functions elsewhere, and to methods.
func (s *sourceText) handOver(changed map[string]bool) {
	local := s.stands()
	for _, m := range s.everyCall() {
		end := s.closing(m[1])
		if end < 0 || end-m[1] < 1 || s.definition(m[2], end) {
			continue
		}
		name := plainName(s.code[m[2]:m[3]])
		last := name[strings.LastIndexByte(name, '.')+1:]
		if len(s.links.defs[last]) == 0 {
			continue
		}
		for _, target := range s.receivers(name, last, local) {
			for index, at := range s.arguments(m[1], end) {
				if key, value := s.keyword(at); key != "" {
					s.pass(target, last+":"+key, 0, value, changed)
					continue
				}
				s.pass(target, last, index, at, changed)
			}
		}
	}
}

func plainName(name string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(name, "?.", ".")), "")
}

// keyword splits a Python argument such as path=value.
func (s *sourceText) keyword(at [2]int) (string, [2]int) {
	if !s.python {
		return "", at
	}
	m := pyKeyword.FindStringSubmatchIndex(s.code[at[0]:at[1]])
	if m == nil {
		return "", at
	}
	return s.code[at[0]+m[2] : at[0]+m[3]], [2]int{at[0] + m[1] - 1, at[1]}
}

var pyKeyword = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=[^=]`)

// receivers finds the files whose function a call may go to. Python code often
// has a tool and the method behind it under one name, so a few are allowed.
func (s *sourceText) receivers(name, last string, local map[string]string) []*sourceText {
	if !s.python {
		if t := s.receiver(name, last, local); t != nil {
			return []*sourceText{t}
		}
		return nil
	}
	root, _, chained := strings.Cut(name, ".")
	from, imported := local[root]
	if everydayMethod[last] || len(last) < 4 || !chained && !imported || root == "self" && s.named[last] != [2]int{} {
		return nil
	}
	out := []*sourceText{}
	for _, f := range s.links.defs[last] {
		t := s.links.files[f]
		if f == s.path || !t.python || t.stub(last) {
			continue
		}
		if imported { // from .files import save_file
			parts := strings.Split(strings.Trim(from, "."), ".")
			stem := strings.TrimSuffix(path.Base(f), ".py")
			for _, part := range parts {
				if part == stem || stem == "__init__" && part == path.Base(path.Dir(f)) {
					return []*sourceText{t}
				}
			}
		}
		out = append(out, t)
	}
	if len(out) > 3 {
		return nil
	}
	return out
}

// stub reports a method that only describes itself, as in a Protocol.
func (s *sourceText) stub(name string) bool {
	body := s.named[name]
	end := s.closing(body[0])
	if end < 0 || end >= body[1] {
		return false
	}
	_, rest, _ := strings.Cut(s.code[end:body[1]], ":")
	return strings.Trim(rest, " \t\r\n.\"'") == "" || strings.TrimSpace(rest) == "pass"
}

// receiver finds the file whose function a call goes to, if that is clear.
func (s *sourceText) receiver(name, last string, local map[string]string) *sourceText {
	root, _, chained := strings.Cut(name, ".")
	from, imported := local[root]
	files := s.links.defs[last]
	if imported && strings.HasPrefix(from, ".") && !s.python {
		spec := from
		if !chained {
			spec = strings.TrimSuffix(from, "."+last)
		}
		if t := s.neighbour(spec); t != nil {
			for _, f := range files {
				if f == t.path {
					return t
				}
			}
		}
	} else if imported && !s.python {
		return nil
	}
	if len(files) != 1 || everydayMethod[last] || len(last) < 4 || !chained && !imported {
		return nil
	}
	return s.links.files[files[0]]
}

// neighbour finds the file that a relative import names.
func (s *sourceText) neighbour(spec string) *sourceText {
	if s.links == nil {
		return nil
	}
	base := path.Join(path.Dir(s.path), spec)
	stem := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(base, ".js"), ".mjs"), ".cjs")
	for _, name := range []string{base, stem + ".ts", stem + ".tsx", stem + ".mts", stem + ".cts", base + ".js", base + ".mjs", base + ".cjs", base + ".ts", base + "/index.js", base + "/index.ts"} {
		if t := s.links.files[name]; t != nil {
			return t
		}
	}
	return nil
}

func (s *sourceText) pass(target *sourceText, name string, index int, at [2]int, changed map[string]bool) {
	give := func(field string, raw lax) {
		key := handoff{name, index, field}
		old, ok := target.handed[key]
		if ok && old|raw == old {
			return
		}
		if target.handed == nil {
			target.handed = map[handoff]lax{}
		}
		target.handed[key] = old | raw
		changed[target.path] = true
	}
	text := s.code[at[0]:at[1]]
	if trimmed := strings.TrimSpace(text); strings.HasPrefix(trimmed, "{") && !s.python {
		open := at[0] + strings.IndexByte(text, '{')
		end := s.closing(open + 1)
		if end < 0 || end > at[1] {
			return
		}
		for _, f := range s.arguments(open+1, end) {
			field := s.code[f[0]:f[1]]
			key := nameOnly.FindString(field)
			from := f
			if strings.HasPrefix(strings.TrimSpace(field), "...") {
				key = ""
			} else if colon := strings.IndexByte(field, ':'); colon >= 0 {
				from[0] += colon + 1
			}
			if o := s.from(from[0], from[1]); o.outside {
				give(key, s.lax(o, from))
			}
		}
		return
	}
	if o := s.from(at[0], at[1]); o.outside {
		give("", s.lax(o, at))
		return
	}
	// an object whose fields came from elsewhere is passed on whole
	root := strings.TrimSpace(text)
	if nameOnly.FindString(root) != root || root == "" {
		return
	}
	list := s.names[root]
	for i := len(list) - 1; i >= 0; i-- {
		if a := list[i]; a.pos < at[0] && a.param && (a.until == 0 || at[0] < a.until) {
			for key, raw := range s.handed {
				if key.name == a.fn+a.method && key.index == a.index && key.field != "" {
					give(key.field, raw)
				}
			}
			return
		}
	}
}

// passed reports whether a caller's value reaches this parameter, and what it
// was not checked as.
func (s *sourceText) passed(a assigned, root, whole string) (raw lax, ok bool) {
	if len(s.handed) == 0 || a.fn+a.method == "" {
		return 0, false
	}
	fields := []string{""}
	if a.field != "" {
		fields = append(fields, a.field)
	} else if whole != root {
		field, _, _ := strings.Cut(whole[len(root)+1:], ".")
		fields = append(fields, field)
	}
	for _, field := range fields {
		if r, found := s.handed[handoff{a.fn + a.method, a.index, field}]; found {
			raw, ok = raw|r, true
		}
	}
	if s.python {
		if r, found := s.handed[handoff{a.fn + a.method + ":" + root, 0, ""}]; found {
			raw, ok = raw|r, true
		}
	}
	return raw, ok
}

// stands returns what the imported names in this file stand for.
func (s *sourceText) stands() map[string]string {
	if s.local == nil {
		s.local = s.imports()
	}
	return s.local
}

// across follows a name into the file it is imported from, so that a helper
// such as execAsync counts as what it is.
func (s *sourceText) across(name string) string {
	at := strings.LastIndexByte(name, '.')
	if at <= 0 || !strings.HasPrefix(name, ".") {
		return name
	}
	if t := s.neighbour(name[:at]); t != nil && t != s {
		if full := t.stands()[name[at+1:]]; strings.HasPrefix(full, "child_process.") || strings.HasPrefix(full, "fs.") {
			return full
		}
	}
	return name
}

// shadowed reports that a short name, as in minified code, means something
// else at this place than what was imported under it.
func (s *sourceText) shadowed(name string, pos int) bool {
	if len(name) > 2 {
		return false
	}
	for _, a := range s.names[name] {
		if a.param {
			if a.pos <= pos && pos < a.until {
				return true
			}
			continue
		}
		block := int(s.within[a.pos-1])
		if block < 0 || block > pos || int(s.pair[block]) < pos {
			continue
		}
		value := s.content[a.start:a.end]
		if maker, _, called := strings.Cut(value, "("); called && (strings.HasSuffix(strings.TrimSpace(maker), "require") || s.local[strings.TrimSpace(maker)] == "util.promisify") {
			continue
		}
		return true
	}
	return false
}

var (
	comparesPath  = regexp.MustCompile(`(?i)\bstartswith\s*\(\s*[^\s"'` + "`" + `)]|\brelative_to\s*\(|\bis_relative_to\s*\(|\bcommonpath\s*\(`)
	keepsName     = regexp.MustCompile(`\bbasename\s*\(|\bsecure_filename\s*\(`)
	checksAddress = regexp.MustCompile(`(?i)\b(?:is|check|validate|assert|ensure|allowed?|verify|guard|block|reject|resolve|sanitize|safe|parse)_?\w*(?:url|uri|host|address|ip|ssrf|private|public|internal|external|domain|origin|endpoint)\w*\s*\(`)
	hostPart      = regexp.MustCompile(`(?i)\bhost(?:name)?\b|\bprotocol\b.*\bhost|ipaddress|gethostbyname|getaddrinfo|\blookup\s*\(`)
	comparesHost  = regexp.MustCompile(`(?i)127\.|169\.254|192\.168|localhost|loopback|is_?private|allow(?:ed)?_?\w*(?:host|domain|origin|url|list)|\.(?:has|includes|endsWith|endswith)\s*\(`)
	calledName    = regexp.MustCompile(`([\w$]+)\s*\($`)
)

// loose reports a path from a caller that nothing keeps inside a folder.
func (s *sourceText) loose(at [2]int) bool {
	o := s.from(at[0], at[1])
	return o.outside && s.lax(o, at)&laxPath != 0
}

// reached describes a value whose brackets hold something from a caller.
func (s *sourceText) reached(at [2]int) origin {
	o := s.from(at[0], at[1])
	if o.raw == 0 {
		o.raw = laxPath | laxAddress
	}
	return o
}

// lax takes away from o what this value, or what it is made from, is checked as.
func (s *sourceText) lax(o origin, at [2]int) lax {
	if o.raw == 0 {
		return 0
	}
	v, ok := s.laxAt[at]
	if !ok {
		if s.laxAt == nil {
			s.laxAt = map[[2]int]lax{}
		}
		s.laxAt[at] = laxPath | laxAddress
		names := map[string][]int{}
		v = (laxPath | laxAddress) &^ s.trace(at, 0, names)
		if v != 0 && len(names) > 0 {
			s.findChecks()
			for _, c := range s.checks {
				if v&c.rules == 0 {
					continue
				}
				for name := range c.names {
					for _, pos := range names[name] {
						if c.scope[0] <= pos && pos <= c.scope[1] {
							v &^= c.rules
						}
					}
				}
			}
		}
		s.laxAt[at] = v
	}
	return o.raw & v
}

// trace collects the names a value is made from, and reports what it is safe
// as because of the function that makes it.
func (s *sourceText) trace(at [2]int, depth int, names map[string][]int) (safe lax) {
	once := "@" + strconv.Itoa(at[0]) + ":" + strconv.Itoa(at[1])
	if depth > 4 || names[once] != nil || at[1]-at[0] > 2000 || !s.spend(at[1]-at[0]) {
		return 0
	}
	names[once] = []int{at[0]}
	code := s.code[at[0]:at[1]]
	for _, m := range madeSafe.FindAllStringIndex(code, -1) {
		if s.vouches(code[:m[1]], laxPath, 0) {
			safe |= laxPath
		}
	}
	for _, m := range checksAddress.FindAllStringIndex(code, -1) {
		if s.vouches(code[:m[1]], laxAddress, 0) {
			safe |= laxAddress
		}
	}
	if noDots.MatchString(s.content[at[0]:at[1]]) {
		safe |= laxPath
	}
	for _, word := range s.words(at) {
		root, _, _ := strings.Cut(word.name, ".")
		if !s.name(root, word.name, word.pos, 1).dynamic {
			continue
		}
		mark := s.declared(root, word.pos)
		names[word.name+mark] = append(names[word.name+mark], word.pos)
		if !requestRoots[root] && root != word.name {
			names[root+mark] = append(names[root+mark], word.pos)
		}
		list := s.names[root]
		for i := len(list) - 1; i >= 0; i-- {
			a := list[i]
			if a.pos > word.pos || a.until > 0 && word.pos > a.until || a.start < word.pos && word.pos < a.end {
				continue
			}
			if !a.param {
				safe |= s.trace([2]int{a.start, a.end}, depth+1, names)
			}
			break
		}
	}
	return safe
}

// declared tells variables of the same name apart by where they were made.
func (s *sourceText) declared(root string, pos int) string {
	list := s.names[root]
	for i := sort.Search(len(list), func(i int) bool { return list[i].pos > pos }) - 1; i >= 0; i-- {
		if a := list[i]; (a.until == 0 || pos <= a.until) && (a.start >= pos || pos >= a.end) {
			return "#" + strconv.Itoa(a.pos)
		}
	}
	return ""
}

type word struct {
	name string
	pos  int
}

// words lists the variables and fields written in code[start:end].
func (s *sourceText) words(at [2]int) []word {
	out := []word{}
	code := s.code[at[0]:at[1]]
	add := func(name string, pos int) {
		root, _, _ := strings.Cut(name, ".")
		if name != "" && !plainWords[name] && !ownRoots[root] && !(requestRoots[root] && wholeRequest.MatchString(name)) {
			out = append(out, word{name, pos})
		}
	}
	for _, m := range pathName.FindAllStringIndex(code, -1) {
		if m[0] > 0 && code[m[0]-1] == '.' {
			continue
		}
		name := plainName(code[m[0]:m[1]])
		if strings.HasPrefix(strings.TrimLeft(code[m[1]:], " \t\r\n"), "(") {
			name = name[:max(0, strings.LastIndexByte(name, '.'))]
		}
		add(name, at[0]+m[0])
	}
	if s.python {
		for i := sort.Search(len(s.texts), func(i int) bool { return s.texts[i].start >= at[0] }); i < len(s.texts) && s.texts[i].end <= at[1]; i++ {
			for _, part := range s.texts[i].parts {
				add(plainName(pathName.FindString(part)), s.texts[i].start)
			}
		}
	}
	return out
}

// findChecks notes every place that compares a path with a folder.
func (s *sourceText) findChecks() {
	if s.checked {
		return
	}
	s.checked = true
	note := func(rules lax, from, to int) {
		names := map[string]bool{}
		for _, w := range s.words([2]int{from, to}) {
			root, _, _ := strings.Cut(w.name, ".")
			names[w.name+s.declared(root, w.pos)] = true
			list := s.names[root]
			for i := len(list) - 1; i >= 0; i-- { // rel = relative(root, file); if rel starts with ..
				if a := list[i]; a.pos < from && !a.param && a.end-a.start < 400 {
					for _, made := range s.words([2]int{a.start, a.end}) {
						from, _, _ := strings.Cut(made.name, ".")
						names[made.name+s.declared(from, made.pos)] = true
					}
					break
				}
			}
		}
		if len(names) > 0 {
			s.checks = append(s.checks, pathCheck{rules, names, s.scope(from)})
		}
	}
	around := func(m []int) (int, int) {
		from, to := m[0], m[1]
		for from > 0 && m[0]-from < 300 && strings.IndexByte("\n;{}", s.code[from-1]) < 0 {
			from--
		}
		for to < len(s.code) && to-m[1] < 300 && strings.IndexByte("\n;{}", s.code[to]) < 0 {
			to++
		}
		return from, to
	}
	for _, call := range s.everyCall() {
		m := []int{call[2] + strings.LastIndexByte(s.code[call[2]:call[3]], '.') + 1, call[1]}
		for rule, pattern := range map[lax]*regexp.Regexp{laxPath: staysHome, laxAddress: checksAddress} {
			if pattern.MatchString(s.code[m[0]:min(len(s.code), m[1]+20)]) && s.vouches(s.code[m[0]:m[1]], rule, 0) {
				from, to := around(m)
				note(rule, from, to)
			}
		}
	}
	for at := strings.Index(s.content, ".."); at >= 0; {
		if from := max(0, at-60); noDots.MatchString(s.content[from:min(len(s.content), at+20)]) {
			from, to := around([]int{at, at + 2})
			note(laxPath, from, to)
		}
		next := strings.Index(s.content[at+2:], "..")
		if next < 0 {
			break
		}
		at += 2 + next
	}
	// any function that makes such a comparison checks what it is given
	for _, m := range s.everyCall() {
		name := plainName(s.code[m[2]:m[3]])
		body, in := s.function(name[strings.LastIndexByte(name, '.')+1:])
		if in == nil || body[1]-body[0] > 2500 {
			continue
		}
		if end := s.closing(m[1]); end > 0 && !s.definition(m[2], end) {
			if rules := in.compares(body); rules != 0 {
				note(rules, m[1], end)
			}
		}
	}
}

func (s *sourceText) compares(body [2]int) (rules lax) {
	if rules, ok := s.compared[body]; ok {
		return rules
	}
	defer func() {
		if s.compared == nil {
			s.compared = map[[2]int]lax{}
		}
		s.compared[body] = rules
	}()
	if comparesPath.MatchString(s.code[body[0]:body[1]]) || noDots.MatchString(s.content[body[0]:body[1]]) {
		rules |= laxPath
	}
	if text := s.content[body[0]:body[1]]; hostPart.MatchString(text) && comparesHost.MatchString(text) {
		rules |= laxAddress
	}
	// or it hands the check to a helper such as path_is_within(base, file)
	calls := s.everyCall()
	for i := sort.Search(len(calls), func(i int) bool { return calls[i][2] > body[0] }); i < len(calls) && calls[i][1] < body[1]; i++ {
		name := plainName(s.code[calls[i][2]:calls[i][3]])
		name = name[strings.LastIndexByte(name, '.')+1:]
		if !checkingName.MatchString(name) {
			continue
		}
		if inner, in := s.function(name); in != nil && inner != body && inner[1]-inner[0] < 2500 && comparesPath.MatchString(in.code[inner[0]:inner[1]]) {
			rules |= laxPath
		}
	}
	return rules
}

var checkingName = regexp.MustCompile(`(?i)within|inside|contain|allowed|(?:is|valid|check|assert|ensure|safe|confine)\w*(?:path|dir|root|folder)|(?:path|dir|root|folder)\w*(?:is|valid|check|safe)`)

// vouches looks inside a function whose name promises a check, if its code is
// here. A name alone is believed only when the code is not.
func (s *sourceText) vouches(call string, rule lax, depth int) bool {
	m := calledName.FindStringSubmatch(call)
	if m == nil {
		return true
	}
	body, in := s.function(m[1])
	if in == nil || in.compares(body)&rule != 0 || rule == laxPath && keepsName.MatchString(in.code[body[0]:body[1]]) {
		return true
	}
	if depth > 2 {
		return false
	}
	code := in.code[body[0]:body[1]]
	for _, pattern := range []*regexp.Regexp{staysHome, madeSafe, checksAddress} {
		for _, at := range pattern.FindAllStringIndex(code, -1) {
			if inner := calledName.FindStringSubmatch(code[:at[1]]); inner != nil && inner[1] != m[1] && in.vouches(code[:at[1]], rule, depth+1) {
				return true
			}
		}
	}
	return false
}

// function finds the body of a function in this file or, if only one other
// file has one of that name, there.
func (s *sourceText) function(name string) ([2]int, *sourceText) {
	if body, ok := s.named[name]; ok && name != "" {
		return body, s
	}
	if s.links != nil && len(name) > 3 && !everydayMethod[name] {
		if files := s.links.defs[name]; len(files) == 1 && files[0] != s.path {
			t := s.links.files[files[0]]
			return t.named[name], t
		}
	}
	return [2]int{}, nil
}

// scope returns the innermost function around pos, or the whole file.
func (s *sourceText) scope(pos int) [2]int {
	best := [2]int{0, len(s.code)}
	for _, body := range s.bodies {
		if body.span[0] <= pos && pos <= body.span[1] && body.span[1]-body.span[0] < best[1]-best[0] {
			best = body.span
		}
	}
	return best
}

// shellLists finds ["sh", "-c", command] with a caller's command, whichever
// function it is given to.
func (s *sourceText) shellLists() []int {
	out := []int{}
	for _, t := range s.texts {
		if t.value != "-c" && !shellFlags.MatchString(t.value) {
			continue
		}
		open := int(s.within[t.start])
		if open < 0 || s.code[open] != '[' || s.pair[open] < 0 {
			continue
		}
		items := s.arguments(open+1, int(s.pair[open]))
		for i, item := range items {
			if i == 0 || i+1 >= len(items) || t.start < item[0] || t.end > item[1] {
				continue
			}
			before := strings.Trim(strings.TrimSpace(s.content[items[i-1][0]:items[i-1][1]]), "\"'`")
			if (shellNames.MatchString(before) || shellVariable.MatchString(before)) && s.from(items[i+1][0], items[i+1][1]).outside {
				out = append(out, t.start)
			}
		}
	}
	return out
}

// one check on a part of a request says nothing about its other parts
var wholeRequest = regexp.MustCompile(`^[\w$]+$|\.(?:params|arguments|args|input|body|query)$`)

var shellVariable = regexp.MustCompile(`(?i)^[\w.]*shell\w*$`)
