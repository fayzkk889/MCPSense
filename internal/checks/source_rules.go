package checks

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// sourceHit is one place in a source file worth a look.
type sourceHit struct {
	line int
	kind string
}

const (
	hitShell   = "shell"   // an unknown value is run by a shell
	hitBuilt   = "built"   // an unknown value is put into a longer shell command
	hitEval    = "eval"    // an unknown value is run as code
	hitRequest = "request" // an address from a tool call is requested
	hitAddress = "address" // an address of unknown origin is requested
	hitText    = "text"    // text of unknown origin is run as code
	hitPath    = "path"    // a path from a tool call reaches the file system
	hitSecret  = "secret"  // a fixed path climbs to sensitive files
	hitQuery   = "query"   // text from a tool call is put into a database query
)

// sourceHits screens one JavaScript, TypeScript or Python file, once per scan.
func (ctx *ScanContext) sourceHits(path, content string) []sourceHit {
	if hits, ok := ctx.screened[path]; ok {
		return hits
	}
	if ctx.linked == nil {
		ctx.link()
	}
	s := ctx.linked.files[filepath.ToSlash(path)]
	if s == nil {
		s = newSourceText(path, content)
	}
	hits := s.screen()
	if ctx.isTest(path) { // a test may evaluate or call whatever it likes
		kept := []sourceHit{}
		for _, h := range hits {
			if h.kind != hitEval && h.kind != hitText {
				kept = append(kept, h)
			}
		}
		hits = kept
	}
	s.known, s.laxAt, s.called = map[[2]int]origin{}, nil, nil // no longer needed
	if ctx.screened == nil {
		ctx.screened = map[string][]sourceHit{}
	}
	ctx.screened[path] = hits
	return hits
}

func screened(path string) bool { return isJavaScript(path) || isPython(path) }

var (
	jsImport      = regexp.MustCompile(`\bimport\b\s*(?:type\s+)?(?:([\w$]+)\s*,?\s*)?(?:\*\s*as\s+([\w$]+)|\{([^{}]*)\})?\s*from\s*["']([^"'\n]+)["']`)
	jsRequire     = regexp.MustCompile(`\b(?:const|let|var)\s+(?:([\w$]+)|\{([^{}]*)\})\s*=\s*(?:[\w$.]*__(?:importStar|importDefault|toESM)\w*\s*\(\s*)?(?:await\s+import|require)\s*\(\s*["']([^"'\n]+)["']\s*\)`)
	jsInline      = regexp.MustCompile(`\brequire\s*\(\s*["'](?:node:)?(child_process|https?|fs|axios|got)["']\s*\)\s*\.\s*(\w+)\s*\(`)
	jsPromised    = regexp.MustCompile(`([\w$]+)\s*=\s*([\w$]+(?:\s*\.\s*[\w$]+)*)\s*\(\s*([\w$.]+)\s*\)`)
	indirectEval  = regexp.MustCompile(`\(\s*[\w$]+\s*,\s*eval\s*\)\s*\(`)
	asyncMaker    = regexp.MustCompile(`([\w$]+)\s*=\s*(?:Object\s*\.\s*getPrototypeOf\s*\(\s*(?:async\s+)?function\b[^;\n]{0,40}\)|\(\s*(?:async\s*)?(?:function\b[^;\n]{0,40}|\(\s*\)\s*=>\s*\{\s*\})\s*\))\s*\.\s*constructor`)
	ssh2Import    = regexp.MustCompile(`(?:from|require\()\s*["']ssh2["']`)
	browserImport = regexp.MustCompile(`(?:from|require\(|import)\s*["']?[@\w/-]*(?:playwright|puppeteer)`)
	jsRenamed     = regexp.MustCompile(`([\w$]+)\s*(?:as\s+|:\s*)?([\w$]+)?`)
	pyImport      = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+(\w+))?`)
	pyFrom        = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n]+)`)
	pyClient      = regexp.MustCompile(`\b(?:(\w+)[ \t]*=[ \t]*|with[ \t]+)(?:httpx\.(?:Async)?Client|aiohttp\.ClientSession|requests\.Session)[ \t]*\(`)
	pyClientAs    = regexp.MustCompile(`(?:httpx\.(?:Async)?Client|aiohttp\.ClientSession|requests\.Session)[ \t]*\([^\n]*\)[ \t]*as[ \t]+(\w+)`)
	jsShellOn     = regexp.MustCompile(`\bshell\s*:\s*(?:true\b|["'])`)
	shellNames    = regexp.MustCompile(`(?i)^(?:.*[/\\])?(?:sh|bash|zsh|dash|ksh|fish|cmd|powershell|pwsh)(?:\.exe)?$`)
	shellFlags    = regexp.MustCompile(`(?i)^(?:-[a-z]*c|/c|/k|-command)$`)
	fixedHost     = regexp.MustCompile(`(?i)^(?:https?|wss?)://(?:localhost|127\.0\.0\.1|\[::1\]|[^/\s:@]+\.[^/\s:@.]+(?:[/:?#]|$))`)
	schemeOnly    = regexp.MustCompile(`(?i)^(?:https?|wss?)?:?/{0,2}[^/]*$`)
	staysHome     = regexp.MustCompile(`(?i)\bstartswith\s*\(\s*[^\s"'` + "`" + `)]|\brelative_to\s*\(|\bis_relative_to\s*\(|\bcommonpath\s*\(|\b(?:is|check|validate|assert|ensure|allowed|confine|contain|verify|guard)\w*(?:path|file|root|dir|inside|within)\w*\s*\(`)
	madeSafe      = regexp.MustCompile(`(?i)\bbasename\s*\(|\bsecure_filename\s*\(|\b(?:validate|assert|ensure|check|confine|resolve|safe|sanitize)\w*(?:path|file|name|root|dir|inside|within)\w*\s*\(`)
	noDots        = regexp.MustCompile(`(?:includes|contains|indexOf|startsWith|startswith|test|match|replace|replaceAll|search)\s*\(\s*[/"'][^"'\n]{0,6}\.\.|["']\.\.["']\s+(?:not\s+)?in\b`)
	sqlStart      = regexp.MustCompile(`(?is)^\s*(?:select\b.*\bfrom\b|insert\s+into\b|update\b.*\bset\b|delete\s+from\b|drop\s+\w+|alter\s+table\b|create\s+\w+|replace\s+into\b|with\b.*\bas\b)`)
	beforeMethod  = regexp.MustCompile(`(?:^|[{};,\n]|\b(?:async|public|private|protected|static|override|get|set)\b)\s*$`)
	returnType    = regexp.MustCompile(`^:\s*[\w$<>\[\]|&.,\s]+\{`)
	comparison    = regexp.MustCompile(`(?:includes|contains|indexOf|test|match|startsWith|endsWith|replace|replaceAll|===?|!==?)\s*\(?\s*$`)
	secretPath    = regexp.MustCompile(`(?i)(?:\.\.[/\\]){1,}(?:[^"'\n]*[/\\])?(?:etc[/\\](?:passwd|shadow|sudoers)|\.ssh\b|\.aws\b|\.kube\b|id_rsa|windows[/\\]system32|win\.ini)|%2e%2e(?:%2f|%5c|/)|%252e%252e`)
)

var fileCalls = map[string]bool{}

func init() {
	for _, name := range strings.Fields("readFile readFileSync writeFile writeFileSync appendFile appendFileSync createReadStream createWriteStream cp cpSync opendir mkdir mkdirSync unlink unlinkSync rm rmSync rmdir rmdirSync readdir readdirSync rename renameSync copyFile copyFileSync open openSync") {
		fileCalls["fs."+name] = true
	}
	for _, name := range strings.Fields("open io.open os.remove os.unlink os.rename os.listdir os.rmdir shutil.rmtree shutil.copy shutil.move aiofiles.open os.replace os.makedirs shutil.copy2 shutil.copyfile shutil.copytree openpyxl.load_workbook pandas.read_csv pandas.read_excel zipfile.ZipFile tarfile.open PIL.Image.open send_file flask.send_file FileResponse fastapi.responses.FileResponse starlette.responses.FileResponse") {
		fileCalls["py."+name] = true
	}
}

// screen looks at every call in the file.
func (s *sourceText) screen() []sourceHit {
	hits := []sourceHit{}
	seen := map[sourceHit]bool{}
	add := func(pos int, kind string) {
		h := sourceHit{s.line(pos), kind}
		if !seen[h] {
			seen[h] = true
			hits = append(hits, h)
		}
	}
	for _, t := range s.texts {
		if secretPath.MatchString(t.value) && !(s.python && strings.HasPrefix(s.content[t.start:], `"""`)) {
			if before := s.content[max(0, t.start-40):t.start]; !comparison.MatchString(before) {
				add(t.start, hitSecret)
			}
		}
	}
	if !s.python {
		for _, m := range indirectEval.FindAllStringIndex(s.code, -1) {
			if end := s.closing(m[1]); end > 0 && s.from(m[1], end).unknown() {
				add(m[0], map[bool]string{true: hitEval, false: hitText}[s.from(m[1], end).outside])
			}
		}
	}
	local := s.stands()
	online := network.MatchString(s.content)
	for _, m := range s.everyCall() {
		start := m[2]
		name := strings.Join(strings.Fields(strings.ReplaceAll(s.code[m[2]:m[3]], "?.", ".")), "")
		if start > 0 && (s.code[start-1] == '.' || wordByte(s.code[start-1])) {
			if inline := s.code[max(0, start-1):start]; inline != "." {
				continue
			}
		}
		end := s.closing(m[1])
		if end < 0 {
			continue
		}
		args := s.arguments(m[1], end)
		if s.python && strings.Contains(name, ".") && pathReads.MatchString(name[strings.LastIndexByte(name, '.'):]+"(") {
			root, _, _ := strings.Cut(name, ".") // p = Path(name); p.read_text()
			if at := [2]int{start, start + len(root)}; s.touched(at) && s.lax(s.reached(at), at)&laxPath != 0 {
				add(start, hitPath)
				continue
			}
		}
		if s.python && start > 1 && s.code[start-1] == '.' && pathReads.MatchString("."+name+"(") { // (root / name).read_text()
			if at := s.group(start - 1); at[1] > 0 && s.touched(at) && s.lax(s.reached(at), at)&laxPath != 0 {
				add(start, hitPath)
				continue
			}
		}
		if len(args) == 0 {
			continue
		}
		canonical := name
		root, rest, chained := strings.Cut(name, ".")
		if full, ok := local[root]; ok && !s.shadowed(root, start) {
			canonical = full
			if chained {
				canonical += "." + strings.TrimPrefix(rest, "default.")
			}
		}
		canonical = s.across(canonical)
		if start > 0 && s.code[start-1] == '.' {
			canonical = "?." + name
			if full, ok := local["@"+name]; ok && strings.HasSuffix(strings.TrimRight(s.code[:start-1], " \t\r\n"), ")") {
				canonical = full
			}
		}
		before := strings.TrimRight(s.code[max(0, start-24):start], " \t")
		if s.definition(start, end) {
			continue
		}
		if kind := s.shell(canonical, args); kind != "" {
			add(start, kind)
			continue
		}
		if s.leaks(canonical, name, args, online) {
			add(start, hitLeak) // and look on, as the address can be a problem too
		}
		if s.loads(canonical, args) {
			add(start, hitLoad)
			continue
		}
		if s.python && canonical == "pathlib.Path" && pathReads.MatchString(s.code[end+1:min(len(s.code), end+60)]) && s.touched([2]int{m[1], end}) && s.lax(s.reached([2]int{m[1], end}), [2]int{m[1], end})&laxPath != 0 {
			add(start, hitPath)
			continue
		}
		if kind := s.evaluates(canonical, before, args); kind != "" {
			add(start, kind)
			continue
		}
		if kind := s.requests(canonical, args); kind != "" {
			add(start, kind)
			continue
		}
		if s.opensFile(canonical, args) {
			add(start, hitPath)
			continue
		}
		if s.queries(name, args) {
			add(start, hitQuery)
		}
	}
	for _, pos := range s.shellLists() {
		if h := s.line(pos); !seen[sourceHit{h, hitShell}] {
			add(pos, hitBuilt)
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].line < hits[j].line })
	return hits
}

// group returns what is inside plain brackets, not those of a call, before i.
func (s *sourceText) group(i int) [2]int {
	for i > 0 && strings.IndexByte(" \t\r\n", s.code[i-1]) >= 0 {
		i--
	}
	if i == 0 || s.code[i-1] != ')' {
		return [2]int{}
	}
	for open := i - 2; open >= 0 && i-open < 400; open-- {
		if s.code[open] == '(' && int(s.pair[open]) == i-1 {
			if from, to := s.nameBefore(open); from < to && !plainWords[s.code[from:to]] && s.code[from:to] != "with" {
				return [2]int{}
			}
			return [2]int{open + 1, i - 1}
		}
	}
	return [2]int{}
}

func (s *sourceText) definition(start, end int) bool {
	before := strings.TrimRight(s.code[max(0, start-24):start], " \t*")
	return strings.HasSuffix(before, "function") || strings.HasSuffix(before, "def") || s.declares(start, end)
}

// declares reports a method definition, which looks like a call.
func (s *sourceText) declares(start, end int) bool {
	if s.python {
		return false
	}
	after := strings.TrimLeft(s.code[end+1:min(len(s.code), end+200)], " \t\r\n")
	if strings.HasPrefix(after, "{") {
		return true
	}
	if !strings.HasPrefix(after, ":") {
		return false
	}
	return beforeMethod.MatchString(s.code[max(0, start-40):start]) && returnType.MatchString(after)
}

// imports maps names in this file to what they stand for.
func (s *sourceText) imports() map[string]string {
	local := map[string]string{}
	live := func(at int) bool { return at < len(s.code) && s.code[at] != ' ' }
	if s.python {
		for _, m := range pyImport.FindAllStringSubmatch(s.code, -1) {
			if m[2] != "" {
				local[m[2]] = m[1]
			}
		}
		for _, m := range pyFrom.FindAllStringSubmatch(s.code, -1) {
			for _, item := range strings.Split(strings.Trim(m[2], "()"), ",") {
				words := strings.Fields(item)
				if len(words) == 0 {
					continue
				}
				local[words[len(words)-1]] = m[1] + "." + words[0]
			}
		}
		for _, pattern := range []*regexp.Regexp{pyClient, pyClientAs} {
			for _, m := range pattern.FindAllStringSubmatch(s.code, -1) {
				if m[1] != "" {
					local[m[1]] = "httpx"
				}
			}
		}
		return local
	}
	fields := func(list, module string) {
		for _, item := range strings.Split(list, ",") {
			if m := jsRenamed.FindStringSubmatch(strings.TrimPrefix(strings.TrimSpace(item), "type ")); m != nil {
				name := m[2]
				if name == "" {
					name = m[1]
				}
				local[name] = module + "." + m[1]
			}
		}
	}
	module := func(name string) string {
		name = strings.TrimPrefix(name, "node:")
		if name == "fs/promises" || name == "fs-extra" || name == "graceful-fs" {
			return "fs"
		}
		return name
	}
	for _, m := range jsImport.FindAllStringSubmatchIndex(s.content, -1) {
		if !live(m[0]) {
			continue
		}
		from := module(s.content[m[8]:m[9]])
		for _, g := range []int{2, 4} {
			if m[g] >= 0 {
				local[s.content[m[g]:m[g+1]]] = from
			}
		}
		if m[6] >= 0 {
			fields(s.content[m[6]:m[7]], from)
		}
	}
	for _, m := range jsRequire.FindAllStringSubmatchIndex(s.content, -1) {
		if !live(m[0]) {
			continue
		}
		from := module(s.content[m[6]:m[7]])
		if m[2] >= 0 {
			local[s.content[m[2]:m[3]]] = from
		} else {
			fields(s.content[m[4]:m[5]], from)
		}
	}
	has := func(word string) bool { return strings.Contains(s.content, word) }
	for _, m := range jsInline.FindAllStringSubmatchIndex(s.content, -1) {
		if live(m[0]) {
			name := s.content[m[4]:m[5]]
			local["@"+name] = s.content[m[2]:m[3]] + "." + name
		}
	}
	for alias, full := range local { // import { promises as fs } from "fs"
		if full == "fs.promises" || full == "fs.default" {
			local[alias] = "fs"
		}
	}
	if has("eval") {
		for _, m := range evalAlias.FindAllStringSubmatch(s.code, -1) {
			local[m[1]] = "eval"
		}
	}
	for at, next := 0, 0; ; at = next { // look only around the word
		found := strings.Index(s.code[at:], "constructor")
		if found < 0 {
			break
		}
		next = at + found + len("constructor")
		if m := asyncMaker.FindStringSubmatch(s.code[max(0, next-200):next]); m != nil {
			local[m[1]] = "Function"
		}
	}
	if !has("promisify") {
		return local
	}
	for _, m := range jsPromised.FindAllStringSubmatch(s.code, -1) {
		if maker := m[2]; maker != "promisify" && !strings.HasSuffix(maker, ".promisify") && local[maker] != "util.promisify" {
			continue
		}
		root, rest, _ := strings.Cut(m[3], ".")
		if full, ok := local[root]; ok {
			local[m[1]] = strings.TrimSuffix(full+"."+rest, ".")
		}
	}
	return local
}

// unknown reports a value that may come from someone else.
func (o origin) unknown() bool { return o.dynamic && !o.own }

func (s *sourceText) shell(name string, args [][2]int) string {
	judge := func(o origin) string {
		switch {
		case !o.dynamic:
			return ""
		case o.joined:
			return hitBuilt
		}
		return hitShell
	}
	whole := s.code[args[0][0]:args[len(args)-1][1]]
	if s.python && strings.HasSuffix(name, ".exec_command") || !s.python && len(args) > 1 && strings.HasSuffix(name, ".exec") && ssh2Import.MatchString(s.content) {
		return judge(s.from(args[0][0], args[0][1])) // a shell on another computer
	}
	switch name {
	case "child_process.exec", "child_process.execSync", "execa.execaCommand", "execa.execaCommandSync", "shelljs.exec",
		"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell":
		return judge(s.from(args[0][0], args[0][1]))
	case "child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync", "execa.execa", "execa.execaSync", "execa",
		"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call", "asyncio.create_subprocess_exec":
	default:
		return ""
	}
	on := !s.python && jsShellOn.MatchString(whole) || s.python && (pythonShellFlag.MatchString(whole) || strings.Contains(whole, "**") && pyOptions.MatchString(s.content))
	if on {
		kind := judge(s.from(args[0][0], args[0][1]))
		if kind != hitBuilt && !s.python && len(args) > 1 && strings.HasPrefix(strings.TrimSpace(s.code[args[1][0]:args[1][1]]), "[") {
			if o := s.from(args[1][0], args[1][1]); o.dynamic {
				return hitBuilt // a shell joins the arguments into one line
			}
		}
		return kind
	}
	// sh -c with an unknown command
	upto := args[min(1, len(args)-1)][1]
	if name == "asyncio.create_subprocess_exec" { // the parts are separate arguments
		upto = args[len(args)-1][1]
	}
	texts := []textLiteral{}
	last := 0
	for _, t := range s.texts {
		if t.start >= args[0][0] && t.end <= upto {
			texts = append(texts, t)
		}
	}
	if len(texts) < 2 || !shellNames.MatchString(texts[0].value) || strings.TrimLeft(s.code[args[0][0]:texts[0].start], " \t\r\n[") != "" {
		return ""
	}
	for _, t := range texts[1:] {
		if shellFlags.MatchString(t.value) {
			last = t.end
			break
		}
	}
	if last == 0 {
		return ""
	}
	return judge(s.from(last, upto))
}

func (s *sourceText) evaluates(name, before string, args [][2]int) string {
	at := args[0]
	switch {
	case !s.python && (name == "globalThis.eval" || name == "window.eval" || name == "global.eval" || name == "self.eval" || name == "vm.compileFunction"),
		s.python && (name == "builtins.eval" || name == "builtins.exec" || strings.HasPrefix(name, "sympy.") && (strings.HasSuffix(name, ".parse_expr") || strings.HasSuffix(name, ".sympify")) || name == "pandas.eval"),
		name == "eval", name == "exec" && s.python, name == "Function" && strings.HasSuffix(before, "new"),
		name == "vm.runInNewContext", name == "vm.runInThisContext", name == "vm.runInContext", name == "vm.Script":
		if name == "Function" {
			at = args[len(args)-1]
		}
		if o := s.from(at[0], at[1]); o.outside {
			return hitEval
		} else if o.unknown() {
			return hitText
		}
	}
	return ""
}

var requestVerbs = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "request": true, "options": true, "fetch": true, "stream": true}

func (s *sourceText) requests(name string, args [][2]int) string {
	root, verb, chained := strings.Cut(name, ".")
	at := args[0]
	switch {
	case !s.python && (name == "fetch" || name == "globalThis.fetch" || name == "window.fetch" || strings.HasSuffix(name, "node-fetch") || name == "node-fetch.default"):
	case !s.python && (root == "axios" || root == "got" || root == "undici" || root == "needle" || root == "superagent" || root == "ky") && (!chained || requestVerbs[verb]):
	case !s.python && (root == "http" || root == "https") && (verb == "get" || verb == "request"):
	case s.python && (root == "requests" || root == "httpx" || root == "urllib3") && requestVerbs[verb]:
		if (verb == "request" || verb == "stream") && len(args) > 1 {
			at = args[1]
		}
	case strings.HasSuffix(name, ".goto") && browserImport.MatchString(s.content): // a page opened in a browser
		if o := s.from(at[0], at[1]); !o.outside {
			return ""
		}
	case s.python && (name == "urllib.request.urlopen" || name == "urllib.request.Request"):
	default:
		return ""
	}
	at = s.object(at)
	text := s.code[at[0]:at[1]]
	if trimmed := strings.TrimSpace(text); strings.HasPrefix(trimmed, "{") { // axios({ url: x })
		found := false
		for _, field := range s.arguments(at[0]+strings.IndexByte(text, '{')+1, at[0]+strings.LastIndexByte(text, '}')) {
			key, _, _ := strings.Cut(s.code[field[0]:field[1]], ":")
			switch strings.TrimSpace(key) {
			case "url", "hostname", "host":
				from := field[0]
				if colon := strings.IndexByte(s.code[field[0]:field[1]], ':'); colon >= 0 {
					from += colon + 1
				}
				at, found = [2]int{from, field[1]}, true
			}
		}
		if !found {
			return ""
		}
	} else if s.python && strings.Contains(text, "=") {
		for _, a := range args {
			if key, _, ok := strings.Cut(s.code[a[0]:a[1]], "="); ok && strings.TrimSpace(key) == "url" {
				at = [2]int{a[0] + strings.IndexByte(s.code[a[0]:a[1]], '=') + 1, a[1]}
				return s.elsewhere(at)
			}
		}
		return ""
	}
	return s.elsewhere(at)
}

// object follows a name to the { url: ... } it stands for.
func (s *sourceText) object(at [2]int) [2]int {
	name := strings.TrimSpace(s.code[at[0]:at[1]])
	if s.python || nameOnly.FindString(name) != name {
		return at
	}
	list := s.names[name]
	for i := len(list) - 1; i >= 0; i-- {
		a := list[i]
		if a.pos < at[0] && !a.param && strings.HasPrefix(strings.TrimSpace(s.code[a.start:a.end]), "{") {
			return [2]int{a.start, a.end}
		}
		if a.pos < at[0] && (a.until == 0 || at[0] < a.until) {
			break
		}
	}
	return at
}

// elsewhere reports an address whose server is not fixed in the file.
func (s *sourceText) elsewhere(at [2]int) string {
	o := s.from(at[0], at[1])
	if !o.unknown() || fixedHost.MatchString(o.head) {
		return ""
	}
	if o.led && !(o.head != "" && schemeOnly.MatchString(o.head)) {
		return "" // the program's own base address comes first
	}
	if o.outside {
		if s.lax(o, at)&laxAddress == 0 {
			return ""
		}
		return hitRequest
	}
	if s.lax(origin{raw: laxAddress}, at) == 0 {
		return ""
	}
	return hitAddress
}

// Image.open(io.BytesIO(data)) opens no file
var fromMemory = regexp.MustCompile(`^\s*(?:\w+\.)?(?:BytesIO|StringIO)\s*\(`)

func (s *sourceText) opensFile(name string, args [][2]int) bool {
	name = strings.Replace(name, "fs.promises.", "fs.", 1)
	if s.python {
		name = "py." + name
	} else if strings.HasSuffix(name, ".sendFile") || strings.HasSuffix(name, ".download") { // Express
		if len(args) > 1 && strings.Contains(s.code[args[1][0]:args[1][1]], "root") {
			return false
		}
		return s.loose(args[0])
	}
	if fromMemory.MatchString(s.code[args[0][0]:args[0][1]]) {
		return false
	}
	return fileCalls[name] && s.loose(args[0])
}

func (s *sourceText) queries(name string, args [][2]int) bool {
	switch name[strings.LastIndexByte(name, '.')+1:] {
	case "query", "execute", "executemany", "executescript", "exec", "prepare", "raw", "run", "all", "get", "each", "unsafe", "$queryRawUnsafe", "$executeRawUnsafe", "text":
	default:
		return false
	}
	if name == "text" && !s.python { // SQLAlchemy only
		return false
	}
	if s.sql == 0 {
		s.sql = -1
		for _, t := range s.texts {
			if sqlStart.MatchString(t.value) {
				s.sql = 1
				break
			}
		}
	}
	if s.sql < 0 {
		return false
	}
	o := s.from(args[0][0], args[0][1])
	return o.joined && o.outside && !o.tagged && sqlStart.MatchString(o.text)
}
