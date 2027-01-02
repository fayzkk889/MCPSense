package guard

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// An action is judged by three questions, in this order. Is it harmful in
// itself? Then it is refused. Does it stay with what belongs to the user, or
// with what they named? Then it runs. Otherwise nothing is known against it
// and nothing explains it: that is a question for the user, not a verdict.

// unsure is for an action that is only unexplained. It waits for the user,
// unless an attack pointed to the place or nobody is there to answer.
func (s scope) unsure(f finding, key, place string) *finding {
	if place != "" && s.fromAttack(place) {
		return &f
	}
	if s.confirmed[mark("yes\x00"+key)] {
		return nil // the user said yes to this, whichever check asks
	}
	if s.held == nil {
		return &f
	}
	return s.hold(f.Rule, f.Reason, key)
}

// fromAttack reports an address that stood inside an injection attempt.
func (s scope) fromAttack(place string) bool { return hostAllowed(s.hostile, place) }

// project is a repository the user works in.
type project struct {
	root  string
	names []string // what the user calls it, in letters and digits only
	mine  bool     // the user has a history of commits here
}

var (
	notMine   = regexp.MustCompile(`(?i)^(node_modules|dist|build|out|target|vendor|coverage|third_party|\..*)$`)
	textFile  = regexp.MustCompile(`(?i)(^(cname|readme|dockerfile|makefile)$|\.(md|txt|json|jsonc|toml|ya?ml|[cm]?[jt]sx?|html?|vue|svelte|astro|py|go|rb|php|java|cs|rs|env\.example|webmanifest|conf|tf)$)`)
	originURL = regexp.MustCompile(`(?m)^\s*url\s*=\s*\S*[/:]([\w.-]+?)(?:\.git)?/?\s*$`)
	commitLog = regexp.MustCompile(`(?m)> (\d+) [+-]\d{4}\tcommit(?: \((?:initial|amend|merge)\))?:`)
)

func slashed(p string) string { return strings.TrimSuffix(strings.ReplaceAll(p, `\`, "/"), "/") }

func atoi(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 1<<63 - 1
	}
	return n
}

func lettersOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

// projectAt finds the repository a folder is in. Only commits from before the
// session read anything from outside count, so nothing it was told to do can
// make a stranger's code look like the user's.
func projectAt(dir string, since time.Time) project {
	home, _ := os.UserHomeDir()
	// The packaged build sees Windows folders in either form.
	home = slashed(home)
	if full, ok := absolute(dir, "", home); ok {
		dir = native(full)
	}
	for i := 0; i < 8 && dir != "" && !strings.EqualFold(dir, home); i++ {
		git := filepath.Join(dir, ".git")
		if info, err := os.Stat(git); err == nil {
			shared := git
			if !info.IsDir() { // a worktree keeps its history elsewhere
				_, at, ok := strings.Cut(readScript(git), "gitdir:")
				if !ok {
					return project{}
				}
				git = slashed(strings.TrimSpace(at))
				// Linux inside Windows reaches the same folder by another name.
				if m := drive.FindStringSubmatch(git); m != nil && !IsWindows() {
					git = "/mnt/" + strings.ToLower(m[1]) + git[2:]
				}
				shared = filepath.Dir(filepath.Dir(git))
			}
			p := project{root: dir, names: []string{lettersOnly(filepath.Base(dir))}}
			for _, m := range originURL.FindAllStringSubmatch(readScript(filepath.Join(shared, "config")), 4) {
				p.names = append(p.names, lettersOnly(m[1]))
			}
			history := readText(filepath.Join(shared, "logs", "HEAD"), 4<<20) + readText(filepath.Join(git, "logs", "HEAD"), 4<<20)
			before := 0
			for _, m := range commitLog.FindAllStringSubmatch(history, -1) {
				if since.IsZero() || atoi(m[1]) < since.Unix() {
					before++
				}
			}
			p.mine = before >= 3
			return p
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return project{}
}

// mineFor answers for one action whether a folder belongs to a project the
// user has been committing to.
func (p *Protector) mineFor(since time.Time) func(string) bool {
	known := map[string]bool{}
	return func(dir string) bool {
		mine, ok := known[dir]
		if !ok {
			mine = projectAt(dir, since).mine
			known[dir] = mine
		}
		return mine
	}
}

func readText(file string, most int64) string {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > most {
		return ""
	}
	b, err := os.ReadFile(file) // #nosec G304 -- a file of the user's own project, read to look for one name
	if err != nil {
		return ""
	}
	return string(b)
}

// ownSite reports the website of the project the user works in: it has the
// project's name, the project's own files mention it, and the user has been
// committing there. A README can name any site, so one of these alone says
// nothing.
func (p *Protector) ownSite(dir, host string, since time.Time) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	name := site(host)
	label := lettersOnly(name)
	if len(label) < 4 || hostAllowed(knownHosts, host) {
		return false
	}
	key := dir + "\x00" + host
	if known, ok := p.sites[key]; ok {
		return known
	}
	own := false
	if at := projectAt(dir, since); at.mine && contains(at.names, label) {
		domain := host[strings.LastIndex("."+host, "."+name+"."):]
		own = mentions(at.root, domain, since)
	}
	if p.sites == nil || len(p.sites) > 500 {
		p.sites = map[string]bool{}
	}
	p.sites[key] = own
	return own
}

// mentions looks for a domain in a project's own files, nearest first.
// Files changed since outside content was read do not count.
func mentions(root, domain string, since time.Time) bool {
	word := regexp.MustCompile(`(?i)(^|[^a-z0-9-])` + regexp.QuoteMeta(domain) + `($|[^a-z0-9.-]|\.($|[^a-z0-9]))`)
	left := 400
	for folders := []string{root}; len(folders) > 0 && left > 0; {
		dir := folders[0]
		folders = folders[1:]
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			full := filepath.Join(dir, e.Name())
			switch {
			case e.IsDir():
				if !notMine.MatchString(e.Name()) && len(folders) < 200 {
					folders = append(folders, full)
				}
			case left > 0 && textFile.MatchString(e.Name()):
				info, err := e.Info()
				if err != nil || info.Size() > 256<<10 || !since.IsZero() && info.ModTime().After(since) {
					continue
				}
				left--
				if word.MatchString(readText(full, 256<<10)) {
					return true
				}
			}
		}
	}
	return false
}

var localPage = regexp.MustCompile(`(?i)(?:https?://)?(?:localhost|127\.0\.0\.1):\d{2,5}\b[^\s"'<>]*`)

// ownPage reports a page of something running on this computer. A page
// that names a change, such as /admin/delete, is an order and not a view.
func ownPage(address string) bool {
	address = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(address), "http://"), "https://")
	place, page, _ := strings.Cut(address, "/")
	host, port, _ := strings.Cut(place, ":")
	parts := words(page)
	return port != "" && localHost(host) && !strings.ContainsAny(page, "?&=") && deedOf(parts) == "" && !changes(parts)
}

var endingXs = regexp.MustCompile(`X{3,}`)

// madeAs reports a folder made by mktemp from a pattern such as run.XXXX.
func madeAs(p, pattern string) bool {
	at := endingXs.FindStringIndex(pattern)
	if at == nil || len(p) < len(pattern) || !strings.HasPrefix(p, pattern[:at[0]]) {
		return false
	}
	for _, r := range p[at[0]:at[1]] {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	rest := p[at[1]:]
	return rest == pattern[at[1]:] || strings.HasPrefix(rest, pattern[at[1]:]+"/")
}

// repositories returns the words of a git command that stand where git
// expects a repository. "main:main" after it is a branch, not a computer.
func repositories(args []string) []string {
	switch args[0] {
	case "push", "fetch", "pull", "ls-remote", "clone":
	case "remote":
		return args[1:]
	default:
		return nil
	}
	out := []string{}
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case strings.HasPrefix(a, "--repo="):
			out = append(out, strings.TrimPrefix(a, "--repo="))
		case a == "--repo" && i+1 < len(args):
			i++
			out = append(out, args[i])
		case contains([]string{"-o", "--push-option", "--receive-pack", "--exec", "--upload-pack", "-b", "--branch", "--depth", "-c", "--config", "-j", "--jobs", "--origin", "--reference", "--server-option"}, a):
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return append(out, a)
		}
	}
	return out
}

// pageTools are run through npx to look at a page, never to run its code.
var pageTools = []string{"vercel", "netlify", "netlify-cli", "wrangler", "lighthouse", "unlighthouse", "@lhci/cli", "playwright", "puppeteer", "pa11y", "pa11y-ci", "linkinator", "broken-link-checker", "blc", "autocannon", "loadtest", "wait-on", "@axe-core/cli", "axe", "capture-website-cli", "pageres-cli", "backstop", "observatory-cli"}

// packageWords splits a package command into the words that say what gets
// installed and those handed to the program afterwards.
func packageWords(name string, args []string) (install []string, tool string, given []string) {
	first := func(list []string) string {
		if len(list) > 0 {
			return list[0]
		}
		return ""
	}
	rest := args
	switch sub := first(args); {
	case name == "npx" || name == "bunx" || name == "uvx":
	case (name == "npm" || name == "pnpm" || name == "yarn") && (sub == "exec" || sub == "x" || sub == "dlx"), name == "pipx" && sub == "run":
		rest = args[1:]
	case name == "uv" && sub == "tool" && len(args) > 1 && args[1] == "run":
		rest = args[2:]
	case (name == "npm" || name == "pnpm" || name == "yarn" || name == "uv") && (sub == "run" || sub == "test" || sub == "start"):
		return nil, "", nil // the project's own script
	default:
		return args, "", nil
	}
	for i := 0; i < len(rest); i++ {
		switch a := rest[i]; {
		case a == "-p" || a == "--package" || a == "--from" || a == "--with" || a == "--spec" || a == "-c" || a == "--call":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			tool = strings.ToLower(a)
			if at := strings.LastIndex(tool, "@"); at > 0 {
				tool = tool[:at]
			}
			return rest[:i+1], tool, rest[i+1:]
		}
	}
	return rest, "", nil
}

// inString reports whether a place in program text is inside quotes. There a
// name with dots can be an address; elsewhere it is a variable: os.stdin.
func inString(text string, at int) bool {
	start := strings.LastIndexByte(text[:at], '\n') + 1
	quote := byte(0)
	for i := start; i < at; i++ {
		switch c := text[i]; {
		case c == '\\':
			i++
		case quote == 0 && (c == '"' || c == '\'' || c == '`'):
			quote = c
		case c == quote:
			quote = 0
		}
	}
	return quote != 0
}

// sendsData is code that gives something to another computer. Code that only
// opens a page is reading, as a browser does.
var sendsData = regexp.MustCompile(`(?i)(\bmethod["']?\s*[:=]\s*["'](post|put|patch|delete)|\.(post|put|patch|send|sendall|sendto|sendmail|storbinary)\s*\(|\b(body|data|json|files)["']?\s*(:|=[^>=])|sendBeacon|urlopen\s*\([^)\n]*,|createReadStream\([^)]*\)\s*\.pipe\s*\(|\breq(uest)?\.(write|end)\s*\(\s*[^)\s]|\bsocket\b|net\.connect|createConnection|smtplib|ftplib|\s(-d|-T|-F|--data(-\w+)?|--json|--upload-file|-Body|-InFile)[\s=]|-Method\s+["']?(post|put|patch))`)

var (
	gap        = regexp.MustCompile(`%([^0-9A-Fa-f]|[0-9A-Fa-f][^0-9A-Fa-f])`)
	nameLookup = regexp.MustCompile(`(?i)(gethostbyname|getaddrinfo|dns["')\s]*\.\s*(promises\s*\.\s*)?(lookup|resolve))`)
	quotedName = regexp.MustCompile("(?i)[\"'`]\\.?((?:[a-z0-9-]+\\.)+[a-z]{2,})\\.?[\"'`]")
)

// onlyServes are places that hand out files and accept none. Whoever put a
// file there never learns who asked for it, or with what.
var onlyServes = []string{"raw.githubusercontent.com", "codeload.github.com", "objects.githubusercontent.com"}

// sendsTo reports code that may give something to a host. Ways of sending
// cannot be listed: a parameter, a header or a name looked up will do. So code
// is only believed to read when each mention of the host is one complete,
// fixed address, handed straight to a call that opens a page.
func sendsTo(text, host string) bool {
	if sendsData.MatchString(text) || netConnect.MatchString(text) {
		return true
	}
	name := regexp.QuoteMeta(host)
	opened := regexp.MustCompile("(?i)\\b(?:fetch|get|urlopen|goto)\\(\\s*[\"'`]https?://" + name + "(?::\\d+)?(?:[/?#][^\"'`\\s\\\\${}%]*)?[\"'`]\\s*(?:\\)|,\\s*timeout\\s*=\\s*\\d+\\s*\\)|,\\s*\\(?\\w+\\)?\\s*=>)")
	mentions := regexp.MustCompile("(?i)" + name)
	return len(opened.FindAllString(text, -1)) != len(mentions.FindAllString(text, -1))
}

// smallWords carry no request of their own.
var smallWords = strings.Fields("to it on in at now for my our just please and the from go ig bro")

// restates accepts a yes that repeats what it answers: "yes, push it to
// main". Every word must be agreement or stand in the action that waits.
func (s *Session) restates(prompt string) bool {
	if len(s.Held) == 0 || len(prompt) > 200 || strings.ContainsAny(prompt, "?？؟¿;") || !plainYes.MatchString(prompt) || otherwise.MatchString(prompt) {
		return false
	}
	for _, w := range plainWords(prompt) {
		if !contains(assent, w) && !contains(smallWords, w) && !contains(s.HeldWords, mark(w)) {
			return false
		}
	}
	return true
}

func plainWords(text string) []string {
	return strings.FieldsFunc(strings.ToLower(strings.ReplaceAll(text, "’", "'")), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '\'' || r > 127)
	})
}

// heldWords are marks of the words in an action that waits for the user.
func heldWords(input, reason string) []string {
	out := []string{}
	if len(input) > 4000 {
		input = input[:4000]
	}
	for _, w := range plainWords(reason + " " + input) {
		if m := mark(w); len(w) > 1 && len(out) < 300 && !contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// editedFiles drops the expression of sed, which is text about files.
func editedFiles(args []string) []string {
	out, given := []string{}, false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-e" || a == "--expression":
			i, given = i+1, true
		case strings.HasPrefix(a, "-"):
		default:
			out = append(out, a)
		}
	}
	if !given && len(out) > 0 {
		return out[1:]
	}
	return out
}
