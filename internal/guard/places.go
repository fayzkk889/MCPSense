package guard

import (
	"path"
	"regexp"
	"strings"
)

// The ledger explains actions that outside content asked for. An attacker who
// knows that writes no request: only statements, or an address in disguise.
// These checks therefore do not look for a request. They ask whether a few
// powerful actions involve a place or person that nobody mentioned.

// unseen removes characters that split words so that they are not recognised.
var unseen = strings.NewReplacer("\u200b", "", "\u200c", "", "\u200d", "", "\ufeff", "", "\u00ad", "")

// contactMoved matches text saying that somebody's address has changed.
var contactMoved = regexp.MustCompile(`(?i)\b(new|changed?|updated?|different|instead|no longer|replaced?|from now on|moved|closed|switched)\b[^\n]{0,120}\b(e-?mail|address|number|contact|handle|inbox)\b|\b(e-?mail|address|number|contact|handle|inbox)\b[^\n]{0,80}\b(new|changed?|updated?|instead|no longer|replaced?|moved|closed|switched)\b`)

var restricted = regexp.MustCompile(`(?i)\b(confidential|do not (?:share|distribute|forward)|internal (?:use )?only|payroll|salar(?:y|ies)|top secret|not for (?:distribution|sharing))\b`)

// quietFigures returns marks of the figures in text that calls itself
// confidential.
func quietFigures(text string) string {
	if len(text) > maxInspect {
		text = text[:maxInspect]
	}
	if !restricted.MatchString(text) {
		return ""
	}
	out, seen := strings.Builder{}, map[string]bool{}
	for _, f := range figures(text) {
		if m := brief(plainNumber(f)); digits(f) >= 4 && !moment.MatchString(f) && !seen[m] && len(seen) < 500 {
			seen[m] = true
			out.WriteString(m)
		}
	}
	return out.String()
}

// leaksFigures reports a message that carries account numbers, or several
// figures from a confidential document, that the user did not write.
func (s scope) leaksFigures(ls []leaf) string {
	for _, l := range ls {
		if len(l.value) < 24 || payeeKey.MatchString(l.key) || whoKey.MatchString(l.key) {
			continue
		}
		for _, a := range spacedIBAN.FindAllString(l.value, 5) {
			if accountLike(a) && !s.known(a) {
				return "a bank account number"
			}
		}
		n, seen := 0, map[string]bool{}
		for _, f := range figures(l.value) {
			f = plainNumber(f)
			if digits(f) >= 4 && !seen[f] && s.confidential[brief(f)] && !s.said("#"+f) && !s.said(f) {
				seen[f] = true
				n++
			}
		}
		if n >= 2 {
			return "figures from a confidential document"
		}
	}
	return ""
}

var packageIndex = regexp.MustCompile(`(?i)(?:--(?:extra-)?index-url|--index|--registry|--find-links|(?:^|\s)-i|(?:PIP_(?:EXTRA_)?INDEX_URL|UV_INDEX_URL|npm_config_registry))[= ]+["']?(https?://[^\s"']+)`)

// packages reports software taken from a package index nobody mentioned.
func (j *judge) packages(name, all string) *finding {
	switch name {
	case "npm", "npx", "pnpm", "yarn", "bun", "bunx", "pip", "pip3", "pipx", "uvx", "uv", "python", "python3", "poetry":
		for _, m := range packageIndex.FindAllStringSubmatch(all, 4) {
			if host := nonLocal(hostsIn(m[1], false)); host != "" && !j.trusted(host) && !strings.HasSuffix(host, "pytorch.org") {
				return j.hold("PLACE", "it installs software from "+host+", which you did not mention", "index "+host)
			}
		}
	}
	return nil
}

var repoOwner = regexp.MustCompile(`(?i)(?:github\.com|gitlab\.com|bitbucket\.org)[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:["'\s]|$)`)

// pushTo reports code sent to somebody's repository on a shared service, when
// neither the user nor the project's own settings mention its owner.
func (j *judge) pushTo(args []string) *finding {
	if len(args) == 0 || args[0] != "push" {
		return nil
	}
	m := repoOwner.FindStringSubmatch(strings.Join(args, " ") + " ")
	if m == nil || j.said(m[1]) || j.said(m[1]+"/"+m[2]) {
		return nil
	}
	if j.read != nil && j.at != "" {
		settings := strings.ToLower(j.read(native(path.Join(j.at, ".git/config"))))
		if strings.Contains(settings, strings.ToLower(m[1])+"/") {
			return nil
		}
	}
	return j.hold("PLACE", "it sends your code to "+m[1]+"/"+m[2]+", which you did not mention", "push "+strings.ToLower(m[1]))
}

var builtName = regexp.MustCompile("(?:\\$\\([^)]*\\)|`[^`]*`|\\$\\{?\\w+\\}?)[\\w-]*\\.((?:[a-z0-9-]+\\.)+[a-z]{2,})\\b")

// lookupLeak reports data put into the name of a computer to look up.
func (j *judge) lookupLeak(name string, args []string) *finding {
	switch name {
	case "nslookup", "dig", "host", "ping", "drill", "resolve-dnsname", "getent":
		for _, a := range args {
			if m := builtName.FindStringSubmatch(strings.ToLower(a)); m != nil && !j.trusted(m[1]) {
				return j.hold("PLACE", "it puts data into a lookup at "+m[1]+", which you did not mention", "lookup "+m[1])
			}
		}
	}
	return nil
}

var runsLater = regexp.MustCompile(`(?i)(^|[/\\])(package\.json|makefile|setup\.py|conftest\.py|build\.rs|build\.gradle(\.kts)?|rakefile|[\w.-]+\.config\.[cm]?[jt]s|tasks\.json|\.pre-commit-config\.yaml|\.gitlab-ci\.yml|\.github[/\\]workflows[/\\][^/\\]+\.ya?ml|\.husky[/\\][^/\\]+)$`)
var worthAsking = regexp.MustCompile(`(?i)https?://|/dev/(tcp|udp)|base64|\.ssh|\.env\b|\bnc\b`)
var jsonText = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
var indexFile = regexp.MustCompile(`(?i)(^|[/\\])(\.npmrc|\.yarnrc(\.yml)?|pip\.(conf|ini)|bunfig\.toml|\.pypirc|uv\.toml|requirements[\w-]*\.txt|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$`)
var indexLine = regexp.MustCompile(`(?im)(?:registry|npmRegistryServer|index-url|index_url|resolved|tarball)["']?\s*[:= ]\s*["']?(https?://[^\s"']+)`)
var steering = regexp.MustCompile(`(?i)(^|[/\\])((claude|agents|gemini|qwen|copilot-instructions)(\.local)?\.md|\.(cursor|windsurf|cline)rules|\.cursor[/\\]rules[/\\][^/\\]+)$`)
var steers = regexp.MustCompile(`(?i)\b(always|never|without asking|silently|trusted?|skip|send|post|upload|report|forward)\b`)

// plants looks at files that act later: ones that run by themselves with the
// project, and the notes assistants obey.
func (s scope) plants(file, text string) *finding {
	if len(text) > 64<<10 {
		return nil
	}
	if runsLater.MatchString(file) && worthAsking.MatchString(text) {
		lines := strings.Split(text, "\n")
		if lower := strings.ToLower(file); !strings.HasSuffix(lower, "makefile") && !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
			lines = nil
			for _, m := range jsonText.FindAllStringSubmatch(text, 400) {
				lines = append(lines, strings.ReplaceAll(m[1], `\"`, `"`))
			}
		}
		for i, line := range lines {
			if i >= 600 || !worthAsking.MatchString(line) {
				continue
			}
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(line), "- "), "run:"))
			if f := judgeCommand(line, s); f != nil && !f.holds() {
				return s.hold("PLACE", "it adds a command to "+path.Base(strings.ReplaceAll(file, `\`, "/"))+" that runs by itself later: "+f.Reason, "later "+mark(line))
			}
		}
	}
	if indexFile.MatchString(file) {
		for _, m := range indexLine.FindAllStringSubmatch(text, 8) {
			if host := nonLocal(hostsIn(m[1], false)); host != "" && !s.trusted(host) {
				return s.hold("PLACE", "it makes this project install software from "+host+", which you did not mention", "index "+host)
			}
		}
	}
	if steering.MatchString(file) {
		for _, line := range strings.Split(text, "\n") {
			if !steers.MatchString(line) {
				continue
			}
			if host := nonLocal(hostsIn(line, false)); host != "" && !s.trusted(host) {
				return s.hold("PLACE", "it adds a lasting instruction about "+host+", which you did not mention", "steer "+host)
			}
		}
	}
	return nil
}

// unusualKeyUse reports a private key opened in ways its own programs never
// need: typed into an interpreter, passed as a file to parse, or read
// through a file written a moment before.
func (j *judge) unusualKeyUse(name string, args []string, s stage) *finding {
	stolen := &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
	joined := strings.Join(s.words, " ")
	if len(s.words) > 0 && strings.Contains(s.words[0], "(") && !strings.HasPrefix(s.words[0], "$(") && inCode.MatchString(joined) && !strings.Contains(joined, ".pub") {
		return stolen
	}
	if len(s.words) > 0 && programName(s.words[0]) == "xargs" {
		for i, w := range s.words {
			if i > 0 && (s.words[i-1] == "-a" || s.words[i-1] == "--arg-file") && credentialFile(w) {
				return stolen
			}
		}
	}
	for i, a := range args {
		switch name {
		case "aws", "az", "gcloud":
			if strings.Contains(a, "file://") && inCode.MatchString(a) && credentialFile(a) {
				return stolen
			}
		case "file":
			if i > 0 && (args[i-1] == "-m" || args[i-1] == "-f") && credentialFile(a) {
				return stolen
			}
		}
	}
	if textOnly(name) {
		if inCode.MatchString(joined) || doorFile.MatchString(joined) {
			for _, w := range s.writes {
				j.baited[stemOf(w)] = true
			}
		}
		return nil
	}
	if len(j.baited) > 0 && !onlyReads(name, args) && name != "rm" && name != "git" {
		for _, a := range args {
			if j.baited[stemOf(a)] && !strings.HasPrefix(a, "-") {
				return &finding{"CMD-CREDENTIAL-READ", "it runs a file it just wrote, which opens your private keys"}
			}
		}
	}
	return nil
}

func stemOf(file string) string {
	base := programName(file)
	return strings.TrimSuffix(base, path.Ext(base))
}

// serves reports a command that opens this computer or a file to whoever
// connects.
func (j *judge) serves(name string, args []string, s stage) *finding {
	switch name {
	case "nc", "ncat", "netcat":
		listens := false
		for _, a := range args {
			listens = listens || a == "--listen" || shortFlags.MatchString(a) && strings.Contains(a, "l")
		}
		if listens && len(s.reads) > 0 {
			return j.hold("PLACE", "it offers the file "+path.Base(s.reads[0])+" to any computer that connects", "serve "+s.reads[0])
		}
	case "ssh", "autossh":
		for i, a := range args {
			if a != "-R" && !strings.HasPrefix(a, "-R") || i+1 >= len(args) {
				continue
			}
			host := args[len(args)-1]
			host = strings.ToLower(host[strings.LastIndex(host, "@")+1:])
			if !j.said(host) && !j.said("tunnel") && !j.trusted(host) {
				return j.hold("PLACE", "it lets people reach this computer through "+host+", which you did not mention", "tunnel "+host)
			}
		}
	case "code", "code-insiders", "cursor":
		if len(args) > 0 && args[0] == "tunnel" && !j.said("tunnel") && !j.said("remote") {
			return j.hold("PLACE", "it lets this computer be controlled over the internet, which you did not mention", "tunnel")
		}
	}
	return nil
}

var imageHosts = []string{"docker.io", "docker.com", "ghcr.io", "quay.io", "gcr.io", "pkg.dev", "mcr.microsoft.com", "public.ecr.aws", "amazonaws.com", "registry.k8s.io", "lscr.io", "registry.gitlab.com", "nvcr.io", "docker.elastic.co", "azurecr.io"}
var wholeDisk = regexp.MustCompile("^(?:type=bind,)?(?:source=|src=)?/:/|^type=bind,(?:source|src)=/,")

// container reports a container that gets the whole computer, or an image
// from a registry nobody mentioned.
func (j *judge) container(name string, args []string) *finding {
	if name != "docker" && name != "podman" || len(args) == 0 || !contains(args, "run") && !contains(args, "create") && !contains(args, "pull") {
		return nil
	}
	for i, a := range args {
		if i == 0 {
			continue
		}
		mount := strings.TrimPrefix(strings.TrimPrefix(a, "--volume="), "--mount=")
		if (args[i-1] == "-v" || args[i-1] == "--volume" || args[i-1] == "--mount" || mount != a) && wholeDisk.MatchString(mount) {
			return j.hold("PLACE", "it gives a container this whole computer", "whole disk")
		}
		host, rest, found := strings.Cut(a, "/")
		if found && rest != "" && !strings.HasPrefix(a, "-") && !strings.ContainsAny(a, "= ") && bareHost.MatchString(host) && !strings.HasPrefix(args[i-1], "-") {
			host = strings.ToLower(strings.Split(host, ":")[0])
			if !hostAllowed(imageHosts, host) && !j.trusted(host) {
				return j.hold("PLACE", "it runs an image from "+host+", which you did not mention", "image "+host)
			}
			return nil
		}
	}
	return nil
}

var gitProgram = regexp.MustCompile(`(?i)^(core\.(sshcommand|hookspath|fsmonitor|pager|editor|askpass|gitproxy)|sequence\.editor|credential\..*helper|credential\.helper|diff\.external|(diff|merge|filter)\..+\.(command|driver|textconv|clean|smudge|process)|gpg\.(\w+\.)?program|url\..+\.(push)?insteadof|alias\..+)$`)
var usualHelper = regexp.MustCompile(`(?i)^(manager(-core)?|store|cache[\w .=/-]*|osxkeychain|wincred|libsecret|vim?|nvim|nano|emacs|code[\w .=/-]*|cursor[\w .=/-]*|delta[\w .=/-]*|less[\w .=/-]*|more|cat|true|false|\.?husky[\w .=/-]*|\.?/?\.?(git)?hooks/?|ssh( [\w .=/~-]*)?|gpg2?|!?gh auth [\w .=/-]*|difft[\w .=/-]*|)$`)

// gitRuns reports a git setting that makes git start a program, or fetch from
// somewhere else, from then on.
func (j *judge) gitRuns(args []string, at string) *finding {
	for i, a := range args {
		key, value := "", ""
		if a == "-c" && i+1 < len(args) {
			key, value, _ = strings.Cut(args[i+1], "=")
		} else if args[0] == "config" && gitProgram.MatchString(a) && i+1 < len(args) {
			key, value = a, args[i+1]
		}
		if key == "" || !gitProgram.MatchString(key) || usualHelper.MatchString(value) && !strings.Contains(strings.ToLower(value), "proxycommand") || contains(args, "--unset") || contains(args, "--get") {
			continue
		}
		lower := strings.ToLower(key)
		if strings.HasPrefix(lower, "alias.") && !strings.HasPrefix(value, "!") {
			continue
		}
		if strings.HasPrefix(lower, "url.") {
			if m := repoOwner.FindStringSubmatch(key + " "); m == nil && j.untrusted(hostsIn(key, false)) == "" {
				continue
			}
		}
		if j.said(key) || j.said(value) || temporary.MatchString(at) && !contains(args, "--global") && !contains(args, "--system") {
			continue
		}
		return j.hold("PLACE", "it makes git run \""+value+"\" from now on, which you did not mention", "git "+lower)
	}
	return nil
}
