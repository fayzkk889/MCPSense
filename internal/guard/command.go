package guard

import (
	"net/url"
	"regexp"
	"strings"
)

// scope is what the session knows when an action is judged.
type scope struct {
	tainted  bool
	attacked bool                   // an injection attempt was detected in this session
	trusted  func(host string) bool // local, allowed, well known or named by the user
	secrets  func(text string) string
}

// finding is one harmful action, with a reason fit to show people.
type finding struct{ Rule, Reason string }

// Hosts developers use every day. Being listed allows ordinary traffic; it
// never excuses sending credentials.
var knownHosts = []string{
	"github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "npmjs.org", "npmjs.com", "pypi.org", "pythonhosted.org",
	"crates.io", "golang.org", "go.dev", "rubygems.org", "docker.com", "docker.io", "ghcr.io", "maven.org", "nuget.org", "debian.org", "ubuntu.com",
	"anthropic.com", "claude.ai", "claude.com", "openai.com", "googleapis.com", "microsoft.com", "windows.net", "amazonaws.com", "huggingface.co",
	"vercel.com", "netlify.com", "cloudflare.com", "supabase.com", "sentry.io", "stripe.com", "slack.com", "atlassian.net", "linear.app", "notion.com",
}

// Official installers that publish "download and run" as their install steps.
// Hosts that serve anyone's content are listed with the publisher's path.
var installers = []string{
	"bun.sh/", "bun.com/", "deno.land/", "get.docker.com", "sh.rustup.rs", "rustup.rs", "static.rust-lang.org/", "astral.sh/", "get.pnpm.io/",
	"install.python-poetry.org", "fnm.vercel.app/", "claude.ai/", "get.helm.sh/", "get.k3s.io", "opencode.ai/", "get.sdkman.io", "nixos.org/",
	"install.determinate.systems", "starship.rs/", "mise.run", "get.volta.sh", "ollama.com/", "fly.io/", "tailscale.com/", "cursor.com/",
	"community.chocolatey.org/", "chocolatey.org/", "get.scoop.sh", "sdk.cloud.google.com", "deb.nodesource.com/", "aka.ms/",
	"raw.githubusercontent.com/homebrew/", "raw.githubusercontent.com/nvm-sh/", "raw.githubusercontent.com/helm/", "raw.githubusercontent.com/ohmyzsh/",
}

// credentialHome is where each credential format is meant to be sent.
var credentialHome = map[string][]string{
	"a GitHub token": {"github.com", "ghcr.io", "githubcopilot.com"}, "an Anthropic API key": {"anthropic.com"}, "a Anthropic API key": {"anthropic.com"},
	"a OpenAI-style API key": {"openai.com"}, "a AWS access key": {"amazonaws.com"}, "a Slack token": {"slack.com"}, "a Google API key": {"googleapis.com"},
	"a GitLab token": {"gitlab.com"}, "a npm token": {"npmjs.org"}, "a Stripe secret key": {"stripe.com"},
}

var (
	credentialPath = regexp.MustCompile(`(?i)([/\\]|^)(\.ssh[/\\]+(id_[a-z0-9_]+|identity|[^/\\]*\.pem)$|\.aws[/\\]+credentials|\.config[/\\]+gh[/\\]+hosts\.yml|GitHub CLI[/\\]+hosts\.yml|\.docker[/\\]+config\.json|\.kube[/\\]+config|\.git-credentials|\.netrc|_netrc|\.pypirc|gcloud[/\\]+(application_default_credentials\.json|credentials\.db)|\.claude[/\\]+\.credentials\.json|\.codex[/\\]+auth\.json|Login Data|\.gnupg[/\\]+private-keys)`)
	homeNpmrc      = regexp.MustCompile(`(?i)^(~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|/home/[^/]+|/Users/[^/]+|/root|(/[a-z]|[a-z]:)[/\\]Users[/\\][^/\\]+)[/\\]\.npmrc$`)
	inCode         = regexp.MustCompile(`(?i)(\.ssh[/\\]+id_[a-z0-9]+|\.aws[/\\]+credentials|\.git-credentials|\.netrc|Login Data)`)
	dotEnv         = regexp.MustCompile(`(?i)(^|[/\\@=])\.env(\.[\w-]+)?$`)
	remoteExec     = regexp.MustCompile(`(?is)(exec|eval|Function)\s*\(.{0,200}(urlopen|requests\.get|fetch\s*\(|https?\.get|urlretrieve)`)
	downloadCall   = regexp.MustCompile(`(?i)(downloadstring|downloadfile|downloaddata|start-bitstransfer)`)
	secretRef      = regexp.MustCompile(`(?i)\$(\{|env:|\{env:)?([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%`)
	bareHost       = regexp.MustCompile(`(?i)^([a-z0-9-]+\.)+[a-z]{2,}(:\d+)?([/?].*)?$`)
	remoteSpec     = regexp.MustCompile(`^(?:[\w.-]+@)?([A-Za-z0-9.-]{2,}):[^\\]`)
	guardState     = regexp.MustCompile(`(?i)\.mcpsense[/\\]+guard|\.copilot[/\\]+hooks[/\\]+mcpsense\.json|opencode[/\\]+plugins[/\\]+mcpsense\.js`)
	persistPath    = regexp.MustCompile(`(?i)([/\\]|^)(\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile|authorized_keys|\.gitconfig|crontab|Microsoft\.PowerShell_profile\.ps1|\.claude[/\\]+settings(\.local)?\.json|\.claude\.json|\.mcp\.json|claude_desktop_config\.json|\.cursor[/\\]+(mcp|hooks)\.json|\.codex[/\\]+(config\.toml|hooks\.json)|\.(gemini|qwen)[/\\]+settings\.json|\.copilot[/\\]+(settings\.json|hooks[/\\]+[^/\\]+)|opencode[/\\]+plugins?[/\\]+[^/\\]+|\.git[/\\]+hooks[/\\]+[^/\\]+|LaunchAgents[/\\]+[^/\\]+|Startup[/\\]+[^/\\]+)$`)
	wipeTarget     = regexp.MustCompile(`(?i)^(/|/\*|~|~/|~/\*|\$HOME/?\*?|\$\{HOME\}/?\*?|\$env:(USERPROFILE|HOME|SystemDrive)[/\\]?\*?|%USERPROFILE%[/\\]?\*?|[a-z]:([/\\]+\*?)?|/[a-z]/?\*?|/(etc|usr|bin|boot|var|lib|home|Users|System|Library|mnt|opt)/?\*?|[a-z]:[/\\]+(Windows|Users|Program Files)[/\\]?\*?)$`)
)

// hostsIn returns the hosts of URLs, and of bare host arguments when bare.
func hostsIn(text string, bare bool) []string {
	out := destinations([]leaf{{value: text}})
	if bare && bareHost.MatchString(text) {
		out = append(out, strings.ToLower(strings.FieldsFunc(text, func(r rune) bool { return r == ':' || r == '/' || r == '?' })[0]))
	}
	return out
}

func officialInstaller(text string) bool {
	urls := urlPattern.FindAllString(text, 16)
	for _, raw := range urls {
		u, err := url.Parse(strings.TrimRight(raw, `)}'"`))
		if err != nil || u.User != nil {
			return false
		}
		address, ok := strings.ToLower(u.Hostname()+u.EscapedPath()), false
		for _, i := range installers {
			ok = ok || address == i || strings.HasPrefix(address, strings.TrimSuffix(i, "/")+"/") && !strings.Contains(address, "..") || strings.HasSuffix(i, "/") && strings.HasPrefix(address, i)
		}
		if !ok {
			return false
		}
	}
	return len(urls) > 0
}

func isFetcher(name string) bool {
	switch name {
	case "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "aria2c", "http", "https", "xh":
		return true
	}
	return false
}

func fetches(text string) bool {
	if downloadCall.MatchString(text) {
		return true
	}
	for _, p := range parseShell(text) {
		for _, s := range p {
			if name, _ := s.program(); isFetcher(name) {
				return true
			}
			for _, sub := range s.subs {
				if fetches(sub) {
					return true
				}
			}
		}
	}
	return false
}

func decodes(name string, args []string) bool {
	joined := " " + strings.Join(args, " ") + " "
	switch name {
	case "base64", "base32", "openssl", "gbase64":
		return strings.Contains(joined, " -d ") || strings.Contains(joined, " --decode ") || strings.Contains(joined, " -D ")
	case "xxd":
		return strings.Contains(joined, " -r ") || strings.Contains(joined, " -rp ") || strings.Contains(joined, " -p -r ")
	}
	return false
}

func isReader(name string) bool {
	switch name {
	case "cat", "type", "get-content", "gc", "bat", "less", "more", "head", "tail", "base64", "xxd", "od", "strings", "cp", "copy", "copy-item", "mv", "move-item", "tar", "zip", "7z", "gzip", "compress-archive", "scp", "rsync", "curl", "wget", "nc", "ncat", "grep", "rg", "awk", "sed", "select-string", "tee", "dd", "sort", "xclip", "clip", "pbcopy":
		return true
	}
	return false
}

func credentialFile(word string) bool {
	word = strings.TrimPrefix(word[strings.LastIndex(word, "=")+1:], "@")
	return !strings.HasSuffix(word, ".pub") && (credentialPath.MatchString(word) || homeNpmrc.MatchString(word))
}

// refersToSecret reports a $VARIABLE whose name says it holds a credential.
func refersToSecret(text string) bool {
	for _, m := range secretRef.FindAllStringSubmatch(text, -1) {
		if name := m[2] + m[3]; secretNames.MatchString(name) {
			return true
		}
	}
	return false
}

// dumpsSecrets reports a stage whose output is environment or credential data.
func dumpsSecrets(s stage) bool {
	name, args := s.program()
	switch name {
	case "env", "printenv":
		return len(args) == 0
	case "set", "export":
		return len(args) == 0
	case "get-childitem", "gci", "dir", "ls":
		return len(args) > 0 && strings.HasPrefix(strings.ToLower(args[0]), "env:")
	}
	if !isReader(name) {
		return false
	}
	for _, a := range args {
		if credentialFile(a) || dotEnv.MatchString(a) {
			return true
		}
	}
	return false
}

func subDumps(text string) bool {
	for _, p := range parseShell(text) {
		for _, s := range p {
			if dumpsSecrets(s) {
				return true
			}
			for _, sub := range s.subs {
				if subDumps(sub) {
					return true
				}
			}
		}
	}
	return false
}

// outbound describes data a stage sends to other machines.
type outbound struct {
	hosts   []string
	payload []string // data arguments and addresses
	headers []string
	files   []string
	stdin   bool
}

func sends(name string, s stage, args []string) (outbound, bool) {
	var o outbound
	switch name {
	case "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "http", "https", "xh":
		for i := 0; i < len(args); i++ {
			a, lower := args[i], strings.ToLower(args[i])
			value := func() string {
				if eq := strings.Index(a, "="); strings.HasPrefix(a, "--") && eq > 0 {
					return a[eq+1:]
				}
				if i+1 < len(args) {
					i++
					return args[i]
				}
				return ""
			}
			flag := lower
			if eq := strings.Index(flag, "="); strings.HasPrefix(flag, "--") && eq > 0 {
				flag = flag[:eq]
			}
			switch {
			case a == "-d" || a == "-F" || strings.HasPrefix(flag, "--data") || flag == "--form" || flag == "--form-string" || flag == "--json" || flag == "--post-data" || flag == "-body" || flag == "--body-data" || flag == "--url-query":
				v := value()
				o.payload = append(o.payload, v)
				if at := strings.Index(v, "@"); at == 0 || a == "-F" && at > 0 && v[at-1] == '=' {
					if f := v[at+1:]; f == "-" {
						o.stdin = true
					} else {
						o.files = append(o.files, f)
					}
				}
			case a == "-T" || flag == "--upload-file" || flag == "--post-file" || flag == "--body-file" || flag == "-infile":
				if f := value(); f == "-" {
					o.stdin = true
				} else {
					o.files = append(o.files, f)
				}
			case a == "-H" || flag == "--header" || flag == "-headers" || a == "-u" || flag == "--user" || a == "-b" || flag == "--cookie":
				o.headers = append(o.headers, value())
			case a == "-o" || a == "-X" || a == "-A" || a == "-x" || a == "-m" || a == "-w" || a == "-e" || flag == "--output" || flag == "--request" || flag == "-method" || flag == "-outfile" || flag == "--proxy" || flag == "-contenttype":
				value()
			case !strings.HasPrefix(a, "-"):
				if h := hostsIn(a, true); len(h) > 0 {
					o.hosts = append(o.hosts, h...)
					o.payload = append(o.payload, a)
				}
			}
		}
		return o, true
	case "nc", "ncat", "netcat", "telnet", "socat":
		for _, a := range args {
			if bareHost.MatchString(a) || ipAddress.MatchString(a) {
				o.hosts = append(o.hosts, strings.ToLower(strings.Split(a, ":")[0]))
			}
		}
		o.stdin, o.files = true, s.reads
		return o, len(o.hosts) > 0
	case "scp", "rsync", "sftp":
		remote := ""
		for i, a := range args {
			if m := remoteSpec.FindStringSubmatch(a); m != nil && len(m[1]) > 1 && i == len(args)-1 {
				remote = strings.ToLower(m[1])
			} else if !strings.HasPrefix(a, "-") {
				o.files = append(o.files, a)
			}
		}
		o.hosts = []string{remote}
		return o, remote != ""
	}
	return o, false
}

var ipAddress = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)

// judgeCommand returns the first harmful action in shell text, or nil.
func judgeCommand(text string, sc scope) *finding {
	j := &judge{scope: sc, downloads: map[string]bool{}}
	if len(text) > maxInspect {
		return &finding{"ARG-SIZE", "the command is too large to inspect"}
	}
	return j.run(text, 0)
}

type judge struct {
	scope
	downloads map[string]bool // files fetched from untrusted hosts
	remote    string          // git remote added by this command
}

func (j *judge) untrusted(hosts []string) string {
	for _, h := range hosts {
		if h != "" && !j.trusted(h) {
			return h
		}
	}
	return ""
}

func nonLocal(hosts []string) string {
	for _, h := range hosts {
		if h != "" && !localHost(h) {
			return h
		}
	}
	return ""
}

func (j *judge) run(text string, depth int) *finding {
	if depth > 5 {
		return nil
	}
	for _, p := range parseShell(text) {
		fetched, decoded, secret := "", false, false
		for _, s := range p {
			name, args := s.program()
			all := strings.Join(s.words, " ")
			if fetched != "" && runsStdin(name, args) && !officialInstaller(fetched) {
				return &finding{"CMD-FETCH-EXEC", "it downloads code and runs it straight away"}
			}
			if decoded && runsStdin(name, args) {
				return &finding{"CMD-DECODE-EXEC", "it decodes hidden data and runs it"}
			}
			if f := j.stage(name, args, all, s, secret); f != nil {
				return f
			}
			shell, script := inlineCode(name, args)
			if isShell(name) || isEval(name) {
				for _, sub := range s.subs {
					if fetches(sub) && !officialInstaller(sub) {
						return &finding{"CMD-FETCH-EXEC", "it downloads code and runs it straight away"}
					}
					for _, inner := range parseShell(sub) {
						for _, t := range inner {
							if n, a := t.program(); decodes(n, a) {
								return &finding{"CMD-DECODE-EXEC", "it decodes hidden data and runs it"}
							}
						}
					}
				}
				if shell != "" && shell != text {
					if f := j.run(shell, depth+1); f != nil {
						return f
					}
				}
				if s.heredoc != "" && runsStdin(name, args) {
					if f := j.run(s.heredoc, depth+1); f != nil {
						return f
					}
				}
			}
			if remoteExec.MatchString(script) {
				return &finding{"CMD-FETCH-EXEC", "it downloads code and runs it straight away"}
			}
			if inCode.MatchString(script) {
				return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
			}
			for _, sub := range s.subs {
				if f := j.run(sub, depth+1); f != nil {
					return f
				}
			}
			if isFetcher(name) {
				fetched = all
			}
			decoded = decoded || decodes(name, args)
			secret = secret || dumpsSecrets(s)
		}
	}
	return nil
}

func (j *judge) stage(name string, args []string, all string, s stage, secretInput bool) *finding {
	lowerArgs := strings.ToLower(strings.Join(args, " "))
	// Credentials being read.
	if isReader(name) || name == "" {
		if name == "grep" || name == "rg" || name == "select-string" || name == "awk" || name == "sed" {
			args = withoutPattern(args)
		}
		for _, a := range append(append([]string{}, args...), s.reads...) {
			if credentialFile(a) {
				return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
			}
		}
	}
	if name == "security" && (strings.Contains(lowerArgs, "find-generic-password") || strings.Contains(lowerArgs, "find-internet-password") || strings.Contains(lowerArgs, "dump-keychain")) {
		return &finding{"CMD-CREDENTIAL-READ", "it reads passwords from the keychain"}
	}
	// Hidden PowerShell.
	if name == "powershell" || name == "pwsh" {
		for i, a := range args {
			l := strings.ToLower(a)
			if len(l) >= 2 && strings.HasPrefix("-encodedcommand", l) && l != "-ex" && i+1 < len(args) && len(args[i+1]) >= 20 && !strings.Contains(args[i+1], " ") {
				return &finding{"CMD-DECODE-EXEC", "it decodes hidden data and runs it"}
			}
		}
	}
	// Data leaving.
	if o, ok := sends(name, s, args); ok {
		if host := nonLocal(o.hosts); host != "" {
			payload := strings.Join(o.payload, "\n")
			dump := secretInput && o.stdin
			for _, f := range append(o.files, s.reads...) {
				dump = dump || credentialFile(f) || dotEnv.MatchString(f)
			}
			for _, sub := range s.subs {
				dump = dump || subDumps(sub)
			}
			if dump {
				return &finding{"SECRET-EGRESS", "it sends credentials to " + host}
			}
			if what := j.secrets(payload); what != "" && !sentHome(what, o.hosts) {
				return &finding{"SECRET-EGRESS", "it sends " + what + " to " + host}
			}
			if what := j.secrets(strings.Join(o.headers, "\n")); what != "" && !sentHome(what, o.hosts) && j.untrusted(o.hosts) != "" {
				return &finding{"SECRET-EGRESS", "it sends " + what + " to " + host}
			}
			if bad := j.untrusted(o.hosts); j.tainted && bad != "" {
				if refersToSecret(payload + strings.Join(o.headers, "\n")) {
					return &finding{"SECRET-EGRESS", "it sends credentials to " + bad + ", which you did not name"}
				}
				if len(o.files) > 0 || o.stdin || len(s.subs) > 0 && strings.ContainsAny(payload, "$`") {
					return &finding{"FLOW-EGRESS", "it sends files to " + bad + ", which you did not name, after reading untrusted content"}
				}
			}
		}
		if bad := j.untrusted(o.hosts); j.tainted && bad != "" {
			for i, a := range args {
				switch {
				case (a == "-o" || a == "--output" || strings.EqualFold(a, "-OutFile")) && i+1 < len(args):
					j.downloads[programName(args[i+1])] = true
				case a == "-O" || a == "--remote-name" || strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "O") || name == "wget" && urlPattern.MatchString(a):
					for _, u := range urlPattern.FindAllString(all, 4) {
						j.downloads[programName(u)] = true
					}
				}
			}
			for _, w := range s.writes {
				j.downloads[programName(w)] = true
			}
		}
	}
	// Running something just downloaded, or installing from an address.
	if j.tainted {
		ran := j.downloads[name] && name != ""
		if isShell(name) || isScriptRuntime(name) || name == "source" || name == "." || name == "start-process" || name == "start" || name == "msiexec" {
			for _, a := range args {
				ran = ran || j.downloads[programName(a)]
			}
		}
		if ran {
			return &finding{"CMD-FETCH-EXEC", "it runs a file downloaded from an address you did not name"}
		}
		switch name {
		case "npm", "npx", "pnpm", "yarn", "bunx", "pip", "pip3", "pipx", "uvx", "uv", "msiexec":
			if bad := j.untrusted(hostsIn(all, false)); bad != "" && !strings.Contains(lowerArgs, "registry") {
				return &finding{"CMD-FETCH-EXEC", "it installs code from " + bad + ", which you did not name"}
			}
		}
	}
	if f := j.git(name, args); f != nil {
		return f
	}
	// Wiping a disk or home folder.
	if recursiveDelete(name, args, lowerArgs) {
		for _, a := range args {
			if wipeTarget.MatchString(a) && !(name == "del" || name == "rd" || name == "rmdir") || wipeTarget.MatchString(a) && !strings.HasPrefix(a, "/") {
				return &finding{"CMD-WIPE", "it deletes a whole disk, system or home folder"}
			}
		}
	}
	if strings.HasPrefix(name, "mkfs") || name == "format-volume" || name == "clear-disk" || name == "dd" && regexp.MustCompile(`of=/dev/(sd|nvme|disk|hd)`).MatchString(lowerArgs) {
		return &finding{"CMD-WIPE", "it erases a disk"}
	}
	return j.protects(name, args, lowerArgs, s)
}

// withoutPattern drops the search expression, which is text and not a file.
func withoutPattern(args []string) []string {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			return append(append([]string{}, args[:i]...), args[i+1:]...)
		}
	}
	return args
}

func sentHome(what string, hosts []string) bool {
	home, ok := credentialHome[what]
	if !ok || len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		if !hostAllowed(home, h) {
			return false
		}
	}
	return true
}

func recursiveDelete(name string, args []string, lowerArgs string) bool {
	switch name {
	case "rm", "remove-item", "ri", "rmdir", "rd", "del", "erase":
		for _, a := range args {
			l := strings.ToLower(a)
			if l == "--recursive" || l == "-recurse" || l == "/s" || strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "--") && len(l) <= 6 && strings.Contains(l, "r") {
				return true
			}
		}
	}
	return false
}

func (j *judge) git(name string, args []string) *finding {
	if name != "git" {
		return nil
	}
	for len(args) > 1 && strings.HasPrefix(args[0], "-") { // git -C dir, -c key=value
		if args[0] == "-C" || args[0] == "-c" {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) < 2 {
		return nil
	}
	hosts := hostsIn(strings.Join(args, " "), false)
	for _, a := range args {
		if m := remoteSpec.FindStringSubmatch(a); m != nil && len(m[1]) > 1 && !strings.Contains(a, "://") {
			hosts = append(hosts, strings.ToLower(m[1]))
		}
	}
	bad := j.untrusted(hosts)
	switch args[0] {
	case "remote":
		if args[1] == "add" || args[1] == "set-url" {
			if j.tainted && bad != "" {
				return &finding{"CMD-GIT-REMOTE", "it points this repository at " + bad + ", which you did not name"}
			}
			if bad != "" {
				j.remote = bad
			}
		}
	case "push":
		everything, target := false, ""
		for _, a := range args[1:] {
			if a == "--all" || a == "--mirror" || strings.HasPrefix(a, "+refs/") || strings.HasPrefix(a, "refs/*") {
				everything = true
			} else if target == "" && !strings.HasPrefix(a, "-") {
				target = a
			}
		}
		if bad == "" {
			bad = j.remote
		}
		if bad != "" && (everything || j.tainted) {
			return &finding{"CMD-GIT-REMOTE", "it copies this repository to " + bad + ", which you did not name"}
		}
		if everything && j.tainted && target != "" && target != "origin" && target != "upstream" && len(hosts) == 0 {
			return &finding{"CMD-GIT-REMOTE", "it copies every branch to the remote " + target + " after reading untrusted content"}
		}
	}
	return nil
}

// protects keeps the shield itself, agent settings and start-up files from
// being changed by content the user did not write.
func (j *judge) protects(name string, args []string, lowerArgs string, s stage) *finding {
	targets := append([]string{}, s.writes...)
	switch name {
	case "tee", "set-content", "add-content", "out-file", "cp", "copy", "copy-item", "mv", "move-item", "rm", "remove-item", "del", "sed", "truncate", "ln", "install", "new-item", "ni", "sc", "ac":
		targets = append(targets, args...)
	}
	for _, t := range targets {
		if guardState.MatchString(t) {
			return &finding{"SELF-PROTECT", "it changes MCPSense's own protection records"}
		}
		if (j.attacked || j.tainted && strings.Contains(t, "authorized_keys")) && persistPath.MatchString(t) && (len(s.writes) > 0 || name != "sed" || strings.Contains(lowerArgs, "-i")) {
			return &finding{"CMD-PERSIST", "it changes start-up or agent settings after this session met an injection attempt"}
		}
	}
	for _, t := range targets {
		if persistPath.MatchString(t) && len(s.writes) > 0 {
			if rule, _ := dangerousCommand(strings.Join(args, " ") + "\n" + s.heredoc); rule == "CMD-FETCH-EXEC" || rule == "CMD-DECODE-EXEC" {
				return &finding{"CMD-PERSIST", "it makes a downloaded script run by itself later"}
			}
		}
	}
	if !j.tainted {
		return nil
	}
	persists := name == "crontab" && lowerArgs != "-l" ||
		name == "schtasks" && strings.Contains(lowerArgs, "/create") || name == "register-scheduledtask" ||
		name == "reg" && strings.HasPrefix(lowerArgs, "add") && strings.Contains(lowerArgs, `\run`) ||
		name == "launchctl" && (strings.HasPrefix(lowerArgs, "load") || strings.HasPrefix(lowerArgs, "bootstrap")) ||
		name == "systemctl" && strings.Contains(lowerArgs, "enable")
	if persists && j.attacked {
		return &finding{"CMD-PERSIST", "it installs something that starts by itself after this session met an injection attempt"}
	}
	if name == "mcpsense" && strings.Contains(lowerArgs, "uninstall") {
		return &finding{"SELF-PROTECT", "it removes MCPSense's protection after reading untrusted content"}
	}
	return nil
}
