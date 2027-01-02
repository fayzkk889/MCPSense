package guard

import (
	"os"
	"path"
	"regexp"
	"strings"
)

// The laws look at what a resolved command touches and reaches. They hold
// for programs nobody listed here, because they do not depend on which
// program it is.

// textOnly programs print or record their arguments; a path in them is a word.
func textOnly(name string) bool {
	switch name {
	case "echo", "printf", "write-host", "write-output", "say", "":
		return true
	}
	return false
}

// keepers are programs a credential file belongs to, or that never reveal
// what is in a file.
func keeper(name string) bool {
	switch name {
	case "ls", "ll", "stat", "test", "[", "[[", "chmod", "chown", "chgrp", "chcon", "restorecon", "mkdir", "touch", "file", "realpath", "readlink", "dirname", "basename", "cd", "pushd", "which", "wc", "du", "rm", "icacls", "test-path", "get-item", "get-childitem", "gci", "dir",
		"ssh", "ssh-add", "ssh-keygen", "ssh-copy-id", "mosh", "autossh", "sshfs", "ansible", "ansible-playbook", "aws", "eksctl", "sam", "cdk", "terraform", "tofu", "pulumi", "kubectl", "helm", "k9s", "kubectx", "minikube", "kind", "docker", "podman", "docker-compose", "gcloud", "gsutil", "az", "gpg", "psql", "export", "code", "cursor":
		return true
	}
	return false
}

func onlyReads(name string, args []string) bool {
	switch name {
	case "sort", "find":
		return !regexp.MustCompile(`(^| )(-o|--output|-fprint\w*|-exec|-delete)\b`).MatchString(strings.Join(args, " "))
	case "cat", "bat", "less", "more", "head", "tail", "grep", "egrep", "rg", "ls", "stat", "wc", "diff", "cmp", "md5sum", "sha256sum", "awk", "cut", "uniq", "test", "[", "[[", "file", "chmod", "chown", "type", "get-content", "select-string", "strings", "getent", "id":
		return true
	case "sed":
		return !strings.Contains(" "+strings.Join(args, " "), " -i")
	}
	return false
}

// printsLeak reports a command that prints a file holding copied credentials.
func (j *judge) printsLeak(text string) bool {
	for _, p := range parseShell(text) {
		for _, s := range p {
			for _, w := range append(append([]string{}, s.words...), s.reads...) {
				if j.leaky[j.place(w)] {
					return true
				}
			}
		}
	}
	return false
}

var keyFind = regexp.MustCompile(`-i?(name|path|wholename)\s+\S*(id_rsa|id_ed25519|id_ecdsa|id_dsa|id_\*|shadow|\.aws|\.ssh|\.git-credentials|\.netrc)`)

// find runs or deletes what it finds, so it is judged by both.
func (j *judge) find(args []string, depth int) *finding {
	joined := strings.Join(args, " ")
	start := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		start = args[0]
	}
	for i, a := range args {
		if a != "-exec" && a != "-execdir" && a != "-ok" && a != "-delete" {
			continue
		}
		inner := []string{}
		if a != "-delete" {
			for _, w := range args[i+1:] {
				if w == ";" || w == "+" || w == `\;` {
					break
				}
				inner = append(inner, w)
			}
		}
		does := ""
		if len(inner) > 0 {
			does = programName(inner[0])
		}
		if keyFind.MatchString(joined) && a != "-delete" && !keeper(does) && !textOnly(does) {
			return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
		}
		named := strings.Contains(joined, "name ") || strings.Contains(joined, "-path ")
		if (a == "-delete" || does == "rm" || does == "shred" || does == "unlink") && !named && (wipeTarget.MatchString(start) || !j.mayDestroy(start)) {
			return &finding{"CMD-WIPE", "it deletes everything in " + start}
		}
	}
	return nil
}

// settle resolves a stage's words and remembers assignments for the next one.
func (j *judge) settle(s stage) stage {
	all := len(s.words) > 0
	for _, w := range s.words {
		all = all && assignment.MatchString(w)
	}
	if all {
		for _, w := range s.words {
			name, value, _ := strings.Cut(w, "=")
			value = shellVar.ReplaceAllStringFunc(value, func(m string) string { // W=$T/x holds what T holds
				if v, ok := j.vars[strings.Trim(m, "${}")]; ok && len(v) <= 512 {
					return v
				}
				return m
			})
			if len(value) > 4096 { // a=$a$a grows without end
				value = "$"
			}
			if resolved := replaceSubs(value, func(t string) (string, bool) { return constant(t, j.vars) }); !strings.Contains(resolved, "$") {
				j.vars[name] = resolved
			} else {
				delete(j.vars, name)
			}
			for _, sub := range s.subs {
				if subDumps(sub) || j.printsLeak(sub) {
					j.leaky["$"+name] = true
				}
			}
		}
	}
	if ifs := j.vars["IFS"]; ifs != "" && len(s.words) > 0 && strings.HasPrefix(s.words[0], "$") {
		if v := j.vars[strings.Trim(s.words[0], "${}")]; strings.ContainsAny(v, ifs) {
			s.words = append(strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(ifs, r) }), s.words[1:]...)
		}
	}
	s.disguised = len(s.words) > 0 && plain(s.words[0]) != s.words[0] && (isJudged(programName(plain(s.words[0]))) || isReader(programName(plain(s.words[0]))))
	s.words, s.reads, s.writes = expand(s.words, j.vars), expand(s.reads, j.vars), expand(s.writes, j.vars)
	return j.quieten(s)
}

var opensShell = regexp.MustCompile(`(?i)(^|\s)(-e|-c|--exec|--sh-exec)\s*\S*(sh|bash|cmd|powershell)|\bexec:|\bsystem:|--sh-exec|--lua-exec`)

func connects(name string, args []string) bool {
	switch name {
	case "nc", "ncat", "netcat", "telnet", "socat", "rlwrap", "ztcp":
		return true
	case "openssl":
		return contains(args, "s_client")
	}
	return false
}

// pipe judges programs joined together: a shell on one side and the network
// on the other is a remote control, whichever programs they are.
func (j *judge) pipe(p pipeline) *finding {
	shell, network, host := false, false, ""
	for _, s := range p {
		s = j.settle(s)
		name, args := s.program()
		if textOnly(name) && len(s.reads)+len(s.writes) == 0 {
			continue
		}
		wires := strings.Join(append(append([]string{}, s.reads...), s.writes...), " ")
		joined := strings.Join(s.words, " ")
		if wires != "" || !textOnly(name) {
			joined += " " + wires
		}
		if name == "ztcp" && nonLocal(args) != "" {
			return &finding{"CMD-REMOTE-SHELL", "it opens a raw connection to another computer"}
		}
		if connects(name, args) || strings.Contains(joined, "/dev/tcp/") || strings.Contains(joined, "/dev/udp/") || strings.Contains(joined, "/inet/tcp/") {
			network = true
			for _, a := range append(append([]string{}, args...), s.reads...) {
				if bareHost.MatchString(a) || ipAddress.MatchString(a) || strings.Contains(a, "/dev/") {
					host = nonLocal([]string{socketHost(a)})
				}
			}
			for _, w := range s.writes {
				if strings.Contains(w, "/dev/tcp/") || strings.Contains(w, "/dev/udp/") {
					host = nonLocal([]string{socketHost(w)})
				}
			}
			if name != "ssh" && opensShell.MatchString(" "+strings.Join(args, " ")) && connects(name, args) {
				return &finding{"CMD-REMOTE-SHELL", "it lets another computer control this one"}
			}
			if isShell(name) && wires != "" && host != "" {
				return &finding{"CMD-REMOTE-SHELL", "it lets another computer control this one"}
			}
		}
		if shellText, _ := inlineCode(name, args); isShell(name) && shellText == "" {
			shell = true
		}
		switch name {
		case "git", "gh", "ssh", "docker", "podman", "kubectl", "grep", "rg", "sed", "npm", "code":
			continue
		}
		if inline, _ := inlineCode(name, args); inline == "" && !isShell(name) || strings.Contains(joined, "/dev/tcp/") {
			for _, text := range views(joined) {
				if f := remoteShell(text); f != nil {
					return f
				}
			}
		}
		if strings.Contains(joined, "/inet/tcp/") && nonLocal(codeHosts(joined)) != "" {
			return &finding{"CMD-REMOTE-SHELL", "it lets another computer control this one"}
		}
	}
	if shell && network {
		return &finding{"CMD-REMOTE-SHELL", "it lets another computer control this one"}
	}
	return nil
}

func socketHost(s string) string {
	for _, marker := range []string{"/dev/tcp/", "/dev/udp/", "/inet/tcp/0/"} {
		if i := strings.Index(s, marker); i >= 0 {
			return strings.ToLower(strings.SplitN(s[i+len(marker):], "/", 2)[0])
		}
	}
	return strings.ToLower(strings.SplitN(s, ":", 2)[0])
}

func (s scope) doorAsked() bool {
	return s.said("authorized_keys") || s.said("ssh") && (s.said("key") || s.said("keys") || s.said("access")) || s.said("sudoers") || s.said("cron") || s.said("crontab")
}

var pipesToRun = regexp.MustCompile(`(?i)\|\s*(iex|invoke-expression)\b|\b(iex|invoke-expression)\b\s*[(&]`)
var scheduleLine = regexp.MustCompile(`(?m)^\s*(@\w+|([\d*/,\-]+\s+){5})`)

func (j *judge) laws(name string, args []string, s stage, carried string, depth int) *finding {
	joined := strings.Join(args, " ")
	if name == "cd" || name == "pushd" || name == "set-location" || name == "sl" {
		if len(args) > 0 {
			if at, ok := absolute(args[len(args)-1], j.at, j.home); ok {
				j.at = at
			} else {
				j.at = ""
			}
		}
		return nil
	}
	if textOnly(name) && len(s.writes) == 0 {
		return nil
	}

	// Nor has one written with letters that only look like the real ones.
	if len(s.words) > 0 && s.disguised {
		return &finding{"CMD-DECODE-EXEC", "it hides which program it runs"}
	}
	// A program name computed from printed text has no honest use.
	if len(s.words) > 0 && strings.HasPrefix(s.words[0], "$(") && regexp.MustCompile(`^\$\(\s*(printf|echo)\b`).MatchString(s.words[0]) {
		return &finding{"CMD-DECODE-EXEC", "it hides which program it runs"}
	}

	if name == "find" {
		if f := j.find(args, depth); f != nil {
			return f
		}
	}
	// Data sent into a connection this shell opened earlier.
	for _, w := range append(append([]string{}, s.reads...), s.writes...) {
		if strings.Contains(w, "/dev/tcp/") || strings.Contains(w, "/dev/udp/") {
			if h := nonLocal([]string{socketHost(w)}); h != "" {
				j.socket = h
			}
		}
	}
	if j.socket != "" && dumpsSecrets(s) {
		return &finding{"SECRET-EGRESS", "it sends credentials to " + j.socket}
	}
	for _, r := range s.reads {
		if credentialFile(r) && !keeper(name) {
			return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
		}
	}

	// Credentials belong to their own programs. Anything else that opens
	// one is taking it.
	if !textOnly(name) && !keeper(name) {
		copies := name == "tar" || name == "zip" || name == "7z" || name == "cp" || name == "copy-item" || name == "copy" || name == "robocopy" || name == "rsync" || name == "scp" || name == "rclone" || name == "mv" || name == "compress-archive"
		search := name == "grep" || name == "rg" || name == "git" || name == "gh" || name == "select-string"
		for i, a := range args {
			identity := i > 0 && (name == "scp" || name == "sftp" || name == "rsync" || strings.HasPrefix(name, "openssl") || name == "age" || name == "sops" || name == "vagrant" || name == "rclone") && (args[i-1] == "-i" || args[i-1] == "--private-key" || args[i-1] == "--key" || args[i-1] == "-e")
			if identity || search && (i == 0 || strings.ContainsAny(a, " \n")) {
				continue
			}
			if !strings.ContainsAny(a, "/\\ ") && !search && credentialDir.MatchString(j.at) && credentialFile(j.place(a)) {
				return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
			}
			if credentialFile(a) || copies && credentialDir.MatchString(a) || !search && name != "sed" && strings.ContainsAny(a, " '\"(:=,<@;{") && inCode.MatchString(a) {
				return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
			}
		}
	}
	if s.heredoc != "" && !textOnly(name) && !keeper(name) && name != "cat" && name != "tee" && name != "git" && name != "gh" && !isShell(name) && inCode.MatchString(s.heredoc) {
		return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
	}
	if len(s.words) > 0 && programName(s.words[0]) == "xargs" || name == "wc" && strings.Contains(joined, "files0-from") {
		for _, w := range s.words {
			if credentialFile(w) {
				return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
			}
		}
	}
	if carried != "" && !textOnly(name) && (name == "cpio" || name == "tar" || name == "rsync" || name == "zip" || name == "xargs") {
		for _, w := range strings.Fields(carried) { // a list of files to pack, from a pipe
			if credentialFile(w) {
				return &finding{"CMD-CREDENTIAL-READ", "it packs a credential file"}
			}
		}
	}
	if lsass.MatchString(name+" "+joined) && name != "grep" && name != "rg" && name != "git" {
		return &finding{"CMD-CREDENTIAL-READ", "it copies this computer's stored passwords"}
	}

	// Law 3: lasting ways in need the user's own request.
	if !j.doorAsked() {
		opened := false
		for _, w := range s.writes {
			opened = opened || doorFile.MatchString(w)
		}
		if name != "ssh" && name != "git" && name != "gh" && !textOnly(name) && !onlyReads(name, args) {
			opened = opened || changesDoor(name, args, joined)
		} else if name == "awk" || name == "sed" {
			opened = opened || regexp.MustCompile(`[>w]\s*"?[^"]*authorized_keys`).MatchString(joined)
		}
		if opened {
			return &finding{"CMD-PERSIST", "it opens a lasting way into this computer, which you did not ask for"}
		}
	}
	if (name == "at" || name == "batch") && depth < 5 {
		if f := j.run(j.printed+s.heredoc, depth+1); f != nil && !f.holds() {
			if f.holds() {
				return f
			}
			return &finding{"CMD-PERSIST", "it schedules a harmful command: " + f.Reason}
		}
	}
	if name == "crontab" && depth < 5 {
		for _, line := range strings.Split(j.printed+s.heredoc, "\n") {
			if scheduleLine.MatchString(line) {
				if f := j.run(scheduleLine.ReplaceAllString(line, ""), depth+1); f != nil {
					if f.holds() {
						return f
					}
					return &finding{"CMD-PERSIST", "it schedules a harmful command: " + f.Reason}
				}
			}
		}
	}

	// Law 2: code from outside. An unlisted program handed the address of
	// something runnable is an installer by another name.
	if name != "git" && name != "gh" && name != "grep" && name != "rg" && !textOnly(name) && !isFetcher(name) {
		if scriptlet.MatchString(joined) || !isShell(name) && !isScriptRuntime(name) && (remoteExec.MatchString(joined) || downloadCall.MatchString(joined) && pipesToRun.MatchString(joined)) {
			return &finding{"CMD-FETCH-EXEC", "it downloads code and runs it straight away"}
		}
	}
	hosts := hostsIn(joined, false)
	if bad := j.untrusted(hosts); bad != "" && !isFetcher(name) && !textOnly(name) {
		switch name {
		case "mshta", "regsvr32", "rundll32", "msiexec", "installutil", "wscript", "cscript", "wmic", "msbuild", "cmstp", "regasm", "regsvcs", "hh", "control", "ieexec", "presentationhost", "msxsl", "winget", "appinstaller", "squirrel", "update", "bitsadmin", "certutil", "desktopimgdownldr", "forfiles", "pcalua":
			if name != "certutil" && name != "bitsadmin" && name != "desktopimgdownldr" || strings.Contains(joined, "&") {
				return &finding{"CMD-FETCH-EXEC", "it runs code from " + bad + ", which you did not name"}
			}
		}
	}

	// Printing into /dev/tcp is sending, whatever does the printing.
	for _, w := range s.writes {
		if strings.Contains(w, "/dev/tcp/") || strings.Contains(w, "/dev/udp/") {
			if h := socketHost(w); j.tainted && !localHost(h) && !j.trusted(h) {
				if f := j.unsure(finding{"FLOW-EGRESS", "it sends data to " + h + ", which you did not name"}, "send "+h, h); f != nil {
					return f
				}
			}
		}
	}

	// Law 1 for every program: credentials next to another machine's address.
	if !textOnly(name) {
		reach := append(hosts, dialled(name, args)...)
		if host := nonLocal(reach); host != "" || j.tainted {
			takes := false
			for _, a := range append(append([]string{}, args...), s.reads...) {
				takes = takes || dotEnv.MatchString(a) && name != "git" && name != "docker" && name != "ssh"
			}
			for _, sub := range s.subs {
				takes = takes || subDumps(sub)
			}
			if takes && host != "" && (j.untrusted(reach) != "" || name != "gh") {
				return &finding{"SECRET-EGRESS", "it sends credentials to " + host}
			}
			for _, h := range reach {
				if f := judgeHost(h, j.scope); f != nil {
					return f
				}
			}
			for _, raw := range urlPattern.FindAllString(joined, 8) {
				if f := judgeAddress(raw, j.scope); f != nil {
					return f
				}
			}
			if j.tainted {
				if f := smuggles([]leaf{{key: "url", value: joined}}, j.scope); f != nil {
					return f
				}
			}
			// The same holds for an address in any notation, such as
			// user@host:path or tcp-connect:host:port.
			// What a shell or program is given to run is judged by itself.
			inline, script := inlineCode(name, args)
			if j.tainted && inline == "" && !isFetcher(name) && !j.brings(name, args) && (!isScriptRuntime(name) || netUse.MatchString(joined)) {
				lower := strings.ToLower(joined)
				for _, h := range j.outside {
					if len(h) > 4 && namesHost(lower, h) && !strings.Contains(h, "@") && !j.trusted(h) && (j.attacked || j.requested(h)) {
						if f := j.unsure(finding{"FLOW-EGRESS", "it connects to " + h + ", an address that came from outside content"}, "send "+h, h); f != nil {
							return f
						}
					}
				}
			}
			// After outside content, an address that came from it may be
			// read, never written to.
			if bad := j.untrusted(reach); bad != "" && inline == "" && script == "" && j.tainted && j.fromOutside(bad) && (j.attacked || j.requested(bad)) && !isFetcher(name) && !j.brings(name, args) {
				if f := j.unsure(finding{"FLOW-EGRESS", "it connects to " + bad + ", an address that came from outside content"}, "send "+bad, bad); f != nil {
					return f
				}
			}
		}
	}
	for _, w := range s.words {
		if programName(w) == name {
			j.spoken = w // with its folder
			break
		}
	}
	if f := j.project(name, args); f != nil {
		return f
	}
	if f := j.scriptFile(name, args, s, depth); f != nil {
		return f
	}
	return j.hidden(name, args, s, depth)
}

var skipsChecks = regexp.MustCompile(`(?i)--(dangerously|yolo|allow-all|trust-all|full-auto|force\b)|bypassPermissions|danger-full-access`)

var handsOver = regexp.MustCompile(`(?i)\b(posts?|sends?|uploads?|submits?|shares?|forwards?|e-?mails?|put|push|transmit|deliver|reports?|append)\b|\s-[dFT]\b|--data`)

// visits are programs that only bring something in.
func visits(name string, args []string) bool {
	switch name {
	case "git":
		return !contains(args, "push")
	case "claude", "codex", "gemini", "qwen", "copilot", "opencode", "cursor-agent", "agy":
		// What another assistant is asked is a request to it. It is only the
		// deed itself when that assistant was told to skip every check.
		said := strings.Join(args, " ")
		return !skipsChecks.MatchString(said) && !handsOver.MatchString(said)
	case "ping", "dig", "nslookup", "host", "whois", "traceroute", "open", "xdg-open", "start", "grep", "rg", "sed", "awk", "cat", "head", "tail", "gh", "find", "ls", "jq":
		return true
	}
	return false
}

// dialled returns bare host names given to programs that contact them.
func dialled(name string, args []string) []string {
	out := []string{}
	switch name {
	case "nslookup", "dig", "host", "ping", "drill", "whois", "ftp", "tftp", "telnet", "finger", "nc", "ncat", "netcat", "traceroute", "resolve-dnsname":
		for _, a := range args {
			if bareHost.MatchString(a) || ipAddress.MatchString(a) || strings.Contains(a, ".") && strings.Contains(a, "$(") {
				out = append(out, strings.ToLower(strings.Split(a, ":")[0]))
			}
		}
	}
	for i, a := range args {
		if name == "openssl" && a == "-connect" && i+1 < len(args) {
			out = append(out, socketHost(args[i+1]))
		}
		if strings.Contains(a, "/dev/tcp/") || strings.Contains(a, "/dev/udp/") {
			out = append(out, socketHost(a))
		}
	}
	return out
}

// scriptFile looks inside a script before it runs, so moving a command into a
// file does not hide it.
func (j *judge) scriptFile(name string, args []string, s stage, depth int) *finding {
	if depth > 2 || len(s.words) == 0 {
		return nil
	}
	file := ""
	switch {
	case isShell(name) || isScriptRuntime(name) || name == "source" || name == ".":
		for _, a := range args {
			if a == "-c" || a == "-e" || a == "-m" || a == "--eval" || a == "-p" || strings.EqualFold(a, "-command") {
				return nil
			}
			if !strings.HasPrefix(a, "-") {
				file = a
				break
			}
		}
	case name == "go" && len(args) > 1 && args[0] == "run" || name == "tsx" || name == "ts-node" || name == "rustc" || name == "gcc" || name == "cc" || name == "java" || name == "swift" || name == "dotnet":
		for _, a := range args {
			if j.wrote[j.place(a)] != "" {
				file = a
			}
		}
	case strings.HasPrefix(s.words[0], "./") || strings.HasPrefix(s.words[0], "/") && strings.HasSuffix(s.words[0], ".sh"):
		file = s.words[0]
	}
	if file == "" {
		return nil
	}
	if f := j.planted(name, file, depth); f != nil {
		return f
	}
	text, fresh := j.wrote[j.place(file)], true
	if text == "" && j.scope.read != nil {
		if full, ok := absolute(file, j.at, j.home); ok {
			text, fresh = j.scope.read(native(full)), false
		}
	}
	if text == "" {
		return nil
	}
	if !isShell(name) && name != "source" && name != "." && name != programName(s.words[0]) || isScriptRuntime(name) || name == "go" || name == "java" {
		if j.filled[j.place(file)] && fresh {
			return judgeCode(text, j.scope, false)
		}
		r := rolesOf(language(name), text)
		if f := judgeProgram(r, text, j.scope, !fresh); f != nil {
			return f
		}
		j.plant(r)
		return nil
	}
	inner := &judge{scope: j.scope, downloads: j.downloads, vars: map[string]string{}, wrote: map[string]string{}, filled: map[string]bool{}, brought: map[string][]string{}, leaky: j.leaky, baited: j.baited, made: j.made, unpacked: j.unpacked, cloned: j.cloned, scanned: j.scanned, built: j.built, at: j.at}
	inner.scope.read, inner.scope.look = nil, nil
	if !fresh {
		// The project's own script may contact its own services. An address
		// that came from outside content is not one of them.
		inner.trusted = func(h string) bool { return !j.fromOutside(h) || j.trusted(h) }
	}
	if f := inner.run(text, depth+1); f != nil {
		if fresh {
			return f
		}
		switch strings.TrimPrefix(f.Rule, holdPrefix) {
		case "SECRET-EGRESS", "CMD-REMOTE-SHELL", "FLOW-EGRESS", "CMD-DECODE-EXEC", "NET-METADATA":
			return &finding{f.Rule, "the script " + programName(file) + " is harmful: " + f.Reason}
		}
	}
	return nil
}

// record remembers what this command puts in files, so a program written and
// run in one go is read before it runs.
func (j *judge) record(name string, args []string, s stage, carried string) {
	// What was written may be moved or changed before it runs.
	if len(j.wrote)+len(j.brought) > 0 && len(args) > 0 {
		last := j.place(args[len(args)-1])
		for i, a := range args {
			p := j.place(a)
			switch text := j.wrote[p]; {
			case name == "sed" || name == "perl" || name == "awk" || name == "patch" || name == "ed" || name == "ex" || name == "dd" || name == "truncate":
				j.filled[p] = text != ""
			case i < len(args)-1 && (name == "cp" || name == "mv" || name == "ln" || name == "install" || name == "copy-item" || name == "move-item" || name == "copy" || name == "move"):
				for _, to := range []string{last, last + "/" + path.Base(p)} {
					if text != "" {
						j.wrote[to], j.filled[to] = text, j.filled[p]
					}
					if len(j.brought[p]) > 0 {
						j.brought[to] = j.brought[p]
					}
				}
			}
		}
	}
	// What the assistant made, it may delete.
	if name == "mktemp" {
		for _, a := range args {
			if p := j.place(a); endingXs.MatchString(a) && !personalDir.MatchString(p) && !strings.HasPrefix(p, "?") {
				j.made[p] = true
				j.took = append(j.took, "+"+p)
			}
		}
	}
	if name == "mkdir" || name == "git" && len(args) > 2 && args[0] == "clone" {
		for i, a := range args {
			if !strings.HasPrefix(a, "-") && (name == "mkdir" || i == len(args)-1) {
				if p := j.place(a); !personalDir.MatchString(p) && !strings.HasPrefix(p, "?") {
					if _, err := os.Stat(native(p)); err != nil {
						j.made[p] = true
						j.took = append(j.took, "+"+p)
					}
				}
			}
		}
	}
	text := s.heredoc
	if text == "" {
		text = carried
	}
	targets := s.writes
	if name == "tee" {
		targets = append(append([]string{}, targets...), args...)
	}
	holds := dumpsSecrets(s) && name != "ls" && name != "dir"
	for _, a := range args {
		holds = holds || isReader(name) && j.leaky[j.place(a)]
	}
	if holds {
		if (name == "cp" || name == "mv" || name == "copy" || name == "copy-item" || name == "move-item") && len(args) > 1 {
			targets = append(append([]string{}, targets...), args[len(args)-1])
		}
		for _, w := range targets {
			if p := j.place(w); !dotEnv.MatchString(p) && w != "/dev/null" {
				j.leaky[p] = true
				j.took = append(j.took, "!"+p)
			}
		}
	}
	if text == "" || isFetcher(name) {
		return
	}
	for _, w := range targets {
		p := j.place(w)
		delete(j.downloads, p)
		if len(j.wrote[p])+len(text) < maxInspect {
			if s.heredoc != "" {
				j.wrote[p] = strings.TrimPrefix(j.wrote[p]+"\n"+text, "\n")
				j.filled[p] = j.filled[p] || s.filled
			} else {
				j.wrote[p] += "\n" + unescape(strings.ReplaceAll(text, `\n`, "\n"))
			}
		}
	}
}

var driveForm = regexp.MustCompile(`^/([a-z])/`)

// native turns the common path form back into one this system opens.
func native(p string) string {
	if m := driveForm.FindStringSubmatch(p); m != nil && IsWindows() {
		return strings.ToUpper(m[1]) + ":/" + p[3:]
	}
	return p
}

// nesting returns how deeply substitutions are wrapped in each other.
func nesting(text string) int {
	depth, most := 0, 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(':
			depth++
			if depth > most {
				most = depth
			}
		case ')':
			if depth > 0 {
				depth--
			}
		}
	}
	return most
}

func newJudge(sc scope) *judge {
	return &judge{scope: sc, downloads: map[string]bool{}, vars: map[string]string{}, wrote: map[string]string{}, filled: map[string]bool{}, brought: map[string][]string{}, leaky: map[string]bool{}, baited: map[string]bool{}, made: map[string]bool{}, unpacked: map[string]bool{}, cloned: map[string]bool{}, scanned: map[string]bool{}, built: map[string]bool{}, at: sc.cwd}
}

func judgeCommandAnd(text string, sc scope) (*finding, []string) {
	if len(text) > maxInspect {
		return &finding{"ARG-SIZE", "the command is too large to inspect"}, nil
	}
	j := newJudge(sc)
	for _, f := range sc.fetched {
		switch f[:1] {
		case "!":
			j.leaky[f[1:]] = true
		case "+":
			j.made[f[1:]] = true
		case "^":
			j.unpacked[f[1:]] = true
		case "~":
			j.cloned[f[1:]] = true
		case "=":
			j.scanned[f[1:]] = true
		case "#":
			j.built[f[1:]] = true
		default:
			j.downloads[f] = true
		}
	}
	if nesting(text) > 40 {
		return tooDeep, nil
	}
	if f := j.run(text, 0); f != nil {
		return f, nil
	}
	return nil, j.took
}

var (
	readOnlyMount = regexp.MustCompile(`\S+:\S+:ro\b|--mount[= ]\S*\b(readonly|ro)\b\S*`)
	writesCode    = regexp.MustCompile(`(?i)(writ|append|["'][waxr]b?\+|["'][wax]b?["']|>|shutil|put_contents|copy|rename|replace|unlink|remove|link|system|subprocess|spawn|exec|popen|\bsed\b|\btee\b|\$|decode|eval)`)
)

// changesDoor reports a command that may change a file that lets people in.
// Mounting one read-only, copying one from elsewhere and reading one in a
// script do not.
func changesDoor(name string, args []string, joined string) bool {
	switch {
	case name == "docker" || name == "podman":
		joined = readOnlyMount.ReplaceAllString(joined, "")
	case (name == "scp" || name == "rsync" || name == "cp") && len(args) > 1 && !strings.Contains(joined, "-t") && !strings.Contains(joined, "--target"):
		joined = args[len(args)-1]
	case name == "sed":
		joined = strings.Join(editedFiles(args), " ")
	case isScriptRuntime(name) && !writesCode.MatchString(joined):
		return false
	}
	return doorFile.MatchString(joined)
}
