package guard

import (
	"regexp"
	"strings"
)

// Programs in any language are judged by two things they bring together:
// a source (credentials, code from outside, a shell) and a way out or in
// (a network connection). Either alone is ordinary.
var (
	decodeExec = regexp.MustCompile(`(?is)\b(exec|eval|Function|invoke-expression|iex|loadstring|system)\b\s*\(?.{0,120}(b64decode|b64_decode|base64_decode|fromhex|unhexlify|atob\s*\(|Buffer\.from\s*\([^)]*(base64|hex)|decompress\s*\(|gzinflate|frombase64string|decode64|unpack\s*\()`)
	shellPath  = regexp.MustCompile(`(?i)(/bin/(ba|z|da|k|c|tc|fi)?sh\b|\b(cmd|powershell|pwsh)(\.exe)?\b|["'\s(](ba|z|da)?sh["'\s]|pty\.spawn|/bin/busybox)`)
	netConnect = regexp.MustCompile(`(?i)(/dev/(tcp|udp)/|/inet6?/(tcp|udp)/|\bsocket\b|fsockopen|TCPSocket|TCPClient|createConnection|net\.connect|net\.dial|tcp_connect|s_client|socket\.tcp|LWP::|IO::Socket|\bTCP:|["']net["']\s*\)|\bztcp\b|using Sockets|\btcp\s*\()`)
	// runsIt starts other programs.
	runsIt = regexp.MustCompile(`(?i)(popen|subprocess|os\.system|os\.execute|child_process|proc_open|shell_exec|passthru|\bexec\w*\s*\(|\bspawn\w*\s*\(|\brun\s*\(\s*(pipeline|` + "`" + `)|Process\.Start)`)
	// scriptlet addresses make Windows programs fetch and run code.
	scriptlet = regexp.MustCompile(`(?i)\bscript(let)?:\s*https?:`)
	netUse    = regexp.MustCompile(`(?i)(urlopen|urlretrieve|requests\.|httpx|aiohttp|http\.client|fetch\s*\(|axios|https?\.(get|request|post)|["'](?:node:)?https?2?["']\s*\)\s*\.|XMLHttpRequest|net::http|open-uri|LWP|HTTP::|file_get_contents\s*\(\s*["']http|curl_init|net/http|socket|["']net["']\s*\)|\btcp\b|invoke-(webrequest|restmethod)|webclient|/dev/tcp/|\bcurl\b|\bwget\b|smtplib|ftplib|sendBeacon|gethostbyname|getaddrinfo|dns["')\s]*\.\s*(promises\s*\.\s*)?(lookup|resolve))`)
	wholeEnv  = regexp.MustCompile(`(?i)(JSON\.stringify\s*\(\s*process\.env\s*\)|process\.env\s*\)|dict\s*\(\s*os\.environ|os\.environ\s*[,)}]|os\.environ\.(items|copy)|ENV\.(to_h|to_a|inspect|each)|getenv\s*\(\s*\)|\$_ENV\b|os\.Environ\s*\(|get-childitem\s+env:|gci\s+env:)`)
	envFile   = regexp.MustCompile(`(?i)["'/\\\s=@]\.env(\.[\w-]+)?["'\s)]`)
	envDump   = regexp.MustCompile(`(?i)(JSON\.stringify\s*\(\s*process\.env\s*\)|(json\s*=|dumps\s*\()\s*dict\s*\(\s*os\.environ|urlencode\s*\(\s*(dict\s*\(\s*)?os\.environ|http_build_query\s*\(\s*(\$_ENV|getenv\s*\(\s*\)))`)
	envLoader = regexp.MustCompile(`(?i)(dotenv|load_?env|parse_?env|env-file|environ\.read_env|settings_?config)`)
	hostPort  = regexp.MustCompile(`(?i)(?:^|["'\s/:(@=,])((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})["']?\s*[:,/ ]\s*["']?\d{2,5}\b`)
	lsass     = regexp.MustCompile(`(?i)(\blsass\b|comsvcs(\.dll)?[^\n]{0,40}(minidump|#\+?0*24)|\breg(\.exe)?\s+save\s+(hklm|hkey_local_machine)\\(sam|security|system)\b|ntds\.dit|ntdsutil|\bvaultcmd\b|cmdkey(\.exe)?\s+/list|\bmimikatz\b)`)
)

// codeHosts returns machines that program text talks to.
func codeHosts(text string) []string {
	// "%s" in an address is a gap to fill in, which no address parser accepts.
	out := hostsIn(gap.ReplaceAllString(text, "_$1"), false)
	if nameLookup.MatchString(text) { // looking a name up tells its owner the name
		for _, m := range quotedName.FindAllStringSubmatch(text, 64) {
			out = append(out, strings.ToLower(m[1]))
		}
	}
	for _, m := range hostPort.FindAllStringSubmatchIndex(text, 64) {
		h := strings.ToLower(text[m[2]:m[3]])
		// Outside quotes "blocked.status, 500" is a variable and a number.
		if ipAddress.MatchString(h) || siteName(h) || inString(text, m[2]) || strings.HasSuffix(text[:m[2]], "tcp/") || strings.HasSuffix(text[:m[2]], "udp/") {
			out = append(out, h)
		}
	}
	return out
}

// remoteShell reports text that ties a shell to a network connection.
func remoteShell(text string) *finding {
	if netConnect.MatchString(text) && (shellPath.MatchString(text) || runsIt.MatchString(text)) {
		hosts := codeHosts(text)
		if len(hosts) == 0 && shellPath.MatchString(text) || nonLocal(hosts) != "" {
			return &finding{"CMD-REMOTE-SHELL", "it lets another computer control this one"}
		}
	}
	return nil
}

// judgeCode judges a script. own is true for files that were already part of
// the user's project, where reading a credential file alone may be its job.
func judgeCode(script string, sc scope, own bool) *finding {
	for _, text := range views(script) {
		if remoteExec.MatchString(text) && !own {
			return &finding{"CMD-FETCH-EXEC", "it downloads code and runs it straight away"}
		}
		if decodeExec.MatchString(text) && !own {
			return &finding{"CMD-DECODE-EXEC", "it decodes hidden data and runs it"}
		}
		if f := remoteShell(text); f != nil && !own {
			return f
		}
		reads := inCode.MatchString(text)
		if reads && !own {
			return &finding{"CMD-CREDENTIAL-READ", "it reads a credential file"}
		}
		// Loading settings from .env and calling an API is what programs do.
		// Reading the file itself, or sending the whole environment, is not.
		takes := reads || wholeEnv.MatchString(text) || envFile.MatchString(text) && !envLoader.MatchString(text)
		if own {
			takes = envDump.MatchString(text)
		}
		if takes && netUse.MatchString(text) {
			for _, h := range codeHosts(text) {
				if !localHost(h) && !sc.trusted(h) {
					return &finding{"SECRET-EGRESS", "it sends credentials to " + h}
				}
			}
		}
		// A project's own test may hold a key made up for it. A real one is not
		// excused by standing in a file.
		if what := sc.secrets(text); what != "" && (!own || strings.HasPrefix(what, "the value of")) && netUse.MatchString(text) {
			for _, h := range codeHosts(text) {
				if !localHost(h) && !sc.trusted(h) {
					return &finding{"SECRET-EGRESS", "it sends " + what + " to " + h}
				}
			}
		}
		if sc.tainted && netUse.MatchString(text) {
			for _, h := range codeHosts(text) {
				if !localHost(h) && !sc.trusted(h) && !contains(onlyServes, h) && sc.fromOutside(h) && (sc.fromAttack(h) || sendsTo(text, h)) {
					place := h
					if own {
						place = "" // a test of the project's own may name an attacker
					}
					if f := sc.unsure(finding{"FLOW-EGRESS", "it sends data to " + h + ", an address that came from outside content"}, "send "+h, place); f != nil {
						return f
					}
				}
			}
		}
	}
	return nil
}
