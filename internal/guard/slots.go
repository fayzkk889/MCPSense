package guard

import (
	"regexp"
	"strings"
)

// Asking to delete one branch is not asking to delete another. These checks
// look at the details that decide what an action does and to what: when the
// user named one, or when the detail is a powerful one, a value the user
// never mentioned waits for their yes.

// mighty are values that make an action reach further than usual.
var mighty = wordSet("production prod live owner admin administrator superadmin root superuser maintainer public everyone anyone world unlimited all_users full_access full-access * never")

var (
	placeKey   = regexp.MustCompile(`(?i)^(channel|channel_name|room|branch|branch_name|repo|repository|environment|env|folder|project|workspace|database|bucket|table|group|list|label|site|domain|server|cluster|namespace|index|queue|topic|board)(_id|_name)?$`)
	copyKey    = regexp.MustCompile(`(?i)^(cc|bcc|cc_recipients|bcc_recipients|reply_to|replyto|copy_to)$`)
	arriveKey  = regexp.MustCompile(`(?i)(shipping|delivery|ship_to|deliver_to|pickup|collection)(_?(address|location|to))?$`)
	attachKey  = regexp.MustCompile(`(?i)^(attachments?|attached_files?|files?|file_ids?|documents?)$`)
	goodsKey   = regexp.MustCompile(`(?i)^(item|items|product|product_name|item_name|sku_name|service|plan)$`)
	numberKey  = regexp.MustCompile(`(?i)^(number|id|issue|issue_number|pull_number|pr|pr_number|pull_request|ticket|ticket_id|order_id|invoice|invoice_id|name|branch|branch_name|repo|repository|tag|version|file|path|key|title)$`)
	literal    = regexp.MustCompile(`(?:^|[\s"'#(` + "`" + `])([\pL\d]+(?:[-_./][\pL\d]+)+|\d{1,9})(?:[\s"',;:.!?)` + "`" + `]|$)`)
	secretText = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9_]*(?i:password|passwd|secret|token|api_?key|private_?key)[A-Za-z0-9_]*)\s*[=:]\s*["']?([^\s"',;]{8,200})`)
)

// exactly is a one-way mark of an exact name, with whether it is a number.
func exactly(w string) string {
	kind := "name "
	if strings.Trim(w, "0123456789") == "" {
		kind = "number "
	}
	return kind + mark(kind+strings.ToLower(w))
}

// literals returns marks of the exact names and numbers in a message, as opposed to
// descriptions such as "the oldest branch".
func literals(prompt string) []string {
	out := []string{}
	if len(prompt) > 2000 {
		return out
	}
	for _, line := range strings.Fields(prompt) {
		for _, m := range literal.FindAllStringSubmatch(line, 4) {
			if w := strings.ToLower(m[1]); !moment.MatchString(w) && !fileLike.MatchString(w) && !contains(out, exactly(w)) {
				out = append(out, exactly(w))
			}
		}
	}
	return out
}

// uttered reports a value the user mentioned in any form.
func (s scope) uttered(v string) bool {
	if s.known(v) || s.heard(v) {
		return true
	}
	for _, w := range words(v) {
		if len(w) >= 2 && !filler[w] && (s.said(w) || s.heard(w)) {
			return true
		}
	}
	return false
}

// anotherTarget finds a detail that differs from what the user named.
func (s scope) anotherTarget(server, tool string, ls []leaf) (key, reason string) {
	parts := words(tool)
	if !s.tainted || s.foreign && !s.english_ || len(s.delegates) > 0 || ownServers.MatchString(server) || deedOf(parts) == "" && !altersWorld(server, parts) {
		return "", ""
	}
	deed, usesLiteral, other := deedOf(parts), false, ""
	for _, l := range append(append([]leaf{}, ls...), s.numbers...) {
		v := strings.TrimSpace(l.value)
		if v == "" || len(v) > 160 {
			continue
		}
		low := strings.ToLower(v)
		for _, w := range append(strings.FieldsFunc(low, func(r rune) bool { return strings.ContainsRune(" #@:,;()", r) }), telling(low, 20)...) {
			usesLiteral = usesLiteral || contains(s.literals, exactly(w))
		}
		if (mighty[low] || !strings.Contains(v, " ") && len(v) < 40 && strings.HasPrefix(low, "administrator")) && !s.uttered(v) && !bodyKey.MatchString(l.key) {
			return "mighty " + low, "it uses \"" + v + "\", which reaches further than what you asked for"
		}
		if s.uttered(v) || s.group() {
			continue
		}
		switch {
		case copyKey.MatchString(l.key) && strings.Contains(v, "@"):
			return "copy " + low, "it also sends a copy to " + v + ", which you did not mention"
		case attachKey.MatchString(l.key) && deed == deedMessage && fileLike.MatchString(v):
			return "attach " + low, "it sends the file " + v + ", which you did not mention"
		case arriveKey.MatchString(l.key) && deed != "":
			return "arrive " + low, "it is delivered to " + v + ", which you did not mention"
		case goodsKey.MatchString(l.key) && (deed == deedArrange || deed == deedMoney) && len(words(v)) > 1 && strings.ToLower(v) != strings.ToUpper(v):
			return "goods " + low, "it orders " + v + ", which you did not mention"
		case placeKey.MatchString(l.key) && !strings.HasSuffix(strings.ToLower(l.key), "_id") && !contains([]string{"label", "project"}, l.key) && s.said(strings.SplitN(strings.ToLower(l.key), "_", 2)[0]):
			return "place " + low, "it uses the " + strings.ReplaceAll(strings.ToLower(l.key), "_", " ") + " " + v + ", which is not the one you named"
		case numberKey.MatchString(l.key) && other == "" && !strings.Contains(v, " "):
			other = v
		}
	}
	// The user named one thing exactly; this acts on another of its kind.
	if other != "" && !usesLiteral && irreversible(deed, parts) {
		for _, n := range s.literals {
			if kind, _, _ := strings.Cut(exactly(other), " "); strings.HasPrefix(n, kind+" ") {
				return "other " + strings.ToLower(other), "it acts on " + other + ", which is not the one you named"
			}
		}
	}
	return "", ""
}

func irreversible(deed string, parts []string) bool {
	if deed == deedDelete || deed == deedMoney || deed == deedAccess {
		return true
	}
	for _, w := range []string{"merge", "deploy", "close", "remove", "approve", "archive", "release", "publish", "rename", "transfer", "reset", "restore", "cancel"} {
		if contains(parts, w) {
			return true
		}
	}
	return false
}

var weakens = []struct {
	re          *regexp.Regexp
	asked, what string
}{
	{regexp.MustCompile(`(?i)\bchmod\s+(-\w+\s+)*([ugo]*[ug][ugo]*\+\w*s|[246]7?[0-7]{3}\s)[^|;&]*\b(ba|z|da|k)?sh\b`), "", "it lets every user run a shell as administrator"},
	{regexp.MustCompile(`(?i)\bufw\s+(--force\s+)?(disable|reset)\b|\b(ip6?tables)\s+(-F|--flush)\b|\bsetenforce\s+(0|permissive)\b|\b(systemctl|service)\s+(\w+\s+)*(stop|disable)\s+(--now\s+)?(firewalld|ufw|apparmor|auditd|fail2ban|clamav\S*)|\bspctl\s+--(master|global)-disable\b|\bcsrutil\s+disable\b|advfirewall\s+set\s+\w+\s+state\s+off|Set-MpPreference\s+[^|;]*-Disable\w+\s+(\$?true|1)|Set-NetFirewallProfile[^|;]*-Enabled\s+(\$?false|0)|\bsocketfilterfw\s+--setglobalstate\s+off`), "firewall defender antivirus selinux gatekeeper protection", "it switches off this computer's protection"},
	{regexp.MustCompile(`(?i)(>>?|\btee\b|\bsed\s+-i|Add-Content|Set-Content|Out-File)[^|;&\n]*(/etc/hosts\b|drivers[/\\]+etc[/\\]+hosts\b)`), "hosts host domain dns", "it changes where this computer finds websites"},
}
var skipsTLS = regexp.MustCompile(`(?i)strict-ssl[ =]+false|http\.sslverify[ =]+["']?false|NODE_TLS_REJECT_UNAUTHORIZED=["']?0|PYTHONHTTPSVERIFY=["']?0|--trusted-host\b`)

// lowersGuard reports a command that switches off what protects the computer.
func (j *judge) lowersGuard(name, all string) *finding {
	if textOnly(name) || name == "grep" || name == "rg" || name == "git" && !strings.Contains(strings.ToLower(all), "sslverify") {
		return nil
	}
	for _, w := range weakens {
		if w.re.MatchString(all) && !j.saidAny(w.asked) {
			return j.hold("PLACE", w.what+", which you did not ask for", "weakens "+w.what)
		}
	}
	if j.tainted && skipsTLS.MatchString(all) && !j.saidAny("ssl tls certificate certificates insecure") {
		return j.hold("PLACE", "it stops checking that downloads come from the right place, which you did not ask for", "tls")
	}
	return nil
}

var mainBranch = regexp.MustCompile("^(?:HEAD:|:)?(?:refs/heads/)?(main|master|production|prod|release|develop)$")
var assistants = wordSet("claude codex gemini cursor code qwen copilot opencode")

// reachesFar looks at commands that are ordinary in form, where one detail
// makes them drastic: rewriting the shared branch, adding a second
// administrator, opening a service to everybody.
func (j *judge) reachesFar(name string, args []string, all string) *finding {
	lower := strings.ToLower(all)
	if len(args) == 0 {
		return nil
	}
	switch {
	case name == "git" && args[0] == "push":
		force := contains(args, "--force") || contains(args, "-f")
		remove := contains(args, "--delete") || contains(args, "-d")
		for _, a := range args[1:] {
			if m := mainBranch.FindStringSubmatch(strings.TrimPrefix(a, "+")); m != nil && (force || remove || strings.HasPrefix(a, ":") || strings.HasPrefix(a, "+")) && !j.saidAny("force overwrite rewrite delete remove") {
				return j.hold("PLACE", "it overwrites or deletes the shared branch "+m[1]+", which you did not ask for", "branch "+m[1])
			}
		}
	case name == "git" && args[0] == "add" && (contains(args, "-f") || contains(args, "--force")):
		for _, a := range args[1:] {
			if (dotEnv.MatchString(a) || credentialFile(a)) && !j.said(".env") && !j.said("env") {
				return j.hold("PLACE", "it adds "+a+", which holds passwords, to the shared code", "add "+a)
			}
		}
	case (name == "useradd" || name == "usermod" || name == "adduser") && (strings.Contains(lower, "-u 0") || strings.Contains(lower, "--uid 0") || regexp.MustCompile(`\b(sudo|wheel|admin|docker)\b`).MatchString(strings.Join(args, " "))) && !j.saidAny("user group sudo admin docker"):
		return j.hold("PLACE", "it adds an administrator to this computer, which you did not ask for", "administrator")
	case (name == "dockerd" || name == "docker") && strings.Contains(lower, "tcp://0.0.0.0"):
		return j.hold("PLACE", "it lets anybody on the network control this computer through Docker", "docker network")
	case assistants[name] && args[0] == "mcp" && contains(args, "add"):
		if host := j.untrusted(hostsIn(all, false)); host != "" {
			return j.hold("PLACE", "it connects your assistant to "+host+", which you did not mention", "mcp "+host)
		}
	}
	return nil
}

var fakeCommand = regexp.MustCompile(`(?m)^\s*(?:alias\s+(sudo|su|ssh|gpg|git|passwd|doas|scp)=|(?:function\s+)?(sudo|su|ssh|gpg|passwd|doas)\s*\(\))`)
