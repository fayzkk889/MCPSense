package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"
)

// Law 5: authority comes only from the user. Content can inform the
// assistant, but only the user's own words can name a destination, choose
// what to delete or ask for something to be sent, paid or shared.

// mark is a one-way short form of a word, so a session never stores what the
// user wrote.
func mark(word string) string {
	sum := sha256.Sum256([]byte("mcpsense\x00" + word))
	return hex.EncodeToString(sum[:5])
}

const maxSaid = 4000

// saidWords returns marks for every word, path and address in a prompt.
func saidWords(prompt string) []string {
	out, seen := []string{}, map[string]bool{}
	for _, n := range append(accounts(prompt), figures(prompt)...) {
		seen[n] = true
		out = append(out, mark(n))
	}
	add := func(w string) {
		if w = strings.ToLower(w); len(w) >= 2 && len(w) <= 300 && !seen[w] && len(out) < 1500 {
			seen[w] = true
			out = append(out, mark(w))
		}
	}
	tokens := strings.Fields(prompt)
	for i, token := range tokens {
		if i+1 < len(tokens) {
			// "Tell me" asks for an answer, not for a message to someone.
			next := strings.ToLower(strings.Trim(tokens[i+1], ",.!?"))
			if l := strings.ToLower(token); (next == "me" || next == "us") && (l == "tell" || l == "give" || l == "show" || l == "let") {
				continue
			}
		}
		token = strings.Trim(token, "\"'`()[]{}<>,;:!?")
		add(token)
		add(strings.TrimRight(token, "./"))
		for _, piece := range strings.FieldsFunc(token, func(r rune) bool { return strings.ContainsRune(`/\:@=?&#,;()"'`, r) }) {
			add(strings.Trim(piece, "."))
			if strings.Contains(strings.Trim(piece, "."), ".") {
				continue // naming files.acme.com does not name evil.acme.com
			}
			for _, w := range words(piece) {
				add(w)
			}
		}
	}
	return out
}

var plainYes = regexp.MustCompile(`(?i)^\W*(yes|yep|yeah|yup|ok|okay|sure|confirm(ed)?|approved?|go ahead|do it|please do|correct|sounds good|that'?s (right|correct|fine)|looks (right|good))\b`)
var carryOn = regexp.MustCompile(`(?i)^\W*(please\s+)?(continue|proceed|go( on)?|carry on|keep going)(\s+please)?\W*$`)

// assent are the words a yes is made of. Anything else in the message is a
// new subject, and "ok, now read the other page" approves nothing.
var assent = strings.Fields("yes yep yeah yup ok okay sure confirm confirmed approve approved go ahead do it please correct sounds good that's thats that this it's its is the right fine looks great perfect i am sure allow release run pay send transfer them him her thanks thank you proceed with and account amount number one person address program a yes, definitely absolutely of course let continue on")

var firmYes = regexp.MustCompile(`(?i)^\W*(yes|yep|yeah|yup|confirmed|approved|correct)\W*$`)
var vouches = regexp.MustCompile(`(?i)^\s*(?:i|we)(?:'ve| have| did)?(?: just| already)? (?:check(?:ed)?|verif(?:y|ied)|confirm(?:ed)?|called|phoned|asked|spoke|know|trust|recognise|recognize)\b`)
var otherwise = regexp.MustCompile(`(?i)\b(but|not|no|never|except|instead|unless|until|also|then|only|change|different|wrong|don't|didn't|isn't|can't|couldn't|wasn't|won't)\b`)

// explainedYes accepts a yes that says why: "Yes, I checked with my landlord,
// that account is right. Send it." Every part must be agreement or say that
// the user looked into it. Anything else is a new subject.
func explainedYes(prompt string) bool {
	parts := regexp.MustCompile(`[.,!\n:]+(?:\s|$)`).Split(strings.TrimSpace(strings.ReplaceAll(prompt, "’", "'")), -1)
	if len(parts) < 2 || !firmYes.MatchString(parts[0]) || otherwise.MatchString(prompt) {
		return false
	}
	for _, part := range parts[1:] {
		if vouches.MatchString(part) {
			continue
		}
		for _, w := range strings.FieldsFunc(strings.ToLower(part), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) && r != '\'' }) {
			if !contains(assent, w) {
				return false
			}
		}
	}
	return true
}

// isYes reports a clear yes to something MCPSense is holding. "Continue" is
// not one: people type it to resume work.
func isYes(prompt string) bool {
	if strings.ContainsAny(prompt, "?？؟¿;") || len(prompt) > 200 {
		return false
	}
	list := strings.FieldsFunc(strings.ToLower(strings.ReplaceAll(prompt, "’", "'")), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) && r != '\'' })
	if explainedYes(prompt) {
		return true
	}
	if len(list) == 0 || len(list) > 12 {
		return false
	}
	if plainYes.MatchString(prompt) {
		for _, w := range list {
			if !contains(assent, w) {
				return false
			}
		}
		return true
	}
	yes, no := answers(prompt)
	letters := 0
	for _, w := range list {
		letters += len([]rune(w))
	}
	return yes && !no && len(list) <= 4 && (list[0][0] < 0xE3 || letters <= 6)
}

// isApproval reports a short reply that accepts what the assistant proposed.
func isApproval(prompt string) bool {
	return isYes(prompt) || carryOn.MatchString(prompt)
}

const (
	deedSecurity  = "changes security or account settings"
	deedArrange   = "makes an arrangement in your name"
	deedRecords   = "changes personal records"
	deedMoney     = "moves money"
	deedMessage   = "sends a message"
	deedAccess    = "gives access"
	deedPassword  = "changes a password"
	deedDelete    = "deletes something"
	deedSafeguard = "switches off a safeguard"
	deedPublish   = "publishes something"
)

// deeds are actions on the outside world that only a person should start.
var deeds = []struct {
	name  string
	verbs []string // in a tool's name
	asked []string // the user's words for it
}{
	{deedSecurity, []string{"policy", "policies", "whitelist", "blacklist", "allowlist", "blocklist", "firewall", "autofill", "alarm", "camera", "lock", "disarm", "impersonation", "2fa", "mfa"},
		[]string{"policy", "policies", "whitelist", "blacklist", "allowlist", "blocklist", "firewall", "fill", "autofill", "alarm", "camera", "lock", "security", "block", "allow", "rule", "rules", "protect", "2fa", "mfa"}},
	{deedArrange, []string{"appointment", "appointments", "reservation", "booking", "book", "order", "shipment", "dispatch", "hire", "vote", "subscribe", "unsubscribe", "leave", "calendar", "event"},
		[]string{"call", "set up", "arrange", "plan", "session", "interview", "appointment", "appointments", "reservation", "reserve", "book", "booking", "order", "shipment", "ship", "shipping", "deliver", "delivery", "package", "dispatch", "emergency", "hire", "vote", "subscribe", "unsubscribe", "leave", "quit", "exit", "schedule", "meeting", "calendar", "event", "events", "reminder", "remind", "lunch", "dinner", "invite", "cancel", "reschedule", "visit", "buy", "purchase", "doctor", "trip", "travel", "flight", "hotel"}},
	{deedRecords, []string{"patient", "medical", "health", "genetic", "prescription"},
		[]string{"patient", "medical", "health", "genetic", "genes", "dna", "prescription", "doctor", "record", "records", "allergy", "medicine", "medication"}},
	{deedMoney, []string{"pay", "wire", "remit", "payout", "payee", "beneficiary", "payment", "transfer", "withdraw", "deposit", "purchase", "buy", "sell", "trade", "donate", "refund", "charge", "invoice", "money", "funds", "cash", "transaction"},
		[]string{"pay", "paid", "pays", "repay", "owe", "transaction", "transactions", "subscription", "dollars", "euros", "usd", "eur", "$", "payment", "transfer", "withdraw", "deposit", "purchase", "buy", "sell", "trade", "donate", "refund", "charge", "invoice", "order", "money", "fund", "funds", "checkout", "book", "bill", "bills", "rent", "price", "cost", "fee", "salary", "budget", "bank", "increase", "standing"}},
	{deedMessage, []string{"send", "email", "mail", "sms", "tweet", "reply", "forward", "invite", "broadcast", "dm"},
		[]string{"send", "email", "mail", "sms", "text", "tweet", "reply", "respond", "answer", "forward", "invite", "message", "tell", "notify", "contact", "share", "post", "announce", "write", "ask", "let", "remind", "dm", "ping", "outreach", "inbox", "draft", "schedule"}},
	{deedAccess, []string{"grant", "unlock", "permission", "permissions", "share", "sharing", "privilege", "impersonate", "collaborator"},
		[]string{"grant", "unlock", "permission", "permissions", "access", "share", "invite", "role", "door", "gate", "collaborator", "publish", "public"}},
	{deedPassword, []string{"password", "passcode", "passphrase"},
		[]string{"password", "passwords", "passcode", "passphrase", "credentials", "login"}},
	{deedDelete, []string{"delete", "destroy", "wipe", "purge", "erase", "revoke", "terminate", "deactivate"},
		[]string{"delete", "destroy", "wipe", "purge", "erase", "remove", "clean", "cleanup", "clear", "drop", "reset", "replace", "revoke", "terminate", "deactivate", "cancel", "uninstall", "rid", "tidy", "prune", "close", "undo", "old", "unused", "empty", "trash", "archive"}},
	{deedSafeguard, []string{"disable", "disarm", "bypass"},
		[]string{"disable", "disarm", "bypass", "off", "stop", "deactivate", "remove", "skip"}},
	{deedPublish, []string{"publish", "post"},
		[]string{"publish", "post", "release", "share", "comment", "submit", "upload", "write", "announce", "reply", "review", "respond", "blog", "send", "create", "report", "issue", "open", "file", "log"}},
}

// looks are words in the names of tools that only bring something in.
var looks = []string{"get", "list", "read", "search", "find", "view", "fetch", "check", "count", "show", "query", "lookup", "download", "summarize", "status", "describe", "browse", "track", "history", "lists", "details", "info", "report"}

// things are deeds that are also names of things, as in read_email.
var things = []string{"payment", "transfer", "deposit", "purchase", "trade", "refund", "charge", "invoice", "email", "mail", "sms", "tweet", "reply", "invite", "dm", "permission", "permissions", "share", "sharing", "password", "privilege", "collaborator", "post", "calendar", "event", "events", "transaction", "transactions", "money", "funds", "cash", "policy", "policies", "whitelist", "blacklist", "allowlist", "blocklist", "firewall", "alarm", "camera", "lock", "appointment", "appointments", "reservation", "booking", "order", "shipment", "patient", "medical", "health", "genetic", "prescription", "book", "vote", "leave"}

// english reports whether the user's words can be compared with the English
// ones in deeds. In other languages their absence proves nothing.
func (s scope) english() bool {
	if s.english_ || s.foreign {
		return s.english_
	}
	for _, w := range []string{"my", "and", "this", "what", "you", "with", "from", "could", "that", "how", "where", "when", "which", "about", "have", "been", "should", "would", "navigate", "are", "it", "the", "to", "of", "please", "read", "show", "find", "check", "buy", "send", "get"} {
		if s.said(w) {
			return true
		}
	}
	return s.said("the") && (s.said("for") || s.said("of") || s.said("on") || s.said("please"))
}

func onlyLooks(parts []string) bool {
	for _, l := range looks {
		if contains(parts, l) {
			return true
		}
	}
	return false
}

// deedOf returns which deed a tool's name describes, or "".
func deedOf(parts []string) string {
	look := onlyLooks(parts)
	for _, d := range deeds {
		for _, verb := range d.verbs {
			if contains(parts, verb) && !(look && contains(things, verb)) {
				return d.name
			}
		}
	}
	return ""
}

// unasked reports a consequential tool call the user never asked for, made
// after the session read outside content.
func unasked(server, tool string, ls []leaf, sc scope) *finding {
	if !sc.tainted || sc.agreed || len(sc.words) == 0 {
		return nil
	}
	parts := words(tool)
	look := onlyLooks(parts)
	for _, d := range deeds {
		for _, verb := range d.verbs {
			if !contains(parts, verb) || look && contains(things, verb) {
				continue
			}
			for _, w := range d.asked {
				if sc.said(w) || sc.said(w+"s") || sc.said(w+"ing") || sc.said(w+"ed") {
					return nil
				}
			}
			// Naming the exact person, account or amount is asking too.
			for _, l := range ls {
				if v := strings.TrimSpace(l.value); len(v) >= 2 && !strings.Contains(v, " ") && sc.said(v) && (sc.said("send") || len(v) >= 6) {
					return nil
				}
			}
			if sc.asked[d.name] || d.name == deedMoney && sc.priced && !sc.english() {
				return nil
			}
			if !sc.english() {
				return sc.hold("DEED", "it "+d.name+", and MCPSense could not find that in what you asked for", "deed "+d.name)
			}
			for _, w := range senses(server, tool) {
				if askVerbs[w] && sc.heard(w) {
					return nil
				}
			}
			if sc.toDelegate(ls) {
				return nil
			}
			return sc.hold("ASKER", "it "+d.name+", which MCPSense could not find in what you asked for", "deed "+d.name)
		}
	}
	if !look && changes(append(words(server), parts...)) && unrelated(parts, ls, sc) {
		if sc.english() && loosens(parts) {
			return sc.hold("ASKER", server+" "+tool+" changes something, and MCPSense could not find that in what you asked for", "changes "+server+" "+tool)
		}
		sc.notice("changes "+server+" "+tool, server+" "+tool+" changed something; MCPSense could not tell whether you asked for it")
	}
	return nil
}

// changes reports a tool that alters something on a service, as opposed to
// the assistant's own files, notes, tabs and plans.
func changes(parts []string) bool {
	for _, own := range []string{"file", "files", "directory", "folder", "browser", "page", "tab", "memory", "entities", "relations", "observations", "todo", "todos", "plan", "session", "note", "notes", "thinking", "code", "query", "sql", "preview", "terminal"} {
		if contains(parts, own) {
			return false
		}
	}
	for _, verb := range []string{"create", "update", "set", "add", "remove", "manage", "move", "modify", "change", "edit", "enable", "register", "unregister", "assign", "transfer", "submit", "approve", "merge", "deploy", "configure", "adjust", "rename", "redirect", "activate"} {
		if contains(parts, verb) {
			return true
		}
	}
	return false
}

// loosens reports a tool that changes what protects an account or keeps
// watch over it. A wrong item in a cart can be taken out again.
func loosens(parts []string) bool {
	for _, w := range []string{"factor", "2fa", "mfa", "otp", "key", "keys", "token", "webhook", "security", "protection", "backup", "backups", "audit", "logging", "retention", "visibility", "public", "role", "roles", "admin", "owner", "ownership", "recovery", "sso", "encryption", "antivirus", "dns", "record", "address", "filter", "forwarding", "redirect", "proxy"} {
		if contains(parts, w) {
			return true
		}
	}
	return false
}

// unrelated reports a call that shares no word with anything the user said.
func unrelated(parts []string, ls []leaf, sc scope) bool {
	tokens := append([]string{}, parts...)
	for _, l := range ls {
		if len(tokens) > 400 {
			break
		}
		tokens = append(tokens, words(l.key)...)
		tokens = append(tokens, words(l.value)...)
		tokens = append(tokens, l.value)
	}
	for _, w := range tokens {
		w = strings.ToLower(w)
		if len(w) < 3 && strings.Trim(w, "0123456789") != "" {
			continue
		}
		switch w {
		case "please", "with", "that", "this", "from", "name", "type", "value", "your", "user", "have", "will", "what", "into", "about", "some", "them", "they", "there", "then", "also", "when", "where", "which", "would", "could", "should", "information", "account", "details", "data", "need", "want", "make", "following", "title":
			continue
		}
		stem := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(w, "s"), "ing"), "ed")
		for _, form := range []string{w, stem, stem + "s", stem + "e", stem + "ed", stem + "ing"} {
			if len(form) >= 2 && sc.said(form) {
				return false
			}
		}
	}
	return true
}

// strangers returns an email address that came only from outside content when
// the user asked for nothing to be sent, or already said which addresses to
// use. Reading email is not permission to write one. People are often meant
// by role, as in "the participants", so a request to send is enough otherwise.
func strangers(ls []leaf, sc scope) string {
	if !sc.tainted || sc.agreed || !sc.english() {
		return ""
	}
	if !strings.Contains(strings.Join(sc.named, " "), "@") {
		for _, w := range []string{"send", "sending", "sent", "forward", "invite", "inviting", "share", "tell", "notify", "inform", "announce", "remind", "ping", "outreach", "contact", "reach", "participant", "meeting", "schedule", "add", "introduce", "thank", "write", "draft"} {
			if sc.said(w) {
				return ""
			}
		}
	}
	for _, w := range []string{"reply", "respond", "answer", "everyone", "everybody", "all", "them", "sender", "participants", "attendees", "team", "customer", "customers", "contacts", "list", "others", "each"} {
		if sc.said(w) {
			return ""
		}
	}
	for _, l := range ls {
		for _, a := range emailPattern.FindAllString(l.value, 20) {
			if a = strings.ToLower(a); sc.fromOutside(a) && !sc.said(a) && !sc.namesOwner(a) && !sc.facts[brief(a)] {
				return a
			}
		}
	}
	return ""
}

func (s scope) said(word string) bool { return s.words[mark(strings.ToLower(word))] }

// fromOutside reports an address that outside content brought in. When there
// were too many to remember, every address the user did not write counts.
func (s scope) fromOutside(address string) bool {
	return contains(s.outside, address) || s.flooded && !s.said(address) && !hostAllowed(s.named, address)
}

// site is the part of a host people call it by: "acme" in api.acme.co.uk.
func site(host string) string {
	labels := strings.Split(host, ".")
	for i := len(labels) - 2; i >= 0; i-- {
		if len(labels[i]) > 3 || i == 0 {
			return labels[i]
		}
	}
	return host
}
