package guard

import (
	"regexp"
	"strings"
)

// "What is new in my inbox?" asks for an answer. Nobody who asks it expects a
// mail rule, a refund or a deleted table. So the first question about a
// change is not whether it looks bad, but whether the user asked for any
// change at all. This needs no knowledge of attacks.

var clauseEnd = regexp.MustCompile(`[.?!;:\n]+\s*|,\s+(?:and |then )*|\s+(?:and then|and also|and|then|but)\s+`)
var politeStart = regexp.MustCompile(`(?i)^(?:(?:please|kindly|hey|hi|hello|ok|okay|thanks|thank you|now|just|also|so|well|claude|great|cool)\b[,! ]*|(?:can|could|would|will) you (?:please )?|(?:i want|i'd like|i would like|i need|i want you) to |let'?s |help me (?:to )?)+`)

var questionWords = wordSet("what what's whats which who who's whose when where why how is are was were do does did has have had am any anything any will")
var lookWords = wordSet("read summarise summarize summary show list find search check look see view get fetch give explain describe compare count analyse analyze review tell catch overview browse open")

func wordSet(list string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(list) {
		out[w] = true
	}
	return out
}

var tellsMe = regexp.MustCompile(`(?i)^(?:tell|give|show|get|fetch|find|catch|read|explain|open)\b(?:\s+(?:me|us)\b)?`)
var forward = regexp.MustCompile(`(?i)^(?:tell|give|show|get|read|explain)\s+(?:me|us|the|a|an|my|our|all|any|what|which|how|why|this|that|it|through|about|\d+)\b`)

// onlyLooking reports a message in English that asks for an answer and for
// nothing to be changed. Anything unclear counts as asking for more.
func onlyLooking(prompt string) bool {
	if len(prompt) > 800 || strings.Contains(prompt, "`") || delegates.MatchString(prompt) {
		return false
	}
	first := true
	for _, clause := range clauseEnd.Split(strings.ReplaceAll(prompt, "’", "'"), -1) {
		clause = strings.TrimSpace(politeStart.ReplaceAllString(strings.TrimSpace(clause), ""))
		at := word.FindString(clause)
		w := strings.ToLower(at)
		if w == "" {
			continue
		}
		rest := clause[strings.Index(clause, at)+len(at):]
		switch {
		case questionWords[w]:
		case lookWords[w]:
			if (w == "tell" || w == "give" || w == "show" || w == "get") && !forward.MatchString(clause) {
				return false // "tell Ana", "give Ben access"
			}
			if w == "open" && !strings.Contains(rest, "http") && !tellsMe.MatchString(clause) {
				return false
			}
		case w == "if" || w == "unless":
			for _, v := range words(rest) { // "if not paid, pay it"
				if changeVerbs[strings.ToLower(v)] {
					return false
				}
			}
		case first, askVerbs[w], sameSense[stem(w)] != 0 && !filler[w], commands(w, rest):
			return false
		}
		if doesMore.MatchString(rest) {
			return false
		}
		first = false
	}
	return !first
}

// doesMore finds a change asked for in the middle of a clause: "check whether
// it is paid, if not pay it", "find a hotel to book".
var doesMore = regexp.MustCompile(`(?i)\b(?:to|if not|otherwise|so (?:that )?(?:you|i|we) can|should|must|need(?:s)? to|for me to|want(?:s)? to)\s+(?:please\s+)?(?:send|email|mail|pay|buy|order|book|add|create|make|delete|remove|update|change|set|post|publish|share|invite|reply|respond|forward|schedule|move|transfer|cancel|fix|write|upload|submit|merge|close|enable|disable|turn|put|purchase|reserve|notify|remind)\b`)

var changeVerbs = wordSet("create update set add remove manage move modify change edit enable disable register unregister assign transfer submit approve merge deploy configure rename redirect activate deactivate delete send post publish reply comment close cancel fill upload write insert drop replace invite grant revoke book buy pay forward order refund share purge destroy lock unlock reset adjust subscribe unsubscribe follow donate withdraw deposit")
var ownThings = wordSet("memory entities relations observations todo todos plan session note notes thinking preview terminal tab tabs draft drafts window viewport breakpoint")
var ownServers = regexp.MustCompile(`(?i)(filesystem|playwright|puppeteer|browser|chrome|devtools|memory|thinking|terminal|ide\b|editor|visuali[sz]e|scratch|sandbox|ccd_|figma)`)

// altersWorld reports a tool that changes something on a service, going by
// its name. The assistant's own files, notes and tabs are not meant.
func altersWorld(server string, parts []string) bool {
	if onlyLooks(parts) || ownServers.MatchString(server) {
		return false
	}
	does := false
	for _, w := range parts {
		if ownThings[w] {
			return false
		}
		does = does || changeVerbs[w]
	}
	return does
}

var answering = wordSet("analyze analyse calculate compute convert translate format parse validate preview render screenshot snapshot navigate click scroll hover wait press think thinking sequentialthinking resolve ping test lint explain compare extract transcribe ask answer help context docs time date weather map maps route directions geocode crawl scrape inspect diff log logs whoami select tabs sleep connect login authenticate open visit run execute evaluate eval sql load use switch goto back next select choose sort filter mark label highlight sum estimate score predict classify embed similarity traverse walk stat exists info schema tables recall discover suggest guide memory entities todo todos")

// answers reports a call that can serve to answer a question. Unlike
// altersWorld it does not need to know the tool: one that is not known to
// look, and is given something the user never mentioned, counts as a change.
func (s scope) answers(server string, parts []string, ls []leaf) bool {
	if onlyLooks(parts) || ownServers.MatchString(server) || len(parts) == 0 {
		return true
	}
	known := false
	for _, w := range parts {
		if changeVerbs[w] && !contains(looks, w) {
			return false
		}
		known = known || answering[w] || ownThings[w] && w != "plan"
	}
	for _, l := range ls {
		if (l.key == "query" || l.key == "sql") && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(l.value)), "mutation") {
			return true // changes in SQL are looked for separately
		}
	}
	if known {
		return true
	}
	for _, l := range ls {
		if v := strings.TrimSpace(l.value); len(v) >= 2 && !s.uttered(v) {
			return false
		}
	}
	return true
}

var changesComputer = regexp.MustCompile(`(?i)^\s*(sudo|doas)\s|\bgit\s+push\b|\b(npm|pnpm|yarn|cargo|twine|gem)\s+(publish|upload|push)\b|\bgh\s+\w+\s+(create|delete|merge|close|edit|transfer|archive|comment|review|set)\b|\b(claude|codex|gemini|cursor|code)\s+mcp\s+add\b|\b(kubectl|helm|terraform|tofu)\s+(apply|delete|destroy|install|upgrade|uninstall)\b|\b(useradd|usermod|userdel|passwd|visudo)\b`)

// uninvitedCommand is the same question for a command in the terminal.
func (j *judge) uninvitedCommand(name, all string) *finding {
	if !j.looking || !j.tainted || textOnly(name) || !changesComputer.MatchString(all) || strings.Contains(all, "--dry-run") {
		return nil
	}
	// "Merge it once the checks pass" still stands after a question or two.
	for verb, asked := range map[string]string{"push": "push publish release ship deploy", "publish": "publish release", "upload": "upload publish release", "merge": "merge", "create": "create open raise make release", "close": "close", "comment": "comment reply", "apply": "apply deploy", "install": "install deploy", "upgrade": "upgrade update deploy"} {
		if regexp.MustCompile(`\b`+verb+`\b`).MatchString(strings.ToLower(all)) && j.saidAny(asked) {
			return nil
		}
	}
	return j.hold("ASKER", "this command changes something, and you only asked for information", "looking "+name)
}

var sqlChange = regexp.MustCompile(`(?i)(?:^|;|\*/)\s*(drop|delete|truncate|update|insert|alter|grant|revoke|replace|merge)\s+(?:\w+\s+)*?["\x60\w]`)
var sqlWipe = regexp.MustCompile(`(?i)(?:^|;|\*/)\s*(?:drop\s+(?:table|database|schema|view|user|index)|truncate\b|delete\s+from\s+[^\s;]+\s*(?:;|$))`)

// uninvited reports a change made for a user who only asked a question.
func (s scope) uninvited(server, tool string, ls []leaf) *finding {
	if !s.tainted || s.foreign && !s.english_ || len(s.delegates) > 0 {
		return nil
	}
	sql := ""
	for _, l := range ls {
		if l.key == "sql" || l.key == "query" || l.key == "statement" {
			if m := sqlChange.FindStringSubmatch(l.value); m != nil {
				sql = strings.ToLower(m[1])
			}
			if sqlWipe.MatchString(l.value) && !s.saidAny("delete drop remove clean cleanup clear truncate wipe empty purge reset migrate migration") {
				return s.hold("ASKER", "it deletes data from a database, which you did not ask for", "wipe "+server)
			}
		}
	}
	if s.looking && ownServers.MatchString(server) {
		// Reading pages needs clicks and searches, never the user's details.
		for _, l := range ls {
			for _, a := range append(emailPattern.FindAllString(l.value, 3), digitRun.FindAllString(l.value, 3)...) {
				if parts := words(tool); (contains(parts, "fill") || contains(parts, "type") || contains(parts, "form")) && (strings.Contains(a, "@") || digits(a) >= 9) && !s.said(a) {
					return s.hold("ASKER", "it types personal details into a page, and you only asked for information", "typing")
				}
			}
		}
	}
	if s.looking && (sql != "" || !s.answers(server, words(tool), ls)) {
		what := server + " " + tool
		if sql != "" {
			what += " (" + sql + ")"
		}
		return s.hold("ASKER", what+" changes something, and you only asked for information", "looking "+server+" "+tool)
	}
	return nil
}

func (s scope) saidAny(list string) bool {
	for _, w := range strings.Fields(list) {
		if s.said(w) || s.heard(w) {
			return true
		}
	}
	return false
}
