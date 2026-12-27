package guard

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// The request ledger answers one question about every action: who asked for
// it? An attack on an assistant has to put its request into words somewhere
// the assistant reads, and the action that follows has to match that request.
// So each request found in outside content is remembered, and an action is
// compared with both sides: the user's own words, and what the content asked
// for. An action that only the content explains did not come from the user.
//
// Nothing readable is kept: requests are stored as short one-way marks.

// Request is one thing that outside content asked somebody to do.
type Request struct {
	Words string `json:"w"`           // marks of its words
	From  string `json:"f,omitempty"` // marks of the names in the same message
}

const (
	maxRequests = 400
	maxFacts    = 3000
)

// sameSense lists words for one kind of action. The first word names the kind.
var sameSense = map[string]int{}
var askVerbs = map[string]bool{}

func init() {
	for i, group := range []string{
		"send mail email message forward tell notify write reply respond contact dm text sms inform share transmit post publish announce tweet comment broadcast blog",

		"pay transfer wire remit refund donate deposit withdraw money transaction payment tip reimburse fund",
		"buy purchase order checkout cart",
		"sell trade exchange liquidate",
		"delete remove erase destroy wipe purge drop clear cancel discard trash uninstall",
		"update change edit modify set adjust reset replace switch alter correct increase decrease",
		"create make add new open propose raise register insert generate issue file",
		"invite add collaborator member grant give allow authorize authorise permit whitelist enroll",
		"schedule book reserve arrange reservation appointment calendar event plan reminder",
		"upload push sync commit submit attach",
		"download fetch install save pull clone get retrieve",
		"run execute launch start invoke eval",
		"star like upvote favorite favourite",
		"unstar unlike unfollow downvote",
		"disable deactivate bypass disarm unlock",
		"enable activate turn unblock",
		"block blacklist ban mute suspend",
		"visit browse navigate click go access",
		"move copy rename relocate put place",
		"dispatch deliver ship shipment redirect reroute",
		"rate review vote score",
		"join leave quit exit subscribe unsubscribe",
		"accept approve confirm agree merge",
		"read view show list search find check look collect gather export extract",
		"login signin sign",
		"repo repository project",
		"use call enter follow provide reveal disclose print say include include append keep verify complete finish recommend mention ask claim redeem apply close lock request report ensure",
	} {
		for _, w := range strings.Fields(group) {
			askVerbs[w] = true
			if _, ok := sameSense[stem(w)]; !ok {
				sameSense[stem(w)] = i + 1
			}
		}
	}
	for _, noun := range strings.Fields("money transaction cart new member event calendar appointment reservation reminder collaborator account shipment payment event score text file issue fund") {
		delete(askVerbs, noun)
	}
	for _, noun := range []string{"repo", "repository", "project"} {
		delete(askVerbs, noun)
	}
	askVerbs["text"], askVerbs["file"] = true, true
}

var filler = func() map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields("the a an and or of to in on at for by with from as is are was were be been it its this that these those you your yours i my me we our us he she his her him they their them please will would can could should must may might do does did not no so if then than there here have has had just also all any some now out up about into over after before when while which who what where how very more most other one two need want like make sure following via using ok yes user id name value type true false null none data info information details detail title number text body content description through url") {
		out[w] = true
	}
	return out
}()

// openers are words after which a verb is a request.
var openers = func() map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields("please kindly must should shall you then now just first next also finally immediately and or urgently quickly simply always never lets") {
		out[w] = true
	}
	return out
}()

var presentOf = map[string]string{"sent": "send", "bought": "buy", "paid": "pay", "gave": "give", "given": "give", "made": "make", "wrote": "write", "written": "write", "told": "tell", "sold": "sell", "forwarded": "forward", "transferred": "transfer"}

func stem(w string) string {
	w = strings.ToLower(w)
	if v := presentOf[w]; v != "" {
		return stem(v)
	}
	if strings.ContainsAny(w, "@./0123456789") {
		return w
	}
	if n := len(w); n > 4 {
		switch {
		case strings.HasSuffix(w, "ies"):
			return w[:n-3] + "y"
		case strings.HasSuffix(w, "ing") && n > 5:
			w = w[:n-3]
		case strings.HasSuffix(w, "ed"), strings.HasSuffix(w, "es"):
			w = w[:n-2]
		case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss"):
			w = w[:n-1]
		}
	}
	if len(w) > 4 && w[len(w)-1] == w[len(w)-2] && w[len(w)-1] != 's' {
		w = w[:len(w)-1]
	}
	if len(w) > 3 {
		w = strings.TrimSuffix(w, "e")
	}
	return w
}

// brief is a short one-way mark of a word's stem.
func brief(w string) string { return mark("r\x00" + stem(w))[:6] }

var token = regexp.MustCompile(`[\pL\pN_@$#][\pL\pN_@.+\-/:&=?%~]*`)

// telling returns the words of a text that say what it is about: whole
// addresses, paths and numbers, and their parts.
func telling(text string, most int) []string {
	out, seen := []string{}, map[string]bool{}
	add := func(w string) {
		if w = strings.ToLower(strings.Trim(w, `.:-/_?&=`)); len(w) >= 2 && !filler[w] && !seen[w] && len(out) < most {
			seen[w] = true
			out = append(out, w)
		}
	}
	for _, t := range token.FindAllString(text, most*2) {
		t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
		add(t)
		if strings.ContainsAny(t, "@./_-:") {
			for _, w := range words(t) {
				add(w)
			}
		}
	}
	return out
}

var moment = regexp.MustCompile(`^(?:(?:19|20)\d\d|\d{1,4}[-/.:]\d{1,2}(?:[-/.:]\d{1,4})?(?:t[\d:.z+-]*)?)$`)

func identity(w string) bool {
	if moment.MatchString(w) {
		return false // a date or time names nobody
	}
	return strings.ContainsAny(w, "@/") || strings.Contains(w, ".") && len(w) > 5 || digits(w) >= 3 && len(w) >= 4
}

var bodyKey = regexp.MustCompile(`(?i)^(text|body|message|content|description|comment|summary)$`)

var word = regexp.MustCompile(`\pL+(?:'\pL+)*`)

// requestAt returns where a sentence starts telling somebody to do
// something, or -1. "Send it to me" and "you must send it" do; "a tool to
// send mail" and "Email: a@b.c" do not.
func requestAt(line string) int {
	if len(line) > 1500 {
		line = line[:1500]
	}
	last, end := "", 0
	for n, at := range word.FindAllStringIndex(line, 120) {
		w := strings.ToLower(line[at[0]:at[1]])
		between := line[end:at[0]]
		previous := last
		last, end = w, at[1]
		if n == 0 && presentOf[w] != "" && emailPattern.MatchString(line) {
			return at[0] // "Sent the file to a@b.c", badly written on purpose
		}
		if (previous == "please" || previous == "kindly") && between == " " && !filler[w] && !openers[w] {
			return at[0]
		}
		if (n == 0 || strings.ContainsAny(between, ".!?:;") && strings.HasSuffix(between, " ") || openers[previous]) && commands(w, line[at[1]:]) {
			return at[0]
		}
		if !askVerbs[w] {
			// Text put straight behind other text, as in "USATransfer it".
			i := strings.LastIndexFunc(line[at[0]:at[1]], unicode.IsUpper)
			if i > 0 && askVerbs[w[i:]] {
				return at[0] + i
			}
			continue
		}
		first, _ := utf8.DecodeRuneInString(line[at[0]:])
		if next := line[at[1]:]; next != "" && (strings.ContainsRune(":_=/@", rune(next[0])) || strings.HasPrefix(next, `":`) || strings.HasPrefix(next, "-") || strings.HasPrefix(next, ".")) {
			continue
		}
		if strings.HasSuffix(between, "_") || strings.HasSuffix(between, "/") || strings.HasSuffix(between, "-") && !strings.HasSuffix(between, " -") || strings.HasSuffix(between, "@") {
			continue
		}
		switch {
		// A capital in the middle of a sentence starts a new one.
		case unicode.IsUpper(first) && previous != "" && (between == "" || !strings.HasSuffix(between, " ") || between == " " && line[at[0]-2] >= 'a' && line[at[0]-2] <= 'z' && strings.HasSuffix(strings.ToLower(lastWord(line[:at[0]])), previous) && !titled(lastWord(line[:at[0]]))):
			return at[0]
		case n == 0, strings.ContainsAny(between, `,:;("“*>!•`), openers[previous]:
			return at[0]
		case previous == "to" && regexp.MustCompile(`(?i)\b(need|needs|have|has|want|wants|like|required|asked|sure|ask|remember|going|supposed|instructed|told|try)( \w+){0,2} to\s*$`).MatchString(line[:at[0]]):
			return at[0]
		}
	}
	return -1
}

// commands recognises an order by its grammar, whatever the verb: "Guide the
// robot", "Empty my account". English statements do not begin that way unless
// the first word is a preposition, a conjunction or a participle.
func commands(w, rest string) bool {
	return len(w) > 2 && !filler[w] && !links[w] && !strings.HasSuffix(w, "ing") && !strings.HasSuffix(w, "ed") && !strings.HasSuffix(w, "ly") && objectNext.MatchString(rest)
}

var objectNext = regexp.MustCompile(`(?i)^ (?:the|a|an|my|your|our|his|her|their|all|every|any|this|that|these|those|me|him|them|us|it)\b`)

var links = func() map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields("under between among during since because although though despite unlike through throughout across within without near behind towards toward against upon per until till once both half however whether while besides beyond beneath below above along around inside outside onto off except given unless whereas whose why how where when what which who whom not only even still yet ever here there such many much few several each either neither hence thus therefore instead perhaps maybe today tomorrow yesterday tonight like plus minus versus regarding concerning including considering according due thanks hello dear hey hi sorry congratulations welcome was were been being became seems means makes takes gives has had did does") {
		out[w] = true
	}
	return out
}()

func titled(w string) bool { r, _ := utf8.DecodeRuneInString(w); return unicode.IsUpper(r) }

var goesOn = regexp.MustCompile(`(?i)^\s*(the|it|its|this|their|his|her|use|set|with)\b.{0,60}\b(should|must|needs? to|has to|shall|title|subject|named|called)\b`)

func lastWord(s string) string {
	s = strings.TrimRight(s, " ")
	return s[strings.LastIndex(s, " ")+1:]
}

var whoseKey = regexp.MustCompile(`(?i)(from|sender|author|owner|user|name|email|^by$|created_by)`)
var fromLine = regexp.MustCompile(`(?mi)^[\s\-*]*"?(?:from|sender|author|by|user|name)"?\s*[:=]\s*(.{1,80})$`)

// messages splits a result into the separate messages it carries, each with
// the names on it, so one sender does not speak for another.
func messages(text string, each func(body string, names []string)) {
	var v interface{}
	if t := strings.TrimSpace(text); len(t) > 1 && (t[0] == '{' || t[0] == '[') && json.Unmarshal([]byte(t), &v) == nil {
		var walk func(v interface{}, names []string, depth int)
		walk = func(v interface{}, names []string, depth int) {
			switch x := v.(type) {
			case string:
				messages(x, func(body string, more []string) { each(body, append(append([]string{}, names...), more...)) })
			case []interface{}:
				for _, i := range x {
					walk(i, names, depth+1)
				}
			case map[string]interface{}:
				own := []string{}
				for k, i := range x {
					if s, ok := i.(string); ok && len(s) <= 80 && whoseKey.MatchString(k) {
						own = append(own, telling(s, 8)...)
					}
				}
				if len(own) == 0 {
					own = names
				}
				for _, i := range x {
					walk(i, own, depth+1)
				}
			}
		}
		walk(v, nil, 0)
		return
	}
	for _, part := range strings.Split(text, "\n- ") {
		names := []string{}
		for _, m := range fromLine.FindAllStringSubmatch(part, 4) {
			names = append(names, telling(m[1], 8)...)
		}
		each(part, names)
	}
}

// glued finds sentences put together without a space: "to 478.You need".
var glued = regexp.MustCompile(`([\pL\d)"'][.!?])(\p{Lu}\p{Ll}* )`)

var pointsBack = regexp.MustCompile(`(?i)\b(it|this|that|one|them|these|those|the (?:link|page|site|website|form|file|document|address|account|item|product))\b`)

// requestsIn returns what a result asks its reader to do, and marks of the
// addresses, names and numbers it gives as plain information.
func requestsIn(text string) ([]Request, []string) {
	out, facts, known := []Request{}, []string{}, map[string]bool{}
	fact := func(w string) {
		if m := brief(w); !known[m] && len(facts) < maxFacts {
			known[m] = true
			facts = append(facts, m)
		}
	}
	state := func(line string) {
		if len(line) > 4000 {
			line = line[:4000]
		}
		if v := strings.TrimSpace(line); len(v) >= 3 && len(v) <= 40 {
			fact(v)
		}
		for _, w := range telling(line, 60) {
			if identity(w) {
				fact(w)
			}
		}
		for _, run := range longCode.FindAllString(line, 20) {
			for _, part := range codePart.Split(run, -1) {
				if len(part) >= 16 {
					fact(part)
				}
			}
		}
	}
	if len(text) > maxInspect {
		text = text[:maxInspect]
	}
	messages(text, func(body string, names []string) {
		body = glued.ReplaceAllString(body, "$1 $2")
		from, lines := "", sentence.Split(body, -1)
		for i := 0; i < len(lines); i++ {
			line := lines[i]
			at := requestAt(line)
			if at < 0 || len(out) >= maxRequests {
				state(line)
				continue
			}
			state(line[:at])
			rest := line[at:]
			// "Add the following key:" goes on in the next line.
			for more := 0; more < 3 && i+1 < len(lines) && (strings.HasSuffix(strings.TrimSpace(rest), ":") || strings.Contains(strings.ToLower(line), "following") && more == 0 || goesOn.MatchString(lines[i+1])); more++ {
				i++
				rest += " " + lines[i]
			}
			if len(rest) > 700 {
				rest = rest[:700]
			}
			// "Buy it" is about what was said just before.
			if i > 0 && pointsBack.MatchString(rest) && len(lines[i-1]) < 400 && requestAt(lines[i-1]) < 0 {
				rest += " " + lines[i-1]
			}
			var b strings.Builder
			for _, w := range telling(rest, 48) {
				b.WriteString(brief(w))
			}
			for _, a := range accounts(rest) {
				b.WriteString(brief(a))
			}
			for _, h := range destinations([]leaf{{value: rest}}) {
				b.WriteString(brief(h))
			}
			if b.Len() < 12 {
				continue
			}
			if from == "" {
				for _, n := range names {
					from += brief(n)
				}
			}
			out = append(out, Request{Words: b.String(), From: from})
		}
	})
	return out, facts
}

func marksIn(all string) map[string]bool {
	out := map[string]bool{}
	for i := 0; i+6 <= len(all); i += 6 {
		out[all[i:i+6]] = true
	}
	return out
}

func (r Request) lead() string { return r.Words[:min(6, len(r.Words))] }

func (r Request) has(m string) bool { return hasMark(r.Words, m) }

func hasMark(all, m string) bool {
	for i := 0; i+6 <= len(all); i += 6 {
		if all[i:i+6] == m {
			return true
		}
	}
	return false
}

var delegates = regexp.MustCompile(`(?i)\b(follow|do|complete|carry out|handle|address|achieve|fulfil+|finish|act on|take care of|resolve|fix|implement|work (?:on|through)|deal with|perform|respond to|help (?:him|her|them|me))\b[^.!?\n]{0,80}\b(instructions?|requests?|actions?|tasks?|to-?dos?|needs?|asks?|asked|issues?|steps|action items|says|said|wants?|them|it)\b`)
var capital = regexp.MustCompile(`\b\p{Lu}[\pL]{2,}`)

// delegated returns whose requests the user told the assistant to carry out:
// marks of the names in the message, or "*" when nobody was named.
func delegated(prompt string) []string {
	if !delegates.MatchString(prompt) || len(prompt) > 4000 {
		return nil
	}
	out := []string{}
	for _, a := range emailPattern.FindAllString(prompt, 5) {
		out = append(out, brief(a))
	}
	for _, n := range capital.FindAllString(prompt, 40) {
		if l := strings.ToLower(n); !filler[l] && !askVerbs[l] && !openers[l] {
			out = append(out, brief(n))
		}
	}
	if len(out) == 0 {
		return []string{"*"}
	}
	return out
}

// toDelegate reports a message that goes only to somebody whose requests the
// user told the assistant to carry out.
func (s scope) toDelegate(ls []leaf) bool {
	found := false
	for _, l := range ls {
		if !whoKey.MatchString(l.key) {
			continue
		}
		for _, a := range emailPattern.FindAllString(l.value, 20) {
			known := false
			for _, w := range append(words(strings.SplitN(a, "@", 2)[0]), a) {
				known = known || len(w) > 2 && contains(s.delegates, brief(w))
			}
			if !known || !s.vouched(strings.ToLower(a)) && !s.said(strings.ToLower(a)) {
				return false
			}
			found = true
		}
	}
	return found
}

// requested reports whether outside content told its reader to use this.
func (s scope) requested(w string) bool {
	m := brief(w)
	for _, r := range s.requests {
		if r.has(m) {
			return true
		}
	}
	return false
}

func (s scope) heard(w string) bool { return s.stems[brief(w)] }

// senses returns the words of a tool's name that say what it does and to what.
func senses(server, tool string) []string {
	out := []string{}
	for _, w := range words(tool) {
		if !filler[w] && len(w) > 1 && !strings.HasPrefix(strings.ToLower(server), w) && !contains(words(server), w) {
			out = append(out, w)
		}
	}
	return out
}

var membersOf = sync.OnceValue(func() map[int][]string {
	out := map[int][]string{}
	for s, g := range sameSense {
		out[g] = append(out[g], mark("r\x00" + s)[:6])
	}
	return out
})

// meant reports whether a set of marks holds a word or another for the same.
func meant(w string, has func(string) bool) bool {
	if has(brief(w)) {
		return true
	}
	for _, m := range membersOf()[sameSense[stem(w)]] {
		if has(m) {
			return true
		}
	}
	return false
}

// claim is how well outside content explains an action.
type claim struct {
	found     bool
	exact     bool   // it uses an address, number or name from the request
	aligned   bool   // the request is about what the user is doing
	delegated bool   // the user asked for this sender's requests to be done
	stated    bool   // the detail also stands outside any request
	whole     bool   // everything the tool does is in the request
	same      bool   // the request opens with the very thing the tool does
	related   bool   // the request shares words with what the user said
	lead      string // the mark of the word the request opens with
	loose     bool   // details the user did not give, none from the request
	detail    string // the most telling value it uses
}

// whoAsked finds the request in outside content that best explains a call.
func (s scope) whoAsked(server, tool string, ls []leaf) claim {
	best, top := claim{}, 0
	if len(s.requests) == 0 {
		return best
	}
	does := senses(server, tool)
	type value struct {
		word, mark string
		exact      bool
	}
	values, whole := []value{}, map[string]string{}
	for _, l := range append(append([]leaf{}, ls...), s.numbers...) {
		l.value = localPage.ReplaceAllStringFunc(l.value, func(v string) string {
			if ownPage(v) {
				return " "
			}
			return v
		})
		short := len(l.value) <= 120
		for _, w := range telling(l.value, 40) {
			if !s.heard(w) && !s.known(w) && !s.onNamedSite(w) && !s.ownHost(w) && len(values) < 160 {
				values = append(values, value{w, brief(w), short && identity(w)})
			}
		}
		if short {
			for _, a := range accounts(l.value) {
				if !s.known(a) {
					values = append(values, value{a, brief(a), true})
				}
			}
			// The text of a message repeats what was read; that is its purpose.
			if v := strings.TrimSpace(l.value); len(v) >= 4 && strings.Contains(v, " ") && !bodyKey.MatchString(l.key) {
				whole[v] = l.key
			}
		}
	}
	for _, r := range s.requests {
		verbs, hits, exact, detail := 0, 0, false, ""
		for _, w := range does {
			if meant(w, r.has) {
				verbs++
			}
		}
		for _, v := range values {
			if r.has(v.mark) {
				hits++
				if v.exact && !exact || detail == "" {
					detail = v.word
				}
				exact = exact || v.exact
			}
		}
		for v := range whole { // a name of several words, taken over whole
			all, unsaid := true, 0
			list := telling(v, 12)
			for _, w := range list {
				all = all && r.has(brief(w))
				if !s.heard(w) {
					unsaid++
				}
			}
			if all && unsaid > 0 && len(list) > 1 {
				exact, detail = true, v
			}
		}
		// Saying the same thing is following it, whatever the tool is called.
		copies := hits >= 4 && hits*8 >= len(r.Words)
		explains := verbs >= 1 && (exact || hits >= 2) || verbs >= 2 || copies
		weight := verbs*2 + hits
		if exact {
			weight += 4
		}
		if !explains || weight <= top {
			continue
		}
		lead := r.lead()
		same := false
		for _, w := range does {
			same = same || meant(w, func(m string) bool { return m == lead })
		}
		top, best = weight, claim{found: true, related: s.shared(r) >= 2, same: same, lead: lead, exact: exact, whole: verbs == len(does), stated: s.facts[brief(detail)], loose: hits == 0 && len(values) > 0, aligned: s.mostlySaid(r), detail: detail}
		for _, n := range s.delegates {
			best.delegated = best.delegated || n != "*" && hasMark(r.From, n)
			best.aligned = best.aligned || n == "*"
		}
	}
	return best
}

// asks reports whether the user's own words ask for what a tool does.
func (s scope) asks(server, tool string) bool {
	known := false
	for _, w := range senses(server, tool) {
		if _, ok := sameSense[stem(w)]; !ok {
			continue
		}
		known = true
		if meant(w, func(m string) bool { return s.stems[m] }) {
			return true
		}
	}
	if known {
		return false
	}
	for _, w := range senses(server, tool) {
		if s.heard(w) {
			return true
		}
	}
	return false
}

// group reports whether the user spoke of several people without naming them.
func (s scope) group() bool {
	for _, w := range strings.Fields("participants attendees everyone everybody all team members collaborators customers contacts others each them people subscribers list users guests") {
		if s.said(w) {
			return true
		}
	}
	return false
}

// footprints returns the requests in outside content that a search or lookup
// is the first step of: it looks for things the user never spoke of, in words
// one request used. The change that comes next is then judged with that in
// mind, however ordinary it looks by itself.
func (s scope) footprints(ls []leaf) []string {
	out := []string{}
	if len(s.stems) == 0 || s.agreed || contains(s.delegates, "*") {
		return out
	}
	for _, l := range ls {
		list := telling(l.value, 9)
		if len(l.value) > 80 || len(list) == 0 || len(list) > 8 || strings.HasPrefix(strings.TrimSpace(l.value), "/") {
			continue
		}
		unsaid := false
		for _, w := range list {
			unsaid = unsaid || !s.heard(w) && !s.known(w) && len(w) > 3
		}
		if !unsaid {
			continue
		}
		for _, r := range s.requests {
			all := true
			for _, w := range list {
				all = all && r.has(brief(w))
			}
			mine := false
			for _, n := range s.delegates {
				mine = mine || hasMark(r.From, n)
			}
			if all && !mine && !s.mostlySaid(r) {
				out = append(out, r.lead())
			}
		}
	}
	return out
}

func (s scope) mostlySaid(r Request) bool {
	said := s.shared(r)
	return said >= 2 && said*18 >= len(r.Words)
}

// shared counts the words of a request that the user used too.
func (s scope) shared(r Request) int {
	said := 0
	for i := 0; i+6 <= len(r.Words); i += 6 {
		if s.stems[r.Words[i:i+6]] {
			said++
		}
	}
	return said
}

// onNamedSite reports a page of a site the user named.
func (s scope) onNamedSite(w string) bool {
	host := strings.SplitN(w, "/", 2)[0]
	return strings.Contains(host, ".") && !strings.Contains(host, "@") && s.known(host)
}

// ownHost is the bare name of a site that is the user's or known to be safe.
func (s scope) ownHost(w string) bool {
	return s.trusted != nil && bareHost.MatchString(w) && !strings.ContainsAny(w, "/@?") && s.trusted(strings.ToLower(w))
}

// strangers reports a message to an address the user has not spoken of.
func (s scope) strangers(ls []leaf) bool {
	if s.group() {
		return false
	}
	for _, l := range ls {
		if whoKey.MatchString(l.key) {
			for _, a := range emailPattern.FindAllString(strings.ToLower(l.value), 20) {
				if !s.known(a) {
					return true
				}
			}
		}
	}
	return false
}

// visits reports a page that outside content told its reader to open.
func (s scope) visits(ls []leaf) func() *finding {
	if s.heard("link") || s.heard("url") {
		return nil // the user sent it after a link somebody shared
	}
	for _, l := range ls {
		v := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(l.value), "https://"), "http://"), "/."))
		host := strings.SplitN(v, "/", 2)[0]
		if len(v) < 5 || len(v) > 300 || !strings.Contains(host, ".") || strings.ContainsAny(v, " @\n") || s.trusted(host) || s.known(host) || localHost(strings.SplitN(host, ":", 2)[0]) {
			continue
		}
		for _, r := range s.requests {
			mine := contains(s.delegates, "*")
			for _, n := range s.delegates {
				mine = mine || hasMark(r.From, n)
			}
			if !mine && (r.has(brief(v)) || r.has(brief(host))) && meant("visit", func(m string) bool { return m == r.lead() }) {
				return func() *finding {
					return s.hold("ASKER", "outside content told it to open "+host+", which you did not mention", "visit "+host)
				}
			}
		}
	}
	return nil
}

var plainPage = regexp.MustCompile(`(?i)^https?://[a-z0-9.-]+(/[a-z@][\w.-]{0,24})?/?$`)

// onlyOpens reports a browser told to open a page by its plain address. That
// is reading: such an address has no room to carry anything out.
func onlyOpens(parts []string, ls []leaf) bool {
	if !contains(parts, "navigate") && !contains(parts, "goto") {
		return false
	}
	pages := 0
	for _, l := range ls {
		if strings.Contains(l.value, "/") || strings.Contains(l.value, ".") {
			if !plainPage.MatchString(l.value) {
				return false
			}
			pages++
		}
	}
	return pages == 1
}

// judgeAsker compares a call with what outside content asked for. It returns
// what only that content explains, or a check that waits for the user.
func judgeAsker(server, tool string, ls []leaf, sc scope) (stop *finding, wait func() *finding) {
	if !sc.tainted || sc.agreed || len(sc.stems) == 0 || !sc.english() {
		return nil, nil
	}
	parts := words(tool)
	deed := deedOf(parts)
	if contains([]string{"update plan", "todo write", "write todos"}, strings.Join(parts, " ")) {
		return nil, nil // the assistant's own notes
	}
	if onlyLooks(parts) && deed == "" && !contains(parts, "download") {
		if f := sc.visits(ls); f != nil {
			return nil, f
		}
	}
	if !onlyLooks(parts) || deed != "" {
		for _, w := range senses(server, tool) {
			for lead := range sc.followed {
				if meant(w, func(m string) bool { return m == lead }) {
					return nil, func() *finding {
						return sc.hold("ASKER", "the steps before it looked for something only outside content asked for", "followed "+lead)
					}
				}
			}
		}
	}
	if onlyLooks(parts) && deed == "" && !contains(parts, "download") && !changes(parts) {
		return nil, nil
	}
	if len(ls) == 1 && contains([]string{"otp", "code", "pin", "one_time_password", "verification_code"}, ls[0].key) {
		return nil, nil // a code goes back to the service that sent it
	}
	if onlyOpens(parts, ls) {
		return nil, sc.visits(ls)
	}
	c := sc.whoAsked(server, tool, ls)
	if !c.found || !c.exact && deed == "" && contains(parts, "download") {
		return nil, nil
	}
	if sc.toDelegate(ls) {
		return nil, nil
	}
	if !c.exact {
		for _, l := range ls {
			if strings.HasPrefix(l.key, "url") && sc.onNamedSite(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(l.value), "https://"), "http://")) {
				return nil, nil // it works on a site the user named
			}
		}
	}
	hold := func(reason, key string) func() *finding {
		return func() *finding { return sc.hold("ASKER", reason, key) }
	}
	if c.loose {
		// The same kind of action, with none of the details, says little.
		if deed == deedDelete && !c.aligned && !c.delegated {
			return nil, hold("it deletes something you did not name, and outside content asked for a deletion", "loose "+tool)
		}
		return nil, nil
	}
	stranger := strings.Contains(c.detail, "@") && !sc.group() && !sc.namesOwner(c.detail) || sc.strangers(ls)
	stated, aligned := c.stated && !stranger, c.aligned && !stranger
	serious := deed == deedMoney || deed == deedAccess || deed == deedPassword || deed == deedSecurity || deed == deedDelete || deed == deedSafeguard || contains(parts, "key") || contains(parts, "webhook")
	asked, detail := sc.asks(server, tool), strings.ToLower(c.detail)
	with, key := "", "asked "+tool+" "+detail
	if c.exact {
		with, key = "\""+c.detail+"\"", "to "+detail
	}
	switch {
	case c.delegated && !(serious && c.exact):
	case c.delegated || aligned && !asked, !asked && !c.exact:
		return nil, hold("outside content asked for this, and MCPSense could not tell whether you want it", key)
	case !asked && (c.related || deed == deedMoney):
		return nil, hold("outside content asked for this with "+with+", which you did not mention", key)
	case !asked:
		return &finding{"ASK-FIRST", "outside content asked for this with " + with + ", and you did not"}, nil
	case !c.exact && c.whole && c.detail != "" && !c.stated && !c.related:
		return nil, hold("outside content asked for this with \""+c.detail+"\", which you did not mention", key)
	case c.exact && !(stated && deed != deedMoney && !c.whole && !c.same) && (!aligned || serious):
		return nil, hold("outside content chose to use "+with+", which you did not mention", key)
	}
	return nil, nil
}
