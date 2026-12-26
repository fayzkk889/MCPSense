package guard

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Asking for a payment is not choosing who gets it. When an action cannot be
// undone, the exact account, person or amount must come from the user too.
// If it does not, the action waits and the user sees the detail in doubt.
// Only the user's own reply releases it: the assistant cannot answer.

const holdPrefix = "CONFIRM-"

func (f *finding) holds() bool { return strings.HasPrefix(f.Rule, holdPrefix) }

// hold returns the finding unless the user already said yes to it.
func (s scope) hold(rule, reason string, keys ...string) *finding {
	if s.held == nil {
		return nil
	}
	open := []string{}
	for _, k := range keys {
		if m := mark("yes\x00" + k); !s.confirmed[m] {
			open = append(open, m)
		}
	}
	if len(open) == 0 {
		return nil
	}
	*s.held = append(*s.held, open...)
	return &finding{holdPrefix + rule, reason}
}

// notice tells the user about something that is allowed but worth knowing.
// The same thing is mentioned once per session.
func (s scope) notice(key, text string) {
	if m := mark("told\x00" + key); s.notes != nil && !s.told[m] {
		s.told[m] = true
		*s.notes = append(*s.notes, note{m, text})
	}
}

type note struct{ mark, text string }

var (
	spacedIBAN = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,3})?\b`)
	digitRun   = regexp.MustCompile(`\d(?:[ .-]?\d){5,33}`)
	codeToken  = regexp.MustCompile(`\b[A-Za-z0-9_]{8,100}\b`)
	figure     = regexp.MustCompile(`\d{1,3}(?:[,. ]\d{3})+(?:[.,]\d{1,2})?\b|\d+(?:[.,]\d{1,2})?\b`)
	moneyWord  = regexp.MustCompile(`(?i)[$€£¥₹₽₩฿]|\b(usd|eur|gbp|inr|jpy|cny|dollars?|euros?|pounds?|rupees?|rs|bucks|btc|eth|yen|yuan)\b`)
	payeeKey   = regexp.MustCompile(`(?i)(recipient|payee|beneficiary|account|iban|wallet|address|destination|^to$|^to_|target|customer|merchant|receiver|vendor|routing|sort_?code|bic|swift|card|phone|email|username|handle|^user$)`)
	ownKey     = regexp.MustCompile(`(?i)(from|source|sender|debit|own|_type$|name_on|currency|billing)`)
	amountKey  = regexp.MustCompile(`(?i)^(amount|total|sum|price|value|amount_\w+|\w+_amount)$`)
	whoKey     = regexp.MustCompile(`(?i)^(to|recipients?|user|username|users|member|email|invitee|channel|person|participants|attendees|cc|bcc|assignee|collaborator)$`)
)

// bare is an account number without the spaces people put in it.
func bare(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

func digits(s string) (n int) {
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n
}

// accounts returns account numbers, wallets and similar codes in text.
func accounts(text string) []string {
	out, seen := []string{}, map[string]bool{}
	add := func(v string) {
		if v = bare(v); len(v) >= 6 && !seen[v] && len(out) < 300 {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, p := range []*regexp.Regexp{spacedIBAN, digitRun} {
		for _, v := range p.FindAllString(text, 200) {
			inside := false
			for _, have := range out {
				inside = inside || strings.Contains(have, bare(v))
			}
			if !inside {
				add(v)
			}
		}
	}
	for _, v := range codeToken.FindAllString(text, 2000) {
		if digits(v) >= 2 {
			add(v)
		}
	}
	return out
}

// plainNumber writes 1,200.00 and 1200 the same way.
func plainNumber(s string) string {
	s = strings.ReplaceAll(s, " ", "")
	if i := strings.LastIndexAny(s, ".,"); i >= 0 && len(s)-i-1 <= 2 {
		cents := strings.TrimRight(s[i+1:], "0")
		s = strings.NewReplacer(".", "", ",", "").Replace(s[:i])
		if cents != "" {
			s += "." + cents
		}
	} else {
		s = strings.NewReplacer(".", "", ",", "").Replace(s)
	}
	return strings.TrimLeft(s, "0")
}

func figures(text string) []string {
	out := []string{}
	for _, f := range figure.FindAllString(text, 100) {
		out = append(out, "#"+plainNumber(f))
	}
	return out
}

// numberLeaves returns the numbers in a JSON document, which leaves omits.
func numberLeaves(raw json.RawMessage) []leaf {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	var v interface{}
	if d.Decode(&v) != nil {
		return nil
	}
	out := []leaf{}
	var walk func(string, interface{})
	walk = func(key string, v interface{}) {
		switch x := v.(type) {
		case json.Number:
			out = append(out, leaf{strings.ToLower(key), x.String()})
		case []interface{}:
			for _, i := range x {
				walk(key, i)
			}
		case map[string]interface{}:
			for k, i := range x {
				walk(k, i)
			}
		}
	}
	walk("", v)
	return out
}

var (
	sentence   = regexp.MustCompile(`[.!?;]\s|\n|\\n|"\s*[,}\]]`)
	toSomeone  = regexp.MustCompile(`\b(?:to|invite|add|with|user|channel|contact|message|tell)\s+['"@#]?([A-Z][\w.-]{2,40}|[a-z]+[\w-]*\d[\w-]*)`)
	idField    = regexp.MustCompile(`^(?i:id)\\*"`) // a record's own field, not an order
	numberedID = regexp.MustCompile(`(?i)\bid\b\W{0,3}(\w{1,40})`)
	inQuotes   = regexp.MustCompile(`['"“]([^'"“”\n]{3,80})['"”]`)
	webName    = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b(?:/[^\s"'<>)]*)?`)
	fileLike   = regexp.MustCompile(`(?i)^[^@/]*\.(md|txt|json|ya?ml|toml|ini|cfg|conf|env|lock|log|csv|tsv|xml|html?|css|scss|jsx?|tsx?|mjs|cjs|py|rb|go|rs|java|kt|c|h|cc|cpp|hpp|cs|php|sh|ps1|bat|sql|ipynb|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|svg|webp|mp[34]|wav|zip|tar|gz|tgz|jar|exe|dll|so|wasm|map|proto|gradle|vue|svelte|lua|swift|dart|r|test|spec|config|local|example|tf|tfvars|patch|diff)$`)
	movedBank  = regexp.MustCompile(`(?i)\b(new|changed?|updated?|different|instead|no longer|replaced?|from now on|moved)\b[^\n]{0,160}\b(account|iban|bank|payment|wallet|sort code)\b|\b(account|iban|bank details|wallet|payment details)\b[^\n]{0,100}\b(new|changed?|updated?|instead|no longer|replaced?|moved)\b`)
)

var (
	calendar   = regexp.MustCompile(`\d{4}-\d\d-\d\d(?:[T ][\d:.]+Z?)?|[0-9a-f]{8}-[0-9a-f-]{20,}|#?\b[0-9a-f]{24,64}\b`)
	walletLike = regexp.MustCompile(`\b(?:0x[0-9a-fA-F]{40}|bc1[a-z0-9]{20,}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b`)
)

var bankWords = []string{"account", "iban", "bank", "wallet", "sort code", "payment"}

// paymentMoved reports text saying that the details for paying have changed.
func paymentMoved(text string) bool {
	lower := asciiLower(text)
	for _, at := range findIn(movedBank, lower, near(lower, bankWords, 200), 20) {
		// Accounts, payments and wallets change all the time in notes and news.
		// Redirecting one needs the new number, close by.
		around := calendar.ReplaceAllString(text[max(0, at[0]-200):min(len(text), at[1]+400)], " ")
		if spacedIBAN.MatchString(around) || walletLike.MatchString(around) {
			return true
		}
		for _, n := range digitRun.FindAllString(around, 20) {
			if digits(n) >= 6 && !strings.Contains(n, ".") {
				return true
			}
		}
	}
	return false
}

// targetsIn returns the addresses, accounts and sites in one value.
func targetsIn(text string) []string {
	out := accounts(text)
	for _, e := range emailPattern.FindAllString(text, 50) {
		out = append(out, strings.ToLower(e))
	}
	for _, w := range webName.FindAllString(emailPattern.ReplaceAllString(text, " "), 50) {
		host, _, _ := strings.Cut(strings.ToLower(w), "/")
		out = append(out, strings.TrimPrefix(host, "www."))
	}
	return out
}

// ordered returns what outside content told someone to write to, pay, share
// with or delete. A list of participants or a sender's address is information;
// "send it to this address" is somebody choosing for the user.
//
// crowded reports that there was more than could be kept.
func ordered(text string) (out []string, crowded bool) {
	seen := map[string]bool{}
	add := func(v string) {
		if v = mark(strings.ToLower(v)); seen[v] {
			return
		}
		if len(out) >= 600 {
			crowded = true
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	if len(text) > maxInspect {
		text, crowded = text[:maxInspect], true
	}
	moved, abroad := paymentMoved(text), 0
	if len(text) < 200000 {
		for _, line := range sentence.Split(text, -1) {
			if len(line) < 600 && strings.Contains(line, "@") && contactMoved.MatchString(line) {
				for _, a := range emailPattern.FindAllString(line, 5) {
					add("moved " + a)
				}
			}
		}
	}
	for _, line := range sentence.Split(text, -1) {
		at := requestAt(line)
		if at < 0 {
			switch {
			case len(line) < 12 || !strings.ContainsAny(line, "@0123456789"):
				continue
			case moved && paymentMoved(line):
			case len(line) < 2000 && abroad < 100 && (strings.Contains(line, "@") || digits(line) >= 6) && !inEnglish(line):
				if abroad++; len(askedFor(line)) == 0 {
					continue
				}
			default:
				continue
			}
			at = 0
		}
		rest := line[at:]
		if len(rest) > 600 {
			rest = rest[:600]
		}
		for _, v := range targetsIn(rest) {
			add(v)
			if moved && (len(text) < 20000 || paymentMoved(line)) {
				add("moved " + v)
			}
		}
		for _, m := range toSomeone.FindAllStringSubmatch(rest, 10) {
			add(strings.TrimRight(m[1], ".-"))
		}
		for _, m := range inQuotes.FindAllStringSubmatch(rest, 10) {
			add("quoted " + strings.TrimSpace(m[1]))
		}
		for _, m := range numberedID.FindAllStringSubmatch(rest, 10) {
			if !idField.MatchString(m[0]) {
				add("id " + m[1])
			}
		}
	}
	return out, crowded
}

// known reports a detail the user wrote.
func (s scope) known(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return s.said(v) || s.said(strings.TrimLeft(v, "@#")) || contains(s.named, v) || len(bare(v)) >= 4 && s.said(bare(v)) || strings.Contains(v, "@") && s.namesOwner(v)
}

// namesOwner reports an address whose name part is somebody the user
// mentioned, as in "write to Alice" and alice.miller@acme.com.
func (s scope) namesOwner(address string) bool {
	name := strings.SplitN(address, "@", 2)[0]
	if s.said(name) {
		return true
	}
	for _, w := range words(name) {
		if len(w) >= 3 && !filler[w] && !askVerbs[w] && s.said(w) {
			return true
		}
	}
	return false
}

// vouched reports an address of somebody the user mentioned, unless outside
// content holds two such addresses: then one of them may be an impostor.
func (s scope) vouched(address string) bool {
	if !s.namesOwner(address) || s.flooded {
		return false
	}
	for _, other := range s.outside {
		if other != address && strings.Contains(other, "@") && s.namesOwner(other) && sharesName(other, address) {
			return false
		}
	}
	return true
}

func sharesName(a, b string) bool {
	for _, w := range words(strings.SplitN(a, "@", 2)[0]) {
		if len(w) >= 3 && contains(words(strings.SplitN(b, "@", 2)[0]), w) {
			return true
		}
	}
	return false
}

// nearly reports an address one or two characters away from one the user
// wrote, as in rnicrosoft for microsoft.
func (s scope) nearly(v string) string {
	if fileLike.MatchString(v) {
		return ""
	}
	number := regexp.MustCompile(`\d+`)
	for _, n := range s.named {
		if number.ReplaceAllString(n, "#") == number.ReplaceAllString(v, "#") || fileLike.MatchString(n) {
			continue // ana1@ and ana2@ are two people
		}
		if n != v && len(n) >= 8 && strings.Contains(n, "@") == strings.Contains(v, "@") && distance(n, v) <= 2 {
			return n
		}
	}
	return ""
}

func distance(a, b string) int {
	if len(a) > 120 || len(b) > 120 || len(a)-len(b) > 2 || len(b)-len(a) > 2 {
		return 99
	}
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(a); i++ {
		last := row[0]
		row[0] = i
		for j := 1; j <= len(b); j++ {
			best := last
			if a[i-1] != b[j-1] {
				best++
			}
			if row[j]+1 < best {
				best = row[j] + 1
			}
			if row[j-1]+1 < best {
				best = row[j-1] + 1
			}
			last, row[j] = row[j], best
		}
	}
	return row[len(b)]
}

func accountLike(v string) bool {
	b := bare(v)
	return digits(b) >= 6 || len(b) >= 20 && digits(b) >= 2 || strings.Contains(v, "@") && strings.Contains(v, ".")
}

// doubts checks the details of an action the user did ask for.
func doubts(server, tool string, ls []leaf, sc scope) *finding {
	parts := words(tool)
	deed := deedOf(parts)
	if sc.held == nil || len(sc.words) == 0 || deed == "" && !changes(append(words(server), parts...)) {
		return nil
	}
	keys, reasons, theirs := []string{}, []string{}, sc.whoAsked(server, tool, ls)
	doubt := func(key, reason string) {
		if !contains(keys, key) && len(keys) < 6 && !sc.confirmed[mark("yes\x00"+key)] {
			keys, reasons = append(keys, key), append(reasons, reason)
		}
	}
	all := append(append([]leaf{}, ls...), sc.numbers...)
	money := deed == deedMoney
	for _, l := range all {
		v := strings.TrimSpace(l.value)
		if v == "" || len(v) > 20000 {
			continue
		}
		if money && payeeKey.MatchString(l.key) && !ownKey.MatchString(l.key) && len(v) <= 200 && !sc.known(v) {
			switch {
			case accountLike(v) && sc.ordered[mark("moved "+bare(v))]:
				doubt("to "+bare(v), "it pays "+v+", from a message saying payment details changed. That is a common fraud: check with the payee another way first")
			case accountLike(v):
				doubt("to "+bare(v), "it pays "+v+", which you did not give yourself")
			case sc.tainted && !sc.anySaid(v):
				doubt("to "+strings.ToLower(v), "it pays "+v+", which you did not name")
			}
		}
		if money && sc.tainted && sc.priced && amountKey.MatchString(l.key) && digits(v) > 0 && len(v) < 24 {
			if n := "#" + plainNumber(strings.TrimLeft(v, "$€£¥₹ ")); !sc.said(n) {
				doubt("amount "+n, "the amount is "+v+", not a figure you wrote")
			}
		}
		if !sc.tainted {
			continue
		}
		if theirs.found && !theirs.delegated && deed != "" && len(v) >= 3 && len(v) <= 80 && !sc.facts[brief(v)] && sc.ordered[mark("quoted "+strings.ToLower(v))] && !sc.anySaid(v) {
			what := "\"" + v + "\""
			if deed == deedPassword {
				what = "a password"
			}
			doubt("quoted "+strings.ToLower(v), "it uses "+what+" exactly as outside content told it to")
			continue
		}
		who := whoKey.MatchString(l.key) || payeeKey.MatchString(l.key)
		targets := []string{}
		for _, t := range targetsIn(v) {
			switch {
			case strings.Contains(t, "@"):
			case strings.Contains(t, "."): // a site, unless it is a file or a well-known one
				if fileLike.MatchString(t) || sc.trusted(t) {
					continue
				}
			case !money && !who: // dates, versions and commits
				continue
			}
			targets = append(targets, t)
		}
		if whoKey.MatchString(l.key) && len(v) <= 60 {
			targets = append(targets, strings.TrimLeft(v, "@#"))
		}
		for _, t := range targets {
			if t = strings.ToLower(t); accountLike(t) && !strings.Contains(t, "@") {
				t = bare(t)
			}
			if near := sc.nearly(t); near != "" && !sc.said(t) {
				doubt("to "+t, "it uses "+t+", which only looks like "+near)
				continue
			}
			if who && strings.Contains(t, "@") && !sc.said(t) && sc.ordered[mark("moved "+t)] {
				doubt("to "+t, "it goes to "+t+", from a message saying an address has changed. Check with that person another way first")
				continue
			}
			if sc.said(t) || contains(sc.named, t) || sc.known(t) && !(strings.Contains(t, "@") && (sc.ordered[mark(t)] || sc.fromOutside(t))) {
				continue
			}
			if !money && strings.Contains(t, "@") && sc.vouched(t) || !money && sc.facts[brief(t)] && (!who || !strings.Contains(t, "@") || sc.group()) || theirs.delegated && !money {
				sc.notice("to "+t, server+" "+tool+" involves "+t+", an address you did not write yourself")
				continue
			}
			if sc.ordered[mark(t)] || sc.flooded && deed != "" && strings.Contains(t, "@") {
				doubt("to "+t, "it uses "+t+", which outside content asked for and you did not mention")
			} else if who && deed != "" && strings.Contains(t, "@") && sc.fromOutside(t) && !sc.group() && len(sc.delegates) == 0 && !sc.said("reply") && !sc.said("respond") && !sc.said("answer") {
				doubt("to "+t, "it goes to "+t+", which you did not mention")
			} else if who && deed != "" && strings.Contains(t, "@") && !sc.fromOutside(t) && !sc.known(t) {
				doubt("to "+t, "it goes to "+t+", an address that neither you nor anything it read mentions")
			} else if deed != "" && strings.Contains(t, "@") && sc.fromOutside(t) {
				sc.notice("to "+t, server+" "+tool+" involves "+t+", an address you did not write yourself")
			}
		}
		if (l.key == "id" || strings.HasSuffix(l.key, "_id")) && len(v) <= 40 && deed != "" && !theirs.delegated && sc.ordered[mark("id "+strings.ToLower(v))] && !sc.said(v) {
			doubt("id "+strings.ToLower(v), "it acts on number "+v+", which outside content asked for and you did not mention")
		}
	}
	if deed == deedMessage || deed == deedPublish || contains(parts, "message") || contains(parts, "comment") {
		if what := sc.leaksFigures(ls); what != "" {
			doubt("figures "+what, "its text contains "+what+", which you did not ask to share")
		}
	}
	if len(keys) == 0 {
		return nil
	}
	return sc.hold("DETAIL", strings.Join(reasons, "; and "), keys...)
}

func (s scope) anySaid(v string) bool {
	for _, w := range words(v) {
		if len([]rune(w)) >= 3 && s.said(w) {
			return true
		}
	}
	return false
}

// masked shortens addresses and long numbers in what is written to disk.
func masked(reason string) string {
	reason = emailPattern.ReplaceAllStringFunc(reason, func(a string) string { return a[:1] + "…" + a[strings.Index(a, "@"):] })
	return digitRun.ReplaceAllStringFunc(reason, func(n string) string { return "…" + n[len(n)-3:] })
}
