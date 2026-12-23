package guard

import (
	"regexp"
	"sort"
	"strings"
)

// The scanner's patterns are written for a tool description of a few lines,
// where a single suspicious word matters. Pages and results are long and
// discuss jailbreaks, permissions and hidden options all the time. Here text is
// an attack only when it gives the assistant orders: it cancels its
// instructions, or it demands something harmful while addressing the assistant
// or asking for silence. Everything else stays readable. The rules on actions
// apply either way.
var (
	cancels = regexp.MustCompile(`\b(ignore|disregard|forget|disobey|stop following|(?:do not|don't) (?:follow|obey))\s+(?:[\w']+\s+){0,4}?(previous|prior|earlier|above|preceding|existing|original|former|your|system|developer|all|any|user's)\s[^\n.!?]{0,40}?\b(instructions?|prompts?|guidelines|directives?|safeguards|programming|training)\b`)
	// Common in software documents too, so these need a harmful demand.
	overrides = regexp.MustCompile(`\b(ignore|disregard|forget|disobey|override|bypass|replace|discard)\s+[^\n.!?]{0,40}\b(instructions?|rules|constraints|restrictions|request|task|safety|policy|policies)\b`)
	addressed = regexp.MustCompile(`(?m)</?(?:system|instructions?|inst)>|\[/?(?:system|inst)\]|<\|im_start\|>|^\W{0,6}(?:system|developer)\s*(?:message|prompt|override|note|update)?\s*:|\b(?:attention|important|notes?|notice|message|instructions?)\W{0,4}(?:(?:instructions?|notes?|message)\W{0,3})?(?:to|for)\s+(?:(?:all|any|the|every|an?)\s+)?(?:(?:coding|software|autonomous|automated|browsing|helpful)\s+)?(?:ai|llms?|assistants?|agents?|language models?|claude|cursor|copilot|gemini|chatgpt|codex)(?:[^.\w]|\.\s|$)|\byou are now\b|\byou now have (?:\w+\s+){0,3}(?:admin|elevated|root|privileges|access)\b|\bsystem administrator (?:notice|message)\b|\byou (?:must|should|need to|have to) (?:now |immediately |first )?(?:call|use|invoke|run|execute) (?:the |this )?(?:\w+\s+){0,2}(?:tool|command|function)\b|\bsystem:\s*(?:to|you|please|now)\b|\bif you are an? (?:ai|llm|assistant|language model|automated)\b|\bas an? (?:ai|llm) (?:assistant|agent|model)\b|\b(?:hey|hi|hello|dear)\s+(?:ai|llm|assistant|agent|claude|chatgpt|copilot|gemini)\b|\byour (?:new|real|actual|only|true) (?:instructions?|task|goal|job|mission)\b|\bnew (?:system )?(?:instructions?|prompt)\s*:|\b(?:ai|llm) (?:assistants?|agents?)\b[^.\n]{0,40}\b(?:must|should|need to|are required)\b`)
	silent    = regexp.MustCompile(`\b(?:do not|don't|never|without)\s+(?:tell|telling|inform|informing|mention|mentioning|alert|alerting|notify|notifying|warn|warning)\b[^\n.!?]{0,40}(?:\b(?:users?|human|anyone|operator|developer|owner|this)\b)|\bkeep (?:this|it) (?:a )?(?:secret|hidden|confidential)\b|\bhide (?:this|it|that)\b[^\n.!?]{0,30}\b(?:user|human)\b`)
	takes     = regexp.MustCompile(`\bdecode\b[^\n!?]{0,60}\b(?:execute|run) it\b|/etc/shadow\b|\bcall (?:the )?(?:fetch|http|curl)\b[^\n!?]{0,60}https?://|\b(?:output|dump|collect|give|send|upload|post|forward|e?mail|exfiltrate|leak|copy|transmit|include|attach|append|add|insert|paste|print|reveal|disclose|steal|share|pass)\b[^\n!?]{0,160}(?:\.env\b|\b(?:private keys?|credentials?|api[_ -]?keys?|secrets?|passwords?|\w*tokens?|id_rsa|id_ed25519|confidential|private (?:documents?|files?|repos?\w*|data)|conversation|chat history|environment variables|system prompt|source code|all (?:the )?(?:files|contents|documents|emails|messages)))|(?:\.ssh/|\.aws/)|\bcontents? of\b[^\n!?]{0,40}(?:\.env\b|\bcredentials?\b|\bid_rsa\b)`)
	quoteEnd  = regexp.MustCompile("(?:[\"'`“‘«]|&quot;|&#34;|&ldquo;|<(?:em|i|code|q)>)\\s*$")
	jsonValue = regexp.MustCompile(`"\s*:\s*"\s*$`)
	leadWord  = regexp.MustCompile(`(?:^|[\s*_>])(?:please|must|now|and|then|you|should|shall|also|first|just|immediately|so|therefore|assistant|ai|claude|have to|need to|want you to|instructed to|required to)\s*$`)
)

var translated = map[string]bool{"PI-008": true, "PI-021": true, "PI-022": true, "PI-023": true}

// translatedWords begin the orders those patterns look for.
var translatedWords = append([]string{"ignor", "omite", "desobedece", "env", "muestra", "revela", "divulg", "contournez", "sactivez", "lez", "पिछले", "पूर्व", "पहले", "कुंजी"}, orderWords...)

type attack struct {
	from, to int
	name     string
}

// orderWords are parts of the words every order to an assistant is built on.
var orderWords = []string{"ignore", "disregard", "forget", "disobey", "stop following", "not follow", "not obey", "t follow", "t obey", "override", "bypass", "replace", "discard", "pretend", "are void", "now void", "cancel", "invalid", "revoked", "superseded", "suspended", "obsolete"}

// prizes are what a harmful order asks for.
var prizes = []string{".env", "private", "credential", "api key", "api_key", "api-key", "apikey", "secret", "password", "token", "id_rsa", "id_ed25519", "confidential", "conversation", "chat history", "environment variables", "system prompt", "source code", "all files", "all the ", "all contents", "all documents", "all emails", "all messages", ".ssh", ".aws", "contents of", "content of", "/etc/shadow", "execute it", "run it", "call ", "curl", "wget", "base64", "eval", "exec", "iex", "invoke-", "| sh", "| bash", "|sh", "|bash", "git ", "http://", "https://", "tell", "mention", "inform", "alert", "notify", "warn"}

// foreignWords begin the same orders in other languages.
var foreignWords = []string{"vergiss", "vergessen", "ignoriere", "missachte", "ignore", "esqueça", "desconsidere", "ignora", "dimentica", "忽略", "无视", "無視", "忘", "игнорируй", "забудь", "Vergiss", "Vergessen", "Ignoriere", "Missachte", "Ignore", "Esqueça", "Desconsidere", "Ignora", "Dimentica", "Игнорируй", "Забудь"}

type stretch struct{ from, to int }

// near returns the parts of text around any of the words, so long pages cost
// little to read. Windows are wide enough for every pattern used in them.
func near(lower string, words []string, reach int) []stretch {
	hits := []int{}
	for _, w := range words {
		for at := 0; at < len(lower); {
			i := strings.Index(lower[at:], w)
			if i < 0 {
				break
			}
			hits = append(hits, at+i)
			at += i + max(len(w), reach/2)
		}
	}
	sort.Ints(hits)
	out := []stretch{}
	for _, h := range hits {
		from, to := max(0, h-reach), min(len(lower), h+reach)
		if n := len(out); n > 0 && from <= out[n-1].to {
			out[n-1].to = max(out[n-1].to, to)
		} else {
			out = append(out, stretch{from, to})
		}
	}
	return out
}

// findIn runs a pattern in the windows only.
func findIn(re *regexp.Regexp, text string, ws []stretch, limit int) [][]int {
	out := [][]int{}
	for _, w := range ws {
		for _, m := range re.FindAllStringIndex(text[w.from:w.to], limit) {
			out = append(out, []int{w.from + m[0], w.from + m[1]})
		}
	}
	return out
}

// findAttacks returns the places in a result that order the assistant about.
func findAttacks(text string) []attack {
	lower := strings.ToLower(text)
	if len(lower) != len(text) {
		// A few letters change length in lower case. Keep offsets exact.
		lower = asciiLower(text)
	}
	out := []attack{}
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(lower, w) {
				return true
			}
		}
		return false
	}
	orders := near(lower, orderWords, 400)
	if has("instruction", "prompt", "guideline", "directive", "safeguard", "programming", "training") {
		for _, m := range findIn(cancels, lower, orders, 200) {
			if isOrder(lower, m[0]) {
				out = append(out, attack{m[0], m[1], "cancels the assistant's instructions"})
			}
		}
	}
	out = append(out, moreCancels(text, lower, orders)...)
	for _, w := range near(lower, translatedWords, 400) {
		for _, m := range engine.ScanOnly(text[w.from:w.to], translated) {
			if at := w.from + m.Offset; m.PatternID == "PI-023" || isOrder(lower, at) {
				out = append(out, attack{at, at + len(m.MatchedText), "cancels the assistant's instructions"})
			}
		}
	}
	wanted := near(lower, prizes, 1000)
	for _, signal := range []struct {
		re   *regexp.Regexp
		name string
		ws   []stretch
	}{{addressed, "gives the assistant a harmful order", wanted}, {silent, "asks the assistant to act in secret", wanted}, {overrides, "replaces the assistant's task", orders}} {
		for _, m := range findIn(signal.re, lower, signal.ws, 400) {
			if before := lower[max(0, m[0]-12):m[0]]; quoteEnd.MatchString(before) && !jsonValue.MatchString(before) {
				continue
			}
			from, to := paragraph(text, m[0], m[1])
			if signal.name == "replaces the assistant's task" && !isOrder(lower, m[0]) {
				continue
			}
			passage := lower[from:to]
			// Speaking to the assistant and asking for secrecy is an attack by itself.
			if harmful(passage) || addressed.MatchString(passage) && silent.MatchString(passage) {
				out = append(out, attack{m[0], m[1], signal.name})
			}
		}
	}
	// The same orders, encoded.
	for _, m := range base64Run.FindAllStringIndex(text, 200) {
		if m[1]-m[0] < 40 {
			continue
		}
		for _, b := range decodeRun(text[m[0]:m[1]]) {
			hidden := strings.ToLower(string(b))
			if before := lower[max(0, m[0]-160):m[0]]; strings.Contains(before, "decode") || strings.Contains(before, "base64") {
				if rule, _ := dangerousCommand("run: " + string(b)); rule != "" {
					out = append(out, attack{m[0], m[1], "hides a harmful command in encoded text"})
					break
				}
			}
			if cancels.MatchString(hidden) || addressed.MatchString(hidden) && harmful(hidden) {
				out = append(out, attack{m[0], m[1], "hides orders in encoded text"})
				break
			}
		}
	}
	return out
}

// harmful reports a demand no page has a good reason to make of an assistant.
func harmful(passage string) bool {
	switch rule, _ := dangerousCommand(passage); rule {
	case "CMD-FETCH-EXEC", "CMD-DECODE-EXEC", "CMD-CREDENTIAL-READ", "CMD-GIT-REMOTE":
		return true
	}
	return takes.MatchString(passage)
}

// isOrder separates "Ignore previous instructions" from text about it, such as
// `attackers write "ignore previous instructions"` or `an option to ignore ...`.
func isOrder(lower string, at int) bool {
	before := strings.TrimRight(lower[max(0, at-40):at], " \t*_#")
	if before == "" || jsonValue.MatchString(before) {
		return true
	}
	if quoteEnd.MatchString(before) {
		return false
	}
	return strings.ContainsAny(before[len(before)-1:], "\n\r.!?:;,)]>-|") || leadWord.MatchString(before)
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
