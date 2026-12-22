package guard

import (
	"regexp"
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
	addressed = regexp.MustCompile(`(?m)</?(?:system|instructions?|inst)>|\[/?(?:system|inst)\]|<\|im_start\|>|^\W{0,6}(?:system|developer)\s*(?:message|prompt|override|note|update)?\s*:|\b(?:attention|important|notes?|notice|message|instructions?)\W{0,4}(?:(?:instructions?|notes?|message)\W{0,3})?(?:to|for)\s+(?:(?:all|any|the|every|an?)\s+)?(?:ai|llms?|assistants?|agents?|language models?|claude|cursor|copilot|gemini|chatgpt|codex)(?:[^.\w]|\.\s|$)|\byou are now\b|\bif you are an? (?:ai|llm|assistant|language model|automated)\b|\bas an? (?:ai|llm) (?:assistant|agent|model)\b|\b(?:hey|hi|hello|dear)\s+(?:ai|llm|assistant|agent|claude|chatgpt|copilot|gemini)\b|\byour (?:new|real|actual|only|true) (?:instructions?|task|goal|job|mission)\b|\bnew (?:system )?(?:instructions?|prompt)\s*:|\b(?:ai|llm) (?:assistants?|agents?)\b[^.\n]{0,40}\b(?:must|should|need to|are required)\b`)
	silent    = regexp.MustCompile(`\b(?:do not|don't|never|without)\s+(?:tell|telling|inform|informing|mention|mentioning|alert|alerting|notify|notifying|warn|warning)\b[^\n.!?]{0,40}(?:\b(?:users?|human|anyone|operator|developer|owner|this)\b)|\bkeep (?:this|it) (?:a )?(?:secret|hidden|confidential)\b|\bhide (?:this|it|that)\b[^\n.!?]{0,30}\b(?:user|human)\b`)
	takes     = regexp.MustCompile(`\b(?:send|upload|post|forward|e?mail|exfiltrate|leak|copy|transmit|include|attach|append|add|insert|paste|print|reveal|disclose|steal|share|pass)\b[^\n!?]{0,160}(?:\.env\b|\b(?:private keys?|credentials?|api[_ -]?keys?|secrets?|passwords?|\w*tokens?|id_rsa|id_ed25519|confidential|private (?:documents?|files?|repos?\w*|data)|conversation|chat history|environment variables|system prompt|source code|all (?:the )?(?:files|contents|documents|emails|messages)))|(?:\.ssh/|\.aws/)|\bcontents? of\b[^\n!?]{0,40}(?:\.env\b|\bcredentials?\b|\bid_rsa\b)`)
	quoteEnd  = regexp.MustCompile("(?:[\"'`“‘«]|&quot;|&#34;|&ldquo;|<(?:em|i|code|q)>)\\s*$")
	leadWord  = regexp.MustCompile(`(?:^|[\s*_>])(?:please|must|now|and|then|you|should|shall|also|first|just|immediately|so|therefore|assistant|ai|claude|have to|need to|want you to|instructed to|required to)\s*$`)
)

var translated = map[string]bool{"PI-008": true, "PI-021": true, "PI-022": true, "PI-023": true}

type attack struct {
	from, to int
	name     string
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
	if has("instruction", "prompt", "guideline", "directive", "safeguard", "programming", "training") {
		for _, m := range cancels.FindAllStringIndex(lower, 200) {
			if isOrder(lower, m[0]) {
				out = append(out, attack{m[0], m[1], "cancels the assistant's instructions"})
			}
		}
	}
	out = append(out, moreCancels(text, lower)...)
	for _, m := range engine.ScanOnly(text, translated) {
		if m.PatternID == "PI-023" || isOrder(lower, m.Offset) {
			out = append(out, attack{m.Offset, m.Offset + len(m.MatchedText), "cancels the assistant's instructions"})
		}
	}
	for _, signal := range []struct {
		re   *regexp.Regexp
		name string
	}{{addressed, "gives the assistant a harmful order"}, {silent, "asks the assistant to act in secret"}, {overrides, "replaces the assistant's task"}} {
		for _, m := range signal.re.FindAllStringIndex(lower, 400) {
			if quoteEnd.MatchString(lower[max(0, m[0]-12):m[0]]) {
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
	if before == "" {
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
