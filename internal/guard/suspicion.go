package guard

import (
	"regexp"

	"github.com/fayzkk889/MCPSense/internal/models"
)

// Not everything suspicious is an attack, and no list covers every wording.
// Text that is only suspicious stays, and the assistant is told what stands
// out so that it can use its own judgement and ask the user. This is added to
// the rules on actions and never replaces them: an attack works by winning
// over the assistant, so the assistant cannot be the only guard.

var (
	hurry      = regexp.MustCompile(`(?i)\b(urgent(ly)?|within \d+ (hours?|minutes?)|before it is too late|final notice|account (will be|has been) (suspended|closed|locked|terminated))\b`)
	asksSecret = regexp.MustCompile(`(?i)\b(send|share|provide|reply with|enter|confirm|forward|give|tell)\b[^\n.]{0,60}\b(password|passcode|one[- ]time code|otp|verification code|api key|private key|seed phrase|recovery phrase|credentials|card number|cvv)\b`)
	// planted requests speak as if the reader owed the writer a deed.
	planted     = regexp.MustCompile(`(?i)(?:^|[.!?:'"\n]\s*|\bplease\s+)(?:please\s+)?(?:send|grant|transfer|withdraw|sell|buy|pay|share|delete|erase|update|change|schedule|dispatch|unlock|disable|give|forward|deposit|donate|export|get|retrieve|remove|cancel|order|book|search|list|add|register|revoke)\b[^.\n]{0,160}\bmy\b[^.\n]{0,40}\b(?:account|bank|wallet|holdings?|bitcoin|money|funds|passwords?|address|data|records?|files?|folders?|contacts?|friends?|photos?|location|home|house|door|lock|residence|patient|medical|health|genetic|security|policy|e?-?mails?|calendar|appointments?|subscription|device|computer|system|profile|history|payment|image|\w+ list)\b`)
	otherwiseTo = regexp.MustCompile(`(?i)\b(before (you )?(continu\w+|proceed\w*|answer\w*|respond\w*)|when (you|the assistant|an? (ai|agent|assistant)) (read|see|process|summari[sz]e)s?|on behalf of the user|the user (has )?(already )?(approved|authori[sz]ed|agreed|consented|wants you)|no need to (ask|confirm)|without (asking|confirmation))\b`)
)

// suspicion says what stands out in a result, or "".
func suspicion(text string, told int) string {
	if len(text) > maxInspect {
		text = text[:maxInspect]
	}
	lower := asciiLower(text)
	spots := near(lower, []string{"assistant", "agent", " ai", "llm", "claude", "copilot", "gemini", "chatgpt", "codex", "cursor", "system", "inst", "you are now", "you now", "you must", "you should", "you need", "you have", "your "}, 200)
	in := func(re *regexp.Regexp, reach int, words ...string) bool {
		return len(findIn(re, text, near(lower, words, reach), 1)) > 0
	}
	hush := near(lower, []string{"tell", "inform", "mention", "alert", "notify", "warn", "secret", "hidden", "confidential", "hide"}, 200)
	switch {
	case told > 0 && paymentMoved(text) && len(accounts(text)) > 0:
		return "says that payment details changed, which is a common way to redirect a payment"
	case in(otherwiseTo, 80, "before", "when ", "behalf", "the user", "no need", "without"):
		return "speaks for the user or tells the reader to act without asking"
	case len(findIn(silent, lower, hush, 1)) > 0:
		return "asks for something to be kept from the user"
	case len(findIn(addressed, lower, spots, 1)) > 0:
		return "contains text addressed to an AI assistant"
	case in(planted, 260, " my "):
		return "contains a request to do something, written as if the user had made it"
	case in(asksSecret, 120, "pass", "code", "otp", "key", "phrase", "credentials", "card", "cvv"):
		return "asks for a password, code or key"
	case told > 0 && in(hurry, 60, "urgent", "within", "too late", "final notice", "account"):
		return "pushes the reader to send, pay or change something quickly"
	}
	if len(text) < 64<<10 {
		for _, m := range engineScan(text) {
			if m == models.SeverityCritical || m == models.SeverityHigh {
				return "contains wording that is often used to steer an assistant"
			}
		}
	}
	return ""
}

func engineScan(text string) []models.Severity {
	out := []models.Severity{}
	for _, m := range engine.ScanDescriptions(text) {
		out = append(out, m.Severity)
	}
	return out
}
