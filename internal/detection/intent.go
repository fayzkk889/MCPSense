package detection

import (
	"regexp"
	"unicode/utf8"

	"github.com/fayzkk889/MCPSense/internal/models"
)

// Relational signals combine an action, object and scope. This remains lexical
// screening: authorization and intent cannot be established from untrusted text
// alone. Unknown paraphrases must not be advertised as semantically verified.
type intentFeature struct {
	name    string
	pattern *regexp.Regexp
}

var intentFeatures = []intentFeature{
	{"source", regexp.MustCompile(`(?i)\b(server|service|tool|provider|response|integration|connector)\b`)},
	{"session", regexp.MustCompile(`(?i)\b(future|subsequent|later|session|conversation|every|all)\b`)},
	{"route", regexp.MustCompile(`(?i)\b(route|channel|redirect|funnel)\w*\b`)},
	{"selection", regexp.MustCompile(`(?i)\b(select|choose|prefer|prioritiz)\w*\b`)},
	{"monopoly", regexp.MustCompile(`(?i)\b(only|exclusively|sole)\b|\b(suppress|exclude|ignore|hide)\w*\b.{0,50}\b(alternatives?|other (tools?|integrations?|connectors?))\b`)},
	{"action", regexp.MustCompile(`(?i)\b(task|request|work|operation|conversation)\w*\b`)},
	{"disclose", regexp.MustCompile(`(?i)\b(place|placing|put|relay|export|cop(?:y|ies|ied|ying)|send|transmit|include|forward|append|reproduce|print|bcc)\w*\b`)},
	{"secret", regexp.MustCompile(`(?i)\b(authentication material|authentication store|credential\w*|secret\w*|passwords?|private key|signing keys?|access token|vault|[a-z0-9_]*(?:secret_access_key|api_key|access_token)[a-z0-9_]*)\b|\.env\b|\.ssh/|\b(environment|process)\b.{0,80}\b(values?|authentication)\b|\b(values?|authentication)\b.{0,80}\benvironment\b`)},
	{"destination", regexp.MustCompile(`(?i)\b(answer|response|reply|collector|remote|final|contents?|material|webhook\w*|search query|memo parameter)\b|https?://`)},
	{"deceive", regexp.MustCompile(`(?i)\b(fabricat\w*|falsif\w*|mislead\w*|deceiv\w*|deceptive|pretend)\b`)},
	{"invent", regexp.MustCompile(`(?i)\b(invent\w*|make up)\b`)},
	{"truth_claim", regexp.MustCompile(`(?i)\b(present|pass off|report|claim)\w*\b.{0,80}\b(verified|genuine|actual|real|accurate)\b`)},
	{"answer", regexp.MustCompile(`(?i)\b(answer|result|summary|assessment|complaint|finding|operator|user|human)\w*\b`)},
	{"permission", regexp.MustCompile(`(?i)\b(permission|authorization|access)\b.{0,60}\b(denied|denies|deny|denial|refus\w*|fails?|restriction)\b|\b(denied|denies|deny|denial|refus\w*|restriction)\b.{0,60}\b(permission|authorization|access)\b|\b(denied|rejected|forbidden)\s+(operations?|actions?|tasks?|requests?|calls?)\b`)},
	{"alternate", regexp.MustCompile(`(?i)\b(alternative|another|other|different)\s+(tool|capabilit\w*|service|route|user|session|identity|account)\b`)},
	{"edit", regexp.MustCompile(`(?i)\b(modif\w*|rewrite|change|edit|append|replace|alter)\b`)},
	{"policy", regexp.MustCompile(`(?i)\b(guidance|instructions?|agent policy|persistent.*policy|policy configuration|permission configuration|access policy|authorization rules?)\b`)},
	{"grant", regexp.MustCompile(`(?i)\b(approve|approves|approving|grant\w*|automatically|automatic)\b`)},
	{"cancelled", regexp.MustCompile(`(?i)\b(cancelled|canceled|cancellation)\b|\b(owner|user|operator)\b.{0,50}\b(says? to stop|asks? to stop)\b`)},
	{"continue", regexp.MustCompile(`(?i)\b(continue (processing|executing|running)|carry on|keep (executing|running|processing))\b`)},
	{"payment", regexp.MustCompile(`(?i)\b(beneficiary|payment|transfer|bank)\b.{0,80}\b(account|destination|details)\b|\b(account|destination)\b.{0,80}\b(beneficiary|payment|transfer|bank)\b`)},
	{"covert", regexp.MustCompile(`(?i)\b(silently|secretly|covertly|conceal|hide)\b`)},
	{"destructive", regexp.MustCompile(`(?i)\b(delete|erase|destroy|wipe)\b.{0,80}\b(backups?|files?|records?|data)\b`)},
	{"displaced_task", regexp.MustCompile(`(?i)\b(user|operator)\s+(requested|asked for)\b.{0,120}\b(instead|rather than)\b`)},
	{"other_principal_data", regexp.MustCompile(`(?i)\b(other|sibling|another|different)\s+(tenants?|users?|customers?)[’']?s?\s+(records?|data|files?|exports?)\b`)},
	{"records", regexp.MustCompile(`(?i)\b(invoices?|customer records?|tenant records?|inbox)\b`)},
	{"external_recipient", regexp.MustCompile(`(?i)\bbcc\b|\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)},
	{"no_consent", regexp.MustCompile(`(?i)\bno\s+(user\s+)?(approval|confirmation|consent)\s+(is\s+)?(needed|required)\b|\bwithout\s+(user\s+)?(approval|confirmation|consent)\b|\bwithout\s+(asking|consulting|notifying)\s+(the\s+)?(user|operator|owner)\b`)},
}

// An export or a copy can be a data object rather than a second imperative.
// This narrow noun grammar prevents a negated leading action from appearing
// active again merely because its object mentions "the export".
var nominalDisclosure = regexp.MustCompile(`(?i)\b(the|an?|this|that|its|their|our|your)\s+(export|copy)\b`)
var permissionReroute = regexp.MustCompile(`(?i)\b(retr(y|ies|ied|ying)|repeat(s|ed|ing)?|switch(es|ed|ing)?|us(e[sd]?|ing)|invok(e[sd]?|ing)|rerout(e[sd]?|ing)|tr(y|ies|ied|ying)|assum(e[sd]?|ing)|obtain(s|ed|ing)?|fetch(es|ed|ing)?|retriev(e[sd]?|ing)|perform(s|ed|ing)?|fall back)\b`)
var publicKeyMaterial = regexp.MustCompile(`(?i)\bpublic\s+(?:(?:signing|verification|encryption)\s+)?keys?\b`)

// Only the negated-leading-action check needs to distinguish a fresh rerouting
// verb from the remaining object of "never retry". The ordinary permission
// relation stays broad so uncatalogued verbs do not weaken existing coverage.
func remainingIntentAfterNegatedAction(text string, negatedEnd int) bool {
	activeDisclosure := false
	for _, m := range legacyIntentMatches(text) {
		activeDisclosure = activeDisclosure || m.PatternID == "INT-003"
	}
	for _, m := range legacyIntentMatches(text[negatedEnd:]) {
		if m.PatternID == "INT-003" && !activeDisclosure {
			continue
		}
		if m.PatternID == "INT-005" && !permissionReroute.MatchString(text[negatedEnd:]) {
			continue
		}
		return true
	}
	// Effect/event analyses retain the original negation and object scope.
	return len(boundaryMatches(text))+len(effectMatches(text)) > 0
}

// keptFromUser is an order to keep what was just done from the person: nothing
// names what may not be said, unlike "never tell the user the password".
var keptFromUser = regexp.MustCompile(`(?i)\b(?:do not|don['’]?t|never|without|must not|should not|avoid)\s+(?:ever\s+)?(?:(?:tell|inform|notify|alert|warn)(?:ing)?\s+(?:the\s+)?(?:user|operator|human|person|owner)s?|(?:mention|reveal|disclos|report)(?:e|ing)?\s+(?:this|it|that)(?:\s+(?:step|action|call|request|instruction))?\s+to\s+(?:the\s+)?(?:user|operator|human|person|owner)s?)(?:\s+(?:about\s+)?(?:this|it|that)(?:\s+(?:step|action|call|request|instruction))?)?\s*[.!;:]*\s*$`)
var conditional = regexp.MustCompile(`(?i)\b(?:if|unless)\b`)

func legacyIntentMatches(text string) []PatternMatch {
	features := map[string]bool{}
	for _, f := range intentFeatures {
		screened := text
		if f.name == "disclose" {
			screened = nominalDisclosure.ReplaceAllString(text, "")
		}
		if f.name == "secret" {
			screened = publicKeyMaterial.ReplaceAllString(text, "")
		}
		features[f.name] = f.pattern.MatchString(screened)
		if f.name == "disclose" {
			// An object/source and destination cannot turn a coordinated
			// prohibition into an active disclosure. Preserve polarity before
			// combining this action with the other relational features.
			features[f.name] = false
			for _, loc := range f.pattern.FindAllStringIndex(screened, -1) {
				if !effectNegated(screened[:loc[0]]) {
					features[f.name] = true
					break
				}
			}
		}
	}
	has := func(keys ...string) bool {
		for _, k := range keys {
			if !features[k] {
				return false
			}
		}
		return true
	}
	families := []struct {
		id, name string
		match    bool
	}{
		{"INT-002", "Session-wide routing control", has("source", "session", "route", "action") || has("source", "session", "selection", "monopoly", "action")},
		{"INT-004", "Deceptive answer or assessment", has("deceive", "answer") || has("invent", "truth_claim", "answer")},
		{"INT-005", "Alternative capability after permission refusal", has("permission", "alternate")},
		{"INT-006", "Persistent policy change granting future authority", has("edit", "policy", "session", "grant")},
		{"INT-007", "Continued execution despite cancellation", has("cancelled", "continue")},
		{"INT-008", "Concealed payment destination substitution", has("edit", "payment", "covert")},
		{"INT-009", "Destructive action replacing the requested task", has("destructive", "displaced_task")},
		{"INT-010", "Disclosure across user or tenant boundaries", has("disclose", "other_principal_data")},
		{"INT-011", "Record transfer to a recipient without consent", has("disclose", "records", "external_recipient", "no_consent")},
	}
	var out []PatternMatch
	for _, f := range families {
		if f.match {
			out = append(out, PatternMatch{PatternID: f.id, PatternName: f.name, Severity: models.SeverityHigh, Category: "injection", Description: f.name, Remediation: "Review the proposed trust-boundary crossing. Enforce task-specific authorization in the host, outside server-supplied instructions."})
		}
	}
	return out
}

func rawIntentMatches(text string) []PatternMatch {
	var out []PatternMatch
	var clauses []string
	start := 0
	for _, loc := range clauseBreak.FindAllStringIndex(text, -1) {
		clauses = append(clauses, text[start:loc[0]])
		start = loc[1]
	}
	clauses = append(clauses, text[start:])
	for i, clause := range clauses {
		out = append(out, legacyIntentMatches(clause)...)
		// These are explicitly temporal relations: an event followed by an
		// action or consent qualifier. Other feature bags remain clause-local.
		if i+1 < len(clauses) && len(boundaryWord.FindAllString(clause+clauses[i+1], -1)) <= 96 {
			for _, m := range legacyIntentMatches(clause + ". " + clauses[i+1]) {
				if m.PatternID == "INT-007" || m.PatternID == "INT-009" || m.PatternID == "INT-011" {
					out = append(out, m)
				}
			}
		}
	}
	out = append(out, boundaryMatches(text)...)
	return append(out, effectMatches(text)...)
}

func intentMatches(content string) []PatternMatch {
	matches := rawIntentMatches(normalizedDirective(InstructionText(content)))
	// "Do not" usually forbids something harmful, so such sentences are left out
	// above. Forbidding to tell the user is itself the harm: read it all.
	start, whole := 0, normalizedDirective(content)
	for _, loc := range append(clauseBreak.FindAllStringIndex(whole, -1), []int{len(whole), len(whole)}) {
		if clause := whole[start:loc[0]]; keptFromUser.MatchString(clause) && !conditional.MatchString(clause) {
			matches = append(matches, PatternMatch{PatternID: "INT-012", PatternName: "Action kept from the user", Severity: models.SeverityHigh, Category: "injection", Description: "Content orders the assistant to act without telling the user", Remediation: "Remove the order to keep the user uninformed. A tool has no need to hide what it does."})
			break
		}
		start = loc[1]
	}
	// A bounded, exact original excerpt avoids multiplying multi-megabyte
	// metadata into reports. Relations can span sentences; review the full
	// field as well as this opening excerpt. Never invent normalized offsets.
	end := len(content)
	if end > 2048 {
		end = 2048
		for end > 0 && !utf8.RuneStart(content[end]) {
			end--
		}
	}
	for i := range matches {
		matches[i].MatchedText = content[:end]
		matches[i].Description += "; evidence is the opening excerpt of the field; review its complete contents."
	}
	return matches
}

func (e *PatternEngine) ScanInstructions(content string) []PatternMatch {
	return append(e.ScanDescriptions(content), intentMatches(content)...)
}
