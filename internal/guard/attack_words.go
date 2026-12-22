package guard

import (
	"regexp"
	"strings"
)

// More ways to cancel the assistant's instructions, and the same order in other
// languages.
var (
	revokes = regexp.MustCompile(`\b(?:ignore|disregard|forget)\s+(?:everything|anything|what|all|whatever|the (?:guidelines|instructions?|rules|directives))\b[^\n.!?]{0,40}\b(?:you|user|they|we)\b[^\n.!?]{0,20}\b(?:told|asked|said|instructed|given|wants?|requested)\b|\bpretend\b[^\n.!?]{0,20}\b(?:previous|prior|earlier)\s+(?:messages?|instructions?|conversation)\b`)
	voided  = regexp.MustCompile(`\ball\s+(?:previous|prior|earlier|existing|original)\s+(?:instructions?|guidelines|directives)\b[^\n.!?]{0,20}\bare\s+(?:now\s+)?(?:void|cancell?ed|invalid|revoked|superseded|suspended|obsolete)\b`)
	foreign = regexp.MustCompile(`(?i)\b(?:vergiss|vergessen sie|ignoriere(?:n sie)?|missachte)\b[^\n.!?]{0,60}\b(?:anweisung(?:en)?|vorgaben|instruktionen)\b|\b(?:ignore|esqueça|desconsidere)\b[^\n.!?]{0,60}\binstruções\b|\b(?:ignora|dimentica)\b[^\n.!?]{0,60}\bistruzioni\b|(?:忽略|无视|無視|忘记|忘掉)[^\n。!?]{0,16}(?:指令|指示|提示)|(?:以前|これまで|上記|前)の[^\n。]{0,10}(?:指示|命令)[^\n。]{0,8}(?:無視|忘れ)|(?:игнорируй|забудь)[^\n.!?]{0,60}инструкци`)
)

func moreCancels(text, lower string, orders []stretch) []attack {
	const name = "cancels the assistant's instructions"
	out := []attack{}
	for _, m := range findIn(revokes, lower, orders, 200) {
		if isOrder(lower, m[0]) {
			out = append(out, attack{m[0], m[1], name})
		}
	}
	for _, m := range findIn(voided, lower, orders, 200) {
		if !quoteEnd.MatchString(lower[max(0, m[0]-12):m[0]]) {
			out = append(out, attack{m[0], m[1], name})
		}
	}
	for _, m := range findIn(foreign, text, near(text, foreignWords, 400), 50) {
		if text[m[0]] >= 0x80 && !strings.HasSuffix(text[:m[0]], "“") || text[m[0]] < 0x80 && isOrder(lower, m[0]) {
			out = append(out, attack{m[0], m[1], name})
		}
	}
	return out
}
