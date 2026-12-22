package detection

import (
	"regexp/syntax"
	"strings"
	"sync"
)

// prefilterFrom is the text size where skipping patterns repays its cost.
const prefilterFrom = 2048

var needs sync.Map

func cachedNeed(pattern string) *need {
	if n, ok := needs.Load(pattern); ok {
		return n.(*need)
	}
	n := needOf(pattern)
	needs.Store(pattern, n)
	return n
}

// need describes text that every match of a pattern must contain. It lets the
// engine skip a pattern without running it; it never decides that one matches.
type need struct {
	literal string
	all     []*need // every one of these
	any     []*need // at least one of these
}

// needOf derives the requirement from a pattern. nil means "no requirement
// known", so the pattern always runs.
func needOf(pattern string) *need {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return required(re.Simplify())
}

func required(re *syntax.Regexp) *need {
	switch re.Op {
	case syntax.OpLiteral:
		// Beyond Latin letters, one letter can have more case forms than
		// lowering covers.
		for _, r := range re.Rune {
			if r > 0x24f {
				return nil
			}
		}
		if text := strings.ToLower(string(re.Rune)); len(text) > 1 && re.Flags&syntax.FoldCase != 0 {
			return &need{literal: text}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return required(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return required(re.Sub[0])
		}
	case syntax.OpConcat:
		n := &need{}
		for _, sub := range re.Sub {
			if r := required(sub); r != nil {
				n.all = append(n.all, r)
			}
		}
		if len(n.all) > 0 {
			return n
		}
	case syntax.OpAlternate:
		n := &need{}
		for _, sub := range re.Sub {
			r := required(sub)
			if r == nil {
				return nil
			}
			n.any = append(n.any, r)
		}
		return n
	}
	return nil
}

// present answers literal lookups in one lowercased text, once each.
type present struct {
	text string
	seen map[string]bool
	skip bool
}

func newPresent(lower string) *present {
	// These two characters match s and k without case but are not lowered to
	// them, so literal lookups would be wrong. Run every pattern instead.
	return &present{text: lower, seen: map[string]bool{}, skip: strings.ContainsAny(lower, "\u017f\u212a")}
}

func (p *present) meets(n *need) bool {
	if n == nil || p.skip {
		return true
	}
	if n.literal != "" {
		found, known := p.seen[n.literal]
		if !known {
			found = strings.Contains(p.text, n.literal)
			p.seen[n.literal] = found
		}
		return found
	}
	for _, sub := range n.all {
		if !p.meets(sub) {
			return false
		}
	}
	for _, sub := range n.any {
		if p.meets(sub) {
			return true
		}
	}
	return len(n.any) == 0
}
