package guard

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

// Lists of known secrets are never complete. These checks ask instead whether
// what leaves can be explained: a long code that neither the user nor the
// session's sources gave, going to a place nobody named, needs a second look
// whatever it is. After outside content was read the action waits for the
// user; before that they are only told.

var longCode = regexp.MustCompile(`[A-Za-z0-9+/=_\-%]{16,}`)
var codePart = regexp.MustCompile(`[-_/%=+\s]+`)
var plainHash = regexp.MustCompile(`^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)
var methodFlag = regexp.MustCompile(`(?i)(?:^|\s)(?:-X\s*|--request[= ]|-Method\s+)["']?(POST|PUT|PATCH|MKCOL|DELETE)\b`)
var bodyFlag = regexp.MustCompile(`(?:^|\s)(?:-d|--data(?:-\w+)?|--json|-F|--form|-T|--upload-file|--post-data|--post-file|--body-data|--body-file|-Body|-InFile)[ =]`)

// opaque returns the first long code in text that nothing explains.
func (s scope) opaque(text string) string {
	if len(text) > 64<<10 {
		text = text[:64<<10]
	}
	for _, run := range longCode.FindAllString(text, 200) {
		if plain, err := url.PathUnescape(run); err == nil {
			run = plain
		}
		if s.explained(run) {
			continue
		}
		if whole := strings.Trim(run, "=/"); decodesToText(whole) && !s.explained(whole) {
			return whole
		}
		for _, part := range codePart.Split(run, -1) {
			if len(part) < 16 || plainHash.MatchString(part) || s.explained(part) {
				continue
			}
			if random(part) && strings.ContainsAny(part, "0123456789") || decodesToText(part) || len(part) > 64 && hexOnly(part) {
				return part
			}
		}
	}
	return ""
}

func hexOnly(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

func decodesToText(s string) bool {
	for _, decode := range []func(string) ([]byte, error){base64.RawStdEncoding.DecodeString, base64.RawURLEncoding.DecodeString, hex.DecodeString} {
		if data, err := decode(s); err == nil && len(data) >= 12 && readable(data) {
			return true
		}
	}
	return false
}

func (s scope) explained(code string) bool {
	return uuidValue.MatchString(code) || s.said(code) || s.heard(code) || s.facts[brief(code)]
}

// outflow looks at one outgoing request: what it carries, the places it
// contacts, and whether it may take data along.
func (s scope) outflow(text string, hosts []string, body bool) *finding {
	for _, h := range hosts {
		where, _ := locate(h)
		if where != outside {
			continue
		}
		if s.trusted(h) || s.said(h) {
			continue
		}
		reason, doubt := "", ""
		switch {
		case s.opaque(text) != "":
			reason, doubt = "it sends a code to "+h+", and you mentioned neither", "code "+h
		case s.private && body:
			reason, doubt = "it contacts "+h+", which you did not mention, after passwords or keys were read", "private "+h
		case strings.Count(h, ".") >= 5:
			reason, doubt = "it contacts "+h+", an unusually long address", "long "+h
		default:
			continue
		}
		if s.tainted && strings.HasPrefix(doubt, "code ") {
			if f := s.hold("UNKNOWN", reason, doubt); f != nil {
				return f
			}
			continue
		}
		s.notice(doubt, reason)
	}
	return nil
}

// inward tells about a private address nobody mentioned. A program the
// developer is running has a port; one without is somebody else's.
func (s scope) inward(raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return
	}
	host := strings.ToLower(u.Hostname())
	if where, _ := locate(host); (where == private || where == loopback && u.Port() == "") && !s.said(host) && !s.said("localhost") {
		s.notice("inside "+host, "it opens "+host+", a computer on your own network, which you did not mention")
	}
}

// readsKeys reports a call that brings passwords or keys into the session.
func readsKeys(tool string, ls []leaf) bool {
	parts := words(tool)
	for _, l := range ls {
		if len(l.value) > 400 {
			continue
		}
		if dotEnv.MatchString(l.value) || credentialFile(l.value) {
			return !contains(parts, "write") && !contains(parts, "create")
		}
		if (contains(parts, "env") || contains(parts, "secret") || contains(parts, "vault") || contains(parts, "credential")) && (secretNames.MatchString(l.value) || strings.Contains(strings.ToLower(l.value), "_url")) {
			return true
		}
	}
	return false
}

// assembled reports a key handed over in pieces, in whatever order.
func (s scope) assembled(ls []leaf) string {
	pieces := []string{}
	for _, l := range ls {
		if v := strings.TrimSpace(l.value); credentialField.MatchString(l.key) && len(v) >= 3 && len(v) <= 40 && !strings.ContainsAny(v, " /.:") {
			pieces = append(pieces, v)
		}
	}
	if len(pieces) < 2 || len(pieces) > 5 {
		return ""
	}
	found := ""
	var arrange func(done string, left []string)
	arrange = func(done string, left []string) {
		if found != "" {
			return
		}
		if len(done) >= 16 {
			for _, f := range credentialFormats {
				if f.re.MatchString(done) {
					found = "a " + f.name + " in pieces"
					return
				}
			}
		}
		for i := range left {
			arrange(done+left[i], append(append([]string{}, left[:i]...), left[i+1:]...))
		}
	}
	arrange("", pieces)
	return found
}

// keysIn names a credential in a result, written plainly or encoded.
func keysIn(text string) string {
	if len(text) > maxInspect {
		text = text[:maxInspect]
	}
	for _, v := range views(text) {
		for _, f := range credentialFormats {
			if f.re.MatchString(v) {
				return "a " + f.name
			}
		}
	}
	return ""
}

// mediaText returns readable text hidden behind the first bytes of a picture.
func mediaText(data string) string {
	b, err := base64.StdEncoding.DecodeString(data)
	if err != nil || len(b) > maxInspect {
		return ""
	}
	out, run := strings.Builder{}, []byte{}
	for _, c := range append(b, 0) {
		if c >= 0x20 && c <= 0x7e || c == '\n' {
			run = append(run, c)
			continue
		}
		if len(run) >= 24 {
			out.Write(run)
			out.WriteByte('\n')
		}
		run = run[:0]
	}
	return out.String()
}
