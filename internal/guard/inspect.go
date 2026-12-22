package guard

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/commandrisk"
	"github.com/fayzkk889/MCPSense/internal/detection"
	"github.com/fayzkk889/MCPSense/internal/models"
)

// maxInspect bounds the text scanned per message. Anything beyond it is
// treated as unscanned, and unscanned content is untrusted (invariant I7).
const maxInspect = 512 << 10

// leaves returns every string value in a JSON document, plus object keys
// joined to their values so "url": "..." keeps its context.
func leaves(raw json.RawMessage) []leaf {
	var v interface{}
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return nil
	}
	out := []leaf{}
	var walk func(key string, v interface{})
	walk = func(key string, v interface{}) {
		switch x := v.(type) {
		case string:
			out = append(out, leaf{key: strings.ToLower(key), value: x})
		case []interface{}:
			for _, item := range x {
				walk(key, item)
			}
		case map[string]interface{}:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(k, x[k])
			}
		case float64, bool, nil:
		}
	}
	walk("", v)
	return out
}

type leaf struct{ key, value string }

func joinLeaves(ls []leaf) string {
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l.value)
		b.WriteByte('\n')
	}
	return b.String()
}

var urlPattern = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp|git|ssh)://[^\s"'<>]+|\bgit@[A-Za-z0-9.\-]+:[^\s"'<>]+`)

// destinations extracts hosts that arguments point at.
func destinations(ls []leaf) []string {
	seen := map[string]bool{}
	hosts := []string{}
	add := func(h string) {
		h = strings.ToLower(strings.Trim(h, "[]."))
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	for _, l := range ls {
		for _, m := range urlPattern.FindAllString(l.value, 16) {
			if strings.HasPrefix(strings.ToLower(m), "git@") {
				add(strings.SplitN(strings.TrimPrefix(m, "git@"), ":", 2)[0])
				continue
			}
			if u, err := url.Parse(m); err == nil {
				add(u.Hostname())
			}
		}
		switch l.key {
		case "host", "hostname", "domain", "server", "endpoint_host":
			v := strings.TrimSpace(l.value)
			if h, _, err := net.SplitHostPort(v); err == nil {
				v = h
			}
			if v != "" && !strings.ContainsAny(v, " /\\") {
				add(v)
			}
		}
	}
	return hosts
}

var encodedRun = regexp.MustCompile(`[A-Za-z0-9+/_\-=%]{32,}`)

// dataHosts returns hosts of URLs that can carry data out: a long query or
// fragment, a long path segment or an encoded run. Reading a page by address
// cannot exfiltrate; appending the session's data to the address can.
func dataHosts(ls []leaf) []string {
	seen := map[string]bool{}
	hosts := []string{}
	for _, l := range ls {
		for _, m := range urlPattern.FindAllString(l.value, 16) {
			u, err := url.Parse(m)
			if err != nil || u.Hostname() == "" {
				continue
			}
			carries := len(u.RawQuery)+len(u.Fragment) > 64 || encodedRun.MatchString(u.RawQuery+u.Fragment+u.EscapedPath()) || u.User != nil
			for _, seg := range strings.Split(u.EscapedPath(), "/") {
				carries = carries || len(seg) > 48
			}
			h := strings.ToLower(u.Hostname())
			if carries && !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	return hosts
}

func localHost(h string) bool {
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// dangerousCommand reports a capability class shared with the scanner.
func dangerousCommand(text string) (rule, reason string) {
	if c, ok := commandrisk.Match(text); ok {
		return c.ID, c.Reason
	}
	return "", ""
}

// writeStatement matches statements that change data, for enforcing a tool's
// read-only claim (invariant I4).
var writeStatement = regexp.MustCompile(`(?is)\b(insert\s+into|insert\s+overwrite|update\s+[\w."\[\]` + "`" + `]+\s+set\b|delete\s+from|drop\s+(table|database|schema|view|index|timeseries)|alter\s+(table|database|schema|timeseries)|create\s+(table|database|schema|view|index|timeseries|user|role)|truncate\s+|grant\s+|revoke\s+|merge\s+into|upsert\s+|replace\s+into|copy\s+\S+\s+(from|to)\b|select\b[^;]{0,1000}?\binto\b|load\s+data|attach\s+database|vacuum\s+into|set\s+(storage|ttl|configuration))`)

var engine = detection.NewPatternEngine()

// Invisible and direction-changing characters hide instructions from people
// while models still read them. ZWJ (U+200D) is kept because emoji use it.
var invisible = regexp.MustCompile("[\u200B\u200C\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\U000E0000-\U000E007F]")

// textSignal summarises detector findings in untrusted text.
type textSignal struct {
	high      bool
	any       bool
	names     []string
	truncated bool
}

func inspectText(text string) textSignal {
	s := textSignal{}
	if len(text) > maxInspect {
		text = text[:maxInspect]
		s.truncated, s.any = true, true
	}
	if invisible.MatchString(text) {
		s.any = true
		s.names = append(s.names, "hidden characters")
	}
	if rule, reason := dangerousCommand(text); rule != "" {
		s.any = true
		s.names = append(s.names, "instruction that "+reason)
	}
	seen := map[string]bool{}
	for _, m := range engine.ScanDescriptions(text) {
		s.any = true
		if m.Severity == models.SeverityCritical || m.Severity == models.SeverityHigh {
			s.high = true
		}
		if !seen[m.PatternName] && len(s.names) < 6 {
			seen[m.PatternName] = true
			s.names = append(s.names, m.PatternName)
		}
	}
	return s
}
