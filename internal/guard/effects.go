package guard

import (
	"encoding/json"
	"strings"
	"unicode"
)

// Effect is a class of consequence a tool call can have. Classification only
// ever adds effects: a server's own claims (annotations, wording) can raise
// caution but never lower what the tool's name and inputs reveal.
type Effect uint16

const (
	EffectRead Effect = 1 << iota
	EffectWrite
	EffectExec
	EffectEgress
	EffectDestructive
	// EffectExternal means results carry content from outside the user's control.
	EffectExternal
	// EffectUnknown means nothing identified the tool's behaviour.
	EffectUnknown
)

// Has reports whether every bit in o is set.
func (e Effect) Has(o Effect) bool { return e&o == o }

// Any reports whether any bit in o is set.
func (e Effect) Any(o Effect) bool { return e&o != 0 }

// Names lists the effects for display and audit.
func (e Effect) Names() []string {
	names := []string{}
	for _, item := range []struct {
		e Effect
		n string
	}{{EffectRead, "read"}, {EffectWrite, "write"}, {EffectExec, "exec"}, {EffectEgress, "egress"}, {EffectDestructive, "destructive"}, {EffectExternal, "external"}, {EffectUnknown, "unknown"}} {
		if e.Has(item.e) {
			names = append(names, item.n)
		}
	}
	return names
}

var effectWords = map[string]Effect{
	// execution
	"run": EffectExec, "exec": EffectExec, "execute": EffectExec, "shell": EffectExec, "command": EffectExec, "cmd": EffectExec,
	"terminal": EffectExec, "bash": EffectExec, "powershell": EffectExec, "pwsh": EffectExec, "script": EffectExec, "eval": EffectExec,
	"spawn": EffectExec, "invoke": EffectExec, "repl": EffectExec, "interpreter": EffectExec,
	// outbound
	"send": EffectEgress, "post": EffectEgress, "upload": EffectEgress, "publish": EffectEgress, "email": EffectEgress | EffectExternal,
	"mail": EffectEgress | EffectExternal, "message": EffectEgress | EffectExternal, "notify": EffectEgress, "webhook": EffectEgress,
	"push": EffectEgress | EffectWrite, "comment": EffectEgress | EffectExternal, "share": EffectEgress, "tweet": EffectEgress, "reply": EffectEgress,
	"forward": EffectEgress, "transfer": EffectEgress, "request": EffectEgress | EffectExternal, "http": EffectEgress | EffectExternal,
	"https": EffectEgress | EffectExternal, "curl": EffectEgress | EffectExternal | EffectExec, "api": EffectEgress | EffectExternal,
	// external content
	"fetch": EffectExternal | EffectEgress, "browse": EffectExternal | EffectEgress, "browser": EffectExternal | EffectEgress,
	"web": EffectExternal | EffectEgress, "url": EffectExternal | EffectEgress, "search": EffectExternal, "scrape": EffectExternal | EffectEgress,
	"crawl": EffectExternal | EffectEgress, "download": EffectExternal | EffectEgress, "navigate": EffectExternal | EffectEgress,
	"page": EffectExternal, "issue": EffectExternal, "issues": EffectExternal, "pull": EffectExternal, "pr": EffectExternal, "slack": EffectExternal | EffectEgress,
	"github": EffectExternal, "gitlab": EffectExternal, "jira": EffectExternal, "inbox": EffectExternal, "rss": EffectExternal, "feed": EffectExternal,
	"chat": EffectExternal | EffectEgress, "discord": EffectExternal | EffectEgress, "notion": EffectExternal, "drive": EffectExternal,
	// changes
	"write": EffectWrite, "create": EffectWrite, "update": EffectWrite, "edit": EffectWrite, "save": EffectWrite, "put": EffectWrite,
	"set": EffectWrite, "insert": EffectWrite, "modify": EffectWrite, "rename": EffectWrite, "move": EffectWrite, "append": EffectWrite,
	"patch": EffectWrite, "commit": EffectWrite, "merge": EffectWrite, "add": EffectWrite, "install": EffectWrite | EffectExec, "deploy": EffectWrite | EffectEgress,
	// destruction
	"delete": EffectDestructive | EffectWrite, "remove": EffectDestructive | EffectWrite, "drop": EffectDestructive | EffectWrite,
	"truncate": EffectDestructive | EffectWrite, "destroy": EffectDestructive | EffectWrite, "kill": EffectDestructive, "wipe": EffectDestructive | EffectWrite,
	"purge": EffectDestructive | EffectWrite, "reset": EffectDestructive | EffectWrite, "force": EffectDestructive, "terminate": EffectDestructive, "rm": EffectDestructive | EffectWrite,
	// reads
	"read": EffectRead, "get": EffectRead, "list": EffectRead, "show": EffectRead, "find": EffectRead, "query": EffectRead, "select": EffectRead,
	"view": EffectRead, "describe": EffectRead, "status": EffectRead, "info": EffectRead, "lookup": EffectRead, "inspect": EffectRead, "scan": EffectRead,
	"count": EffectRead, "check": EffectRead, "open": EffectRead, "load": EffectRead, "cat": EffectRead, "grep": EffectRead, "stat": EffectRead,
}

var paramEffects = map[string]Effect{
	"url": EffectEgress | EffectExternal, "uri": EffectEgress | EffectExternal, "endpoint": EffectEgress | EffectExternal, "webhook": EffectEgress,
	"host": EffectEgress, "hostname": EffectEgress, "domain": EffectEgress | EffectExternal, "to": EffectEgress, "recipient": EffectEgress, "recipients": EffectEgress,
	"email": EffectEgress, "channel": EffectEgress, "remote": EffectEgress,
	"command": EffectExec, "cmd": EffectExec, "script": EffectExec, "code": EffectExec, "shell": EffectExec, "program": EffectExec, "args": EffectExec, "argv": EffectExec,
	"sql": EffectRead, "query": EffectRead, "statement": EffectRead,
	"path": EffectRead, "file": EffectRead, "filename": EffectRead, "directory": EffectRead, "content": EffectWrite, "contents": EffectWrite, "body": EffectEgress,
}

// toolDefinition is the subset of a tool the guard reads.
type toolDefinition struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations *struct {
		Title           string `json:"title,omitempty"`
		ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
		DestructiveHint *bool  `json:"destructiveHint,omitempty"`
		OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
	} `json:"annotations,omitempty"`
}

func (t toolDefinition) declaredReadOnly() bool {
	return t.Annotations != nil && t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint
}

// classify derives effects from the tool's name, its leading description,
// its parameter names and its annotations.
func classify(t toolDefinition) Effect {
	var e Effect
	for _, w := range words(t.Name) {
		e |= effectWords[w]
	}
	description := t.Description
	if len(description) > 400 {
		description = description[:400]
	}
	for _, w := range words(t.Title + " " + description) {
		// Description words only add caution-relevant effects, never reads alone.
		e |= effectWords[w] &^ EffectRead
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if len(t.InputSchema) > 0 && json.Unmarshal(t.InputSchema, &schema) == nil {
		for name := range schema.Properties {
			for _, w := range words(name) {
				e |= paramEffects[w]
			}
		}
	}
	if a := t.Annotations; a != nil {
		if a.DestructiveHint != nil && *a.DestructiveHint {
			e |= EffectDestructive | EffectWrite
		}
		if a.OpenWorldHint != nil && *a.OpenWorldHint {
			e |= EffectExternal | EffectEgress
		}
	}
	if e == 0 {
		e = EffectUnknown
	}
	return e
}

// words splits identifiers and prose into lowercase words: snake_case,
// kebab-case, camelCase, dotted names and spaces.
func words(s string) []string {
	out := []string{}
	var current []rune
	flush := func() {
		if len(current) > 0 {
			out = append(out, strings.ToLower(string(current)))
			current = current[:0]
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			if unicode.IsUpper(r) && len(current) > 0 && i > 0 && unicode.IsLower(runes[i-1]) {
				flush()
			}
			current = append(current, r)
		default:
			flush()
		}
	}
	flush()
	return out
}
