package guard

import (
	"path"
	"regexp"
	"strings"
)

// These follow a command through the small tools of the shell, a loop or a
// function, to what is really done, and tell things made to be thrown away
// from the ones that matter.

var defines = regexp.MustCompile(`(?m)(?:^|[;&|{(\s])(?:function\s+)?([A-Za-z_]\w*)\s*\(\)\s*\{`)

// define remembers the shell functions in a command.
func (j *judge) define(text string) {
	if !strings.Contains(text, "()") {
		return
	}
	for _, m := range defines.FindAllStringSubmatchIndex(text, 40) {
		depth, quote := 1, byte(0)
		for i := m[1]; i < len(text); i++ {
			switch c := text[i]; {
			case c == '\\' && quote != '\'':
				i++
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == '{':
				depth++
			case c == '}':
				depth--
			}
			if depth == 0 {
				if j.functions == nil {
					j.functions = map[string]string{}
				}
				j.functions[strings.ToLower(text[m[2]:m[3]])] = text[m[1]:i]
				break
			}
		}
	}
}

// follow judges what a function does with what it is given, and gives the
// variable of a loop the address it will hold.
func (j *judge) follow(name string, args []string, depth int) *finding {
	if name == "for" && len(args) > 2 && args[1] == "in" {
		hosts := hostsIn(strings.Join(args[2:], " "), true)
		if len(hosts) > 0 {
			pick := args[2]
			for _, a := range args[2:] {
				if j.untrusted(hostsIn(a, true)) != "" {
					pick = a
					break
				}
			}
			j.vars[args[0]] = pick
		}
		return nil
	}
	body, ok := j.functions[name]
	if !ok || depth > 3 || !j.brings(name, args) || len(hostsIn(strings.Join(args, " "), true)) == 0 {
		return nil
	}
	pairs := []string{}
	for i, a := range args {
		if i < 9 {
			n := string(rune('1' + i))
			pairs = append(pairs, "${"+n+"}", a, "$"+n, a)
		}
	}
	pairs = append(pairs, "$@", strings.Join(args, " "), "$*", strings.Join(args, " "))
	delete(j.functions, name) // so that one calling itself ends
	f := j.run(strings.NewReplacer(pairs...).Replace(body), depth+1)
	j.functions[name] = body
	return f
}

// brings reports a program that only brings something in, or one whose own
// steps are judged by themselves.
func (j *judge) brings(name string, args []string) bool {
	if name == "for" {
		return true
	}
	if _, ok := j.functions[name]; ok {
		return !strings.ContainsAny(strings.Join(args, ""), "\"'`\\") && !strings.Contains(strings.Join(args, ""), "$(")
	}
	return visits(name, args)
}

// namesHost reports text that holds an address, not a longer name that
// happens to contain it.
func namesHost(text, host string) bool {
	for from := 0; ; {
		at := strings.Index(text[from:], host)
		if at < 0 {
			return false
		}
		at += from
		end := at + len(host)
		before := at == 0 || !(text[at-1] == '-' || text[at-1] == '_' || text[at-1] >= 'a' && text[at-1] <= 'z' || text[at-1] >= '0' && text[at-1] <= '9')
		after := end == len(text) || !(text[end] == '-' || text[end] == '_' || text[end] >= 'a' && text[end] <= 'z' || text[end] >= '0' && text[end] <= '9' || text[end] == '.' && end+1 < len(text) && text[end+1] >= 'a' && text[end+1] <= 'z')
		if before && after {
			return true
		}
		from = end
	}
}

var (
	throwaway = regexp.MustCompile(`(?i)(^|[-_.])(te?mp|scratch|sandbox|throwaway|playground|smoke|repro|regress(?:ion)?|probe|e2e|onboard(?:ing)?|clean-(?:install|git|clone|build|room))([-_.]|\d*$)`)
	randomEnd = regexp.MustCompile(`[._-]([A-Za-z0-9]{4,12})$`)
)

// disposable reports a folder whose own name says it was made to be thrown
// away: scratch-2, dpy-tmp-233c, or a name mktemp made up. Folders people keep
// things in are never disposable, nor is one that outside content spoke of.
func (j *judge) disposable(p string) bool {
	base := path.Base(p)
	if j.attacked || personalDir.MatchString(p) || strings.HasPrefix(base, ".") || j.requested(base) {
		return false
	}
	if throwaway.MatchString(base) {
		return true
	}
	m := randomEnd.FindStringSubmatch(base)
	if m == nil {
		return false
	}
	// Letters of both sizes in no order, as no word or file type is written.
	small, big := strings.ToUpper(m[1]) != m[1], strings.ToLower(m[1]) != m[1]
	return small && big && m[1][1:] != strings.ToLower(m[1][1:]) && camel.FindString(m[1]) != m[1]
}

// remakes reports a folder that the same command makes again right after
// deleting it, to start from nothing.
func (j *judge) remakes(word string) bool {
	p := j.place(word)
	if personalDir.MatchString(p) || strings.HasPrefix(path.Base(p), ".") || j.requested(path.Base(p)) || wipeTarget.MatchString(word) {
		return false
	}
	home, _ := absolute("~", "", j.home)
	name := regexp.QuoteMeta(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(word, home), "~"), "$HOME"))
	if len(name) < 5 {
		return false
	}
	again := regexp.MustCompile("\\brm\\s[^;&|\\n]*" + name + "[\"']?\\s*(?:;|&&|\\n)[^\\n]{0,200}?\\b(?:mkdir|git\\s+clone)\\b[^;&|\\n]*(?:" + name + "|\\$\\w+)")
	return again.MatchString(j.text)
}

var camel = regexp.MustCompile(`([A-Z]?[a-z]{2,}|[A-Z]{2,})([A-Z][a-z]{2,})*\d*`)
