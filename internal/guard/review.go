package guard

import (
	"encoding/json"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/fayzkk889/MCPSense/internal/jsonpolicy"
)

// Risk is something harmful that a project's own commands would do.
type Risk struct {
	Command string // what starts it, or "" when nothing visible does
	File    string // where it is, as a path inside the project
	Rule    string
	Reason  string
	Certain bool // no honest project has a reason for it
}

// reviewFiles is how many program files one review reads.
const reviewFiles = 4000

// Reviewer reads each file of a folder once, however many commands lead there.
type Reviewer struct {
	root  string
	seen  map[string]bool
	real  map[string]bool
	files int
}

// NewReviewer prepares a review of the projects in root.
func NewReviewer(root string) *Reviewer {
	return &Reviewer{root: root, seen: map[string]bool{}, real: map[string]bool{}}
}

// Full reports that the folder held more programs than a review reads.
func (v *Reviewer) Full() bool { return v.files >= reviewFiles }

// Review judges the commands of the project in dir as if a stranger had
// written it. Nothing is run, and no file outside the root is opened.
func (v *Reviewer) Review(dir string) []Risk {
	at, ok := absolute(dir, "", "")
	if !ok {
		return nil
	}
	top, ok := absolute(v.root, "", "")
	if !ok {
		return nil
	}
	look := func(command string, do func(*judge) *finding) *Risk {
		if v.Full() {
			return nil
		}
		sc := scope{
			trusted: func(h string) bool { return localHost(h) || hostAllowed(knownHosts, h) },
			secrets: func(string) string { return "" },
			cwd:     at, home: "/home/user",
			look: func(p string) program {
				if full, ok := absolute(p, at, ""); !ok || !inside(full, top) {
					return program{}
				}
				return lookAt(p)
			},
			held:      &[]string{},
			notes:     &[]note{},
			confirmed: map[string]bool{},
			told:      map[string]bool{},
		}
		sc.read = func(p string) string {
			if full, ok := absolute(p, at, ""); !ok || !inside(full, top) {
				return ""
			}
			return readScript(p)
		}
		j := newJudge(sc)
		j.tour = &tour{seen: v.seen, real: v.real, top: top}
		f := do(j)
		v.files += j.tour.files
		if f == nil {
			return nil
		}
		where, reason := j.tour.where, f.Reason
		if where == "" {
			where = "package.json"
		}
		rule := strings.TrimPrefix(f.Rule, holdPrefix)
		return &Risk{command, where, rule, reason, rule == disguisedRule || reason == takesKeys}
	}
	var out []Risk
	known := map[string]bool{}
	add := func(r *Risk) {
		if r != nil && !known[r.File+r.Rule] {
			known[r.File+r.Rule] = true
			out = append(out, *r)
		}
	}
	// The project as a whole first, so that a shared cause is named once.
	add(look("npm install", func(j *judge) *finding { return j.project("npm", []string{"install"}) }))
	m, _ := newJudge(scope{read: readScript, cwd: at}).manifest(at)
	names := []string{}
	for name := range m.Scripts {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 60 {
		names = names[:60]
	}
	for _, name := range names {
		add(look("npm run "+name, func(j *judge) *finding { return j.project("npm", []string{"run", name}) }))
	}
	for _, c := range editorTasks(at, top) {
		if r := look("opening the folder in VS Code", func(j *judge) *finding {
			return j.about(j.commands(c, at), at, ".vscode/tasks.json")
		}); r != nil {
			add(r)
		}
	}
	return out
}

// editorTasks lists the commands that VS Code starts when it opens a folder.
func editorTasks(dir, top string) []string {
	file := dir + "/.vscode/tasks.json"
	if !inside(file, top) {
		return nil
	}
	type command struct {
		Command interface{}   `json:"command"`
		Args    []interface{} `json:"args"`
	}
	var all struct {
		Tasks []struct {
			command
			RunOptions struct {
				RunOn string `json:"runOn"`
			} `json:"runOptions"`
			Windows, Linux, Osx command
		} `json:"tasks"`
	}
	if json.Unmarshal(jsonpolicy.Plain([]byte(readScript(native(file)))), &all) != nil {
		return nil
	}
	out := []string{}
	for _, t := range all.Tasks {
		if t.RunOptions.RunOn != "folderOpen" || len(out) > 40 {
			continue
		}
		for _, c := range []command{t.command, t.Windows, t.Linux, t.Osx} {
			text, _ := c.Command.(string)
			for _, a := range c.Args {
				if word, ok := a.(string); ok {
					text += " " + word
				}
			}
			if strings.TrimSpace(text) != "" {
				out = append(out, strings.ReplaceAll(text, "${workspaceFolder}", dir))
			}
		}
	}
	return out
}

// inside keeps a review to the folder it was asked about, links included.
func inside(full, top string) bool {
	if !within(full, top) {
		return false
	}
	for p := full; within(p, top) && len(p) > len(top); p = path.Dir(p) {
		if info, err := os.Lstat(native(p)); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

// Disguised reports a file with the name of an image, font, sound or document
// that is a program instead. It returns what the file pretends to be.
func Disguised(file string) string {
	if !media.MatchString(file) {
		return ""
	}
	head := readStart(file, 512)
	if DataFile(head) && !strings.Contains(head, "<!--") && strings.TrimSpace(head) != "" {
		return ""
	}
	if isProgram(readStart(file, 256<<10), false) {
		return kindOf(file)
	}
	return ""
}
