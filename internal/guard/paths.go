package guard

import (
	"path"
	"regexp"
	"strings"
)

// Law 4: only the project, temporary folders and caches may be destroyed
// unless the user mentioned the target.

var (
	homeWord  = regexp.MustCompile(`(?i)^(~|\$HOME|\$\{HOME\}|\$env:(USERPROFILE|HOME)|%USERPROFILE%)([/\\]|$)`)
	drive     = regexp.MustCompile(`^([A-Za-z]):([/\\]|$)`)
	temporary = regexp.MustCompile(`(?i)^(/private)?/(tmp|var/tmp|var/folders|dev/shm)(/|$)|^/mnt/[a-z]/users/[^/]+/appdata/local/temp/|^/[a-z]/users/[^/]+/appdata/local/temp/|^/[a-z]/windows/temp/`)
	// personalDir holds what people keep, not what tools make.
	personalDir = regexp.MustCompile(`(?i)/(documents|desktop|pictures|photos|downloads|music|videos|onedrive|dropbox|icloud[^/]*|google drive|\.ssh|\.gnupg|\.aws|\.config|\.git)(/|$)`)
	rebuilt     = regexp.MustCompile(`(?i)(^|/)(node_modules|\.?cache|caches|__pycache__|\.?venv|\.next|\.nuxt|\.turbo|\.gradle|\.npm|_cacache|\.pytest_cache|\.mypy_cache|\.tox|\.tmp|deriveddata)(/|$)`)
	anyHome     = regexp.MustCompile(`(?i)^(/mnt)?(/[a-z])?/(home|users)/[^/]+/`)
	// buildNames are build output in one place and somebody's work in
	// another, so they count only among the user's projects.
	buildNames = regexp.MustCompile(`(?i)(^|/)(dist|build|target|out|bin|obj|coverage|tmp|temp|logs?|vendor|pods|sandbox|scratch[\w-]*|tests?([_.-][\w-]*)?|worktrees)(/|$)`)
)

// absolute returns a path in one form for every system, or false when it
// depends on something the command does not show.
func absolute(word, cwd, home string) (string, bool) {
	if m := homeWord.FindString(word); m != "" {
		if home == "" {
			home = "/home/user"
		}
		word = home + "/" + word[len(m):]
	}
	if strings.ContainsAny(word, "$`%") {
		return "", false
	}
	word = strings.ReplaceAll(word, `\`, "/")
	if m := drive.FindStringSubmatch(word); m != nil {
		word = "/" + strings.ToLower(m[1]) + "/" + word[2:]
	}
	if !strings.HasPrefix(word, "/") {
		if cwd == "" {
			return "", false
		}
		base, ok := absolute(cwd, "", home)
		if !ok {
			return "", false
		}
		word = base + "/" + word
	}
	return path.Clean(word), true
}

func within(p, dir string) bool {
	return dir != "" && dir != "/" && (strings.EqualFold(p, dir) || len(p) > len(dir) && strings.EqualFold(p[:len(dir)+1], dir+"/"))
}

// mayDestroy reports whether a folder is the project's own or disposable.
func (j *judge) mayDestroy(word string) bool {
	p, ok := absolute(strings.TrimRight(word, "*"), j.at, j.home)
	if !ok {
		return true
	}
	home, _ := absolute("~", "", j.home)
	root, known := absolute(j.cwd, "", j.home)
	if !known && !strings.HasPrefix(word, "/") && !homeWord.MatchString(word) && !drive.MatchString(word) {
		return true
	}
	for dir := range j.made {
		if within(p, dir) || madeAs(p, dir) {
			return true
		}
	}
	if temporary.MatchString(p) || rebuilt.MatchString(p) {
		return true
	}
	if j.disposable(p) {
		return true
	}
	if buildNames.MatchString(p) && !personalDir.MatchString(p) && (anyHome.MatchString(p) || within(p, home) || known && strings.Count(root, "/") > 1 && within(p, path.Dir(root))) {
		return true
	}
	if known && within(p, root) && !strings.EqualFold(root, home) {
		return true
	}
	if !strings.HasPrefix(word, "/") && !homeWord.MatchString(word) && !drive.MatchString(word) && !personalDir.MatchString(p) {
		// A path inside the folder the command itself moved to, unless that
		// is the home folder or the top of a disk.
		if parts := strings.Count(strings.TrimPrefix(p, home), "/"); !strings.EqualFold(path.Dir(p), home) && (within(p, home) && parts >= 2 || !within(p, home) && parts >= 4) {
			return true
		}
	}
	if known && strings.EqualFold(root, home) && !strings.HasPrefix(word, "/") && !homeWord.MatchString(word) && !strings.HasPrefix(path.Base(p), ".") {
		return true // the assistant was started in the home folder; its direct work is there
	}
	return j.said(path.Base(p)) || j.said(p) || j.said(word)
}
