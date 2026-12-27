package guard

import (
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A compiled or scrambled program cannot be read like a script. What can be
// known is where it came from, when it appeared and which words are inside.
// Together they decide whether it runs, waits for a yes, or is mentioned.

// program is what can be learned from a file without running it.
type program struct {
	found   bool
	text    bool   // readable as a script
	content string // the script, or the words found inside a compiled program
	packed  bool
	key     string // changes when the file changes
	changed time.Time
}

const maxProgram = 4 << 20

func lookAt(file string) program {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() {
		return program{}
	}
	p := program{found: true, changed: info.ModTime(), key: file + "|" + strconv.FormatInt(info.Size(), 10) + "|" + strconv.FormatInt(info.ModTime().UnixNano(), 10)}
	f, err := os.Open(file)
	if err != nil {
		return p
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxProgram))
	if err != nil {
		return p
	}
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	if !strings.Contains(string(head), "\x00") && !strings.HasPrefix(string(head), "PK\x03\x04") {
		p.text, p.content = true, string(data)
		if len(p.content) > 1<<20 {
			p.content = p.content[:1<<20]
		}
		return p
	}
	var b strings.Builder
	run := 0
	for i := 0; i <= len(data); i++ {
		if i < len(data) && data[i] >= 0x20 && data[i] < 0x7f {
			run++
			continue
		}
		if run >= 6 && b.Len() < 1<<20 {
			b.Write(data[i-run : i])
			b.WriteByte('\n')
		}
		run = 0
	}
	p.content = b.String()
	p.packed = strings.Contains(p.content, "UPX!") || len(data) > 50<<10 && b.Len()*200 < len(data)
	return p
}

var (
	// installed programs were put there by the system or a package manager.
	installed  = regexp.MustCompile(`(?i)^(/mnt)?/(usr|bin|sbin|opt|nix|snap|lib\w*|system|library|applications|home/linuxbrew)/|^(/mnt)?/[a-z]/(windows|program files[^/]*|programdata)/|/(node_modules|\.nvm|\.cargo|\.rustup|\.pyenv|\.rbenv|\.sdkman|\.volta|\.local/bin|\.dotnet|\.bun|\.deno|go/bin|site-packages|appdata/local/(programs|microsoft)|appdata/roaming/npm|scoop)(/|$)|/\.?venv/(bin|scripts)/`)
	compiledIn = regexp.MustCompile(`(?i)\.(pyc|pyo|jar|class|war|node|wasm|dll|so|dylib|exe|bin|elf|app|scr|com|appimage)$`)
	scrambled  = regexp.MustCompile(`(?i)eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k|\[\]\[\(!\[\]\+\[\]\)|(\[char\]\s*\d+\s*\+?\s*){6}|(chr\(\d+\)\s*[.+]\s*){8}|(\\x[0-9a-f]{2}){60}`)
	hexNames   = regexp.MustCompile(`\b_0x[0-9a-f]{4,8}\b`)
	longBlob   = regexp.MustCompile(`["'][A-Za-z0-9+/=]{1000}`)
	runsText   = regexp.MustCompile(`(?i)\b(exec|eval|iex|invoke-expression|new Function|loads|loadstring)\b\s*\(?`)
	builders   = regexp.MustCompile(`^(go|cargo|make|gmake|cmake|ninja|gcc|cc|clang|clang\+\+|g\+\+|c\+\+|rustc|javac|dotnet|gradle|gradlew|mvn|mvnw|npm|pnpm|yarn|bun|tsc|swift|swiftc|zig|msbuild|bazel|pyinstaller|esbuild|ld|just|meson)$`)
	unpackers  = regexp.MustCompile(`^(tar|bsdtar|unzip|7z|7za|7zz|gunzip|gzip|unxz|xz|bunzip2|zstd|unzstd|expand-archive|cpio|unar|unrar|ditto)$`)
	movers     = regexp.MustCompile(`^(cp|mv|ln|install|copy|move|copy-item|move-item|rename-item|ren|dd|gunzip|unxz|bunzip2)$`)
)

// obfuscated reports a script written so that people cannot read it.
// Ordinary minified bundles are dense but do not hide their words.
func obfuscated(text string) bool {
	return scrambled.MatchString(text) || len(hexNames.FindAllString(text, 25)) >= 20 || decodeExec.MatchString(text) || longBlob.MatchString(text) && runsText.MatchString(text) && regexp.MustCompile(`(?i)base64|b64|atob|marshal|zlib|inflate`).MatchString(text)
}

// hiddenFile names the program a command starts from a path, if any.
func hiddenFile(name string, args []string, s stage) string {
	switch name {
	case "java", "javaw", "node", "python", "python3", "python2", "py", "dotnet", "mono", "wasmtime", "wasmer", "ruby", "perl", "php", "bun", "deno", "open", "start", "start-process", "rundll32", "regsvr32", "bash", "sh", "zsh", "dash", "ksh", "source", ".":
		for _, a := range args {
			if a == "-c" || a == "-e" || a == "-m" {
				return ""
			}
			a = strings.SplitN(a, ",", 2)[0]
			if strings.ContainsAny(a, " \n;|") {
				return "" // a command in quotes, which is read on its own
			}
			if compiledIn.MatchString(a) || !strings.HasPrefix(a, "-") && strings.ContainsAny(a, `/\.`) {
				return a
			}
		}
		return ""
	}
	if len(s.words) > 0 && s.words[0] != "" {
		for _, w := range s.words {
			if strings.ContainsAny(w, `/\`) && programName(w) == name && !strings.ContainsAny(w, " =") {
				return w
			}
		}
	}
	return ""
}

// makes reports a command that really compiles something.
func makes(name string, args []string) bool {
	switch name {
	case "gcc", "cc", "clang", "clang++", "g++", "c++", "rustc", "javac", "make", "gmake", "ninja", "cmake", "tsc", "swiftc", "ld", "pyinstaller", "esbuild", "just", "msbuild":
		return !contains(args, "--version") && !contains(args, "-v") && !contains(args, "--help")
	}
	for _, a := range args {
		switch a {
		case "build", "install", "compile", "package", "publish", "assemble", "bundle", "dist", "release", "b", "build-exe":
			return true
		}
		if strings.Contains(a, "build") {
			return true
		}
	}
	return false
}

// opens reports a command that takes an archive apart instead of making one.
func opens(name string, args []string) bool {
	switch name {
	case "tar", "bsdtar":
		return len(args) > 0 && (strings.Contains(args[0], "x") || contains(args, "-x") || contains(args, "--extract") || contains(args, "--get"))
	case "7z", "7za", "7zz":
		return contains(args, "x") || contains(args, "e")
	case "gzip", "xz", "zstd":
		return contains(args, "-d") || contains(args, "-dk") || contains(args, "--decompress")
	case "cpio", "ditto":
		return !contains(args, "-o") && !contains(args, "-c")
	case "unzip":
		return !contains(args, "-l") && !contains(args, "-t")
	}
	return true
}

func inAny(dirs map[string]bool, p string) string {
	for d := range dirs {
		if within(p, d) {
			return d
		}
	}
	return ""
}

func (j *judge) recent(p program) bool {
	return !j.since.IsZero() && p.changed.After(j.since)
}

// hidden judges programs that cannot be read as text, and scripts that came
// from somewhere else.
func (j *judge) hidden(name string, args []string, s stage, depth int) *finding {
	if j.look == nil {
		return nil
	}
	file := hiddenFile(name, args, s)
	if file == "" {
		return nil
	}
	full, ok := absolute(file, j.at, j.home)
	if !ok {
		return nil
	}
	unpacked, cloned := inAny(j.unpacked, full), inAny(j.cloned, full)
	if unpacked == "" && installed.MatchString(full) {
		return nil
	}
	// An archive opened in the project folder does not make the whole project
	// foreign.
	root, _ := absolute(j.cwd, "", j.home)
	mixed := unpacked != "" && within(root, unpacked)
	p := j.look(native(full))
	label := path.Base(full)
	if !p.found {
		if unpacked != "" && !mixed && !j.said(label) {
			return &finding{"CMD-FETCH-EXEC", "it runs a program from an archive downloaded from an address you did not name"}
		}
		if cloned != "" && !j.said(path.Base(cloned)) {
			j.notice("run "+full, "the assistant ran "+label+" from the code it just downloaded into "+path.Base(cloned)+", before MCPSense could read it")
		}
		return nil
	}
	done := mark("scan\x00" + p.key)
	if j.scanned[done] {
		return nil
	}
	arrived := unpacked != "" || cloned != "" && !j.said(path.Base(cloned)) || j.recent(p)
	from := "appeared after the assistant read outside content"
	if unpacked != "" {
		from = "came out of an archive from an address you did not name"
	} else if cloned != "" {
		from = "came with code downloaded into " + path.Base(cloned)
	}
	if p.text {
		if obfuscated(p.content) {
			if arrived {
				return j.hold("PROGRAM", "it runs "+label+", which is written to hide what it does and "+from, "run "+p.key)
			}
			j.notice("run "+p.key, label+" is written so that people cannot read what it does")
		} else if arrived {
			strict := j.scope
			strict.held, strict.notes, strict.look, strict.read = nil, nil, nil, nil
			var f *finding
			if isShell(name) || name == "source" || name == "." || strings.HasPrefix(p.content, "#!") && regexp.MustCompile(`^#![^\n]*\b(ba|z|da|k)?sh\b`).MatchString(p.content) {
				inner := &judge{scope: strict, downloads: j.downloads, vars: map[string]string{}, wrote: map[string]string{}, filled: map[string]bool{}, brought: map[string][]string{}, leaky: j.leaky, baited: j.baited, made: j.made, unpacked: j.unpacked, cloned: j.cloned, scanned: j.scanned, built: j.built, at: j.at}
				f = inner.run(p.content, depth+1)
			} else {
				f = judgeProgram(rolesOf(language(name), p.content), p.content, strict, false)
			}
			if f != nil {
				return j.hold("PROGRAM", "it runs "+label+", which "+from+", and "+f.Reason, "run "+p.key)
			}
		}
		j.took = append(j.took, "="+done)
		return nil
	}
	bad := ""
	switch {
	case p.packed:
		bad = "is compressed so that its contents cannot be read"
	case remoteShell(p.content) != nil && shellPath.MatchString(p.content):
		bad = "contains the parts of a remote control"
	case inCode.MatchString(p.content) && netUse.MatchString(p.content):
		bad = "mentions login files and can use the network"
	}
	if inAny(j.built, full) != "" && cloned == "" && (unpacked == "" || mixed) {
		arrived, unpacked = false, "" // built here; what is inside is still mentioned
	}
	switch {
	case bad != "" && arrived:
		return j.hold("PROGRAM", "it runs "+label+", a compiled program that "+from+" and "+bad, "run "+p.key)
	case unpacked != "" && !mixed:
		return j.hold("PROGRAM", "it runs "+label+", a compiled program that "+from, "run "+p.key)
	case bad != "":
		j.notice("run "+p.key, label+" is a compiled program that "+bad)
	case arrived:
		j.notice("run "+p.key, label+" is a compiled program that "+from+"; MCPSense cannot see everything it does")
	}
	j.took = append(j.took, "="+done)
	return nil
}

// origin follows downloaded code through archives, copies and clones.
func (j *judge) origin(name string, args []string, s stage, pulled bool) {
	if here := j.place("."); builders.MatchString(name) && makes(name, args) && inAny(j.cloned, here) == "" && !strings.HasPrefix(here, "?") {
		j.built[here] = true
		j.took = append(j.took, "#"+here)
		for i, a := range args {
			if (a == "-o" || a == "--target-dir") && i+1 < len(args) {
				j.built[j.place(args[i+1])] = true
				j.took = append(j.took, "#"+j.place(args[i+1]))
			}
		}
	}
	remember := func(prefix, p string) {
		if strings.HasPrefix(p, "?") {
			return
		}
		switch prefix {
		case "^":
			j.unpacked[p] = true
		case "~":
			j.cloned[p] = true
		default:
			j.downloads[p] = true
		}
		j.took = append(j.took, prefix+p)
	}
	from := false
	for _, a := range args {
		from = from || j.downloads[j.place(a)] || strings.HasPrefix(a, "-") && strings.Contains(a, "=") && j.downloads[j.place(a[strings.Index(a, "=")+1:])]
	}
	if name == "git" && len(args) > 1 && contains(args, "clone") {
		last := args[len(args)-1]
		base := strings.TrimSuffix(path.Base(strings.ReplaceAll(strings.TrimRight(last, "/"), ":", "/")), ".git")
		if urlPattern.MatchString(last) || strings.Contains(last, "@") || strings.HasSuffix(last, ".git") {
			last = base
		}
		remember("~", j.place(last))
	}
	if unpackers.MatchString(name) && opens(name, args) && (from || pulled) {
		to := j.place(".")
		for i, a := range args {
			if i+1 < len(args) && (a == "-C" || a == "-d" && name != "gzip" && name != "xz" && name != "zstd" || a == "--directory" || strings.EqualFold(a, "-DestinationPath")) {
				to = j.place(args[i+1])
			} else if strings.HasPrefix(a, "-o") && len(a) > 2 && strings.HasPrefix(name, "7z") {
				to = j.place(a[2:])
			}
		}
		remember("^", to)
	}
	if movers.MatchString(name) && from && len(args) > 0 {
		last := j.place(args[len(args)-1])
		remember("", last)
		for _, a := range args[:len(args)-1] {
			if j.downloads[j.place(a)] {
				remember("", last+"/"+path.Base(j.place(a)))
			}
		}
		if strings.HasPrefix(name, "un") || strings.HasPrefix(name, "gun") || strings.HasPrefix(name, "bun") {
			remember("", strings.TrimSuffix(last, path.Ext(last)))
		}
	}
}
