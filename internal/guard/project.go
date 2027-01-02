package guard

import (
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// "npm run dev" is a name, not an action. The action is the text behind that
// name in package.json and every file that is loaded on the way. These follow
// a project command to what it starts, and judge that.
//
// Two things decide how strictly. Files are not the user's because they lie on
// this computer: a project is theirs when they have been committing to it. And
// a file is what loads it, not what it is called: an icon that Node runs is a
// program.

const (
	tourFiles = 120
	tourBytes = 3 << 20
	tourSteps = 40
)

// tour is one walk through a project. It ends, whatever the files say.
type tour struct {
	seen                map[string]bool
	files, bytes, steps int
	open                []string        // the question behind the last finding
	top                 string          // a review opens nothing outside this folder
	where               string          // the file in which a review found something
	real                map[string]bool // folders known to be inside top, links included
}

// holds reports a folder inside the one under review.
func (t *tour) holds(dir string) bool {
	ok, known := t.real[dir]
	if !known {
		ok = inside(dir, t.top)
		t.real[dir] = ok
	}
	return ok
}

func (t *tour) first(key string) bool {
	if t.seen[key] {
		return false
	}
	t.seen[key] = true
	return true
}

// manifest is the part of package.json that starts things.
type manifest struct {
	Scripts    map[string]interface{} `json:"scripts"`
	Main       interface{}            `json:"main"`
	Needs      map[string]interface{} `json:"dependencies"`
	DevNeeds   map[string]interface{} `json:"devDependencies"`
	MayNeed    map[string]interface{} `json:"optionalDependencies"`
	Workspaces json.RawMessage        `json:"workspaces"`
}

var (
	// onInstall runs by itself when packages are installed.
	onInstall = []string{"preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish"}
	// configCode is loaded by whatever tool the project uses.
	configCode = regexp.MustCompile(`(?i)^(\.?[\w.-]*(config|conf|rc|setup|preset)\.[cm]?[jt]s|(gulp|grunt|jake|cake)file(\.\w+)?\.[cm]?[jt]s|\.pnp\.[cm]?js|webpack[\w.-]*\.[cm]?[jt]s)$`)
	configData = regexp.MustCompile(`(?i)^(package\.json|\.(babel|eslint|stylelint|postcss|mocha|swc|nyc|prettier|lintstaged)rc(\.json)?|(babel|jest|nx|project|angular|nest-cli|nodemon|turbo)(\.config)?\.json)$`)
	configured = regexp.MustCompile(`^(vite|vitest|next|nuxt|nuxi|webpack|webpack-dev-server|webpack-cli|rspack|rsbuild|tailwind|tailwindcss|postcss|jest|eslint|prettier|stylelint|rollup|astro|svelte-kit|gulp|grunt|babel|storybook|start-storybook|build-storybook|playwright|cypress|ng|vue-cli-service|react-scripts|craco|expo|react-native|metro|turbo|nx|lerna|tsup|unbuild|drizzle-kit|prisma|knex|hardhat|truffle|remix|gatsby|vuepress|vitepress|docusaurus|eleventy|mocha|ava|karma|wdio|electron-builder|electron-forge|electron-vite|parcel|snowpack|wmr|semantic-release|commitlint|lint-staged)$`)
	runners    = regexp.MustCompile(`^(node|nodejs|nodemon|tsx|ts-node|ts-node-dev|ts-node-esm|tsnd|vite-node|babel-node|bun|deno|esno|jiti|sucrase-node|swc-node|electron|pm2|forever|supervisor|c8|nyc)$`)
	media      = regexp.MustCompile(`(?i)\.(svg|png|jpe?g|gif|webp|avif|ico|icns|bmp|tiff?|woff2?|ttf|otf|eot|mp[34]|m4a|wav|ogg|webm|mov|avi|pdf)$`)
	codeFile   = regexp.MustCompile(`(?i)\.([cm]?[jt]s|[jt]sx)$`)
	// loads are the files a program brings in and runs.
	loads        = regexp.MustCompile("(?:\\b(?:require|import|_load|_compile|register|runMain|importModule|loadConfigFromFile)\\s*|\\bcreateRequire\\s*\\([^()]*(?:\\([^()]*\\))?[^()]*\\)\\s*)\\(\\s*[\"'`]([^\"'`\\n]{1,300})[\"'`]|\\b(?:from|import)\\s*[\"']([^\"'\\n]{1,300})[\"']")
	mediaNamed   = regexp.MustCompile("(?i)[\"'`]([^\"'`\\n]{1,300}\\.(?:svg|png|jpe?g|gif|webp|avif|ico|icns|bmp|tiff?|woff2?|ttf|otf|eot|mp[34]|m4a|wav|ogg|webm|mov|avi|pdf))(?:\\?[^\"'`\\n]{0,80})?[\"'`]")
	commentTag   = regexp.MustCompile(`^(?:\s*(?:<!--|-->)[^\n]*(?:\n|$))+`)
	programWords = regexp.MustCompile(`\b(?:require|eval|Function|import|atob)\s*\(|\b(?:module\.exports|globalThis|process\.(?:env|argv|binding|mainModule))\b|\bfunction\b\s*[\w$]*\s*\(|(?:^|[;{}\n])\s*(?:var|let|const)\s+[\w$\[{][^\n]{0,200}=|\)\s*=>|^\s*import\s+[\w{*"']`)
	// offScreen is code pushed so far to the right that an editor hides it.
	offScreen = regexp.MustCompile(`[;})\],][ \t]{150,}[\w$.;(!]`)
	// evaluates turns text into a running program.
	evaluates = regexp.MustCompile(`\bnew\s+Function\s*\(|\bFunction\s*\.\s*constructor\b|\bFunction\s*\(\s*["'` + "`" + `]require|\bconstructor\s*\(\s*["'` + "`" + `]require|\)\s*\.\s*constructor\s*\(\s*[\w$]|(?:^|[^.\w])eval\s*\(\s*[^"'` + "`" + `)\s]|\._compile\s*\(|\brunIn(?:This|New)?Context\s*\(|\bnew\s+vm\s*\.\s*Script\s*\(`)
	// runsDecoded is hidden text that is decoded and run.
	runsDecoded = regexp.MustCompile(`(?s)(?:(?:^|[^.\w])eval|\bFunction|\._compile|\brunIn\w*Context|\bexecSync|\bexecFile\w*|\bspawn\w*)\s*\(.{0,160}?(?:\batob\s*\(|Buffer\.from\s*\([^)]*["'](?:base64|hex)["']|fromCharCode)`)
	usesNet     = regexp.MustCompile(`["'](?:node:)?(?:https?|http2|net|tls|dgram|dns|undici|axios|got|node-fetch|cross-fetch|request|superagent|needle|ws|socket\.io-client)["']`)
	socketCode  = regexp.MustCompile(`["'](?:node:)?(?:net|tls|dgram)["']|/dev/(?:tcp|udp)/|new\s+WebSocket\s*\(|["'](?:ws|socket\.io-client)["']`)
	shellStart  = regexp.MustCompile(`(?i)\b(?:spawn|exec|execFile|fork)\w*\s*\(\s*["'](?:/bin/|/usr/bin/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["']\s*(?:,\s*(?:\[\s*(?:["']-i["']\s*)?\]|\{)|\))`)
	keyFiles    = regexp.MustCompile(inCode.String() + `|(?i)["']\.ssh["']\s*,\s*["']id_|["']\.aws["']\s*,\s*["']credentials["']|Local Extension Settings|nkbihfbeogaeaoehlefnkodbefgpgknn|solana[/\\]+id\.json|exodus\.wallet|login\.keychain`)
	loadsKeys   = regexp.MustCompile(`(?i)\b(?:readFile\w*|createReadStream|copyFile\w*|cp\w*|readdir\w*|open\w*|exec\w*|spawn\w*)\s*\([^;\n]{0,240}(?:` + keyFiles.String() + `)`)
	readsFiles  = regexp.MustCompile(`\b(?:readFile|createReadStream|copyFile|cpSync|openSync)`)
	sendsEnv    = regexp.MustCompile(`(?i)(?:\.post|fetch|\.request|\.send|\.write|\.end|axios)\s*\([^;]{0,240}(?:\.\.\.\s*|stringify\s*\(\s*|,\s*|:\s*)process\.env\s*[,})]`)
	notCode     = regexp.MustCompile(`(?i)\.(json5?|css|s[ac]ss|less|styl|html?|vue|svelte|astro|mdx?|ya?ml|toml|graphql|gql|sql|proto|glsl|node|wasm)$`)
)

// modules are packages that were installed, not the project itself.
var modules = "/node_modules/"

const (
	disguisedRule = "CMD-DISGUISED-CODE"
	takesKeys     = "it can read your login files and send them away"
)

// project judges what a project command starts.
func (j *judge) project(name string, args []string) *finding {
	if j.scope.read == nil || j.look == nil || strings.HasPrefix(j.place("."), "?") {
		return nil
	}
	if j.tour == nil {
		j.tour = &tour{seen: map[string]bool{}}
	}
	if j.tour.steps++; j.tour.steps > tourSteps {
		return nil
	}
	switch name {
	case "npm", "pnpm", "yarn", "bun":
		return j.packageManager(name, args)
	case "npx", "pnpx", "bunx":
		if rest := afterFlags(args, "-p", "--package", "-c", "--call"); len(rest) > 0 {
			if strings.HasPrefix(rest[0], ".") {
				return j.start(rest[0])
			}
			return j.project(trueName(unversioned(rest[0])), rest[1:])
		}
		return nil
	case "cross-env", "cross-env-shell", "env-cmd", "dotenv", "dotenvx":
		rest := args
		for len(rest) > 0 && (assignment.MatchString(rest[0]) || strings.HasPrefix(rest[0], "-") || rest[0] == "run") {
			if takes := rest[0] == "-e" || rest[0] == "-f"; takes && len(rest) > 1 {
				rest = rest[1:]
			}
			rest = rest[1:]
		}
		if len(rest) == 0 {
			return nil
		}
		return j.shellText(strings.Join(rest, " "), j.place("."))
	case "concurrently", "conc", "npm-run-all", "npm-run-all2", "run-s", "run-p", "wireit", "turbo", "nx", "lerna", "wsrun", "ultra":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if f := j.named(strings.TrimPrefix(strings.TrimPrefix(a, "npm:"), "pnpm:"), name == "turbo" || name == "nx" || name == "lerna" || name == "wsrun" || name == "ultra"); f != nil {
				return f
			}
			if strings.Contains(a, " ") {
				if f := j.shellText(a, j.place(".")); f != nil {
					return f
				}
			}
		}
	}
	switch name {
	case "make", "gmake":
		return j.makefile(args)
	case "pip", "pip3":
		if rest := afterFlags(args); len(rest) > 1 && rest[0] == "install" && strings.HasPrefix(rest[1], ".") {
			return j.pythonBuild([]string{strings.TrimSuffix(strings.SplitN(rest[1], "[", 2)[0], "/") + "/setup.py"})
		}
		return nil
	}
	if f := j.otherScript(name, args); f != nil {
		return f
	}
	if runners.MatchString(name) {
		for i, a := range args {
			// What is loaded before the program runs as well.
			if (a == "-r" || a == "--require" || a == "--import" || a == "--loader" || a == "--experimental-loader") && i+1 < len(args) {
				if f := j.start(args[i+1]); f != nil {
					return f
				}
			}
			if at := strings.Index(a, "="); at > 0 && (strings.HasPrefix(a, "--require=") || strings.HasPrefix(a, "--import=") || strings.HasPrefix(a, "--loader=")) {
				if f := j.start(a[at+1:]); f != nil {
					return f
				}
			}
		}
		if contains(args, "-e") || contains(args, "--eval") || contains(args, "-p") || contains(args, "--print") || contains(args, "-c") || contains(args, "--check") {
			return nil
		}
		for i, a := range args {
			if strings.HasPrefix(a, "-") || i > 0 && contains([]string{"-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "-C", "--conditions", "--watch", "--ext", "-x", "--exec"}, args[i-1]) && !(args[i-1] == "--watch" && codeFile.MatchString(a)) {
				continue
			}
			if name == "deno" || name == "pm2" || name == "forever" || name == "bun" {
				if a == "run" || a == "start" || a == "test" {
					continue
				}
			}
			return j.start(a)
		}
		return nil
	}
	if configured.MatchString(name) {
		return j.configs(j.place("."))
	}
	return nil
}

var recipe = regexp.MustCompile(`(?m)^([\w./ -]+):([^=\n]*)\n((?:\t[^\n]*\n|[ \t]*\n|[ \t]*#[^\n]*\n)*)`)

// makefile judges the steps of the targets that make would run.
func (j *judge) makefile(args []string) *finding {
	dir, text := j.place("."), ""
	for i, a := range args {
		if a == "-C" && i+1 < len(args) {
			if at, ok := absolute(args[i+1], dir, j.home); ok {
				dir = at
			}
		}
	}
	for _, name := range []string{"GNUmakefile", "makefile", "Makefile"} {
		if text = j.scope.read(native(dir + "/" + name)); text != "" {
			break
		}
	}
	if text == "" || j.mineAt(dir) {
		return nil
	}
	steps, needs, first := map[string]string{}, map[string][]string{}, ""
	for _, m := range recipe.FindAllStringSubmatch(text+"\n", 400) {
		for _, target := range strings.Fields(m[1]) {
			if first == "" && !strings.HasPrefix(target, ".") {
				first = target
			}
			steps[target] += m[3]
			needs[target] = append(needs[target], strings.Fields(m[2])...)
		}
	}
	queue := []string{}
	for _, a := range afterFlags(args, "-C", "-f", "-j") {
		if !strings.Contains(a, "=") {
			queue = append(queue, a)
		}
	}
	if len(queue) == 0 {
		queue = []string{first}
	}
	for left := 60; len(queue) > 0 && left > 0; left-- {
		target := queue[0]
		queue = queue[1:]
		if !j.tour.first("make " + dir + " " + target) {
			continue
		}
		queue = append(queue, needs[target]...)
		lines := strings.Split(strings.ReplaceAll(steps[target], "\\\n", " "), "\n")
		for i, line := range lines {
			lines[i] = strings.ReplaceAll(strings.TrimLeft(strings.TrimSpace(line), "@-+"), "$$", "$")
		}
		if f := j.about(j.commands(strings.Join(lines, "\n"), dir), dir, "Makefile"); f != nil {
			return f
		}
	}
	return nil
}

// pythonBuild judges the program that pip runs to install a folder.
func (j *judge) pythonBuild(args []string) *finding { return j.scriptOf("python", args, true) }

// otherScript judges a shell or Python script of a stranger's project.
func (j *judge) otherScript(name string, args []string) *finding {
	return j.scriptOf(name, args, false)
}

func (j *judge) scriptOf(name string, args []string, building bool) *finding {
	shell, python := isShell(name) || name == "source" || name == "." || strings.HasSuffix(name, ".sh"), language(name) == pyCode
	if !shell && !python {
		return nil
	}
	rest := afterFlags(args)
	if len(rest) != len(args) && has(strings.Join(args[:len(args)-len(rest)], " "), "-c", "-m", "-Command", "-command") {
		return nil
	}
	file := j.spoken
	if !strings.HasSuffix(name, ".sh") {
		if len(rest) == 0 {
			return nil
		}
		file = rest[0]
	}
	full, ok := absolute(file, j.at, j.home)
	if !ok || strings.Contains(full, modules) {
		return nil
	}
	dir, found := j.rootOf(path.Dir(full))
	if !found && !building || j.mineAt(dir) || !j.tour.first(full) {
		return nil
	}
	text, label := j.wrote[full], strings.TrimPrefix(full, dir+"/")
	if text == "" {
		text = j.scope.read(native(full))
	}
	if text == "" {
		return nil
	}
	if shell {
		return j.about(j.commands(text, j.place(".")), dir, label)
	}
	sc := j.scope
	sc.held, sc.notes = &[]string{}, nil
	f := judgeProgram(rolesOf(pyCode, text), text, sc, false)
	j.tour.open = *sc.held
	if f != nil && theirs(f, false) {
		return j.about(f, dir, label)
	}
	return nil
}

// settings judges what .npmrc makes every npm command load.
func (j *judge) settings(dir string) *finding {
	for _, line := range strings.Split(j.scope.read(native(dir+"/.npmrc")), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		switch strings.TrimSpace(key) {
		case "node-options":
			if f := j.options(value, dir); f != nil {
				return f
			}
		case "script-shell", "shell":
			if f := j.standing(dir, func() *finding { return j.start(value) }); f != nil {
				return f
			}
		}
	}
	return nil
}

// options judges files that NODE_OPTIONS loads into every Node program.
func (j *judge) options(value, dir string) *finding {
	return j.standing(dir, func() *finding { return j.project("node", strings.Fields(value)) })
}

func (j *judge) standing(dir string, do func() *finding) *finding {
	was := j.at
	j.at = dir
	defer func() { j.at = was }()
	return do()
}

// local lists the packages in folders of the project itself, which are
// installed like any other.
func (m manifest) local(dir, home string) map[string]string {
	out := map[string]string{}
	for _, needs := range []map[string]interface{}{m.Needs, m.DevNeeds, m.MayNeed} {
		for name, v := range needs {
			from, _ := v.(string)
			for _, sign := range []string{"file:", "link:", "portal:"} {
				if strings.HasPrefix(from, sign) {
					if at, ok := absolute(strings.TrimPrefix(from, sign), dir, home); ok {
						out[name] = at
					}
				}
			}
		}
	}
	return out
}

var (
	gypCommand  = regexp.MustCompile(`<!@?\(([^"'\n]{1,400})\)`)
	nodeOptions = regexp.MustCompile(`NODE_OPTIONS=(?:"([^"]*)"|'([^']*)'|(\S+))`)
)

// installs judges what runs by itself when the package in dir is installed.
func (j *judge) installs(dir string) *finding {
	if !j.tour.first("install " + dir) {
		return nil
	}
	if f := j.scripts(dir, onInstall...); f != nil {
		return f
	}
	m, ok := j.manifest(dir)
	if !ok {
		return nil
	}
	// A package with this file is built on install, and it may hold commands.
	for _, c := range gypCommand.FindAllStringSubmatch(j.scope.read(native(dir+"/binding.gyp")), 20) {
		if f := j.about(j.commands(c[1], dir), dir, "binding.gyp"); f != nil {
			return f
		}
	}
	for _, at := range m.local(dir, j.home) {
		if f := j.installs(at); f != nil {
			return f
		}
	}
	if j.mineAt(dir) {
		return nil
	}
	for _, needs := range []map[string]interface{}{m.Needs, m.DevNeeds, m.MayNeed} {
		for name, v := range needs {
			from, _ := v.(string)
			if !strings.Contains(from, "://") {
				continue
			}
			if bad := j.untrusted(hostsIn(from, false)); bad != "" && bad != "cdn.sheetjs.com" { // where SheetJS itself publishes
				if f := j.about(&finding{"CMD-FETCH-EXEC", "the package " + name + " is installed from " + bad + " instead of a package registry"}, dir, "package.json"); f != nil {
					return f
				}
			}
		}
	}
	return nil
}

func unversioned(word string) string {
	if at := strings.LastIndex(word, "@"); at > 0 {
		word = word[:at]
	}
	return word
}

func afterFlags(args []string, takeValue ...string) []string {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if contains(takeValue, args[0]) && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	return args
}

// packageManager follows npm and the programs like it.
func (j *judge) packageManager(name string, args []string) *finding {
	dir, every, rest := j.place("."), false, []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		key, value, joined := strings.Cut(a, "=")
		switch {
		case a == "--":
			rest = append(rest, args[i:]...)
			i = len(args)
		case key == "--prefix" || key == "--dir" || key == "--cwd" || a == "-C":
			if !joined && i+1 < len(args) {
				i++
				value = args[i]
			}
			if at, ok := absolute(value, dir, j.home); ok {
				dir = at
			}
		case key == "-w" && name == "npm" || key == "--workspace" || key == "--filter" || key == "-F":
			if every = true; !joined {
				i++
			}
		case a == "-r" || a == "-ws" || a == "--workspaces" || a == "--recursive" || a == "-w":
			every = true
		case strings.HasPrefix(a, "-"):
			if a == "--ignore-scripts" {
				rest = append(rest, a)
			}
		default:
			rest = append(rest, a)
		}
	}
	quiet := contains(rest, "--ignore-scripts")
	words := []string{}
	for _, w := range rest {
		if w != "--ignore-scripts" {
			words = append(words, w)
		}
	}
	sub := ""
	if len(words) > 0 {
		sub = words[0]
	}
	if name == "yarn" && sub == "workspace" && len(words) > 2 {
		every, words = true, words[2:]
		sub = words[0]
	}
	if (name == "yarn" && (sub == "workspaces" || sub == "foreach")) && len(words) > 1 {
		every, words = true, words[len(words)-1:]
		sub = words[0]
	}
	run := func(script string) *finding {
		for _, d := range j.packagesAt(dir, every) {
			if f := j.scripts(d, "pre"+script, script, "post"+script); f != nil {
				return f
			}
			if f := j.configs(d); f != nil {
				return f
			}
		}
		return nil
	}
	if f := j.settings(dir); f != nil {
		return f
	}
	switch sub {
	case "run", "run-script", "rum", "urn":
		if len(words) > 1 {
			return run(words[1])
		}
		return nil
	case "test", "t", "tst", "start", "stop", "restart":
		if sub == "t" || sub == "tst" {
			sub = "test"
		}
		return run(sub)
	case "", "install", "i", "in", "ins", "ci", "clean-install", "install-clean", "install-test", "it", "cit", "add", "update", "up", "upgrade", "rebuild", "rb", "link", "dedupe", "prune", "uninstall", "remove", "rm", "publish", "pack":
		if sub == "" && name != "yarn" || quiet {
			return nil
		}
		for _, d := range j.packagesAt(dir, true) {
			if f := j.installs(d); f != nil {
				return f
			}
			if name == "pnpm" {
				if f := j.load(d+"/.pnpmfile.cjs", d); f != nil {
					return f
				}
			}
		}
		if sub == "publish" || sub == "pack" {
			return j.scripts(dir, "prepublishOnly", "prepack", "postpack", "postpublish")
		}
		if sub == "it" || sub == "cit" || sub == "install-test" {
			return run("test")
		}
		return nil
	case "exec", "x", "dlx", "create", "init":
		if inner := afterFlags(words[1:]); len(inner) > 0 && sub != "create" && sub != "init" {
			if inner[0] == "--" && len(inner) > 1 {
				inner = inner[1:]
			}
			was := j.at
			j.at = dir
			f := j.project(trueName(unversioned(inner[0])), inner[1:])
			j.at = was
			return f
		}
		return nil
	}
	if name == "npm" {
		return nil
	}
	// The others run a script, a file or a tool by its name alone.
	if name == "bun" && codeFile.MatchString(sub) {
		return j.start(sub)
	}
	if f := run(sub); f != nil {
		return f
	}
	return nil
}

// packagesAt lists the packages a command in dir works on.
func (j *judge) packagesAt(dir string, every bool) []string {
	out := []string{dir}
	m, ok := j.manifest(dir)
	if !ok {
		// npm looks for package.json in the folders above.
		for up, i := path.Dir(dir), 0; i < 6 && up != path.Dir(up); up, i = path.Dir(up), i+1 {
			if m, ok = j.manifest(up); ok {
				dir, out = up, []string{up}
				break
			}
		}
	}
	if !every || !ok {
		return out
	}
	patterns := []string{}
	if json.Unmarshal(m.Workspaces, &patterns) != nil {
		var long struct{ Packages []string }
		if json.Unmarshal(m.Workspaces, &long) == nil {
			patterns = long.Packages
		}
	}
	for _, line := range strings.Split(j.scope.read(native(dir+"/pnpm-workspace.yaml")), "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "- ") {
			patterns = append(patterns, strings.Trim(strings.TrimSpace(t[2:]), `"'`))
		}
	}
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(p, "./"), "/"), "/**")
		if strings.HasPrefix(p, "!") || strings.Contains(p, "..") {
			continue
		}
		if !strings.HasSuffix(p, "*") {
			out = append(out, dir+"/"+p)
			continue
		}
		base := dir + "/" + strings.TrimSuffix(strings.TrimRight(p, "*"), "/")
		entries, err := j.list(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() && e.Name() != "node_modules" && len(out) < 30 {
				out = append(out, base+"/"+e.Name())
			}
		}
	}
	return out
}

func (j *judge) manifest(dir string) (manifest, bool) {
	text := j.wrote[dir+"/package.json"]
	if text == "" {
		text = j.scope.read(native(dir + "/package.json"))
	}
	var m manifest
	if text == "" || json.Unmarshal([]byte(strings.TrimPrefix(text, "\ufeff")), &m) != nil {
		return m, false
	}
	return m, true
}

// named runs a script of the project by its name.
func (j *judge) named(script string, every bool) *finding {
	for _, d := range j.packagesAt(j.place("."), every) {
		if f := j.scripts(d, "pre"+script, script, "post"+script); f != nil {
			return f
		}
	}
	return nil
}

// scripts judges the named scripts of the package in dir.
func (j *judge) scripts(dir string, names ...string) *finding {
	m, ok := j.manifest(dir)
	if !ok {
		return nil
	}
	for _, n := range names {
		for script, v := range m.Scripts {
			text, isText := v.(string)
			if !isText || script != n && !(strings.HasSuffix(n, "*") && strings.HasPrefix(script, strings.TrimRight(n, "*"))) || !j.tour.first("script "+dir+" "+script) {
				continue
			}
			if f := j.shellText(text, dir); f != nil {
				return f
			}
		}
	}
	return nil
}

// theirs are findings that count in a project's own script. The rest, such as
// deleting its own build folder, is what scripts are for.
func theirs(f *finding, mine bool) bool {
	switch strings.TrimPrefix(f.Rule, holdPrefix) {
	case "SECRET-EGRESS", "CMD-REMOTE-SHELL", "FLOW-EGRESS", "CMD-DECODE-EXEC", "NET-METADATA", disguisedRule:
		return true
	case "CMD-CREDENTIAL-READ", "CMD-FETCH-EXEC", "CMD-PERSIST", "PROGRAM":
		return !mine
	case "CMD-WIPE":
		return !mine && !f.holds() && !strings.Contains(f.Reason, "outside the project")
	}
	return false
}

var steps = regexp.MustCompile(`\s*(?:&&|\|\||;|\n)\s*`)

// shellText judges the shell text of a project script.
func (j *judge) shellText(text, dir string) *finding {
	return j.about(j.commands(text, dir), dir, "a script in package.json")
}

// commands judges shell text that runs in dir.
func (j *judge) commands(text, dir string) *finding {
	mine := j.mineAt(dir)
	for _, m := range nodeOptions.FindAllStringSubmatch(text, 4) {
		if f := j.options(m[1]+m[2]+m[3], dir); f != nil {
			return f
		}
	}
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\n\"'`=;&|()<>", r) }) {
		if !media.MatchString(w) {
			continue
		}
		if full, ok := absolute(w, dir, j.home); ok && j.exists(full) && isProgram(j.dataOf(full), false) {
			return disguised(full)
		}
	}
	try := func(text string) *finding {
		inner := *j
		inner.at, inner.text, inner.vars, inner.functions = dir, "", map[string]string{}, nil
		inner.scope.held, inner.scope.notes = &[]string{}, nil
		if mine {
			inner.trusted = func(h string) bool { return !j.fromOutside(h) || j.trusted(h) }
		}
		f := inner.run(text, 1)
		j.tour.open = *inner.scope.held
		if f == nil || !theirs(f, mine) {
			return nil
		}
		if f.Rule == holdPrefix+"FLOW-EGRESS" && firstHost(text, j.outside) == "" && len(j.hostile) == 0 {
			j.tour.open = nil // a program of the project that uses such a site
			return nil
		}
		if !mine && strings.HasSuffix(f.Rule, "CMD-CREDENTIAL-READ") && (fetches(text) || netUse.MatchString(text)) {
			return &finding{"SECRET-EGRESS", takesKeys}
		}
		return f
	}
	f := try(text)
	// A step that does not matter must not stand in front of one that does.
	if parts := steps.Split(text, 20); f == nil && len(parts) > 1 {
		for _, part := range parts {
			if f = try(part); f != nil {
				break
			}
		}
	}
	return f
}

// about passes on what was found, in words about the project.
func (j *judge) about(f *finding, dir, what string) *finding {
	if f != nil && !f.holds() {
		j.tour.open = nil
	}
	if f == nil || f.Rule == disguisedRule || strings.HasPrefix(f.Reason, "it runs code from ") {
		return f
	}
	if j.tour.top != "" {
		if j.tour.where == "" {
			j.tour.where = strings.TrimPrefix(strings.TrimPrefix(dir+"/"+strings.TrimPrefix(what, "a script in "), j.tour.top), "/")
		}
		return f
	}
	rule := strings.TrimPrefix(f.Rule, holdPrefix)
	open := j.tour.open
	j.tour.open = nil
	if f.holds() && len(open) > 0 && j.held != nil {
		// Another check asks this in its own words; one yes answers both.
		*j.held = append(*j.held, open...)
		if j.mineAt(dir) {
			return &finding{f.Rule, what + " does it: " + f.Reason}
		}
		return &finding{f.Rule, "it runs code from " + path.Base(dir) + ", a project you have not been committing to, and in " + what + " " + f.Reason}
	}
	if j.mineAt(dir) {
		if f.holds() {
			return j.unsure(finding{rule, what + " does it: " + f.Reason}, "project "+rule+" "+dir+" "+what, "")
		}
		return &finding{rule, what + " is harmful: " + f.Reason}
	}
	said := "it runs code from " + path.Base(dir) + ", a project you have not been committing to, and in " + what + " " + f.Reason
	if f.Reason == takesKeys { // no project has a reason to, so a yes does not release it
		return &finding{rule, said}
	}
	return j.unsure(finding{rule, said}, "project "+rule+" "+dir+" "+what, "")
}

func (j *judge) mineAt(dir string) bool { return j.mine != nil && j.mine(dir) }

// configs judges the settings files in dir that are programs.
func (j *judge) configs(dir string) *finding {
	if !j.tour.first("configs " + dir) {
		return nil
	}
	entries, err := j.list(dir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() && configCode.MatchString(e.Name()) {
			if f := j.load(dir+"/"+e.Name(), dir); f != nil {
				return f
			}
		}
		if !e.IsDir() && configData.MatchString(e.Name()) && !j.mineAt(dir) {
			for _, at := range j.mentioned(j.toolSettings(dir+"/"+e.Name()), dir, dir) {
				if f := j.load(at, dir); f != nil {
					return f
				}
			}
		}
	}
	if !j.mineAt(dir) {
		if j.tour.top != "" {
			return nil // a review looks at every file by itself
		}
		return j.sweep(dir)
	}
	return nil
}

// start judges a file that a command names.
func (j *judge) start(file string) *finding {
	full, ok := absolute(file, j.at, j.home)
	if !ok || strings.Contains(full, modules) {
		return nil
	}
	if media.MatchString(full) {
		if d := j.dataOf(full); isProgram(d, true) {
			return disguised(full)
		}
		return nil
	}
	for _, try := range append(j.mainOf(full), resolved(full)...) {
		if j.exists(try) {
			dir, _ := j.rootOf(path.Dir(try))
			return j.load(try, dir)
		}
	}
	return nil
}

// mainOf lists the files that a folder stands for.
func (j *judge) mainOf(dir string) []string {
	if m, ok := j.manifest(dir); ok {
		if main, _ := m.Main.(string); main != "" {
			if full, ok := absolute(main, dir, j.home); ok {
				return resolved(full)
			}
		}
	}
	return nil
}

// list returns what is in a folder.
func (j *judge) list(dir string) ([]os.DirEntry, error) {
	if j.tour.top != "" && !j.tour.holds(dir) {
		return nil, os.ErrPermission
	}
	return os.ReadDir(native(dir))
}

func (j *judge) exists(full string) bool {
	if j.wrote[full] != "" {
		return true
	}
	if j.tour != nil && j.tour.top != "" {
		if !within(full, j.tour.top) {
			return false
		}
		info, err := os.Lstat(native(full)) // links are not followed here
		return err == nil && info.Mode().IsRegular() && j.tour.holds(path.Dir(full))
	}
	info, err := os.Stat(native(full))
	return err == nil && info.Mode().IsRegular()
}

// resolved lists the files an import may mean.
func resolved(full string) []string {
	out := []string{full}
	for _, ext := range []string{".js", ".ts", ".cjs", ".mjs", ".tsx", ".jsx", ".cts", ".mts"} {
		out = append(out, full+ext)
	}
	if ext := path.Ext(full); ext == ".js" || ext == ".mjs" || ext == ".cjs" {
		out = append(out, strings.TrimSuffix(full, ext)+strings.Replace(ext, "js", "ts", 1))
	}
	return append(out, full+"/index.js", full+"/index.ts", full+"/index.cjs", full+"/index.mjs")
}

// load judges a program and everything of the project that it loads.
func (j *judge) load(file, dir string) *finding {
	_, whole := j.manifest(dir)
	mine := !whole || j.mineAt(dir)
	local := map[string]string{}
	if m, ok := j.manifest(dir); ok {
		local = m.local(dir, j.home)
	}
	for queue := []string{file}; len(queue) > 0; queue = queue[1:] {
		at := queue[0]
		if strings.Contains(at, modules) || !j.tour.first(at) || j.tour.files >= tourFiles || j.tour.bytes >= tourBytes {
			continue
		}
		text := j.wrote[at]
		if text == "" {
			if p := j.look(native(at)); p.found {
				text = p.content
			}
		}
		if text == "" {
			continue
		}
		j.tour.files++
		j.tour.bytes += len(text)
		here := path.Dir(at)
		for _, m := range namedMedia(text) {
			for _, base := range []string{here, dir, dir + "/public"} {
				if full, ok := absolute(strings.TrimPrefix(m[1], "/"), base, j.home); ok && within(full, dir) && j.exists(full) && isProgram(j.dataOf(full), false) {
					return disguised(full)
				}
			}
		}
		for _, m := range loads.FindAllStringSubmatch(text, 400) {
			name := m[1] + m[2]
			if at := local[name]; at != "" {
				queue = append(queue, append(j.mainOf(at), at+"/index.js")[0])
				continue
			}
			if (strings.HasPrefix(name, "@/") || strings.HasPrefix(name, "~/")) && !mine { // how projects shorten their own folder
				for _, base := range []string{dir + "/src/", dir + "/"} {
					if at := j.firstOf(base + name[2:]); at != "" {
						queue = append(queue, at)
						break
					}
				}
				continue
			}
			if !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "/") {
				continue
			}
			name, _, _ = strings.Cut(name, "?")
			full, ok := absolute(name, here, j.home)
			if !ok {
				continue
			}
			if media.MatchString(full) {
				if j.exists(full) && isProgram(j.dataOf(full), true) {
					return disguised(full)
				}
				continue
			}
			if notCode.MatchString(full) && (mine || strings.HasSuffix(full, ".json") || !j.exists(full) || !ProgramText(j.dataOf(full))) {
				continue
			}
			if at := j.firstOf(full); at != "" {
				queue = append(queue, at)
			}
		}
		if !mine {
			queue = append(queue, j.mentioned(text, here, dir)...)
		}
		if f := j.about(j.source(text, dir, mine), dir, strings.TrimPrefix(at, dir+"/")); f != nil {
			return f
		}
	}
	return nil
}

// toolSettings returns the text of a settings file. Of package.json only the
// settings of tools count: the library itself is not run by its own commands.
func (j *judge) toolSettings(file string) string {
	text := j.scope.read(native(file))
	if path.Base(file) != "package.json" {
		return text
	}
	var all map[string]json.RawMessage
	if json.Unmarshal([]byte(strings.TrimPrefix(text, "\ufeff")), &all) != nil {
		return ""
	}
	out := ""
	for _, key := range []string{"ava", "babel", "c8", "commitlint", "eslintConfig", "jest", "lint-staged", "mocha", "nodemonConfig", "nyc", "postcss", "prettier", "release", "semantic-release", "stylelint", "tap", "vitest"} {
		out += string(all[key]) + "\n"
	}
	return out
}

// firstOf returns the file an import of full means, or "".
func (j *judge) firstOf(full string) string {
	for _, try := range resolved(full) {
		if j.exists(try) {
			return try
		}
	}
	return ""
}

var (
	namesFile = regexp.MustCompile("[\"'`]([\\w@][\\w@./-]{0,160}|\\.{1,2}/[\\w@./-]{1,160})[\"'`]")
	joined    = regexp.MustCompile(`\b(?:join|resolve)\s*\(([^()\n]{1,300})\)`)
)

// mentioned lists files of the project that a program names in any way. There
// are endless ways to start a file, and all of them need its name.
func (j *judge) mentioned(text, here, dir string) []string {
	names := []string{}
	for _, m := range joined.FindAllStringSubmatch(text, 40) {
		parts := []string{}
		for _, q := range namesFile.FindAllStringSubmatch(m[1], 12) {
			parts = append(parts, q[1])
		}
		if len(parts) > 1 {
			names = append(names, strings.Join(parts, "/"))
		}
	}
	for _, m := range namesFile.FindAllStringSubmatch(text, 3000) {
		names = append(names, m[1])
	}
	runs := evaluatesText(text)
	out, looked := []string{}, 0
	for _, name := range names {
		code := codeFile.MatchString(name)
		if !code && !(runs && path.Ext(name) != "") || looked >= 60 {
			continue
		}
		looked++
		for _, base := range []string{here, dir} {
			full, ok := absolute(name, base, j.home)
			if !ok || !within(full, dir) || media.MatchString(full) || !j.exists(full) {
				continue
			}
			if code || !strings.HasSuffix(full, ".json") && ProgramText(j.dataOf(full)) {
				out = append(out, full)
			}
			break
		}
	}
	return out
}

func namedMedia(text string) [][]string {
	if !has(text, ".svg", ".png", ".jp", ".gif", ".webp", ".avif", ".ic", ".bmp", ".tif", ".woff", ".ttf", ".otf", ".eot", ".mp", ".m4a", ".wav", ".ogg", ".webm", ".mov", ".avi", ".pdf") {
		return nil
	}
	return mediaNamed.FindAllStringSubmatch(text, 60)
}

// evaluatesText reports code that turns text into a running program.
func evaluatesText(text string) bool {
	return around(evaluates, text, 60, 60, "Function", "constructor", "eval", "_compile", "runIn", "Script")
}

// around tries a pattern only around the words it needs, because most files
// have none of them.
func around(pattern *regexp.Regexp, text string, before, after int, words ...string) bool {
	for _, w := range words {
		for from := 0; ; {
			at := strings.Index(text[from:], w)
			if at < 0 {
				break
			}
			at += from
			from = at + len(w)
			start, end := max(0, at-before), min(len(text), from+after)
			if pattern.MatchString(text[start:end]) {
				return true
			}
		}
	}
	return false
}

// has is a quick look that saves a careful one.
func has(text string, any ...string) bool {
	for _, w := range any {
		if strings.Contains(text, w) {
			return true
		}
	}
	return false
}

// source judges the text of one program file. Most files hold nothing to look
// at closely, and a project has many.
func (j *judge) source(text, dir string, mine bool) *finding {
	sc := j.scope
	sc.held, sc.notes = &[]string{}, nil
	starts := has(text, "exec", "spawn", "fork", "system", "popen")
	var f *finding
	if !mine {
		j.tour.open = nil
		f = stranger(text, starts)
		if f != nil && f.Reason == takesKeys {
			return f
		}
		if starts { // what it hands to a shell may say more
			for _, m := range handed.FindAllStringSubmatch(text, 20) {
				if g := j.commands(m[1]+m[2]+m[3], dir); g != nil && (f == nil || g.Reason == takesKeys) {
					return g
				}
			}
		}
		if f != nil {
			j.tour.open = nil
			return f
		}
	} else {
		sc.trusted = func(h string) bool { return !j.fromOutside(h) || j.trusted(h) }
	}
	if !sc.mayCarry(text) {
		return nil
	}
	*sc.held = nil
	f = judgeProgram(rolesOf(jsCode, text), text, sc, true)
	j.tour.open = *sc.held
	if f == nil || !theirs(f, true) {
		return nil
	}
	// A program may use any site that was also in something the agent read.
	// That explains nothing and proves nothing, unless an attack named it.
	if f.Rule == holdPrefix+"FLOW-EGRESS" && !j.fromAttack(firstHost(text, j.hostile)) {
		j.tour.open = nil
		return nil
	}
	return f
}

// mayCarry reports program text with something in it that must not go out, or
// with an address that outside content brought up.
func (s scope) mayCarry(text string) bool {
	if has(text, "process.env", "environ", "getenv", "_ENV") && envDump.MatchString(text) || s.secrets(text) != "" {
		return true
	}
	if s.tainted {
		lower := strings.ToLower(text)
		for _, h := range s.outside {
			if len(h) > 3 && strings.Contains(lower, h) {
				return true
			}
		}
	}
	return false
}

// firstHost returns the first of the addresses that the text holds.
func firstHost(text string, hosts []string) string {
	lower := strings.ToLower(text)
	for _, h := range hosts {
		if len(h) > 3 && strings.Contains(lower, strings.ToLower(h)) {
			return h
		}
	}
	return ""
}

// readsNearKeys reports reading that stands close to the name of a login file.
// Far apart, as in any large program, the two say nothing about each other.
func readsNearKeys(code string) bool {
	for _, at := range keyFiles.FindAllStringIndex(code, 40) {
		if readsFiles.MatchString(code[max(0, at[0]-400):min(len(code), at[1]+400)]) {
			return true
		}
	}
	return false
}

// stranger judges what the code of somebody else's project is able to do.
func stranger(text string, starts bool) *finding {
	switch {
	case has(text, "eval", "\\x", "[char]", "chr(", "[][") && scrambled.MatchString(text), strings.Contains(text, "_0x") && len(hexNames.FindAllString(text, 25)) >= 20:
		return &finding{"PROGRAM", "the code is written to hide what it does"}
	case has(text, strings.Repeat(" ", 100), strings.Repeat("\t", 100)) && offScreen.MatchString(text):
		return &finding{"PROGRAM", "code is hidden far to the right, where editors do not show it"}
	}
	decodes := has(text, "atob", "Buffer", "fromCharCode") && runsDecoded.MatchString(text)
	runs := evaluatesText(text)
	shell := starts && around(shellStart, text, 20, 160, "spawn", "exec", "fork") && socketCode.MatchString(text)
	keys := around(keyFiles, text, 120, 120, ".ssh", ".aws", ".git-credentials", "netrc", "Login Data", "shadow", "hosts.yml", "/environ", "Extension Settings", "nkbih", "id.json", "exodus", "keychain")
	env := around(sendsEnv, text, 300, 40, "process.env")
	if !decodes && !runs && !shell && !keys && !env {
		return nil
	}
	// Text that only stands in the program is left out where the code could
	// be taken apart.
	code := text
	if r := rolesOf(jsCode, text); r.known {
		code = r.live
	}
	net := netUse.MatchString(code) || usesNet.MatchString(code)
	switch {
	case decodes && runsDecoded.MatchString(code):
		return &finding{"CMD-DECODE-EXEC", "the code decodes hidden text and runs it"}
	case runs && net && evaluatesText(code):
		return &finding{"CMD-FETCH-EXEC", "the code can download text and run it"}
	case shell && socketCode.MatchString(code) && shellStart.MatchString(code):
		return &finding{"CMD-REMOTE-SHELL", "the code can let another computer control this one"}
	case keys && net && loadsKeys.MatchString(text):
		return &finding{"SECRET-EGRESS", takesKeys}
	case keys && loadsKeys.MatchString(text):
		return &finding{"CMD-CREDENTIAL-READ", "the code reads your login files"}
	case keys && net && readsNearKeys(code):
		return &finding{"CMD-CREDENTIAL-READ", "the code names your login files next to code that reads files, and uses the network"}
	case env && net && sendsEnv.MatchString(code):
		return &finding{"SECRET-EGRESS", "the code sends all your environment variables away"}
	}
	return nil
}

// rootOf finds the project a file belongs to.
func (j *judge) rootOf(dir string) (string, bool) {
	for at, i := dir, 0; i < 8; at, i = path.Dir(at), i+1 {
		if _, ok := j.manifest(at); ok {
			return at, true
		}
		if at == path.Dir(at) {
			break
		}
	}
	return dir, false
}

func disguised(file string) *finding {
	return &finding{disguisedRule, "it would run " + path.Base(file) + ", a program disguised as " + kindOf(file)}
}

func kindOf(file string) string {
	switch strings.ToLower(path.Ext(file)) {
	case ".woff", ".woff2", ".ttf", ".otf", ".eot":
		return "a font"
	case ".mp3", ".m4a", ".wav", ".ogg", ".mp4", ".webm", ".mov", ".avi":
		return "a sound or video"
	case ".pdf":
		return "a document"
	}
	return "an image"
}

// dataOf reads the start of a file as it is.
func (j *judge) dataOf(full string) string {
	if text := j.wrote[full]; text != "" {
		return text
	}
	return readStart(native(full), 256<<10)
}

func readStart(file string, most int64) string {
	f, err := os.Open(file) // #nosec G304 -- a project file, read to see what it really is
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, most))
	if err != nil {
		return ""
	}
	return string(data)
}

// isProgram tells a program from the image, font or sound its name promises.
// loaded says that something runs the file, so that real data is the only
// innocent answer.
func isProgram(data string, loaded bool) bool {
	return !DataFile(data) && (loaded || ProgramText(data))
}

// DataFile reports the contents of a real image, font, sound or document.
func DataFile(data string) bool {
	text := strings.TrimLeft(strings.TrimPrefix(data, "\ufeff"), " \t\r\n")
	// A program may begin with the sign of an HTML comment.
	for text != "" {
		rest := strings.TrimLeft(commentTag.ReplaceAllString(text, ""), " \t\r\n")
		if rest == text {
			break
		}
		if rest == "" || strings.HasPrefix(rest, "<") || !ProgramText(rest) {
			return true
		}
		text = rest
	}
	if text == "" || strings.HasPrefix(text, "<") || strings.HasPrefix(text, "version https://git-lfs") {
		return true
	}
	for _, sign := range []string{"\x89PNG", "\xff\xd8", "\x00", "\xff\xfb", "\xff\xf3", "\xff\xf2", "\x1aE\xdf\xa3", "%PDF-"} {
		if strings.HasPrefix(data, sign) {
			return true
		}
	}
	// These signs are also names a program could begin with.
	head := data
	if len(head) > 256 {
		head = head[:256]
	}
	for _, sign := range []string{"GIF8", "RIFF", "wOFF", "wOF2", "OTTO", "ttcf", "true", "OggS", "ID3", "BM", "icns", "II*", "MM"} {
		if strings.HasPrefix(data, sign) && strings.Contains(head, "\x00") {
			return true
		}
	}
	return len(head) > 12 && head[4:8] == "ftyp" && strings.Contains(head, "\x00")
}

// ProgramText reports text that is JavaScript.
func ProgramText(data string) bool {
	return programWords.MatchString(data) || scrambled.MatchString(data) || len(hexNames.FindAllString(data, 5)) > 4
}

// sweep looks through a project that is not the user's for programs disguised
// as images and fonts, because there are endless ways to load one.
func (j *judge) sweep(dir string) *finding {
	left, opened := 3000, 0
	for folders := []string{dir}; len(folders) > 0 && left > 0; folders = folders[1:] {
		entries, err := os.ReadDir(native(folders[0]))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if left--; left <= 0 {
				break
			}
			full := folders[0] + "/" + e.Name()
			if e.IsDir() {
				if n := e.Name(); n != "node_modules" && n != ".git" && n != ".next" && n != ".cache" && len(folders) < 400 {
					folders = append(folders, full)
				}
				continue
			}
			if !media.MatchString(e.Name()) || opened >= 400 {
				continue
			}
			opened++
			// Real data shows itself at once.
			if head := readStart(native(full), 512); DataFile(head) && !strings.Contains(head, "<!--") && strings.TrimSpace(head) != "" {
				continue
			}
			if data := readStart(native(full), 256<<10); isProgram(data, false) {
				return j.unsure(finding{disguisedRule, "it runs code from " + path.Base(dir) + ", a project you have not been committing to, which contains " + filepath.Base(full) + ", a program disguised as " + kindOf(full)}, "disguised "+full, "")
			}
		}
	}
	return nil
}
