package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// baseEnv is what any program needs to start and find its runtime. Everything
// else must be declared (invariant I5).
var baseEnv = []string{
	"PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
	"HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
	"PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
	"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "LANG", "LANGUAGE", "TZ", "TERM",
	"USER", "USERNAME", "LOGNAME", "SHELL", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
	"NVM_DIR", "NVM_HOME", "NVM_SYMLINK", "VOLTA_HOME", "PNPM_HOME", "BUN_INSTALL", "GOPATH", "GOROOT",
	"CARGO_HOME", "RUSTUP_HOME", "PYENV_ROOT", "UV_CACHE_DIR", "UV_TOOL_DIR", "PIPX_HOME", "NPM_CONFIG_PREFIX", "NPM_CONFIG_CACHE",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
}

// ChildEnv keeps the base variables, LC_* locale settings and the declared
// names. Names compare case-insensitively, as Windows does.
func ChildEnv(env map[string]string, declared []string) ([]string, []string) {
	allowed := map[string]bool{}
	for _, n := range baseEnv {
		allowed[strings.ToUpper(n)] = true
	}
	for _, n := range declared {
		allowed[strings.ToUpper(strings.TrimSpace(n))] = true
	}
	out, dropped := []string{}, []string{}
	for name, value := range env {
		upper := strings.ToUpper(name)
		if allowed[upper] || strings.HasPrefix(upper, "LC_") {
			out = append(out, name+"="+value)
		} else {
			dropped = append(dropped, name)
		}
	}
	sort.Strings(out)
	sort.Strings(dropped)
	return out, dropped
}

// AutoChildEnv passes everything except credentials the server neither
// declared nor is about: a "github" server still gets GITHUB_TOKEN, an
// unrelated one does not.
func AutoChildEnv(env map[string]string, declared []string, identity string) ([]string, []string) {
	about := map[string]bool{}
	for _, w := range words(identity) {
		about[w] = true
	}
	names := append([]string{}, declared...)
	for name, value := range env {
		related := !secretNames.MatchString(name) || !plausibleSecret(value)
		for _, w := range words(name) {
			related = related || len(w) > 2 && about[w] && !secretNames.MatchString(w)
		}
		if related {
			names = append(names, name)
		}
	}
	return ChildEnv(env, names)
}

// ResolveCommand finds the program to start. On Windows a bare name that only
// exists as a .cmd or .bat shim (npx, pnpm, uvx wrappers) runs through
// cmd.exe, as clients document; arguments that cmd.exe would interpret are
// refused rather than escaped.
func ResolveCommand(argv []string, env map[string]string, windows bool) ([]string, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, fmt.Errorf("no server command given after --")
	}
	if !windows {
		return argv, nil
	}
	name := argv[0]
	ext := strings.ToLower(filepath.Ext(name))
	if strings.ContainsAny(name, `/\`) || ext != "" {
		if ext == ".cmd" || ext == ".bat" {
			return viaCmd(argv, env)
		}
		return argv, nil
	}
	exts := strings.Split(strings.ToLower(lookup(env, "PATHEXT")), ";")
	if len(exts) == 1 && exts[0] == "" {
		exts = []string{".com", ".exe", ".bat", ".cmd"}
	}
	for _, dir := range filepath.SplitList(lookup(env, "PATH")) {
		if dir == "" {
			continue
		}
		for _, e := range exts {
			if e == "" {
				continue
			}
			candidate := filepath.Join(dir, name+e)
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				if e == ".cmd" || e == ".bat" {
					return viaCmd(append([]string{candidate}, argv[1:]...), env)
				}
				return append([]string{candidate}, argv[1:]...), nil
			}
		}
	}
	return argv, nil
}

func viaCmd(argv []string, env map[string]string) ([]string, error) {
	for _, a := range argv {
		if strings.ContainsAny(a, "\"&|<>^%!\r\n") {
			return nil, fmt.Errorf("argument %q contains characters cmd.exe would interpret; start the server through its .exe instead", a)
		}
	}
	comspec := lookup(env, "COMSPEC")
	if comspec == "" {
		comspec = filepath.Join(lookup(env, "SYSTEMROOT"), "System32", "cmd.exe")
	}
	return append([]string{comspec, "/d", "/c"}, argv...), nil
}

func lookup(env map[string]string, name string) string {
	if v, ok := env[name]; ok {
		return v
	}
	for k, v := range env {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}
