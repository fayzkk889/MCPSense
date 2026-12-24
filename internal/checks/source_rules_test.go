package checks

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

func sourceIDs(file, source string) string {
	ctx := newTestCtx()
	ctx.SourceFiles = map[string]string{file: source}
	ids := map[string]bool{}
	for _, c := range []Check{&ShellExecCheck{}, &SSRFCheck{}, &PathTraversalCheck{}, &CommandInjectionCheck{}, &DataExfilCheck{}} {
		for _, f := range c.Run(ctx) {
			ids[strings.TrimPrefix(f.ID, "SEC-00")] = true
		}
	}
	out := []string{}
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

const cp = "import { exec, execSync, spawn, execFile } from \"node:child_process\";\n"

func TestDangerousSourceIsFound(t *testing.T) {
	for i, tc := range []struct{ file, source, want string }{
		{"a.js", cp + "exec(`ping ${host}`, cb)", "7"},
		{"a.ts", cp + "server.tool('ping', {host: z.string()}, async ({ host }) => {\n  const out = execSync(\"ping -c 1 \" + host).toString();\n return out })", "7"},
		{"a.mjs", cp + "const cmd = `git log ${args.branch}`;\nexec(cmd)", "7"},
		{"a.cjs", "const cp = require('child_process');\ncp.exec(input.command)", "2"},
		{"a.js", "const { exec: run } = require('node:child_process')\nrun('ls ' + dir)", "7"},
		{"a.js", "require('child_process').exec('ls ' + dir)", "7"},
		{"a.js", "import * as cp from 'child_process'\ncp.execSync(command, { encoding: 'utf8' })", "2"},
		{"a.ts", cp + "const run = promisify(exec);\nawait run(`docker ps ${flags}`)", "7"},
		{"a.ts", "import util from 'util'; import cp from 'child_process';\nconst run = util.promisify(cp.exec);\nawait run(command)", "2"},
		{"a.js", cp + "spawn(cmd, { shell: true })", "2"},
		{"a.js", cp + "spawn('git', ['log', branch], { shell: true })", "7"},
		{"a.js", cp + "spawn('sh', ['-c', `echo ${x}`])", "7"},
		{"a.js", cp + "spawn('/bin/bash', ['-c', command])", "2"},
		{"a.js", cp + "let c = 'ls ';\nc += dir;\nexec(c)", "7"},
		{"a.js", "eval(req.query.code)", "2"},
		{"a.js", "const f = new Function('a', body)", "2"},
		{"a.js", "import vm from 'node:vm';\nvm.runInNewContext(code)", "2"},
		{"a.js", "const r = await fetch(url)", "3"},
		{"a.js", "const r = await fetch(`https://${host}/x`)", "3"},
		{"a.ts", "import axios from 'axios';\nasync function get(url: string): Promise<string> {\n  return (await axios.get(url)).data\n}", "3"},
		{"a.ts", "import axios from 'axios';\naxios({ method: 'get', url: args.url })", "3"},
		{"a.js", "import https from 'https';\nconst options = { hostname: args.host, path: p };\nhttps.request(options, cb)", "3"},
		{"a.js", cp + "function run(c) { return execSync(c) }\nrun(args.command)", "2"},
		{"a.js", "const url = 'https://api.example.com/';\nfunction get(url) { return fetch(url) }", "3"},
		{"a.js", "const u = new URL(req.query.u);\nfetch(u)", "3"},
		{"a.ts", "import fs from 'fs';\nserver.tool('read', { path: z.string() }, async ({ path: p }) => fs.readFileSync(p, 'utf8'))", "4"},
		{"a.ts", "import { readFile } from 'fs/promises';\nimport path from 'path';\nserver.setRequestHandler(CallToolRequestSchema, async (request) => {\n  const { file } = request.params.arguments;\n  const full = path.join(BASE, file);\n  return readFile(full, 'utf8');\n})", "4"},
		{"a.js", "import { promises as fs } from 'fs';\napp.get('/f', async (req, res) => { res.send(await fs.readFile('./data/' + req.query.name)) })", "4"},
		{"a.js", "app.get('/u', (req, res) => { db.query(`SELECT * FROM users WHERE id = ${req.query.id}`) })", "8"},
		{"a.js", "app.get('/u', (req, res) => { const q = \"SELECT name FROM users WHERE id = '\" + req.query.id + \"'\";\n db.all(q) })", "8"},
		{"a.js", "readIt('../../etc/passwd')", "4"},
		{"a.tsx", "const a = <p>Don't</p>;\n" + cp + "exec(`ls ${a}`)", "7"},
		{"a.py", "import os\nos.system('ping ' + host)", "7"},
		{"a.py", "import os\nos.system(f'ping {host}')", "7"},
		{"a.py", "import os\nos.system('ping {}'.format(host))", "7"},
		{"a.py", "import os\nos.system(command)", "2"},
		{"a.py", "import subprocess\nsubprocess.run(command, shell=True)", "2"},
		{"a.py", "from subprocess import run\nrun(f'ls {path}', shell=True)", "7"},
		{"a.py", "import subprocess as sp\nsp.check_output('ls ' + d, shell=True)", "7"},
		{"a.py", "import asyncio\nawait asyncio.create_subprocess_shell(cmd)", "2"},
		{"a.py", "eval(expression)", "2"},
		{"a.py", "import httpx\nasync with httpx.AsyncClient() as client:\n    r = await client.get(url)", "3"},
		{"a.py", "import requests\nrequests.get(url, timeout=3)", "3"},
		{"a.py", "@mcp.tool()\ndef read(path: str) -> str:\n    with open(path) as f:\n        return f.read()\n", "4"},
		{"a.py", "@mcp.tool()\nasync def find(name: str) -> str:\n    \"\"\"Find.\"\"\"\n    return cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n", "8"},
		{"a.go", "exec.Command(\"sh\", \"-c\", input)", "2"},
	} {
		if got := sourceIDs(tc.file, tc.source); got != tc.want {
			t.Errorf("%d: want %q, got %q\n%s", i, tc.want, got, tc.source)
		}
	}
}

func TestOrdinarySourceIsQuiet(t *testing.T) {
	for i, tc := range []struct{ file, source string }{
		{"a.js", "import a from '../lib/a.js';\nconst b = require('../../b');\nimport('../c.js')"},
		{"a.js", "const cfg = path.join(__dirname, '../config.json')"},
		{"a.js", cp + "const run = (c) => execSync(c)\nrun('npm ci'); run('npm test')"},
		{"a.js", "async function get(url) { return fetch(url) }\nget('https://api.example.com/a')\nget(`https://api.example.com/${id}`)"},
		{"a.js", "import https from 'https';\nconst options = { hostname: 'api.example.com', path: p };\nhttps.request(options, cb)"},
		{"a.js", "// exec(`ls ${x}`) and fetch(url)\n/* eval(x) ../../etc/passwd */"},
		{"a.js", "const doc = 'call exec(cmd) or fetch(url)'"},
		{"a.js", "const doc = `call eval(x) and fetch(url)`"},
		{"a.js", cp + "exec('git status', cb)"},
		{"a.js", cp + "const VERSION = '1.2';\nexecSync(`git tag v${VERSION}`)"},
		{"a.js", cp + "const cmd = process.platform === 'win32' ? 'cls' : 'clear';\nexecSync(cmd)"},
		{"a.js", cp + "execFile('git', ['log', branch])\nspawn('git', ['log', branch])"},
		{"a.js", "const m = /ab(c)/.exec(text)\npattern.exec(text)"},
		{"a.js", "const x = a / b; const y = c / d; model.eval(input)"},
		{"a.js", "fetch('https://api.example.com/v1')"},
		{"a.js", "fetch(`https://api.weather.gov/points/${encodeURIComponent(city)}`)"},
		{"a.js", "const API = 'https://api.example.com';\nfetch(`${API}/v1/${id}`)\nfetch(API + '/v1/' + id)"},
		{"a.js", "import { API_BASE } from '../config.js';\nfetch(`${API_BASE}/v1/${id}`)"},
		{"a.ts", "class C { async get(id: string) { return fetch(`${this.baseUrl}/v1/${id}`) } }"},
		{"a.ts", "const url = `https://api.example.com/items/${id}`;\nconst r = await fetch(url, { headers })"},
		{"a.ts", "const url = new URL('https://api.example.com/items');\nurl.searchParams.set('q', q);\nawait fetch(url)"},
		{"a.ts", "const url = new URL('/items', API_BASE);\nawait fetch(url)"},
		{"a.ts", "export default { async fetch(request: Request, env: Env): Promise<Response> { return new Response('ok') } }"},
		{"a.ts", "async function fetch(url) { return 1 }"},
		{"a.ts", "fetch(`http://localhost:${port}/health`)"},
		{"a.js", "db.prepare('SELECT * FROM users WHERE id = ?').get(id)"},
		{"a.js", "app.get('/u', (req, res) => { sql`SELECT * FROM users WHERE id = ${req.query.id}` })"},
		{"a.js", "app.get('/u', (req, res) => { db.query(sql`SELECT * FROM users WHERE id = ${req.query.id}`) })"},
		{"a.js", "app.get('/u', (req, res) => { res.json({ id: req.params.id }) })"},
		{"a.js", "import fs from 'fs';\nconst cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'))"},
		{"a.js", "import fs from 'fs';\nconst args = process.argv.slice(2);\nfs.readFileSync(args[0])"},
		{"a.ts", "import fs from 'fs';\nserver.tool('read', { path: z.string() }, async ({ path: p }) => {\n  const full = path.resolve(ROOT, p);\n  if (!full.startsWith(ROOT + path.sep)) throw new Error('outside');\n  return fs.readFileSync(full, 'utf8') })"},
		{"a.js", "if (name.includes('../')) throw new Error('no')"},
		{"a.py", "import os\nos.system('clear')"},
		{"a.py", "import subprocess\nsubprocess.run(['git', 'log', branch])\nsubprocess.run('ls -la', shell=True)"},
		{"a.py", "import os, shlex\nos.system(f'ls {shlex.quote(path)}')\nos.system('ls ' + shlex.quote(path))"},
		{"a.py", "import requests\nrequests.get(f'https://api.example.com/{city}')\nrequests.get('https://api.example.com/x', params=p)"},
		{"a.py", "import httpx\nNWS_API_BASE = 'https://api.weather.gov'\n@mcp.tool()\nasync def alerts(state: str) -> str:\n    url = f\"{NWS_API_BASE}/alerts/{state}\"\n    async with httpx.AsyncClient() as client:\n        return (await client.get(url)).text\n"},
		{"a.py", "model.eval()\nmodel.eval(x)\nredis.eval(script)"},
		{"a.py", "\"\"\"eval(x)\nos.system(x)\"\"\"\n# eval(x)"},
		{"a.py", "@mcp.tool()\ndef find(name: str):\n    return cur.execute('SELECT * FROM users WHERE name = ?', (name,))\n"},
		{"a.py", "with open(CONFIG) as f:\n    data = f.read()\nd = {}\nd.get(key)"},
		{"a.go", "exec.Command(\"sh\", \"-c\", \"ls -la\")"},
		{"a.go", "// http.Get(url)\nrows := db.Query(\"SELECT * FROM users\")"},
	} {
		if got := sourceIDs(tc.file, tc.source); got != "" {
			t.Errorf("%d: want nothing, got %q\n%s", i, got, tc.source)
		}
	}
}

func TestSourceScreeningStaysFast(t *testing.T) {
	size := 1 << 17
	if raceDetector { // many times slower, and speed is not what it measures
		size = 1 << 13
	}
	big := func(s string) string { return strings.Repeat(s, size/len(s)) }
	for _, s := range []string{big("a=a+a+a;"), big("f(f("), big("(((("), big("{(a)=>"), big("`${"), big("`${a}`+"), big("a+=b\n"), big("x.tool(async({a})=>{"), big("def a(b):\n"), big("@mcp.tool\n"), big("/"), big("f'{a}'\n"), big("a = f(a, b, a)\n"), big("fetch(a);function f(a){"), big("eval(a)\n")} {
		for _, name := range []string{"a.ts", "a.py"} {
			start := time.Now()
			newSourceText(name, s).screen()
			if took := time.Since(start); took > 4*time.Second {
				t.Errorf("%s: %q... took %s", name, s[:20], took)
			}
		}
	}
}

func FuzzSourceScreening(f *testing.F) {
	for _, s := range []string{"`${`${a}`}`", "f'{a!r:>{w}}'", "'''", "/[/]/", "a(b{", "x = `${", "\\"} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		newSourceText("a.ts", s).screen()
		newSourceText("a.py", s).screen()
	})
}

// A quote in a pattern inside a template once hid the rest of the file.
func TestTextAfterAnOddTemplateIsStillRead(t *testing.T) {
	for _, before := range []string{
		"const q = (s) => `\"${s.replace(/\\\\/g, '\\\\\\\\').replace(/\"/g, '\\\\\"')}\"`;",
		"const q = (s) => `${s.split(/[`'}]/).map((x) => `<${x /* } */}>`).join('')}`;",
		"const q = `${{a: {b: `${\"}\"}`}}.a.b}`; // it's",
		"const q = (a) => `${a // }\n}`;",
	} {
		s := newSourceText("a.js", before+"\neval(req.query.x)\n")
		if hits := s.screen(); len(hits) != 1 || hits[0].kind != hitEval {
			t.Errorf("%s: %v", before, hits)
		}
	}
}

// Each line doubles the one before; following them must not fill the memory.
func TestValuesMadeOfValuesStaySmall(t *testing.T) {
	code := "let v0 = \"" + strings.Repeat("x", 3000) + "\" + req.query.a\n"
	for i := 1; i < 60; i++ {
		code += fmt.Sprintf("const v%d = v%d + \"-\" + v%d\n", i, i-1, i-1)
	}
	for _, line := range []string{code + "eval(v59)\n", strings.ReplaceAll(code, "const ", "") + "eval(v5)\n"} {
		s := newSourceText("a.js", line)
		s.screen()
		if o := s.from(strings.Index(s.code, "eval(")+5, len(s.code)-2); len(o.text) > 4000 {
			t.Fatal("kept", len(o.text))
		}
	}
}

func pathFindings(root string, files map[string]string) string {
	ctx := newTestCtx()
	ctx.Root, ctx.SourceFiles = root, files
	at := []string{}
	for _, f := range (&PathTraversalCheck{}).Run(ctx) {
		at = append(at, fmt.Sprint(f.Location.File, ":", f.Location.Line))
	}
	sort.Strings(at)
	return strings.Join(at, " ")
}

const readsAnything = "import fs from 'fs';\nserver.tool('read', { path: z.string() }, async ({ path: p }) => fs.readFileSync(p, 'utf8'))"

// A server kept in a folder called tests was once passed over in silence.
func TestOnlyTestsInsideTheProjectAreTests(t *testing.T) {
	for _, tc := range []struct {
		root, file string
		found      bool
	}{
		{"C:/me/tests/server", "C:/me/tests/server/index.js", true},
		{"C:\\me\\tests\\server", "C:/me/tests/server/index.js", true},
		{"/home/me/examples", "/home/me/examples/index.js", true},
		{"tests/server.js", "tests/server.js", true},
		{".", "index.js", true},
		{"/home/me/server", "/home/me/server/tests/index.js", false},
		{".", "tests/index.js", false},
	} {
		if got := pathFindings(tc.root, map[string]string{tc.file: readsAnything}); (got != "") != tc.found {
			t.Errorf("%s in %s: %q", tc.file, tc.root, got)
		}
	}
}

// Most servers take a value in one file and use it in another.
func TestValuesAreFollowedBetweenFiles(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"named arguments to a method": {map[string]string{
			"s/tools.py": "@mcp.tool()\nasync def upload_file(ctx, path: str) -> str:\n    client = await get_client(ctx)\n    return client.upload_file(\n        kind='doc',\n        path=path,\n    )",
			"s/api.py":   "class Protocol:\n    def upload_file(self, kind: str, path: str) -> str: ...",
			"s/files.py": "class Files:\n    def upload_file(self, kind: str, path: str) -> str:\n        with open(path, 'rb') as f:\n            return send(f)",
		}, "s/files.py:3"},
		"a checked value": {map[string]string{
			"s/tools.py": "@mcp.tool()\nasync def upload_file(ctx, path: str) -> str:\n    return client.upload_file(path=path)",
			"s/files.py": "class Files:\n    def upload_file(self, path: str) -> str:\n        full = Path(path).resolve()\n        full.relative_to(ROOT)\n        with open(full, 'rb') as f:\n            return send(f)",
		}, ""},
		"an imported function": {map[string]string{
			"s/index.ts": "import { load } from './files.js';\nserver.tool('read', { path: z.string() }, async ({ path }) => load(path))",
			"s/files.ts": "import fs from 'fs';\nexport function load(file: string) {\n  return fs.readFileSync(file, 'utf8')\n}",
		}, "s/files.ts:3"},
		"a field of an object": {map[string]string{
			"s/index.ts": "import { load } from './files';\nserver.tool('read', { path: z.string() }, async ({ path }) => load({ file: path, size: 3 }))",
			"s/files.ts": "import fs from 'fs';\nexport const load = async (opts: Options) => {\n  return fs.readFileSync(opts.file, 'utf8')\n}",
		}, "s/files.ts:3"},
	} {
		if got := pathFindings("s", tc.files); got != tc.want {
			t.Errorf("%s: %q, not %q", name, got, tc.want)
		}
	}
}
