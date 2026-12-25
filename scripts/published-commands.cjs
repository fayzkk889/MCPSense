'use strict';
// Every command shown on the website, in the READMEs or in the docs is run here,
// in a real terminal shell, against the package a user would install. A command
// that fails, or that nobody taught this check about, fails the build. Without
// website once told people to run "scan ./your-project".
//   --published  test what npm serves today instead of this checkout (before uploading the website)
//   --offline    skip the commands that ask npm or GitHub for the newest version
const fs = require('fs'), os = require('os'), path = require('path');
const {execFileSync, spawn} = require('child_process');
const root = path.resolve(__dirname, '..'), windows = process.platform === 'win32';
const online = !process.argv.includes('--offline'), published = process.argv.includes('--published');

// ---- collect
const plain = s => s.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
const starts = /^(?:npx|npm|mcpsense(?:\.cmd)?|cline|go (?:install|run|build)|sh install|\.[\\/](?:bin|install)\S*|node(?= -))\s+\S/;
const found = new Map();
function add(text, file, copied) {
  for (let line of text.split('\n')) {
    line = line.trim().replace(/\s+#\s.*$/, '');
    if (!starts.test(line)) continue;
    const entry = found.get(line) || found.set(line, {files: new Set(), copied: false}).get(line);
    entry.files.add(path.relative(root, file).replace(/\\/g, '/')); entry.copied ||= copied;
  }
}
const walk = dir => fs.readdirSync(dir, {withFileTypes: true}).flatMap(e => e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]);
execFileSync(process.execPath, [path.join(root, 'website/build.mjs')], {stdio: 'ignore'});
for (const file of walk(path.join(root, 'website/dist')).filter(f => f.endsWith('.html'))) {
  const html = fs.readFileSync(file, 'utf8');
  for (const m of html.matchAll(/data-copy="([^"]*)"/g)) add(plain(m[1]), file, true);
  for (const m of html.matchAll(/<code[^>]*>([\s\S]*?)<\/code>/g)) add(plain(m[1]), file, false);
}
const docs = ['README.md', 'npm/README.md', 'website/README.md', ...fs.readdirSync(path.join(root, 'docs')).filter(f => f.endsWith('.md')).map(f => 'docs/' + f)];
for (const name of docs) {
  const file = path.join(root, name), text = fs.readFileSync(file, 'utf8').replace(/\r/g, '');
  for (const m of text.matchAll(/^ *```[^\n]*\n([\s\S]*?)^ *```/gm)) add(m[1], file, false);
  for (const m of text.replace(/^ *```[\s\S]*?^ *```/gm, '').matchAll(/`([^`\n]+)`/g)) add(m[1], file, false);
}

// ---- decide how each one is checked
const placeholder = /<[^>]+>|\/(?:absolute\/)?path\/to|your-authorized|\.example\b|\[--/;
const usage = /unknown (?:flag|command|shorthand)|accepts \d|requires at least|say what to scan|scan takes one|no file or folder named|invalid argument/i;
const module_ = /^module (\S+)/m.exec(fs.readFileSync(path.join(root, 'go.mod'), 'utf8'))[1];
const packageName = require('../npm/package.json').name;
const lines = {
  // Installing is what this script does itself, from the packed package.
  install: line => new RegExp(`^npm install -g ${packageName}(?:@latest)?$`).test(line),
  // Go users: the address must be this module and a program inside it.
  go: line => { const m = /^go install (\S+)@latest$/.exec(line); return m && m[1].startsWith(module_ + '/') && fs.existsSync(path.join(root, m[1].slice(module_.length + 1), 'main.go')); },
  // For people working on MCPSense itself, from a checkout of it.
  checkout: line => /^(?:go (?:run|build)|\.[\\/]bin|\.[\\/]install\.ps1|sh install\.sh|npm (?:pack|run|test|ci|install -g \.\/|--prefix website)|node -)/.test(line) &&
    (line.match(/\.\/(?:cmd|testdata)\/\S+/g) || []).every(p => fs.existsSync(path.join(root, p))) &&
    (!/install\.(?:ps1|sh)/.test(line) || fs.existsSync(path.join(root, /install\.(?:ps1|sh)/.exec(line)[0]))),
  // Cline's own command. The part after "--" is ours and must name this package.
  cline: line => line.startsWith('cline mcp install mcpsense --yes -- npx ') && line.includes(` --package=${packageName}@${require('../npm/package.json').version} -- mcpsense mcp serve --root `),
};
// Real files stand in for names in the docs that are plainly the reader's own.
const readersOwn = [[/\.\/server\b/g, '.'], [/\.\/saved-lock\.json/g, './package-lock.json'], [/\.\/manifest\.json/g, './mcp.json']];

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpsense published '));
  const npm = [path.join(path.dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js'), path.join(path.dirname(process.execPath), '../lib/node_modules/npm/bin/npm-cli.js')].find(fs.existsSync);
  if (!npm) throw Error('npm was not found next to node');
  const packed = published ? null : JSON.parse(execFileSync(process.execPath, [npm, 'pack', './npm', '--json', '--ignore-scripts', '--pack-destination', tmp], {cwd: root, encoding: 'utf8'}))[0];
  const tarball = published ? packageName + '@latest' : path.join(tmp, packed.filename), prefix = path.join(tmp, 'npm');
  execFileSync(process.execPath, [npm, 'install', '--global', '--prefix', prefix, tarball, '--ignore-scripts', ...(published ? [] : ['--offline']), '--cache', path.join(tmp, 'cache'), '--no-audit', '--no-fund'], {cwd: tmp, stdio: 'ignore'});
  const bin = windows ? prefix : path.join(prefix, 'bin');
  let count = 0;
  function user() {
    const home = path.join(tmp, 'u' + ++count), project = path.join(home, 'my project');
    fs.mkdirSync(path.join(project, 'src'), {recursive: true}); fs.mkdirSync(path.join(home, '.cursor'));
    fs.writeFileSync(path.join(home, '.cursor/mcp.json'), '{"mcpServers":{}}');
    fs.writeFileSync(path.join(project, 'src/index.js'), 'export const add = (a, b) => a + b;\n');
    fs.writeFileSync(path.join(project, 'package.json'), '{"name":"shop","version":"1.0.0"}');
    fs.writeFileSync(path.join(project, 'package-lock.json'), '{"name":"shop","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"shop","version":"1.0.0"}}}');
    const env = {}; for (const [k, v] of Object.entries(process.env)) if (!/^(?:claude|codex|mcpsense|gemini|cursor|copilot|opencode|xdg|npm_|home|userprofile|appdata|localappdata|path$)/i.test(k)) env[k] = v;
    Object.assign(env, {HOME: home, USERPROFILE: home, APPDATA: path.join(home, 'AppData', 'Roaming'), LOCALAPPDATA: path.join(home, 'AppData', 'Local'), PATH: [bin, path.dirname(process.execPath), process.env.PATH].join(path.delimiter), CI: '1'});
    return {project, env};
  }
  const run = (line, u) => new Promise(resolve => {
    const child = spawn(line, {shell: true, cwd: u.project, env: u.env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']});
    let out = ''; child.stdout.on('data', d => out += d); child.stderr.on('data', d => out += d);
    const timer = setTimeout(() => { out += '\n(still running after 60 seconds)'; child.kill(); }, 60000);
    child.on('close', code => { clearTimeout(timer); resolve({code, out}); });
  });

  const bad = [], tally = {ran: 0, spelled: 0, checked: 0, refused: 0};
  async function check(line, {files, copied}) {
    const fail = why => bad.push(`${line}\n    shown in: ${[...files].slice(0, 4).join(', ')}\n    ${why.trim().split('\n').slice(0, 4).join('\n    ')}`);
    if (copied && placeholder.test(line)) return fail('a Copy button must give a command that works as it is');
    if (line.startsWith('mcpsense.cmd') && !windows) line = line.replace('mcpsense.cmd', 'mcpsense');
    const ours = /^(?:npx mcpsense(?:@latest)?|mcpsense(?:\.cmd)?)(?=\s|$)/.exec(line);
    if (!ours) return Object.values(lines).some(ok => ok(line)) ? tally.checked++ : fail('this check does not know the command; add it');
    let args = line.slice(ours[0].length).trim();
    const u = user();
    // The guide creates mcp.json first, and the baseline before it is required.
    if (/mcp\.json|manifest\.json/.test(line)) await run('mcpsense init --example', u);
    if (/--require-metadata-baseline/.test(line)) await run('mcpsense scan ./mcp.json --offline --baseline ./operator-baseline.json --update-baseline', u);
    if (!copied) for (const [name, real] of readersOwn) args = args.replace(name, real);
    // These need another computer, a second report or a change to this one. The
    // words and options are checked here; the acceptance tests run them.
    const spelled = placeholder.test(line) || /^(?:update(?!.*--check)|verify|mcp serve|guard (?:run|approve))|--mode live|--allow-exec/.test(args) || !online && /--check/.test(args);
    if (spelled) args = args.replace(/\s--\s.*$/, '').replace(/\[|\]|\.\.\./g, '').replace(/<[^>]+>/g, 'x') + ' --help';
    let {code, out} = await run(`mcpsense ${args}`, u);
    // GitHub's own machines share addresses, and GitHub limits lookups per address.
    // Only there, and only for that answer, the words and options are checked instead.
    if (process.env.GITHUB_ACTIONS && /--check\b/.test(args) && code === 2 && /GitHub: (?:api\.github\.com is limiting requests|published-version lookup (?:returned HTTP (?:403|429)|unavailable))/.test(out)) {
      tally.refused++; ({code, out} = await run(`mcpsense ${args} --help`, u));
    }
    const allowed = /^scan/.test(args) && !spelled ? [0, 1] : [0];
    if (!allowed.includes(code) || usage.test(out)) return fail(`exit ${code}: ${out}`);
    tally[spelled ? 'spelled' : 'ran']++;
  }
  const queue = [...found].sort(); const total = queue.length;
  if (total < 30) throw Error(`only ${total} commands found, so the check itself is broken`);
  // A line npx really runs, from the package itself.
  const npx = await run(`npx --yes "--package=${tarball}" -- mcpsense version`, user());
  if (npx.code !== 0 || !published && !npx.out.includes(require('../npm/package.json').version)) bad.push('npx cannot start the package: ' + npx.out);
  await Promise.all(Array.from({length: Math.min(6, os.cpus().length)}, async () => { while (queue.length) await check(...queue.shift()); }));
  fs.rmSync(tmp, {recursive: true, force: true, maxRetries: 5, retryDelay: 200});
  if (bad.length) { console.error(`${bad.length} of ${total} published commands do not work:\n\n` + bad.join('\n\n')); process.exit(1); }
  if (tally.refused) console.log(`GitHub refused ${tally.refused} version lookups, so only the spelling of those commands was checked.`);
  console.log(`PASS: all ${total} published commands work ${published ? `with ${npx.out.trim()} from npm ` : ''}(${tally.ran} run, ${tally.spelled} checked for spelling and options, ${tally.checked} checked against this repository).`);
}
main().catch(error => { console.error(error); process.exit(1); });
