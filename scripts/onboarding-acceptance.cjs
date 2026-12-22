'use strict';
// Installs the packed release like a new user, connects every detected app, then
// starts each saved connection exactly as that app would.
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {spawn, spawnSync} = require('node:child_process');
const repo = path.resolve(__dirname, '..');
const windows = process.platform === 'win32';
const version = require('../npm/package.json').version;
const tmp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'mcpsense onboarding ')));
const home = path.join(tmp, 'home'), prefix = path.join(tmp, 'npm prefix');
const project = path.join(tmp, 'first project'), second = path.join(tmp, 'second project');
const env = {...process.env, HOME: home, USERPROFILE: home, APPDATA: path.join(home, 'AppData', 'Roaming'), LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
  npm_config_prefix: prefix, npm_config_cache: path.join(tmp, 'cache'), MCPSENSE_NO_UPDATE_CHECK: '1'};
for (const name of ['CLAUDE_CONFIG_DIR', 'CLAUDE_PROJECT_DIR', 'CODEX_HOME', 'COPILOT_HOME']) delete env[name];

const npmCLI = [path.join(path.dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js'), path.join(path.dirname(process.execPath), '../lib/node_modules/npm/bin/npm-cli.js')].find(fs.existsSync);
const node = (args, cwd = project, extra = {}) => spawnSync(process.execPath, args, {cwd, env: {...env, ...extra}, encoding: 'utf8', windowsHide: true, timeout: 120000});
function ok(result, label) { assert.equal(result.status, 0, label + '\n' + result.stdout + result.stderr); console.log('ok  ' + label); return result.stdout; }

async function connect(entry, cwd, extra, expectedRoot) {
  const child = spawn(entry.command, entry.args, {cwd, env: {...env, ...extra}, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe']});
  const pending = new Map(); let buffer = '', errors = '', id = 0;
  child.stderr.on('data', d => { errors += d; });
  child.stdout.on('data', d => {
    buffer += d; let end;
    while ((end = buffer.indexOf('\n')) >= 0) {
      const message = JSON.parse(buffer.slice(0, end)); buffer = buffer.slice(end + 1);
      pending.get(message.id)?.(message);
    }
  });
  const call = (method, params) => new Promise((resolve, reject) => {
    const current = ++id, timer = setTimeout(() => reject(Error(method + ' timed out: ' + errors)), 45000);
    pending.set(current, m => { clearTimeout(timer); m.error ? reject(Error(JSON.stringify(m.error))) : resolve(m.result); });
    child.stdin.write(JSON.stringify({jsonrpc: '2.0', id: current, method, params}) + '\n');
  });
  try {
    const init = await call('initialize', {protocolVersion: '2025-06-18', capabilities: {}, clientInfo: {name: 'onboarding', version: '1'}});
    assert.ok(init.capabilities.tools);
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    assert.ok((await call('tools/list', {})).tools.some(t => t.name === 'mcpsense_scan'));
    const status = (await call('tools/call', {name: 'mcpsense_status', arguments: {}})).structuredContent;
    assert.equal(status.version, version);
    assert.equal(fs.realpathSync.native(status.root), fs.realpathSync.native(expectedRoot));
    const scan = await call('tools/call', {name: 'mcpsense_scan', arguments: {target: 'review.json', mode: 'config'}});
    assert.ok(scan.structuredContent.report.findings.some(f => f.id === 'SEC-016'), 'plain HTTP finding missing');
  } finally {
    const closed = new Promise(resolve => child.once('exit', resolve));
    child.stdin.end(); setTimeout(() => child.kill(), 5000).unref(); await closed;
  }
}

async function main() {
  const desktop = windows
    ? [path.join(env.LOCALAPPDATA, 'Claude-Data', 'claude_pzs8sxrjxfjjc'), path.join(env.LOCALAPPDATA, 'Packages', 'Claude_pzs8sxrjxfjjc', 'LocalCache', 'Roaming', 'Claude'), path.join(env.APPDATA, 'Claude')]
    : [process.platform === 'darwin' ? path.join(home, 'Library', 'Application Support', 'Claude') : path.join(home, '.config', 'Claude')];
  for (const directory of [project, second, prefix, path.join(home, '.claude'), path.join(home, '.cursor'), path.join(home, '.codex'), path.join(home, '.copilot'), ...desktop]) fs.mkdirSync(directory, {recursive: true});
  for (const directory of [project, second]) fs.writeFileSync(path.join(directory, 'review.json'), '{"mcpServers":{"sample":{"url":"http://example.invalid/mcp"}}}');
  fs.writeFileSync(path.join(home, '.claude.json'), '{"theme":"dark","mcpServers":{"other":{"command":"keep"}}}');

  assert.ok(npmCLI, 'npm is unavailable');
  ok(node([npmCLI, 'pack', path.join(repo, 'npm'), '--ignore-scripts', '--pack-destination', tmp]), 'pack release');
  ok(node([npmCLI, 'install', '--global', '--offline', path.join(tmp, `mcpsense-${version}.tgz`)]), 'npm install -g');
  const command = windows ? path.join(prefix, 'mcpsense.cmd') : path.join(prefix, 'bin', 'mcpsense');
  const cli = (args, cwd = project) => windows
    ? spawnSync(process.env.ComSpec, ['/d', '/s', '/c', `""${command}" ${args.map(a => `"${a}"`).join(' ')}"`], {cwd, env, encoding: 'utf8', windowsVerbatimArguments: true, windowsHide: true, timeout: 120000})
    : spawnSync(command, args, {cwd, env, encoding: 'utf8', timeout: 120000});
  assert.match(ok(cli(['version']), 'mcpsense version'), new RegExp('v' + version.replaceAll('.', '\\.')));

  const setup = ok(cli(['mcp', 'install']), 'mcpsense mcp install');
  for (const name of ['claude-code', 'claude-desktop', 'cursor', 'codex', 'copilot']) assert.ok(setup.includes('== ' + name), name + ' not detected');
  const claude = JSON.parse(fs.readFileSync(path.join(home, '.claude.json'), 'utf8'));
  assert.equal(claude.theme, 'dark'); 
  // The other server still starts with its own command, now behind MCPSense.
  assert.deepEqual(claude.mcpServers.other.args.slice(-2), ['--', 'keep']);
  assert.match(fs.readFileSync(path.join(home, '.claude', 'settings.json'), 'utf8'), /mcpsense_protect/);


  // The desktop app may start servers outside the project, so test both.
  await connect(claude.mcpServers.mcpsense, home, {CLAUDE_PROJECT_DIR: project}, project);
  await connect(claude.mcpServers.mcpsense, home, {CLAUDE_PROJECT_DIR: second}, second);
  await connect(claude.mcpServers.mcpsense, second, {}, second);
  console.log('ok  Claude Code connects in every project');
  for (const [name, file] of [...desktop.map(d => ['Claude Desktop', path.join(d, 'claude_desktop_config.json')]), ['Cursor', path.join(home, '.cursor', 'mcp.json')], ['Copilot', path.join(home, '.copilot', 'mcp-config.json')]]) {
    await connect(JSON.parse(fs.readFileSync(file, 'utf8')).mcpServers.mcpsense, home, {}, project);
    console.log('ok  ' + name + ' connects: ' + path.relative(home, file));
  }
  assert.match(fs.readFileSync(path.join(home, '.codex', 'config.toml'), 'utf8'), /\[mcp_servers\.mcpsense\]/);

  for (const [client, file, key] of [['vscode', path.join(project, '.vscode', 'mcp.json'), 'servers'], ['claude-code', path.join(project, '.mcp.json'), 'mcpServers']]) {
    ok(cli(['mcp', 'install', '--client', client, '--root', '.']), client + ' project setup');
    await connect(JSON.parse(fs.readFileSync(file, 'utf8'))[key].mcpsense, home, {}, project);
  }
  ok(cli(['mcp', 'install', '--client', 'opencode', '--root', '.']), 'opencode project setup');
  const [program, ...args] = JSON.parse(fs.readFileSync(path.join(project, 'opencode.json'), 'utf8')).mcp.mcpsense.command;
  await connect({command: program, args}, home, {}, project);

  assert.match(ok(cli(['mcp', 'install']), 'second run changes nothing'), /already has this configuration/);
  // Running setup elsewhere refreshes the program and keeps the approved project.
  assert.match(ok(cli(['mcp', 'install'], second), 'setup from another folder keeps the approved project'), /--replace/);
  await connect(JSON.parse(fs.readFileSync(path.join(home, '.cursor', 'mcp.json'), 'utf8')).mcpServers.mcpsense, home, {}, project);
  ok(cli(['mcp', 'install', '--replace'], second), 'switch project with --replace');
  await connect(JSON.parse(fs.readFileSync(path.join(home, '.cursor', 'mcp.json'), 'utf8')).mcpServers.mcpsense, home, {}, second);
  const toml = fs.readFileSync(path.join(home, '.codex', 'config.toml'), 'utf8');
  assert.equal(toml.split('[mcp_servers.mcpsense]').length, 2); assert.ok(toml.includes('second project'));

  // npx runs from a disposable cache; saved settings must use the lasting install.
  const cached = path.join(tmp, 'cache', '_npx', 'abc', 'node_modules', 'mcpsense');
  fs.cpSync(path.join(prefix, windows ? 'node_modules' : 'lib/node_modules', 'mcpsense'), cached, {recursive: true});
  fs.rmSync(path.join(home, '.cursor', 'mcp.json'));
  ok(node([path.join(cached, 'bin', 'run.js'), 'mcp', 'install', '--client', 'cursor']), 'npx mcpsense mcp install');
  const fromNpx = fs.readFileSync(path.join(home, '.cursor', 'mcp.json'), 'utf8');
  assert.ok(!fromNpx.includes('_npx'));
  await connect(JSON.parse(fromNpx).mcpServers.mcpsense, home, {}, project);

  // Upgrade from 0.5.1, which wrote only %APPDATA%\Claude. That stale entry must
  // not stop setup from reaching the packaged copy the app actually reads.
  if (windows) {
    const [active, packaged, roaming] = desktop.map(d => path.join(d, 'claude_desktop_config.json'));
    fs.writeFileSync(roaming, '{"mcpServers":{"mcpsense":{"command":"node","args":["old","mcp","serve","--root","elsewhere"]}}}');
    fs.writeFileSync(active, '{"mcpServers":{"other":{"command":"keep"}},"preferences":{"keep":true}}');
    fs.rmSync(packaged);
    const upgrade = cli(['mcp', 'install', '--client', 'claude-desktop']);
    assert.equal(upgrade.status, 0, upgrade.stdout + upgrade.stderr);
    const settings = JSON.parse(fs.readFileSync(active, 'utf8'));
    assert.deepEqual(settings.mcpServers.other.args.slice(-2), ['--', 'keep']); assert.equal(settings.preferences.keep, true);
    await connect(settings.mcpServers.mcpsense, home, {}, project);
    assert.ok(JSON.parse(fs.readFileSync(packaged, 'utf8')).mcpServers.mcpsense);
    const refreshed = JSON.parse(fs.readFileSync(roaming, 'utf8')).mcpServers.mcpsense;
    assert.ok(!refreshed.args.includes('old') && refreshed.args.includes('elsewhere'), 'an old entry gets the new program and keeps its project');
    console.log('ok  upgrade from 0.5.1 reaches packaged Claude Desktop settings');
  }
  console.log(`PASS: onboarding on ${process.platform}/${process.arch}, Node ${process.version}, MCPSense ${version}`);
}
main().then(() => fs.rmSync(tmp, {recursive: true, force: true, maxRetries: 10, retryDelay: 200}), error => { console.error(error); console.error('Kept for inspection: ' + tmp); process.exitCode = 1; });
