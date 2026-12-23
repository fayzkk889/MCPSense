import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir, stat } from 'node:fs/promises';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { releaseState, compareVersions, versionParts } from '../src/releases.js';
import { product } from '../content.mjs';
import { vscodeInstallUrl } from '../src/vscode.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
execFileSync(process.execPath, [join(root,'build.mjs')]);
const dist = join(root,'dist');
async function files(dir) {
  const entries = await readdir(dir,{withFileTypes:true});
  return (await Promise.all(entries.map(x=>x.isDirectory()?files(join(dir,x.name)):[join(dir,x.name)]))).flat();
}
const output = await files(dist);
const htmlFiles = output.filter(x=>x.endsWith('.html'));

test('VS Code installer pins the published package and passes the chosen folder only to the editor', async () => {
  const docs = await readFile(join(dist,'docs/index.html'),'utf8');
  assert.match(docs, /<form class="vscode-install" data-vscode-install="[\d.]+" hidden>/);
  assert.match(docs, /<input id="vscode-project" type="text" required/);
  for (const root of ['C:\\dev\\project with spaces', '/home/me/project ü']) {
    const url = new URL(vscodeInstallUrl(root, product.stable));
    assert.equal(url.protocol, 'vscode:');
    assert.equal(url.pathname, 'mcp/install');
    const config = JSON.parse(decodeURIComponent(url.search.slice(1)));
    assert.deepEqual(config, {
      name: 'mcpsense', type: 'stdio', command: 'npx', cwd: '${userHome}',
      args: ['--yes', '--ignore-scripts', '--registry=https://registry.npmjs.org/', `--package=mcpsense@${product.stable}`, '--', 'mcpsense', 'mcp', 'serve', '--root', root],
    });
  }
  for (const invalid of ['', '.', '/', 'C:\\', 'project', '//host/share', '/work/../project', '/work/${env:HOME}', 'C:\\work\\a&b']) {
    assert.throws(() => vscodeInstallUrl(invalid, product.stable), /full path/);
  }
  assert.throws(() => vscodeInstallUrl('/work/project', 'latest'), /version is unavailable/);
});

test('every published page has a title, description, language, one main heading and accessible navigation', async () => {
  assert.ok(htmlFiles.length >= 8);
  for (const file of htmlFiles) {
    const html = await readFile(file,'utf8');
    assert.match(html,/<html lang="en">/,file);
    assert.match(html,/<title>[^<]+<\/title>/,file);
    assert.match(html,/<meta name="description" content="[^"]+">/,file);
    assert.equal((html.match(/<h1[ >]/g)||[]).length,1,file);
    assert.match(html,/<main id="main">/,file);
    assert.match(html,/class="skip-link" href="#main"/,file);
    assert.match(html,/aria-controls="site-nav"/,file);
    assert.doesNotMatch(html,/href="(?:#|javascript:[^"]*|)"/,file);
  }
});

test('all internal links, fragments, scripts and styles resolve in the upload folder', async () => {
  let checked = 0;
  for (const file of htmlFiles) {
    const html = await readFile(file,'utf8');
    const sourcePath = '/' + file.slice(dist.length+1).replaceAll('\\','/');
    for (const [,raw] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
      const url = new URL(raw.replaceAll('&amp;','&'),`https://mcpsense.site${sourcePath}`);
      if (url.origin !== 'https://mcpsense.site') continue;
      let target = resolve(dist,'.'+url.pathname);
      if ((await stat(target)).isDirectory()) target = join(target,'index.html');
      await stat(target);
      if (url.hash) {
        const targetHtml = await readFile(target,'utf8');
        assert.ok(targetHtml.includes(`id="${decodeURIComponent(url.hash.slice(1))}"`),`${file}: missing ${raw}`);
      }
      checked++;
    }
  }
  assert.ok(checked > 100);
  const app = await readFile(join(dist,'assets/app.js'),'utf8');
  for (const [,path] of app.matchAll(/from '([^']+)'/g)) await stat(resolve(dist,'assets',path));
});

test('release display requires two valid, matching public release channels', () => {
  const github = {tag_name:'v0.4.1',draft:false,prerelease:false};
  assert.deepEqual(releaseState({version:'0.4.1'},github),{agrees:true,npmVersion:'0.4.1',githubVersion:'0.4.1'});
  assert.equal(releaseState({version:'0.4.2'},github).agrees,false);
  assert.throws(()=>releaseState({version:'0.4.1'},{...github,draft:true}));
  assert.throws(()=>releaseState({version:'0.4.1'},{...github,prerelease:true}));
  assert.throws(()=>releaseState({version:'0.4.1'},{tag_name:'v0.4.1'}));
  for (const value of ['0.4.2-rc.1','<img src=x>','https://example.com','1.2.3.4','',null]) {
    assert.equal(versionParts(value),null);
    assert.throws(()=>releaseState({version:value},github));
  }
  assert.equal(compareVersions('0.4.10','0.4.2'),1);
  assert.equal(compareVersions('v1.0.0','0.99.99'),1);
  assert.equal(compareVersions('0.4.1','v0.4.1'),0);
});

test('the published snapshot and separate candidate accurately reflect release state', async () => {
  const changelog = await readFile(join(dist,'changelog/index.html'),'utf8');
  if (product.candidate) {
    assert.ok(compareVersions(product.candidate,product.stable)>0);
    assert.match(changelog,/data-candidate-entry/);
    assert.match(changelog,/Unreleased candidate/);
  } else {
    assert.doesNotMatch(changelog,/data-candidate-entry|Unreleased candidate/);
    assert.doesNotMatch(changelog,/Not yet available through the public latest install commands/);
  }
  assert.ok(changelog.includes('releases/tag/v'+product.stable));
  const snapshot = JSON.parse(await readFile(join(dist,'assets/release.json'),'utf8'));
  assert.equal(snapshot.stable,product.stable);
  assert.equal(snapshot.candidate,product.candidate);
  assert.ok(changelog.includes('Release snapshot · v'+product.stable));
  const docs = await readFile(join(dist,'docs/index.html'),'utf8');
  assert.match(docs,/--require-metadata-baseline/);
  assert.match(docs,/security_assessment/);
  assert.doesNotMatch(docs,/fixes are under review|corrections are prepared/);
  for (const slug of ['the-mcp-trust-boundary','a-clean-scan-is-not-a-trust-decision']) {
    const article = await readFile(join(dist,'blog',slug,'index.html'),'utf8');
    assert.match(article,/27 October 2026 update: 0\.4\.2 is now published/);
  }
});

test('static package has no inline executables, install scripts, trackers or external assets', async () => {
  for (const file of htmlFiles) {
    const html = await readFile(file,'utf8');
    assert.doesNotMatch(html,/<script(?![^>]*src=)[^>]*>/i);
    assert.doesNotMatch(html,/\son\w+="/i);
    assert.doesNotMatch(html,/(?:src|rel="stylesheet" href)="https?:/i);
  }
  const pkg = JSON.parse(await readFile(join(root,'package.json'),'utf8'));
  assert.equal(pkg.dependencies,undefined);
  assert.equal(pkg.scripts.postinstall,undefined);
  const headers = await readFile(join(dist,'_headers'),'utf8');
  assert.match(headers,/script-src 'self'/);
  assert.match(headers,/frame-ancestors 'none'/);
  assert.doesNotMatch(headers,/unsafe-inline|unsafe-eval/);
});

test('the local fonts retain their licenses and motion remains finite with reduced-motion support', async () => {
  for (const name of ['mona-sans-latin.woff2','commit-mono-latin.woff2']) {
    const font = await readFile(join(dist,'assets/fonts',name));
    assert.equal(font.subarray(0,4).toString('ascii'),'wOF2');
  }
  const license = await readFile(join(dist,'assets/fonts/OFL.txt'),'utf8');
  assert.match(license,/SIL OPEN FONT LICENSE Version 1\.1/);
  assert.match(license,/Mona Sans/);
  assert.match(license,/Commit Mono/);
  const css = await readFile(join(dist,'assets/site.css'),'utf8');
  assert.match(css,/prefers-reduced-motion:\s*reduce/);
  assert.doesNotMatch(css,/\binfinite\b/);
  assert.doesNotMatch(css,/url\(["']?https?:/);
});

test('the homepage states the protection results together with what got through', async () => {
  const home = await readFile(join(dist,'index.html'),'utf8');
  for (const fact of ['180 of 197', '8 of 20', '92 of 29,049', '27 of 144', 'npx mcpsense@latest install', 'Prompt injection', 'Vulnerable dependencies', 'Poisoned MCP tools', 'Unsafe server code', 'Skills and agent files', 'Stolen secrets', 'Backdoors', 'Fraud']) assert.ok(home.includes(fact),fact);
  assert.equal((home.match(/class="missed"/g)||[]).length, 17 + 12);
  assert.doesNotMatch(home,/foolproof|unbreakable|100% (?:safe|secure)|nothing gets through/i);
});

test('every image and film file is real', async () => {
  const start = {'film.mp4':['ftyp',4],'film-poster.jpg':['\xff\xd8\xff',0],'share.png':['PNG',1],'icon-180.png':['PNG',1]};
  for (const [name,[bytes,at]] of Object.entries(start)) {
    const data = await readFile(join(dist,'assets',name));
    assert.equal(data.subarray(at,at+bytes.length).toString('latin1'),bytes,name);
    assert.ok(data.length < 25 * 1024 * 1024, name + ' is over the hosting limit for one file');
  }
});
