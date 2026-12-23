#!/usr/bin/env node
function managesUpdate(args) {
  const command = args.find(a => !/^--no-update-check(?:=(?:true|false))?$/.test(a));
  return command === 'update' && !args.some(a => ['--plan-json','--help','-h'].includes(a));
}
// npx keeps packages in a temporary cache, so client settings must never point there.
function installsFromNpx(args, directory = __dirname) {
  return directory.replaceAll('\\','/').includes('/_npx/') && !args.some(a => ['--help','-h'].includes(a)) &&
    args.filter(a => !/^--no-update-check(?:=(?:true|false))?$/.test(a)).slice(0,2).join(' ').replace(/^install\b.*/, 'mcp install') === 'mcp install';
}
function usesInstalled(args, directory = __dirname) {
  return directory.replaceAll('\\','/').includes('/_npx/') && ['status','uninstall'].includes(args[0]) && !args.some(a => ['--help','-h'].includes(a));
}
function runCLI(args, runtime = require('./wasm.js').runWasm) {
  if (runtime === require('./wasm.js').runWasm && managesUpdate(args)) {
    return require('./manage.cjs').update(args);
  }
  if (installsFromNpx(args)) return Promise.resolve().then(() => require('./manage.cjs').installFromNpx(args));
  if (usesInstalled(args)) return Promise.resolve().then(() => require('./manage.cjs').useInstalled(args)).then(status => status ?? runtime(args));
  return runtime(args);
}
// On Windows process.exit waits for a pending read of standard input. When a
// protected server stops first, its app still holds that input open, so the app
// would wait for its full connection timeout instead of seeing the server end.
function finish(status, args, proc = process) {
  if (proc.platform === 'win32' && args[0] === 'guard' && args[1] === 'run' && args.includes('--')) proc.kill(proc.pid, 'SIGKILL');
  else proc.exit(status);
}
module.exports = { finish, runCLI, managesUpdate, installsFromNpx, usesInstalled };
if (require.main === module) {
  if (Number(process.versions.node.split('.')[0]) < 22) {
    console.error('MCPSense requires Node.js 22 or newer. Update Node.js, then retry.');
    process.exitCode = 2;
  } else {
    runCLI(process.argv.slice(2)).then(
      status => { finish(status, process.argv.slice(2)); },
      error => { console.error('MCPSense runtime failed: ' + error.message); finish(2, process.argv.slice(2)); }
    );
  }
}
