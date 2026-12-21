#!/usr/bin/env node
function managesUpdate(args) {
  const command = args.find(a => !/^--no-update-check(?:=(?:true|false))?$/.test(a));
  return command === 'update' && !args.some(a => ['--plan-json','--help','-h'].includes(a));
}
// npx keeps packages in a temporary cache, so client settings must never point there.
function installsFromNpx(args, directory = __dirname) {
  return directory.replaceAll('\\','/').includes('/_npx/') && !args.some(a => ['--help','-h'].includes(a)) &&
    args.filter(a => !/^--no-update-check(?:=(?:true|false))?$/.test(a)).slice(0,2).join(' ') === 'mcp install';
}
function runCLI(args, runtime = require('./wasm.js').runWasm) {
  if (runtime === require('./wasm.js').runWasm && managesUpdate(args)) {
    return require('./manage.cjs').update(args);
  }
  if (installsFromNpx(args)) return Promise.resolve().then(() => require('./manage.cjs').installFromNpx(args));
  return runtime(args);
}
module.exports = { runCLI, managesUpdate, installsFromNpx };
if (require.main === module) {
  if (Number(process.versions.node.split('.')[0]) < 22) {
    console.error('MCPSense requires Node.js 22 or newer. Update Node.js, then retry.');
    process.exitCode = 2;
  } else {
    runCLI(process.argv.slice(2)).then(
      status => { process.exit(status); },
      error => { console.error('MCPSense runtime failed: ' + error.message); process.exit(2); }
    );
  }
}
