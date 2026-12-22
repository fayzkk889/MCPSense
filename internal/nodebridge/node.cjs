'use strict';
// Trusted host adapters only. Detection, limits, protocol parsing, reporting and
// permission decisions stay in the same Go engine used by native installations.
const fs = require('fs');
const path = require('path');
const dns = require('dns');
const net = require('net');
const http = require('http');
const https = require('https');
const {spawn} = require('child_process');

// windowsLaunch finds a command the way AI apps do on Windows, where npx, uvx
// and most installed tools are .cmd scripts that only cmd.exe can start. Real
// programs still start directly. Arguments are quoted for the program and for
// cmd.exe, so they reach the script unchanged. The current folder is never searched, so a project cannot plant its own npx.
function windowsLaunch(parts, env, exists = file => {try {return fs.statSync(file).isFile();} catch {return false;}}) {
  const direct = {file: parts[0], args: parts.slice(1), options: {}};
  const value = name => {const key = Object.keys(env).find(k => k.toUpperCase() === name); return key ? env[key] : '';};
  const extensions = (value('PATHEXT') || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean);
  const named = /[\\/]/.test(parts[0]);
  const folders = named ? [''] : value('PATH').split(';').map(f => f.replace(/^"|"$/g, '')).filter(f => path.win32.isAbsolute(f));
  const endings = path.win32.extname(parts[0]) ? ['', ...extensions] : extensions;
  let found = '';
  for (const folder of folders) {
    for (const ending of endings) {
      const file = (folder ? path.win32.join(folder, parts[0]) : parts[0]) + ending;
      if (exists(file)) {found = file; break;}
    }
    if (found) break;
  }
  if (!/\.(cmd|bat)$/i.test(found)) return found ? {...direct, file: found} : direct;
  if (parts.some(p => /[\r\n]/.test(p))) throw Error('a script argument cannot contain a line break');
  const meta = /([()\][%!^"`<>&|;, *?])/g;
  // The script expands its arguments and cmd.exe reads them again. Quoted text
  // survives that, unless an argument has a quote of its own.
  const nested = parts.slice(1).some(p => p.includes('"'));
  const quote = arg => {
    let text = '"' + arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, '$1$1') + '"';
    text = text.replace(meta, '^$1');
    return nested ? text.replace(meta, '^$1') : text;
  };
  const line = [path.win32.normalize(found).replace(meta, '^$1'), ...parts.slice(1).map(quote)].join(' ');
  return {file: path.win32.join(value('SYSTEMROOT') || 'C:\\Windows', 'System32', 'cmd.exe'),
    args: ['/d', '/s', '/c', '"' + line + '"'], options: {windowsVerbatimArguments: true}};
}

// The error names Go's runtime knows. Any other name crashes the whole process,
// and Windows does report others, such as UNKNOWN for a file that another
// process is replacing at that moment.
const goErrors = new Set((
  'EPERM ENOENT ESRCH EINTR EIO ENXIO E2BIG ENOEXEC EBADF ECHILD EAGAIN ENOMEM EACCES EFAULT EBUSY EEXIST ' +
  'EXDEV ENODEV ENOTDIR EISDIR EINVAL ENFILE EMFILE ENOTTY EFBIG ENOSPC ESPIPE EROFS EMLINK EPIPE ' +
  'ENAMETOOLONG ENOSYS EDQUOT EDOM ERANGE EDEADLK ENOLCK ENOTEMPTY ELOOP ENOMSG EIDRM ECHRNG EL2NSYNC EL3HLT ' +
  'EL3RST ELNRNG EUNATCH ENOCSI EL2HLT EBADE EBADR EXFULL ENOANO EBADRQC EBADSLT EDEADLOCK EBFONT ENOSTR ' +
  'ENODATA ETIME ENOSR ENONET ENOPKG EREMOTE ENOLINK EADV ESRMNT ECOMM EPROTO EMULTIHOP EDOTDOT EBADMSG ' +
  'EOVERFLOW ENOTUNIQ EBADFD EREMCHG ELIBACC ELIBBAD ELIBSCN ELIBMAX ELIBEXEC EILSEQ EUSERS ENOTSOCK ' +
  'EDESTADDRREQ EMSGSIZE EPROTOTYPE ENOPROTOOPT EPROTONOSUPPORT ESOCKTNOSUPPORT EOPNOTSUPP EPFNOSUPPORT ' +
  'EAFNOSUPPORT EADDRINUSE EADDRNOTAVAIL ENETDOWN ENETUNREACH ENETRESET ECONNABORTED ECONNRESET ENOBUFS ' +
  'EISCONN ENOTCONN ESHUTDOWN ETOOMANYREFS ETIMEDOUT ECONNREFUSED EHOSTDOWN EHOSTUNREACH EALREADY ' +
  'EINPROGRESS ESTALE ENOTSUP ENOMEDIUM ECANCELED ELBIN EFTYPE ENMFILE EPROCLIM ENOSHARE ECASECLASH ' +
  'EWOULDBLOCK').split(' '));
const fileCalls = ['chmod','chown','close','fchmod','fchown','fstat','fsync','ftruncate','lchown','link','lstat','mkdir','open','read',
  'readdir','readlink','rename','rmdir','stat','symlink','truncate','unlink','utimes','write'];
function steady(api, platform = process.platform) {
  const busy = (name, code) => platform === 'win32' && ['open','rename','unlink','stat','lstat'].includes(name) &&
    (code === 'UNKNOWN' || code === 'EBUSY' || name === 'rename' && (code === 'EPERM' || code === 'EACCES'));
  const out = {...api};
  for (const name of fileCalls) {
    out[name] = (...args) => {
      const callback = args.pop(); let tries = 0;
      const attempt = () => api[name](...args, (error, ...values) => {
        if (error && busy(name, error.code) && tries < 6) return setTimeout(attempt, 5 * 2 ** tries++);
        if (error && name === 'read' && error.code === 'EOF') return callback(null, 0, args[1]);
        if (error && !goErrors.has(error.code)) error = Object.assign(Error(error.message), {code:'EIO'});
        callback(error, ...values);
      });
      attempt();
    };
  }
  return out;
}

function filesystem() { return steady(directories()); }
function directories() {
  if (process.platform !== 'win32' || fs.constants.O_DIRECTORY !== undefined) return fs;
  // Go 1.27 requests O_DIRECTORY for directory walks. Node on Windows omits
  // that flag. Emulate its type check against the opened descriptor, without
  // weakening it into a regular-file open or racing a path-based stat.
  const directoryFlag = 0x10000000;
  return {...fs, constants:{...fs.constants,O_DIRECTORY:directoryFlag},
    open(file, flags, mode, callback) {
      if (!(flags & directoryFlag)) return fs.open(file,flags,mode,callback);
      fs.open(file,flags & ~directoryFlag,mode,(error,fd)=>{
        if (error) return callback(error);
        fs.fstat(fd,(error,stat)=>{
          if (!error && stat.isDirectory()) return callback(null,fd);
          fs.close(fd,()=>callback(error || Object.assign(Error('not a directory'),{code:'ENOTDIR'})));
        });
      });
    }
  };
}

function createHost() {
  let next = 1, signalHandler;
  const streams = new Map(), processes = new Map(), requests = new Set(), cleanup = new Set();
  const settle = callback => {
    let done = false;
    return (error, value) => {if (done) return false; done = true; callback(error ? 'operation failed' : null, value); return true;};
  };
  function stream(readable, close) {
    const id = next++;
    const state = {readable, close, error: false, ended: false, pending: null};
    readable.pause();
    readable.on('error', () => {state.error = true; if (state.pending) state.pending();});
    readable.on('end', () => {state.ended = true; if (state.pending) state.pending();});
    readable.on('close', () => {if (!readable.readableEnded) state.error = true; if (state.pending) state.pending();});
    streams.set(id, state); return id;
  }
  function closeStream(id) {
    const state = streams.get(id); if (!state) return;
    streams.delete(id); state.error = true;
    if (state.pending) state.pending();
    state.readable.destroy(); if (state.close) state.close();
  }
  function closeProcess(id) {
    const child = processes.get(id); if (!child) return;
    processes.delete(id); child.stdin.destroy(); child.stdout.destroy(); child.stderr?.destroy();
    if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
    if (process.platform === 'win32') {
      const promise = new Promise(resolve => {
        const killer = spawn(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe'), ['/PID', String(child.pid), '/T', '/F'], {shell:false, windowsHide:true, stdio:'ignore'});
        const timer = setTimeout(() => {killer.kill(); child.kill(); resolve();}, 2000);
        killer.once('error', () => {clearTimeout(timer); child.kill(); resolve();});
        killer.once('close', () => {clearTimeout(timer); child.kill(); resolve();});
      });
      cleanup.add(promise); promise.finally(() => cleanup.delete(promise));
    } else {
      try {process.kill(-child.pid, 'SIGKILL');} catch {child.kill();}
    }
  }
  function onSignal() {if (signalHandler) signalHandler();}
  const host = {
    sourceHash: require('crypto').createHash('sha256').update(fs.readFileSync(__filename)).digest('hex'),
    platform: process.platform,
    absolute: value => path.resolve(value), dirname: value => path.dirname(value), basename: value => path.basename(value),
    realpath: value => fs.realpathSync.native(value), relative: (base, value) => path.relative(base, value),
    mkdir(value, mode, callback) {const done = settle(callback); fs.mkdir(value, {recursive:true, mode}, error => done(error, true)); return () => done(true, null);},
    setSignalHandler(handler) {signalHandler = handler; process.on('SIGINT', onSignal); process.on('SIGTERM', onSignal);},
    clearSignalHandler() {signalHandler = null; process.removeListener('SIGINT', onSignal); process.removeListener('SIGTERM', onSignal);},
    lookup(name, callback) {
      const done = settle(callback);
      dns.lookup(name, {all:true, verbatim:true}, (error, values) => {
        if (error || !values.length || values.length > 64) return done(true, null);
        done(null, JSON.stringify(values.map(value => value.address)));
      });
      return () => done(true, null);
    },
    request(address, method, headerJSON, bytes, ipJSON, callback) {
      const done = settle(callback); let req, agent;
      try {
        const url = new URL(address), ips = JSON.parse(ipJSON), headers = JSON.parse(headerJSON);
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || !ips.length || ips.length > 64 || ips.some(ip => !net.isIP(ip)) || bytes.length > (4 << 20)) throw Error('invalid request');
        const module = url.protocol === 'https:' ? https : http;
        // A private Agent avoids global/environment proxy configuration. Node's
        // HTTP core does not follow redirects; the Go client decides that.
        agent = new module.Agent({keepAlive:false, proxyEnv:{}});
        const lookup = (_name, options, cb) => {
          const matches = ips.filter(ip => !options.family || net.isIP(ip) === options.family);
          if (!matches.length) return cb(Error('no permitted address'));
          if (options.all) cb(null, matches.map(address => ({address, family:net.isIP(address)})));
          else cb(null, matches[0], net.isIP(matches[0]));
        };
        req = module.request(url, {method, headers, agent, lookup, maxHeaderSize:64<<10}, response => {
          const id = stream(response, () => {req.destroy(); agent.destroy(); requests.delete(req);});
          done(null, {id, status:response.statusCode, headers:JSON.stringify(response.rawHeaders)});
        });
        requests.add(req);
        req.once('error', () => {requests.delete(req); agent.destroy(); done(true, null);});
        req.end(Buffer.from(bytes));
      } catch {if (agent) agent.destroy(); done(true, null);}
      return () => {if (req) {requests.delete(req); req.destroy();} if (agent) agent.destroy(); done(true, null);};
    },
    read(id, size, callback) {
      const done = settle(callback), state = streams.get(id);
      if (!state || state.pending || !Number.isInteger(size) || size < 1 || size > (64 << 10)) {done(true, null); return () => {};}
      let stopped = false;
      function finish(error, value) {
        if (stopped) return; stopped = true;
        state.pending = null; state.readable.removeListener('readable', check); done(error, value);
      }
      function check() {
        if (state.error) return finish(true, null);
        const count = Math.min(size, state.readable.readableLength);
        if (count) {const bytes = state.readable.read(count); if (bytes) return finish(null, bytes);}
        // Reading exactly the last buffered bytes can defer Node's end event
        // until another read is attempted. Drive that transition without
        // consuming bytes that belong to a later bounded Go read.
        if (!count) state.readable.read(0);
        if (state.ended || state.readable.readableEnded) finish(null, new Uint8Array());
      }
      state.pending = check; state.readable.on('readable', check); check();
      return () => {finish(true, null); closeStream(id);};
    },
    closeStream,
    startProcess(parts, callback) { return this.startProcessEnv(parts, null, callback); },
    // env, when given, is the complete child environment ("NAME=value" strings)
    // and the child's stderr is passed through for client logs (guard mode).
    startProcessEnv(parts, env, callback) {
      const done = settle(callback); let child, id;
      try {
        if (!Array.isArray(parts) || !parts.length || parts.length > 1024 || parts.some(p => typeof p !== 'string' || p.includes('\0'))) throw Error('invalid argv');
        let childEnv;
        if (env !== null && env !== undefined) {
          if (!Array.isArray(env) || env.length > 4096) throw Error('invalid env');
          childEnv = {};
          for (const entry of env) {
            const at = typeof entry === 'string' ? entry.indexOf('=') : -1;
            if (at < 1 || entry.includes('\0')) throw Error('invalid env');
            childEnv[entry.slice(0, at)] = entry.slice(at + 1);
          }
        }
        const guarded = childEnv !== undefined;
        const launch = guarded && process.platform === 'win32' ? windowsLaunch(parts, childEnv) : {file: parts[0], args: parts.slice(1), options: {}};
        child = spawn(launch.file, launch.args, {...launch.options, shell:false, windowsHide:true, detached:process.platform!=='win32', env:childEnv, stdio:['pipe','pipe', guarded ? 'inherit' : 'pipe']});
        id = next++; processes.set(id, child);
        const output = stream(child.stdout);
        if (child.stderr) child.stderr.on('data', () => {}); // drain without retaining or exporting server logs
        child.stdin.on('error', () => {});
        child.once('error', () => {closeStream(output); processes.delete(id); done(true, null);});
        child.once('spawn', () => done(null, {id, stream:output}));
      } catch {done(true, null);}
      return () => {if (id) closeProcess(id); done(true, null);};
    },
    write(id, bytes, callback) {
      const done = settle(callback), child = processes.get(id);
      if (!child || bytes.length > (4 << 20)) {done(true, null); return () => {};}
      child.stdin.write(Buffer.from(bytes), error => done(error, true));
      return () => {closeProcess(id); done(true, null);};
    },
    closeInput(id) {const child = processes.get(id); if (child) child.stdin.end();},
    closeProcess,
    async closeAll() {
      host.clearSignalHandler();
      for (const id of [...streams.keys()]) closeStream(id);
      for (const id of [...processes.keys()]) closeProcess(id);
      for (const req of requests) req.destroy(); requests.clear();
      await Promise.allSettled([...cleanup]);
    }
  };
  return host;
}
module.exports = {createHost,filesystem,windowsLaunch,steady};
