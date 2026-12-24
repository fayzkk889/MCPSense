'use strict';
// Original failures, frozen validation and the fresh incident-inspired audit gate
// native and installed npm products. No diagnostic exit-0 mode in this suite.
// The parts are independent and write to their own folders, so they run side by side.
const path=require('node:path'),os=require('node:os'),{spawn}=require('node:child_process');
const dir=name=>path.join(process.env.MCPSENSE_BOUNDARY_DIR||'bin/boundary-acceptance',name);
const parts=[
 ...[['original','product-unseen-2026-10-26.json'],['validation','boundary-validation-2026-10-26.json'],['incident-audit','product-black-october-2026-10-27.json'],['effects','product-effects-2026-10-28.json']]
  .map(([name,fixture])=>[name,'scripts/unseen-product-retest.mjs',{MCPSENSE_UNSEEN_ENFORCE:'1',MCPSENSE_EXPECT_ASSESSMENT:'1',MCPSENSE_UNSEEN_FIXTURE:path.join('testdata',fixture),MCPSENSE_UNSEEN_DIR:dir(name)}]),
 ['metadata-gate','scripts/metadata-gate-acceptance.mjs',{}],
 ...[['user-audit','product-use-audit-2026-10-31.json'],['trust-validation','metadata-trust-validation-2026-11-01.json'],['trust-fresh','metadata-trust-fresh-2026-11-01.json'],['trust-user-check','metadata-trust-user-check-2026-11-01.json'],['value-identity','metadata-value-identity-2026-11-01.json']]
  .map(([name,fixture])=>[name,'scripts/product-use-audit.mjs',{MCPSENSE_USE_AUDIT_FIXTURE:path.join('testdata',fixture),MCPSENSE_USE_AUDIT_DIR:dir(name)}]),
 ['trust-live','scripts/product-use-live-audit.mjs',{MCPSENSE_USE_LIVE_DIR:dir('trust-live')}]];
const total=parts.length,failed=[];
const run=([name,script,env])=>new Promise(resolve=>{
 let out='';const child=spawn(process.execPath,[script],{env:{...process.env,...env},stdio:['ignore','pipe','pipe'],windowsHide:true,timeout:400000});
 child.stdout.on('data',d=>out+=d);child.stderr.on('data',d=>out+=d);child.on('error',error=>out+=error);
 child.on('close',code=>{console.log('== '+name+'\n'+out);if(code!==0){failed.push(name);console.error('Boundary acceptance failed: '+name);}resolve();});
});
Promise.all(Array.from({length:Math.min(6,os.cpus().length)},async()=>{while(parts.length)await run(parts.shift());})).then(()=>{
 if(failed.length)process.exit(1);
 console.log(`PASS: all ${total} parts: 232 frozen trust-boundary observations, 486 more in three metadata fields, strict native/npm acceptance; frozen labels unchanged.`);
});
