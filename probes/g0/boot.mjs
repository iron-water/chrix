// Disposable Node process, one pinned G0.1 kernel. No changes to the upstream checkout or host clock.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const [root, directory, mode] = process.argv.slice(2);
if (!['system','virtual'].includes(mode)) throw Error('clock mode');
const mod = file => pathToFileURL(resolve(root, 'js', file)).href;
let reads=0;
if (mode==='virtual') {
  // The upstream hot WASI import reads performance.now directly. Replace only guest clock reads,
  // including poll deadlines. Host timeouts, OS entropy and the event loop remain real.
  const {WasiHost}=await import(mod('core/wasi.ts'));
  const proto=WasiHost.prototype, imports=proto.imports;
  const now=id=>BigInt(++reads)*10000n+(id===0?1735689600000000000n:0n);
  proto.clockNs=function(id){return now(id);};
  proto.monotonicMs=function(){return Number(now(1))/1e6;};
  proto.imports=function(){const api=imports.call(this);api.clock_time_get=(id,_precision,ptr)=>{
    if(id>3) return 28; this.k.poller?.poll(); this.dv().setBigUint64(ptr,now(id),true); return 0;
  };return api;};
}
const {createKernel}=await import(mod('node.ts'));
const vm=await createKernel({kernel:readFileSync(resolve(directory,'unkernel.wasm')),initrd:readFileSync(resolve(directory,'base-test.cpio')),
  cmdline:'console=hvc0 rdinit=/usr/bin/abitest',cpus:1,memoryMiB:256});
const stream=(async()=>{for await(const chunk of vm.output) process.stdout.write(chunk);})();
const result=await vm.exited;await stream;
console.log(JSON.stringify({gate:'boot-exit',mode,reads,code:result.code,kind:result.kind}));
if(result.kind!=='halt'||result.code!==0||(mode==='virtual' && !reads))process.exitCode=1;
