// SPDX-License-Identifier: GPL-2.0-or-later
// Use the Chrix SMP Wasm software CPU (not Node on behalf of the guest, not
// reference kwemu) to execute the actual guest Go compiler and its children.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {GuestChannel} from '../../sdk/browser/control.mjs';
const [assets,staticPin,bundle,bundlePin,kit,kitPin,output,seconds='10800',cpuCount='2']=process.argv.slice(2);const maxSeconds=Number(seconds),cpus=Number(cpuCount);assert.ok([2,4].includes(cpus)&&Number.isInteger(maxSeconds)&&maxSeconds>=120&&maxSeconds<=21600);const hash=b=>createHash('sha256').update(b).digest('hex');
const fileHash=async p=>{const h=createHash('sha256');for await(const b of fs.createReadStream(p))h.update(b);return h.digest('hex');};
const repo=fileURLToPath(new URL('../../',import.meta.url));const raw=fs.readFileSync(join(assets,'local-inventory.json'));assert.equal(hash(raw),staticPin);const inv=JSON.parse(raw);for(const [n,h] of Object.entries(inv))assert.equal(await fileHash(join(assets,n)),h,n);
const br=fs.readFileSync(join(bundle,'inventory.json'));assert.equal(hash(br),bundlePin);const bi=JSON.parse(br),base=JSON.parse(fs.readFileSync(join(bundle,'assets/manifest.json')));const graw=fs.readFileSync(kit);assert.equal(hash(graw),kitPin);const g=JSON.parse(graw);assert.equal(g.RootSha,base.RootSha);assert.equal(g.InitrdSha,base.InitrdSha);const lower=resolve(dirname(kit),g.Root),template=resolve(dirname(kit),g.Blank);assert.equal(await fileHash(lower),g.RootSha);assert.equal(await fileHash(template),g.BlankSha);
const manifest=JSON.parse(fs.readFileSync(join(assets,'manifest.json')));const kernel=await WebAssembly.compile(fs.readFileSync(join(assets,manifest.smp.name)));assert.ok(WebAssembly.Module.exports(kernel).some(e=>e.name==='chrix_web_smp'));
const host=await import(pathToFileURL(resolve(assets,'vendor/node.mjs')).href);fs.mkdirSync(output,{recursive:true});const d=fs.mkdtempSync(join(resolve(output),'portable-go-'));console.log('Evidence:',d);
function archive(files){let parts=[],n=0;const append=b=>{parts.push(b);n+=b.length;};const pad=width=>append(Buffer.alloc((width-n%width)%width));let ino=0;
  for(const [name,mode,data] of [...files,['TRAILER!!!',0,Buffer.alloc(0)]]){const nm=Buffer.from(name+'\0');append(Buffer.from('070701'+[++ino,mode,0,0,1,0,data.length,0,0,0,0,nm.length,0].map(x=>x.toString(16).padStart(8,'0')).join('')));append(nm);pad(4);append(data);pad(4);}pad(512);return Buffer.concat(parts);}
const cpioOrig=fs.readFileSync(join(bundle,'assets',base.Initrd));assert.equal(hash(cpioOrig),bi['assets/'+base.Initrd]);const fallback=fs.readFileSync(join(assets,manifest.initrd.name));const look=n=>{const key=Buffer.from(n+'\0');for(let pos=fallback.indexOf(key);pos>=0;pos=fallback.indexOf(key,pos+1)){const h=pos-110;if(h<0||fallback.subarray(h,h+6).toString()!=='070701')continue;const sz=parseInt(fallback.subarray(h+54,h+62).toString(),16);const at=(pos+key.length+3)&~3;return fallback.subarray(at,at+sz);}throw new Error('no trusted archive entry: '+n);};
const init=`#!/bin/busybox sh
set -eu
b=/bin/busybox
$b mount -t devtmpfs devtmpfs /dev
exec </dev/hvc0 >/dev/hvc0 2>&1
$b mount -t proc proc /proc
$b mount -t sysfs sysfs /sys
$b mount -t squashfs -o ro /dev/wda /lower
$b mount -t ext4 /dev/wdb /persist
$b mount -t overlay overlay -o lowerdir=/lower,upperdir=/persist/upper,workdir=/persist/work /newroot
$b mkdir -p /newroot/run /newroot/root /newroot/usr/local/lib/chrix
$b cp /chrix-web-agent /newroot/usr/local/lib/chrix/web-agent
$b cp /bin/busybox /newroot/usr/local/lib/chrix/busybox
$b cp /go-init /newroot/usr/local/lib/chrix/go-init
for x in dev proc sys;do $b mount --move /$x /newroot/$x;done
exec $b switch_root /newroot /usr/local/lib/chrix/go-init
`;
const shell=`#!/bin/sh
export PATH=/usr/lib/go-1.26/bin:/usr/bin:/bin HOME=/root
mkdir -p /dev/pts;mount -t devpts devpts /dev/pts;cd /root
/usr/local/lib/chrix/web-agent &
echo PORTABLE-GO-READY
/usr/bin/setsid /bin/sh -c 'exec </dev/hvc0 >/dev/hvc0 2>&1; exec /bin/sh -i'
sync;exec /usr/local/lib/chrix/busybox poweroff -f
`;
const initrd=Buffer.concat([cpioOrig,archive([['portable-init',0o100755,Buffer.from(init)],['go-init',0o100755,Buffer.from(shell)],['chrix-web-agent',0o100755,look('chrix-web-agent')]])]);const upper=join(d,'upper.ext4');fs.copyFileSync(template,upper,fs.constants.COPYFILE_EXCL);const files=[];
function disk(p,ro){const fd=fs.openSync(p,ro?'r':'r+'),size=fs.fstatSync(fd).size;files.push(fd);return {size,readOnly:ro,flags:ro?1:2,read(off,vs){for(const v of vs){assert.ok(Number.isSafeInteger(off)&&off>=0&&v.length<=size-off);assert.equal(fs.readSync(fd,v,0,v.length,off),v.length);off+=v.length;}},write(off,vs){assert.ok(!ro);for(const v of vs){assert.ok(Number.isSafeInteger(off)&&off>=0&&v.length<=size-off);assert.equal(fs.writeSync(fd,v,0,v.length,off),v.length);off+=v.length;}},flush(){if(!ro)fs.fsyncSync(fd);}};}
const log=fs.openSync(join(d,'guest.log'),'wx');let vm,chan,buffer='',finished=false,report={route:'chrix-wasm-node-smp',cpus,inputDisk:g.BlankSha,inventory:staticPin,goCache:'initially empty; not seeded'};const t0=Date.now();
try{vm=await host.createKernel({kernel,initrd,cmdline:'console=hvc0 rdinit=/portable-init',cpus,memoryMiB:cpus===4?1024:768,memoryFallbackMiB:[],vsock:true,jit:false,aslr:true,disks:[disk(lower,true),disk(upper,false)],onOutput:b=>{fs.writeSync(log,b);buffer=(buffer+Buffer.from(b)).slice(-64000);},log:()=>{}});assert.equal(vm.kernel.exports.chrix_web_smp(),1);assert.equal(vm.kernel.cpus,cpus);chan=new GuestChannel(vm.vsock);
  async function wait(text,seconds){const until=Date.now()+seconds*1000;while(!buffer.includes(text)){assert.ok(Date.now()<until,'timeout '+text+': '+buffer.slice(-600));await delay(250);}}
  await wait('PORTABLE-GO-READY',90);let seq=0;const run=(p,args)=>chan.run({id:++seq,path:p,args,cwd:'/root',stdin:new Uint8Array(),seconds:120});assert.equal((await run('/bin/mkdir',['/root/project'])).code,0);
  const sources={'go.mod':'module chrix.invalid/cold\n\ngo 1.26\n','main.go':'package main\nimport "fmt"\nfunc answer(n int) int{return n*7}\nfunc main(){fmt.Printf("software-result=%d\\n",answer(6))}\n','main_test.go':'package main\nimport "testing"\nfunc TestAnswer(t *testing.T){if answer(6)!=42||answer(0)!=0{t.Fatal("wrong")}}\n'};
  const task=`#!/bin/sh\nset -eu;cd /root/project;export PATH=/usr/lib/go-1.26/bin:/usr/bin:/bin GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off CGO_ENABLED=0 GOMAXPROCS=${cpus} GOCACHE=/root/project/cache GOMODCACHE=/root/project/modules;mkdir "$GOCACHE" "$GOMODCACHE";test -z "$(ls -A "$GOCACHE")";test -z "$(ls -A "$GOMODCACHE")";test ! -e /sys/class/net/eth0;echo PORTABLE-EMPTY-CACHE;go version;go build -p=${cpus} -trimpath -v -o app .;test "$(./app)" = software-result=42;./app;go test -p=${cpus} -trimpath -count=1 -v .;echo PORTABLE-COLD-GO-PASS\n`;
  for(const [n,data] of Object.entries({...sources,'task.sh':task}))await chan.create({id:++seq,path:'/root/project/'+n,bytes:new TextEncoder().encode(data)});
  vm.write('/bin/sh /root/project/task.sh; printf "COLD-WORKLOAD-EXIT:%d\\n" $?\n');await wait('PORTABLE-EMPTY-CACHE',120);let deadline=Date.now()+maxSeconds*1000,prev='';while(!/COLD-WORKLOAD-EXIT:\d+/.test(buffer)){assert.ok(Date.now()<deadline,'cold Go deadline');const last=buffer.trim().split(/\r?\n/).at(-1);if(last!==prev){console.log('Go:',last);prev=last;}await delay(5000);}
  assert.match(buffer,/COLD-WORKLOAD-EXIT:0/);assert.match(buffer,/software-result=42/);assert.match(buffer,/--- PASS: TestAnswer/);assert.match(buffer,/PORTABLE-COLD-GO-PASS/);assert.equal(new TextDecoder().decode((await run('/root/project/app',[])).stdout),'software-result=42\n');report.buildTestPassed=true;report.buildTestSec=(Date.now()-t0)/1000;
  assert.equal((await run('/bin/sync',[])).code,0);vm.write('/usr/local/lib/chrix/busybox poweroff -f\n');let timer;try{const halt=await Promise.race([vm.exited,new Promise((_,no)=>timer=setTimeout(()=>no(Error('guest did not shut down')),30000))]);assert.equal(halt.code,0);assert.equal(halt.kind,'halt');report.normalShutdown=true;}finally{clearTimeout(timer);}finished=true;report.passed=true;
}catch(e){report.passed=false;report.error=String(e);throw e;}finally{if(!finished&&vm)await vm.stop({code:1,reason:'test stopped'}).catch(()=>{});chan?.close();for(const fd of files)fs.closeSync(fd);fs.closeSync(log);report.elapsedSec=(Date.now()-t0)/1000;fs.writeFileSync(join(d,'report.json'),JSON.stringify(report,null,2)+'\n');}
