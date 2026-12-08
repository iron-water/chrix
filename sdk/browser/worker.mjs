// SPDX-License-Identifier: GPL-2.0-or-later
import {createKernel,encodeSnapshot,decodeSnapshot} from './vendor/web.mjs';
import {ImmutableDisk,PersistentDisk,digest,saveMachine,readMachine} from './opfs.mjs';
import {GuestChannel} from './control.mjs';
import {WaveCapture} from './media.mjs';
import {localRoutes} from './routes.mjs';

let vm=null,disk=null,channel=null,routes=null,capture=null,video=false,identity='',busy=false,closing=false,configured=1,decoder=new TextDecoder();
const need=(ok,msg)=>{if(!ok)throw new Error(msg);};
const send=(event,data)=>postMessage({event,data});
async function asset(info){need(/^[a-z0-9.-]+$/.test(info.name)&&/^[a-f0-9]{64}$/.test(info.sha256),'invalid local asset');const res=await fetch(new URL('./'+info.name,import.meta.url),{credentials:'omit',cache:'no-cache'});need(res.ok,'missing '+info.name);const b=new Uint8Array(await res.arrayBuffer());need(b.length===info.size&&await digest(b)===info.sha256,'mismatched '+info.name);return b;}
function proof(){const ex=vm?.kernel?.exports;need(ex?.chrix_web_abi?.()===0x43574201,'not the Chrix browser CPU');return {backend:configured>1?'chrix-web-smp':'chrix-web-up',retired:String(ex.chrix_web_retired()),devices:'console,read-only root,OPFS data,local vsock'+(video?',software framebuffer/evdev':'')+(capture?',virtual PCM':'') ,cpus:configured};}
async function boot({name,restore=false,cpus=1,distro='alpine',display=false,audio=false,localHttp=[]}){
  need(!vm&&!disk,'worker already owns a machine');need(typeof WebAssembly.Suspending==='function'&&typeof WebAssembly.promising==='function','browser lacks JSPI');need(self.isSecureContext&&navigator.storage?.getDirectory,'secure origin and OPFS required');
  need([1,2,4].includes(cpus),'supported CPU counts: one, two or four');const manifest=await (await fetch(new URL('./manifest.json',import.meta.url),{cache:'no-cache'})).json();const kernel=cpus>1?manifest.smp:manifest.kernel;need(kernel&&(cpus===1||self.crossOriginIsolated),'matching shared-memory kernel and isolated origin required');
  need(distro==='alpine'||distro==='debian','unknown distribution');const rootInfo=distro==='alpine'?manifest.root:manifest.debian;need(rootInfo,'this distribution was not included in the local runtime');
  const cpu=await asset(kernel),init=await asset(manifest.initrd),root=await asset(rootInfo),blank=await asset(manifest.blank);
  const mod=await WebAssembly.compile(cpu);need(WebAssembly.Module.exports(mod).some(x=>x.name==='chrix_web_abi')&&WebAssembly.Module.exports(mod).some(x=>x.name==='chrix_web_retired'),'Chrix CPU exports absent');
  need(typeof display==='boolean'&&typeof audio==='boolean','invalid device selection');video=display;capture=audio?new WaveCapture():null;routes=await localRoutes(localHttp);identity=[kernel.sha256,manifest.initrd.sha256,rootInfo.sha256,cpus,+display,+audio,routes?.identity||'offline'].join(':');configured=cpus;disk=await PersistentDisk.open(name,blank,rootInfo.sha256+':'+manifest.blank.sha256);
  try{
    const saved=restore?decodeSnapshot(await readMachine(disk.dir,identity)):undefined;
    vm=await createKernel({kernel:mod,initrd:init,cmdline:'console=hvc0 rdinit=/chrix-web-init'+(routes?' chrix.net=local':''),memoryMiB:cpus===1?128:256,memoryFallbackMiB:[],cpus,aslr:true,jit:false,vsock:true,net:routes?.backend,worker:false,restore:saved,
      display:display?{width:320,height:200}:false,sound:capture?{rate:44100,onChunk:c=>capture.append(c)}:false,
      disks:[new ImmutableDisk(root,rootInfo.sha256),disk],onOutput:bytes=>send('output',decoder.decode(bytes,{stream:true})),log:msg=>send('diagnostic',String(msg).slice(0,1000))});
    need(vm.kernel.cpus===cpus&&(cpus===1||vm.kernel.exports.chrix_web_smp?.()===1),'no silent single-CPU fallback');channel=new GuestChannel(vm.vsock);const thisVm=vm;vm.exited.then(r=>{let state;try{state=proof();}catch{}if(thisVm===vm){channel?.close();channel=null;routes?.revoke();routes=null;vm=null;disk?.close();disk=null;}send('exit',{code:r.code,kind:r.kind,reason:r.reason,proof:state});});return proof();
  }catch(e){if(vm)try{await vm.stop({code:1,reason:'Chrix startup failed'});}catch{}channel?.close();channel=null;disk?.close();disk=null;vm=null;throw e;}
}
self.onmessage=async({data:m})=>{
  const id=m?.id;if(!Number.isSafeInteger(id))return;
  try{let answer;
    if(m.op==='boot'){need(!busy,'worker busy');busy=true;try{answer=await boot(m);}finally{busy=false;}}
    else if(m.op==='write'){need(vm&&!closing&&typeof m.text==='string'&&m.text.length<=4096,'bad terminal input');vm.write(m.text);answer=true;}
    else if(m.op==='proof')answer=proof();
    else if(m.op==='run'||m.op==='read'||m.op==='create'||m.op==='transfer'){need(channel&&!closing&&!busy,'machine not available');answer=await channel[m.op](m);}
    else if(m.op==='cancel'){channel?.cancel(m.requestId);answer=true;}
    else if(m.op==='frame'){need(vm&&video,'software display not enabled');const mode=vm.display?.mode;if(mode)need(mode.width>0&&mode.height>0&&mode.width<=1920&&mode.height<=1080,'unsupported guest frame size');const f=vm.frame();if(f)need(f.width>0&&f.height>0&&f.width*f.height<=1920*1080&&f.data.length===4*f.width*f.height,'invalid frame');answer=f?{width:f.width,height:f.height,rgb:f.data}:null;}
    else if(m.op==='input'){need(vm&&video&&vm.evdev,'software input not enabled');const ev=m.value;need(Array.isArray(ev)&&ev.length===3,'invalid input');if(ev[0]==='key'||ev[0]==='button'){need(Number.isInteger(ev[1])&&ev[1]>=0&&ev[1]<=767&&typeof ev[2]==='boolean','invalid input code');answer=vm.evdev[ev[0]](ev[1],ev[2]);}else{need(ev[0]==='move'&&[ev[1],ev[2]].every(x=>Number.isInteger(x)&&Math.abs(x)<=2048),'invalid relative motion');answer=vm.evdev.move(ev[1],ev[2]);}}
    else if(m.op==='wav'){need(capture,'virtual PCM not enabled');answer=capture.wav();}
    else if(m.op==='revokeRoutes'){need(vm&&routes,'no local routes');routes.revoke();answer=true;}
    else if(m.op==='resize'){need(vm&&Number.isInteger(m.cols)&&m.cols>=1&&m.cols<=256&&Number.isInteger(m.rows)&&m.rows>=1&&m.rows<=128,'invalid terminal size');vm.resize(m.cols,m.rows);answer=true;}
    else if(m.op==='sync'){need(vm&&!busy,'not ready');answer=await vm.sync({timeout:15000});need(answer,'no durable disk flush');}
    else if(m.op==='snapshot'){need(vm&&!busy&&!closing&&!channel?.active,'not ready or guest operation active');busy=true;closing=true;const dir=disk.dir;let committed=false;
      try{await vm.snapshot({commitTimeoutMs:30000,commit:async(s,signal)=>{await saveMachine(dir,encodeSnapshot(s),identity,signal);committed=true;}});need(committed,'snapshot not committed');answer={committed:true};}finally{busy=false;closing=false;}}
    else if(m.op==='stop'){need(vm&&!busy,'machine not running');vm.write('/usr/local/lib/chrix/busybox poweroff -f\n');answer=true;}
    else throw new Error('unknown local operation');postMessage({id,answer});
  }catch(e){postMessage({id,error:String(e?.message??e)});}
};
