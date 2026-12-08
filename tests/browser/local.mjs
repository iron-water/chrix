// SPDX-License-Identifier: GPL-2.0-or-later
// Runs in a real browser renderer against the local-only Worker. No remote process execution.
import {BrowserMachine} from '/chrix.mjs';
const need=(ok,text)=>{if(!ok)throw new Error(text);};
const sleep=t=>new Promise(r=>setTimeout(r,t));
const m=new BrowserMachine();let output='',exit;const log=[];
m.addEventListener('output',e=>{output=(output+e.detail).slice(-256000);});m.addEventListener('diagnostic',e=>log.push(e.detail));m.addEventListener('exit',e=>exit=e.detail);
async function until(test,what,ms=60000){const end=Date.now()+ms;while(Date.now()<end){if(test())return;if(exit)throw new Error('unexpected exit while '+what+': '+JSON.stringify(exit));await sleep(30);}throw new Error('deadline: '+what);}
async function command(s,needle){const at=output.length;await m.write(s+'\n');await until(()=>output.slice(at).includes(needle),'guest output '+needle);return output.slice(at);}
const phase=Number(localStorage.getItem('chrix-test-phase')||'0'),name='acceptance',phases=JSON.parse(localStorage.getItem('chrix-test-results')||'[]');
const cpus=Number(new URLSearchParams(location.search).get('cpus')||1);
const distro=new URLSearchParams(location.search).get('distro')||'alpine';
const parallel=`CHRIX-SMP-PASS cpu=${Array.from({length:cpus},(_,i)=>i).join(',')} shared-counter=${50000*cpus} rendezvous=25`;
async function exercise(){
  if(phase===3){let rejected=false;try{await m.boot(name,{restore:true,cpus,distro});}catch(e){rejected=/generation|written|stamp|changed|snapshot/i.test(e.message);}need(rejected,'stale RAM accepted after the writable disk changed');phases.push({phase:'stale-snapshot-refused'});m.close();return {ok:true,phase,phases};}
  const p=await m.boot(name,{restore:phase===2,cpus,distro});need(p.backend===(cpus===1?'chrix-web-up':'chrix-web-smp')&&p.cpus===cpus,'wrong runtime');
  if(phase!==2)await until(()=>output.includes('CHRIX-WEB-READY'),'distribution prompt');
  if(phase===0){
    if(distro==='debian'){const id=await m.run('/usr/bin/dpkg-query',['-W','-f=${Version} ${Architecture}','dpkg']);need(id.code===0&&new TextDecoder().decode(id.stdout)==='1.22.22 arm64','real Debian package query');await command(". /etc/os-release; printf 'SOFTWARE:%s:%s\\n' \"$ID\" \"$VERSION_ID\"",'SOFTWARE:debian:13');}
    else await command("printf 'SOFTWARE:%s:%s\\n' \"$(cat /etc/alpine-release)\" \"$(uname -m)\"",'SOFTWARE:3.24.4:aarch64');
    if(cpus>1)await command('/usr/local/lib/chrix/parallel-check',parallel);
    const bytes=Uint8Array.from([0,255,4,13,10]);const arg=await m.run('/bin/sh',['-c','cat; printf "%s" "$1" >&2; exit 37','sh',"literal '$HOME' *"],{stdin:bytes,cwd:'/tmp'});
    need(arg.code===37&&arg.stdout.join()===bytes.join()&&new TextDecoder().decode(arg.stderr)==="literal '$HOME' *",'browser argv/stdin/stdout/stderr');
    await m.createFile('/root/from-sdk',bytes);need((await m.readFile('/root/from-sdk')).join()===bytes.join(),'browser binary round trip');let refused=false;try{await m.createFile('/root/from-sdk',Uint8Array.of(9));}catch{refused=true;}need(refused,'browser file overwritten');
    const large=Uint8Array.from({length:1048593},(_,i)=>(i*31+i>>>7)&255),blob=new Blob([large]);need(await m.uploadFile('/root/multiframe',blob)===large.length,'large upload');const same=await m.downloadFile('/root/multiframe');need(same.size===large.length&&new Uint8Array(await same.arrayBuffer()).every((v,i)=>v===large[i]),'large download');
    let collision=false;try{await m.uploadFile('/root/multiframe',bytes);}catch{collision=true;}need(collision,'overwrote a large file');const abort=new AbortController();let sinkAborted=false,parkRefused=false;
    try{await m.downloadFile('/root/multiframe',{signal:abort.signal,writable:new WritableStream({async write(){try{await m.snapshot();}catch{parkRefused=true;}abort.abort();},abort(){sinkAborted=true;}})});}catch{}need(sinkAborted&&parkRefused&&await m.uploadFile('/root/empty-transfer',new Uint8Array())===0,'cancel or snapshot during transfer');
    const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),150);let cancelled=false;try{await m.run('/bin/sleep',['40'],{signal:controller.signal});}catch(e){cancelled=e.name==='AbortError';}finally{clearTimeout(timer);}need(cancelled&&(await m.run('/bin/true')).code===0,'browser cancellation/channel reuse');
    await command("printf 'WAIT:%s\\n' foreground; sleep 30",'WAIT:foreground');await m.write('\x03');await sleep(100);await command("printf 'INTERRUPT:%s\\n' \"$?\"",'INTERRUPT:130');
    await command("printf saved-through-opfs > /root/persistent; sync; printf 'DISK-%s\\n' written",'DISK-written');
    await m.resize(100,32);await command("printf 'PTY-%s\\n' \"$(stty size)\"",'PTY-32 100');
    await m.stop();await until(()=>!!exit,'clean halt');need(exit.code===0&&BigInt(exit.proof.retired)>0n,'no Chrix retirement or halt');phases.push({phase:'cold-boot',literalArgv:true,binaryIO:true,cancelled,proof:exit.proof});
  }else if(phase===1){
    await command("printf 'FILE:%s\\n' \"$(cat /root/persistent)\"",'FILE:saved-through-opfs');
    await command("shell_state=live-not-on-disk; mkfifo /run/wake; (read v </run/wake; printf 'CHILD-RESPONSE:%s:%s\\n' \"$shell_state\" \"$v\") & saved_child=$!; printf 'ARMED:%s:%s\\n' $$ \"$shell_state\"",':live-not-on-disk');
    const pid=output.match(/ARMED:(\d+):live-not-on-disk/);need(pid,'PID not reported');localStorage.setItem('chrix-saved-pid',pid[1]);
    const s=await m.snapshot();need(s.committed===true,'snapshot not committed');phases.push({phase:'persisted-disk-and-park',pid:pid[1]});
  }else{
    need((await m.readFile('/root/from-sdk')).join()==='0,255,4,13,10'&&(await m.run('/bin/true')).code===0,'new worker did not rebind guest RPC');
    const pid=localStorage.getItem('chrix-saved-pid');await command("printf 'RESUMED:%s:%s\\n' $$ \"$shell_state\"",'RESUMED:'+pid+':live-not-on-disk');
    await command("printf 'fresh-byte\\n' > /run/wake; wait \"$saved_child\"",'CHILD-RESPONSE:live-not-on-disk:fresh-byte');
    if(cpus>1)await command('/usr/local/lib/chrix/parallel-check',parallel);
    await command("printf 'AFTER:%s\\n' \"$(cat /root/persistent)\"",'AFTER:saved-through-opfs');await m.createFile('/root/post-restore',Uint8Array.of(37));await command("sync; printf 'STALE-%s\\n' disk",'STALE-disk');const proof=await m.proof();need(BigInt(proof.retired)>0n,'no restored guest execution');await m.stop();await until(()=>!!exit,'restored halt');need(exit.code===0,'normal restored halt');phases.push({phase:'new-worker-hot-restore',pid,proof});
  }
  m.close();localStorage.setItem('chrix-test-results',JSON.stringify(phases));return {ok:true,phase,phases,tail:output.slice(-900)};
}
let report;try{report=await exercise();}catch(e){report={ok:false,phase,error:String(e?.stack??e),output:output.slice(-1800),log:log.slice(-7),exit};m.close();}
const q=new URLSearchParams(location.search);await fetch('/receipt/'+q.get('id'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(report)});
if(report.ok&&phase<3){localStorage.setItem('chrix-test-phase',String(phase+1));location.reload();}
