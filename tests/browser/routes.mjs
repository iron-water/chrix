// SPDX-License-Identifier: GPL-2.0-or-later
import {BrowserMachine} from '/chrix.mjs';
const vm=new BrowserMachine(),q=new URLSearchParams(location.search);let exit,out='',report;
const need=(ok,why)=>{if(!ok)throw new Error(why);};vm.addEventListener('output',e=>out=(out+e.detail).slice(-16000));vm.addEventListener('exit',e=>exit=e.detail);
try{
  const body=new TextEncoder().encode('local Chrix bytes\n'),host='fixture.chrix.test';await vm.boot('offline-route',{cpus:Number(q.get('cpus')),localHttp:[{host,path:'/v1/data',body}]});
  const get=path=>vm.run('/bin/busybox',['wget','-q','-T','4','-O','-','http://'+host+path],{timeout:12});const r=await get('/v1/data');need(r.code===0&&r.stdout.join()===body.join(),'guest did not receive the allowed bytes');
  const miss=await get('/absent');need(miss.code!==0&&miss.stdout.length===0,'unknown path was not refused');await vm.revokeRoutes();const revoked=await get('/v1/data');need(revoked.code!==0&&revoked.stdout.length===0,'revoked route still delivered bytes');
  need((await vm.run('/bin/true')).code===0,'control channel affected by revocation');
  const file=Uint8Array.of(0,255,60,9,82,10),http=vm.openHttp(18083);await vm.createFile('/tmp/guest.bin',file);
  const apk=await fetch('/fixture/'+q.get('id')+'.apk');need(apk.ok,'pinned local package unavailable');await vm.createFile('/tmp/darkhttpd.apk',new Uint8Array(await apk.arrayBuffer()));
  const installed=await vm.run('/sbin/apk',['--no-network','add','/tmp/darkhttpd.apk']);need(installed.code===0,'guest apk did not install signed package: '+new TextDecoder().decode(installed.stderr));
  const server=await vm.run('/usr/bin/darkhttpd',['/tmp','--addr','127.0.0.1','--port','18083','--daemon']);need(server.code===0,'real guest HTTP server did not start: '+new TextDecoder().decode(server.stderr));
  const res=await http.fetch('/guest.bin');need(res.status===200&&new Uint8Array(await res.arrayBuffer()).join()===file.join(),'guest response bytes');const empty=await http.fetch('/guest.bin',{method:'HEAD'});need(empty.status===200&&(await empty.arrayBuffer()).byteLength===0,'HEAD body');need((await http.fetch('/unknown-file')).status===404,'guest 404 not preserved');
  let external=false,retired=false;try{await http.fetch('https://example.invalid/');}catch{external=true;}http.revoke();try{await http.fetch('/guest.bin');}catch{retired=true;}need(external&&retired,'guest endpoint path/revocation');
  await vm.stop();const deadline=Date.now()+15000;while(!exit&&Date.now()<deadline)await new Promise(r=>setTimeout(r,40));need(exit?.code===0,'normal halt');report={phase:0,ok:true,network:'worker-local DNS/HTTP and bounded SDK to guest loopback; no host socket',bytes:body.length,missingExit:miss.code,revokedExit:revoked.code,guestHttp:{server:'Alpine darkhttpd 1.17-r0',bytes:file.length,head:true,missing:404,revoked:retired}};
}catch(e){report={phase:0,ok:false,error:e.message,output:out.slice(-1600)};}finally{vm.close();}
await fetch('/receipt/'+q.get('id'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(report)});
