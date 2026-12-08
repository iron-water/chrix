// SPDX-License-Identifier: GPL-2.0-or-later
// Explicit Node/Wasm CLI for an on-disk portable Linux machine. Native chrix.exe
// never calls this program. Only supplied/pinned local assets are loaded.
import {PortableMachine} from '../sdk/js/portable.mjs';
import fs from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {randomUUID,createHash} from 'node:crypto';

const [op,name,...rest]=process.argv.slice(2);const sep=rest.indexOf('--');const opts=sep<0?rest:rest.slice(0,sep),argv=sep<0?[]:rest.slice(sep+1);
const arg={name,cpus:1,restore:op==='resume'};let cwd='/',stdin=false;
for(let i=0;i<opts.length;i++){const k=opts[i];if(k==='--stdin'){stdin=true;continue;}if(!['--assets','--pin','--home','--cpus','--distro','--cwd'].includes(k)||i+1>=opts.length)throw new Error('unknown or incomplete option '+k);const v=opts[++i];if(k==='--cwd')cwd=v;else if(k==='--cpus')arg.cpus=Number(v);else arg[k==='--pin'?'inventorySha256':k.slice(2)]=v;}
const interactive=op==='shell'||op==='resume',transfer=op==='upload'||op==='download';
if(!['shell','resume','run','upload','download'].includes(op)||!name||!arg.assets||!arg.inventorySha256||!arg.home||(op==='run'&&!argv.length)||(transfer&&argv.length!==2)){
  console.error('node tools/chrix-portable.mjs shell|resume|run|upload|download NAME --assets DIR --pin SHA256 --home DIR [--cpus 1|2|4] [--distro alpine|debian]\nrun: [--cwd /DIR] [--stdin] -- /GUEST/PROGRAM ARG ...\nupload: -- HOST_FILE /NEW_GUEST_FILE; download: -- /GUEST_FILE NEW_HOST_FILE\nInteractive: Ctrl+] saves the running guest and exits; type exit for normal shutdown.');process.exitCode=2;
}else{
  if(interactive&&(!process.stdin.isTTY||!process.stdout.isTTY))throw new Error('shell/resume need a real terminal; use run for non-interactive programs');
  if(interactive)arg.onOutput=bytes=>process.stdout.write(bytes);const vm=await PortableMachine.boot(arg);
  try{
    if(op==='run'){let chunks=[],size=0;if(stdin){for await(const c of process.stdin){size+=c.length;if(size>49152)throw new Error('guest stdin limit 48 KiB');chunks.push(c);}}
      const result=await vm.run(argv[0],argv.slice(1),{cwd,stdin:Buffer.concat(chunks)});process.stdout.write(result.stdout);process.stderr.write(result.stderr);const halt=await vm.shutdown();if(halt.code!==0)throw new Error('guest did not power off normally');process.exitCode=result.code;
    }else if(transfer){let receipt;const host=resolve(argv[op==='upload'?0:1]),guest=argv[op==='upload'?1:0];
      try{if(op==='upload'){if(!fs.lstatSync(host).isFile())throw new Error('upload source must be a regular file');receipt={bytes:await vm.uploadFile(guest,await fs.openAsBlob(host))};}
        else{const stage=join(dirname(host),'.chrix-part-'+randomUUID()),fd=fs.openSync(stage,'wx',0o600),hash=createHash('sha256');try{let bytes;try{bytes=await vm.downloadFile(guest,{writable:new WritableStream({write(b){fs.writeFileSync(fd,b);hash.update(b);}})});fs.fsyncSync(fd);}finally{fs.closeSync(fd);}fs.linkSync(stage,host);receipt={bytes,sha256:hash.digest('hex')};}finally{fs.unlinkSync(stage);}}}
      finally{if(!vm.closed&&(await vm.shutdown()).code!==0)throw new Error('guest did not power off normally');}console.log(JSON.stringify(receipt));
    }else{const old=process.stdin.isRaw;let saving=false;const input=b=>{if(saving)return;const at=b.indexOf(29);if(at<0){vm.write(b);return;}if(at)vm.write(b.subarray(0,at));saving=true;vm.snapshot().catch(e=>{saving=false;console.error('snapshot refused:',e.message);});};process.stdin.setRawMode(true);process.stdin.on('data',input);try{const result=await vm.exited;process.exitCode=result.code;}finally{process.stdin.off('data',input);process.stdin.setRawMode(!!old);process.stdin.pause();}}
  }finally{if(!vm.closed)await vm.abort();}
}
