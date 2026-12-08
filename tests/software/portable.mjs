// SPDX-License-Identifier: GPL-2.0-or-later
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {PortableMachine} from '../../sdk/js/portable.mjs';

const [assets,pin,folder,stage='all',n='2']=process.argv.slice(2),cpus=Number(n);const sleep=t=>new Promise(r=>setTimeout(r,t));
if(stage==='all'){
  fs.mkdirSync(folder,{recursive:true});const home=fs.mkdtempSync(join(resolve(folder),'portable-'));console.log('Evidence:',home);const report=[];
  for(const s of ['save','restore','stale']){const p=spawnSync(process.execPath,[fileURLToPath(import.meta.url),resolve(assets),pin,home,s,n],{encoding:'utf8',timeout:180000,maxBuffer:2<<20,windowsHide:true});
    fs.writeFileSync(join(home,s+'.log'),p.stdout+p.stderr);assert.equal(p.status,0,p.stderr+' '+p.stdout);const rec=JSON.parse(p.stdout.trim().split('\n').at(-1));report.push(rec);console.log(s,'OK, pid',rec.hostPid);}
  assert.equal(new Set(report.map(x=>x.hostPid)).size,3);fs.writeFileSync(join(home,'report.json'),JSON.stringify({passed:true,cpus,inventorySha256:pin,processes:report},null,2)+'\n');
}else{
  let text='';const options={assets,inventorySha256:pin,home:folder,name:'work',cpus,restore:stage!=='save',onOutput:b=>text+=new TextDecoder().decode(b)};
  if(stage==='stale'){await assert.rejects(PortableMachine.boot(options),/generation|disk|snapshot/);console.log(JSON.stringify({hostPid:process.pid,staleRefused:true}));}
  else{const vm=await PortableMachine.boot(options);async function wait(mark){const limit=Date.now()+60000;while(!text.includes(mark)&&Date.now()<limit)await sleep(30);assert.ok(text.includes(mark),mark+': '+text.slice(-500));}
    try{if(stage==='save'){
      await wait('CHRIX-WEB-READY');await assert.rejects(PortableMachine.boot({...options,restore:false}),/EEXIST|lease/);const bin=Uint8Array.of(0,255,9);await vm.createFile('/root/bytes',bin);assert.deepEqual(await vm.readFile('/root/bytes'),bin);
      const r=await vm.run('/bin/sh',['-c','cat; printf literal >&2; exit 29'],{stdin:bin});assert.equal(r.code,29);assert.deepEqual(r.stdout,bin);assert.equal(new TextDecoder().decode(r.stderr),'literal');
      if(cpus>1)assert.equal(new TextDecoder().decode((await vm.run('/usr/local/lib/chrix/parallel-check')).stdout).trim(),`CHRIX-SMP-PASS cpu=${Array.from({length:cpus},(_,i)=>i).join(',')} shared-counter=${50000*cpus} rendezvous=25`);
      vm.write("value=remembered; mkfifo /run/npipe; (read x </run/npipe; printf 'CHILD:%s:%s\\n' \"$value\" \"$x\") & job=$!; printf 'SAVED:%s:%s\\n' $$ \"$value\"\n");await wait(':remembered');const id=text.match(/SAVED:(\d+):remembered/)[1];fs.writeFileSync(join(folder,'test-shell-id'),id);const proof=vm.proof();await vm.snapshot();console.log(JSON.stringify({hostPid:process.pid,pid:id,proof,committed:true}));
    }else{const id=fs.readFileSync(join(folder,'test-shell-id'),'utf8');vm.write("printf 'RESTORED:%s:%s\\n' $$ \"$value\"; echo data > /run/npipe; wait \"$job\"\n");await wait('RESTORED:'+id+':remembered');await wait('CHILD:remembered:data');assert.deepEqual(await vm.readFile('/root/bytes'),Uint8Array.of(0,255,9));await vm.createFile('/root/mutated',Uint8Array.of(37));await vm.run('/bin/sync');const proof=vm.proof();assert.equal((await vm.shutdown()).code,0);console.log(JSON.stringify({hostPid:process.pid,pid:id,proof,childContinued:true}));}}
    finally{if(!vm.closed)await vm.abort();}
  }
}
