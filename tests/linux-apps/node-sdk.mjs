// SPDX-License-Identifier: GPL-2.0-or-later
import assert from 'node:assert/strict';
import { mkdtemp, mkdir } from 'node:fs/promises';
import { join,resolve } from 'node:path';
import { Runtime } from '../../sdk/js/chrix.mjs';

const [bundle,pin,output]=process.argv.slice(2);if(!output)throw new Error('usage: node node-sdk.mjs BUNDLE INVENTORY_PIN SCRATCH');
await mkdir(output,{recursive:true});const d=await mkdtemp(join(resolve(output),'node-'));console.log('Evidence:',d);
const runtime=await Runtime.open({bundle,home:join(d,'home'),inventorySha256:pin}),name=await runtime.create('node-app');
const input=Buffer.from([0,255,128,10]),args=['','one two','$literal;*','中文'];const first=await runtime.start(name,{logPath:join(d,'boot.log'),mode:'jit'});
try{
  const proc=await first.session.run('/usr/bin/python3',['-I','-c','import sys,json;sys.stderr.write(json.dumps(sys.argv[1:],ensure_ascii=False));sys.stdout.buffer.write(sys.stdin.buffer.read());sys.exit(19)',...args],{stdin:input});
  assert.equal(proc.code,19);assert.deepEqual(proc.stdout,input);assert.deepEqual(JSON.parse(proc.stderr),args);
  await first.session.createFile('/root/node-sdk.bin',input);await assert.rejects(first.session.createFile('/root/node-sdk.bin',Buffer.alloc(1)));assert.deepEqual(await first.session.read('/root/node-sdk.bin'),input);
  const cancel=new AbortController();const t=setTimeout(()=>cancel.abort(),750);
  try{await assert.rejects(first.session.run('/usr/bin/sleep',['30'],{signal:cancel.signal}),{name:'AbortError'});}finally{clearTimeout(t);}
  const other=await runtime.connect(name);try{assert.equal((await other.run('/usr/bin/pwd',[],{cwd:'/tmp'})).stdout.toString(),'/tmp\n');}finally{await other.close();}
  assert.equal((await first.session.run('/usr/bin/true')).code,0);
}finally{await first.close();}
const second=await runtime.start(name,{logPath:join(d,'restart.log'),mode:'jit'});try{assert.deepEqual(await second.session.read('/root/node-sdk.bin'),input);}finally{await second.close();}
console.log('PASS local Node SDK: literal argv, binary streams, exit 19, cancellation, independent attachment, no overwrite, stopped/restarted disk');
