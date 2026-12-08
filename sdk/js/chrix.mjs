// SPDX-License-Identifier: GPL-2.0-or-later
// Windows Node adapter. No subprocess shell, npm install, binary download, browser or remote VM.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open, readdir, readFile, realpath } from 'node:fs/promises';
import { join, relative, resolve, sep, isAbsolute } from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';

const hash = x => createHash('sha256').update(x).digest('hex');
const check = (ok, why) => { if (!ok) throw new Error(why); };
const abortError = () => Object.assign(new Error('Chrix operation cancelled'), { name: 'AbortError' });
const decode = s => { check(typeof s === 'string' && s.length <= 88000, 'invalid binary reply'); const b=Buffer.from(s,'base64'); check(b.toString('base64')===s,'invalid base64'); return b; };

async function verify(dir, pin) {
  check(typeof pin==='string' && /^[0-9a-f]{64}$/i.test(pin),'independent bundle digest required');
  const bytes=await readFile(join(dir,'inventory.json'));check(hash(bytes)===pin.toLowerCase(),'inventory digest mismatch');
  const entries=JSON.parse(bytes), seen=new Set();
  async function walk(sub='') {
    for(const f of await readdir(join(dir,sub),{withFileTypes:true})) {
      const n=sub?`${sub}/${f.name}`:f.name,path=join(dir,n);
      check(!f.isSymbolicLink(),'links are not bundle inputs');
      if(f.isDirectory())await walk(n);
      else if(n!=='inventory.json'){
        check(f.isFile() && Object.hasOwn(entries,n),'unexpected bundle entry');const h=createHash('sha256');
        for await(const buf of createReadStream(path))h.update(buf);
        check(h.digest('hex')===entries[n],`bundle digest mismatch: ${n}`);seen.add(n);
      }
    }
  }
  await walk();check(Object.keys(entries).length===seen.size,'incomplete bundle');
}

function finished(child) {
  return new Promise((accept,reject)=>{child.once('error',reject);child.once('close',(code,signal)=>accept({code,signal}));});
}
async function within(done,ms,message){let timer;try{return await Promise.race([done,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error(message)),ms);})]);}finally{clearTimeout(timer);}}

export class Runtime {
  static #verified=Symbol('verified bundle');
  static async open({bundle,home,inventorySha256}){
    check(process.platform==='win32','this adapter requires a local Windows runtime');
    const dir=await realpath(bundle),data=resolve(home),rel=relative(dir,data);check(rel&&(rel==='..'||rel.startsWith(`..${sep}`)||isAbsolute(rel)),'home overlaps the read-only bundle');
    await verify(dir,inventorySha256);return new Runtime(dir,data,Runtime.#verified);
  }
  constructor(dir,home,verified){check(verified===Runtime.#verified,'use Runtime.open() with the package inventory digest');this.exe=join(dir,'chrix.exe');this.env={...process.env,CHRIX_HOME:home,CHRIX_ASSETS:join(dir,'assets','manifest.json'),CHRIX_RUNTIME:join(dir,'worker')};}
  child(args,stdio){return spawn(this.exe,args,{stdio,env:this.env,shell:false,windowsHide:true});}
  async cli(args,{allowFailure=false,timeout=160000}={}){
    const child=this.child(args,['ignore','pipe','pipe']), done=finished(child),out=[],err=[];let size=0;
    for(const [s,buf] of [[child.stdout,out],[child.stderr,err]])s.on('data',b=>{size+=b.length;if(size<=262144)buf.push(b);else child.kill();});
    let result;try{result=await within(done,timeout,'CLI deadline');}finally{if(child.exitCode===null && child.signalCode===null){child.kill();await done.catch(()=>{});}}
    check(size<=262144,'CLI reply too large');if(!allowFailure)check(result.code===0,Buffer.concat(err).toString().trim()||`CLI failed: ${result.code}`);
    return {code:result.code,stdout:Buffer.concat(out),stderr:Buffer.concat(err)};
  }
  async create(name,{distro='default'}={}){check(['default','alpine','debian'].includes(distro),'unknown distribution');await this.cli(['create',name,'restricted','--offline',...(distro==='default'?[]:['--distro',distro])]);return name;}
  async connect(name){return Session.open(this,name);}
  async start(name,{logPath,mode='interp',timeout=330000}={}){
    check(['jit','interp'].includes(mode)&&logPath,'mode and new log path required');const log=await open(logPath,'wx');
    let child,done,channel;
    try{
      child=this.child(['start',name,mode],['ignore',log.fd,log.fd]);done=finished(child);done.catch(()=>{});
      const deadline=Date.now()+timeout;let ready=false;
      while(Date.now()<deadline && child.exitCode===null && child.signalCode===null){const r=await this.cli(['exec',name,'printf READY','--timeout','4'],{allowFailure:true,timeout:20000});if(r.code===0&&r.stdout.equals(Buffer.from('READY'))){ready=true;break;}await pause(300);}
      check(ready,'guest did not become ready; inspect the supplied log');channel=await this.connect(name);
    }catch(e){if(child && child.exitCode===null && child.signalCode===null){try{await this.cli(['stop',name],{allowFailure:true,timeout:230000});await within(done,20000,'startup recovery timeout');}catch{if(child.exitCode===null && child.signalCode===null)child.kill();await done?.catch(()=>{});}}throw e;}
    finally{await log.close();}
    let stop;
    return {session:channel,close:()=>stop??=(async()=>{try{await channel.close();if(child.exitCode===null && child.signalCode===null)await this.cli(['stop',name],{timeout:230000});check((await within(done,25000,'broker did not stop')).code===0,'abnormal broker exit');}
      finally{if(child.exitCode===null && child.signalCode===null){child.kill();await done.catch(()=>{});}}})()};
  }
}

export class Session {
  static async open(runtime,name){const s=new Session(runtime,name);try{await s.rpc('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'chrix-node',version:'0.1'}},{timeout:10000});return s;}catch(e){await s.close();throw e;}}
  constructor(runtime,name){
    this.name=name;this.seq=0;this.pending=new Map();this.buf=Buffer.alloc(0);this.closed=false;
    this.proc=runtime.child(['mcp',name],['pipe','pipe','ignore']);this.done=finished(this.proc);this.done.then(()=>this.fail(new Error('MCP ended')),e=>this.fail(e));
    this.proc.stdin.on('error',e=>this.fail(e));
    this.proc.stdout.on('data',chunk=>{
      try{this.buf=Buffer.concat([this.buf,chunk]);let i;
        while((i=this.buf.indexOf(10))>=0){check(i<=131072,'MCP reply too large');const r=JSON.parse(this.buf.subarray(0,i));this.buf=this.buf.subarray(i+1);const p=this.pending.get(r.id);check(p,'unknown MCP reply id');p.finish(r);}
        check(this.buf.length<=131072,'unterminated MCP reply');
      }catch(e){this.fail(e);this.proc.kill();}
    });
  }
  fail(e){this.closed=true;for(const p of [...this.pending.values()])p.reject(e);}
  send(obj){check(!this.closed,'MCP closed');const data=Buffer.from(JSON.stringify({jsonrpc:'2.0',...obj})+'\n');check(data.length<=131072,'MCP frame too large');this.proc.stdin.write(data);}
  rpc(method,params,{signal,timeout=135000}={}){
    if(signal?.aborted)return Promise.reject(abortError());check(!this.closed && this.pending.size<8,'MCP closed or busy');const id=++this.seq;
    return new Promise((resolve,reject)=>{let timer,cancelled=false;
      const clear=()=>{clearTimeout(timer);signal?.removeEventListener('abort',cancel);this.pending.delete(id);};
      const fail=e=>{clear();reject(e);};
      const cancel=()=>{if(cancelled)return;cancelled=true;clearTimeout(timer);try{this.send({method:'notifications/cancelled',params:{requestId:id,reason:'cancelled'}});}
        catch(e){fail(e);return;}timer=setTimeout(()=>{this.fail(abortError());this.proc.kill();},6000);};
      this.pending.set(id,{reject:fail,finish:r=>{clear();if(cancelled||r.error?.code===-32800)reject(abortError());else if(r.error)reject(new Error(r.error.message));else resolve(r.result);}});
      signal?.addEventListener('abort',cancel,{once:true});timer=setTimeout(cancel,timeout);try{this.send({id,method,params});}catch(e){fail(e);}
    });
  }
  async call(tool,args,options){const reply=await this.rpc('tools/call',{name:tool,arguments:{...args,environment:this.name}},options);return {error:reply.isError,value:JSON.parse(reply.content[0].text)};}
  async run(path,args=[],{cwd='/',stdin=Buffer.alloc(0),timeout=120,signal,abi='native'}={}){
    check(path.startsWith('/')&&cwd.startsWith('/')&&Array.isArray(args)&&args.length<=64&&args.every(a=>typeof a==='string'&&!a.includes('\0'))&&stdin instanceof Uint8Array&&stdin.byteLength<=49152&&Number.isInteger(timeout)&&timeout>0&&timeout<=120,'invalid program request');
    check(['native','amd64','i386'].includes(abi),'unknown guest ABI');const route=abi==='native'?{}:{abi};
    const {value}=await this.call('guest_run',{path,args,cwd,stdinBase64:Buffer.from(stdin).toString('base64'),timeout,...route},{signal,timeout:(timeout+5)*1000});
    return {code:value.exit,stdout:decode(value.stdoutBase64),stderr:decode(value.stderrBase64)};
  }
  async read(path){const {error,value}=await this.call('guest_read',{path});check(!error,'guest file read refused');return decode(value.Base64);}
  async createFile(path,data){check(data instanceof Uint8Array&&data.byteLength<=65536,'one file frame is at most 64 KiB');const {error}=await this.call('guest_create_file',{path,base64:Buffer.from(data).toString('base64')});check(!error,'guest file creation refused');}
  async close(){if(!this.closed){this.fail(new Error('session closed'));this.proc.stdin.end();}try{await within(this.done,8000,'MCP shutdown deadline');}catch(e){this.proc.kill();await this.done.catch(()=>{});throw e;}}
}
