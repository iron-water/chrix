// SPDX-License-Identifier: GPL-2.0-or-later
// Synchronous access handles live only inside a dedicated, single-owner Worker.
// Commit a new disk generation BEFORE the first write after opening or sealing.
const enc=new TextEncoder(),dec=new TextDecoder();
const need=(ok,msg)=>{if(!ok)throw new Error(msg);};
const id=()=>crypto.randomUUID().replaceAll('-','');
async function access(dir,name,create=false){return (await dir.getFileHandle(name,{create})).createSyncAccessHandle();}
function readAll(h,limit){const n=h.getSize();need(Number.isSafeInteger(n)&&n>0&&n<=limit,'invalid persisted record size');const b=new Uint8Array(n);need(h.read(b,{at:0})===n,'short OPFS read');return b;}
function writeAll(h,b){need(h.write(b,{at:0})===b.length,'short OPFS write');h.truncate(b.length);h.flush();}
export async function digest(b){return [...new Uint8Array(await crypto.subtle.digest('SHA-256',b))].map(x=>x.toString(16).padStart(2,'0')).join('');}
function bounds(off,n,size){need(Number.isSafeInteger(off)&&Number.isSafeInteger(n)&&off>=0&&n>=0&&off<=size-n,'disk I/O outside its image');}

export class ImmutableDisk{
  constructor(bytes,pin){this.bytes=bytes;this.size=bytes.length;this.pin=pin;this.flags=1;this.readOnly=true;}
  read(off,views){for(const v of views){bounds(off,v.length,this.size);v.set(this.bytes.subarray(off,off+v.length));off+=v.length;}}
  write(){throw new Error('read-only distribution');}
  snapshotState(){return {name:'distribution',identity:'sha256:'+this.pin,gen:0};}
  snapshotSeal(){return {state:this.snapshotState(),done:Promise.resolve()};}
}

export class PersistentDisk{
  static async open(label,blank,stamp){
    need(/^[a-z][a-z0-9-]{0,39}$/.test(label),'invalid machine name');
    const root=await navigator.storage.getDirectory();const base=await root.getDirectoryHandle('chrix-web-v1',{create:true});const dir=await base.getDirectoryHandle(label,{create:true});
    const meta=await access(dir,'volume.json',true);let h;
    try{
      let record;
      if(meta.getSize()===0){record={version:1,id:id(),file:'upper-'+id(),gen:0,stamp,size:blank.length};h=await access(dir,record.file,true);writeAll(h,blank);writeAll(meta,enc.encode(JSON.stringify(record)));}
      else{record=JSON.parse(dec.decode(readAll(meta,2048)));need(record.version===1&&record.stamp===stamp&&record.size===blank.length&&Number.isSafeInteger(record.gen)&&record.gen>=0&&/^[0-9a-f]{32}$/.test(record.id)&&/^upper-[0-9a-f]{32}$/.test(record.file),'volume identity mismatch');h=await access(dir,record.file);need(h.getSize()===blank.length,'wrong disk size');}
      return new PersistentDisk(dir,h,meta,record);
    }catch(e){h?.close();meta.close();throw e;}
  }
  constructor(dir,h,meta,r){this.dir=dir;this.h=h;this.meta=meta;this.r=r;this.size=r.size;this.flags=2;this.persistent=true;this.flushSeq=0;this.waiters=[];this.first=true;}
  read(off,views){for(const v of views){bounds(off,v.length,this.size);need(this.h.read(v,{at:off})===v.length,'short guest disk read');off+=v.length;}}
  write(off,views){for(const v of views){bounds(off,v.length,this.size);if(!v.length)continue;
    if(this.first){need(this.r.gen<Number.MAX_SAFE_INTEGER,'generation exhausted');this.r.gen++;writeAll(this.meta,enc.encode(JSON.stringify(this.r)));this.first=false;}
    need(this.h.write(v,{at:off})===v.length,'short guest disk write');off+=v.length;}}
  flush(){this.h.flush();this.flushSeq++;const keep=[];for(const w of this.waiters){if(this.flushSeq>w.after)w.ok();else keep.push(w);}this.waiters=keep;}
  whenFlushed(after){return this.flushSeq>after?Promise.resolve():new Promise((ok,no)=>this.waiters.push({after,ok,no}));}
  snapshotState(){return {name:'data',identity:this.r.id,stamp:this.r.stamp,gen:this.r.gen};}
  snapshotSeal(){this.flush();this.first=true;return {state:this.snapshotState(),done:Promise.resolve()};}
  close(){if(this.h){try{this.flush();}finally{this.h.close();this.meta.close();this.h=null;for(const w of this.waiters)w.no(new Error('disk closed'));this.waiters=[];}}}
}

// Two-phase local publication: persist payload and digest first, then atomically
// rename its manifest. A failed commit must leave any previous checkpoint intact.
export async function saveMachine(dir,bytes,identity,signal){
  need(bytes.length>0&&bytes.length<=200*1024**2,'snapshot size');const nonce=id(),file='machine-'+nonce,ptr='pointer-'+nonce;let published=false,old;
  try{try{old=JSON.parse(await (await (await dir.getFileHandle('checkpoint.json')).getFile()).text());}catch(e){if(e.name!=='NotFoundError')throw e;}
    const f=await access(dir,file,true);try{writeAll(f,bytes);}finally{f.close();}
    const handle=await dir.getFileHandle(ptr,{create:true});need(typeof handle.move==='function','atomic OPFS checkpoint publication unsupported');const hash=await digest(bytes),p=await handle.createSyncAccessHandle();try{writeAll(p,enc.encode(JSON.stringify({version:1,file,hash,size:bytes.length,identity})));}finally{p.close();}
    signal?.throwIfAborted();await handle.move('checkpoint.json');published=true;
    if(old&&/^machine-[0-9a-f]{32}$/.test(old.file)&&old.file!==file)await dir.removeEntry(old.file).catch(()=>{});
  }finally{if(!published){await dir.removeEntry(ptr).catch(()=>{});await dir.removeEntry(file).catch(()=>{});}}
}
export async function readMachine(dir,identity){
  const meta=await access(dir,'checkpoint.json');let record;try{record=JSON.parse(dec.decode(readAll(meta,4096)));}finally{meta.close();}
  need(record.version===1&&record.identity===identity&&/^machine-[0-9a-f]{32}$/.test(record.file)&&Number.isSafeInteger(record.size)&&record.size>0&&record.size<=200*1024**2,'snapshot build identity mismatch');
  const data=await access(dir,record.file);try{need(data.getSize()===record.size,'snapshot size mismatch');const bytes=readAll(data,record.size);need(await digest(bytes)===record.hash,'snapshot content mismatch');return bytes;}finally{data.close();}
}
