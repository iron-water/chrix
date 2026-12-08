// SPDX-License-Identifier: GPL-2.0-or-later
const BLOCK=49152,MAX=2**30,empty=new Uint8Array();
const need=(ok,msg)=>{if(!ok)throw new Error(msg);};
function count(n,extra=0){const b=new Uint8Array(8+extra);new DataView(b.buffer).setBigUint64(0,BigInt(n),true);return b;}
function opened(b){need(b.length===24,'bad transfer header');const size=Number(new DataView(b.buffer,b.byteOffset,b.byteLength).getBigUint64(16,true));need(Number.isSafeInteger(size)&&size>=0&&size<=MAX,'guest file exceeds 1 GiB');return {size,handle:Array.from(b.subarray(0,16),x=>x.toString(16).padStart(2,'0')).join('')};}

// Upload uses the guest filesystem's anonymous inode and no-replace link.
export async function uploadFile(call,path,data,{signal}={}){need(data instanceof Uint8Array||data instanceof Blob,'expected Uint8Array or Blob');const n=data instanceof Blob?data.size:data.length;need(n<=MAX,'file exceeds 1 GiB');signal?.throwIfAborted();const {size,handle}=opened(await call(10,path,count(n)));let sealed=false;
  try{need(n===size,'unexpected guest upload size');for(let off=0;off<size;off+=BLOCK){signal?.throwIfAborted();const end=Math.min(size,off+BLOCK),b=count(off,end-off);b.set(data instanceof Blob?new Uint8Array(await data.slice(off,end).arrayBuffer()):data.subarray(off,end),8);await call(11,handle,b);}signal?.throwIfAborted();await call(12,handle,empty);sealed=true;return size;}
  finally{if(!sealed)await Promise.resolve().then(()=>call(13,handle,empty)).catch(()=>{});}}

// A streaming sink may have received bytes before a failure: abort, never
// close/commit it. Without a sink, materialize at most 64 MiB into a Blob.
export async function downloadFile(call,path,{signal,writable}={}){signal?.throwIfAborted();const {size,handle}=opened(await call(9,path,empty));let sealed=false,writer;const parts=[];
  try{need(writable||size<=64*1024**2,'provide a WritableStream above 64 MiB');writer=writable?.getWriter();for(let off=0;off<size;off+=BLOCK){signal?.throwIfAborted();const b=await call(11,handle,count(off));need(b.length===Math.min(size-off,BLOCK),'short transfer');if(writer)await writer.write(b);else parts.push(b);}signal?.throwIfAborted();await call(12,handle,empty);sealed=true;if(writer){await writer.close();return size;}return new Blob(parts);}
  catch(e){if(writer)await writer.abort(e).catch(()=>{});throw e;}finally{writer?.releaseLock();if(!sealed)await Promise.resolve().then(()=>call(13,handle,empty)).catch(()=>{});}}
