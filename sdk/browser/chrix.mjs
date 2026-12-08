// SPDX-License-Identifier: GPL-2.0-or-later
// Local-only frontend. The Web Worker executes the kernel; no bridge to a host process.
import {GuestHttpEndpoint} from './guest-http.mjs';
import {uploadFile,downloadFile} from './files.mjs';
export class BrowserMachine extends EventTarget{
  #epoch=0;
  constructor(){super();this.worker=new Worker(new URL('./worker.mjs',import.meta.url),{type:'module',name:'Chrix local Linux'});this.seq=0;this.pending=new Map();this.closed=false;
    this.worker.onmessage=({data})=>{if(data.event){this.dispatchEvent(new CustomEvent(data.event,{detail:data.data}));return;}const item=this.pending.get(data.id);if(!item)return;this.pending.delete(data.id);clearTimeout(item.timer);if(data.error)item.fail(new Error(data.error));else item.ok(data.answer);};
    this.worker.onerror=e=>this.close(new Error(e.message||'browser worker failed'));
  }
  request(op,args={},ms=30000,signal){if(this.closed||this.pending.size>=32)return Promise.reject(new Error('worker unavailable or busy'));if(signal?.aborted)return Promise.reject(new DOMException('Cancelled','AbortError'));const id=++this.seq;
    return new Promise((resolve,reject)=>{const cancel=()=>{this.worker.postMessage({id:++this.seq,op:'cancel',requestId:id});};const clean=()=>signal?.removeEventListener('abort',cancel),ok=v=>{clean();resolve(v);},fail=e=>{clean();reject(signal?.aborted?new DOMException('Cancelled','AbortError'):e);};const timer=setTimeout(()=>{this.pending.delete(id);cancel();fail(new Error(op+' deadline'));},ms);this.pending.set(id,{ok,fail,timer});signal?.addEventListener('abort',cancel,{once:true});this.worker.postMessage({id,op,...args});});}
  boot(name,{restore=false,cpus=1,distro='alpine',display=false,audio=false,localHttp=[]}={}){this.#epoch++;return this.request('boot',{name,restore,cpus,distro,display,audio,localHttp},120000);}
  openHttp(port){const epoch=this.#epoch;return new GuestHttpEndpoint(port,(...a)=>{if(this.closed||epoch!==this.#epoch)throw new Error('guest endpoint expired');return this.run(...a);});}
  #fileCall(){const epoch=this.#epoch;return (type,path,bytes)=>{if(this.closed||epoch!==this.#epoch)throw new Error('machine changed during transfer');return this.request('transfer',{type,path,bytes},42000);};}
  uploadFile(path,data,opts){return uploadFile(this.#fileCall(),path,data,opts);}
  downloadFile(path,opts){return downloadFile(this.#fileCall(),path,opts);}
  write(text){return this.request('write',{text});}
  sync(){return this.request('sync',{},20000);}
  proof(){return this.request('proof');}
  frame(){return this.request('frame');}
  input(value){return this.request('input',{value});}
  recording(){return this.request('wav');}
  revokeRoutes(){return this.request('revokeRoutes');}
  run(path,args=[],{cwd='/',stdin=new Uint8Array(),timeout=120,signal}={}){if(typeof path!=='string'||!path.startsWith('/')||path.length>4095||typeof cwd!=='string'||!cwd.startsWith('/')||cwd.length>4095||!Array.isArray(args)||args.length>64||args.some(x=>typeof x!=='string'||x.length>4095)||!(stdin instanceof Uint8Array)||stdin.length>49152||!Number.isInteger(timeout)||timeout<1||timeout>120)throw new TypeError('invalid guest program, argv, stdin or timeout');return this.request('run',{path,args,cwd,stdin,seconds:timeout},(timeout+12)*1000,signal);}
  readFile(path){if(typeof path!=='string'||!path.startsWith('/')||path.length>4095)throw new TypeError('guest path required');return this.request('read',{path},42000);}
  createFile(path,bytes){if(typeof path!=='string'||!path.startsWith('/')||path.length>4095||!(bytes instanceof Uint8Array)||bytes.length>65536)throw new TypeError('invalid guest path or data');return this.request('create',{path,bytes},42000);}
  snapshot(){return this.request('snapshot',{},90000);}
  stop(){return this.request('stop');}
  resize(cols,rows){return this.request('resize',{cols,rows});}
  close(reason=new Error('worker closed')){if(this.closed)return;this.closed=true;this.worker.terminate();for(const p of this.pending.values()){clearTimeout(p.timer);p.fail(reason);}this.pending.clear();}
}
