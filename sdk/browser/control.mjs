// SPDX-License-Identifier: GPL-2.0-or-later
// One machine-local host vsock and a bounded set of pending requests. Nothing in
// this service opens host files, network ports or another worker's endpoints.
const utf8=new TextEncoder(),MAX=73728;
const need=(ok,msg)=>{if(!ok)throw new Error(msg);};
function str(x){need(typeof x==='string'&&!x.includes('\0'),'invalid guest string');const b=utf8.encode(x);need(b.length<=4095,'guest string too long');return b;}
function absolute(p){need(typeof p==='string'&&p.startsWith('/'),'absolute guest path required');return str(p);}
function packet(type,id,path,data,seconds){const handle=type>=11&&type<=13;if(handle)need(/^[0-9a-f]{32}$/.test(path),'invalid transfer handle');const p=handle?str(path):absolute(path);const b=new Uint8Array(12+p.length+data.length),v=new DataView(b.buffer);b[0]=type;v.setUint32(1,id,true);b[5]=seconds;v.setUint16(6,p.length,true);v.setUint32(8,data.length,true);b.set(p,12);b.set(data,12+p.length);return b;}
function argv(args,cwd,stdin){need(Array.isArray(args)&&args.length<=64&&stdin instanceof Uint8Array&&stdin.length<=49152,'guest input limit');absolute(cwd);const fields=[cwd,...args].map(str);const size=fields.reduce((s,b)=>s+2+b.length,8);need(size<=12288,'guest argv limit');const b=new Uint8Array(size+stdin.length),v=new DataView(b.buffer);b.set(utf8.encode('ARG1'));v.setUint16(4,args.length,true);v.setUint16(6,stdin.length,true);let pos=8;for(const f of fields){v.setUint16(pos,f.length,true);pos+=2;b.set(f,pos);pos+=f.length;}b.set(stdin,pos);return b;}

export class GuestChannel{
  constructor(vsock){this.pending=new Map();this.handles=new Set();this.last=0;this.stream=null;this.closed=false;this.listener=vsock.listen(4041,c=>{if(this.stream||this.closed){c.reset();return;}this.stream=c;this.serve(c);});}
  get active(){return this.pending.size+this.handles.size;}
  async transfer({type,path,bytes,id}){need(Number.isInteger(type)&&type>=9&&type<=13&&bytes instanceof Uint8Array&&bytes.length<=49160,'bad file frame');if(type>=11)need(this.handles.has(path),'stale transfer');
    try{const out=await this.request(type,path,bytes,30,id);if(type===9||type===10){need(out.length===24,'bad transfer reply');this.handles.add(Array.from(out.subarray(0,16),b=>b.toString(16).padStart(2,'0')).join(''));}return out;}finally{if(type===12||type===13)this.handles.delete(path);}}
  async request(type,path,data,seconds,clientId){need(!this.closed&&this.pending.size<8,'guest control busy');need(Number.isInteger(seconds)&&seconds>=1&&seconds<=120,'timeout 1..120');const id=++this.last;need(id<=0xffffffff,'reopen the machine before request id wraps');const wire=packet(type,id,path,data,seconds);
    return new Promise((ok,no)=>{const item={id,type,clientId,wire,ok,no,sent:false,cancelled:false};item.timer=setTimeout(()=>this.finish(item,new Error('guest control deadline')),1000*(seconds+8));this.pending.set(id,item);});}
  finish(item,error,reply){if(!this.pending.delete(item.id))return;clearTimeout(item.timer);if(error)item.no(error);else item.ok(reply);}
  cancel(clientId){for(const p of this.pending.values())if(p.clientId===clientId){if(!p.sent)this.finish(p,new Error('guest process cancelled before dispatch'));else p.cancelled=true;break;}}
  run(m){return this.request(8,m.path,argv(m.args,m.cwd,m.stdin),m.seconds,m.id);}
  read(m){return this.request(3,m.path,new Uint8Array(),30,m.id);}
  create(m){need(m.bytes instanceof Uint8Array&&m.bytes.length<=65536,'file exceeds 64 KiB');return this.request(4,m.path,m.bytes,30,m.id);}
  handle(b){const v=new DataView(b.buffer,b.byteOffset,b.length);if(b.length===1&&b[0]===1){const p=[...this.pending.values()].find(p=>!p.sent);if(!p)return Uint8Array.of(0);p.sent=true;return p.wire;}
    if(b.length===5&&b[0]===6){const p=this.pending.get(v.getUint32(1,true));return Uint8Array.of(p&&!p.cancelled?0:1);}
    need(b[0]===5&&b.length>=9&&b.length<=65545,'invalid guest reply');const p=this.pending.get(v.getUint32(1,true));if(!p)return Uint8Array.of(0);need(p.sent,'unsolicited guest outcome');const code=v.getInt32(5,true),out=b.slice(9);
    if(p.cancelled)this.finish(p,new Error('guest process cancellation acknowledged'));
    else if(p.type===8){need(out.length>=4,'guest program streams missing');const n=new DataView(out.buffer).getUint32(0,true);need(n<=out.length-4,'invalid stdout size');this.finish(p,null,{code,stdout:out.slice(4,4+n),stderr:out.slice(4+n)});}
    else if(code!==0)this.finish(p,new Error('guest file operation refused: '+code));else this.finish(p,null,out);return Uint8Array.of(0);
  }
  async serve(c){let buf=new Uint8Array();const rd=c.readable.getReader(),wr=c.writable.getWriter();
    try{for(;;){const {done,value}=await rd.read();if(done)break;need(value instanceof Uint8Array&&buf.length+value.length<=2*MAX,'oversized vsock input');const next=new Uint8Array(buf.length+value.length);next.set(buf);next.set(value,buf.length);buf=next;
      while(buf.length>=4){const n=new DataView(buf.buffer,buf.byteOffset).getUint32(0,true);need(n>0&&n<=MAX,'bad vsock message length');if(buf.length<n+4)break;const res=this.handle(buf.subarray(4,n+4));buf=buf.slice(4+n);const framed=new Uint8Array(res.length+4);new DataView(framed.buffer).setUint32(0,res.length,true);framed.set(res,4);await wr.write(framed);}
    }}catch{c.reset();}finally{rd.releaseLock();wr.releaseLock();if(c===this.stream)this.stream=null;this.handles.clear();for(const p of [...this.pending.values()])if(p.sent||p.type>=9)this.finish(p,new Error('guest agent disconnected'));}}
  close(){if(this.closed)return;this.closed=true;this.listener.close();this.stream?.reset();for(const p of [...this.pending.values()])this.finish(p,new Error('machine closed'));}
}
