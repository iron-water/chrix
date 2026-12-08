// SPDX-License-Identifier: GPL-2.0-or-later
// This API never calls browser fetch() or creates a Node socket. The only
// transport is an instance-bound guest process reading its own 127.0.0.1.
const check=(ok,why)=>{if(!ok)throw new Error(why);};
const enc=new TextEncoder(),text=new TextDecoder('latin1'),join=xs=>{let b=new Uint8Array(xs.reduce((n,x)=>n+x.length,0)),n=0;for(const x of xs){b.set(x,n);n+=x.length;}return b;};
function crlf(b,at){for(let i=at;i+1<b.length;++i)if(b[i]===13&&b[i+1]===10)return i;return -1;}
function response(raw,method){const end=raw.findIndex((v,i)=>v===13&&raw[i+1]===10&&raw[i+2]===13&&raw[i+3]===10);check(end>=0&&end<=8192,'invalid guest HTTP headers');const lines=text.decode(raw.subarray(0,end)).split('\r\n'),s=/^HTTP\/1\.[01] ([2-5][0-9]{2})(?: [\x20-\x7e]*)?$/.exec(lines.shift());check(s,'unsupported guest HTTP status');const status=Number(s[1]),h=new Headers();
  for(const line of lines){const colon=line.indexOf(':');check(colon>0&&/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(line.slice(0,colon)),'invalid guest HTTP field');const key=line.slice(0,colon).toLowerCase(),v=line.slice(colon+1).trim();check(!/[\x00-\x08\x0a-\x1f\x7f]/.test(v),'invalid guest HTTP value');if(['content-length','transfer-encoding'].includes(key))check(!h.has(key),'ambiguous guest response framing');if(!['set-cookie','set-cookie2'].includes(key))h.append(key,v);}
  const te=h.get('transfer-encoding'),cl=h.get('content-length');check(!(te&&cl)&&(cl===null||/^\d+$/.test(cl)&&Number.isSafeInteger(Number(cl))),'invalid guest response framing');let body=raw.slice(end+4);
  if(method==='HEAD'||[204,205,304].includes(status)){check(body.length===0,'unexpected body');body=null;}
  else if(te!==null){check(te.toLowerCase()==='chunked','unsupported guest transfer coding');let i=0,parts=[];for(;;){const e=crlf(body,i);check(e>=i&&e-i<=16,'bad HTTP chunk');const hex=text.decode(body.subarray(i,e));check(/^[0-9a-f]{1,8}$/i.test(hex),'unsupported chunk syntax');const n=parseInt(hex,16);i=e+2;check(n<=body.length-i-2&&body[i+n]===13&&body[i+n+1]===10,'truncated guest chunk');if(n===0){check(i+2===body.length,'unsupported trailers');break;}parts.push(body.subarray(i,i+n));i+=n+2;}body=join(parts);h.delete('transfer-encoding');h.set('content-length',String(body.length));}
  else if(cl!==null)check(body.length===Number(cl),'truncated guest response');return new Response(body,{status,headers:h});}
export class GuestHttpEndpoint{
  #port;#run;#closed=false;#ctrl=new AbortController();
  constructor(port,run){check(Number.isInteger(port)&&port>=1&&port<=65535,'guest port must be 1..65535');this.#port=port;this.#run=run;}
  revoke(){this.#closed=true;this.#ctrl.abort();}
  async fetch(path='/',{method='GET',body=new Uint8Array(),signal}={}){check(!this.#closed,'guest endpoint revoked');check(typeof path==='string'&&/^\/(?!\/)[\x21-\x7e]{0,2047}$/.test(path)&&!/[#\\]/.test(path),'expected a relative guest HTTP path');check(['GET','HEAD','POST'].includes(method)&&body instanceof Uint8Array&&body.length<=32768&&(method==='POST'||!body.length),'invalid guest HTTP request');
    const head=enc.encode(`${method} ${path} HTTP/1.1\r\nHost: 127.0.0.1:${this.#port}\r\nConnection: close\r\n${method==='POST'?`Content-Length: ${body.length}\r\n`:''}\r\n`);const sig=signal?AbortSignal.any([signal,this.#ctrl.signal]):this.#ctrl.signal;
    const r=await this.#run('/usr/local/lib/chrix/loopback-http',[String(this.#port)],{stdin:join([head,body]),timeout:12,signal:sig});sig.throwIfAborted();check(r.code===0,`guest HTTP failed (${r.code}): ${text.decode(r.stderr).slice(0,240)}`);return response(r.stdout,method);}
}
