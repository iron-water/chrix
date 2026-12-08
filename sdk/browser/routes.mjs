// SPDX-License-Identifier: GPL-2.0-or-later
// In-worker HTTP fixtures/offline app APIs. Routes return supplied bytes; they
// never forward a guest URL to fetch(), a host socket, or a default backend.
import {fetchRoutes} from './vendor/web.mjs';
import {digest} from './opfs.mjs';
export async function localRoutes(input){
  if(!Array.isArray(input)||input.length>32)throw new TypeError('at most 32 local routes');if(!input.length)return null;
  let total=0;const hosts=new Map(),hashes=[];
  for(const r of input){if(typeof r?.host!=='string'||!/^[a-z0-9][a-z0-9-]{0,62}\.chrix\.test$/.test(r.host)||typeof r.path!=='string'||!/^\/[A-Za-z0-9_./-]{0,255}$/.test(r.path)||r.path.split('/').some(s=>s==='.'||s==='..')||!(r.body instanceof Uint8Array)||r.body.length>262144)throw new TypeError('invalid local route');
    total+=r.body.length;if(total>1048576)throw new RangeError('local route limit is 1 MiB');if(!hosts.has(r.host))hosts.set(r.host,new Map());const paths=hosts.get(r.host);if(paths.has(r.path))throw new Error('duplicate local route');const b=r.body.slice();paths.set(r.path,b);hashes.push([r.host,r.path,await digest(b)]);}
  let active=true;const handlers=Object.create(null);for(const [host,paths] of hosts)handlers[host]=req=>{
    if(!active)return new Response(null,{status:403});const u=new URL(req.url);if(!['HEAD','GET'].includes(req.method)||u.hostname!==host||u.search)return new Response(null,{status:403});const b=paths.get(u.pathname);if(!b)return new Response(null,{status:404});return new Response(req.method==='HEAD'?null:b,{status:200,headers:{'Content-Type':'application/octet-stream','Content-Length':String(b.length)}});
  };
  const backend=fetchRoutes(undefined,handlers);return {backend,identity:await digest(new TextEncoder().encode(JSON.stringify(hashes.sort((a,b)=>(a[0]+a[1]).localeCompare(b[0]+b[1]))))),revoke(){active=false;backend.close();}};
}
