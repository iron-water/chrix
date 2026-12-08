import {BrowserMachine} from './chrix.mjs';
const $=id=>document.getElementById(id);let machine,ready=false,startup=false,saving=null,committed=null;
fetch('./manifest.json').then(r=>r.json()).then(m=>{$('distro').options[1].disabled=!m.debian;}).catch(()=>{});
let transfer=false;
function buttons(r,b){ready=r;startup=b;for(const id of ['command','send','interrupt','sync','save','stop'])$(id).disabled=!r;for(const id of ['localFile','guestPath','upload','download'])$(id).disabled=!r||transfer;for(const id of ['start','resume','name','cpus','distro','graphics','audio'])$(id).disabled=r||b;$('wav').disabled=!r||!$('audio').checked;}
function state(s){$('status').textContent=s;}
async function start(restore){if(ready||startup)return;machine?.close();saving=committed=null;const m=machine=new BrowserMachine();buttons(false,true);$('terminal').textContent='';state(restore?'Restoring local machine…':'Booting local machine…');let text='',sawReady=false;
  m.addEventListener('output',e=>{text=(text+e.detail).slice(-131072);$('terminal').textContent=text.replace(/\r/g,'');$('terminal').scrollTop=$('terminal').scrollHeight;if(!sawReady&&!restore&&text.includes('CHRIX-WEB-READY')){sawReady=true;buttons(true,false);state('Running locally');$('command').focus();}});
  m.addEventListener('exit',e=>{if(machine!==m||saving===m||committed===m)return;buttons(false,false);state('Stopped: '+e.detail.reason+' ('+e.detail.code+')');});
  try{const display=$('graphics').checked,p=await m.boot($('name').value,{restore,cpus:Number($('cpus').value),distro:$('distro').value,display,audio:$('audio').checked});$('picture').hidden=!display;if(display)draw(m);if(restore){buttons(true,false);state('Restored locally');$('command').focus();}document.body.dataset.backend=p.backend;}
  catch(e){buttons(false,false);state(e.message);m.close();}}
$('start').onclick=()=>start(false);$('resume').onclick=()=>start(true);
$('input').onsubmit=async e=>{e.preventDefault();if(ready){const v=$('command').value;$('command').value='';try{await machine.write(v+'\n');}catch(err){state(err.message);}}};
$('interrupt').onclick=()=>machine.write('\x03').catch(e=>state(e.message));
$('sync').onclick=()=>machine.sync().then(()=>state('Disk synced locally'),e=>state(e.message));
$('stop').onclick=()=>machine.stop().catch(e=>state(e.message));
for(const kind of ['upload','download'])$(kind).onclick=async()=>{if(!ready||transfer)return;transfer=true;buttons(ready,startup);const m=machine,path=$('guestPath').value;
  try{if(kind==='upload'){const f=$('localFile').files[0];if(!f)throw new Error('Choose a local file first');const n=await m.uploadFile(path,f);state(`Uploaded ${n} bytes to ${path}`);}
    else{const blob=await m.downloadFile(path),url=URL.createObjectURL(blob),a=document.createElement('a');a.download=path.split('/').pop()||'guest-file';a.href=url;a.click();setTimeout(()=>URL.revokeObjectURL(url),60000);state(`Downloaded ${blob.size} bytes from ${path}`);}}
  catch(e){if(m===machine)state(e.message);}finally{transfer=false;buttons(ready,startup);}};
$('save').onclick=async()=>{const m=machine;saving=m;buttons(false,true);try{await m.snapshot();committed=m;state('Running state saved locally');buttons(false,false);}catch(e){state(e.message);buttons(true,false);}finally{saving=null;}};
addEventListener('pagehide',()=>machine?.close());
const keys={Escape:1,Digit1:2,Digit2:3,Digit3:4,Digit4:5,Digit5:6,Digit6:7,Digit7:8,Digit8:9,Digit9:10,Digit0:11,Backspace:14,Tab:15,KeyQ:16,KeyW:17,KeyE:18,KeyR:19,KeyT:20,KeyY:21,KeyU:22,KeyI:23,KeyO:24,KeyP:25,Enter:28,ControlLeft:29,KeyA:30,KeyS:31,KeyD:32,KeyF:33,KeyG:34,KeyH:35,KeyJ:36,KeyK:37,KeyL:38,ShiftLeft:42,KeyZ:44,KeyX:45,KeyC:46,KeyV:47,KeyB:48,KeyN:49,KeyM:50,ShiftRight:54,AltLeft:56,Space:57,ArrowUp:103,ArrowLeft:105,ArrowRight:106,ArrowDown:108};
const held=new Set();function input(ev){if(machine&&ready)machine.input(ev).catch(e=>state(e.message));}
for(const type of ['keydown','keyup'])$('picture').addEventListener(type,e=>{const k=keys[e.code];if(!k)return;e.preventDefault();const down=type==='keydown';if(down)held.add(k);else held.delete(k);input(['key',k,down]);});
const downButtons=new Set();$('picture').onpointerdown=e=>{if(e.button<0||e.button>2)return;e.preventDefault();e.target.focus();e.target.setPointerCapture(e.pointerId);const code=[272,274,273][e.button];downButtons.add(code);input(['button',code,true]);};
$('picture').onpointerup=e=>{const code=[272,274,273][e.button];if(downButtons.delete(code))input(['button',code,false]);};
$('picture').oncontextmenu=e=>e.preventDefault();let dx=0,dy=0;$('picture').onpointermove=e=>{dx+=e.movementX||0;dy+=e.movementY||0;};
$('picture').onblur=()=>{for(const k of held)input(['key',k,false]);held.clear();for(const k of downButtons)input(['button',k,false]);downButtons.clear();};
async function draw(m){const canvas=$('picture'),ctx=canvas.getContext('2d');while(m===machine&&!m.closed&&(ready||startup)){try{if(dx||dy){const limit=x=>Math.max(-2048,Math.min(2048,Math.round(x)));input(['move',limit(dx),limit(dy)]);dx=dy=0;}const f=await m.frame();if(f){if(canvas.width!==f.width||canvas.height!==f.height){canvas.width=f.width;canvas.height=f.height;}ctx.putImageData(new ImageData(f.rgb,f.width,f.height),0,0);}}catch{break;}await new Promise(r=>setTimeout(r,140));}}
$('wav').onclick=async()=>{try{const bytes=await machine.recording(),url=URL.createObjectURL(new Blob([bytes],{type:'audio/wav'})),a=document.createElement('a');a.download='chrix-guest.wav';a.href=url;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}catch(e){state(e.message);}};
