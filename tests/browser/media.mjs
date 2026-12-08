// SPDX-License-Identifier: GPL-2.0-or-later
import {BrowserMachine} from '/chrix.mjs';
const need=(ok,why)=>{if(!ok)throw new Error(why);},wait=ms=>new Promise(r=>setTimeout(r,ms)),m=new BrowserMachine(),query=new URLSearchParams(location.search);let output='',exit,report;
m.addEventListener('output',e=>output=(output+e.detail).slice(-64000));m.addEventListener('exit',e=>exit=e.detail);
try{await m.boot('software-media',{cpus:Number(query.get('cpus')),display:true,audio:true});const start=Date.now();while(!output.includes('CHRIX-WEB-READY')){need(Date.now()-start<25000,'no shell');await wait(30);}
  await m.write('/usr/bin/glimmer --test 4; printf "GLIMMER-EXIT:%d\\n" $?\n');while(!output.includes('glimmer: test ready')){need(Date.now()-start<50000&&!exit,'glimmer did not open guest framebuffer');await wait(20);}
  const f=await m.frame();need(f&&f.width>=64&&f.height>=64&&f.rgb.length===4*f.width*f.height,'invalid guest frame');const color=(x,y)=>{const i=4*(y*f.width+x);return f.rgb[i]*65536+f.rgb[i+1]*256+f.rgb[i+2];};
  need(color(0,0)===0xffffff&&color(3,3)===0xff0000&&color(f.width-4,3)===0x00ff00&&color(3,f.height-4)===0x0000ff,'wrong real guest framebuffer pattern');
  need(await m.input(['key',30,true])&&await m.input(['key',30,false]),'no open guest evdev');
  while(!output.includes('GLIMMER-EXIT:0')){need(Date.now()-start<90000&&!exit,'glimmer did not finish');await wait(40);}
  need(/EV_KEY\s+30\s+1/.test(output)&&/EV_KEY\s+30\s+0/.test(output),'no guest key down/up event');const wav=await m.recording(),dv=new DataView(wav.buffer,wav.byteOffset,wav.byteLength);
  need(new TextDecoder().decode(wav.subarray(0,4))==='RIFF'&&dv.getUint16(20,true)===1&&dv.getUint16(22,true)===2&&dv.getUint16(34,true)===16&&dv.getUint32(40,true)===wav.length-44&&wav.length>44100,'bad virtual recording');
  let min=0,max=0;for(let i=44;i+2<=wav.length;i+=4){const v=dv.getInt16(i,true);min=Math.min(v,min);max=Math.max(v,max);}need(min< -256&&max>256,'guest PCM silent');
  await m.stop();while(!exit){need(Date.now()-start<105000,'no poweroff');await wait(40);}need(exit.code===0,'abnormal guest stop');report={phase:0,ok:true,cpus:Number(query.get('cpus')),app:'stock Alpine glimmer',dimensions:[f.width,f.height],colorsVerified:4,keyCode:30,pcmBytes:wav.length-44,rate:dv.getUint32(24,true),min,max};
}catch(e){report={phase:0,ok:false,error:e.message,output:output.slice(-4500)};}finally{m.close();}
await fetch('/receipt/'+query.get('id'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(report)});
