// SPDX-License-Identifier: GPL-2.0-or-later
// Guest playback -> in-memory WAV. No speaker, microphone, codec or OS device required.
export class WaveCapture{
  constructor(limit=16*1024*1024){this.limit=limit;this.parts=[];this.size=0;this.format=null;this.lost=false;}
  append({format:f,data}){if(this.lost)return;const bits=f.frameBytes*8/f.channels;
    if((bits!==8&&bits!==16)||!(f.channels===1||f.channels===2)||!Number.isInteger(f.rate)||f.rate<8000||f.rate>48000||data.length%f.frameBytes||this.size+data.length>this.limit){this.lost=true;return;}
    const fmt=[f.channels,f.rate,bits];if(this.format&&fmt.some((v,i)=>v!==this.format[i])){this.lost=true;return;}this.format=fmt;this.parts.push(data.slice());this.size+=data.length;}
  wav(){if(!this.format||!this.size||this.lost)throw new Error('no complete single-format recording or recording limit reached');const [channels,rate,bits]=this.format,b=new Uint8Array(44+this.size),v=new DataView(b.buffer),t=new TextEncoder();
    for(const [i,s] of [[0,'RIFF'],[8,'WAVE'],[12,'fmt '],[36,'data']])b.set(t.encode(s),i);
    v.setUint32(4,b.length-8,true);v.setUint32(16,16,true);v.setUint16(20,1,true);v.setUint16(22,channels,true);v.setUint32(24,rate,true);const width=channels*bits/8;v.setUint32(28,rate*width,true);v.setUint16(32,width,true);v.setUint16(34,bits,true);v.setUint32(40,this.size,true);
    let off=44;for(const a of this.parts){b.set(a,off);off+=a.length;}return b;}
}
