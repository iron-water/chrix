// SPDX-License-Identifier: GPL-2.0-or-later
// Exercise the delivered screen and its buttons, not just the programmatic API.
const $=id=>document.getElementById(id),params=new URLSearchParams(location.search),cpus=Number(params.get('cpus')||1);
const phase=Number(localStorage.getItem('chrix-ui-phase')||0),sleep=t=>new Promise(r=>setTimeout(r,t));
async function until(fn,why){const end=Date.now()+65000;while(Date.now()<end){if(fn())return;await sleep(35);}throw new Error(why+': '+$('status').textContent);}
async function command(s,expected){const at=$('terminal').textContent.length;$('command').value=s;$('input').requestSubmit();await until(()=>$('terminal').textContent.slice(at).includes(expected),expected);}
let report;try{
  $('name').value='ui-workbench';$('cpus').value=String(cpus);$(phase===2||phase===3?'resume':'start').click();
  if(phase===3)await until(()=>/generation|written|stamp|changed|snapshot/i.test($('status').textContent)&&!$('start').disabled,'stale checkpoint was not refused');
  else{
    await until(()=>!$('send').disabled,'visible shell not ready');
    if(phase===0){await command("printf 'ui-disk' > /root/ui-state; printf 'UI:%s\\n' created",'UI:created');const picked=new DataTransfer();picked.items.add(new File([new Uint8Array(131079)],'example.bin'));$('localFile').files=picked.files;$('guestPath').value='/root/ui-upload.bin';$('upload').click();await until(()=>$('status').textContent==='Uploaded 131079 bytes to /root/ui-upload.bin','file picker upload');await command("printf 'FILE:%s\\n' \"$(wc -c < /root/ui-upload.bin | tr -d ' ')\"",'FILE:131079');$('sync').click();await until(()=>$('status').textContent==='Disk synced locally','user flush');$('stop').click();await until(()=>$('status').textContent.startsWith('Stopped:'),'cold halt');}
    if(phase===1){await command("value=ui-live; printf 'OLD:%s\\n' \"$(cat /root/ui-state)\"",'OLD:ui-disk');$('save').click();await until(()=>$('status').textContent==='Running state saved locally','save button');}
    if(phase===2){await command("printf 'LIVE:%s\\n' \"$value\"; echo changed >> /root/ui-state; sync; printf 'WRITTEN:%s\\n' yes",'WRITTEN:yes');if(!$('terminal').textContent.includes('LIVE:ui-live'))throw new Error('not the original shell variable');$('stop').click();await until(()=>$('status').textContent.startsWith('Stopped:'),'resume and halt');}
  }
  report={ok:true,phase,status:$('status').textContent,backend:document.body.dataset.backend};
}catch(e){report={ok:false,phase,error:e.message,output:$('terminal').textContent.slice(-1000)};}
await fetch('/receipt/'+params.get('id'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(report)});if(report.ok&&phase<3){localStorage.setItem('chrix-ui-phase',String(phase+1));location.reload();}
