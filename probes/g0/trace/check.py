import json, subprocess, sys
from pathlib import Path


def need(ok,msg):
    if not ok: raise ValueError(msg)


def run(binary, mode, code):
    p=subprocess.run([binary,mode],capture_output=True,timeout=10)
    need(p.returncode==code, (mode,p.returncode,p.stdout[-1500:],p.stderr[-500:])); return p.stdout


def events(raw): return [json.loads(line) for line in raw.splitlines()]


def check(a,b,other,live,fault,oracle,source):
    need(a==b, 'replayed event bytes differ'); rows=events(a); ref=rows[1:-1]
    need(rows[0]==dict(kind='boot',source=source,abi=4,engine='decoded',clock='virtual',tick=7),'build or clock mismatch')
    rr=events(oracle); need(rr[0]=={**rows[0],'engine':'reference'} and rr[1:]==rows[1:],'reference interpreter state/events differ')
    need(rows[-1]==dict(kind='exit',reason='guest-exit',code=0),'exit reason')
    need([r['kind'] for r in ref]==['insn','insn','irq','insn','syscall','insn','insn','syscall'],'event order')
    need([r['pc']-0x4000 for r in ref]==[4,8,8,12,16,20,24,28],'bad PCs')
    need([r['icount'] for r in ref]==[1,2,2,3,4,5,6,7],'retirement')
    need([r['x0'] for r in ref]==[7,12,12,12,12,0,0,0],'arithmetic/return')
    need([(r['x8'],r['before']) for r in ref if r['kind']=='syscall']==[(172,0x400c),(93,0x4018)],'syscall number or PC')
    for tick,raw in [(7,a),(13,other),(0,live)]:
        cur=events(raw); need(cur[0]['clock']==('virtual' if tick else 'monotonic') and cur[0]['tick']==tick,'clock mode')
        es=cur[1:-1]; need(len(es)==len(ref),'event count')
        for idx,(r,s) in enumerate(zip(es,ref),1):
            need({k:v for k,v in r.items() if k!='t'}=={k:v for k,v in s.items() if k!='t'},'state changed with clock')
            need(r['seq']==idx and r['tls']==0x3450 and r['sp']==0xb000,'register summary')
            if tick: need(r['t']==1000+tick*r['icount'],'virtual clock')
        if not tick: need(all(x['t']<=y['t'] for x,y in zip(es,es[1:])), 'monotonic clock')
    ff=events(fault); need(len(ff)==3 and ff[1]['kind']=='fault' and ff[1]['pc']==ff[1]['faultVA']==0x8000 and ff[1]['icount']==0 and ff[-1]==dict(kind='exit',reason='guest-exec-fault',code=23),'fault reason/PC')


if __name__=='__main__':
    binary,out,source=sys.argv[1:]; out=Path(out)
    a,b,other,live,oracle=[run(binary,m,0) for m in ('7','7','13','wall','ref')]; fault=run(binary,'fault',23)
    check(a,b,other,live,fault,oracle,source)
    try: check(a,b.replace(b'"x0":12',b'"x0":13',1),other,live,fault,oracle,source)
    except ValueError: pass
    else: raise ValueError('modified replay passed')
    for name,data in [('trace',a),('trace-repeat',b),('tick13',other),('monotonic',live),('guest-fault',fault),('oracle',oracle)]: (out/(name+'.jsonl')).write_bytes(data)
    print('PASS real kwemu: 7 instructions, IRQ, 2 syscalls, clock 7/13/live, byte replay, divergent trace rejected, precise exit 23')
