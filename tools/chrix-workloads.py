"""Run SIX offline language smokes via the product API in a RUNNING, explicitly named test env.
No package installation; missing toolchain is a recorded non-pass, never a skip counted as green.
"""
import argparse,hashlib,json,os,subprocess,sys,uuid
from pathlib import Path
R=Path(__file__).resolve().parents[1];S=R/'tests/workloads/smoke.sh'
def run(n,bin,out):
    if out.exists():raise ValueError('use a new report file')
    cmds=['node','python','go','rust','java','c-cpp'];target='/tmp/chrix-smoke-'+uuid.uuid4().hex+'.sh';exe=bin/'chrix.exe';subprocess.run([exe,'put',n,S,target],check=True,timeout=50);rows=[]
    for lang in cmds:
        p=subprocess.run([exe,'exec',n,'sh '+target+' '+lang,'--timeout','120'],capture_output=True,timeout=155);text=(p.stdout+p.stderr).decode('utf8','replace').strip();status='pass' if p.returncode==0 and 'PASS '+lang+' result=42' in text else 'missing' if p.returncode==77 else 'fail';rows.append(dict(language=lang,status=status,exit=p.returncode,output=text));print(lang,status,flush=True)
    out.write_text(json.dumps(dict(schema=1,fixtureSha256=hashlib.sha256(S.read_bytes()).hexdigest(),image='query recorded separately',checks=rows),indent=2)+'\n');return 0 if all(r['status']=='pass' for r in rows) else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('environment');p.add_argument('--bin',type=Path,default=R/'.work/product');p.add_argument('--out',type=Path,required=True);args=p.parse_args();sys.exit(run(args.environment,args.bin.resolve(),args.out))
