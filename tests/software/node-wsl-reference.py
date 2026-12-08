# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent WSL2 reference only, never an execution fallback. Replay the exact four source files from a passing Chrix npm job."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import platform
import shutil
import subprocess
import tarfile
import tempfile
import time

FILES={'vendor/math/package.json':'2d0ac517e79a9feb0655c5d4e7dc535347901965f8fdc1331804a540ad5ed825','vendor/math/index.js':'cb53b17feb6d6b05558593126c68ded7bd4047ab03bfa18e23d53d6a31e4fdf2','package.json':'39b87af37fa3ef96fe23263ee462b9d40517322ae60b8c27da457bb525af0b35','main.js':'75cadbe1f21802fb99f078361188c2768234f5f26defdb7ac0ed7aeba9aa5350'}
NODE='9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)
def run(a):
    kernel=platform.release();need('microsoft-standard-wsl2' in kernel.lower() and platform.machine()=='x86_64','WSL2 amd64 reference required');report=json.loads(a.chrix.read_bytes());need(report['test']=='amd64-node' and report['status']=='pass' and report['service']['exit']==0,'Chrix has not yet passed');need(sha(a.archive)==NODE,'Node archive mismatch');a.out.mkdir(parents=True,exist_ok=True);dest=Path(tempfile.mkdtemp(dir=a.out,prefix='reference-'));print('Reference evidence:',dest,flush=True)
    with tempfile.TemporaryDirectory(prefix='chrix-reference-') as tmp:
        w=Path(tmp);rt=w/'runtime';project=w/'project';cache=w/'cache';home=w/'home';cache.mkdir();home.mkdir()
        with tarfile.open(a.archive,'r|xz') as tar:
            for m in tar:
                path=PurePosixPath(m.name);need(not path.is_absolute() and '..' not in path.parts and path.parts[0]=='node-v26.14.0-linux-x64','invalid archive path');name='/'.join(path.parts[1:]);
                if not m.isfile() or not(name=='bin/node' or name.startswith('lib/node_modules/npm/')):continue
                target=rt/name;target.parent.mkdir(parents=True,exist_ok=True)
                with tar.extractfile(m) as src,target.open('xb') as f:shutil.copyfileobj(src,f)
                target.chmod(0o755 if m.mode&0o111 else 0o644)
        for i,(name,pin) in enumerate(FILES.items()):
            source=a.chrix.parent/f'input-{i}';need(sha(source)==pin,'different guest project');f=project/name;f.parent.mkdir(exist_ok=True,parents=True);f.write_bytes(source.read_bytes())
        node=rt/'bin/node';need(not list(cache.iterdir()) and not(project/'node_modules').exists(),'cache already populated');env={'PATH':str(rt/'bin')+':/usr/bin:/bin','HOME':str(home),'LC_ALL':'C','npm_config_cache':str(cache),'npm_config_offline':'true','npm_config_update_notifier':'false','npm_config_audit':'false','npm_config_fund':'false'}
        rows=[]
        for label,cmd,expected in [('engine',['-p','"GUEST-ENGINE " + process.version + " " + process.arch'],'GUEST-ENGINE v26.14.0 x64'),('install',[rt/'lib/node_modules/npm/bin/npm-cli.js','install','--offline','--ignore-scripts','--no-audit','--no-fund'],'added 1 package'),('program',['main.js'],'GUEST-NODE v26.14.0 linux-x64 result=42')]:
            start=time.monotonic();r=subprocess.run([node,*cmd],cwd=project,env=env,capture_output=True,timeout=120);secs=time.monotonic()-start;(dest/(label+'.log')).write_bytes(r.stdout+r.stderr);need(r.returncode==0 and expected in r.stdout.decode(),label+' failed');rows.append({'stage':label,'seconds':round(secs,4),'exit':r.returncode})
        lock=project/'package-lock.json';need(lock.is_file() and json.loads(lock.read_bytes())['packages']['node_modules/local-math']['link'] is True,'local dependency not installed');data={'classification':'one development reference run; not a formal native-G5 or WSL2 performance gate','wslKernel':kernel,'nodeArchive':NODE,'nodeElf':sha(node),'guestReportSha256':sha(a.chrix),'inputs':FILES,'stages':rows,'lockSha256':sha(lock),'passed':True};(dest/'report.json').write_text(json.dumps(data,indent=2)+'\n');print(rows)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('chrix',type=Path);p.add_argument('out',type=Path);run(p.parse_args())
