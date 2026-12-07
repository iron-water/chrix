# SPDX-License-Identifier: GPL-2.0-or-later
"""Report only the two measured workflows in this provisional catalog. Never report an overall product percentage."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

MARKS=['PAIR-READY','PAIR-PROCESS=128:COW:PIPE:37','PAIR-CRC32=262144:c133e990']
LABELS={'wsl2':('wsl2-amd64','chrix-amd64'),'unkernel':('unkernel-arm64','chrix-arm64')}


def need(ok,why):
    if not ok:raise ValueError(why)


def tally(path,pin):
    cat=json.loads(Path(__file__).with_name('catalog.json').read_bytes());raw=path.read_bytes()
    need(re.fullmatch('[0-9a-fA-F]{64}',pin) and hashlib.sha256(raw).hexdigest()==pin.lower(),'report digest mismatch')
    j=json.loads(raw);cases=cat['cases'];need(cat['scope']=='provisional' and len(cases)==len({c[0] for c in cases}) and all(len(c)==4 and set(c[1])<=LABELS.keys() and c[1] and isinstance(c[2],bool) for c in cases),'invalid provisional catalog')
    n=j['pairs'];need(type(n) is int and 10<=n<=50 and j.get('completeRounds')==n+1,'need ten or more complete paired rounds')
    need(set(j['references'])==set(LABELS) and cat['references']['unkernel']==j['references']['unkernel']['release'] and
         re.search(r'(?<![\d.])'+re.escape(cat['references']['wsl2'])+r'(?![\d.])',j['references']['wsl2']['version']),'reference version or scope differs')
    rows=j['rows'];expected={(k,r) for ks in LABELS.values() for k in ks for r in range(n+1)}
    need(len(rows)==len(expected) and {(r['backend'],r['round']) for r in rows}==expected,'missing or duplicate trials')
    for row in rows:
        k=row['backend'];name=f"{row['round']:02d}-{k}.log";need(row['log']==name,'unexpected log path')
        log=(path.parent/name).read_bytes();need(hashlib.sha256(log).hexdigest()==row['logSha256'],'log digest mismatch')
        marks=[line.rstrip(b'\r').decode() for line in log.splitlines() if line.startswith(b'PAIR-')];wsl=k=='wsl2-amd64'
        need(row['valid'] is True and row['exit']==(37 if wsl else 0) and row['markers']==marks==(MARKS if wsl else MARKS+['PAIR-GUEST-EXIT=37']),'workload/exit oracle failed')
        if k.startswith('chrix'):need(re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=0\s*$',log,re.M),'missing broker exit')
        if k=='unkernel-arm64':need(b'[host] kernel exited: halt (code 0)' in log,'missing unkernel halt')
    verified={'process.pipe-cow','compute.scalar-crc'};out={}
    for ref in LABELS:
        known={c[0] for c in cases if ref in c[1]};critical={c[0] for c in cases if ref in c[1] and c[2]};need(verified<=known,'unregistered workload')
        out[ref]={'verifiedHere':sorted(verified),'provisionalListed':len(known),'otherRowsNotScoredByThisRun':len(known-verified),'criticalNotVerifiedByThisRun':sorted(critical-verified)}
    return {'scope':'provisional; not the complete feature denominator','targetPerReference':cat['functionalTarget'],'productCoveragePercent':None,'reportSha256':pin.lower(),'results':out}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('report',type=Path);p.add_argument('--report-pin',required=True);a=p.parse_args()
    try:print(json.dumps(tally(a.report,a.report_pin),indent=2))
    except (ValueError,KeyError,OSError,TypeError) as e:sys.exit('coverage: '+str(e))
