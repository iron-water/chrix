"""Offline paired G4/G5 grader. Never starts/stops WSL, downloads fixtures, or changes host state."""
import argparse,json,math,random,statistics,sys
from pathlib import Path
SCENARIOS={'cold-ready-ms','idle-commit-delta-bytes','npm-install-ms'}
def evaluate(doc):
    if doc.get('schema')!=1 or set(doc.get('measurementNoise',{}))!=SCENARIOS-{'npm-install-ms'}:raise ValueError('schema 1, preregistered A noise floors required')
    host=doc.get('host',{});common=['cpu','windows','wsl','powerPlan','cpuBudget','ramBudget','counter','chrixBuild','wslKernel','chrixRoot','wslRoot','node','npm','projectLock','registry']
    if any(not host.get(k) for k in common):raise ValueError('incomplete host/fixture manifest')
    samples={s:{} for s in SCENARIOS};seen=set();out={}
    for r in doc['samples']:
        s,b,i,order=r['scenario'],r['backend'],r['pair'],r['order'];k=s,b,i
        if s not in SCENARIOS or b not in ('chrix','wsl2') or type(i)!=int or order not in (1,2) or k in seen:raise ValueError('invalid or duplicate pair record')
        seen.add(k);v=r.get('value');valid=r['exit']==0 and isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(v) and (s=='idle-commit-delta-bytes' or v>0)
        samples[s].setdefault(i,{})[b]=(v if valid else None,order)
    for s,rows in samples.items():
        pairs=[];failed=[];orders=set()
        for i,r in sorted(rows.items()):
            if set(r)!= {'chrix','wsl2'} or None in [r['chrix'][0],r['wsl2'][0]] or r['chrix'][1]==r['wsl2'][1]:failed.append(i);continue
            orders.add(r['chrix'][1]);pairs.append((r['chrix'][0],r['wsl2'][0]))
        if failed or len(pairs)<10 or len(orders)!=2:out[s]={'status':'not-demonstrated','validPairs':len(pairs),'failedOrIncomplete':failed,'interleavedBothOrders':len(orders)==2};continue
        a,b=zip(*pairs);median=statistics.median;p95=lambda x:statistics.quantiles(x,n=100,method='inclusive')[94];result={'validPairs':len(pairs),'p50':dict(chrix=median(a),wsl2=median(b)),'p95':dict(chrix=p95(a),wsl2=p95(b))}
        if s=='npm-install-ms':ratio=median(a)/median(b);result.update(ratio=ratio,status='pass' if ratio<=2.0 else 'miss')
        else:
            floor=doc['measurementNoise'][s];
            if not isinstance(floor,(int,float)) or not math.isfinite(floor) or floor<0:raise ValueError('invalid noise threshold')
            dif=[x-y for x,y in pairs];rng=random.Random(20261207);boot=sorted(median(rng.choices(dif,k=len(dif))) for _ in range(10001));lo,hi=boot[250],boot[9750];result.update(pairedMedian=median(dif),pairedInterval95=[lo,hi],noise=floor,status='pass' if hi < -floor else 'not-demonstrated')
        out[s]=result
    return out
def selftest():
    host={k:'synthetic' for k in 'cpu windows wsl powerPlan cpuBudget ramBudget counter chrixBuild wslKernel chrixRoot wslRoot node npm projectLock registry'.split()};d=dict(schema=1,host=host,measurementNoise={s:1 for s in SCENARIOS if s!='npm-install-ms'},samples=[])
    for s in SCENARIOS:
        for i in range(10):
            for j,b in enumerate(('chrix','wsl2')):d['samples'].append(dict(scenario=s,backend=b,pair=i,order=1+(i+j)%2,exit=0,value=210 if not j and s=='npm-install-ms' else 90 if not j else 100))
    a=evaluate(d);assert a['npm-install-ms']['status']=='miss' and a['cold-ready-ms']['status']=='pass';d['samples'][0]['exit']=3;assert evaluate(d)[d['samples'][0]['scenario']]['status']=='not-demonstrated';print('PASS synthetic arithmetic/refusal only; NO WSL2 performance measurement')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('report',nargs='?',type=Path);p.add_argument('--selftest',action='store_true');a=p.parse_args()
    if a.selftest:selftest()
    elif a.report:
        r=evaluate(json.loads(a.report.read_text()));print(json.dumps(r,indent=2));sys.exit(0 if all(v['status']=='pass' for v in r.values()) else 1)
    else:p.error('provide a JSON report or --selftest')
