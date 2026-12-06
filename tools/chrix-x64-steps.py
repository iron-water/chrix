from pathlib import Path
import datetime,hashlib,json,subprocess,sys,uuid
R=Path(__file__).resolve().parents[1];B=R/'.work/product/x64';D=R/'docs/evidence/product-dev/x64-steps'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def inputs():return {p.relative_to(R).as_posix():sha(p) for p in [*(R/'tests/x64').glob('*'),R/'native/x64/Engine.cs',R/'native/g2/managed/Memory.cs',R/'native/g2/managed/Engine.cs',Path(__file__).resolve()] if p.is_file()}
def check(e):
    j=json.loads((e/'report.json').read_text());assert j['inputs']==inputs() and all(sha(e/k)==v for k,v in j['logs'].items());assert len((e/'oracle.tsv').read_bytes().splitlines())==512 and 'PASS 512 native' in (e/'result.log').read_text();print((e/'result.log').read_text().strip())
def run():
    e=B/('steps-'+uuid.uuid4().hex[:10]);e.mkdir(parents=True);subprocess.run(['wsl','-d','Ubuntu-26.04','--cd',R,'--exec','bash','-eu','-c','test "$(uname -m)" = x86_64; out=$1; cc -O2 -mno-red-zone -Wall -Wextra -Werror tests/x64/oracle.c -o "$out/oracle"; "$out/oracle" > "$out/oracle.tsv"; cc --version | head -1 > "$out/compiler.txt"','bash',e.relative_to(R).as_posix()],check=True);out=B/'steps-runner';subprocess.run(['dotnet','build',R/'tests/x64/Arithmetic.csproj','-c','Release','--artifacts-path',B/'steps-objects','-o',out,'--nologo'],check=True);p=subprocess.run([out/'Arithmetic.exe',e/'oracle.tsv'],capture_output=True,check=True);(e/'result.log').write_bytes(p.stdout.replace(b'\r\n',b'\n'));(e/'report.json').write_text(json.dumps({'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'inputs':inputs(),'logs':{n:sha(e/n) for n in ['oracle.tsv','compiler.txt','result.log']}},indent=2)+'\n');check(e);print('Evidence:',e)
if __name__=='__main__':run() if sys.argv[1:]==['run'] else check(Path(sys.argv[2]) if len(sys.argv)>2 else D) if sys.argv[1:2]==['verify'] else sys.exit('run | verify [evidence]')
