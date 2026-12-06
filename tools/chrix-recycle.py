"""Reversibly remove a stopped LOCAL environment from the visible list; never delete its disk.
No recursive removal, no overwrites, no implicit request to stop a guest. Restore uses the receipt.
"""
import argparse,ctypes as C,ctypes.wintypes as W,json,os,re,stat,subprocess,tempfile,uuid
from contextlib import contextmanager
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def home():return Path(os.getenv('CHRIX_HOME',str(Path(os.environ['LOCALAPPDATA'])/'Chrix/environments'))).absolute()
def name(s):
    if not re.fullmatch('[a-z][a-z0-9-]{0,39}',s) or re.fullmatch('con|nul|prn|aux|com[1-9]|lpt[1-9]',s):raise ValueError('invalid environment name')
    return s
def regular(p,directory=False):
    s=p.lstat();return not bool(s.st_file_attributes&0x400) and (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1)
def meta(d):
    if not regular(d,True):raise ValueError('environment is not an ordinary directory')
    f=d/'environment.json'
    if not regular(f) or f.stat().st_size>16384:raise ValueError('invalid environment metadata')
    j=json.loads(f.read_bytes())
    if j.get('Version')!=1 or not re.fullmatch('[0-9a-f]{32}',str(j.get('Id',''))) or not regular(d/'overlay.ext4'):raise ValueError('incompatible environment')
    name(j['Name']);return j
@contextmanager
def lease(d):
    # The normal FileShare.None runtime lease is mutually exclusive in either acquisition order.
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];f=d/'lease'
    if f.exists() and not regular(f):raise ValueError('lease is a link or alias')
    h=k.CreateFileW(str(f),0xc0000000,4,None,4,0x00200080,None)
    if h==C.c_void_p(-1).value:raise OSError(C.get_last_error(),'environment busy or lease refused')
    try:yield
    finally:k.CloseHandle(h)
def store(root):
    if root.resolve()!=root or not regular(root,True):raise ValueError('use an ordinary local environment root')
    d=root/'.recycle-v1';d.mkdir(exist_ok=True)
    if not regular(d,True) or d.resolve().parent!=root:raise ValueError('unexpected recycle directory')
    return d
def retire(root,n):
    n=name(n);s=root/n;bin=store(root);j=meta(s);assert j['Name']==n;receipt=j['Id']+'.'+uuid.uuid4().hex;dest=bin/receipt
    with lease(s):
        if meta(s)!=j or dest.exists():raise ValueError('metadata changed or receipt conflict')
        # While the exclusive runtime lease is held, make the instance undiscoverable FIRST.
        # Windows will not rename a directory containing an open child, even with SHARE_DELETE.
        # A crash here leaves a recoverable tombstone, never a running half-moved environment.
        (s/'environment.json').rename(s/('retired.'+receipt+'.json'))
    s.rename(dest)
    return receipt
def undo(root,receipt):
    if not re.fullmatch(r'[0-9a-f]{32}\.[0-9a-f]{32}',receipt):raise ValueError('invalid receipt')
    s=store(root)/receipt;tomb='retired.'+receipt+'.json'
    if not s.exists():
        hits=[f for f in root.iterdir() if not f.name.startswith('.') and regular(f,True) and (f/tomb).is_file()]
        if len(hits)!=1:raise ValueError('receipt not found');
        s=hits[0]
    if not regular(s,True) or not regular(s/tomb) or (s/tomb).stat().st_size>16384 or not regular(s/'overlay.ext4'):raise ValueError('invalid retired metadata')
    j=json.loads((s/tomb).read_bytes());assert j['Version']==1 and j['Id']==receipt.split('.')[0];dest=root/name(j['Name'])
    if s!=dest:
        if dest.exists():raise ValueError('restore destination occupied')
        s.rename(dest)
    with lease(dest):(dest/tomb).rename(dest/'environment.json')
    return j['Name']
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('mode',choices=['remove','undo','list','selftest']);a.add_argument('item',nargs='?');a.add_argument('--bundle',type=Path,default=R/'.work/chrix-v1-dev');o=a.parse_args();d=home()
    if o.mode=='selftest':
        root=Path(tempfile.mkdtemp(prefix='recycle-',dir=R/'.work/product'));bin=o.bundle.resolve();e={**os.environ,'CHRIX_HOME':str(root),'CHRIX_ASSETS':str(bin/'assets/manifest.json')};subprocess.run([bin/'chrix.exe','create','owned','restricted'],env=e,check=True,capture_output=True);j=meta(root/'owned');
        with lease(root/'owned'):
            try:retire(root,'owned');raise AssertionError('busy environment removed')
            except OSError:pass
        rec=retire(root,'owned');assert not (root/'owned').exists() and json.loads((root/'.recycle-v1'/rec/('retired.'+rec+'.json')).read_bytes())==j and json.loads(subprocess.check_output([bin/'chrix.exe','list'],env=e))==[];assert undo(root,rec)=='owned' and meta(root/'owned')==j;print('PASS reversible removal: busy lease rejected, hidden from real CLI, restored same id and disk; no deletion');return
    if o.mode=='remove':print(json.dumps({'receipt':retire(d,o.item or ''),'permanent':False}));return
    if o.mode=='undo':print(json.dumps({'restored':undo(d,o.item or ''),'grants':'same environment, not import'}));return
    rows=[]
    if d.exists():
        for f in [*store(d).iterdir(),*(f for f in d.iterdir() if not f.name.startswith('.'))]:
            if regular(f,True):
                for t in f.glob('retired.*.json'):
                    rec=t.name[8:-5]
                    if re.fullmatch(r'[0-9a-f]{32}\.[0-9a-f]{32}',rec) and regular(t) and t.stat().st_size<16384:rows.append({'receipt':rec,'name':name(json.loads(t.read_bytes())['Name'])})
    print(json.dumps(rows))
if __name__=='__main__':
    try:main()
    except (ValueError,OSError) as e:raise SystemExit('chrix recycle: '+str(e))
