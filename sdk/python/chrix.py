# SPDX-License-Identifier: GPL-2.0-or-later
"""Minimal local Chrix SDK. No remote execution, implicit networking, binary download or admin setup."""
import base64
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import time


class ChrixError(RuntimeError):
    pass


class Cancelled(ChrixError):
    pass


class _Channel:
    """One instance-bound local MCP process; exactly one outstanding operation per channel."""
    def __init__(self, runtime, name):
        self.process=runtime.popen(['mcp',name],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self.seq=0;self.lines=queue.Queue(maxsize=8);self.lock=threading.Lock();self.closed=False
        def receive():
            try:
                for line in self.process.stdout:self.lines.put(line)
            finally:self.lines.put(None)
        self.reader=threading.Thread(target=receive,daemon=True);self.reader.start()
        try:self.rpc('initialize',{'protocolVersion':'2025-06-18','capabilities':{},'clientInfo':{'name':'chrix-python','version':'0.1'}},10)
        except BaseException:self.close();raise

    def write(self,obj):
        frame=json.dumps(dict(jsonrpc='2.0',**obj),separators=(',',':'),ensure_ascii=False).encode('utf-8')+b'\n'
        if len(frame)>131072:raise ValueError('local MCP frame exceeds limit')
        self.process.stdin.write(frame);self.process.stdin.flush()

    def rpc(self,method,params,seconds,cancel=None):
        with self.lock:
            if self.closed:raise ChrixError('channel is closed')
            self.seq+=1;ident=self.seq;self.write({'id':ident,'method':method,'params':params})
            end=time.monotonic()+seconds;reason=None
            while True:
                if reason is None and ((cancel is not None and cancel.is_set()) or time.monotonic()>=end):
                    reason='cancelled' if cancel is not None and cancel.is_set() else 'deadline expired'
                    self.write({'method':'notifications/cancelled','params':{'requestId':ident,'reason':reason}});end=time.monotonic()+5
                elif reason is not None and time.monotonic()>=end:
                    self.close();raise Cancelled(reason+'; cancellation acknowledgement unavailable')
                try:line=self.lines.get(timeout=.1)
                except queue.Empty:continue
                if line is None:raise ChrixError('MCP channel ended')
                r=json.loads(line)
                if r.get('id')!=ident:raise ChrixError('unexpected MCP response id')
                if reason is not None or r.get('error',{}).get('code')==-32800:raise Cancelled(reason or 'cancelled')
                if 'error' in r:raise ChrixError(r['error']['message'])
                return r['result']

    def tool(self,name,environment,args,seconds=130,cancel=None):
        result=self.rpc('tools/call',{'name':name,'arguments':{'environment':environment,**args}},seconds,cancel)
        val=json.loads(result['content'][0]['text'])
        if result.get('isError') and name not in ('guest_exec','guest_run'):raise ChrixError('guest operation failed: '+str(val.get('Exit','unknown')))
        return val

    def close(self):
        if self.closed:return
        self.closed=True
        try:
            if self.process.stdin:self.process.stdin.close()
            self.process.wait(8)
        except (OSError,subprocess.TimeoutExpired):
            if self.process.poll() is None:self.process.terminate();self.process.wait(8)
        finally:
            if self.process.stdout:self.process.stdout.close()


class Runtime:
    def __init__(self,bundle,home,expected_inventory_sha256):
        self.bundle=Path(bundle).resolve(strict=True);self.home=Path(home).resolve()
        if self.home.is_relative_to(self.bundle):raise ValueError('environment home must be outside the read-only bundle')
        raw=(self.bundle/'inventory.json').read_bytes();pin=expected_inventory_sha256.lower()
        if hashlib.sha256(raw).hexdigest()!=pin:raise ChrixError('unexpected package inventory SHA-256')
        files=json.loads(raw);found={p.relative_to(self.bundle).as_posix() for p in self.bundle.rglob('*') if p.is_file() and p!=self.bundle/'inventory.json'}
        if files.keys()!=found:raise ChrixError('package file set mismatch')
        for n,h in files.items():
            with (self.bundle/n).open('rb') as f:
                if hashlib.file_digest(f,'sha256').hexdigest()!=h:raise ChrixError('package digest mismatch: '+n)
        self.exe=self.bundle/'chrix.exe';self.env={**os.environ,'CHRIX_HOME':str(self.home),'CHRIX_ASSETS':str(self.bundle/'assets/manifest.json'),'CHRIX_RUNTIME':str(self.bundle/'worker')}

    def popen(self,args,**kwargs):
        return subprocess.Popen([self.exe,*args],env=self.env,creationflags=subprocess.CREATE_NO_WINDOW,**kwargs)

    def cli(self,*args,timeout=60,check=True):
        r=subprocess.run([self.exe,*args],env=self.env,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)
        if check and r.returncode:raise ChrixError(r.stderr.decode(errors='replace').strip() or 'CLI refused')
        return r

    def create(self,name,*,distro='default'):
        if distro not in ('default','alpine','debian'):raise ValueError('unknown distribution')
        opts=() if distro=='default' else ('--distro',distro)
        self.cli('create',name,'restricted','--offline',*opts);return Environment(self,name)

    def connect(self,name):
        """Attach an instance-bound local channel; leaving its context does not stop the guest."""
        env=Environment(self,name);env.channel=_Channel(self,name);return env


class Environment:
    """Owns the broker it starts. close() shuts down, but preserves the environment/disk."""
    def __init__(self,runtime,name):self.runtime=runtime;self.name=name;self.channel=None;self.broker=None;self.log=None

    def start(self,log_path,timeout=330):
        if self.broker is not None or self.channel is not None:raise ChrixError('environment already started or attached by this object')
        self.log=Path(log_path).open('xb')
        try:
            self.broker=self.runtime.popen(['start',self.name],stdin=subprocess.DEVNULL,stdout=self.log,stderr=subprocess.STDOUT)
            end=time.monotonic()+timeout
            while self.broker.poll() is None and time.monotonic()<end:
                r=self.runtime.cli('exec',self.name,'printf CHRIX-READY','--timeout','4',timeout=20,check=False)
                if r.returncode==0 and r.stdout==b'CHRIX-READY':break
                time.sleep(.25)
            else:raise ChrixError('guest not ready; inspect the specified local boot log')
            self.channel=_Channel(self.runtime,self.name);return self
        except BaseException:
            self.close();raise

    def call(self,tool,params,timeout=130,cancel=None):
        if self.channel is None:raise ChrixError('start the owned guest first')
        return self.channel.tool(tool,self.name,params,timeout,cancel)

    def execute(self,command,*,timeout=120,cancel=None):
        """Return (Linux exit code, UTF-8 text). For arbitrary bytes use read_file()."""
        if not 0<timeout<=120:raise ValueError('command timeout must be within 120 s')
        r=self.call('guest_exec',{'command':command},timeout,cancel);return r['exit'],r['output']

    def run(self,path,args=(),*,cwd='/',stdin=b'',timeout=120,cancel=None,abi='native'):
        """No shell. Return (Linux exit code, stdout bytes, stderr bytes) in this instance."""
        if not isinstance(path,str) or not path.startswith('/') or not isinstance(cwd,str) or not cwd.startswith('/') or isinstance(args,(str,bytes)) or type(timeout) is not int or not 0<timeout<=120:raise ValueError('absolute guest paths, argument vector and timeout 1..120 required')
        args=list(args)
        if len(args)>64 or any(not isinstance(s,str) or '\0' in s for s in [path,cwd,*args]) or not isinstance(stdin,bytes) or len(stdin)>49152:raise ValueError('invalid argument vector or binary stdin')
        if abi not in ('native','amd64','i386'):raise ValueError('unknown guest ABI')
        options={} if abi=='native' else {'abi':abi}
        r=self.call('guest_run',{'path':path,'args':args,'cwd':cwd,'stdinBase64':base64.b64encode(stdin).decode('ascii'),'timeout':timeout,**options},timeout+5,cancel)
        return r['exit'],base64.b64decode(r['stdoutBase64'],validate=True),base64.b64decode(r['stderrBase64'],validate=True)

    def create_file(self,path,data):
        if not path.startswith('/') or len(data)>65536:raise ValueError('absolute guest path and at most 64 KiB required')
        self.call('guest_create_file',{'path':path,'base64':base64.b64encode(data).decode('ascii')})

    def terminal(self,columns=80,rows=24):
        """Open a fresh Linux PTY; closing it does not stop a shared guest."""
        return Terminal(self,columns,rows)

    def read_file(self,path):
        if not path.startswith('/'):raise ValueError('absolute guest path required')
        return base64.b64decode(self.call('guest_read',{'path':path})['Base64'],validate=True)

    def close(self):
        try:
            if self.channel:self.channel.close()
            if self.broker and self.broker.poll() is None:
                self.runtime.cli('stop',self.name,timeout=230);code=self.broker.wait(25)
                if code:raise ChrixError(f'broker exit {code}')
        finally:
            if self.broker and self.broker.poll() is None:self.broker.terminate();self.broker.wait(20)
            if self.log:self.log.close()
            self.channel=None;self.broker=None;self.log=None

    def __enter__(self):return self
    def __exit__(self,*exc):self.close()


class Terminal:
    def __init__(self,env,columns,rows):
        self.env=env;self.handle=env.call('guest_terminal',{'action':'open','columns':columns,'rows':rows})['handle']

    def exchange(self,data=b''):
        """Return (accepted input bytes, available output bytes, shell exit code or None)."""
        if not self.handle or not isinstance(data,bytes) or len(data)>4096:raise ValueError('closed terminal or oversized input')
        r=self.env.call('guest_terminal',{'action':'io','handle':self.handle,'inputBase64':base64.b64encode(data).decode('ascii')})
        return r['accepted'],base64.b64decode(r['outputBase64'],validate=True),r['exit']

    def resize(self,columns,rows):self.env.call('guest_terminal',{'action':'resize','handle':self.handle,'columns':columns,'rows':rows})

    def close(self):
        if self.handle:self.env.call('guest_terminal',{'action':'close','handle':self.handle});self.handle=None

    def __enter__(self):return self
    def __exit__(self,*exc):self.close()
