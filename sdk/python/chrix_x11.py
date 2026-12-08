# SPDX-License-Identifier: GPL-2.0-or-later
"""Display an X11 Linux application locally through the existing instance-scoped control channel."""
import hashlib
import json
import struct
from pathlib import Path
import time
import uuid

from chrix import ChrixError


class X11:
    """Owns one transient guest Xvfb and its application; does not stop or reconfigure the guest."""
    def __init__(self,environment,argv,*,width=640,height=480):
        if not argv or isinstance(argv,str) or not argv[0].startswith('/') or not 128<=width<=1280 or not 96<=height<=1024:raise ValueError('absolute guest program and supported geometry required')
        self.env=environment;self.argv=list(argv);self.w=width;self.h=height;self.ident=uuid.uuid4().hex
        self.unit='chrix-x11-'+self.ident;self.script='/run/'+self.unit+'.py';self.log='/run/'+self.unit+'.log';self.started=False;self.uploaded=False;self.logged=False

    def checked(self,program,args):
        rc,out,err=self.env.run(program,args)
        if rc:raise ChrixError(f'{program}: exit={rc}: {err[-500:].decode(errors="replace")}')
        return out

    def __enter__(self):
        if self.uploaded or self.started:raise ChrixError('display already started')
        self.checked('/usr/bin/test',['-x','/usr/bin/Xvfb'])
        content=Path(__file__).with_name('chrix_x11_guest.py').read_bytes();self.env.create_file(self.script,content);self.uploaded=True
        try:
            self.env.create_file(self.log,b'');self.logged=True
            self.checked('/usr/bin/python3',['-I','-B',self.script,'launch',self.ident,str(self.w),str(self.h),*self.argv]);self.started=True
            limit=time.monotonic()+240
            while time.monotonic()<limit:
                rc,_,_=self.env.run('/usr/bin/test',['-f','/run/'+self.unit+'/state'])
                if not rc:return self
                if self.env.run('/usr/bin/test',['-d','/run/'+self.unit])[0]!=0:
                    log=self.env.run('/usr/bin/tail',['-c','1600','--',self.log])[1]
                    raise ChrixError('X11 startup: '+log[-1000:].decode(errors='replace'))
                time.sleep(.3)
            log=self.env.run('/usr/bin/tail',['-c','1600','--',self.log])[1];raise ChrixError('guest Xvfb did not become ready: '+log.decode(errors='replace'))
        except BaseException:self.close();raise

    def action(self,*args):
        if not self.started:raise ChrixError('display not started')
        return self.checked('/usr/bin/python3',['-I','-B',self.script,'action',self.ident,*args])

    def status(self):return json.loads(self.action('status'))

    def events(self,events):
        if not 1<=len(events)<=64:raise ValueError('batch must contain 1..64 input events')
        self.action('events',json.dumps(events,separators=(',',':')))

    def frame(self):
        data=self.action('frame')
        def checked(raw):
            if len(raw)<33 or raw[:16]!=b'\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR' or struct.unpack_from('>II',raw,16)!=(self.w,self.h) or raw[24:29]!=bytes([8,2,0,0,0]):raise ChrixError('unexpected frame header or dimensions')
            return raw
        if data.startswith(b'\x89PNG\r\n\x1a\n'):return checked(data)
        info=json.loads(data);length=info['bytes']
        if not 60000<length<4<<20:raise ChrixError('unexpected frame size')
        buf=bytearray()
        while len(buf)<length:
            n=min(49152,length-len(buf));part=self.action('chunk',str(len(buf)),str(n))
            if len(part)!=n:raise ChrixError('short frame read')
            buf.extend(part)
        if hashlib.sha256(buf).hexdigest()!=info['sha256']:raise ChrixError('frame changed while reading')
        return checked(bytes(buf))

    def close(self):
        if self.started:
            self.checked('/usr/bin/python3',['-I','-B',self.script,'stop',self.ident]);self.started=False
        if self.logged:self.checked('/usr/bin/rm',['-f','--',self.log]);self.logged=False
        if self.uploaded:self.checked('/usr/bin/rm',['-f','--',self.script]);self.uploaded=False

    def __exit__(self,*_):self.close()
