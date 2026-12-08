# SPDX-License-Identifier: GPL-2.0-or-later
"""Guest half of the optional software X11 display. All X sockets and files stay in Linux."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import struct
import subprocess
import sys
import time
import zlib


def check(ok,text):
    if not ok:raise ValueError(text)


def xauthority(path):
    # FamilyWild, no address or number: the one secret works for the display Xvfb allocates.
    fields=(b'',b'',b'MIT-MAGIC-COOKIE-1',os.urandom(16))
    with path.open('xb') as f:f.write(b'\xff\xff'+b''.join(struct.pack('>H',len(s))+s for s in fields))


def service(d,w,h,argv):
    check(128<=w<=1280 and 96<=h<=1024 and argv and argv[0].startswith('/'),'invalid display dimensions or guest program')
    check(Path('/usr/bin/Xvfb').is_file(),'install the guest Xvfb package first');os.umask(0o077)
    server=client=None;state=d/'state';auth=d/'authority';stop=False
    def end(*_):
        nonlocal stop;stop=True
    signal.signal(signal.SIGTERM,end);signal.signal(signal.SIGINT,end)
    def record(obj):
        tmp=d/'state.new';tmp.write_text(json.dumps(obj));tmp.replace(state)
    try:
        print('starting X11 guest display',file=sys.stderr,flush=True)
        xauthority(auth);rx,tx=os.pipe()
        with os.fdopen(rx,'rb',buffering=0) as displayfd:
            try:
                server=subprocess.Popen(['/usr/bin/Xvfb','-displayfd',str(tx),'-screen','0',f'{w}x{h}x24','-nolisten','tcp','-noreset','-auth',str(auth)],pass_fds=(tx,),stdin=subprocess.DEVNULL)
            finally:os.close(tx)
            print('waiting for Xvfb display number',file=sys.stderr,flush=True)
            check(select.select([displayfd],[],[],160)[0],'Xvfb readiness timeout');number=displayfd.readline(10).strip();check(number.isdigit(),'Xvfb failed to allocate a display')
        display=':'+number.decode();client=subprocess.Popen(argv,env={**os.environ,'DISPLAY':display,'XAUTHORITY':str(auth),'GDK_BACKEND':'x11','QT_QPA_PLATFORM':'xcb'},stdin=subprocess.DEVNULL)
        print('X11 server ready; client launched',file=sys.stderr,flush=True)
        obj={'width':w,'height':h,'display':display,'clientExit':None};record(obj)
        born=seen=time.monotonic();stamp=(d/'lease').stat().st_mtime_ns
        while not stop and not (d/'stop').exists() and server.poll() is None:
            now=time.monotonic();s=(d/'lease').stat().st_mtime_ns
            if s!=stamp:seen=now;stamp=s
            if now-seen>180 or now-born>8*3600:break
            rc=client.poll()
            if rc!=obj['clientExit']:obj['clientExit']=rc;record(obj)
            time.sleep(.1)
        if not stop and server.poll() is not None:raise RuntimeError('X server exited')
    finally:
        for child in (client,server):
            if child is not None and child.poll() is None:
                child.terminate()
                try:child.wait(3)
                except subprocess.TimeoutExpired:child.kill();child.wait(3)
        for name in ('frame','state.new','state','authority','stop','lease'):(d/name).unlink(missing_ok=True)
        d.rmdir()


def launch(d,ident,args):
    # No systemd dependency and no shared daemon. Never signal by a PID supplied by
    # the host. The per-session supervisor owns/reaps these two exact child objects.
    os.umask(0o077);d.mkdir(mode=0o700);(d/'lease').touch(exist_ok=False)
    try:
        with (d.parent/(d.name+'.log')).open('ab') as log:
            subprocess.Popen([sys.executable,'-I','-B',__file__,'serve',ident,*args],start_new_session=True,stdin=subprocess.DEVNULL,stdout=log,stderr=log,close_fds=True)
    except BaseException:(d/'lease').unlink();d.rmdir();raise


def retire(d):
    if not d.exists():return
    (d/'stop').touch();end=time.monotonic()+30
    while d.exists() and time.monotonic()<end:time.sleep(.1)
    check(not d.exists(),'display did not acknowledge retirement')


U=C.c_ulong;I=C.c_int;P=C.c_void_p
class Image(C.Structure):
    _fields_=[(n,I) for n in ('width','height','xoffset','format')]+[('data',P)]+[(n,I) for n in ('byte_order','bitmap_unit','bitmap_bit_order','bitmap_pad','depth','bytes_per_line','bits_per_pixel')]+[(n,U) for n in ('red_mask','green_mask','blue_mask')]


def png(w,h,rows):
    def chunk(tag,raw):return struct.pack('>I',len(raw))+tag+raw+struct.pack('>I',zlib.crc32(tag+raw))
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(rows,1))+chunk(b'IEND',b'')


class Display:
    def __init__(self,d,state):
        x=C.CDLL('libX11.so.6');self.x=x
        def sig(lib,name,ret,*params):fn=getattr(lib,name);fn.argtypes=list(params);fn.restype=ret;return fn
        sig(x,'XOpenDisplay',P,C.c_char_p);sig(x,'XCloseDisplay',I,P);sig(x,'XDefaultRootWindow',U,P)
        sig(x,'XGetImage',C.POINTER(Image),P,U,I,I,C.c_uint,C.c_uint,U,I);sig(x,'XDestroyImage',I,C.POINTER(Image))
        sig(x,'XQueryTree',I,P,U,C.POINTER(U),C.POINTER(U),C.POINTER(C.POINTER(U)),C.POINTER(C.c_uint));sig(x,'XFree',I,P)
        sig(x,'XFetchName',I,P,U,C.POINTER(P));sig(x,'XStringToKeysym',U,C.c_char_p);sig(x,'XKeysymToKeycode',C.c_uint,P,U);sig(x,'XSync',I,P,I)
        # A window may close between XQueryTree and XFetchName. Treat BadWindow as
        # a vanished entry rather than allowing Xlib's default error handler to exit.
        handler=C.CFUNCTYPE(I,P,P);self.handler=handler(lambda _p,_e:0);sig(x,'XSetErrorHandler',P,handler)(self.handler)
        self.xt=C.CDLL('libXtst.so.6');sig(self.xt,'XTestFakeMotionEvent',I,P,I,I,I,U);sig(self.xt,'XTestFakeButtonEvent',I,P,C.c_uint,I,U);sig(self.xt,'XTestFakeKeyEvent',I,P,C.c_uint,I,U)
        os.environ['XAUTHORITY']=str(d/'authority');self.conn=x.XOpenDisplay(state['display'].encode());check(self.conn,'X authority or connection refused');self.root=x.XDefaultRootWindow(self.conn)
    def titles(self):
        root=U();parent=U();children=C.POINTER(U)();n=C.c_uint();names=[]
        check(self.x.XQueryTree(self.conn,self.root,C.byref(root),C.byref(parent),C.byref(children),C.byref(n)),'XQueryTree')
        try:
            for win in children[:min(n.value,256)]:
                value=P()
                if self.x.XFetchName(self.conn,win,C.byref(value)) and value.value:
                    try:names.append(C.string_at(value).decode('utf8','replace')[:120])
                    finally:self.x.XFree(value)
        finally:
            if children:self.x.XFree(children)
        return names
    def frame(self,w,h):
        im=self.x.XGetImage(self.conn,self.root,0,0,w,h,U(-1),2);check(im,'XGetImage failed')
        try:
            v=im.contents;check(v.width==w and v.height==h and v.bits_per_pixel==32 and v.depth==24 and v.byte_order==0 and (v.red_mask,v.green_mask,v.blue_mask)==(0xff0000,0xff00,0xff) and w*4<=v.bytes_per_line<=w*4+128,'unsupported XImage layout')
            data=C.string_at(v.data,v.bytes_per_line*h);rows=bytearray((1+w*3)*h)
            for y in range(h):
                pix=data[y*v.bytes_per_line:y*v.bytes_per_line+4*w];a=y*(1+w*3)+1;z=a+3*w
                rows[a:z:3]=pix[2::4];rows[a+1:z:3]=pix[1::4];rows[a+2:z:3]=pix[0::4]
            return png(w,h,rows)
        finally:self.x.XDestroyImage(im)
    def event(self,ev,w,h):
        t=ev[0];c=self.conn
        if t=='move' and len(ev)==3:
            x,y=ev[1:];check(type(x) is int and type(y) is int and 0<=x<w and 0<=y<h,'outside display');ok=self.xt.XTestFakeMotionEvent(c,0,x,y,0)
        elif t=='button' and len(ev)==3:
            b,press=ev[1:];check(type(b) is int and 1<=b<=5 and type(press) is bool,'invalid button');ok=self.xt.XTestFakeButtonEvent(c,b,press,0)
        elif t=='key' and len(ev)==3:
            name,press=ev[1:];check(isinstance(name,str) and re.fullmatch('[a-zA-Z0-9_]{1,64}',name) and type(press) is bool,'invalid keysym');code=self.x.XKeysymToKeycode(c,self.x.XStringToKeysym(name.encode()));check(code,'unknown key');ok=self.xt.XTestFakeKeyEvent(c,code,press,0)
        else:raise ValueError('invalid X event')
        check(ok,'XTEST refused input')


def action(d,argv):
    os.utime(d/'lease',None)
    state=json.loads((d/'state').read_bytes());w,h=state['width'],state['height'];cmd=argv[0]
    if cmd=='chunk':
        offset,n=map(int,argv[1:]);check(0<=offset<4<<20 and 0<n<=49152,'frame slice');f=d/'frame'
        with f.open('rb') as src:src.seek(offset);sys.stdout.buffer.write(src.read(n))
        return
    display=Display(d,state)
    try:
        if cmd=='status':print(json.dumps({**state,'titles':display.titles()}))
        elif cmd=='events':
            events=json.loads(argv[1]);check(isinstance(events,list) and 1<=len(events)<=64,'event count')
            for ev in events:display.event(ev,w,h)
            display.x.XSync(display.conn,0)
        elif cmd=='frame':
            data=display.frame(w,h)
            if len(data)<=60000:sys.stdout.buffer.write(data)
            else:
                with (d/'frame').open('wb') as f:f.write(data)
                print(json.dumps({'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}))
        else:raise ValueError('unknown display operation')
    finally:display.x.XCloseDisplay(display.conn)


if __name__=='__main__':
    mode,ident,*args=sys.argv[1:];check(re.fullmatch('[0-9a-f]{32}',ident),'invalid session id');directory=Path('/run')/('chrix-x11-'+ident)
    if mode=='launch':launch(directory,ident,args)
    elif mode=='stop':retire(directory)
    elif mode=='serve':service(directory,int(args[0]),int(args[1]),args[2:])
    elif mode=='action':action(directory,args)
    else:raise SystemExit(2)
