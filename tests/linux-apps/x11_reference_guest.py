# SPDX-License-Identifier: GPL-2.0-or-later
import hashlib
import json
import secrets
import subprocess
import sys
import time

ident=secrets.token_hex(16);tool=['/usr/bin/python3','-I','-B','/run/display-guest.py'];app=['/usr/bin/xmessage','-title','Chrix X11 proof','-geometry','250x110+20+20','-buttons','OK:37','-default','OK','Chrix Linux application']
subprocess.run([*tool,'launch',ident,'320','180',*app],check=True)
def action(*args):return subprocess.check_output([*tool,'action',ident,*args],stderr=subprocess.DEVNULL,timeout=45)
try:
    limit=time.monotonic()+200
    while time.monotonic()<limit:
        try:
            s=json.loads(action('status'))
            if 'Chrix X11 proof' in s['titles']:break
        except subprocess.CalledProcessError:pass
        time.sleep(.25)
    else:raise RuntimeError('could not draw xmessage')
    image=action('frame');digest=hashlib.sha256(image).hexdigest()
    if not image.startswith(b'\x89PNG\r\n\x1a\n'):raise ValueError('unexpected frame')
    action('events',json.dumps([['move',60,60],['key','Return',True],['key','Return',False]]))
    limit=time.monotonic()+45
    while time.monotonic()<limit:
        rc=json.loads(action('status'))['clientExit']
        if rc is not None:break
    if rc!=37:raise RuntimeError(f'client exit {rc}')
    print('X11-APP '+json.dumps({'title':'Chrix X11 proof','width':320,'height':180,'screenSha256':digest,'clientExit':rc},sort_keys=True),flush=True)
finally:subprocess.run([*tool,'stop',ident],check=True,timeout=45)
