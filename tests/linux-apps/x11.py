# SPDX-License-Identifier: GPL-2.0-or-later
"""Render a distribution xmessage and deliver real XTEST input through the instance-bound SDK."""
import argparse
import json
from pathlib import Path
import struct
import sys
import time

ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT/'sdk/python'),str(ROOT/'tests/storage-refs')]
import guest_session as gs
from chrix import Runtime
from chrix_x11 import X11


def main(a):
    manifest=a.assets.resolve(strict=True);bundle=a.bundle.resolve(strict=True);gs.need(gs.sha(manifest)==a.assets_pin,'X11 input pin');assets=json.loads(manifest.read_bytes());plain=json.loads((bundle/'assets/manifest.json').read_bytes())
    for k in ('Initrd','Root','Blank'):gs.need(gs.sha(manifest.parent/assets[k])==assets[k+'Sha'],'X11 asset '+k)
    gs.need(all(assets[k+'Sha']==plain[k+'Sha'] for k in ('Initrd','Root')),'mismatched guest input')
    gs.PRIVATE=a.out_parent.resolve()
    def exercise(s):
        s.env['CHRIX_ASSETS']=str(manifest);name='xwindow';s.cli('create',name,'restricted','--offline');s.report['graphicsAssetsSha256']=a.assets_pin
        with s.boot(name,'jit'):
            s.command(name,"test ! -e /sys/class/net/eth0 && ! grep -q ' 9p ' /proc/mounts")
            with Runtime(bundle,s.home,a.bundle_pin).connect(name) as env:
                with X11(env,['/usr/bin/xmessage','-title','Chrix X11 proof','-geometry','250x110+20+20','-buttons','OK:37','-default','OK','Chrix Linux application'],width=320,height=180) as x:
                    limit=time.monotonic()+50
                    while time.monotonic()<limit:
                        info=x.status()
                        if 'Chrix X11 proof' in info['titles']:break
                        time.sleep(.25)
                    else:raise ValueError('xmessage window not mapped')
                    image=x.frame();(s.dir/'xmessage.png').write_bytes(image);gs.need(image[:8]==b'\x89PNG\r\n\x1a\n' and struct.unpack_from('>II',image,16)==(320,180),'wrong PNG dimensions')
                    # Decoder independent of the guest encoder. Tk loads the real screenshot offscreen.
                    import tkinter as tk
                    ui=tk.Tk();ui.withdraw()
                    try:
                        pic=tk.PhotoImage(master=ui,data=image,format='png');colors={pic.get(px,py) for px in range(0,320,5) for py in range(0,180,5)};gs.need(pic.width()==320 and pic.height()==180 and len(colors)>1,'no visible application pixels')
                    finally:ui.destroy()
                    s.report.update(screenSha256=gs.sha(s.dir/'xmessage.png'),display=info,distinctSampleColors=len(colors))
                    x.events([['move',60,60],['key','Return',True],['key','Return',False]])
                    limit=time.monotonic()+35
                    while time.monotonic()<limit:
                        rc=x.status()['clientExit']
                        if rc is not None:break
                        time.sleep(.2)
                    gs.need(rc==37,f'xmessage did not accept Return: {rc}');s.report['appExit']=rc
                gs.need(env.run('/usr/bin/test',['!','-e','/run/'+x.unit])[0]==0,'private display state left behind')
        return 'pass'
    return gs.run('x11',bundle,exercise,expected_inventory_sha256=a.bundle_pin)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--assets',type=Path,required=True);p.add_argument('--assets-pin',type=gs.inventory_pin,required=True);p.add_argument('--out-parent',type=Path,required=True);sys.exit(main(p.parse_args()))
