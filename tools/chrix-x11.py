# SPDX-License-Identifier: GPL-2.0-or-later
"""View and control one guest X11 application. No host X server, TCP port or Windows share required."""
import argparse
from pathlib import Path
import queue
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'sdk/python'))
from chrix import Runtime
from chrix_x11 import X11


def window(display):
    import tkinter as tk
    root=tk.Tk();root.title('Chrix — '+Path(display.argv[0]).name);root.resizable(False,False)
    panel=tk.Label(root,borderwidth=0,highlightthickness=0);panel.pack();root.geometry(f'{display.w}x{display.h}')
    keys=queue.Queue(maxsize=128);frames=queue.Queue(maxsize=1);closed=threading.Event();errors=[];motion=[None]
    def send(*events):
        try:
            for ev in events:keys.put_nowait(ev)
        except queue.Full:errors.append('Input queue full; display closed rather than dropping a key release.');closed.set()
    def pointer(e):motion[0]=['move',max(0,min(display.w-1,e.x)),max(0,min(display.h-1,e.y))]
    def button(e,down):
        pointer(e);move=motion[0];motion[0]=None;send(move,['button',e.num,down]);panel.focus_set()
    panel.bind('<Motion>',pointer)
    for b in (1,2,3):
        panel.bind(f'<ButtonPress-{b}>',lambda e:button(e,True));panel.bind(f'<ButtonRelease-{b}>',lambda e:button(e,False))
    panel.bind('<MouseWheel>',lambda e:send(['button',4 if e.delta>0 else 5,True],['button',4 if e.delta>0 else 5,False]));panel.focus_set()
    root.bind('<KeyPress>',lambda e:send(['key',e.keysym,True]));root.bind('<KeyRelease>',lambda e:send(['key',e.keysym,False]))
    def work():
        try:
            while not closed.is_set():
                batch=[]
                while len(batch)<60:
                    try:batch.append(keys.get_nowait())
                    except queue.Empty:break
                if batch:display.events(batch)
                if display.status()['clientExit'] is not None:break
                if frames.empty():frames.put(display.frame())
                closed.wait(.15)
        except Exception as e:errors.append(str(e))
        finally:closed.set()
    worker=threading.Thread(target=work);worker.start()
    def tick():
        if closed.is_set():root.quit();return
        if motion[0] is not None and not keys.full():send(motion[0]);motion[0]=None
        try:raw=frames.get_nowait();img=tk.PhotoImage(data=raw,format='png');panel.configure(image=img);panel.image=img
        except queue.Empty:pass
        root.after(50,tick)
    root.protocol('WM_DELETE_WINDOW',closed.set);root.after(0,tick)
    try:root.mainloop()
    finally:closed.set();worker.join();root.destroy()
    if errors:raise RuntimeError(errors[0])


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',required=True);p.add_argument('--home',type=Path,required=True);p.add_argument('--capture',type=Path,help='capture one PNG in a NEW file instead of opening a window');p.add_argument('--size',default='640x480');p.add_argument('environment');p.add_argument('argv',nargs=argparse.REMAINDER);a=p.parse_args()
    argv=a.argv[1:] if a.argv[:1]==['--'] else a.argv
    w,h=map(int,a.size.split('x'));runtime=Runtime(a.bundle,a.home,a.bundle_pin)
    with runtime.connect(a.environment) as guest, X11(guest,argv,width=w,height=h) as display:
        if not a.capture:window(display);return
        limit=time.monotonic()+45
        while time.monotonic()<limit:
            s=display.status()
            if s['titles']:break
            if s['clientExit'] is not None:raise RuntimeError(f"client exited {s['clientExit']} before mapping a window")
            time.sleep(.15)
        else:raise RuntimeError('no named application window')
        raw=display.frame()
        with a.capture.open('xb') as f:f.write(raw)
        print(f'{w}x{h}, {len(raw)} PNG bytes: {a.capture}')


if __name__=='__main__':main()
