# SPDX-License-Identifier: GPL-2.0-or-later
"""Zero-config out-of-the-box Python SDK acceptance test importing chrix.py directly from the assembled portable bundle."""
import sys
import tempfile
import threading
import time
from pathlib import Path

bundle = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(bundle / "sdk" / "python"))
from chrix import open_vm, Cancelled, ChrixError  # noqa: E402


def main():
    with tempfile.TemporaryDirectory(prefix="chrix-py-oob-") as tmp:
        home = Path(tmp) / "home"
        # ZERO manual bundle path or inventory SHA-256 passed — open_vm() auto-discovers its parent portable bundle!
        with open_vm(
            name="py-oob",
            home=home,
            profile="lightweight",
            arch="amd64",
            ram=256,
            mode="jit",
            shm=True,
            host_commands={"py-greet": lambda ctx: f"PY:{','.join(ctx['args'])}\n"},
        ) as vm:
            assert vm.execute("printf FROM-PY-OOB; exit 5") == (5, "FROM-PY-OOB")
            payload = b"python-zero-dep-sdk-" + bytes(range(64))
            vm.create_file("/root/py-oob.bin", payload)
            assert vm.read_file("/root/py-oob.bin") == payload
            try:
                vm.create_file("/root/py-oob.bin", b"no-overwrite")
                raise AssertionError("overwrote existing file")
            except ChrixError:
                pass

            # Cancellation
            cancel = threading.Event()
            t = threading.Timer(1.0, cancel.set)
            t.start()
            try:
                try:
                    vm.execute("exec sleep 30", cancel=cancel)
                    raise AssertionError("not cancelled")
                except Cancelled:
                    pass
            finally:
                t.join()

            # Host command Python callback + unlisted denial
            rc, out = vm.execute("/usr/local/bin/chrix-host py-greet one two")
            assert (rc, out) == (0, "PY:one,two\n"), f"py callback mismatch: {(rc, out)}"
            rc_d, _ = vm.execute("/usr/local/bin/chrix-host nope")
            assert rc_d == 126

            # Controlled kwshm via Python SDK
            vm.shm.create("pybuf", 1024)
            vm.shm.write("pybuf", 0, b"HELLO-SHM-PY")
            assert vm.execute("/usr/local/bin/chrix-shm read pybuf 0 12") == (0, "HELLO-SHM-PY")
            assert vm.execute("/usr/local/bin/chrix-shm write pybuf 16 REPLY-PY")[0] == 0
            assert vm.shm.read("pybuf", 16, 8) == b"REPLY-PY"

            # vm.fetch() over vsock
            vm.execute("""nohup node -e "require('http').createServer((q,r)=>{r.writeHead(200,{'Content-Type':'text/plain'});r.end('PY-FETCH:'+q.url);}).listen(18082,'127.0.0.1',()=>console.log('UP'))" >/tmp/py-srv.log 2>&1 </dev/null & sleep 1""")
            resp = None
            last_err = None
            for _ in range(40):
                try:
                    resp = vm.fetch(18082, "/status")
                    break
                except ChrixError as e:
                    last_err = e
                    time.sleep(0.5)
            assert resp is not None and resp["status"] == 200 and resp["text"] == "PY-FETCH:/status", f"fetch mismatch: {resp} err={last_err}"

            print("PASS zero-dep Python SDK out-of-box (auto-discovered portable bundle): exec, file I/O, cancel, Python callback hostCommand + denial, kwshm, vm.fetch()")


if __name__ == "__main__":
    main()
