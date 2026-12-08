# Local Python SDK

`chrix.py` requires Windows x64, Python 3.11+, and a trusted prepared Chrix bundle. It uses only the Python standard library and the bundle's own CLI and instance-scoped MCP process. No Python package installation, admin privilege, remote worker or network access is required.

With `sdk/python` on `PYTHONPATH`, set `CHRIX_BUNDLE` and `CHRIX_BUNDLE_PIN` to the verified package path and its **independently supplied** inventory SHA-256. Use a fresh directory and environment name:

```python
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from chrix import Runtime

with TemporaryDirectory() as tmp:
    root = Path(tmp)
    runtime = Runtime(os.environ['CHRIX_BUNDLE'], root / 'home', os.environ['CHRIX_BUNDLE_PIN'])
    env = runtime.create('example')  # restricted, offline; no host shares
    with env.start(root / 'first.log'):
        code, output = env.execute('printf hello; exit 7')
        assert (code, output) == (7, 'hello')
        env.create_file('/root/message', b'hello\x00')
    with env.start(root / 'second.log'):
        assert env.read_file('/root/message') == b'hello\x00'
```

`start` needs a new log path each time. Leaving the context stops that broker and guest; committed files live in the environment home. File creation refuses to overwrite, and a single transfer is limited to 64 KiB. `execute(..., cancel=event)` accepts a `threading.Event`; cancellation raises `Cancelled` and a successful acknowledgement leaves the session usable. This is a **Windows** adapter, not a browser or mobile port. For the cancellation, restart and byte-for-byte checks see [`tests/sdk/local.py`](../../tests/sdk/local.py).

To control an **already running** instance, use `with runtime.connect('demo') as env:`. This context closes its MCP session, not the environment. `env.run('/usr/bin/sort', [], stdin=b'b\na\n')` returns `(0, b'a\nb\n', b'')`; arguments are not shell syntax. `with env.terminal(80, 24) as term:` opens a real guest PTY. `term.exchange(data)` returns `(input_bytes_accepted, output_bytes, exit_or_None)`; retry only any unaccepted suffix and poll while waiting for output. `term.resize(columns, rows)` updates the actual tty. To render an optional X11 client see [the application guide](../../tests/linux-apps/README.md).
