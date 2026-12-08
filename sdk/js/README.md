# Local JavaScript SDK

`chrix.mjs` uses built-in Node modules only. Use Node 22+ on Windows x64 and a matching prepared Chrix runtime; no npm install, network grant, WSL or external daemon is required on the execution path. This is a **Node adapter on Windows**, not an implementation of browser-local execution.

```js
import { Runtime } from './sdk/js/chrix.mjs';

const runtime = await Runtime.open({bundle: process.env.CHRIX_BUNDLE,
  inventorySha256: process.env.CHRIX_BUNDLE_PIN, home: process.env.CHRIX_HOME});
await runtime.create('first-js'); // new restricted/offline environment
const guest = await runtime.start('first-js', {logPath: 'new-boot.log'});
try {
  const {code, stdout, stderr} = await guest.session.run('/usr/bin/sort', [], {
    stdin: Buffer.from('beta\nalpha\n'), cwd: '/tmp'
  });
  if (code !== 0) throw new Error(stderr.toString());
  console.log(stdout.toString()); // alpha, then beta
  await guest.session.createFile('/root/sorted', stdout); // refuses to overwrite
} finally { await guest.close(); }
```

`runtime.connect(name)` attaches to a running instance; closing just that session leaves the guest running. `runtime.start` owns its broker and stops the environment on `close`. The guest disk stays in the specified home. Obtain the inventory digest from the trusted builder, not from an unverified runtime.

`session.run(path, argv, {stdin, cwd, timeout, signal})` passes literal strings to `execv`, returns binary stdout/stderr and the Linux exit code, and accepts an `AbortSignal`. Cancellation does not change the caller's grants. `createFile` / `read` have a 64 KiB single-message limit; stdin is capped at 48 KiB, stdout/stderr together at 65,532 bytes. Use CLI `upload`/`download` for bigger files. The [real integration check](../../tests/linux-apps/node-sdk.mjs) uses two boots and keeps its log and file witnesses local.
