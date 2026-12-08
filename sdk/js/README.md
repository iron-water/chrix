# Local JavaScript SDK

There are two execution paths. `Runtime` below connects to the Windows PE worker. [`PortableMachine`](portable.mjs) explicitly boots the local Chrix Wasm kernel in Node (tested with Node 26.14.0). It can cold boot Alpine/Debian, use 1/2/4 vCPUs, run programs, open a bounded guest-loopback HTTP endpoint and checkpoint/resume in a new **OS process**. See the [static-asset builder](../browser/README.md), then use `node tools/chrix-portable.mjs run work --assets DIR --pin HASH --home NEW_HOME --cpus 4 --distro debian -- /usr/bin/dpkg-query -W dpkg`. No local Windows broker, installed Linux or remote server is needed on that execution path. The backends do not share disk or checkpoint formats.

Exchange ordinary files between the backends instead: `chrix-portable.mjs upload NAME [same options] -- HOST_FILE /root/new-file` or `download NAME [same options] -- /root/file NEW_HOST_FILE`. A transfer refuses existing destinations and is followed by guest shutdown. Host download publication uses a hard link within the chosen directory; a filesystem that cannot safely publish without replacement is refused, not overwritten. Uploads do not implicitly grant execution permission: use guest `chmod +x` only for an executable you trust.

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
