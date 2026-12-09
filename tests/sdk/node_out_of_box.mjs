// SPDX-License-Identifier: GPL-2.0-or-later
// Zero-config out-of-the-box Node SDK acceptance test importing chrix.mjs directly from the assembled portable bundle.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const bundleDir = resolve(process.argv[2]);
const sdkUrl = pathToFileURL(join(bundleDir, 'sdk', 'js', 'chrix.mjs')).href;
const { createVm } = await import(sdkUrl);

const home = mkdtempSync(join(tmpdir(), 'chrix-node-oob-'));
try {
  // ZERO manual bundle path or inventorySha256 passed — createVm() auto-discovers its parent portable bundle & verifies inventory.sha256!
  const vm = await createVm({
    name: 'node-oob',
    home,
    profile: 'lightweight',
    arch: 'amd64',
    ram: 256,
    mode: 'jit',
    shm: true,
    hostCommands: {
      'js-upper': ctx => `JS:${ctx.args.join('-').toUpperCase()}\n`,
      'builtin-sha': 'builtin:sha256',
    },
  });
  try {
    const r1 = await vm.exec('printf FROM-NODE-OOB; exit 7');
    if (r1.code !== 7 || r1.output !== 'FROM-NODE-OOB') throw new Error(`exec mismatch: ${JSON.stringify(r1)}`);

    const data = Buffer.from('node-sdk-zero-dep-binary-0123456789');
    await vm.createFile('/root/node-oob.bin', data);
    const back = await vm.read('/root/node-oob.bin');
    if (!back.equals(data)) throw new Error('file roundtrip mismatch');

    // Host command JS callback + builtin + unlisted denial
    const hc1 = await vm.exec('/usr/local/bin/chrix-host js-upper hello world');
    if (hc1.code !== 0 || hc1.output !== 'JS:HELLO-WORLD\n') throw new Error(`js hostCommand mismatch: ${JSON.stringify(hc1)}`);
    const hcDeny = await vm.exec('/usr/local/bin/chrix-host not-allowed');
    if (hcDeny.code !== 126) throw new Error(`unlisted hostCommand not denied: ${JSON.stringify(hcDeny)}`);

    // Controlled kwshm via SDK
    await vm.shm.create('jsbuf', 1024);
    await vm.shm.write('jsbuf', 0, 'HELLO-SHM-JS');
    const gShm = await vm.exec('/usr/local/bin/chrix-shm read jsbuf 0 12');
    if (gShm.code !== 0 || gShm.output !== 'HELLO-SHM-JS') throw new Error(`shm guest read mismatch: ${JSON.stringify(gShm)}`);
    await vm.exec('/usr/local/bin/chrix-shm write jsbuf 32 FROM-GUEST-JS');
    const hShm = await vm.shm.read('jsbuf', 32, 13);
    if (hShm.data.toString('utf8') !== 'FROM-GUEST-JS') throw new Error(`shm host read mismatch: ${hShm.data.toString('utf8')}`);

    // vm.fetch() over vsock (zero host listening port)
    await vm.exec(`nohup node -e "require('http').createServer((q,r)=>{r.writeHead(200,{'Content-Type':'application/json'});r.end(JSON.stringify({ok:true,url:q.url}));}).listen(18081,'127.0.0.1',()=>console.log('UP'))" >/tmp/node-srv.log 2>&1 </dev/null & sleep 1`);
    let resp, lastErr;
    for (let i = 0; i < 40; i++) {
      try { resp = await vm.fetch(18081, '/ping'); break; } catch (e) { lastErr = e; await new Promise(r => setTimeout(r, 500)); }
    }
    if (!resp || resp.status !== 200 || resp.json().url !== '/ping') throw new Error(`vm.fetch mismatch: ${JSON.stringify(resp)} lastErr=${lastErr?.message}`);

    console.log('PASS zero-dep Node SDK out-of-box (auto-discovered portable bundle): exec, file I/O, JS callback hostCommand + denial, kwshm, vm.fetch()');
  } finally {
    await vm.close();
  }
} finally {
  rmSync(home, { recursive: true, force: true });
}
