// Called by verify.py only after it has checked the release and optional rootfs.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [sdk, rootfs] = process.argv.slice(2);
const { createKernel } = await import(pathToFileURL(sdk).href);
// No host directory, persistent disk or network backend is passed to the guest.
const mounts = rootfs ? { '/probe': { readOnly: true, fs: { 'ubuntu.tgz': readFileSync(rootfs) } } } : {};
const vm = await createKernel({ memoryMiB: 768, mounts });
async function check(script, expected) {
  const r = await vm.exec('sh', ['-ec', script], { user: 'root' });
  assert.equal(r.exitCode, 0, `guest exit=${r.exitCode} signal=${r.signal}: ${r.stderr}`);
  assert.deepEqual(r.stdout.trim().split('\n'), expected);
  console.log(r.stdout.trim());
}
try {
  await check('uname -mr; cat /proc/1/comm', ['7.3.4+ aarch64', 'busybox']);
  if (rootfs) {
    await check(`mkdir /tmp/ubuntu
tar -xzf /probe/ubuntu.tgz -C /tmp/ubuntu
chroot /tmp/ubuntu /bin/sh -ec '. /etc/os-release; echo "$ID $VERSION_ID"; dpkg --print-architecture; getconf GNU_LIBC_VERSION; if test -x /usr/lib/systemd/systemd; then echo has-systemd; else echo no-systemd; fi'`,
      ['ubuntu 26.04', 'arm64', 'glibc 2.43', 'no-systemd']);
  }
  vm.write('poweroff\n');
  const { code, kind } = await vm.exited;
  assert.deepEqual([code, kind], [0, 'halt']);
  console.log(`guest exit=${code} (${kind})`);
} finally {
  await vm.stop();
}
