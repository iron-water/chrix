# Docker inside the ARM64 Ubuntu guest

These are integration tests, not a Docker installer. No Docker Desktop, host Docker socket, remote daemon, registry credentials or pre-running containers are used. Each invocation starts a fresh Chrix environment. The builder needs network access for signed, pinned Ubuntu packages and the pinned cross-compiler; the runtime tests do not need Internet access.

**Prepare once** in an x86-64 Ubuntu Linux builder with Python 3.11+, APT, the Ubuntu archive keyring, `curl`, `xz`, `fakeroot`, `squashfs-tools`, `binutils` and `e2fsprogs`. Run the scripts with `bash`. Set `BUNDLE` to an already verified Chrix Windows package accessible from both machines; on WSL use its `/mnt/...` path. `OUT` must be a **new** directory visible from Windows. The scripts do not update the builder's APT sources or install the downloaded ARM64 packages on it.

```sh
export G01_WORK="$HOME/.cache/chrix-oci-build"     # a new Linux directory
bash tests/oci/builder-inputs.sh "$G01_WORK" "$BUNDLE"
bash tests/oci/prepare.sh "$OUT" "$BUNDLE" engine
```

The preparation log prints a SHA-256 for `manifest.json`. Record it independently, along with the bundle inventory digest from the package builder. Supply these saved values to the runner; **do not** establish trust by hashing an unknown package before boot. Keep the generated files local. Manifest paths to the candidate root and initrd are relative: preserve their layout, or prepare again.

**Run** from non-elevated Windows PowerShell. `$bundle` and `$out` are Windows paths to the same verified inputs; `$scratch` is outside the input package.

```powershell
$a = @('--bundle',$bundle,'--expected-inventory-sha256',$bundlePin,
       '--assets',"$out/manifest.json",'--expected-assets-sha256',$fixturePin,'--scratch-root',$scratch)
python -B tests/oci/run.py @a
python -B tests/oci/run.py @a --engine
python -B tests/oci/run.py @a --engine --storage-probe "$out/engine-probe.elf"
python -B tests/oci/run.py @a --engine --storage-probe "$out/engine-probe.elf" --resources
python -B tests/oci/run.py @a --engine --network-probe "$out/net-probe.elf"
```

| Gate | What counts as a pass |
| --- | --- |
| `runc` | A new PID and mount namespace; the witness is PID 1, mounts a private tmpfs, exits 37, and leaves no mount or runtime state behind. |
| Offline Engine | The **guest's** `containerd` answers on its Unix socket. The **guest's** `dockerd` reports an ARM64 server. Load a local filesystem image; create, start, wait, read PID 1's output, remove; restart `dockerd` and repeat from persisted state. Uses `vfs`, no default bridge, container network `none`. |
| Storage and process count | Docker reports **`overlay2`** on a separate loop-backed ext4 filesystem. A container overwrites and unlinks two image files; a fresh container sees the original files and the previous named-volume bytes. With `PidsLimit=2`, exactly one additional process fits. |
| CPU and memory | The test needs the optional `CHRIX_KERNEL_PROFILE=containers` ARM64 kernel (`tools/chrix-kernel.sh` in a prepared native builder). It checks actual CFS throttle counters with a 10 ms/100 ms quota and actual OOM termination for a 24 MiB cgroup, not merely Docker's stored settings. The probe can touch at most 32 MiB. A missing controller or inconclusive result is not a pass. |
| Local networking | Separate **opt-in** run: a named Docker bridge, two containers using real TCP, a controlled service on the Ubuntu bridge gateway, then Docker's guest-IP publication followed by Chrix's Windows **127.0.0.1** publication. After the broker grant is revoked, the outer listener must refuse new connections while container-to-container traffic still works. This fixture exercises Docker's userspace proxy without iptables, Internet NAT, or a host-directory grant. |

All positive paths require a normal Ubuntu/worker shutdown and an unchanged package. A controller, bridge or default daemon startup failure is recorded separately; it does not invalidate an earlier, narrower offline result, and a kernel configuration option alone is never a runtime result. These tests do not qualify VPNs, public ingress or hostile workloads.
