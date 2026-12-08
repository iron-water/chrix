# Run ordinary Linux applications

These paths run guest programs, not their Windows equivalents. Start a named Ubuntu ARM64 environment with a **matching rebuilt CLI, worker and initramfs**. In a second non-elevated PowerShell:

```powershell
.\chrix.exe shell demo
.\chrix.exe run demo --cwd /tmp -- /usr/bin/printf '%s\n' 'a single argument with spaces'
.\chrix.exe upload demo .\input.zip /root/input.zip
.\chrix.exe download demo /root/input.zip .\copy.zip
```

`shell` allocates a new guest PTY and Bash in a running instance. It is separate from the boot console. `Ctrl+C` goes to the foreground guest job, resize updates the guest window, and `Ctrl+]` closes **that shell only**. Programmatic clients must poll a terminal at least once per minute. `run` uses an absolute Linux executable with literal argv and an absolute guest cwd (`/` by default); shell expansion is never implicit. `--stdin` reads up to 48 KiB, stdout and stderr are separate, with 65,532 bytes combined; a program's Linux exit code is returned. Use `exec` only when you actually want a shell expression. `put/get` retain the 64 KiB contract; `upload/download` use multiple bounded frames and will not replace a destination. Limit: 1 GiB per file. An upload needs a guest filesystem with `O_TMPFILE` and no-replace link support; unsupported backends fail explicitly. An interrupted partial upload is not installed under the requested filename.

## Software X11 display

For a guest with `Xvfb`, Xauth, libX11, libXtst, fonts and an X client, the [local viewer](../../tools/chrix-x11.py) displays actual guest pixels and sends keyboard/pointer events into that private X display. It needs Python 3.11+ with Tk on Windows, not a Windows X server. No new host TCP listener, host filesystem grant, window capture or public Internet is needed. Ordinary user files and existing X sessions are not opened. The viewer starts and owns its guest GUI session; the guest supervisor retires it on explicit close or lease expiry. This is a CPU-rendered X11 path, **not** Wayland, GL/Vulkan acceleration, a desktop distribution or a browser-local kernel.

```powershell
python tools/chrix-x11.py --bundle $bundle --bundle-pin $pin --home $envHome demo -- /usr/bin/xmessage 'Hello from Linux'
python tools/chrix-x11.py --bundle $bundle --bundle-pin $pin --home $envHome --capture .\new-frame.png demo -- /usr/bin/xmessage 'Hello from Linux'
```

The minimal runtime does not ship all X packages. To prepare a separate **local-only** ARM64 graphics overlay with no host package install, use the signed private APT cache described in [`tests/oci`](../oci/README.md), then run in the Linux builder:

```sh
python3 tools/chrix-x11-kit.py --bundle "$BUNDLE" --bundle-pin "$BUNDLE_PIN" \
  --apt-cache "$G01_WORK/work/devkit-20261124" --out "$NEW_X11_DIR"
```

Preserve the manifest digest printed by the builder. Set `CHRIX_ASSETS` to this new `manifest.json` in the **CLI which creates and starts a fresh environment**; do not point a live workload or existing disk at different assets. Windows programs and the matching guest initrd come from the normal verified bundle. The optional X packages and images are not redistributed by this repository.

## Reproduction and scope

All runners use new scratch directories. Substitute the package digest obtained from the trusted builder. `run.py` boots a real Ubuntu systemd environment, while `compare.py` uses the same read-only ARM64 Ubuntu root and bootstrap in both Chrix and the pinned unkernel release (not two full distro boots). The workload tests text processing, editing, tar/gzip recovery and refusal of corruption, SQLite rollback/reopen, and curl over a guest-loopback HTTP server. Missing binaries, mismatching results, a nonzero gate, or unclean shutdown are not passes.

```powershell
python tests/linux-apps/run.py --bundle $bundle --bundle-pin $pin --out-parent $scratch
python tests/linux-apps/files.py --bundle $bundle --bundle-pin $pin --out-parent $scratch
python tests/linux-apps/terminal.py --bundle $bundle --bundle-pin $pin --out-parent $scratch
python tests/linux-apps/compare.py --bundle $bundle --bundle-pin $pin --archive $pinnedUnkernelTgz --out-parent $scratch
python tests/linux-apps/x11.py --bundle $bundle --bundle-pin $pin --assets $xManifest --assets-pin $xPin --out-parent $scratch
python tests/linux-apps/compare.py --bundle $bundle --bundle-pin $pin --archive $pinnedUnkernelTgz --x11-assets $xManifest --x11-pin $xPin --out-parent $scratch
node tests/linux-apps/node-sdk.mjs $bundle $pin $scratch
```

The **separate amd64** fixture runs unmodified Ubuntu `klibc-utils` `2.0.14-1ubuntu2` executables and their supplied ELF interpreter. Native Linux source inputs are *not* substituted for these binaries. `amd64_image.py` needs the immutable Ubuntu `20261124T120000Z` resolute InRelease and uncompressed signed `main/binary-amd64/Packages`, plus `klibc-utils.deb` and `libklibc.deb` (pins are in the builder). The small `/init` only supervises the real programs:

```sh
python3 tests/linux-apps/amd64_image.py --inrelease "$INRELEASE" --index "$PACKAGES" --packages "$DEBS" --out "$NEW_AMD64_DIR"
```

```powershell
python tests/linux-apps/amd64_boot.py --bundle $bundle --bundle-pin $pin --image "$amd64Dir/ubuntu-klibc.cpio" --image-pin $imagePin --out-parent $scratch
```

A passing klibc shell is **not** a passing amd64 glibc loader, amd64 Ubuntu boot, or Node test. See the [glibc compatibility gate](../x64/BASELINE.md).
