# Chrix

[简体中文](README.zh-CN.md)

Chrix runs a Linux kernel inside a regular Windows x64 process. The kernel is compiled to native x64 code; a separate C# engine executes Linux user programs. System calls go to the Linux kernel, not to a Windows compatibility layer. This execution path does not start WSL or a virtual machine.

Development priority is the **full capability set of the pinned unkernel release**. WSL2 is a separate Windows development and performance reference. Android-specific kernel and APK work comes **after** the general Linux, execution, device and platform gaps, not ahead of them.

The **ARM64** engine boots Ubuntu 26.04 with systemd and runs normal distribution programs. The **x86-64** engine runs selected static programs and unmodified Ubuntu klibc utilities, including their shell and shared ELF interpreter. It does **not** yet boot a general-purpose amd64 glibc distribution. Both architectures target Windows x64. Use trusted workloads only; process isolation is not a security certification.

## Try it with a prepared runtime

This is a **source repository**, not a bootable download. The commands below assume you already have `chrix.exe` with its matching `worker/` and `assets/` directories. From that directory, in a **non-elevated** PowerShell:

```powershell
.\chrix.exe create demo restricted
.\chrix.exe start demo
```

Leave that terminal open. In a second PowerShell in the same directory:

```powershell
.\chrix.exe exec demo 'readlink /proc/1/exe'
.\chrix.exe stop demo
```

On the Ubuntu image the first command returns `/usr/lib/systemd/systemd`. The restricted profile starts without a network adapter or host-directory grant. `snapshot` works on a **stopped disk**: it preserves files, not running processes. Use `chrix.exe --help` for file transfers, port forwarding and the local MCP interface.

## What works in the development build

- [Run Linux applications](tests/linux-apps/): `chrix shell demo` opens a real guest PTY; `chrix run demo -- /usr/bin/sort ...` passes literal arguments, stdin, stdout, stderr and the exit status. `upload`/`download` move multi-frame files without replacing existing files. The optional local X11 viewer displays pixels from stock Linux X clients and delivers input without a host X server.

- The [Python](sdk/python/) and [Node.js](sdk/js/) SDKs can create a restricted offline instance, execute or cancel a program, transfer binary files and read committed data after restarting the guest. Attaching a session does not give it ownership of the broker. These are Windows adapters, not browser-local execution.
- [ARM64 container tests](tests/oci/) run the guest's own `runc`, `containerd` and Docker Engine 29.1.3. An offline image runs as PID 1 and exits 37 before and after a daemon restart. Separate guest runs confirmed `overlay2` and named-volume persistence; the optional container kernel enforced process, CPU and memory limits. An explicit Windows loopback port reached a container through Docker and stopped accepting connections after revocation. This is not a Docker Desktop, Internet NAT or VPN compatibility claim.
- The single-vCPU kernel can park tasks, flush its writable block backend and continue the same processes. This is **not** a cross-process hot restore. The [amd64 loader tests](tests/x64/XMM.md) cover signal state, alignment and mapping the distribution's libc; the pinned dynamic program still cannot run to completion.
- [Same-workload comparison](tests/parity/) runs one Linux ELF per ISA pair: AMD64 against WSL2, and ARM64 against the pinned unkernel release. The goal is **99% functional coverage of each reference separately**, with competitive performance. The current catalog is provisional: the two measured workflows do not establish an overall percentage. Android is a downstream target, not a dependency of the Windows runtime.

## Build from source

To compile and run the CLI help on Windows x64, install the .NET 10 SDK and run these commands from the repository root. No guest image is needed for this step:

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet run --project product/Chrix.csproj -c Release --no-build -- --help
```

Building the CLI alone does **not** build a bootable Linux environment. The native build also needs the Visual Studio x64 C++ toolchain, Python, the matching upstream source and Linux build inputs; the optional network helper uses Go. Guest images, local build caches and archived test inputs are not included.

| Source | Role |
| --- | --- |
| [`product/`](product/) | Windows CLI, resource broker, environment lifecycle and MCP |
| [`native/g2/`](native/g2/) | Managed ARM64 interpreter, optional IL JIT and code generation |
| [`native/g3/`](native/g3/) | Kernel and worker build, isolation, virtio devices and guest agent |
| [`native/x64/`](native/x64/) | Experimental x86-64 guest execution and Linux user ABI |
| [`sdk/python/`](sdk/python/) | Instance-scoped Windows Python client |
| [`tools/`](tools/) and [`tests/`](tests/) | Build scripts, probes and test fixtures |

Chrix builds on [unkernel](https://github.com/pithings/unkernel) and Linux. Keep the per-file license identifiers and [upstream attribution](native/g2/NOTICE.md). The [GPLv2 text](COPYING) applies to the components that identify it; it does not replace the terms of third-party dependencies.
