# Chrix

[English](README.md)

Chrix 在普通 Windows x64 进程中运行 Linux 内核。内核编译为 x64 原生代码，Linux 用户程序则由独立的 C# 执行器运行。系统调用交给 Linux 内核处理，不翻译成 Windows 调用；运行时不启动 WSL 或虚拟机。

**实现优先级是固定版 unkernel 的全部能力。** WSL2 单独作为 Windows 开发体验与性能参照。Android 内核适配、系统镜像和 APK 运行放在通用 Linux、执行引擎、设备和平台能力之后，不抢占前面这些工作。

**ARM64** 客体可启动带 systemd 的 Ubuntu 26.04，并运行原版发行版程序。**x86-64** 客体能运行部分静态 ELF 和带原版 klibc 解释器的 Ubuntu 工具，包括 shell；尚不能启动通用的 amd64 glibc 发行版。两者的宿主都是 Windows x64。目前只运行可信代码，进程隔离不是安全认证。

## 已有运行包时如何启动

本仓库提供源码，不附带可启动的镜像。若已有与 `worker/`、`assets/` 匹配的 `chrix.exe`，在包目录中打开**非管理员** PowerShell：

```powershell
.\chrix.exe create demo restricted
.\chrix.exe start demo
```

保持该终端开启，在同一目录另开终端：

```powershell
.\chrix.exe exec demo 'readlink /proc/1/exe'
.\chrix.exe stop demo
```

Ubuntu 镜像会返回 `/usr/lib/systemd/systemd`。`restricted` 默认没有网卡，也不会共享宿主目录。`snapshot` 只保存**已停机的磁盘**，不恢复运行中的进程。文件复制、端口转发和本地 MCP 的用法见 `chrix.exe --help`。

## 开发版已能做什么

- [直接运行 Linux 应用](tests/linux-apps/)：`chrix shell demo` 打开独立的客体终端；`chrix run demo -- /usr/bin/sort ...` 原样传递参数，区分标准输出、错误和退出码。`upload`/`download` 可分块复制文件且不覆盖已有目标。可选的本地 X11 查看器显示客体应用真实像素，并把键鼠输入送回应用，不依赖 Windows X server。

- [Python SDK](sdk/python/) 和 [Node.js SDK](sdk/js/) 均可创建收紧的离线实例，执行或取消程序，复制二进制文件，关机重启后读回数据；附着会话退出不会关闭已有实例。它们是 Windows 本机适配器，不是浏览器本地执行。
- [ARM64 容器测试](tests/oci/) 运行客体自己的 `runc`、`containerd` 和 Docker Engine 29.1.3。离线镜像中的进程确实是 PID 1，在 daemon 重启前后都返回 37。另已实测 `overlay2` 和命名卷持久化；可选容器内核能限制进程数、CPU 和内存。Windows 的显式回环端口经 Docker 抵达容器，撤权后拒绝新连接。此结果不涵盖 Docker Desktop、公网 NAT 或 VPN。
- 单核内核可以暂停所有任务、刷写可写块盘，并让原进程继续运行；**不能据此在新进程中热恢复**。[amd64 加载器测试](tests/x64/XMM.md)已覆盖信号状态、对齐异常和映射发行版 libc，固定的动态程序仍未运行成功。
- [双基线对照](tests/parity/)分别在 Chrix 与 WSL2 上运行同一份 amd64 ELF，在 Chrix 与固定 unkernel 上运行同一份 ARM64 ELF。目标是**分别覆盖两者 99% 的功能，同时让性能接近**。目前清单还在补全，本轮两项实测不能换算成整体百分比。Android 是后续方向，不是 Windows 运行时的依赖。

## 编译命令行工具

在 Windows x64 上安装 .NET 10 SDK 后，从源码根目录运行：

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet run --project product/Chrix.csproj -c Release --no-build -- --help
```

这两条命令不需要客体镜像，也不会生成完整运行包。编译原生内核与工作进程还需要 Visual Studio x64 C++ 工具链、Python、匹配的上游源码和 Linux 构建输入；可选网络辅助程序使用 Go。命令行和 broker 在 [`product/`](product/)，执行器与设备在 [`native/`](native/)，构建与测试入口在 [`tools/`](tools/) 和 [`tests/`](tests/)。

Chrix 基于 [unkernel](https://github.com/pithings/unkernel) 和 Linux。各组件按自身许可标识使用，并保留[来源与版权说明](native/g2/NOTICE.md)及适用的 [GPLv2 许可文本](COPYING)。
