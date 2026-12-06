# Chrix

[English](README.md)

Chrix 在普通 Windows x64 进程中运行 Linux 内核。内核编译为 x64 原生代码，Linux 用户程序则由独立的 C# 执行器运行。系统调用交给 Linux 内核处理，不翻译成 Windows 调用；运行时不启动 WSL 或虚拟机。

**ARM64** 客体可以启动带 systemd 的 Ubuntu 26.04。**x86-64** 客体目前只支持部分静态 ELF 程序，不能作为通用 amd64 发行版使用。两者的宿主都是 Windows x64。目前请只运行可信代码，不要把进程隔离视作安全认证。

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

## 编译命令行工具

在 Windows x64 上安装 .NET 10 SDK 后，从源码根目录运行：

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet run --project product/Chrix.csproj -c Release --no-build -- --help
```

这两条命令不需要客体镜像，也不会生成完整运行包。编译原生内核与工作进程还需要 Visual Studio x64 C++ 工具链、Python、匹配的上游源码和 Linux 构建输入；可选网络辅助程序使用 Go。命令行和 broker 在 [`product/`](product/)，执行器与设备在 [`native/`](native/)，构建与测试入口在 [`tools/`](tools/) 和 [`tests/`](tests/)。

Chrix 基于 [unkernel](https://github.com/pithings/unkernel) 和 Linux。各组件按自身许可标识使用，并保留[来源与版权说明](native/g2/NOTICE.md)及适用的 [GPLv2 许可文本](COPYING)。
