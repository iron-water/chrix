# vsock 二进制传输回归

4 KiB 不是客体承诺的单包载荷。基线 Ubuntu 实际提供过 **3776 字节**的可写 RX 链，扣掉 **44 字节**的 virtio-vsock 包头，只有 **3732 字节**可用。旧实现为 5715 字节文件准备的首包是 `44 + 4096 = 4140` 字节。用短消息在私有客体测量链长，再在内存队列复现旧版的 `vsock short RX`，无需让旧客体丢失关机通道。

修复按每次 RX 链总可写长度、剩余对端信用和剩余流数据分片。每包都有 vsock 头；4 字节应用长度前缀只写一次。文件与路径、操作元数据都属于这条流，不属于 vsock 头。`3776` 仅是测试向量，不是产品常量。连接重置抛弃本连接待发的数据，不重置整台设备。

**内存队列（.NET 10）：** 用实际 `VQueue`、`Chain`、`VsockDevice` 测非等长、跨描述符和仅有头部空间的链，以及小信用、半关闭、断连复用和单流服务失败。检查 used 长度、数据、描述符尾哨兵和后续连接。

```powershell
dotnet run --project tests/vsock/Vsock.Tests.csproj -c Release --artifacts-path .work/vsock/unit-obj
```

**真实客体（Windows x64）：** 指定只读主包和带 `python3` 的可信 ARM64 开发根。脚本用本机已有的 SDK/runtime pack 从当前代码构建私有 worker；启动 restricted、offline 的新实例和新盘，不修改输入。先确保至少有一张盘和运行时副本的空间。

```powershell
$inputs = (Resolve-Path .work).Path
python tests/vsock/transfer.py --bundle "$inputs/chrix-windows-x64" --assets "$inputs/chrix-windows-devkit/assets/manifest.json"
```

逐字节对比 `put/get` 并在客体独立算 SHA-256。覆盖实际单包边界、4095/4096/4097、5715、65535/65536 字节；验证重复写入、读不存在文件、超限传输、另一个 vsock 流断开后仍可执行命令。只有正常 `stop`、worker/broker 退出 0 且 vsock 零拒绝才通过。没有压缩、改时限或硬杀回退。报告和启动日志在输出的 `.work/vsock/<实例>/`；这组可信夹具不替代不可信负载的独立安全审查。
