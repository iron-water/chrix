# B 阶段 `npm install` 固定工程

**2026-12-07，在取得任何 Chrix/WSL2 B 分数前冻结。** Preact + Vite 的前端工具栈，含 TypeScript、ESLint、需要 Linux 平台产物的 esbuild；不仅计复制一个空包。两边均为 Linux x86-64、Node `26.14.0` / npm `12.2.3`。源码、顶层版本、完整 lockfile 和验收程序一同保留。不是 `tests/workloads/smoke.sh` 的本地小包。

1. 构建机 `python tools/chrix-registry.py prepare` 从锁定 URL 准备 Linux x64/glibc 的 tarball，逐一 SHA-512 验证，不运行安装脚本。`verify` 离线核对，`serve` 只在 Windows 回环服务这些路径；不转发未命中的请求、不更改防火墙。两边应能访问**同一个**本地 registry；WSL 网络形式不适用时换专用测量机，不改用户网络。
2. 在两个客体各用一份相同、无 `node_modules` 的工程副本与**全新空缓存**。确认 `node --version`/`npm --version`、平台、完整 `package-lock.json` 散列。设置 `npm_config_registry=http://<经授权的同一固定源>:18219`、`npm_config_replace_registry_host=always`、`npm_config_audit=false`、`npm_config_fund=false`；两方设定完全相同，保留 npm 正常的安装脚本策略。
3. 只计 `npm install` 启动到退出；之后核对 lockfile **逐字节不变**，单独保存 `npm ls --all --json` 并执行 `npm run smoke` 核对 `CHRIX-REGISTRY-SMOKE=42`。不能拿主机生成 lockfile 的时间、`npm ci`、空缓存命中失败或离线小包成绩填数。
4. 在同一台测量机上做至少十对交错样本，保留失败项，比较两个后端的耗时中位数。当前尚未在 Chrix amd64 完成该运行；锁定数据并不表示性能达标。
