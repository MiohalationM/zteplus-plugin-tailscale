# ZTEPlus Tailscale 异地组网

> 本仓库为 [ZTEPlus](https://github.com/MiohalationM/zteplus) 官方独立插件仓库（`v1.1.0` / `revision: 3`，已标记 `zteplus-plugin` Topic，支持在 ZTEPlus 面板「插件市场」直接搜索、验签与一键安装更新）。

- **一键安装**：打开 ZTEPlus Web 控制台 → **插件中心 → 社区插件市场** → 搜索 `tailscale` → 下载并安装
- **手动安装**：前往本仓库 [GitHub Releases](https://github.com/MiohalationM/zteplus-plugin-tailscale/releases/latest) 下载 `.rpkg` 安装包（附带官方 Ed25519 公钥 `zteplus-official-plugins.pub`）
- **官方发布者公钥**：`rpkg-v1-public 1347a70547897558af0068c33de919750521cd34cce23a25b635b5e8a6d3a925`

---

# Tailscale 异地组网（`tailscale`）

面向 ZTEPlus v2.0.0 的官方 `.rpkg` 插件源码仓库（纯 Go 标准库零第三方依赖控制器 + 原生亮暗主题 Web 面板）。通过直接连接 `tailscaled` Unix-socket LocalAPI（`http://local-tailscaled.sock/localapi/v0/...`），**无需打包约 18 MiB 的 `tailscale` CLI**，并提供**精简版（Slim）**与**完整版（Full）**双变体构建，配合 ZTEPlus 社区市场按本机架构与 `/Plugin` 剩余空间自动分发。

## 核心特性

- **双变体自动分发**：
  - **精简版（`tailscale-arm64-slim.rpkg`，约 4.3 MiB）**：使用 Tailscale 官方 `ts_omit_*` 标签裁剪云平台/K8s/Synology/SSH/Taildrop/Serve/gVisor 与重复 DNS 模块，并通过单流 `bundle.tar.xz` 对共享 Go 运行时去重，保留全部核心路由能力（WireGuard 组网、DERP 穿透、LocalAPI、子网路由 Subnet Router、出口节点 Exit Node、Headscale 自定义控制面），适用于 **BE5100** 等紧凑闪存机型。精简版需要可用的 `/dev/net/tun`，不支持用户态网络回退。
  - **精简共享壳（`tailscale-arm64-slim-shared.rpkg`）**：依赖 `ZTEPlus >= 2.1.0` 与 `zteplus-box >= 2.1.0`，仅打包 `bin/tailscaled.xz` 与 `bin/variant`，省略 `tailscale-ui`（节省约 2.0 MiB Flash 与常驻内存 PSS）。
  - **完整版（`tailscale-arm64.rpkg`，约 17–18 MiB）**：使用官方预编译全功能 `tailscaled`（含 `userspace-networking` 回退与全部上游扩展），面向 **BE7200 Pro+ / BE6800 Pro+** 等大闪存机型。
  - **共享运行时与摘要上报（`v1.1.0`）**：控制器代码已导出为 `applet.Main()`（本地 `FlagSet`），`bin/run.sh` 与 `scripts/status.sh` 按 `RPKG_DEP_BIN` → `RPKG_BUILTIN_BOX --applet` → `RPKG_SHARED_BOX` → 独立 `tailscale-ui` 顺序解析，动态响应 `RPKG_ADMIN_PORT`（默认 `9116`）与 `RPKG_LAN_BRIDGE`（默认 `br0`）；配置 `RPKG_HOST_API` / `RPKG_HOST_TOKEN` 时自动异步上报脱敏状态摘要（运行态、在线节点数、子网路由与出口节点开关）至 `POST /v1/summary`。
  - 各变体共用同一个插件 ID（`tailscale`），配置与设备身份（`tailscaled.state`）完全互通；同时上传至 GitHub Release 时，ZTEPlus 市场与自动更新会根据本机架构与 `/Plugin` 可用空间自动选中最优版本。
- **原生扫码绑定**：内置纯 Go ISO/IEC 18004 QR SVG 编码器（零第三方依赖），面板一键生成二维码并同步支持 `Auth Key` 登录（凭据直传 LocalAPI，不落盘、不回显、不进日志）。
- **支持 Headscale 自建控制服务器**：可直接在面板填写自定义 `http://` / `https://` 控制服务器地址。
- **保护原厂 FFE 硬件加速**：`scripts/net_up.sh` 绝不修改全局 `/proc/sys/net/ipv4/ip_forward`，仅按接口开启 `tailscale0` 与 `${RPKG_LAN_BRIDGE:-br0}` 转发并使用兼容老内核 `iptables 1.4.13`（`-m state`）的 `ZTEPLUS_PLUG_TAILSCALE_*` 独立链；停止/卸载时幂等回收并安全还原。
- **健康提示可逐条忽略**：老内核 / 老 `iptables` 上不影响使用的 Tailscale 提示可在面板单独忽略，随时恢复。按完整内容匹配，内容变化后会重新显示；插件运行错误始终显示。忽略操作不会重启 `tailscaled`。
- **默认不抢占路由器 DNS**：`accept_dns` 默认关闭，避免覆写 `/etc/resolv.conf` 或与 ZTEPlus `:1054` DNS 冲突。
- **闪存底线保护**：设置保存走 `settings.json`（`0600`）原子写入，并强制校验 `/Plugin` 可用空间 `≥ 2.5 MiB + max(64 KiB, 序列化大小 + 16 KiB)`；运行日志与 `tailscaled` 临时目录/socket 全部驻留内存 `tmpfs`（`RPKG_RUNTIME_DIR`），日志保留 16 KiB 内存环并自动脱敏 `tskey-*`。
- **接入宿主通知中心（ZTEPlus `v2.0.2+`）**：自动识别宿主注入的 `RPKG_NOTIFY_URL` / `RPKG_NOTIFY_TOKEN` 本机通知通道，无需重复填写推送凭据。在节点登录态过期需要重新授权、后台隧道意外离线或离线后恢复上线时自动推送通知；用户手动暂停/启动不产生多余提醒，运行在旧版宿主上自动静默降级。

## 合规说明（零预置闭源/第三方二进制）

本仓库**不包含任何第三方 `tailscaled` 二进制或 `.rpkg` 归档**。请在打包时自行提供官方开源静态 ARM64 `tailscaled` 二进制，或显式开启选项从官方稳定源拉取 / 从开源源码编译。

## 打包方法

```sh
# 方式 A：精简版（推荐用于 BE5100 等紧凑闪存机型，约 4.3 MiB）
TAILSCALE_BUILD_SLIM=1 bash plugins/tailscale/pack.sh --variant slim tailscale-arm64-slim.rpkg

# 方式 B：完整版（官方预编译全功能二进制，约 17–18 MiB，适用于大闪存机型）
TAILSCALE_AUTO_FETCH=1 bash plugins/tailscale/pack.sh --variant full tailscale-arm64.rpkg

# 方式 C：一次同时产出完整版 + 精简版（用于 GitHub Release 自动分发）
TAILSCALE_AUTO_FETCH=1 TAILSCALE_BUILD_SLIM=1 \
  bash plugins/tailscale/pack.sh --variant both ./dist-rpkg

# 方式 D：使用本地已准备好的 linux/arm64 tailscaled（原始 ELF 或 .xz）
bash plugins/tailscale/pack.sh tailscale-arm64.rpkg /path/to/tailscaled

# 方式 E：精简共享薄壳（省略 tailscale-ui，依赖 zteplus-box >= 2.1.0）
bash pack.sh --variant slim-shared tailscale-arm64-slim-shared.rpkg /path/to/tailscaled-slim

# 可选：Ed25519 签名打包与双端校验
RPKG_SIGN_KEY=/path/to/dev.key RPKG_PUB_KEY=/path/to/dev.pub \
  TAILSCALE_BUILD_SLIM=1 bash plugins/tailscale/pack.sh --variant slim tailscale-arm64-slim.rpkg
```

可选环境变量 `TAILSCALE_VERSION=1.106.8` 可固定完整版的下载版本和精简版的默认源码版本。未指定时完整版使用最新稳定版，精简版可单独用 `TAILSCALE_TAG` 指定源码标签。两种包均附带 `THIRD_PARTY_LICENSES.txt`。

打包产物会同时通过 Go `cmd/rpkg verify` 与 Python `tools/verify_rpkg.py` 离线交叉校验。

## 离线自检

```sh
bash plugins/tailscale/verify.sh
```

全程 100% 离线执行：语法检查（`bash -n`、`node --check`）、Go `gofmt` / `go vet` / `go test -race`（含 Unix socket Mock LocalAPI、QR 解码器校验、闪存底线与 CSP 静态检查），并使用临时 ARM64 stub 验证双次打包字节级可复现。
