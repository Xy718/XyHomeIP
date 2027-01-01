# XyHomeIP iOS 版（纯 Rust 构建）

本目录为 `XyHomeIP` 的 iOS 移动端工程，控制面、配置解析、双跳家宽测速/纯净度审计与 `NEPacketTunnelProvider` 数据面均使用纯 Rust 编写，并直接复用 `traffic-box` 内核与共享前端界面。

## 工作区结构

- `crates/xyhomeip-ios-core`：Rust 控制面（Axum 本地安全环回 API、Clash YAML/URI 订阅解析、家宽双跳配置生成、Fake-IP 与大陆 SRS 分流、路由命中模拟器、`.ovpn` 专网路由解析、纯净度体检）。
- `crates/xyhomeip-ios-tunnel`：Rust `NEPacketTunnelProvider` 隧道扩展（`staticlib` + 轻量 Objective-C `PacketTunnelProvider` 桥接，物理网卡 `IP_BOUND_IF` 防环回绑定，低内存 2 线程 Tokio 运行时，满足 iOS NetworkExtension 50 MB Jetsam 限制）。
- `crates/xyhomeip-ios-app`：Rust iOS 主应用（`UIKit` + `WKWebView` 容器 + `NETunnelProviderManager` 生命周期与热重载 IPC 桥接；在宿主机 macOS 上支持 `--qa-serve` 独立联调模式）。

## 三端能力对齐说明

iOS 端与桌面端（macOS / Windows）共享全部 7 个功能模块（常规代理、规则、家宽分流、家宽节点、内网专网、连接监控、设置）。仅以下受限于 iOS 系统沙盒与单隧道架构的项目做了平台适配：

1. **进程级分流**：iOS 沙盒禁止跨应用枚举 PID 或读取其他 App 的 Socket 归属，因此在 iOS 端自动隐藏「关联桌面应用」「直连应用 / 进程」及 `PROCESS-NAME` 规则类型，统一通过域名、关键字、IP/CIDR 与端口规则完成精准家宽分流。
2. **流量接管方式**：iOS 不使用桌面端 `networksetup` / WinINet 系统代理或 `root` `LaunchDaemon`，统一由系统级 `NEPacketTunnelProvider` 全局 VPN 隧道接管。
3. **内网专网协同**：导入 `.ovpn` 配置后自动提取内网推送网段与内部 DNS 域名，写入 `NEPacketTunnelNetworkSettings.excludedRoutes` 与直连白名单，保护内网与局域网流量不被代理隧道劫持。

## 免签名构建（当前无需开发者账号）

在仓库根目录直接执行：

```bash
chmod +x scripts/build-ios.sh
./scripts/build-ios.sh
```

构建产物输出至 `dist/`（均已被 `.gitignore` 忽略）：

- 真机应用包：`dist/ios/XyHomeIP.app`（内含 `PlugIns/XyHomeIPTunnel.appex`）
- 免签名安装包：`dist/ios/XyHomeIP-v1.0.13-ios-arm64-unsigned.ipa`
- 模拟器应用包：`dist/ios-sim/XyHomeIP.app`

## 开发者账号到位后的真机签名（敏感信息防泄漏）

所有个人签名参数均通过**未追踪的本地文件**注入，严禁写入任何受 Git 追踪的文件：

```bash
cp ios/signing.env.example ios/signing.local.env
# 在 ios/signing.local.env 中填入 APPLE_TEAM_ID、CODESIGN_IDENTITY 与描述文件路径
./scripts/build-ios.sh
```

`ios/signing.local.env`、`*.mobileprovision`、`*.p12`、`*.cer` 等文件均已在 `.gitignore` 与 `.githooks/pre-commit` 双重门禁中拦截，不会进入版本库。
