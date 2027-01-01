---
description: XyHomeIP 双平台出包发布规范与本机环境保护约束
---

# XyHomeIP 项目开发与发布规范

## 1. 发布必须同时打包双平台（Windows + macOS）
每次构建发版（`vX.Y.Z`）时，**必须同时产出并上传 Windows 与 macOS 两个平台的完整安装包**，严禁只发单一平台产物。完整 Release 资产清单如下：

- **Windows (`windows-amd64`)**
  - `XyHomeIP-v<version>-windows-amd64-setup.exe`
  - `XyHomeIP-v<version>-windows-amd64.zip`
- **macOS (`macos-arm64`, `MACOSX_DEPLOYMENT_TARGET=14.0`)**
  - `XyHomeIP-v<version>-macos-arm64.dmg`
  - `XyHomeIP-v<version>-macos-arm64.zip`
- **校验文件**
  - `SHA256SUMS.txt`（需包含上述全部 4 个产物的 SHA-256 校验值）

### 构建路径说明
- **macOS 构建机**：执行 `scripts/build.sh` 生成并签名 `XyHomeIP.app` 后封装 `.dmg` / `.zip`，再执行 `scripts/build-windows.sh` 交叉编译 Windows 安装包与便携包。
- **Windows 构建机**：由于 macOS 原生托盘壳（`macos-ui/XyHomeIPApp.m` Cocoa/WebKit）、`internal/procmap`（Darwin CGO `<libproc.h>`）、`codesign` 与 `hdiutil` 依赖 macOS SDK，在 Windows 本机打包后必须通过 macOS 构建机或 GitHub Actions（`macos-latest` arm64 runner，设置 `MACOSX_DEPLOYMENT_TARGET=14.0`）补齐 `macos-arm64` 的 `.dmg` / `.zip` 并合并更新 `SHA256SUMS.txt` 后再完成发布。

## 2. 本机环境版本保护
- **禁止自动更新本机版本**：除非用户明确允许，否则在构建、测试或发布新版本时，**严禁**自动运行安装包覆盖更新本机已安装的 XyHomeIP 版本或替换本机正在运行的生产目录程序。

## 3. UI 组件与文案规范（禁止使用括号承载数据 `no-paren-data`）
- **禁令边界**：前端 JSX/TS 组件与后端下发的动态 UI 文案（标题、按钮、分段页签、状态胶囊、徽标、键值行、表单 `<Label>`、`<SelectItem>`/`<option>`、`placeholder`、Toast 提示及 `data-tip`/`data-tip-desc` 自定义悬浮提示）严禁使用半角 `(...)` 或全角 `（...）` 拼接计数、PID、网卡名、IP 端口、机场/国家代码、延迟、文件体积、时间戳、状态副标或输入示例。
- **标准结构化替代组件**：
  - **计数与汇总量**：拆分为并排的独立计数胶囊（如 `rounded bg-muted px-1.5 py-0 font-mono text-[10px] tabular-nums` 或 `<Badge variant="secondary">`），与主文案通过 `inline-flex items-center gap-1.5` 单行对齐；
  - **技术标识与运行指标**（网卡名、机场/国家代码、协议代号、延迟、IP 地址、安装包体积、上次检查时间）：拆分为独立等宽代码芯片（`<code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px]">`），异常运行态拆分为独立状态标签（`bg-rose-500/15`）；
  - **表单补充说明与可选项标记**：表单标签行使用 `flex items-center justify-between`，左侧放置主 `<Label>`，右侧放置弱化副提示 `<span className="text-[10.5px] text-muted-foreground">可选</span>`；
  - **纯文本受限宿主**（`<SelectItem>`、Toast 消息及后端动态路由/状态描述）：统一使用 `/`、`—` 或自然中文标点（逗号、冒号）分隔信息，不使用括号或间隔号。
- **精确豁免范围**：仅豁免展示原始代码与配置的 `<pre>` 容器，以及渲染远端 GitHub Release Markdown 更新说明原文的 `[data-markdown-notes]` 容器。
- **静态门禁与回归单测**：
  - 规则核心：`scripts/paren-data-policy.mjs`
  - 回归单测：`node --test scripts/paren-data-policy.test.mjs`
  - 项目门禁命令：`node scripts/lint-ui.mjs`（或 `cd web && npm run lint:ui`、`cd web && npm test`，已在 `.github/workflows/release.yml` 发版流水线自动执行）。
