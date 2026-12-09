# Nexus Go — Android 应用壳（M13，I5-B1）

> 设计稿：`DESIGN.md`（Liquid Obsidian，沿用控制台设计系统）。界面先有稿
> 再开发——本目录的 UI 按该稿实现，偏差由产品验收卡。

## 这是什么

Android 应用壳：Kotlin UI + `VpnService` + WorkManager 保活，Go 核心
经 gomobile 以 `.aar` 形式嵌进来（`mobile/` 适配器）。应用只调适配器
的 `Node`，不直接调 `internal/...`。

## 构建（构建机：xc-pc-linux）

```sh
# 1. 产出 .aar（gomobile bind，不传 -androidapi，默认 minSdk 21）
./android/bind.sh
# 2. 组装 APK
cd android && ./gradlew assembleDebug
# 产物：android/app/build/outputs/apk/debug/app-debug.apk
#        android/app/libs/nexusgo.aar（bind 产物，不提交）
```

环境要求：JDK 17、Android SDK（platform android-34）、NDK r29
（`~/android-sdk/ndk/29.0.14206865`，xc 已装；NU 按
`~/workspace/nexus-go-rewrite/I5-fix-b0.md` §7 补装）。
Gradle 8.9 + AGP 8.7.3 + Kotlin 2.0.21（xc 缓存已有；首次构建
会从 Google Maven / Gradle Plugin Portal 拉取缺失的依赖）。

## 目录

| 路径 | 内容 |
| --- | --- |
| `DESIGN.md` | 设计稿（Liquid Obsidian）：屏幕、状态、文案 |
| `bind.sh` | `gomobile bind`，产出 `app/libs/nexusgo.aar` |
| `app/src/main/java/com/nexusgo/android/` | Kotlin 壳 |
| `app/src/main/res/` | 布局 / 颜色 / 文案（Liquid Obsidian token） |

## Kotlin 壳一览

| 文件 | 职责（对应需求） |
| --- | --- |
| `NexusApp.kt` | Application：持有一个 `mobile.Node`，加载 per-app 规则，排 WorkManager 保活 |
| `MainActivity.kt` | 状态页：真实 VPN 状态、策略版本、探针 RTT、电源模式、一键停止（R104/R147/R153/R155） |
| `JoinActivity.kt` | 加入页：手动输入加入码 + 扫码（ZXing），格式校验走 `mobile`（R79） |
| `AppExitActivity.kt` | 按应用选出口：增删 per-app 规则，持久化 `app-exits.json`（R112） |
| `KeepAliveActivity.kt` | 后台保活 + 电池优化引导（R143） |
| `NexusVpnService.kt` | `VpnService`：建接口、路由 mesh 网段、前台服务、断线按 `Node` 退避重连（R147） |
| `KeepAliveWorker.kt` | WorkManager 15 分钟巡检：服务被杀则拉起（R143） |
| `PolicyNotifier.kt` | 策略到达通知：`Node` 版本一变即发通知（R153） |
| `BatteryOpt.kt` | 电池优化状态查询 + 免优化 intent（R143） |

## 诚实边界（本轨的壳，不含数据面）

- **VpnService 只建接口、未接数据面**：`Builder.establish()` 后，
  接口地址暂用占位 `10.144.144.200/24`、只路由 `10.144.144.0/24`
  （mesh 网段），不设 `0.0.0.0/0` 全量路由——没有包泵之前全量路由
  只会把流量吸进黑洞。包泵需要核心提供“fd 收发包”接口（B3 的
  桌面 TUN 也不提供 Android 形态），待核心接口冻结后接；届时
  地址改由 daemon 下发真实 mesh IP。
- **按应用出口（R112）本轨交付的是规则层**：`mobile` 的规则验证、
  持久化、`MatchRule` 解析与设置 UI 全部真实可用；数据面按应用
  分流需要包泵 + 按 UID 归属数据包，待包泵接口落地后接，不在本
  轨假装已通。
- **加入（R79）**：格式校验 + 扫码是真实的；把码提交给 daemon
  完成入网走控制面 `Join` RPC（与 CLI 同接口），应用壳内调
  `mobile` 校验后把码交给 daemon——真机入网待 InstaBox 验收。
- **后台保活（R143）**：前台服务 + WorkManager + 电池优化引导
  全部实现；各厂商（小米/华为/三星）的自启与锁后台属于 OEM 行
  为，应用只能引导、不能保证，文案如实写了这一点。
- **DNS 探测（R155）**：`mobile.ProbeDNS` 经指定 DNS 服务器真实
  解析，成功才记 `Connected`；失败即 `Degraded`，不回落系统解析。

## InstaBox 约束

InstaBox 机上**禁跑代理/VPN**：只做安装 / 加入 / 界面验证；VPN
数据面优先本地设备或模拟器，确需在 InstaBox 上跑先报协调者裁决。
