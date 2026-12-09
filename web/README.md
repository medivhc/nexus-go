# Nexus Go 管理控制台（M10）

Vite + TypeScript + React + Tailwind v4 + connect-es 生成客户端，五页：
总览、设备、服务、路径、规则（终端 / Vault 不在 MVP，导航里置灰）。
设计稿正本：Stitch 四页 v2（`~/workspace/nexus-go-rewrite/stitch-*-v2.png`）
+ `design-review-1.md`（8 项修正已落地 v2 稿）。

## 环境

- Node **v24.22.1**（沙盒 `/usr/bin/node`；CI 复现用同一大版本，见下）。
- Go 1.25.5（`internal/console` 嵌静态文件用；前端构建不依赖 Go）。

## 常用命令

```sh
npm ci            # 装依赖（registry.npmjs.org，沙盒已放行）
npm run codegen   # 从冻结 proto 重新生成 web/src/gen（需 buf 在 PATH，见下）
npm run typecheck # tsc --noEmit
npm run build     # typecheck + vite build -> web/dist/（已进仓）
npm run dev       # vite dev server :5173（默认 mock 数据）
npm run preview   # 预览构建产物 :4173
npm run smoke     # jsdom 渲染冒烟：五页 + 空态，无控制台报错
npm run livecheck -- http://127.0.0.1:<control-port>  # 生成客户端直连真 daemon
```

## 生成客户端（不要手写桩）

- TS 生成配置在仓库根的 `buf.gen.web.yaml`（**不是** `buf.gen.yaml`）：
  `protoc-gen-es` + `protoc-gen-connect-es`（connect-es v1.7 / protobuf v1.10，
  见 `package.json`；connect v2 的插件仍是 1.7 线，故全栈用 v1 线）。
- 单独模板是有意的：CI 跑裸 `buf generate`（只产 Go `gen/`），不依赖
  node_modules；把 TS 插件并进 `buf.gen.yaml` 会让 CI 在无 node 的环境
  下失败。生成命令：`npm run codegen`（`web/scripts/codegen.sh`，先 `npm ci`，
  再 `buf generate --template buf.gen.web.yaml`；buf 需在 PATH，
  沙盒在 `~/go/bin/buf`，v1.76.0）。
- `web/src/gen` 已进仓；改 proto 后重新生成并随改动一起提交。

## 数据：只调 M3 Connect API，mock 与真实一切换

- 页面只调 `src/api/types.ts` 的 `Api` 接口；两个实现：
  `src/api/mock.ts`（内存 mock）与 `src/api/connect.ts`（生成客户端）。
- 切换只改 base URL，不改页面：
  1. `?api=<baseUrl>`（运行时，验收用，如 `?api=http://127.0.0.1:45061`）；
  2. `VITE_NEXUS_API_URL`（构建时环境变量）；
  3. 都不设 → mock。顶栏会标明当前模式（Mock 数据 / 实时 API），防误认。
- Mock 场景：`?mock=empty` 全部列表为空（空态覆盖）；默认是设计稿数据集
  （6 台设备、8 个服务、3 条活跃隧道、2 个中继、“10 项通过、2 项提示”）。
- Mock 覆盖的状态：在线 / 离线 / 高延迟 / 经中继 / 健康 ok / degraded /
  unknown / 空列表。`runChecks` 在 mock 下按真实流式逐项回推（220ms 间隔）。
- 实时性：体检走 `DoctorService.RunChecks` server streaming；其余用 unary
  调用；单卡加载失败只影响自己（每卡独立 error + 重试）。

## 指标定义（与设计稿的偏差，如实写清）

设计稿的数值（94.2%、18ms 等）没有给出计算公式，proto 字段也算不出
原值，故本实现按以下定义计算，并在页面上标注了口径：

- **在线设备数**：`ListDevices` 里 `online=true` 的数量 / 名册总数。
- **已发布服务数**：`ListServices` 返回条数。
- **路径健康**：已解析路径 `score` 的均值（`score>1` 时按 0–100 归一，
  实测真机引擎返回 85 这种 0–100 值；mock 沿用同一尺度）。
- **平均延迟**：直连路径实测 RTT 均值；**RTT 为 0 一律显示“未测得”**，
  不显示 0 ms（I3 起 `ExplainRoute` 内拨测目标计时，本地/blocked/公网
  目的地仍为 0）。
- **设备延迟**：proto 的 `Device` 没有 RTT 字段，页面逐设备调
  `ExplainRoute（设备名）`取得；失败或 0 → “未测得”。
- **路径列表**：proto 无 ListPaths，逐服务调 `DirectoryService.Resolve`
  取 `Path`（`Resolve` 要求完整 `.internal` 名，短名会报 not_found；
  页面始终传 `ListServices` 返回的全名）。
- **中继池**：proto 无 ListRelays，live 下由已解析路径中 `via=relay/transit`
  的条目推导（名字经设备名册查 PeerID）；mock 直接给稿里的两条。
  live 下“最近探测”无来源，显示“未测得”。
- **服务页“打开”**：复制 `<服务>.<设备>.internal:<端口>` 到剪贴板，
  不做假跳转（浏览器里 `.internal` 本来也解析不了）。
- **设备页“升级”**：无对应 RPC，按钮禁用并注明原因；“远程诊断”跑全网
  一键体检（含到本设备的拨测）；“吊销/移除”调 `NodeService.Revoke`
  （与 CLI 同一接口）。
- **加入新设备**：调 `NodeService.Join`（重加入形态）；首次入网仍需 CLI
  `--via`（proto `JoinRequest` 无管理端地址字段），弹窗与报错都如实写明。
- **生成邀请码**：调 `NodeService.Invite`（I3 P5，与 CLI `nexus invite`
  同一 store 调用；一次性、10 分钟有效，仅管理端）。

## proto 缺口（I3 集成后状态）

以下缺口仍在页面里用推导/禁用兜底；已闭合的项见后：

1. 无 ListPaths / ListRelays（路径列表与中继池现为推导值）——延期 I4。
2. 无每设备 RTT 字段（现逐设备 ExplainRoute）。
3. `Path.score` 的量纲未在 proto 写明（实测 0–100，页面已归一）。

已闭合（I3 集成）：`DoctorService` 服务端已注册（`RunChecks`/`GetReport`
均可用）；`ExplainRoute` RTT 已实测（内拨测，见 `I3-TASK.md` §4）；
`NodeService.Invite` 已落地（设备页“生成邀请码”）。

已闭合（I4 m5-rules）：`DirectoryService.ListAllServices` 已落地（服务页
全网列表 + 离线设备提示）；`Resolve` 远端返回真实端口（查不到才回落
port 0）；`Rule` 加 `exact`/`via_target`/`region`/`fixed`（规则页全部
可设）；`RoutingService.RollbackPolicy` 已落地（规则页回滚 + CLI
`route rollback`）；`ExplainRouteRequest.app` 已落地（规则页解释可填应用）。

## 集成：daemon 接线点（I3 集成已做）

- `internal/console`：唯一导出 `console.Handler() http.Handler`，
  把 `web/dist/` 以 `go:embed` 嵌进二进制并暴露；未知路径回落 index.html，
  index.html `Cache-Control: no-store`。
- 接线（`cmd/nexus/daemon.go`）：`ctrlSrv.SetConsoleHandler(console.Handler())`，
  控制台挂在回环监听的 `/`（Connect API 在 `/nexus.v1.*`，无冲突）。
- **R158 回环令牌**：静态文件不做鉴权（无秘密；见 `internal/control/server.go`
  的注释），API 路径仍要求 `X-Nexus-Loopback-Token`。前端从本页 URL 的
  `?token=` 读令牌（`nexus ui` 打开的 URL 自带），随每个 API 调用发出；
  控制台不做登录 UI、不存 token、不打 token 进日志。
- 构建顺序：`web/` 里 `npm run build` → `sh web/scripts/sync-dist.sh` →
  `web/dist/` 与 `internal/console/dist/` 双份进仓 →
  `go build ./...` 无需 node。

## 验证（本机实测，均有命令与输出）

- `npm run typecheck`、`npm run build` 全绿；`npm run smoke`（jsdom）四页
  + 空态全部通过、无控制台报错。
- `vite preview` + curl：`/` 200、JS/CSS 资源 200、资源路径为相对路径。
- 真 daemon livecheck（沙盒 `nexus init testbox` + daemon，回环
  `127.0.0.1:45061`）：生成客户端 `listDevices` / `listServices` /
  `explainRoute` / `listRules` / `resolve（全名）` 全部通，与 CLI
  `nexus services` / `route explain` 输出一致；I3 集成后 `getReport` /
  `runChecks` 也通（DoctorService 已注册，M10 当时的 404 是未集成态）。
