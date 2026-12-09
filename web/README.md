# Nexus Go 管理控制台（M10）

Vite + TypeScript + React + Tailwind v4 + connect-es 生成客户端，九页：
总览、设备、服务、路径、规则、Vault、终端、网络、浏览器（I5-C2 新增
终端 / 网络 / 浏览器；导航七分区见 Sidebar：总览 / 设备 / 服务 /
路径 / 规则 / Vault / 终端）。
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
npm run smoke     # jsdom 渲染冒烟：九页 + 空态，无控制台报错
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
- **路径列表**：调 `RoutingService.ListPaths`（I4 P1）。响应仅本机视角
  （`localViewOnly=true`）：只返回本机发起的路径，跨对不在响应里，
  页面标注“仅本机视角”，缺失不渲染成“断开”。`Path` 无终点字段，
  终点由 `id` 后缀 `<via>:<hex peer[:4]>` 对名册查名（见 `Paths.tsx`）。
- **中继池**：调 `RoutingService.ListRelays`（I4 P2），名字经设备名册查
  PeerID；未探过时 `last_rtt_ms`/`last_probe_unix` 为 0，页面渲染
  “未探测”/“—”，不显示 0 ms；`online` 是名册最后已知状态。
- **服务页“打开”**：有 daemon 代理时在新标签页经
  `/svc/<服务名>` 打开（见下“网页节点平面”），无代理时（mock）
  复制 `<服务>.<设备>.internal:<端口>` 到剪贴板，不做假跳转
  （浏览器里 `.internal` 本来也解析不了）。
- **终端页（I5-C2b）**：`TerminalService.Attach` 流式会话；侧栏经
  `TerminalService.ListSessions` 列出服务端全部会话（含其他标签页
  与 `nexus ssh` 创建的），另可按会话 ID 附加；关闭标签页不结束会
  话，断网按 1s 起翻倍（上限 30s）自动重连并重放 scrollback。
- **网络参数页（I5-C2）**：入口端口、监听与控制面、TUN、中继池、
  路由规则摘要、设备级 `.internal` 地址、多端口服务组；规则编辑与
  Vault 页仍在原页，不重做。
- **浏览器节点页（I5-C2）**：当前会话、通行密钥登记 / 列出 / 撤销；
  会话最长 12 小时，`pagehide` 时自动撤销（关闭即离开）。
- **设备详情（I5-C2）**：设备 → 详情 → 路径 → 服务一站式；按钮跳
  终端（`#/terminal?device=` 预选设备）、远程诊断、经代理打开服务。
- **设备页“升级”**：无对应 RPC，按钮禁用并注明原因；“远程诊断”跑全网
  一键体检（含到本设备的拨测）；“吊销/移除”调 `NodeService.Revoke`
  （与 CLI 同一接口）。
- **加入新设备**：调 `NodeService.Join`（重加入形态）；首次入网仍需 CLI
  `--via`（proto `JoinRequest` 无管理端地址字段），弹窗与报错都如实写明。
- **生成邀请码**：调 `NodeService.Invite`（I3 P5，与 CLI `nexus invite`
  同一 store 调用；一次性、10 分钟有效，仅管理端）。

## proto 缺口（I3 集成后状态）

以下缺口仍在页面里用推导/禁用兜底；已闭合的项见后：

1. 无每设备 RTT 字段（现逐设备 ExplainRoute）。
2. `ListServices` 只列本机服务（I2 已知限制）；`Resolve` 远端返回 port 0
   ——远端服务列表延期 I4。
3. `Path.score` 的量纲未在 proto 写明（实测 0–100，页面已归一）。

已闭合（I3 集成）：`DoctorService` 服务端已注册（`RunChecks`/`GetReport`
均可用）；`ExplainRoute` RTT 已实测（内拨测，见 `I3-TASK.md` §4）；
`NodeService.Invite` 已落地（设备页“生成邀请码”）。

已闭合（I4 m6）：`RoutingService.ListPaths` / `ListRelays` 已落地，路径列表
与中继池不再是推导值（见 `m6-multipath-proto-proposal.md` P1/P2）。

未闭合（I5-C2，已向协调者提案、待批）：

（本轮 I5-C2b 已闭合，见下。）

已闭合（I5-C2b）：`TerminalService.ListSessions` 已落地——终端页列出
服务端全部会话（`terminal.Manager.List()` 的薄封装，不含 scrollback）；
proto `Service` 增加 `group` 字段（R159）——多端口服务组经 RPC 走通，
`nexus publish --group` / `nexus services --group` / `services --all`
与控制台服务页、网络参数页三处一致。`/web/services` 仍保留作兼容
端点，不再是组信息的唯一来源。

## 网页节点平面 `/web/*` 与 `/svc/*`（I5-C2，`internal/webnode`）

冻结 proto 不动的前提下，网页节点功能走 daemon 回环监听上的纯 HTTP
平面（不走 QUIC 桥、不新增 RPC）：

- **会话**：`POST /web/session/exchange`（`X-Nexus-Loopback-Token`
  换 12 小时内存会话）、`GET /web/session/me`、`POST /web/session/revoke`
  （`pagehide` 信标用）；前端用 `X-Nexus-Web-Session` 请求头，令牌
  只存内存、不进 localStorage。会话即边界：与本地控制台同权。
- **通行密钥**：WebAuthn 子集（RP ID = Origin host；attestation `none` /
  `packed` 自证明；ES256 / EdDSA；UV 必需；签名计数器仅双边 >0 时校验）；
  公钥存状态目录 `passkeys.json`（0600），`POST /web/passkey/*`。
- **服务代理**：`/svc/<服务名>/...`；`?token=` 引导换会话后 302 去掉
  token；每服务会话 cookie（`Path=/svc/<名>/`，无过期、HttpOnly、
  SameSite=Lax）仅内存、单服务隔离；入站浏览器 cookie 剥离、后端
  `Set-Cookie` 重写（域 / 过期 / Secure 剥离、Path 限本服务）；WS 101
  透传、SSE / 大文件分块 Flush；UDP 服务 400、未知端口 502。
- **分组与网络**：`GET /web/services`（含 `group`，兼容端点）、
  `POST /web/services/publish|revoke`、`GET /web/network`（入口端口、
  监听地址、TUN、中继池、规则摘要、服务组）。组信息自 I5-C2b 起也
  走 proto（`Service.group`）：控制台服务页与网络参数页的组卡片
  由 `ListAllServices` / `ListServices` 派生，不再调 `/web/services`。
- **CLI 对应**：`nexus open <服务> [路径]`（R69，打印代理 URL 并尽量
  打开浏览器）；`nexus publish --group <名>` / `nexus services --group <名>`。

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

- `npm run typecheck`、`npm run build` 全绿；`npm run smoke`（jsdom）九页
  + 空态全部通过、无控制台报错。
- `vite preview` + curl：`/` 200、JS/CSS 资源 200、资源路径为相对路径。
- 真 daemon livecheck（沙盒 `nexus init testbox` + daemon，回环
  `127.0.0.1:45061`）：生成客户端 `listDevices` / `listServices` /
  `explainRoute` / `listRules` / `resolve（全名）` 全部通，与 CLI
  `nexus services` / `route explain` 输出一致；I3 集成后 `getReport` /
  `runChecks` 也通（DoctorService 已注册，M10 当时的 404 是未集成态）。
