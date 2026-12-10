# nexus-go 设计文档

> 依据：`SCOPE.md`（需求定稿）。Go 重写，不与 Rust 版节点/协议互通。
> 外部库 API 已按硬规矩查证：quic-go（`DialAddr` / `Transport.Dial` / `EnableDatagrams` / `ConnectionState`，Context7 `/quic-go/quic-go`）、connect-go（`connect.NewServer` / `connecthttp.Mount` / `connect.NewClient`，Context7 `/connectrpc/connect-go`）。未查证的点标为 SPK，见 §9。
> 管理控制台设计系统：Stitch `assets/bef9d7e277934fc9879dc32d03c13f8d`，名“Liquid Obsidian”（液态玻璃、深色 obsidian，12 列栅格，边栏 240–260px）。后续屏幕复用该设计系统，不另起风格。

## 0. 总览

### 0.1 一句话架构

一个 Go 二进制（daemon + CLI 同体）+ 一个 Web 管理控制台 + 一个 Android 应用；节点之间走 QUIC，控制面走 Connect（protobuf over HTTP），管理面与 agent 全走同一套控制面 API。

```
                ┌────────────────────── Web 管理控制台 (M10) ──────────────────────┐
                │  Vite + TS + connect-es 生成客户端 · Liquid Obsidian 设计系统      │
                └────────────────────────────┬───────────────────────────────────┘
                                             │ Connect (HTTP, 同 M3)
┌────────────────────────────────────────────┼────────────────────────────────────────────┐
│ nexus daemon (M4/M5/M11)                   │                                          │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐    ▼    ┌──────────┐ ┌──────────┐ ┌────────┐ │
│  │ 终端/执行 │ │ 路由/出口 │ │  doctor  │  控制面 API (M3)   │ 身份/入网 │ │ Vault  │ │ Agent  │ │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘  (Connect)  └────┬─────┘ └────┬─────┘ └───┬────┘ │
│       └───────────┴────────────┴────────────────────────┴────────────┴───────────┘    │
│  ┌────────────────────────────────── 传输层 (M1) ──────────────────────────────────┐ │
│  │ quic-go · 单 UDP socket · 多连接聚合多路径 · 0-RTT · 连接迁移                     │ │
│  └──────────────────────────────────────────────────────────────────────────────────┘ │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐                  │
│  │ 中继/发现 M6  │ │ 文件工作区 M7 │ │ 可观测性 M12  │ │ 平台 M13      │                  │
│  │ (V1)         │ │ (V1.1)       │ │ (V1.x)       │ │ (Android 等)  │                  │
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘                  │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

### 0.2 模块地图与依赖

| 模块 | 职责 | 依赖 | 可并行开工 |
| --- | --- | --- | --- |
| M1 传输 | QUIC 连接、流、数据报、多路径 | M2（身份证书） | 否（先做接口冻结，见 §7） |
| M2 身份与入网 | ed25519 身份、根密钥、名册、短码、恢复 | — | 是 |
| M3 控制面 | Connect API、OpenAPI、同一鉴权面 | M1、M2 | 接口冻结后 |
| M4 终端与执行 | 常驻会话、结构化执行、nexus run | M1、M3 | M1 接口冻结后 |
| M5 路由与出口 | SOCKS5/HTTP 入口、DNS、规则、mihomo | M1、M6 | M1 接口冻结后 |
| M6 中继与发现 | 中继池、碰头、Peer Transit、NAT | M1、M2 | M1 接口冻结后 |
| M7 文件工作区 | 工作区、同步、挂载（V1.1） | M1、M3 | V1.1，接口预留先行 |
| M8 Vault | 秘密加密同步 | M2 | 是 |
| M9 Agent 运行时 | 长任务、工具沙箱、MCP 兼容层 | M3、M4 | M3 接口冻结后 |
| M10 管理控制台 | Web UI（液态玻璃） | M3（只调 API，不直连 daemon 内部） | M3 接口冻结后 |
| M11 CLI 与诊断 | nexus CLI、nexus ui、doctor、join | M3、M4、M5、M6 | 接口冻结后 |
| M12 可观测性 | OTel traces/metrics/logs（V1.x） | M3 | 钩子先行，随时 |
| M13 平台 | Android（gomobile）、macOS/Windows daemon | M1–M5（共享 Go 核心） | 核心稳定后 |
| M14 测试与仿真 | 确定性仿真、tools/check.go | 全部（只依赖接口） | 随时 |

**并行原则**：先冻结三类契约（§3 分层接口、§5 线上协议、M3 的 proto 文件），再分模块并行；任何模块不跨边界直接调用另一模块的内部包，只走契约。

### 0.3 仓库布局

```
nexus-go/
  cmd/nexus/            # CLI + daemon 同体入口 (M11)
  cmd/nexus-ui/         # nexus ui 回环入口 (M11)
  internal/
    transport/          # M1：QUIC 封装、Path、连接池
    identity/           # M2：ed25519、根密钥、名册、短码、恢复
    control/            # M3：Connect 服务实现（只依赖接口，不依赖具体模块）
    terminal/           # M4：会话、结构化执行
    routing/            # M5：规则引擎、DNS、出口、mihomo 适配
    relay/              # M6：中继、碰头、Transit
    files/              # M7：工作区（V1.1，先放接口与空实现）
    vault/              # M8
    agent/              # M9
    observe/            # M12：OTel 钩子
    platform/           # M13：Android/macOS/Windows 适配
    core/               # 纯逻辑：类型、状态机、策略（R25 分层红线，见 §2）
    sim/                # M14：确定性仿真
  proto/nexus/v1/*.proto  # M3 契约正本（buf 管理，生成 Go + TS 客户端）
  web/                  # M10：Vite + TS 管理控制台
  android/              # M13：Android 应用壳（gomobile 核心）
  tools/check.go        # M14：层依赖与需求追溯检查
  DESIGN.md  SCOPE.md   # 本文件与需求（随仓库走）
```

## 1. 关键决策

| 编号 | 决定 | 备选 | 风险与失效 | 可逆性 |
| --- | --- | --- | --- | --- |
| D1 | 传输用 quic-go 直写自有协议；多路径先做应用层多连接聚合，Path 接口隔离 | 用 iroh/现成 P2P 库；等 quic-go 原生多路径稳定 | 自研握手细节是最大工程风险；SPK-1 验证原生多路径可用性，失败则保持应用层聚合 | 中：Path 接口隔离后可替换机制，不动上层 |
| D2 | 控制面用 Connect（protobuf over HTTP）+ OpenAPI；CLI、Web、agent 全走同一套 | 纯 REST + JSON；gRPC 直连 | proto 变更要同步生成 Go/TS 两端；用 buf + CI 生成检查兜底 | 中：服务定义换协议要重生成客户端 |
| D3 | 单一 Go module，core 纯逻辑层与 drivers 分离（R25） | 多 module / 微服务式拆分 | 分层纪律靠 tools/check.go 强制，靠自觉会滑坡 | 高：包边界可随时调 |
| D4 | 身份 = ed25519 PeerID 绑定自签 TLS 证书；入网只认短码；恢复码 + Shamir 分片 | 中心账号登录；WebAuthn 全网通行 | 根密钥丢失 = 全网重建，靠恢复码分片与轮换流程兜底 | 低：身份体系是地基，换代价大 |
| D5 | 管理控制台 = Vite + TypeScript SPA，connect-es 生成客户端，Tailwind + Liquid Obsidian 设计 token | Go 服务端渲染（htmx/templ）；Tauri 桌面壳 | 前端与后端类型要同步生成；Stitch 出的是设计稿不是实现，复刻有偏差风险，用产品验收（§8）卡 | 中：只换前端实现，不动 API |
| D6 | Android 与 Go 核心共享：gomobile 导出核心库 | Android 各写一套（Kotlin 直调 daemon）；Flutter | gomobile 维护状态不明，SPK-2 验证；失败则 Android 先只做加入 + 终端（调 daemon 的 Connect API，不嵌核心） | 中：核心接口不变，只换打包方式 |
| D7 | 只读桌面分享（R78）的 VNC-Auth 由宿主 daemon 代答（I5-E route B round 3）：安全列表重写为 {1,2}、真 challenge 换随机假 challenge、guest 响应丢弃并替换为 daemon 算出的 DES 响应；guest 只持分享 token 与 dummy 口令，真实口令不出 daemon；非宿主 daemon 回落 plain，VeNCrypt 上 fail-closed | guest 直接持 VNC 口令；口令随分享 token 下发 | 代答只在宿主 daemon 上武装（口令文件只在宿主机上）；远程只读分享仍 fail-closed，待 origin 侧武装（后续工作） | 中：只换认证路径，不换分享 token 模型 |

## 2. 分层与依赖规则（R25）

- `internal/core`：纯逻辑（类型、状态机、策略、选路算法）。**禁直接系统调用与系统时间**：时间由调用方传入（单调时钟），IO 只走接口。违反者 `tools/check.go` 在 CI 拦截。
- `internal/<module>`：模块实现，可依赖 `core` 与其他模块的**接口包**，禁直接依赖另一模块的内部实现。
- `drivers`（系统适配：TUN、进程、文件、系统服务）：只出现在 `internal/platform` 与各模块的 `driver_*.go`，core 永远不 import 它们。
- 时间：墙钟只允许在边缘（证书校验、日志）；协议逻辑一律用传入的单调时间 + 虚拟时间测试（R26）。

## 3. 数据模型（core 类型，所有模块共用）

```go
// internal/core/types.go（节选，完整定义随实现补全）
type PeerID [32]byte          // ed25519 公钥本身即身份
type NodeID string            // <name>.internal 中的 name，人类可读名
type Device struct {
    PeerID     PeerID
    Name       NodeID
    Addrs      []netip.AddrPort // 候选地址（直连/中继/局域网）
    Caps       CapabilitySet   // G02 能力协商结果
    Version    string
    LastSeen   time.Time
    Online     bool
}
type Service struct {
    Name     string   // <service>.<device>.internal
    Device   NodeID
    Proto    string   // tcp / udp / http
    Port     int
    Health   Health
}
type Path struct {
    ID       string
    Via      PathVia  // direct | relay | transit
    Relay    PeerID   // 中继时填
    RTT      time.Duration
    Loss     float64
    Metered  bool     // 计费网络
    Score    float64  // 选路打分（R108/G09）
}
type Session struct { // 终端会话（M4）
    ID        string
    Device    NodeID
    State     SessionState // attached | detached | dead
    CreatedAt time.Time
}
type CapabilitySet map[string]string // G02：能力名 -> 版本，如 {"multipath":"1","files":"0"}
```

- 持久化：daemon 本地状态用 SQLite（单文件，`~/.nexus/state.db`），表：devices、services、routes、sessions、vault_meta。跨设备同步只同步 Vault 秘密与名册，不同步全量状态。
- 配置：声明式网络意图（G04）以 YAML 文件为正本，daemon 启动时加载、持续收敛；`nexus doctor` 可校验。

## 4. 线上协议

- 传输：单 UDP socket，QUIC（quic-go），ALPN `nexus/1`，TLS 1.3，自签证书（证书 SAN = PeerID，握手时校验对端证书公钥 == 声明的 PeerID，D4）。
- 握手交换：`CapabilitySet`（G02）+ 软件版本；能力缺失则明确降级，不静默假装支持。
- 流类型（每条 QUIC 流首字节为类型，后接变长前缀 protobuf 帧）：
  | 类型 | 用途 | 模块 |
  | --- | --- | --- |
  | 0x01 control | 控制面帧（路由通告、名册更新、doctor 探测） | M3/M6 |
  | 0x02 terminal | 终端会话数据 + 结构化执行帧 | M4 |
  | 0x03 service | 服务转发（TCP/UDP over QUIC stream/datagram） | M5 |
  | 0x04 file | 文件同步帧（V1.1） | M7 |
  | 0x05 relay | 中继转发帧（Peer Transit） | M6 |
- 数据报：`quic.Config{EnableDatagrams: true}`，UDP 服务转发优先走数据报，超大包回落到流。
- 0-RTT：只用于幂等控制帧（探测、名册拉取）；终端执行与写操作禁 0-RTT。
- 连接迁移：依赖 QUIC 原生迁移；IP 变化时不断会话（M4 会话与连接解耦）。

## 5. 模块设计

### M1 传输（transport）

- 目标：QUIC 连接管理、流与数据报、多路径聚合、连接迁移；对上层只暴露 `Conn`/`Stream`/`Path`。
- 覆盖需求：G01、R23、R24、R56、R57、R58、R59、R60、R61、R86、R108（选路打分输入由 M5 消费）。
- 包：`internal/transport`；核心接口（core）：
```go
type Transport interface {
    Dial(ctx context.Context, peer PeerID, addrs []netip.AddrPort) (Conn, error)
    Listen(addr netip.AddrPort) error
}
type Conn interface {
    OpenStream(kind StreamKind) (Stream, error)
    AcceptStream(ctx context.Context) (Stream, error)
    SendDatagram([]byte) error
    Paths() []Path          // 当前可用路径（含直连/中继）
    ConnectionState() quic.ConnectionState
    Close() error
}
```
- 关键点：一个 `quic.Transport` 复用单 UDP socket（`Transport.Conn` 注入自建 `net.UDPConn`，便于同一 socket 上做非 QUIC 分流）；Dial 用 `quic.DialAddr`（已查证）或 `Transport.Dial`（需自定义 PacketConn 时）；TLS 配置：自签证书 + `VerifyPeerCertificate` 校验 PeerID 绑定；`EnableDatagrams: true`。
- 多路径：V1 用**应用层多连接聚合**——同一对节点可建多条 QUIC 连接（不同本地接口/出口/中继），`Path` 是其抽象；交互流量走全部路径冗余（R58），批量流量按打分分摊（R59）。SPK-1：验证 quic-go 原生多路径在当前版本的可用性与 API，可用则 M1 内部替换实现，不动 `Conn`/`Path` 接口。
- 并行边界：M1 只依赖 M2 的证书接口（`identity.Credentials`），不依赖任何业务模块。M1 的 `Conn`/`Path` 接口冻结后，M4/M5/M6 可并行。
- 验收：xc↔NU 实测（已验证 quic-go 拨号 9ms 的同款路径）：dial < 50ms（局域网/同 mesh）、ping→pong < 30ms；单路径断开后会话不掉（M4 联合验收）；确定性仿真里丢包 20% 仍可建连。

### M2 身份与入网（identity）

- 目标：ed25519 身份、根密钥、名册、短码入网、吊销、恢复。
- 覆盖需求：R00、R01、R02、R03、R18、R62、R64、R65、R75、R144、R145、R146、R148、R162、R126（根签名）、R129（名册）。
- 包：`internal/identity`；接口：
```go
type Store interface {
    Self() (PeerID, ed25519.PrivateKey)      // 本机身份
    Root() (RootKey, error)                  // 根密钥（仅管理设备持有）
    Roster() ([]Device, error)               // 名册
    AddDevice(d Device, sig []byte) error    // 根签名验签后入名册
    Revoke(peer PeerID) error                // 吊销
}
func NewJoinCode(root RootKey, ttl time.Duration) (code string, err error) // 短码：6+6 字符
func Join(code string) (RosterEntry, error)  // 凭短码入网（唯一入网路径）
```
- 关键点：短码 = 根签名的入网凭证（有效期短、可吊销），扫码与手输同一凭证；入网不设审批（SCOPE §2）；名册变更全网以根签名版本号收敛（R126）；恢复码 = 根密钥的 Shamir 分片抄写校验（R144/R162），恢复流程只在管理设备上跑；根密钥轮换后旧恢复码失效并强制重抄（R144）。入网回答本身带签名（I4）：`JoinResponse` 含逐条根签名（`roster_signatures`，与 `roster` 一一对应）与管理设备密钥对整条回答的签名（`response_signature`，绑定 root + 版本 + 全部逐条签名）；joiner/syncer 逐条验签，有期望时无签名即拒绝、无期望时降级记日志；`InviteResponse` 带管理设备推荐的中继（`relay_peer_id`/`relay_addrs`，与 CLI invite bundle 同一选择函数）。
- 并行边界：不依赖其他模块；M1/M3/M6 消费其接口。
- 验收：`nexus join <code>` 一条命令进网可用；短码过期/吊销后入网失败；恢复码分片丢一片仍可恢复管理身份，丢两片不可恢复且报错明确。

### M3 控制面（control）

- 目标：唯一控制面 API；CLI、Web、agent、doctor 全走它（G03）。
- 覆盖需求：G03、R39、R119、R120、R121、R124、R125、R153、R154、R157。
- 契约：`proto/nexus/v1/*.proto`，buf 管理；生成 Go（protoc-gen-connect-go）与 TS（connect-es）客户端；OpenAPI 从 proto 导出。
- 服务划分（proto service，全部挂在同一 Connect server 上，`connecthttp.Mount`）：
  | 服务 | 方法（示例） | 消费方 |
  | --- | --- | --- |
  | NodeService | ListDevices、GetDevice、Join、Revoke、RotateRoot | M10、M11 |
  | TerminalService | OpenSession、AttachStream、SendInput、Exec、Resize（server streaming 回推输出） | M4、M9、M10 |
  | DirectoryService | ListServices、PublishService、Resolve | M5、M10 |
  | RoutingService | ListRules、SetRule、ExplainRoute、Simulate | M5、M10 |
  | DoctorService | RunChecks（streaming 逐项回推）、GetReport | M11 |
  | VaultService | PutSecret、GetSecret、ListSecrets | M8、M10 |
  | AgentService | SubmitTask、TaskEvents（streaming）、CancelTask | M9 |
- 关键点：Connect server 本地监听 `127.0.0.1`（daemon 内嵌）+ 经 QUIC 的 control 流暴露给网内节点（同一 handler，两处挂载）；无独立鉴权层——本机回环凭令牌（R158），网内凭 QUIC 证书 PeerID（D4）；拦截器只做日志与 OTel（M12）。
- 并行边界：proto 文件是契约正本，冻结后 M9/M10/M11 可并行实现客户端；服务端实现依赖 M1/M2/M4/M5 的接口。
- 验收：`buf generate` 零差分（CI 检查生成代码与 proto 一致）；同一方法 CLI 与 Web 调出同一结果；OpenAPI 可导入。

### M4 终端与执行（terminal）

- 目标：常驻终端会话、结构化执行、`nexus run`。
- 覆盖需求：R04、R05、R06、R07、R08、R09、R10、R19、R20、R21、R23、R24、R45、R66、R90。
- 包：`internal/terminal`；接口：
```go
type Manager interface {
    Open(ctx context.Context, device NodeID, cmd string) (Session, error)
    Attach(ctx context.Context, id string) (Session, error)
    Exec(ctx context.Context, req ExecRequest) (ExecResult, error) // 结构化执行
}
type ExecRequest struct {
    Device  NodeID
    Argv    []string
    Env     map[string]string
    Timeout time.Duration
    // 输出：stdout/stderr 分流 + 退出码 + 结构化 JSON（R19）
}
```
- 关键点：会话状态在 daemon 内（不在 CLI 进程里），daemon 重启与设备重启后会话可恢复（R66/R90）；慢客户端隔离（R08）：每个 attach 客户端独立背压队列，互不拖垮；`Exec` 输出分 stdout/stderr/退出码三路，另给 JSON 结构化输出（R09/R19）；对本机程序表现为 SSH（R24）：`nexus run` 兼容 `ssh <host> <cmd>` 的调用形态。
- 并行边界：依赖 M1（terminal 流 0x02）与 M3（TerminalService）；不依赖 M5/M6。
- 验收：daemon 重启后 `nexus attach <id>` 恢复屏幕；客户端断网 30 秒重连后会话仍在；结构化执行输出可被 agent 只凭 `--help` 独立调用（R21）。

### M5 路由与出口（routing）

- 目标：统一入口、路由规则、DNS、出口、选路。
- 覆盖需求：R37、R38、R39、R40、R41、R42、R43、R73、R91、R100、R102、R105、R106、R107、R108、R110、R111、R112、R125、R142、R150、R152、R159、R160、R161。
- 包：`internal/routing`；接口：
```go
type Engine interface {
    Resolve(name string) (Service, error)        // <服务>.<设备>.internal
    Explain(dst string) (RouteExplanation, error) // R41：去向与原因
    Simulate(rule Rule) (Impact, error)           // R110：改前先算
    SetRule(rule Rule) error
}
type Rule struct { // 应用 × 域名/地址段 × 优先级（R150）
    App, Domain, CIDR string
    Action             Action // direct | via | block
    Priority           int
}
```
- 关键点：本机统一入口 SOCKS5（:1080）+ HTTP 代理（:8080），只监听本机（R40）；`.internal` 域名永不外泄（R105），DNS 改写与过滤在本机解析器里做；规则引擎四层优先级（R150）+ 精确域名 `--domain-exact`（R100）+ 遮蔽/死规则检查；选路按 M1 的 `Path.Score` 综合延迟/带宽/成本/地域约束（R107/R108，G09 在 V1.x 扩展画像）；出口经网络内设备或上游 SOCKS5（R42），公网 UDP 经出口转发（R102）；mihomo 以 Go 原生方式嵌入（R142），SPK-3 验证其库化 API，失败则降级为独立进程 + 本地控制 socket，不改 `Engine` 接口。
- TUN（R43/R91，I5-B3）：完整节点带一张 TUN 虚拟网卡（`nexus0`，MTU 1280），驱动在 `internal/platform/tun`（Linux 手写纯 Go，`golang.org/x/sys/unix`，无 CGO、无新依赖；macOS/Windows 明确未实现——utun 需 Network Extension、wintun 需签名驱动安装，均属 R146 系统安装范畴；Android VpnService 归 B1）。TUN 网络 `100.64.0.0/10`（CGNAT）；设备地址由 PeerID 确定性派生（SHA-256 前 3 字节取低 22 位），以 `/10` 前缀配置，内核自动路由整个 TUN 网段经该设备。经 TUN 进入的 UDP 按目的分两条腿：TUN 网段内地址 → 拥有该地址的设备（QUIC 数据报直连，帧格式见 `internal/routing/tun.go`，净荷上限 1188 字节）；公网地址 → 本节点出口（NAT 会话表，60 秒空闲回收，回复写回 TUN 或以数据报回发给源节点——完整节点即出口）。V1 只做 IPv4 UDP；非 UDP/IPv6/分片包丢弃并计数；无中转（发往第三个节点的 TUN 地址的数据报丢弃）；准入与 0x03 服务分发一致（名册成员 + 未撤销）。`route explain` 认 TUN 网段地址（Via 仍用 `direct`/`blocked`，无 proto 改动）；doctor `tun` 检查核对 daemon.json 的 TUN 状态与 live 接口（R149）。**不得把公网目的地址路由进 TUN 设备**：egress 的 NAT dial 会被同一条路由吸回 TUN 造成自环（实测 6 秒 28k 包）；加固（egress dial 绑物理出口接口 `SO_BINDTODEVICE` 或 `SO_MARK`）列入波次 D 评估，生产默认路由下无此问题。
- 并行边界：依赖 M1（Paths/Score）与 M6（出口候选）；M10 只调 M3 的 RoutingService，不直接调 Engine。
- 验收：`route explain <域名>` 说得出走哪条路、为什么；规则改前 `Simulate` 能算出影响面；`.internal` 解析永不发向公网 DNS（抓包验收）。

### M6 中继与发现（relay）

- 目标：中继池、碰头服务、Peer Transit、NAT 穿透、局域网发现。
- 覆盖需求：R127–R134、R86、R123（自建）、R62（入网后的发现）。
- 包：`internal/relay`；接口：
```go
type Pool interface {
    Candidates(peer PeerID) []RelayCandidate // 中继候选池 + 故障切换
    Probe(c RelayCandidate) (RTT, error)     // R128 探测
    DialVia(relay PeerID, target PeerID) (transport.Conn, error)
}
```
- 关键点：中继只准入名册成员（R129）；中继候选池带健康探测与故障切换（R127/R128）；碰头服务候选池（R130）做 NAT 类型探测与打洞协调，局域网候选不外泄（R131）；Peer Transit（R132）多跳中继；首版只做自建中继/发现（SCOPE §3），默认自建示例指向 racknerd + bewith.link；连通性诊断输出结构化事件（R134）。中继路径上的入网回答是端到端认证的（I4）：TLS 止于中继，但 `JoinResponse` 的逐条根签名与管理设备签名由 joiner/syncer 直接验签，中继替换回答会被拒绝；中继只转发、不替 manager 签名。
- 并行边界：依赖 M1（Dial/Paths）与 M2（名册）；M5 消费其出口候选。
- 验收：直连失败时 5 秒内切到中继不断会话；中继池单点挂掉自动切换；局域网候选地址不出内网（日志验收）。

### M7 文件工作区（files，V1.1）

- 目标：工作区、同步、挂载。V1 只做接口预留，不实现同步。
- 覆盖需求（V1.1）：R47–R50、R52、R53、R70。
- 包：`internal/files`；V1 交付：接口 + 空实现 + 预留的 file 流类型（0x04）：
```go
type Workspace interface {
    ReadRange(path string, off, n int64) ([]byte, error) // R48 按范围读
    Commit(msg string) (Version, error)                 // R49 提交与历史
    Sync(peer PeerID) error                             // R50 同步（V1.1 实现）
    Mount(path string) error                            // R53 挂载（V1.1 实现）
}
```
- 并行边界：V1 其他模块不依赖 M7；M7 的接口冻结后，V1.1 可独立开工；`Workspace` 接口变更只在 V1.1 前。
- 验收（V1.1）：双向同步冲突可解释（R52 数据在哪里可解释）；挂载后本机文件系统可直接读写。

### M8 Vault（vault）

- 目标：秘密加密存储、在本人设备间同步。
- 覆盖需求：R74、R145（恢复码不进 Vault）。
- 包：`internal/vault`；接口：
```go
type Vault interface {
    Put(ctx context.Context, name string, secret []byte) error
    Get(ctx context.Context, name string) ([]byte, error)
    List(ctx context.Context) ([]string, error)
}
```
- 关键点：秘密用设备本地密钥加密后同步，同步通道走 M1 的 control 流；恢复码永不进 Vault（R145）；秘密不进日志（工程纪律，M12 的脱敏规则强制）。
- 并行边界：依赖 M1/M2；不依赖其他模块。
- 验收：秘密在一台设备存入后在另一台设备可取；日志全文检索不到秘密明文。

### M9 Agent 运行时（agent）

- 目标：agent 一等公民：长任务、工具沙箱、任务产物与回放；MCP 为兼容层。
- 覆盖需求：G06、R76（MCP 兼容层）、R139（ask_human）、R19–R21。
- 包：`internal/agent`；接口：
```go
type Runtime interface {
    Submit(ctx context.Context, task Task) (TaskID, error)
    Events(id TaskID) (<-chan TaskEvent, error) // 进度流（M3 AgentService 转发）
    Cancel(id TaskID) error
}
type Task struct {
    Goal     string
    Tools    []ToolRef   // 工具沙箱：只允许声明的工具
    Budget   Budget      // 步数/时间/费用上限
}
```
- 关键点：计划-执行闭环，无审批环节（SCOPE §1）；用户看得到进度、随时能停；工具沙箱按任务声明收敛；任务产物（文件、命令记录）可回放；MCP 为兼容层：暴露常用工具子集（终端执行、文件读、服务查询），走 M3 的 AgentService；`ask_human`（R139）是向本人提问的数据通道（确认/单选/多选/短文本），回答只作数据，问题可推送唤醒。
- 并行边界：依赖 M3（AgentService）与 M4（Exec）；不依赖 M5/M6。
- 验收：长任务中途取消后无残留进程；任务产物可完整回放；agent 只读 `--help` 能独立完成 M4 的执行任务（R21）。

### M10 管理控制台（web）

- 目标：Web 管理控制台，首版主界面；只调 M3 的 API，不直连 daemon 内部。
- 覆盖需求：G12、R28、R29、R30、R32、R34、R69、R71、R77、R78、R114、R115、R119、R120、R121、R123、R124、R153、R156、R157、R159、R163。
- 栈：Vite + TypeScript + connect-es 生成客户端 + Tailwind；设计 token 取自 Stitch 设计系统“Liquid Obsidian”（`assets/bef9d7e277934fc9879dc32d03c13f8d`）：深色 obsidian 底、磨砂玻璃面板、12 列栅格、边栏 240–260px；Stitch 屏幕是设计稿正本，实现按稿复刻，偏差由产品验收卡（§8）。
- 页面（与 R163 七大分区一一对应）：总览（拓扑图 + 指标卡 + 快捷操作，首屏已出）、设备、服务、路径、终端、规则、Vault；总览页首屏设计稿：Stitch screen `4eff98cd32974fb18c21cecc37e92e75`。
- 关键点：所有数据走 M3 的 Connect API（同一套 CLI 用的接口）；实时性用 server streaming（TerminalService/DoctorService 的流）；单卡失败隔离（某卡片加载失败只影响自己）；状态用颜色 + 文字双通道表达；本机离线管理走 `nexus ui` 回环入口（同一套控制台）。
- 只读桌面分享（R78，见 D7）：guest 的 VNC-Auth 由宿主 daemon 代答，控制台只传分享 token 与 dummy 口令 `nexus-guest`，不接触真实 VNC 口令；桌面页的密码框只用于 owner 直连。RFB 过滤器只认 None(1)/VNC-Auth(2)，握手按 RFB 3.7/3.8 走；一个 filter feed 可能双向产出，pump 必须转发双向输出（I5-E route B round 4）。
- 并行边界：只依赖 M3 的 proto 契约 + 设计系统；与后端实现零耦合，可与 M1–M9 并行开发（用 mock server 先行）。
- 验收：产品验收 agent 按设计稿逐屏核对（§8）；同一操作在控制台与 CLI 上结果一致；离线本机 `nexus ui` 可打开同一套控制台。

### M11 CLI 与诊断（cli）

- 目标：`nexus` CLI、`nexus ui`、doctor、一键体检；CLI 是 M3 的第一客户端。
- 覆盖需求：R02、R03、R41、R67、R68、R94、R120、R134、R149、R152、R158。
- 命令面（初版）：
```
nexus join <code>        # 入网（唯一入网路径）
nexus devices            # 列出设备
nexus services           # 列出服务
nexus terminal <device>  # 进终端（常驻会话）
nexus run <device> <cmd> # 结构化执行
nexus route explain <dst>
nexus doctor             # 一键体检（逐项流式输出）
nexus ui                 # 本机网页管理入口（回环令牌登录）
```
- 关键点：CLI 只调 M3 的 API（本地回环），不直接调各模块内部；`doctor` 输出结构化报告（机器可读 JSON + 人可读摘要），失败项给下一步、不甩错误码；所有命令支持 `--help` 且 agent 只凭帮助信息可用（R21）。
- 并行边界：依赖 M3 的 proto 契约；与 M10 并行。
- 验收：`nexus join <code>` 一条命令进网可用；`nexus doctor` 在故障注入后定位到真因（非“未知错误”）。

### M12 可观测性（observe，V1.x）

- 目标：OpenTelemetry traces/metrics/logs；V1 先埋钩子，V1.x 接全。
- 覆盖需求：G05、R106（脱敏连接记录）、R119、R120。
- 包：`internal/observe`；V1 交付：`Observe` 接口 + 各模块调用点（连接建立、选路决策、规则变更、任务起止）+ 脱敏规则（秘密、令牌、正文永不进日志）；V1.x 接 OTel exporter。
- 并行边界：只依赖接口，随时可做，不阻塞任何模块。
- 验收：日志全文检索不到秘密明文与令牌；每条连接有结构化记录（R106）。

### M13 平台（platform）

- 目标：Android 应用、macOS/Windows daemon；共享 Go 核心。
- 覆盖需求：R79、R81–R82、R87–R88、R104、R112、R143、R147、R153、R155、R146。
- Android：Go 核心经 gomobile 导出为库，应用壳（加入、终端、服务访问、VPN 入口）调核心接口；SPK-2 验证 gomobile 在当前工具链下的可用性，失败则 Android 先只做加入 + 终端（调 daemon 的 Connect API，不嵌核心），核心接口不变。
- macOS/Windows：daemon 系统级安装与保活（R146）；Windows 虚拟网卡与升级会话保持随平台适配层实现。
- 并行边界：依赖核心接口稳定后；平台适配不改核心。
- 验收：Android 应用内扫码加入可用；后台保活 + 电池优化引导（R143）；VPN 断线自动恢复（R147）。

### M14 测试与仿真（testing）

- 目标：确定性仿真、`tools/check.go`、需求追溯。
- 覆盖需求：R25、R26、R27、G13。
- 内容：
  - `internal/sim`：虚拟时间 + 虚拟网络（可注入延迟/丢包/分区），协议逻辑全部可在仿真里跑；种子重放（R26）。两档：最小档（单线程脚本化场景，逐包日志）与真实档（真实 QUIC/relay 协议栈跑在虚拟 UDP 上，由 pump 驱动；transcript 只含可复现的应用层结果与故障线——逐包计数与虚拟时钟戳在真实并发栈下不可复现，故不入 transcript，包计数仅作测试不变量）。
  - `tools/check.go`：CI 门禁——① core 层禁 import 系统包与 `time.Now`；② proto 生成代码与 proto 一致（`buf generate --diff`）；③ 每个 SCOPE 条目有对应的测试或验收记录（需求追溯表）。
  - 故障注入：单路径断开、中继挂掉、名册变更、时钟跳变，仿真里可复现。
- 并行边界：只依赖接口，随时可做；各模块的仿真测试随模块一起交付。
- 验收：同一种子两次运行输出逐字节一致；CI 门禁三项全绿才合入。

## 6. 并行工作计划

### 第 0 步：契约冻结（1 个 agent，全部模块的前置）

冻结三件东西，写进仓库，之后只走变更流程改：

1. `proto/nexus/v1/*.proto`（M3 服务定义）
2. `internal/core/types.go` + `internal/transport` 的 `Conn`/`Path` 接口（M1）
3. `internal/identity` 的 `Store` 接口（M2）

### 波次

| 波次 | 模块 | 说明 |
| --- | --- | --- |
| Wave 1 | M2 身份与入网、M8 Vault、M14 测试与仿真（骨架） | 无前置依赖，可立即并行 |
| Wave 1 | M1 传输 | 依赖 M2 的证书接口（接口先行，实现可并行） |
| Wave 2 | M3 控制面、M4 终端、M5 路由、M6 中继 | 依赖第 0 步契约；四模块互相只走接口，可并行 |
| Wave 2 | M10 管理控制台（mock server 先行）、M12 可观测性（钩子） | 只依赖 proto 契约 |
| Wave 3 | M9 Agent 运行时、M11 CLI、M13 平台 | 依赖 Wave 2 的服务实现 |
| Wave 3 | M7 文件工作区 | V1.1，接口已冻结，可独立开工 |

### 并行纪律

- 每个模块一个 agent、一个 worktree、一个分支（Nexus 多 agent 协作铁律：不共享 worktree、不直接推 master）。
- 模块间通信只走契约（proto / core 接口）；跨模块改接口先提出来对齐，不私自改。
- 每个模块交付时带：实现 + 仿真测试 + 验收记录（M14 的追溯表里登记）。

## 7. 迭代切分（MVP 优先）

| 迭代 | 内容 | 验收门 |
| --- | --- | --- |
| I1 组网 | M1 + M2 + M6 最小集：建网、入网、直连/中继、doctor 基础 | 两台设备 `join` 后互通；中继切换不断连 |
| I2 终端与服务 | M4 + M5 最小集：常驻终端、结构化执行、服务发布/访问、统一入口 | 终端会话 daemon 重启后恢复；按名字访问服务 |
| I3 控制台 | M3 + M10 + M11：控制面 API、总览/设备/服务/路径四页、CLI 全量 | 控制台与 CLI 同一操作结果一致；按设计稿验收 |
| I4 加固 | 多路径、规则引擎、Vault、Agent 基础运行 | 故障注入全过；agent 长任务可取消、可回放 |
| I5 收尾 | 其余 V1 条目、M13 Android、M14 门禁全绿 | SCOPE V1 条目逐项验收通过 |

每迭代结束走 §8 的产品验收，不通过不进下一迭代。

## 8. 产品验收（流程铁律）

- 每个迭代一个独立的验收 agent：干净上下文，不参与开发。
- 输入：Stitch 设计稿（控制台）+ 本文件 + SCOPE.md + 本次迭代范围。
- 输出：通过/不通过 + 问题清单（每条带复现路径与所属模块）。
- 不通过不进下一迭代；问题清单进下一迭代的待办，不口头带过。

## 9. 未决点（SPK，迭代 I1 前验证）

| 编号 | 问题 | 验证方法 | 失败退路 |
| --- | --- | --- | --- |
| SPK-1 | quic-go 原生多路径在当前版本的可用性与 API | 最小 spike：建多路径连接，测聚合与切换 | 保持 M1 应用层多连接聚合，不动接口 |
| SPK-2 | gomobile 在当前工具链下导出 Go 核心库的可用性 | 最小 spike：导一个核心接口到 Android 壳调用 | Android 先只做加入 + 终端（调 Connect API），核心接口不变 |
| SPK-3 | mihomo 的 Go 库化嵌入 API | 最小 spike：以库方式启动 mihomo 实例并下一条规则 | 降级为独立进程 + 本地控制 socket，不改 M5 接口 |

---

*文件：`~/workspace/nexus-go-rewrite/DESIGN.md`。实现开工后随仓库走（DESIGN.md 与 SCOPE.md 进 `medivhc/nexus-go` 仓库）。*
