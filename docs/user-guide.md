# BinCore 使用手册

BinCore 是一个完全自研的加密内网穿透与异地组网内核，Windows 优先、Rust 实现。
它包含服务器端内核 `bincored` 与客户端/服务节点内核 `bincore`，不基于 EasyTier。
只有携带相同 BinCore `family_id` 且能协商出公共协议版本的节点才能组网。

当前代码已覆盖从节点发现到数据转发的完整闭环：

- P2P 优先：STUN、候选地址交换、事件驱动 UDP/TCP 同时打洞、IPv4/IPv6 双栈直连与
  UPnP IGD 端口映射，失败自动回退中继。
- 去中心化发现：默认开启签名 LAN 信标与已认证会话内的 peer exchange；在同一二层
  广播域或已连通邻居可达时，可不配置 `peers` 或协调服务器完成自动发现和 P2P 建链。
  对等交换只传播有界签名目录，不包含选主、共识或强一致集群状态。
- 加密与身份：Ed25519 长期身份、X25519/Noise XX 握手、ChaCha20-Poly1305 数据面。
- 端到端叠加加密：可选在相邻链路之上再与目的节点建立独立 Noise XX 通道，多跳中的
  Core 只能转发密文，不能读取经过它的 IP 载荷。
- 组网路由：签名 LSA、多跳洪泛、Dijkstra、最长前缀路由和子网代理。
- 多路径：RTT 与健康评分、滞回切换、失败路径冷却与直连/中继切换；可选 `multipath`
  按下述按流粘性、质量加权的方式在多条健康路径间分担流量，并随路径故障自动重选。
- 非 P2P 流量治理：强制中继模式下提供双向数据流量统计与有界 FIFO 整形队列（客户端
  逐节点入/出站，服务端全局/逐节点/逐网络配额与可选公平队列），队列上限为 256 包 /
  1 MiB / 2 秒（客户端）或 512 包 / 2 MiB / 2 秒（服务端）；超限或过期丢弃并计数。
  P2P 直连与默认 P2P 优先模式不受限速与整形影响。
- 广播/组播代理：可选 L3 广播/组播洪泛代理（IPv4 受限广播、子网定向广播、IPv4/IPv6
  组播），使用 `0x12 FLOOD` 帧、TTL、来源去重与 ACL，支持多跳转发，且与
  `overlay-e2e` 互斥。
- 原生 Ethernet L2：独立 `L2Interface` 与 TAP-Windows6 后端传输完整 Ethernet II
  帧，支持 ARP、二层广播/组播、最多两层 VLAN、VLAN 感知 MAC 学习、未知单播泛洪、
  去重与 ACL；与 `overlay-e2e` 互斥，驱动仍需管理员预先安装。
- 节点间 QUIC 数据面：可选的直连增量通道使用标准 QUIC v1、TLS 1.3 CA/pin 校验、
  ALPN `bincore-peer-quic/1`、BBR 与 MTU 发现承载已由 Noise 加密的数据帧；QUIC
  端点可由静态映射或独立的签名扩展交换获得，失败时回退主 UDP，握手、信令、
  NAT 探测和中继仍由原有路径承担。
- 标准 WireGuard 接入：Core 网关可在独立 UDP 端口接受标准 WireGuard v1 客户端，
  以 L3 边缘主机身份进入现有路由、ACL 和加密 overlay；网关把静态 `allowed-ips`
  发布到自身 LSA，WireGuard 回包也可被路由到其他 BinCore 节点。原生组网仍只允许
  兼容 BinCore 同内核节点，Service 模式不能开启 WireGuard 入口。
- 弱网优化：标准 KCP 在每个代理会话中依据 ACK、丢包、SRTT 与 RTTVAR 周期调整
  nodelay interval、fast resend、窗口和最大重传次数，不改变标准 KCP 线格式；内置
  可重复的 UDP 损伤模拟器（延迟、抖动、确定性丢包、乱序、带宽限制）对标准 KCP 与
  QUIC 代理做完整载荷校验。
- 服务节点：`mode = service` 无 TUN、无需管理员权限，只暴露显式端口给对方访问。
- 传输代理：同一套 TCP 代理框架支持三种承载——自研 ARQ（滑动窗口、SACK、快速重传、
  RTO）、标准 KCP 线协议（24 字节小端 KCP 头，叠加拥塞控制、pacing、可选 XOR FEC 与
  PMTU 探测）以及标准 QUIC v1（纯 Rust TLS 1.3、BBR、多流复用、流控与 DPLPMTUD）；
  出口目标白名单强制校验。
- 协调与中继高可用：客户端在 UDP、原始 TLS 与标准 WSS 候选之间按 RTT EWMA、健康度
  和区域偏好调度，并支持自动故障切换；TLS 中继使用 ALPN `bincore-relay/1`，WSS 在
  TLS 之上使用标准 RFC 6455 HTTP Upgrade 与二进制帧，二者都支持挑战认证、CA 或证书
  pin 校验。`bincored` 还能在配置的对等服务器之间反熵复制签名注册表，为备用服务器
  预先提供发现与中继所需的节点记录；v3 集群会话还会同步并独立验签管理员撤销名单，
  v2 及以上会话可按节点所有者跨服务器转发盲中继信封，支持多跳、重试和端到端 ACK。
- 访问控制：有序首匹配 ACL，可限制方向、邻居节点、源/目的前缀、协议和目的端口。
- 运维能力：Windows 命名管道与 Unix domain socket 本机控制面、Windows 服务宿主与
  带回滚失败策略快照的原位升级、Linux `systemd` 服务器部署、部署前配置/密钥/状态/TLS
  预检与 Unix 密钥权限检查、自动重启策略，以及带 SHA-256 清单的 Windows release
  打包与验收脚本。

## 工作区

| crate | 职责 |
| --- | --- |
| `bincore-proto` | `BINC` family、版本与能力协商、Hello、Frame、TLV |
| `bincore-crypto` | 节点身份、Noise XX、会话密钥、AEAD 与防重放 |
| `bincore-transport` | 单 UDP socket 多 peer 握手与加密数据报 |
| `bincore-punch` | STUN、候选列表、阻塞/事件驱动打洞 |
| `bincore-signal` | 签名节点记录、分页查询、中继信封 |
| `bincore-relay` | 原始 TLS 1.3 与标准 WSS 中继帧、挑战认证与 CA/pin 信任校验 |
| `bincore-server` | `bincored`：STUN、注册/查询、盲转发中继、TLS/WSS 入口与集群注册表同步 |
| `bincore-route` | 签名 LSA、LSDB、Dijkstra、路由表 |
| `bincore-path` | 多路径选择、滞回、冷却与切换 |
| `bincore-l2` | Ethernet II/VLAN 解析与 VLAN 感知 MAC 学习/转发数据库 |
| `bincore-tun` | Wintun、TAP-Windows6、独立 L2 接口与内存 TUN/L2 后端 |
| `bincore-wg` | 标准 WireGuard v1 Noise IKpsk2、Cookie、transport 与多 peer 状态机 |
| `bincore-client` | `bincore`：节点状态机、发现、P2P/QUIC 数据面、转发、代理和控制面 |
| `bincore-config` | 文本配置、密钥文件、代理规则、ACL 与服务配置校验 |
| `bincore-arq` | 自研可靠 UDP 协议状态机（ARQ） |
| `bincore-quic` | 纯 Rust QUIC TLS 1.3 加密提供者、代理/节点间 ALPN 与 `quinn` 配置适配 |
| `bincore-proxy` | ARQ / 标准 KCP / QUIC 承载的 TCP 入口与出口代理 |
| `bincore-acl` | 出入站 IP 包解析与有序访问控制 |
| `bincore-ipc` | 受保护 Windows 命名管道 / Unix domain socket 的行请求应答传输 |
| `bincore-service` | Windows 服务宿主、SCM 管理与重启策略 |

## 构建

环境要求：

- Windows x64。
- 仓库固定的 `nightly-x86_64-pc-windows-gnu` 工具链（见 `rust-toolchain.toml`）。
- Core 模式需要自行提供与目标架构匹配的 `wintun.dll`。

GNU 工具链的默认 `ld` 在当前环境会生成启动崩溃的程序。仓库通过 Rust 编写的链接器
包装器补入 CRT 与 `rsbegin.o`/`rsend.o`，再由 `.cargo/config.toml` 指向该包装器。
首次构建或更新工具链后执行：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/bootstrap-lld.ps1
cargo build --offline --bins
cargo test --offline --workspace --all-targets
```

依赖未缓存时去掉 `--offline`。构建产物位于：

- `target\debug\bincore.exe`
- `target\debug\bincored.exe`

生成并验收 Windows release 包：

```powershell
.\scripts\build-release.ps1 -Offline
.\scripts\verify-release.ps1 -ReleaseDirectory .\dist\BinCore-b1.0.0-x86_64-pc-windows-gnu
```

脚本只暂存明确允许的客户端/服务器二进制、示例配置与文档，生成 `manifest.json`、
`SHA256SUMS.txt`、ZIP 及 ZIP 的独立校验值，并执行 `--version`/`--help` 烟雾检查。
`-WintunDll PATH` 可把运维方自行提供的同架构 DLL 放入包内；脚本不会下载或分发驱动。

## 快速开始

### 1. 服务器端内核

`bincored.conf`：

```ini
[server]
listen = 0.0.0.0:51820
max-ttl-secs = 3600
max-records = 10000
max-records-per-ip = 128
# 可选：重启后恢复签名注册表（原子写入并带 BLAKE3 校验）
# state-file = /var/lib/bincore/registry.state
# 可选：服务器侧节点身份撤销。仅配置 revocation-authority 也可在启动后通过控制面加载；
# 名单文件每行一个十六进制签名信封，可按 network ID 保存多份名单
# revocation-file = /etc/bincore/revocations.txt
# 推荐：服务器原子保存运行中接受的名单，重启时与配置名单合并并禁止回退或冲突覆盖
# revocation-state-file = /var/lib/bincore/revocations.state
# 与客户端相同，每项为 <epoch>:<64 位十六进制公钥>，最多 8 把互不重复代次的公钥
# revocation-authority = 1:<旧公钥>, 2:<轮换后的公钥>
# 可选：中继总速率与单节点中继速率上限（kbps，默认 0 不限速）
# relay-rate-limit-kbps = 100000
# relay-rate-limit-per-node-kbps = 20000
# 可选：单网络中继速率上限（kbps，默认 0 不限速）
# relay-rate-limit-per-network-kbps = 50000
# 可选：把超限中继放入有界公平队列平滑释放（默认 false，超限直接丢弃）
# relay-queue = true
# 可选：保存控制面热更新的中继策略；存在时启动后覆盖上述静态速率与队列设置
# relay-policy-state-file = /var/lib/bincore/relay-policy.state

# 可选：TLS 1.3 over TCP/443 中继，用于 UDP 受限网络回退
# tls-listen = 0.0.0.0:443
# tls-cert-file = /etc/bincore/certs/fullchain.pem
# tls-key-file = /etc/bincore/certs/privkey.pem

# 可选：标准 WSS 中继。客户端通过 wss-relay 连接，路径默认 /bincore。
# 原始 TLS 与 WSS 可使用独立端口，也可使用同一端口和同一证书/私钥，
# 服务端会按 ALPN（bincore-relay/1 与 http/1.1）分流。
# 同一 TLS 端点还接受 ALPN h2 的 HTTP/2 Extended CONNECT WebSocket 中继，
# 客户端使用 h2-relay 与 h2-path 连接。
# wss-listen = 0.0.0.0:8443
# wss-cert-file = /etc/bincore/certs/fullchain.pem
# wss-key-file = /etc/bincore/certs/privkey.pem
# wss-path = /bincore

# 可选：HTTP/1.1 POST 轮询中继。适合禁用 WebSocket 或长连接的代理环境，
# 默认路径 /bincore/poll；客户端使用 poll-relay 与 poll-path。
# poll-listen = 0.0.0.0:9443
# poll-cert-file = /etc/bincore/certs/fullchain.pem
# poll-key-file = /etc/bincore/certs/privkey.pem
# poll-path = /bincore/poll

# 可选：供可信 TLS 终止反向代理回源的明文 WebSocket 入口。
# 只允许绑定回环或私网地址；客户端仍连接代理的 wss:// 地址。
# ws-listen = 127.0.0.1:8080
# ws-path = /bincore

# 可选：HTTP/3 WebSocket 中继，使用独立 UDP/QUIC 监听端口。
# 它不能与 server.listen 的端口冲突，也不能解决 UDP 被完全封锁的网络；
# 客户端使用 h3-relay 与 h3-path。
# h3-listen = 0.0.0.0:8444
# h3-cert-file = /etc/bincore/certs/fullchain.pem
# h3-key-file = /etc/bincore/certs/privkey.pem
# h3-path = /bincore

# 可选：与其他 bincored 周期同步注册表，并在配置共识状态文件时启用 Raft。
# 同一组服务器必须共享同一份集群密钥文件，且该端口只对受信任网络开放。
# [cluster]
# listen = 0.0.0.0:51900
# advertise = 203.0.113.11:51900
# peers = 203.0.113.11:51900
# key-file = /etc/bincore/cluster.key
# sync-interval-secs = 5
# batch-records = 128
# relay-hop-limit = 3
# 配置后启用真实选举、自动成员发现与联合成员变更；每台服务器使用独立文件
# consensus-state-file = /var/lib/bincore/consensus.state
# election-timeout-min-ms = 1500
# election-timeout-max-ms = 3000
# heartbeat-interval-ms = 300

[control]
pipe = bincore-relay
```

```powershell
bincored.exe check --config bincored.conf
bincored.exe --config bincored.conf
```

`check` 会加载配置并预检集群密钥、注册表/撤销/中继策略持久化状态以及 TLS/WSS
证书和私钥；Unix 上还会拒绝其他用户可读、可写或可执行的密钥文件，只接受
`0600`、`0640`（以及只读等价模式）。它不绑定端口，适合在安装或升级服务前执行。

服务器业务平面只处理 STUN、签名节点记录与撤销准入、盲转发信封和可选的
TLS/WSS、HTTP/2 Extended CONNECT、HTTP/3 WebSocket 与 HTTP 轮询中继，不持有
节点会话密钥。
`max-records` 限制所有网络合计的有效节点记录数（1..=1000000），达到上限后仍允许已有
节点刷新，但拒绝新记录；`max-records-per-ip` 限制同一来源 IP 可占用的记录数，默认
128，适用于几十台设备的共享出口或独立出口。过期记录会在注册、查询和转发时回收。
可选的 `relay-rate-limit-kbps` 与 `relay-rate-limit-per-node-kbps` 对 UDP、TLS、WSS
以及 `relay-rate-limit-per-network-kbps` 对全部中继入口统一生效，分别按全局、源节点
ID 和网络 ID 独立计量，默认均为 0（不限速）。服务端只能看到不透明中继信封，因此
统计与限流覆盖全部中继字节。默认 `relay-queue = false` 时，超过令牌桶额度的包直接
丢弃并累计 `relay-rate-limited-packets/bytes`；开启 `relay-queue = true` 后，超额
任务进入总容量 512 包 / 2 MiB、最长排队 2 秒的有界队列，按源节点轮转公平释放，
同源保持 FIFO，并分别统计 `deferred`、`queued`、`expired` 与 `rate-limited` 计数。

服务端策略可在不重启的情况下通过本机控制面原子更新，参数范围为每种速率
`0..=10000000` kbps。更新保留累计计数和已排队任务，并在不补发免费突发的
前提下切换现有令牌桶；关闭队列会立即丢弃待发任务并计入限流统计。运行时策略不会
改写原配置文件；未配置 `relay-policy-state-file` 时只在当前进程有效，重启后恢复
配置文件中的策略。配置该文件后，`set-relay-policy` 会先校验并原子保存带版本与
BLAKE3 校验的策略快照，保存成功才切换内存策略；启动时存在有效状态会覆盖
`relay-rate-limit-*` 与 `relay-queue`。保存失败会向控制端报错且在线策略保持不变；
状态损坏、长度错误或速率越界会拒绝启动。需要回到配置默认值时，可在停服状态删除
该文件，或继续通过 `set-relay-policy` 写入目标策略。`traffic-nodes` 与
`traffic-networks` 分别按源节点 ID 和网络 ID 展示转发、限流、延迟、过期及当前
排队字节；明细表与限流表共享 4096 项上限，容量压力下可能回收不活跃条目。
这些策略只作用于中继入口，不约束节点之间已经建立的 P2P 直连流量。

`state-file` 可选地保存已验签节点记录、原始 UDP 来源地址与绝对过期时间；启动时重新
校验签名、序列号、配额与 TTL。文件采用临时文件 + `fsync` + 原子 rename 写入，并带
BLAKE3 校验，Unix 权限为 `0600`。运行期间注册表变化最多每秒落盘一次，正常关闭时
执行最终保存。

`revocation-authority` 启用服务器侧节点身份撤销。服务器只信任本机配置的 Ed25519
管理员公钥及代次，不从对端导入信任根；名单按 network ID 隔离，同一 NodeId 在一个
网络的撤销不会影响其他网络。`revocation-file` 与 `revocation-state-file` 都使用
每行一个十六进制完整签名信封的文本格式，整个文件最多 256 份名单。启动时分别验签并
按 `(authority_epoch, sequence)` 选择每个网络的最高名单，同顺序但不同签名内容会拒绝
启动；配置持久文件后，接受的新名单先写临时文件并 `sync_all`，再原子替换，写入失败
不会发布新内存状态。服务器撤销在 UDP 注册、注册表持久化恢复和集群副本导入时拒绝
被撤销节点；查询、列表和副本导出会过滤这些记录，UDP、TLS、WSS、WS、HTTP/2、
HTTP/3 与轮询中继在认证、入站及出站转发前检查源节点和目标节点。控制面加载或从
集群接受新名单后会立即
删除对应注册记录并断开仍处于活动状态的连接，被撤销节点之后不能重新注册；集群中
需要跨服务器交付的中继信封也会在交付前再次检查撤销状态。

启用集群同步时，先在一台服务器生成密钥并把同一文件安全分发到所有对等服务器：

```bash
bincored cluster-keygen --file /etc/bincore/cluster.key
```

每台服务器配置自己的 `[cluster] listen`，并在 `peers` 中列出其他服务器的同步地址。
服务器会双向执行拉取与推送，按稳定游标分页复制记录；导入仍校验节点签名、序列号、
配额与剩余 TTL，并保留节点原始 UDP 来源地址。最高线版本为 v4：v3 会话先拉取对方
完整签名撤销名单、各自以本地信任根重新验签，再推送本机名单并在确认后继续注册表
同步；v4 在其上增加 `Consensus` 与 `MemberAnnounce`。配置 `consensus-state-file`
后，节点身份由集群密钥和 `advertise` 稳定派生，Raft 状态持久化到独立文件，通过
真实 RequestVote/AppendEntries 选举 leader 并复制日志。服务器从已认证同步连接发现
新成员，在 leader 上以联合共识（两阶段成员配置）自动增员；不同成员的 `advertise`
不得复用同一地址。v2 及以上集群会话还携带 `ForwardRelay`、`ForwardAck`，当客户端
连接的入口服务器不是节点记录的所有者时，中继信封可沿集群转发到所有者或下一跳，
`relay-hop-limit` 限制路径长度，ACK 超时按有限次数重试并计数。

新旧服务端互通时按真实 v1 挑战与 Hello 格式从 v4 向 v3、v2、v1 逐级探测，每次重试都
重新建立 TCP 连接。v1 只能同步注册表；跨服务器中继和 ACK 要求两端至少协商为 v2；
撤销名单同步要求两端都协商为 v3；Raft 消息要求两端都协商为 v4。降级到 v1/v2 时
注册表同步计数仍可能增长，但不代表撤销名单已经同步；降级到 v3 时也不携带共识消息。
需要服务器撤销或 Raft 的集群不得保留不支持相应版本的旧节点。接入 v3/v4 的每台
服务器仍须配置自己的管理员信任根，集群只传输签名名单，不传输信任。

Raft 当前负责 leader 选举、复制共识元数据和自动成员变更；节点注册表与撤销名单仍走
对等反熵同步，不是由 Raft 强一致复制的业务状态机。成员发现依赖至少一个配置好的
可达启动对端，不能穿过完全隔离的网络。`state-file`、`revocation-state-file` 与
`consensus-state-file` 都是单机持久化；客户端切换到备用服务器前，该服务器仍应
独立提供所需入口并完成相关状态同步。

Linux 上构建服务器内核时覆盖仓库的 Windows 工具链：

```bash
RUSTUP_TOOLCHAIN=stable cargo build --release --locked -p bincore-server --bin bincored
```

仓库提供 `deploy/bincored.conf.example` 与 `deploy/bincored.service`。以下命令假定已先
创建专用系统用户 `bincore`：

```bash
install -d -m 0755 -o root -g root /opt/bincore/bin
install -d -m 0750 -o root -g bincore /etc/bincore
install -m 0755 target/release/bincored /opt/bincore/bin/bincored
install -m 0640 -o root -g bincore deploy/bincored.conf.example /etc/bincore/bincored.conf
install -m 0644 deploy/bincored.service /etc/systemd/system/bincored.service
systemctl daemon-reload
systemctl enable --now bincored
systemctl status bincored --no-pager
```

Linux 版 `bincored` 可通过 `[control] socket = /run/bincore/bincore-relay.sock` 提供本机
控制面；随附的 systemd 单元用 `RuntimeDirectory=bincore` 创建该目录，socket 权限为
`0600` 且仅允许同有效用户访问，并用 `StateDirectory=bincore` 创建可写的
`/var/lib/bincore` 供 `state-file`、`revocation-state-file` 与
`relay-policy-state-file` 原子持久化。单元每次启动前会以服务账户运行
`bincored check`，损坏或越界的状态、权限过宽的密钥以及不可读的 TLS/集群密钥会令
本次启动失败。可用
`scripts/upgrade-bincored.sh` 执行带独占锁、服务账户预检、原子替换和健康失败回滚的
原位升级；`systemctl` 与 `journalctl` 管理服务和日志，
并用 `bincored control --socket ... status` 查询实时状态。请按云服务器安全组或防火墙
策略放行配置中的 UDP 监听端口，以及可选的 TCP `tls-listen`、`wss-listen` 与集群
`[cluster] listen` 端口。TLS/WSS 中继只转发已认证客户端的中继信封，服务器同样不
持有节点会话密钥。

### 2. 客户端 Core 节点

先生成两份独立密钥：

```powershell
bincore.exe keygen --identity identity.key --network network.key
```

`client.conf`：

```ini
[bincore]
format = 1

[interface]
mode = core
identity-file = identity.key
network-file = network.key
# 可选：共享网络密钥滚动轮换时保留上一代密钥，设置后必须显式固定 network-id
# previous-network-file = network.previous.key
# 可选：固定 32 位十六进制 network ID；轮换期间应与旧密钥派生值一致
# network-id = 0123456789abcdef0123456789abcdef
virtual-ip = 10.144.0.2
netmask = 255.255.0.0
listen = 0.0.0.0:51820
# 绑定 0.0.0.0 或 [::] 时自动在同一端口补齐 IPv4/IPv6 双栈 socket；显式单播地址只绑定该族
# 可选：NAT 后对外可达的直连候选地址；TCP 打洞时其端口应与 UPnP TCP 映射一致
# advertised = 203.0.113.20:51820, [2001:db8::20]:51820
rendezvous = 203.0.113.10:51820
# 可选：按顺序填写多个 UDP 协调服务器，失败时自动切换
# rendezvous = 203.0.113.10:51820, 203.0.113.11:51820
# 可选：UDP 受限或不可达时回退 TLS 1.3 over TCP/443 中继
# tls-relay = 203.0.113.10:443
# tls-ca-file = ca.pem
# 与 tls-ca-file 二选一：服务器证书 DER 的 SHA-256（64 位十六进制）
# tls-server-pin = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
# 可选：标准 WSS over TLS 1.3 中继，可与上面各候选同时配置
# wss-relay = 203.0.113.10:443, 203.0.113.12:443
# wss-path = /bincore
# 证书主机名与连接地址不同时指定 TLS SNI 与主机名校验名
# wss-server-name = relay.example.com
# wss-ca-file = ca.pem
# 与 wss-ca-file 二选一：服务器证书 DER 的 SHA-256
# wss-server-pin = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
# 可选：HTTP/2 Extended CONNECT WebSocket 中继，连接服务端启用 h2 的 WSS TLS 端口
# h2-relay = 203.0.113.10:443, 203.0.113.12:443
# h2-path = /bincore
# h2-server-name = relay.example.com
# h2-ca-file = ca.pem
# 与 h2-ca-file 二选一：服务器证书 DER 的 SHA-256
# h2-server-pin = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
# 可选：HTTP/3 WebSocket 中继，连接服务端独立 h3-listen 的 UDP/QUIC 端口
# h3-relay = 203.0.113.10:8444, 203.0.113.12:8444
# h3-path = /bincore
# h3-server-name = relay.example.com
# h3-ca-file = ca.pem
# 与 h3-ca-file 二选一：服务器证书 DER 的 SHA-256
# h3-server-pin = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
# 可选：HTTP/1.1 POST 轮询中继，默认路径 /bincore/poll
# poll-relay = 203.0.113.10:9443, 203.0.113.12:9443
# poll-path = /bincore/poll
# poll-server-name = relay.example.com
# poll-ca-file = ca.pem
# 与 poll-ca-file 二选一：服务器证书 DER 的 SHA-256
# poll-server-pin = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
# 可选：为已配置的 UDP/TLS/WSS/H2/H3/Poll 候选标注区域，并按偏好顺序调度
# rendezvous-regions = 203.0.113.10:443=cn-east, 203.0.113.11:51820=cn-home
# rendezvous-preferred-regions = cn-east, cn-home
# 可选；端点和路径上的转发 Core 都支持后开启，默认逐跳加密
# overlay-e2e = true
# 可选；默认 true（P2P 优先），设为 false 后只走中继、不发布直连候选也不打洞
# p2p = false
# 可选；仅在 p2p = false 时生效的中继数据速率上限（kbps，0 表示不限速）
# relay-tx-rate-kbps = 8000
# relay-rx-rate-kbps = 8000
# 可选：在已建立会话的多条健康路径间按流分担（默认 false，仅用当前最佳路径）
# multipath = true
# 可选；参与分担的健康路径上限（2..=8，默认 4）
# multipath-max-paths = 4
# 可选：L3 广播/组播洪泛代理（默认关闭；不能与 overlay-e2e 同时开启）
# broadcast = true
# multicast = true
# 可选；洪泛 TTL（1..=16，默认 8）
# flood-ttl = 8
# 可选：签名 LAN 信标与已认证会话内的签名节点交换（P2P 模式下默认开启）
# lan-discovery = true
# peer-exchange = true
# 可选：原生 Ethernet L2/TAP 桥接；不能与 overlay-e2e 同时开启，Service 节点不可用
# l2-bridge = true
# 填写管理员预装的 TAP-Windows6 设备路径
# tap-device = \\.\Global\{GUID}.tap
# 可选：节点间 QUIC 数据面。监听端口必须不同于 listen，并同时提供证书和私钥
# peer-quic-listen = 0.0.0.0:51821
# peer-quic-cert-file = certs/peer-cert.pem
# peer-quic-key-file = certs/peer-key.pem
# 出站对端使用 CA 或证书 SHA-256 pin 二选一校验
# peer-quic-ca-file = certs/peer-ca.pem
# peer-quic-server-pin = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
# peer-quic-server-name = bincore-peer
# 不配置 peer-quic-peers 时，P2P 模式下还需启用 peer-quic-listen、peer-exchange
# （或 lan-discovery），才能通过签名 QUIC 端点扩展动态发现并拨号
# 主 UDP 对端地址=该对端的 QUIC 监听地址；静态映射优先，最多 64 项
# peer-quic-peers = 203.0.113.20:51820=203.0.113.20:51821
# 可选：overlay IPv6 地址与独立 IPv6 子网代理，可与 IPv4 同时使用
# virtual-ipv6 = fd00:144::2
# ipv6-prefix-len = 64
# subnet-proxy-v6 = fd00:145::/64
# 可选：与兼容对端周期重新协商链路和端到端会话密钥；0 表示禁用
# rekey-interval-secs = 900
# 可选：NAT-PMP UDP 映射、自动网关发现与退出清理
# nat-pmp = true
# nat-pmp-gateway = 192.168.1.1
# 可选：P2P 模式下启用 UPnP IGD UDP/TCP 映射、周期续约与退出清理；启用 tcp-punch 时同时申请 TCP
# upnp = true
# upnp-gateway = 192.168.1.1
# 可选：与对端同时以 listen 同端口发起 TCP simultaneous open 直连（Service 节点禁用）
# tcp-punch = true
# 可选；不填写时按系统搜索路径加载
# wintun-dll = C:\path\to\wintun.dll

[control]
pipe = bincore-home
# 可选：节点身份撤销。名单与信任根必须同时配置，相对路径按本配置所在目录解析
# revocation-file = revocations.txt
# 推荐：节点原子保存运行中接受的更高代次/序列名单，防止重启回退
# revocation-state-file = revocations.state
# 管理员公钥列表；每项为 <epoch>:<64 位十六进制公钥>，裸公钥等价于代次 1。
# revocation-authority = 1:<第一把公钥>, 2:<轮换后的公钥>
```

其余设备使用同一份 `network.key`、不同 `identity.key` 和不同的虚拟 IP。
配置中也可以不写 `rendezvous`，改用静态 `peers` 直连。
需要在线替换共享 `network_key` 时，按“节点身份撤销与应急轮换”中的滚动流程固定
`network-id` 并临时保留上一代密钥，不需要先停掉整个组网。

客户端把 `rendezvous`、`tls-relay`、`wss-relay`、`h2-relay`、`h3-relay` 和
`poll-relay` 统一作为协调/中继候选。调度器根据 STUN 往返时间或加密中继建连耗时
维护 RTT EWMA，结合连续失败、最近失败和区域偏好选择当前服务器；已有健康服务器需要
明显更低的评分才会切换，主动切换有滞回与冷却，当前服务器失败则立即尝试最佳备用。
未配置 `rendezvous-preferred-regions` 时区域标签仅用于展示；区域名支持 ASCII 字母、
数字、`-`、`_`、`.`，最多 64 个字符。

### 标准 WireGuard 接入

Core 节点可以同时启用独立 UDP 端口上的标准 WireGuard v1 入口，使官方 WireGuard
客户端作为 L3 边缘主机接入 BinCore 网络。该入口不占原生 BinCore 会话名额，也不
改变“原生组网只允许兼容 BinCore 同内核节点”的约束；`mode = service` 不能开启
WireGuard。

先为网关生成标准 Base64 私钥并取得公钥：

```powershell
bincore.exe wireguard-keygen --output wireguard.key
bincore.exe wireguard-pubkey --private-key wireguard.key
```

在现有 Core 节点的 `client.conf` 后追加：

```ini
[wireguard]
listen = 0.0.0.0:51822
private-key-file = wireguard.key

[wireguard.peer.laptop]
# 官方 WireGuard 客户端配置中 Interface.PrivateKey 对应的公钥
public-key = <44 字符标准 WireGuard 公钥>
allowed-ips = 10.200.0.2/32
# 可选：为这条静态 peer 配置独立预共享密钥
# preshared-key-file = laptop.psk
# 可选：仅当网关需要主动拨号该客户端时填写；客户端主动接入或带 keepalive 时不必填写
# endpoint = 203.0.113.20:51822
# 可选：网关主动保活周期
# keepalive-secs = 25
```

客户端侧标准 `wg-quick` 配置示例：

```ini
[Interface]
PrivateKey = <客户端标准 Base64 私钥>
Address = 10.200.0.2/32
MTU = 1280

[Peer]
PublicKey = <bincore wireguard-pubkey 输出的网关公钥>
Endpoint = 203.0.113.10:51822
AllowedIPs = 10.144.0.0/16
PersistentKeepalive = 25
```

客户端 `AllowedIPs` 决定哪些目的网段经 WireGuard 发给 BinCore 网关；网关配置的
`allowed-ips` 则声明该 WireGuard peer 合法拥有的源地址/网段，并据此生成网关 LSA。
例如要让其他 BinCore 节点访问该客户端，可由管理员在网关侧声明客户端的精确地址；
若客户端同时转发其身后的受信子网，再追加该子网前缀。两端字段语义不同，不能混写。

- WireGuard 明文是 IP 包，因此只做 L3 接入；ARP、Ethernet II 和非 IP 协议仍应使用
  BinCore L2 或原生 WireGuard 独立配置，该入口也不会代理受限广播或组播。
- 网关把每个 peer 的全部 `allowed-ips` 发布到自己的 LSA，其他 BinCore 节点按现有
  路由与 ACL 把目标流量经 overlay 送到网关，再由网关加密发给对应 WireGuard peer。
  解密后的入站包必须来自该 peer 的 `allowed-ips`，否则在进入 TUN 或路由前丢弃；
  跨网关或跨多跳的流量继续使用现有路径选择、P2P/非 P2P 治理，并遵循
  `overlay-e2e` 设置。
- `allowed-ips` 必须静态互不重叠，不能与本机虚拟地址、`subnet-proxy` 或
  `subnet-proxy-v6` 重叠，也禁止 `/0`。这是分裂路由的边缘接入，不实现把全部流量
  强制导入网关的全隧道策略。
- 客户端 WireGuard MTU 应不大于 BinCore 网关的 `mtu`，示例使用 `1280`。官方
  WireGuard 默认常见 MTU 为 1420，直接发送到默认 1280 的 BinCore overlay 会因超过
  网关 MTU 被丢弃。
- WireGuard 监听端口不能与主 UDP `listen` 或 `peer-quic-listen` 冲突；静态 peer
  变更需要重启节点加载；网关主动访问 peer 时，握手完成前的数据有界排队并在认证
  成功后释放。当前不提供在线发放公钥、使用者 ID 绑定或自动客户端配置。
- `bincore control ... status` 会输出 `wireguard-public-key` 和逐 peer 的
  `established`、握手成功/失败、收发包数与字节数；WireGuard 握手、Cookie 和 transport
  统计与 BinCore 原生节点统计分开。

### 非 P2P 中继流量统计与速率控制

- 默认 `p2p = true` 保持 P2P 优先且不限速；即使填写了 `relay-tx-rate-kbps` 或
  `relay-rx-rate-kbps`，也会被忽略并在状态中显示为 0。直连路径永远不经过限速器。
- 设置 `p2p = false` 后节点不发布 Host/ServerReflexive 直连候选、不主动打洞，并拒绝
  直接链路握手与直连路径；此时业务流量只能经 UDP/TLS/WSS/H2/H3/轮询中继。
- 客户端按节点维护中继出站/入站有界 FIFO 整形队列，只对 `DATA`、`E2E Data`、
  `FLOOD` 及 `ETH_FRAME` 数据帧计费，不限制握手、路由公告、PING/PONG。计量值是包含帧头与加密开销
  的线上字节估算；突发容量至少为 `2 * mtu`。令牌不足时先进入队列（上限 256 包 /
  1 MiB、最长排队 2 秒），由周期驱动按 FIFO 顺序平滑释放；真正的发送阶段才
  执行 AEAD `seal`。队列满、单包超过时限或过期时丢弃并累计限流/过期计数。
- `bincore control --pipe NAME traffic` 查看汇总与逐节点流量，`status` 和 `peers`
  也会显示中继字节、限速配置、deferred/queued/expired/rate-limited 统计。
- 服务端可配置 `relay-rate-limit-kbps`、`relay-rate-limit-per-node-kbps` 与
  `relay-rate-limit-per-network-kbps`；三者同时生效（先检查再扣减），单节点表与单网络
  表最多跟踪 4096 项并按空闲时间回收，突发容量至少覆盖一个 256 KiB 中继帧。默认
  `relay-queue = false` 时超额立即丢弃；开启后进入 512 包 / 2 MiB / 2 秒的按源节点
  轮转公平队列，同源保持 FIFO。服务端看到的全部中继字节（含控制帧）都计入策略。
- 服务端控制面支持 `traffic-nodes`、`traffic-networks` 与 `set-relay-policy`。
  策略热更新是原子的，不重启、不清空累计统计；已有令牌和排队任务保留，关闭队列时
  待发任务计入限流统计。配置 `relay-policy-state-file` 时，热更新先原子持久化再
  切换内存策略，重启后沿用最后接受的值；未配置时仍只在当前进程有效。

### 多路径流量分担

- `multipath` 默认关闭，只有当前最佳路径承载业务流量；开启后，每个 peer 会话在最多
  `multipath-max-paths`（默认 4，范围 2..=8）条可用健康路径间按流分担。
- 普通 `DATA` 选路依据 IP 五元组（地址、协议、端口）的稳定哈希和路径质量权重做
  加权 rendezvous；`overlay-e2e` 下因中间节点读不到内层端口，改用源/目的节点与
  目的 IP 的稳定哈希。同一条流在路径健康期间保持粘性，不同流自然分散到多条路径；
  已知单播 `ETH_FRAME` 使用源 VLAN/MAC 的稳定哈希，L2 广播/组播仍按泛洪语义复制。
  不逐包轮询，也不在接收端重组跨路径乱序包。
- 路径健康仍由对每条路径的 PING/PONG 探测、丢包/抖动评分与超时判定驱动；某条路径
  失效后，原本选择该路径的流自动重选到其余健康路径，控制帧始终使用当前最佳路径。
  该能力是流量级分流（flow-level multipath），不是逐包 striping/链路聚合。

### IPv6 双栈、UPnP IGD 与 TCP 打洞

- `listen` 为未指定地址时会在同一端口同时绑定 IPv4 与 IPv6 socket：配置
  `0.0.0.0:PORT` 会补齐 `[::]:PORT`，配置 `[::]:PORT` 会补齐 `0.0.0.0:PORT`；
  显式填写单个单播地址时只绑定该族。IPv6 socket 使用 `IPV6_V6ONLY`，避免双栈重复
  绑定；发送、接收、主/备候选与服务器 `UdpSockets` 都按目标地址族分发。IPv6 候选
  通过本机路由探测获取，跳过未指定、组播和链路本地地址；公网直连仍需主机防火墙
  放行对应 UDP/TCP 端口，并可通过 `advertised` 宣告固定公网地址。
- `upnp = true` 时（仅 P2P 模式）后台发送 SSDP `M-SEARCH`、解析
  `WANIPConnection`/`WANPPPConnection` 设备描述，经 SOAP 查询外部 IPv4 并申请端口
  映射；显式 `upnp-gateway` 用于 SSDP 无响应时定向发现。默认半租期续约，退出时逐项
  删除。启用 `tcp-punch` 时同一外部端口同时申请 UDP 与 TCP；TCP 映射失败不会删除
  已成功的 UDP 映射，状态中分别显示 `udp=mapped|none` 与 `tcp=mapped|none`。UPnP
  只自动探测 IPv4 IGD，IPv6 直连不依赖 UPnP。
- `tcp-punch = true` 时，P2P 模式下的 Core 节点以与主 UDP `listen` 相同的端口号
  绑定 TCP 临时端口，并对静态 `peers`、已发现 peer 候选和活动直连地址周期
  发起非阻塞 `connect`。双方同时连接对方固定端口时完成 TCP simultaneous open，
  不需要预先提供可入站监听；连接成功后以 4 字节大端长度前缀传送完整 BinCore 帧，
  握手、Noise 加密、撤销、ACL、LSA 路由、多路径评分和流量统计完全复用现有机制。
  TCP 直连属于 P2P 直连路径，不受非 P2P 中继限速影响；`p2p = false` 或
  `mode = service` 会禁用 TCP 打洞。
- TCP 同时打开要求两端都对对方的可达候选发起连接，且候选 TCP 端口真实可达；跨 NAT
  时应通过 UPnP TCP 映射或路由器端口转发使内外端口一致，或在 `advertised` 中给出
  正确端口。对称 NAT、候选端口不匹配或仅一方发起时不会伪报成功，会继续重试并保留
  UDP/中继路径。`status` 输出 `tcp-direct-connections`、收/发帧计数与 `nat-upnp`
  映射状态；服务端双栈可用性可由 IPv4 与 IPv6 客户端对同一监听端口的 STUN 请求验证。

### L3 广播与组播代理

- 通过 `[interface] broadcast = true` 与 `multicast = true` 开启，默认关闭。代理的是
  L3 IP 包：IPv4 受限广播 `255.255.255.255`、按 `netmask` 计算的子网定向广播、IPv4
  组播以及 IPv6 组播；需要完整 Ethernet 广播域时改用下节的 L2/TAP 模式。
- 发送端把广播/组播 IP 包封装为 `0x12 FLOOD` 帧，头部包含原始 `origin NodeId`、
  8 字节消息 ID、TTL（`flood-ttl`，默认 8，范围 1..=16）。邻居收到后按
  `(origin, message_id)` 去重（30 秒缓存、最多 4096 项），执行入站 ACL，Core 节点
  交付本地 TUN，并在 TTL > 1 时向除来源与 origin 外的邻居继续转发。
- 出站与入站/转发前均按 ACL 检查；关闭代理的节点不发起、不转发也不交付洪泛帧。
  Service 节点不会把洪泛帧交付给本地 TUN（只作为中间转发节点）。
- 洪泛依赖逐跳加密（每条相邻链路独立 AEAD），因此与 `overlay-e2e = true` 互斥；
  配置加载时同时开启会被直接拒绝。

### 原生 Ethernet L2/TAP 桥接

- Core 节点可设置 `l2-bridge = true` 并提供 `tap-device`，此时加载独立 L2 后端而
  不是 L3 TUN。Windows 后端直接打开管理员预先安装的 TAP-Windows6 设备；当前不包含
  驱动安装器、适配器 IP 配置或防火墙配置。非 Windows 目前只有内存 L2 测试后端，
  没有真实 TAP 平台后端。Service 节点不能挂载 L2，且 L2 不能与 `overlay-e2e`
  同时开启。
- 透传的是不带 FCS 的 Ethernet II 帧，支持最多两层 802.1Q/802.1ad VLAN 标签。
  每个 VLAN/MAC 独立学习来源；已知单播定向转发，广播、组播和未知单播按
  `0x13 ETH_FRAME` 泛洪，携带 `origin`、8 字节 `message_id` 与 `flood-ttl`。
  节点按 `(origin, message_id)` 去重，TTL 耗尽即停止转发，并在出站、入站和转发前
  执行 ACL。ARP 因而可到达同一组网内其他 Core 节点的 TAP 接口。
- IPv4/IPv6 Ethernet payload 复用现有 L3 ACL。ARP 等非 IPv4/IPv6 EtherType 不匹配
  具体协议规则：默认策略为 Allow 时放行，默认策略为 Deny 时一律丢弃。MAC 表有容量
  上限和老化，并对短时间内抢占已有 MAC 的移动做保护。链路会话被移除时会同步清除
  该节点的 MAC 表项，避免失效路径阻止未知单播重新泛洪；链路恢复并重新学习后继续
  定向转发。

### 节点身份撤销与应急轮换

- 撤销使用独立于节点身份和共享网络密钥的 Ed25519 管理员钥匙。先用
  `bincore.exe revocation-keygen --output revocation-authority.key` 离线生成，私钥
  仅留在受控的签发环境，公钥固定到每个节点的 `[control] revocation-authority`。
  节点没有私钥，因而不能自行修改自己或他人的撤销状态。
- 完整名单由管理员签名，包含格式版本、network ID、管理员密钥代次、单调递增序列号、
  签发时间和排序去重后的 NodeId 列表。密钥代次和序列号组成不可回退的单调顺序；
  更高代次的旧序列也优先于低代次，避免已被替换的旧钥匙继续覆盖新策略。签名命令示例：

  ```powershell
  bincore.exe revocation-sign --authority-key revocation-authority.key `
    --network network.key --authority-epoch 1 --sequence 1 `
    --revoke 0123456789abcdef0123456789abcdef `
    --output revocations.txt
  ```

  每次签发提交完整名单，不能只交增量；使用 `--revoke none` 可显式签发完整空名单，
  以同一代次的更高序列恢复全部被撤销身份。同一代次中相同或更旧的序列号不会在
  运行节点回滚当前状态。未指定 `--authority-epoch` 时默认为 1。
- 管理员钥匙轮换分三步完成：先离线生成新钥匙，并把 `1:<旧公钥>, 2:<新公钥>` 分发到
  各节点后重启加载；再用 `--authority-epoch 2` 签发名单并完成分发；确认所有节点都已
  接受代次 2 后，从配置删除旧代次 1 公钥并再次滚动重启。节点的信任集合已固定新代次
  后，旧私钥即使签发代次 1、序列号 `u64::MAX` 的名单也只能验签为受信任旧代次，不能
  覆盖代次 2 状态。`revocation-authority` 最多固定 8 把互不重复代次的公钥。
- 启动时 `bincore check` 与节点配置加载都会验证文件结构、管理员签名、network ID
  和撤销条目。配置 `revocation-state-file` 时还会验证持久名单，并在配置名单与持久
  名单之间选择代次或序列号更高者；同代次同序列号但内容不同视为签发冲突并拒绝启动，
  损坏的持久文件也拒绝加载而不静默回退。旧版 v1 名单仍可验证，并按管理员代次 1
  参与排序。可用本机控制面查询 `revocations`，或在运行中加载已签名的新名单：

  ```powershell
  bincore.exe control --pipe bincore-home revocations
  bincore.exe control --pipe bincore-home apply-revocation .\revocations.txt
  ```

  更新会在验签成功后立即拆除该节点在主会话、待完成握手、端到端通道、QUIC 目录
  映射、LSDB 路由、L2 MAC 表与中继整形队列中的状态；新握手在身份认证完成时被
  拒绝，中继和 peer exchange 也不能把该 NodeId 带回。配置了管理员公钥的节点还
  要求相邻对端协商 `REVOCATION` 能力，避免对不支持撤销传播的旧节点静默降级。
- 已接纳的签名名单会在剩余的已认证会话间转发，代次和序列号只前进不回退。配置
  `revocation-state-file` 后，启动时的已验证名单及运行中通过传播或
  `apply-revocation` 接受的新名单会先写同目录临时文件并 `sync_all`，再原子替换持久
  文件；写入失败会作为节点执行错误报告，并在后续事件中继续尝试，持续失败会停止节点。
  这能防止本机重启回退，但不是跨主机
  复制机制：离线设备仍需在恢复联网前获得同一份或更新的签名名单与信任根配置。
- 节点身份泄漏时，先用管理员钥匙签发包含旧 NodeId 的新名单并完成分发，再为该
  设备执行 `keygen` 生成新身份并更新配置。新身份会派生新的 NodeId，旧身份继续
  使用会被执行撤销的节点拒绝。共享 `network_key` 泄漏需要轮换整个网络：按下方
  流程先固定稳定 `network-id`，让所有节点同时持有新主密钥与旧兼容密钥，再逐个
  移除旧密钥。管理员私钥若已泄漏且各节点尚未轮换信任根，同样不能靠旧钥匙恢复；
  已按上一节固定并启用更高代次新钥匙后，旧代次管理员私钥不能再回退撤销状态。
- 以上是密钥与身份生命周期工具和强制点，不等同于独立密码学或渗透审计结论；
  客户端 `[control]` 与服务器 `[server]` 可分别固定同一管理员信任根，服务器会在
  注册、恢复、集群导入和各类中继入口执行拒绝。v3 服务器会同步完整签名名单，但每台
  接收服务器仍须本地配置信任根，v1/v2 降级不传输撤销状态。可选持久文件仍只保护单机
  重启，不构成高可用撤销服务；外部审计、操作系统密钥存储/TEE 集成和自动签名服务
  仍不在当前实现范围内。

### 共享网络密钥滚动轮换

滚动轮换支持一条新主密钥和一条上一代兼容密钥，不修改 HELLO 或数据帧格式。节点在
Noise 握手完成后用两条候选密钥分别派生候选会话，并只在加密 PING/PONG 确认阶段
保留真正匹配的一对；旧客户端仍只使用旧密钥，因此可与新节点互通。LAN 信标同时用
两条候选密钥发送并验证，UDP/TLS/WSS 协调、节点记录、授权撤销与中继仍使用稳定的
`network-id`，不会在换钥时改变网络命名空间。控制面 `status` 显示 `network-id` 与
`network-key-count`，`peers` 为每条会话显示 `key=current`、`key=previous` 或
`key=candidate-N`。

1. 先记录旧网络 ID 并离线生成新密钥。`network-keygen` 独占创建随机密钥文件，拒绝
   覆盖已有文件：

   ```powershell
   bincore.exe network-id --network network.key
   bincore.exe network-keygen --output network.next.key
   ```

2. 把新密钥安全分发到所有节点。逐台修改配置并重启，**每台**节点的当前配置都改为：

   ```ini
   network-file = network.next.key
   previous-network-file = network.key
   network-id = <第 1 步输出的 32 位十六进制 network ID>
   ```

   使用 `bincore check` 和 `control ... status` 验证后，再处理下一台。此阶段任意两台
   节点至少共享旧密钥，所以可继续互访；双密钥节点之间通常优先协商新密钥，实际
   命中项以 `peers` 为准。不要把
   `previous-network-file` 指向与当前密钥相同的文件，也不要省略 `network-id`：
   加载器会拒绝这两种配置，因为新密钥直接派生的 ID 与尚未升级的旧节点不匹配。
   在确认所有节点都已加载第 2 步配置前不要进入下一步。

3. 所有节点都持有新主密钥后，再逐台把配置改回下面的形式并移除
   `previous-network-file`，保留同一个 `network-id`：

   ```ini
   network-file = network.next.key
   network-id = <第 1 步输出的 32 位十六进制 network ID>
   ```

   每台节点重启后，对仍处于第 2 步的对端可从新主密钥重新建链；当最后一台节点也
   移除旧密钥后，再安全销毁旧 `network.key`。回滚窗口以第 3 步为界：开始第 3 步前
   可把单台节点退回旧密钥配置；开始后应退回“新主密钥 + 旧兼容密钥”，不能直接退回
   仅旧密钥，否则会与已只持有新密钥的节点断开。

4. 切换期间签发的撤销名单必须继续携带旧网络 ID。`revocation-sign` 默认仍从
   `--network` 派生 ID；使用新密钥文件签发时显式增加 `--network-id <旧 network ID>`，
   否则名单无法被仍使用稳定 ID 的客户端和服务器接受。已签发的旧名单在保留相同
   `network-id` 后继续有效。

该流程是逐节点滚动重启，不是热加载：修改配置仍需重启对应进程，最多同时接受两代
共享密钥，尚未升级且未持有新密钥的节点不能完成第 3 步。旧密钥泄漏时，只要仍分发
旧密钥，持有它的攻击者就仍能通过旧密钥接入，因此最终移除步骤不能被省略。身份撤销
不能替代共享密钥轮换；若攻击者已获得共享密钥，应先完成上述迁移，或直接隔离并重建
整个网络。共享密钥不能替代节点私钥，也不提供管理员密钥或撤销权威私钥的轮换。

### 去中心化发现

- P2P 模式下 `lan-discovery` 与 `peer-exchange` 默认开启。LAN 发现向
  `224.0.0.251:<listen-port>` 和 `255.255.255.255:<listen-port>` 发送签名节点
  记录；记录前带使用 `network_key` 计算的 keyed BLAKE3 截断 MAC。候选校验通过后
  可自动握手，因而同一二层广播域中无需 `peers` 或协调服务器即可起网。
- 已建立且协商 `PEER_EXCHANGE` 的会话可发送 `0x34 PEER_EXCHANGE`，每帧最多携带
  8 条签名节点记录。接收方验证 Ed25519 签名、挂接的 `network_id`、NodeId、TTL 与
  序列号防回退，目录默认最多 256 项；每个发送者 2 秒内至多触发一次处理，每条新
  节点记录最多对 4 个候选地址发起连接。协调服务器返回的签名记录也进入同一目录。
- 这使两个不在同一广播域、但都能经已连通邻居到达的节点自动发现并尝试直连；跨 NAT
  仍取决于记录中是否有可达候选，必要时仍需静态引导节点或中继。该机制不含选主、
  共识或强一致状态同步。

### 节点间 QUIC 数据面

- `peer-quic-listen`、`peer-quic-cert-file`、`peer-quic-key-file` 启用监听；
  `peer-quic-peers = 主UDP地址=QUIC地址` 配置可升级的直连对端，并用
  `peer-quic-ca-file` 或 `peer-quic-server-pin` 二选一校验对端证书。QUIC 使用独立
  UDP 端口（不得与 `listen` 同端口）、标准 QUIC v1 与 TLS 1.3，ALPN 为
  `bincore-peer-quic/1`，启用 BBR 和 DMTU 发现。
- 仅已建立且双方协商 `PEER_QUIC`、实际走直连路径的数据帧进入 QUIC：`DATA`、
  `E2E Data`、`FLOOD` 与 `ETH_FRAME`。这些帧先由 Noise 会话加密封装为完整
  `BCDA` 密文包，再以 `u32 大端长度 || 密文包` 写入 QUIC 单向流；节点身份与业务
  加密仍由 Noise 提供，TLS 负责 QUIC 端点与传输保护。
- 握手、PING/PONG、信令、LAN 信标、peer exchange、中继和其他控制帧始终走主 UDP
  或既有中继。QUIC 未配置、建链失败或连接关闭时，数据帧自动回退主 UDP。
- 启用监听和证书后，节点使用独立签名的 QUIC 端点记录宣告监听地址，出站拨号还需
  配置 CA/pin trust；已认证会话双方协商 `PEER_QUIC_EXCHANGE` 后经
  `0x35 PEER_QUIC_EXCHANGE` 交换，
  同一 LAN 内则附加发送 `BCQX` v1 keyed-MAC 信标。该扩展不修改普通候选 kind 或
  `0x34 PEER_EXCHANGE` 的签名记录，旧节点可继续用原有 UDP 发现；新节点仍须通过
  TLS CA/pin 校验后才使用动态 QUIC 地址。静态 `peer-quic-peers` 继续作为显式覆盖。
  NAT 后的 QUIC 监听端口不会自动获得公网映射，仍需要可达的宣告地址、端口映射或
  可用的已验证路径。

```powershell
bincore.exe check --config client.conf
bincore.exe run --config client.conf
```

### 3. 非特权 Service 节点

`mode = service` 不创建 TUN、不写系统路由，可在普通用户权限下运行。它不能发起出站
访问，也不能配置 `subnet-proxy` 或 `[proxy.entry.*]`，只作为被访问端：

```ini
[interface]
mode = service
identity-file = identity.key
network-file = network.key
virtual-ip = 10.144.0.3
listen = 0.0.0.0:51820
rendezvous = 203.0.113.10:51820

[proxy]
exit-listen = 10.144.0.3:41000
exit-allow = 127.0.0.1:22
```

```powershell
bincore.exe service --config service.conf
```

这里的 `service` 是节点角色，与下一节的 Windows 系统服务不是同一个概念。
Service 节点同样可以配置 `kcp-listen` 或 `quic-listen` 代理出口（QUIC 需同时提供
`quic-cert-file` 与 `quic-key-file`），入口规则仍只能配置在 Core 节点上。

## TCP 代理

TCP 代理由入口节点（发起访问的一侧）与出口节点（被访问的一侧）组成，数据经现有
BinCore 加密 overlay 的虚拟 UDP 端口传输，不依赖额外的系统 UDP 端口。出口必须用
`exit-allow` 精确列出允许拨号的目标；未列出的目标会被拒绝。`exit-allow` 对同一节点
上配置的所有代理出口生效。

### 自研 ARQ（默认）

出口：

```ini
[proxy]
exit-listen = 10.144.0.3:41000
exit-allow = 127.0.0.1:22, 192.168.1.10:3389
```

入口：

```ini
[proxy.entry.1]
listen = 127.0.0.1:2200-2208, 127.0.0.1:2222
remote = 10.144.0.3:41000
target = 127.0.0.1:22
# protocol 省略时为 arq
```

`listen` 支持逗号分隔的多个地址，以及 `IP:start-end` 端口范围；范围内每个本地监听
端口都会转发到同一个 `target`。单条规则最多展开 256 个监听，整个配置最多 1024 个，
重复监听地址和不合法范围会在加载配置时被拒绝。

### 标准 KCP（`protocol = kcp`）

出口监听 `kcp-listen`，入口设置 `protocol = kcp`。数据报使用标准 KCP 24 字节小端
头部（`conv/cmd/frg/wnd/ts/sn/una/len`）与 `kcp` crate 的流模式线格式互通，应用层
握手携带目标地址与随机令牌。BinCore 在其上叠加自适应拥塞控制、pacing、可选 XOR
FEC 与 PMTU 探测。

```ini
# 出口
[proxy]
kcp-listen = 10.144.0.3:41001
exit-allow = 127.0.0.1:22

# 入口
[proxy.entry.kcp]
listen = 127.0.0.1:2201
remote = 10.144.0.3:41001
target = 127.0.0.1:22
protocol = kcp
```

### 标准 QUIC v1（`protocol = quic`）

出口监听 `quic-listen` 并提供 TLS 1.3 证书与私钥；入口配置 CA 文件或服务器证书
SHA-256 pin（二选一）。入口的每条本地 TCP 会话映射到一条双向 QUIC stream，共享
同一个 endpoint 与连接；QUIC 使用 ALPN `bincore-quic-proxy/1`，内置 BBR 拥塞控制、
流控与 DPLPMTUD，TLS 1.3 由纯 Rust 加密提供者实现，不依赖 OpenSSL/ring。

```ini
# 出口
[proxy]
quic-listen = 10.144.0.3:41002
quic-cert-file = certs/quic-cert.pem
quic-key-file = certs/quic-key.pem
exit-allow = 127.0.0.1:22

# 入口
[proxy.entry.quic]
listen = 127.0.0.1:2202
remote = 10.144.0.3:41002
target = 127.0.0.1:22
protocol = quic
quic-server-name = bincore.example.internal
quic-ca-file = certs/ca.pem
# 或使用证书 pin（与 quic-ca-file 二选一）
# quic-server-pin = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

使用 `quic-ca-file` 时，服务器证书链与 `quic-server-name`（省略时为 `remote` 的 IP
文本）都会按标准 TLS 规则校验；使用 `quic-server-pin` 时直接比对服务器证书 DER 的
SHA-256。QUIC 数据报经 overlay 虚拟 UDP 端口传输，overlay MTU 至少为 1228
（IPv4/UDP 头预留 28 字节）；若承载 IPv6，则至少为 1248（IPv6/UDP 头预留 48 字节），
默认 `mtu = 1280` 均满足。三种协议可以在同一节点上监听不同端口，并按入口规则逐条选择。

## 端到端叠加加密

默认模式使用逐跳加密：直连会话和中继路径由相邻节点间的密钥保护，多跳中某个转发
Core 会先解密再转发。若需要防止转发 Core 读取业务包，在需要互通的端点以及路径上
的所有转发 Core 上使用新内核并开启：

```ini
[interface]
overlay-e2e = true
```

端点之间会按现有路由建立独立的 Noise XX 端到端会话，之后的 IP 包经 `E2E` 封装转发。
中间 Core 只看到源/目的节点 ID、目的 IP 与递减的封装 TTL，无法解密或篡改载荷；
目的端校验地址、恢复 inner TTL、执行防重放和入站 ACL 后再交付。握手使用新鲜临时密钥，
节点重启后可以安全地重新建链。

该模式是严格不降级的：目的端未开启或路径中任一 Core 不支持 `E2E` 时，相关流量不会
回退为逐跳 `DATA`。因此混合版本升级期间可先保持默认关闭，待路径上的节点全部升级后
再开启。端到端模式下中间节点看不到 L3 包头，ACL 必须配置在源端与目的端；入站规则的
`peer` 表示原始端到端对端节点。

## ACL

未配置 `[acl]` 时保持兼容，默认全部允许。配置规则后按规则编号升序首匹配：

```ini
[acl]
default = deny

# 只允许出站访问一个内网网段的 TCP 443
[acl.rule.10]
action = allow
direction = outbound
destination = 192.168.20.0/24
protocol = tcp
ports = 443

# 只允许指定邻居发来的 SSH
[acl.rule.20]
action = allow
direction = inbound
protocol = tcp
ports = 22
peer = 0123456789abcdef0123456789abcdef
```

规则字段：

- `action`：`allow` 或 `deny`，必填。
- `direction`：`inbound`、`outbound` 或 `any`，默认 `any`。
- `source` / `destination`：IPv4 或 IPv6 CIDR，省略表示任意地址。
- `protocol`：`tcp`、`udp`、`icmp`、`any` 或数字协议号。
- `ports`：单个目的端口或 `起始-结束`，仅匹配 TCP/UDP。
- `peer`：32 位十六进制节点 ID，表示当前直连/转发邻居。

存在端口规则时，IPv4/IPv6 分片包会被拒绝，避免用分片绕过端口策略。ACL 在解密之后、
交付 TUN/虚拟端口或继续转发之前执行，并同时统计入站和出站丢包数。

## 控制面

Windows 使用 `[control] pipe = bincore-home` 启用本地命名管道，完整名称会规范化为
`\\.\pipe\bincore-home`，名称必须位于 `bincore-` 命名空间。Unix 使用
`[control] socket = /run/bincore/bincore-home.sock`：路径必须是绝对路径、文件名以
`bincore-` 开头且不超过 100 字节，绑定后权限固定为 `0600`，只允许同一有效用户访问。
同一份配置不能同时填写 `pipe` 与 `socket`。

DACL 使用受保护描述符，只允许创建管道时的当前用户、`SYSTEM` 和内置管理员组。
后台服务创建的管道属于服务账户；通常需要在管理员终端中执行控制命令。

```powershell
bincore.exe control --pipe bincore-home status
bincore.exe control --pipe bincore-home peers
bincore.exe control --pipe bincore-home routes
bincore.exe control --pipe bincore-home traffic
bincore.exe control --pipe bincore-home shutdown
```

Unix 上使用 `--socket`：

```bash
bincore control --socket /run/bincore/bincore-home.sock traffic
```

`status` 输出角色、虚拟 IP、会话数、发现节点数、活跃打洞数、当前协调服务器、
`rendezvous-failovers`、主动切换计数 `rendezvous-switches`、当前 RTT，以及每个候选
的区域、RTT、失败次数和活跃状态；同时输出虚拟 UDP 端口、ACL 丢包计数、
`overlay-encryption: per-hop|end-to-end`、端到端通道数、端到端转发包数
与丢弃计数。`shutdown` 会先写回确认应答，再让节点退出。

服务器端内核使用同样的 IPC（进程间通信）传输和 DACL：

```ini
[control]
pipe = bincore-relay
```

```powershell
bincored.exe control --pipe bincore-relay status
bincored.exe control --pipe bincore-relay traffic
bincored.exe control --pipe bincore-relay traffic-nodes
bincored.exe control --pipe bincore-relay traffic-networks
bincored.exe control --pipe bincore-relay revocations
bincored.exe control --pipe bincore-relay apply-revocation C:\BinCore\revocations.txt
bincored.exe control --pipe bincore-relay set-relay-policy 100000 20000 50000 on
bincored.exe control --pipe bincore-relay shutdown
```

Linux 上可将 `[control] socket = /run/bincore/bincore-relay.sock` 与 systemd 的
`RuntimeDirectory=bincore` 配合使用，并执行：

```bash
sudo -u bincore /opt/bincore/bin/bincored control --socket /run/bincore/bincore-relay.sock status
```

服务器 `status` 输出当前有效注册节点数、网络数、最大 TTL、运行时间、TLS/WSS 入口
连接数、`cluster-sync` 状态、集群对端数、同步成功/失败次数、导入/导出记录数，
以及跨服务器中继的转发、接收、交付、失败、ACK、重试与超时计数，并显示撤销是否启用、
当前撤销名单数和已接受状态代次。`revocations` 展示每个网络的名单顺序、签发时间与
撤销条目；`apply-revocation` 在读取、验签、持久化与运行时应用全部成功后应答。

## Windows 服务

安装、启动、停止、卸载和查询需要相应的 SCM（服务控制管理器）权限，通常要在管理员
终端运行。安装时会记录当前可执行文件的绝对路径和配置文件的绝对路径：

```powershell
bincore.exe service-install --config C:\BinCore\client.conf --name BinCore --start auto
bincore.exe service-start --name BinCore
bincore.exe service-status --name BinCore
bincore.exe service-stop --name BinCore
bincore.exe service-uninstall --name BinCore
```

安装或替换前会执行与 `bincore check` 同等的完整配置、密钥、撤销状态与代理角色预检；
预检失败不会触碰 SCM。已有服务使用新的可执行文件升级时加 `--replace`：

```powershell
bincore.exe service-install --replace --config C:\BinCore\client.conf --name BinCore
```

`--replace` 会保留服务账户、依赖、描述、启动模式与显示名称（仅显式传入 `--start`
或 `--display-name` 时覆盖）。原服务运行时先停止，更新可执行文件路径和参数后启动；
升级期间先暂停 SCM 自动故障重启，等待新进程稳定后再写入重启策略，避免坏版本被
自动重复拉起。新进程明确停止、在 3 秒稳定观察窗口内退出或启动失败时，会恢复旧
启动命令、旧故障动作与非崩溃失败标志，并尝试重启旧服务。原服务若本来就停止或
正在停止，替换后仍保持停止；正在运行、暂停或启动中的服务才会在替换后拉起。
未带 `--replace` 时，同名服务仍按原行为直接报错。替换不会复制或删除旧二进制，
运维方应保留上一版本以支持人工回滚。

服务器端内核使用相同命令：

```powershell
bincored.exe service-install --config C:\BinCore\bincored.conf --name BinCoreD --start auto
bincored.exe service-start --name BinCoreD
bincored.exe service-status --name BinCoreD
```

服务器同样支持 `service-install --replace`；预检还验证 TLS/WSS 证书、私钥及共享端口
配置。隔离验收机可用 `scripts/test-windows-service-upgrade.ps1 -Force` 验证成功替换
与失败回滚。完整的部署、备份、升级与回滚步骤见 `docs/deployment.md`。

默认服务账户是 `LocalSystem`。因此：

- Core 节点可作为系统服务创建 Wintun 并转发流量。
- 配置为 `mode = service` 的节点也可安装为系统服务，但此时并不是“低权限账户”；若
  要验证非特权角色，应在普通用户会话中运行 `bincore service --config ...`。

服务安装会配置失败重启策略（5 秒、15 秒、60 秒，24 小时重置计数）。正常收到 SCM
停止或系统关机控制时会取消数据面并报告 `Stopped`，不会被重启策略拉起。

## 公网链路实测

仓库包含默认忽略的公网集成测试。准备一台已运行的 `bincored` 后，在 Windows 本机执行：

```powershell
$env:BINCORE_TEST_RENDEZVOUS = "<server-ip>:51820"
$env:BINCORE_TEST_TLS_RELAY = "<server-ip>:8443"
$env:BINCORE_TEST_WSS_RELAY = "<server-ip>:8443"
$env:BINCORE_TEST_RELAY_CA = "C:\path\to\test-ca.pem"
cargo test --offline -p bincore-client --test public_rendezvous -- --ignored --nocapture
```

测试会在本机创建隔离的客户端内核，经公网协调服务器完成 STUN、注册、发现、中继
建链和路由同步，再分别验证逐跳加密、`overlay-e2e` 端到端加密数据，以及开启端到端
加密后的 ARQ、标准 KCP 与 QUIC TCP 代理双向传输；同时验证原始 TLS 与 WSS 中继的
CA 校验、Ed25519 挑战认证和端到端加密数据。七组测试默认全部忽略；UDP 测试要求
UDP 可达，TLS/WSS 测试不依赖 UDP，地址与 CA 路径只通过环境变量传入，不写入仓库。
需要单独运行时，在命令末尾追加对应测试名即可。

启用 HTTP/2、HTTP/3 与 polling 入口后，可在同一台公网服务器上继续验证受限网络中继：

```powershell
$env:BINCORE_TEST_H2_RELAY = "<server-ip>:8443"
$env:BINCORE_TEST_H3_RELAY = "<server-ip>:8444"
$env:BINCORE_TEST_POLL_RELAY = "<server-ip>:9443"
$env:BINCORE_TEST_RELAY_CA = "C:\path\to\test-ca.pem"
cargo test --offline -p bincore-client --test public_restricted_relays -- --ignored --nocapture
```

三组测试分别只使用对应中继、`p2p = false` 和端到端加密，验证发现握手与 overlay 数据
往返。默认路径依次为 `/bincore`、`/bincore` 与 `/bincore/poll`，需要时可通过
`BINCORE_TEST_H2_PATH`、`BINCORE_TEST_H3_PATH` 和 `BINCORE_TEST_POLL_PATH` 覆盖；证书
名称与连接地址不一致时可设置 `BINCORE_TEST_RELAY_SERVER_NAME`。H2 复用 TCP `8443`
的 TLS 监听并协商 ALPN `h2`，polling 需要 TCP `9443`，H3 需要 UDP `8444`。

## 本机 NAT 模拟

没有多台设备或独立公网 NAT 时，可在本机用确定性网络模拟覆盖打洞路径：

```powershell
cargo test --offline -p bincore-client --test nat_simulation -- --nocapture
```

模拟器在单进程内运行协调服务器、两个客户端以及各自独立的 NAT。它覆盖 Full Cone、
Restricted Cone、Port-Restricted Cone 和 Symmetric NAT，并验证：

- 锥形 NAT 通过同时打洞升级为直连，端到端加密数据经直连交付。
- 双方对称 NAT 打洞失败后自动回退公网盲中继，数据仍可正常交付。
- 准备阶段按固定间隔丢包时，STUN、信令、打洞与 Noise 握手可依靠重传完成收敛。
- `p2p = false` 下中继出/入站整形队列会平滑释放超额数据且保留全部包，P2P 直连流量
  不受误配置的限速影响。
- 开启 `multipath` 时同一会话可同时保留直连与中继路径，不同流按权重分散、同一流保持
  粘性；阻断中继并等待健康探测超时后流量自动切回直连，中继恢复后重新参与分担。

该测试不需要管理员权限、驱动或真实网络，已包含在默认工作区测试中。

## L2、发现与节点间 QUIC 回归

以下测试均使用内存后端和本机环回，不需要管理员权限或 TAP 驱动，并包含在默认
工作区测试中：

```powershell
cargo test --offline -p bincore-client --test l2_and_discovery -- --nocapture
cargo test --offline -p bincore-client --test peer_quic_runtime -- --nocapture
```

前者覆盖 ARP 广播、带 VLAN 的组播泛洪、MAC 学习后的单播回程、VLAN 隔离、网状去重、
会话超时移除后的 MAC 表清理与未知单播恢复泛洪，以及无 `peers`/协调服务器时的 LAN
信标引导和经已认证会话的 peer exchange。后者覆盖无需静态
QUIC 映射的端点发现、阻断主 UDP 数据帧后双向业务改走 QUIC，以及 QUIC 目标不可用
时的主 UDP 自动回退。真实
TAP-Windows6 设备仍需要单独在安装好驱动的 Windows 主机上验证。

仓库另提供默认 `ignored` 的双主机验收用例
`crates/bincore-client/tests/windows_tap_cross_host.rs`。两台 Windows 主机需预先
安装 TAP-Windows6、把各自 TAP 适配器配置在同一子网，并通过该适配器路由到对端
适配器地址；物理网卡需允许 BinCore 的 UDP 下联端口进入。两端各运行互补角色：

```powershell
$env:BINCORE_TAP_DEVICE = '\\.\Global\{GUID}.tap'
$env:BINCORE_TAP_UNDERLAY_LISTEN = '0.0.0.0:51991'
$env:BINCORE_TAP_PEER_UNDERLAY = '<对端物理网卡IP>:51991'
$env:BINCORE_TAP_TEST_PORT = '45678'
# 仅 master 需要：
$env:BINCORE_TAP_PEER_ADAPTER_IP = '192.0.2.2'
$env:BINCORE_TAP_DIRECTED_BROADCAST = '192.0.2.255'

cargo test --offline -p bincore-client --test windows_tap_cross_host `
  windows_tap_responder -- --ignored --exact --nocapture --test-threads=1
cargo test --offline -p bincore-client --test windows_tap_cross_host `
  windows_tap_master -- --ignored --exact --nocapture --test-threads=1
```

responder 与 master 分别运行在两端，master 必须看到经真实 TAP 和操作系统 ARP
产生的 UDP 单播应答，以及子网定向广播的应答。该用例验证真实驱动的读写、二层
广播域和路由往返，不代替多 VLAN 交换机的长期稳定性测试。当前开发机未安装
TAP-Windows6 设备，因此本次只编译了该验收用例，没有把未执行的驱动实网测试记为
通过；仓库内的自动化 L2 回归仍是内存后端结果。

## 弱网基准测试

`bincore-proxy` 测试模块内置确定性的 UDP 弱网损伤模拟器，可在单机环回上注入单程
延迟、抖动、确定性丢包、乱序与带宽限制，并对标准 KCP 与 QUIC 代理做完整载荷校验。
标准 KCP 还会按 ACK、丢包、SRTT 和 RTTVAR 自动在 low-latency、balanced、high-loss
与 long-fat 四组本地参数间切换；该调整不修改 KCP 线格式，单元测试覆盖参数切换结果。
两项基准默认 `ignored`，避免拖慢常规回归；显式串行运行：

```powershell
cargo test --offline -p bincore-proxy --lib weak_network -- --ignored --nocapture --test-threads=1
```

开发机多次参考运行中：标准 KCP 约 6.7–7.5 秒完成（转发 440–480 包、丢弃 48–52 包、
乱序 16–18 包），QUIC 约 4.2–5.6 秒完成（转发 253–288 包、丢弃 12–14 包、乱序
8–9 包），两者均通过完整载荷校验。该数值随机器和并发负载变化，仅用作可重复回归
基线，不代表真实公网 SLA。

## 延迟基准测试

`crates/bincore-client/tests/latency_benchmark.rs` 提供默认忽略的端到端往返延迟测试。
每次固定注入 28 字节 IPv4 请求（20 字节 IP 头 + 8 字节序号），对端经 `MemoryTun`
回显同序号响应；同一时刻只有一个在途请求，单次 2 秒未回包计为丢失，输出成功回包的
最小、平均、P50、P95、P99 和最大 RTT 以及丢包数。本机直连默认采样 1000 次，公网
强制中继默认采样 200 次：

```powershell
cargo test --offline -p bincore-client --test latency_benchmark latency_direct -- --ignored --nocapture --test-threads=1

$env:BINCORE_TEST_RENDEZVOUS = "<server-ip>:51820"
cargo test --offline -p bincore-client --test latency_benchmark latency_public_relay -- --ignored --nocapture --test-threads=1
```

本机直连用例使用环回 UDP 和 `MemoryTun`，衡量用户态内核、Noise 与可选端到端加密的
附加开销；公网中继用例设置 `p2p = false`，两个客户端均经真实公网 `bincored` 盲中继
转发。两者都不经过真实系统 TUN/Wintun 或 TCP 代理，且公网用例的两个客户端位于同一
Windows 主机，因此不能替代跨主机实测、弱网长期基线或公网 SLA。

## 受限网络与集群共识回归

以下测试默认包含在 Windows 工作区回归中，不需要真实公网；它们分别启动真实 TLS 或
QUIC 端点，以及独立 `bincored` 进程：

```powershell
cargo test --offline -p bincore-client --test poll_relay_runtime -- --test-threads=1
cargo test --offline -p bincore-client --test h2_relay_runtime -- --test-threads=1
cargo test --offline -p bincore-client --test h3_relay_runtime -- --test-threads=1
cargo test --offline -p bincore-client --test restricted_relay_revocation -- --test-threads=1
cargo test --offline -p bincore-server --test cluster_consensus_process -- --test-threads=1
```

轮询回归覆盖会话认证、同序号 `Send` 幂等、响应丢失后重连并重发同一请求，以及已认证
会话的热撤销；H2/H3 回归覆盖发现握手与 overlay 数据转发。进程级共识回归用可控 TCP
代理切断目标节点与其余节点的双向连接，验证多数派继续提交成员变更、隔离节点观察不到
该提交，并在恢复链路后追平日志；另一个用例终止 leader 进程、选出新 leader 并验证旧
进程以稳定节点 ID 重启恢复。真实 CDN/WAF、对称 NAT 与长期公网弱网仍须外部环境验收。

标准 WireGuard 协议与本机运行时回归：

```powershell
cargo test --offline -p bincore-wg -- --test-threads=1
cargo test --offline -p bincore-client --test wireguard_runtime -- --test-threads=1
cargo test --offline -p bincore-client --test cli_preflight -- --test-threads=1
```

这些测试覆盖官方 KDF 向量、IKpsk2 双向握手、错误 PSK、Cookie load 保护、重放与篡改、
响应丢失后的新握手轮换、IPv4 填充剥离、`/0` 与重叠名单拒绝、真实 UDP actor、TUN
往返、经网关 LSA 到第二台 BinCore 节点及回程，以及源地址防伪造。Linux 主机安装
`iproute2`、`iputils-ping`、`wireguard-tools`
并以 root 运行时，还可执行默认忽略的官方内核互操作验收：

```bash
cargo test --release -p bincore-client --test linux_wireguard_kernel -- \
  --ignored --nocapture --test-threads=1
```

该验收启动真实 BinCore `Node`、WireGuard UDP actor 和 MemoryTUN，用 Linux 6.8 内核
WireGuard 接口在配置标准预共享密钥的情况下完成 IKpsk2 握手、小包与 `-s 1200`
大包双向 ping，并检查 `wg show` 握手状态。

## 已知边界

- 已实现标准 RFC 6455 WSS over TLS 1.3 与可配置路径，也支持仅绑定回环/私网的
  明文 WebSocket 回源入口供可信反向代理终止 TLS。WSS TLS 端点还支持 ALPN `h2`
  的 HTTP/2 Extended CONNECT WebSocket；独立 `h3-listen` 提供 HTTP/3 Extended
  CONNECT WebSocket；`poll-listen` 提供经 TLS 1.3 的 HTTP/1.1 POST 轮询、连接复用、
  会话认证与未确认批次重传。这些入口均已通过本机真实 TLS/QUIC 回归，但尚未在真实
  CDN/WAF 产品上验证；未实现压缩扩展、HTTP/2/3 流量伪装或 HTTP/2 轮询。HTTP/3
  使用 UDP/QUIC，不能作为 UDP 被完全封锁时的回退。
- 多协调服务器已支持客户端按 RTT、健康和区域偏好调度，并可在配置的对等服务器间
  反熵复制注册表；v3 会话在注册表同步前交换签名撤销名单，v2 及以上会话可跨服务器
  转发盲中继信封并等待 ACK，v1 兼容会话只同步注册表。v4 在已认证集群会话上承载
  Raft 消息；配置 `consensus-state-file` 后会持久化稳定节点身份对应的任期、投票、
  日志和成员配置，执行真实选举，并通过已认证的 `MemberAnnounce` 自动发现成员。
  当前 Raft 共识覆盖 leader 与成员配置，注册表和撤销名单仍是反熵同步，不是强一致
  业务状态机。新成员仍需至少一个配置好的启动对端可达，每台服务器仍须独立配置
  集群密钥和管理员信任根。故障转移依赖备用服务器完成必要同步，客户端也不会自动
  重写 DNS、防火墙或负载均衡。
- Linux `bincored` 已提供 Unix domain socket 本机控制面，Windows 提供命名管道控制面；
  Unix socket 权限固定为 `0600`，跨用户查询需以服务账户或具备相应权限的管理员执行。
- 非 P2P 限速在未配置客户端速率时关闭；配置后客户端使用有界 FIFO 整形队列，服务端
  默认仍为丢弃式令牌桶，需显式 `relay-queue = true` 才启用按源节点轮转公平队列。
  服务端控制面可热更新三项速率和队列开关并查询逐节点/逐网络计数；逐节点与逐网络
  明细共享有界跟踪表。运行时策略默认只保存在内存；配置 `relay-policy-state-file`
  后会先原子保存并在重启后覆盖静态配置，损坏或越界状态会拒绝启动。该文件只用于
  单机策略一致性，不是跨服务器同步机制。
  客户端仅约束数据帧，服务端无法区分
  加密信封内的控制帧与数据帧，因此对全部中继字节生效。`p2p = false` 不能与没有可用
  中继服务器的纯静态 P2P 部署同时使用，配置加载时会直接拒绝。
- `multipath` 是流级分流而非逐包 striping：同一流绑定一条健康路径，不进行跨路径
  乱序重组，也不提供带宽叠加或按包冗余；默认关闭以保持与原单路径行为一致。
- 标准 QUIC 有两条独立用途：overlay 内 TCP 代理，以及可选的节点间直连数据面。后者
  只承载已建立 Noise 会话的 `DATA`、`E2E Data`、`FLOOD` 与 `ETH_FRAME`，不接管
  握手、PING/PONG、信令、LAN 信标、peer exchange、NAT 探测或中继，失败时回退主
  UDP。QUIC 对端地址可由静态映射或独立的 `0x35 PEER_QUIC_EXCHANGE` / `BCQX`
  扩展动态获得，普通 `0x34 PEER_EXCHANGE` 的候选编码保持不变；NAT 后的 QUIC
  端口仍需额外可达性条件，也没有用 QUIC 替代整个节点间主数据面。
- Ethernet L2/TAP 已实现完整 Ethernet II、ARP、广播/组播、最多两层 VLAN 和 MAC
  学习；Windows 使用需管理员预装的 TAP-Windows6，但仓库不安装驱动、不配置适配器
  IP 或 Windows 防火墙。默认自动化回归仍使用内存后端；跨主机真实 TAP 验收入口已
  落地但当前开发机无驱动，尚未执行或验证真实驱动实网。
  非 Windows 尚无真实 TAP 后端。L2 与 `overlay-e2e` 互斥，Service 节点不能挂载
  L2；非 IP EtherType 只按 ACL 默认 Allow/Deny 处理，不匹配具体协议规则。
- LAN 信标、peer exchange 与签名 QUIC 端点扩展已能无协调服务器引导同一广播域或
  已连通可达邻居间的直连，但没有选主、共识或强一致目录；跨 NAT 仍需要可达候选、
  静态引导或中继。LAN 信标
  的 keyed MAC 只防伪造与篡改，记录中的网络 ID、NodeId 和候选地址对同网段观察者
  仍可见。
- 标准 KCP 已有按会话的自适应参数调整，但弱网证据仍来自本机确定性损伤模拟器；
  真实高丢包、高抖动、低带宽公网环境下的长时间基准、默认参数与 FEC/pacing 调优仍待
  补充。
- 盲中继服务器只看到密文；默认逐跳模式仍允许多跳路径中的 Core 读取经过它的 L3
  明文。开启 `overlay-e2e` 后可消除该暴露，但要求路径中的转发节点都支持 `E2E`，
  并限制中间节点执行 L3 ACL。
- overlay 支持 IPv4 与可选 IPv6 虚拟地址、v4/v6 子网代理和 IPv6 ACL；IPv6 需要在
  配置中显式设置 `virtual-ipv6`，且端到端封装使用 v2 头。底层 UDP 地址也支持 IPv6。
- 服务器端 `bincored` 支持 Linux `systemd` 部署；客户端 TUN 与 Windows 服务管理
  目前仍仅支持 Windows，Linux/macOS 客户端 TUN 与对应服务化尚未实现。
- 标准 WireGuard 接入已通过官方 Linux 6.8 内核客户端与真实 `Node` + MemoryTUN 的
  UDP 互操作、双向 IPv4 ping 和 1280 字节 MTU 边界内大包测试。入口目前是 Core 上的
  静态 peer 配置，不是动态注册/使用者 ID 体系，也不支持 `/0` 全隧道；解析层接受
  IPv6 前缀，但本轮官方内核实网互操作只验证了 IPv4。Windows 官方 WireGuard 客户端
  与真实 Wintun 的双机验收仍待执行。
- Unix 会检查密钥文件的 POSIX 权限，密钥和运行时状态采用同步后原子替换；ACL、
  服务账户隔离与部署目录权限仍需按环境加固；配置、密钥、TLS/QUIC 材料和客户端
  撤销文件读取有明确上限，TLS/WSS 中继写入设有超时。Windows 的文件 ACL、Wintun
  DLL 与二进制部署权限仍需由部署系统限制，仓库中的服务安装器默认使用 `LocalSystem`。
- UDP 协调/注册信令与 STUN 默认不加密，签名只保证记录完整性与节点身份，不隐藏
  网络 ID、节点 ID、候选地址等元数据；LAN 信标同样只对记录增加 keyed MAC，不隐藏
  同网段内可见元数据。需要元数据保护时优先使用 TLS/WSS 入口。
  ACL 默认全部允许，`overlay-e2e` 默认关闭。链路与端到端会话默认每 900 秒由发起方
  重新握手并轮换密钥，可用 `rekey-interval-secs = 0` 关闭；核心配置与会话密钥缓冲区
  使用 `Zeroizing`，生成后的种子临时字节会主动清零，但没有内存锁定且不构成完整的
  进程内密钥防提取保证。已实现管理员签名、代次与序列防回退、运行时加载、可选单机
  原子持久化与已认证会话传播的节点身份撤销名单；撤销会拒绝新握手并清除既有会话、
  E2E、路由、QUIC 映射、L2 MAC 与整形队列。`bincored` 还可在注册、注册表恢复、
  集群导入以及 UDP/TLS/WSS/WS 中继路径执行同一份本地验签的撤销状态，v3 对等服务器
  会双向同步签名名单。它仍需要每个执行节点或服务器正确配置和分发信任根，不防共享
  `network_key` 失陷，不提供高可用撤销服务或离线节点自动补发。共享网络密钥支持
  一条主密钥加一条上一代密钥的滚动轮换，需保留稳定 `network-id` 并逐节点移除旧
  密钥；它不是热加载，也不支持同时保留三代密钥。当前尚未经过独立第三方密码学与
  渗透审计；缺失的审计结论不能由自测或撤销功能替代。
