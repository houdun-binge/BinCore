# BinCore 架构设计

BinCore 是自研的 P2P 优先加密组网内核：Windows 优先、Rust 实现，只有同种内核
（`family_id` 相同且版本可协商）的节点才能组网。协议、寻址、路由、NAT 穿透、
路径管理与代理逻辑全部自研，不基于 EasyTier。

## 约束与边界

- 目标规模：最初几个到几十台设备，纯 P2P 全互联可达每节点几十条会话。
- 平台：Windows 优先；L3 使用 Wintun，L2/TAP 当前使用预装 TAP-Windows6，并保留
  独立 `L2Interface` 抽象和内存后端。Linux/macOS 尚无真实 TAP 平台后端。
- 自研边界：协议帧、握手编排、会话/路径、路由、穿透、可靠 UDP、代理、ACL、服务节点
  与 Windows 服务宿主均由本仓库实现；通用基础库仅包括 `tokio`、`snow`、
  RustCrypto、`kcp`（标准 KCP 线格式）、`quinn`/`rustls`（标准 QUIC 与 TLS 1.3
  适配）、Wintun 绑定和 SCM API 绑定。
- 唯一内核：握手首包携带 `family_id`、版本区间与能力位图，协商结果与完整握手
  转录绑定进 Noise prologue 和密钥派生；不同 `family_id` 或版本区间无交集则拒绝。

## 节点角色

- `Core`：持有虚拟网卡（TUN），拥有虚拟 IP，参与路由与转发，可作为连接发起方。
- `Service`：普通用户运行，不创建 TUN、不注入系统路由、不能发起入网访问；只声明
  暴露的本机 TCP/UDP 服务，通过主动建立的出站通道被其他节点访问。

两种角色共享同一身份体系、版本协商与加密握手。

## 分层与 crate

| crate | 职责 |
| --- | --- |
| `bincore-proto` | `family_id`、版本区间、能力位图、Hello、协商、prologue、帧与 TLV 编解码 |
| `bincore-crypto` | 节点身份、Noise XX 握手、身份签名绑定、会话密钥派生、AEAD、防重放窗口、管理员签名撤销名单 |
| `bincore-transport` | UDP 会话建立（Hello 交换 + Noise + 确认）、会话封包/解包 |
| `bincore-punch` | 候选收集、STUN、UDP/TCP 同时打洞、UPnP IGD、NAT-PMP 与连通性检查 |
| `bincore-path` | 每对节点多路径管理、健康评分、滞回切换、热备 |
| `bincore-route` | 签名链路状态公告、Dijkstra、子网代理、链路代价选路 |
| `bincore-traffic` | 无阻塞令牌桶、kbps 换算与流量策略基础原语 |
| `bincore-relay` | 原始 TLS 1.3、WSS、HTTP/2 Extended CONNECT、HTTP/3 WebSocket 与 HTTP 轮询中继，含挑战认证、CA/pin 校验和轮询有界重传出站队列 |
| `bincore-consensus` | Raft 选举、日志复制与提交、联合成员变更、持久任期/投票/日志、原子文件存储和共识消息编解码 |
| `bincore-l2` | Ethernet II/VLAN 解析、VLAN 感知 MAC 学习表、老化、容量与移动保护 |
| `bincore-tun` | Wintun、TAP-Windows6、独立 L2 接口与内存 TUN/L2 后端 |
| `bincore-wg` | 标准 WireGuard v1 Noise IKpsk2、Cookie、transport 加密与多 peer 状态机 |
| `bincore-client` | 节点状态机、去中心化发现、多服务器调度、会话/转发、节点间 QUIC 与 TLS/WSS/H2/H3/轮询中继池 |
| `bincore-server` | STUN、信令注册、UDP 盲中继、TLS/WSS/H2/H3/轮询入口、服务器侧撤销执行、集群同步与 Raft 成员协调 |
| `bincore-config` | 密钥文件、节点/服务器文本配置与严格参数校验 |
| `bincore-arq` | 自研可靠 UDP 状态机（ARQ） |
| `bincore-quic` | 纯 Rust QUIC TLS 1.3 加密提供者、代理/节点间 ALPN、证书/pin 校验与 MTU/BBR 配置 |
| `bincore-proxy` | ARQ、标准 KCP 与 QUIC 承载的 TCP 入口/出口代理与目标白名单 |
| `bincore-acl` | 入站、出站与转发明文包的地址/协议/端口/邻居过滤 |
| `bincore-service` | Windows 服务生命周期、SCM 管理、失败重启与带回滚的原位替换 |
| `bincore-ipc` | 受 DACL 保护的 Windows 命名管道 / 权限 `0600` 的 Unix socket 管理传输 |

## 数据面

- L3 overlay：TUN 读出 IP 包 → 查路由表得到下一跳 peer → 选该 peer 的最优路径 →
  AEAD 封装 → UDP 发送。默认 Overlay MTU 1280。
- 可选 Ethernet L2 overlay：Core 从独立 `L2Interface` 读取完整 Ethernet II 帧，
  经 VLAN 感知 MAC 表定向或泛洪为 `0x13 ETH_FRAME`，远端写入其 TAP 接口；ARP 与
  其他非 IP EtherType 不经过 L3 路由表。启用 L2 时该节点不加载 Wintun。
- 会话与路径解耦：一个端到端会话只有一套密钥；底层路径（直连/多网卡/中继）可切换，
  不重新握手，已有连接不中断。数据报计数器全局递增，跨路径共用防重放窗口。
- 每个节点保持稳定的主 UDP 端口，按节点/会话解复用。`listen` 为未指定地址时，
  主 socket 与同端口另一地址族 socket 组成双栈对；`IPV6_V6ONLY` 避免重复绑定，
  发送按目标地址族选择 socket，接收循环同时驱动主辅 socket。显式单播监听只绑定
  指定地址族。服务端 `UdpSockets` 采用同样的同端口双栈分发，IPv4/IPv6 STUN、信令
  和中继均可落在同一逻辑监听端口。
- 可选节点间 QUIC 数据面使用独立 UDP endpoint，只接管已建立 Noise 会话的直连数据
  帧；原始 `BCDA` 密文包经 QUIC 单向流承载，控制面、打洞、信令和中继不改走 QUIC。
- 可选的端到端叠加加密会在相邻链路会话之上，再与目的节点建立独立 Noise XX 会话：
  `E2E` 封装按原 IP 目的地址和路由 origin 经多跳转发，TTL 在封装中递减，只有源端
  与目的端持有端到端密钥。中间节点仍能读取封装中的源/目的节点 ID 和目的 IP，但
  不能读取或修改 L3 载荷而不被发现。该模式默认关闭，启用时必须全路径 Core 支持，
  且失败时不会回退到逐跳明文载荷。

## P2P 优先与 NAT 穿透

- 路径优先级：局域网直连 > 公网打洞直连（IPv4/IPv6）> 中继。
- 候选收集：本机网卡地址、STUN 反射地址、IPv6 地址；通过协调节点或已连通的 P2P
  邻居交换签名候选列表，信令不承载业务数据。
- 双方同时向对方候选发包打洞并做连通性验证；成功后升级为直连路径。
- IPv6 本机候选通过 UDP 路由探测选择可路由源地址并过滤链路本地地址；IPv4 与 IPv6
  在同一主端口上的双栈 socket 可按候选地址族直接互通。公网 IPv6 可达性仍由主机
  防火墙、路由和可选 `advertised` 宣告共同决定。
- `upnp = true` 的后台任务在 P2P 模式下通过 SSDP 发现并解析 IGD 的 WAN 连接服务，
  查询外部 IPv4、申请映射、半租期续约并在退出时删除。启用 TCP 打洞时同一外部端口
  同时申请 UDP 与 TCP；单个协议失败保留另一协议映射并在 `UpnpSnapshot.udp_mapped`/
  `tcp_mapped` 中分别报告。IPv6 直连不依赖 UPnP。
- `tcp-punch = true` 时 Core 节点以主 UDP 端口号为本地固定 TCP 端口，对静态 peers、
  已发现候选和活动直连地址执行 TCP simultaneous open。双方固定端口同时
  `connect`，交叉 SYN 后 socket 直接进入已连接状态；成功后以 4 字节大端长度前缀
  传递原有 `BCHL`/`BCSH`/`BCDA` 帧。TCP 帧流只替换 UDP 数据报边界，不改变 Noise
  握手、身份签名、撤销、ACL、LSA 路由或会话密钥，路径类型仍为 Direct。`p2p = false`
  和 Service 角色不启动该任务；P2P 直连不受非 P2P 限速器约束。
- 打洞失败（典型是双方对称 NAT）自动回退 UDP 盲中继；客户端可同时配置多个
  `rendezvous`、`tls-relay` 与 `wss-relay` 候选，并根据测得的 RTT、健康状态和区域
  偏好选择当前服务器。
- 协调节点可退化甚至不部署（签名 LAN 信标、已认证 peer exchange 与静态配置兜底）。
  UDP、原始 TLS 与 WSS 中继只转发密文；TLS/WSS 入口只额外处理连接认证与盲中继信封。
- `p2p = false` 是硬约束而非偏好：节点不发布直连候选、不创建打洞任务，并拒绝直接
  链路握手和直连路径（含 TCP direct），只能使用已配置的 UDP/TLS/WSS 等中继；
  未配置任何中继服务器时配置校验直接失败。

## 去中心化发现

- P2P 模式下 `lan-discovery` 与 `peer-exchange` 默认开启；`p2p = false` 时不发送或
  接受这些发现消息。两者不需要协调服务器参与，但不提供选主、共识或强一致目录。
- LAN 发现加入 IPv4 组播组 `224.0.0.251`，周期向该组播地址与
  `255.255.255.255:<listen-port>` 发送 `BCDN` v1 信标。信标由 keyed BLAKE3 截断
  MAC 与 `SignedPeerRecord` 组成；收到后先验 MAC、Ed25519 签名、network ID、
  NodeId、TTL 与目录配额，再观察来源地址并尝试握手。该路径只适用于同一二层广播域。
- 已建立 Noise 会话且双方协商 `PEER_EXCHANGE` 后，可经当前路径发送
  `0x34 PEER_EXCHANGE`。每帧为计数加长度前缀的签名记录，最多 8 条，单条记录最多
  2048 字节；接收端按发送者至少间隔 2 秒处理一次，批量更新同一有界 peer 目录并对
  每条新节点记录至多 4 个候选发起连接。
- 目录默认上限 256 项，记录导入检查签名、network ID、TTL、序列号不回退与容量；
  协调服务器下发的签名记录也进入该目录。这样已连通邻居可作为跨网段引导，节点无需
  预配完整 `peers` 列表；跨 NAT 仍取决于候选是否可达，必要时需要静态引导或中继。

## 节点间 QUIC 数据面

- 节点间 QUIC 是可选增量通道，使用独立 UDP endpoint。监听端需提供 TLS 证书和私钥，
  出站端使用 CA 或证书 SHA-256 pin 校验对端；目标地址可来自静态
  `主 UDP 地址=QUIC 地址` 映射，也可来自下述签名端点扩展。ALPN 为
  `bincore-peer-quic/1`，主 UDP 端口与 QUIC 监听端口不得相同。无静态映射时，
  配置校验要求 P2P 模式同时具备 QUIC 监听与 `peer-exchange`/`lan-discovery`，
  避免配置一个永远不会被发现的出站 trust。
- 只有已建立会话、双方协商 `PEER_QUIC` 且路径为直连的数据帧才进入该通道，包括
  `DATA`、`E2E Data`、`FLOOD` 与 `ETH_FRAME`。帧先由原 Noise 会话加密封装为
  `BCDA` 完整密文包，再以 4 字节大端长度前缀写入 QUIC 单向流；两个方向各自使用
  单向流。QUIC 使用标准 v1、TLS 1.3、BBR 和 DMTU 发现。
- 入站 QUIC 包必须先按会话 ID 找回主 UDP 直连路径，再通过 Noise AEAD 和 Frame
  解码；只有认证成功后才把外层 QUIC 地址绑定到该会话，避免损坏包或明文会话 ID
  污染路径表。QUIC 建链失败、不可用或关闭时，数据帧自动回退主 UDP。
- QUIC 端点使用与普通 `SignedPeerRecord` 隔离的签名记录，包含 network ID、NodeId、
  Ed25519 公钥、独立序列号、TTL 与最多 16 个端点，签名域为
  `bincore-quic-endpoint-v1`。已建立会话且双方协商 `PEER_QUIC_EXCHANGE` 后经
  `0x35 PEER_QUIC_EXCHANGE` 交换，每批最多 8 条；同一 LAN 另发 keyed-MAC
  `BCQX` v1 信标。接收端验 MAC/签名、network ID、TTL 与序列号，最多保存 256 个
  peer 的端点目录；静态映射仍优先，动态地址仅在 TLS 校验后用于 QUIC 拨号。
- 普通候选 kind 与 `0x34 PEER_EXCHANGE`/`BCDN` 的签名记录格式保持不变，因此不支持
  新能力位的旧节点不会因未知候选 kind 丢弃普通 UDP 发现与注册。动态 QUIC 端点只
  在协商 `PEER_QUIC_EXCHANGE` 的新节点间交换，仍需满足 NAT 端口可达或已有端口映射。
- 握手、PING/PONG、路由、信令、LAN 信标、peer exchange、NAT 探测、中继和
  `p2p = false` 流量始终走原控制面或中继。QUIC 端点扩展不携带业务数据；TLS
  证书信任和 Noise NodeId 认证分别实施，未增加二者之间的额外显式密码学绑定。

## 非 P2P 中继流量统计与速率控制

- 默认 `p2p = true` 时直连流量不受任何速率限制；即使配置了
  `relay-tx-rate-kbps`/`relay-rx-rate-kbps`，客户端也会把有效限速归零。
- 仅在 `p2p = false` 且实际经中继传输时，客户端才对该数据帧执行限速与整形。出站与
  入站分别维护令牌桶和有界 FIFO 整形队列，按节点累计 direct/relay 包数与线上字节；
  只对 `DATA`、解密校验后确认为 `E2E Data`、`FLOOD` 与 `ETH_FRAME` 计费，控制与
  路由帧不占用配额。队列上限为 256 包 / 1 MiB、最长排队 2 秒，突发容量至少为
  `2 * mtu`；
  令牌不足时先入队，由定时器驱动平滑释放，入队满或过期时丢弃并统计
  `deferred`/`queued`/`expired`/`rate-limited` 计数。发送真正执行时才进行 AEAD `seal`。
- 服务端在共享的 `RelayTraffic` 中维护全局桶、按源 `NodeId` 的桶与按网络 ID 的桶，
  UDP、原始 TLS、WSS/回源 WS 全部走同一策略与计数。先检查三个桶再同时扣减，避免被
  另一桶拒绝时错误消耗令牌；单节点表与单网络表最多各跟踪 4096 项，空闲 120 秒以上
  可回收，突发容量至少覆盖一个 256 KiB TLS 中继帧。
- 服务端中继载荷对服务器是不透明的，因此服务端策略统计并限制全部中继字节（包含
  被封装的控制帧）。`relay-rate-limit-kbps`、`relay-rate-limit-per-node-kbps` 与
  `relay-rate-limit-per-network-kbps` 默认均为 0（关闭）。默认 `relay-queue = false`
  时超额直接丢弃；开启后进入 512 包 / 2 MiB / 最长 2 秒的有界公平队列，按源节点
  轮转、同源 FIFO，子任务在调度线程中执行真正的转发。客户端 `status`/`peers`/`traffic`
  与服务端 `ServerSnapshot` 暴露转发、deferred/queued/expired/rate-limited 计数与
  当前限速值。
- 服务端控制面可原子替换三项速率与队列开关。更新先完整校验范围，再在锁内同步重配
  全局及现有源/网络令牌桶；`TokenBucket::reconfigure` 保留已消耗额度并截断超出的
  容量，不会因提高上限免费补满突发。累计统计和已排队任务保留；关闭队列时会丢弃
  待发闭包并归入限流计数，避免旧任务继续占用内存或稍后意外发送。
- 可选的 `[server] relay-policy-state-file` 把控制面接受的策略保存为固定 65 字节
  快照：`BCRPLST1(8) | global(u64) | per_node(u64) | per_network(u64) | queue(1) |
  BLAKE3-256(32)`，多字节整数均为大端。启动时校验长度、校验和、魔数、队列标志与
  三项速率范围，存在有效快照时覆盖配置中的静态速率和队列设置。`set-relay-policy`
  先校验并原子保存快照，成功后才更新 `RelayTraffic`；写入失败直接返回控制端错误，
  在线策略、令牌桶和统计均不变。快照只保护单台服务器的本地重启一致性，不跨主机
  复制，也不替代配置文件。
- `RelayTrafficSnapshot` 同时携带逐源节点与逐网络计数。成功后由实际转发闭包按
  `source`、`network_id` 回填 forwarded；立即拒绝和队列过期归入 rate-limited，
  入队归入 deferred，过期另计 expired，队列长度和字节数读取当前队列状态。明细与
  令牌桶共用有界表（各 4096 项），容量压力下可能回收不活跃条目的累计明细。
  控制面 `traffic-nodes`、`traffic-networks` 只读渲染这些记录；运行时策略不重置
  统计且不改写主配置文件，配置状态文件时只更新独立策略快照。

## 协调调度与集群同步

- 客户端为每个 UDP/TLS/WSS 候选维护 RTT EWMA、连续失败次数和最近失败时间；UDP 使用
  STUN 往返时间，TLS/WSS 使用 TCP、TLS、升级与认证挑战的建连耗时。调度评分由这些
  健康指标与可选区域偏好组成，当前健康服务器需要超过 25ms 的优势才主动切换，主动
  切换冷却为 3 秒；当前服务器失败时直接选择评分最佳的备用。
- 区域标签来自 `rendezvous-regions`，`rendezvous-preferred-regions` 提供有序偏好。
  这是一个客户端侧选路机制，不把节点地理信息上传给服务器，也不进行服务器端全局调度。
- `bincored` 的 `[cluster]` 在配置的对等 TCP 地址之间周期执行双向反熵同步。双方先用
  共享 32 字节密钥、随机 nonce、时间戳和 BLAKE3 keyed MAC 完成相互认证，再以方向独立
  的 ChaCha20-Poly1305 密钥和递增计数器保护拉取/推送、v2 中继控制消息、v3 撤销
  消息及 v4 共识消息。记录使用稳定游标分页，导入时重新校验签名、序列号、配额与
  TTL，并保留原始 UDP 来源地址和 v2 及以上会话的所有者服务器 ID。
- 新服务端首包保留真实 37 字节 v1 挑战格式；新客户端按 v4、v3、v2、v1 从高到低探测，
  每次失败都重新建立 TCP 连接。v2 及以上复用 93 字节 Hello 和 53 字节响应的布局、
  密钥派生及帧 AAD 域，仅以协商版本区分消息集合。v1 会话只同步注册表；v2 及以上
  支持 `ForwardRelay` / `ForwardAck`：入口服务器把发往非本地所有者节点的盲中继信封
  交给集群中的下一跳或所有者，按 `relay-hop-limit` 递减 TTL，入口等待 ACK 并按有限
  次数重试，最终交付失败会回传失败 ACK 并计数。
- v3 会话在注册表拉取/推送前执行 `PullRevocations`、导入完整 `RevocationSnapshot`、
  `PushRevocations` 与 `RevocationAck`。每次最多交换 256 份签名名单、总计不超过
  2 MiB；接收方只使用自己配置的管理员公钥和代次重新验签，按 network ID 比较单调
  顺序，同级不同签名内容使同步失败。集群只传输已签名状态，不传输或放宽信任根，
  也不代替接收服务器检查文件持久化与运行时应用结果。降级到 v1/v2 时会继续同步
  注册表，但不会传输撤销名单。
- v4 在同一加密会话上增加 `Consensus` 与 `MemberAnnounce`。配置
  `consensus-state-file` 后，服务器从集群密钥与 `advertise` 稳定派生节点 ID，Raft
  的当前任期、投票、日志和成员配置通过 `bincore-consensus` 原子落盘；已认证对端
  公告只在该 ID 与地址重新派生结果一致时进入成员目录。当前 leader 负责副本复制和
  联合成员变更，投票与新增成员的提交都要求原配置和联合配置各自的多数派。共识当前
  驱动 leader 与成员集合，注册表跨机复制仍使用前述反熵同步，撤销仍由各服务器用
  本地信任根验证，二者不是 Raft 状态机的一部分。
- 可选的 `[server] state-file` 在服务端本地保存同一批签名记录、来源地址与绝对过期
  时间，格式为 `BCREGST1 + 记录数 + 记录 + BLAKE3(32)`。写入使用临时文件、`sync_all`
  与原子 rename，Unix 权限 `0600`；恢复和导入同样重新校验签名、序列号、配额与 TTL，
  运行中最多每秒刷盘一次，正常关闭执行最终保存。
- 集群复制用于提前把注册表复制到备用服务器，使备用节点已有可用于发现和入口中继的
  节点记录；v2 及以上跨服务器转发的是服务器仍无法解密的盲中继信封，不解密端到端
  业务载荷。Raft 只协调服务器成员与 leader，不代理客户端注册/信令请求，也不把
  服务端入口地址自动写入客户端或外部负载均衡。

## 智能路由与高可用

- 路由采用签名链路状态公告 + Dijkstra：公告带序列号防旧、带签名防伪造；节点数少，
  洪泛开销可忽略。新链路或重新握手建立后双方会同步当前 LSDB，避免新接入或重启节点
  只能看到邻居的 LSA；节点启动序列号取自 Unix epoch 微秒，运行期间单调递增，并在重新握手
  时替换旧链路密钥，使重启节点无需等待旧会话超时即可重新接回。
- 链路代价综合 RTT、EWMA 丢包、抖动、显式配置代价（如蜂窝设高代价）。
- 每个 peer 会话下并行维护多条路径（主直连、备用网卡直连、中继）；后台持续探测
  健康度，按分数切换并有滞回与冷却时间，目标故障切换在秒级以内。
- 可选 `multipath = true` 开启流级多路径分担：在每个 peer 最多
  `multipath-max-paths`（默认 4）条健康路径间，按流哈希与路径质量权重做加权
  rendezvous：普通 `DATA` 使用 IP 五元组，`overlay-e2e` 使用源/目的节点与目的 IP。
  同一流在路径健康期间保持粘性，不同流自然分散；某条路径失效后，原本选择它的流
  自动重选到其余健康路径；控制帧始终使用当前最佳路径。该实现不是逐包 striping，
  不做跨路径乱序重组，默认关闭以保持单路径行为。

## L3 广播/组播与 Ethernet L2 桥接

- `[interface] broadcast = true` / `multicast = true` 开启可选洪泛代理，默认关闭。
  识别 IPv4 受限广播 `255.255.255.255`、按 `netmask` 计算的子网定向广播、IPv4 组播
  与 IPv6 组播。这是 L3 IP 包代理；完整二层广播域改由独立 L2 模式提供。
- 原节点将 IP 包封装为 `0x12 FLOOD` 帧，携带 `origin`（16 字节 `NodeId`）、8 字节
  随机 `message_id`、TTL（`flood-ttl`，默认 8，范围 1..=16）与原始 IP 包。收到帧后
  按 `(origin, message_id)` 去重（30 秒窗口、最多 4096 项），TTL 递减后仅向除来源
  与 origin 之外的邻居转发。
- ACL 在发起出站、入站交付与转发前执行；Core 节点把合法帧交付 TUN，Service 节点
  不交付本地 TUN 但可作为中间节点转发。关闭 `broadcast`/`multicast` 的节点不发起、
  不接收交付也不转发对应帧。洪泛依赖逐跳链路加密，因此与 `overlay-e2e` 互斥。
- Core 节点可用 `l2-bridge = true` 与 `tap-device` 切换至完整 Ethernet II 桥接。
  Windows 后端直接读写预装 TAP-Windows6 设备；本仓库不含驱动安装、适配器 IP 或
  防火墙配置。Service 节点不能挂载 L2，L2 与 `overlay-e2e` 也互斥。
- `bincore-l2` 解析不带 FCS 的 Ethernet II 帧及最多两层 802.1Q/802.1ad VLAN，
  按 VLAN 与源 MAC 学习节点归属。已知单播定向转发，广播、组播和未知单播封装为
  `0x13 ETH_FRAME` 泛洪；其 26 字节头沿用 `FLOOD` 的 `origin`、`message_id` 与
  TTL 语义，并以 30 秒窗口、最多 8192 项去重。MAC 表有 4096 项容量、300 秒老化与
  移动保护；TTL、帧长度和未知来源均受限。移除链路会话时同步删除该节点的全部
  VLAN/MAC 表项，使断链期间未知单播恢复泛洪，并在重新握手与学习后恢复定向转发。
- IPv4/IPv6 Ethernet payload 复用 L3 ACL；ARP 等非 IPv4/IPv6 EtherType 不匹配具体
  协议规则，只在默认策略为 Allow 时放行，默认 Deny 时全部丢弃。Core 才把合法 L2
  帧交付本地 TAP；Service 不参与 L2 数据面。

## 标准 WireGuard 边缘接入

- `bincore-wg` 在仓库内实现标准 WireGuard v1 线协议，不调用 `wireguard-go`。握手为
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`，使用 WireGuard v1 identifier、BLAKE2s
  HMAC/KDF1-3、TAI64N 单调时间戳、`mac1----`/`cookie--` 密钥派生、MAC1/MAC2、公开
  负载下由 Cookie Reply（XChaCha20-Poly1305）驱动的重试，以及可选 PSK。transport 使用
  type 4、小端 64 位计数器、`0^4 || counter` nonce、ChaCha20-Poly1305、2048 位重放
  窗口、16 字节倍数零填充和空 keepalive。每 5 秒的重试生成新的临时密钥与 initiation，
  总握手截止时间为 90 秒；响应通过 AEAD 认证后才移除 pending 状态。
- 只有 Core 节点能创建独立 UDP WireGuard actor；它不与 BinCore 主 UDP socket 或
  peer-QUIC 端口复用。peer 由静态公钥、`allowed-ips`、可选 PSK、可选 endpoint 与
  keepalive 配置。WireGuard 是 L3 边缘入口，不获得 BinCore 原生节点身份，也不绕过
  “原生节点必须使用兼容 BinCore 内核”的约束；Service 模式在配置和运行时均拒绝启用。
- 解密 transport 后，按 IPv4 `total length` 或 IPv6 `payload length` 剥离标准填充并
  验证 IP 包格式。源地址必须属于该 peer 的 `allowed-ips`，包长不得超过网关 MTU，
  随后经过与原生包相同方向的 ACL。目的为网关本地地址时交付 TUN（overlay 虚拟 UDP
  端口除外）；目的属于另一名 WireGuard peer 时直接跨该网关边界转发；其他目的进入
  现有 LSDB 路由并经加密 BinCore 会话发出，同时遵循多路径、非 P2P 治理和可选的
  `overlay-e2e` 端到端封装；跨 peer 或跨节点转发会像原生路由一样递减 TTL。回程中，
  TUN 出站和 overlay 入站在普通路由之前先识别本机 WireGuard peer。
- 网关把每个 WireGuard peer 的全部 `allowed-ips` 加入自己的本地 LSA，不新增 BinCore
  协议消息。其他 BinCore 节点只看到“经该网关可达的前缀”，将目标流量路由到网关，
  由网关完成 WireGuard 加密；因此运行中的 WireGuard 边缘主机可与其他 BinCore 节点、
  子网代理和 Service 节点按现有路由互通。原生 BinCore 节点无需理解 WireGuard 协议。
- `allowed-ips` 禁止 `/0`，peer 间及同一 peer 内不得重叠，也不能覆盖本地虚拟地址、
  `subnet-proxy` 或 `subnet-proxy-v6`；这使边缘接入保持分裂路由语义，避免一个对等端
  发布默认路由形成黑洞或劫持全部网关流量。配置是静态的，修改 peer/公钥需要重启节点，
  当前没有在线注册、使用者 ID 绑定或自动密钥分发接口。
- 标准 WireGuard 接口的 MTU 由客户端本地配置，网关无法在协议中通告；客户端应设置
  `MTU <= 网关 mtu`，文档示例为 1280。网关会丢弃大于自身 MTU 的已解密 IP 包。
  WireGuard actor 每 peer 在握手期间最多缓存 64 包 / 128 KiB；无论网关主动拨号还是
  peer 主动接入，认证完成及 session 安装后都自动释放队列，并每 120 秒主动重键。
  状态面单独输出 established、握手尝试/失败、收发包数和字节数。

## 传输代理与弱网优化

- 默认仍走普通 L3 隧道；仅对被规则命中或链路质量差的 TCP 流启用代理。代理流量被
  封装为虚拟 UDP/IP 包，复用现有加密 overlay 会话、路由和路径切换，不额外开放
  系统 UDP 端口。
- 入口节点在本地监听 TCP，把字节流转为选定协议的可靠数据流，经虚拟 UDP 端口送到
  出口节点；出口节点只能拨号 `exit-allow` 中精确列出的目标并回传数据，支持半关闭。
- 同一套入口/出口框架支持三种协议：
  - `arq`（默认）：自研可靠 UDP 状态机，支持滑动窗口、SACK、快速重传、RTO 与半关闭。
  - `kcp`：标准 KCP 24 字节小端头部与 `kcp` crate 流模式线格式互通，其上叠加自适应
    拥塞控制、pacing、可选 XOR FEC 与 PMTU 探测。每个会话每 200ms 根据 ACK、丢包、
    SRTT 与 RTTVAR 在 low-latency、balanced、high-loss、long-fat 四组参数间切换，
    调整 nodelay interval、fast resend、收发窗口与最大重传次数，不改变标准 KCP
    线格式。
  - `quic`：标准 QUIC v1（`quinn` + 纯 Rust TLS 1.3 加密提供者，ALPN
    `bincore-quic-proxy/1`），每条本地 TCP 会话对应一条双向流，共享单一 endpoint 与
    连接；启用 BBR、流控与 DPLPMTUD，支持 CA 证书链或服务器证书 SHA-256 pin 校验。
- 非 overlay 直连测试可绑定普通 UDP socket；生产 overlay 模式通过可插拔
  `AsyncUdpSocket` 适配器把 QUIC 数据报桥接到 `NodeState` 的虚拟 UDP 端口。
  QUIC 经 overlay 传输要求 overlay MTU 至少 1228 字节（默认 1280 满足）。
- 当 UDP 被完全封禁时，节点可使用 TLS 1.3 over TCP/443 中继：客户端先完成 TLS 与
  挑战认证，再把加密信令/中继信封经 TCP 流发送；支持 CA 校验或证书 pin。
- 客户端也可使用标准 RFC 6455 WSS over TLS 1.3：HTTP/1.1 Upgrade 完成后，每条
  Binary 消息承载一个现有中继帧，支持 Ping/Pong/Close 与分片重组。原始 TLS 与 WSS
  可使用独立监听入口，也可在证书和私钥相同时复用同一 TCP 端口并按客户端 ALPN
  分流；所有入口共享服务器中继状态。ALPN 分别为 `bincore-relay/1` 和
  `http/1.1`，WSS 路径可配置且默认 `/bincore`。
- 可选 `ws-listen` 提供明文 RFC 6455 回源入口，仅允许绑定回环或私网地址，供可信
  TLS 终止反向代理把解密后的 WebSocket 流量转发到服务器。客户端仍使用标准 WSS，
  回源层执行相同的 HTTP Upgrade、Ed25519 挑战认证与中继状态管理。

## 非特权 Service 节点

- 不加载驱动、不要管理员权限；配置暴露经白名单约束的服务。
- 主动向协调节点/可达的 Core 节点注册并建立出站反向通道；其他节点访问虚拟服务地址时，
  由入口节点把请求经网格转发到该 Service 节点，再由它拨号本地服务。
- Service 节点不提供路由、子网代理、出站访问能力。

## 验证方式

- 内存状态机测试覆盖多跳路由、ACL、端到端加密、重启恢复与同时建链。
- `l2_and_discovery` 覆盖 Ethernet II/VLAN、ARP 广播、带 VLAN 的组播泛洪、学习后
  的单播回程、VLAN 隔离、网状去重、会话超时移除后的 MAC 表清理与未知单播恢复泛洪，
  以及无 `peers`/协调服务器的 LAN 信标引导和经已认证会话的 peer exchange。当前
  自动化测试使用内存 L2 后端。
- `cli_preflight` 通过实际客户端/服务器二进制验证版本与帮助入口、配置/密钥/状态文件
  预检，以及 Windows `service-install --replace` 在 SCM 变更前拒绝损坏配置。
- `bincore-wg` 单元测试覆盖官方 KDF 向量、IKpsk2 双向握手、错误 PSK、Cookie Reply
  重试、重放/篡改、响应认证失败不移除 pending、丢响应后的新握手轮换、零填充剥离和
  `allowed-ips` 校验；`wireguard_runtime` 用真实 UDP socket 与 MemoryTUN 验证标准
  协议客户端到 `Node` 及返回路径的双向 IP 包、网关 LSA 到第二台原生 BinCore 节点
  的 overlay 路由与回程，并检查伪造源地址不交付。
- `linux_wireguard_kernel` 默认忽略，在 root Linux 主机上用官方内核 WireGuard 接口
  与真实 `Node` + WireGuard UDP actor + MemoryTun 互通，覆盖标准 PSK 的 IKpsk2
  握手、小包及 `-s 1200` 大包双向 ping；本轮在 Linux 6.8 验收通过，IPv4 与 IPv6
  前缀解析均有单元/状态机覆盖，官方内核实测范围仍见已知边界。
- `peer_quic_runtime` 验证无静态映射时通过已认证会话获得签名 QUIC 端点、阻断主 UDP
  中的 `BCDA` 数据帧后双向业务仍经 QUIC 交付，并验证 QUIC 目标不可用时自动回退
  主 UDP；`mesh_state` 另验证入站 QUIC 只有在 Noise AEAD 与 Frame 认证通过后才绑定
  会话，篡改包不会污染外层映射。
- `nat_simulation` 本机测试用虚拟公网地址和独立 NAT 状态模拟 Full Cone、
  Restricted Cone、Port-Restricted Cone、Symmetric NAT 与确定性丢包。
- `nat_simulation` 同时覆盖 `p2p = false` 下客户端中继出/入站有界 FIFO 整形队列的
  平滑释放、无丢包与字节统计、P2P 直连忽略误配置限速，以及 `multipath` 下直连/中继
  双路径按流分担、同流粘性、中继阻断自动迁移与恢复；`mesh_state` 覆盖三节点洪泛
  去重、TTL 边界、中间节点关闭代理不转发与 ACL；服务端测试覆盖三入口共享策略的
  计数、超限丢包、队列公平释放与单节点表容量上限，持久化测试覆盖重启恢复、篡改与截断拒绝。
- 真实 UDP 运行时测试覆盖内嵌 `bincored`、发现、打洞、中继回退、Wintun 封装边界
  （内存 TUN）和非特权 Service 的 ARQ / 标准 KCP / QUIC TCP 代理。
- `dual_stack_runtime` 用 `[::]:PORT` 与 `0.0.0.0:PORT` 两种未指定监听验证同端口
  自动双栈，并分别经共享 IPv4/IPv6 完成真实握手和加密载荷交付；服务端
  `dual_stack_tests` 校验 `UdpSockets` 主辅 socket 同端口及双族 STUN 回包。
  `tcp_punch_runtime` 在 Windows 本机用两个真实 socket 完成 simultaneous open，
  并通过控制面确认 TCP 直连路径加入已有加密会话；`bincore-punch` 同时覆盖固定端口
  TCP 同时打开与 UPnP IGD 的 UDP/TCP SOAP 映射往返。
- 代理单元测试覆盖标准 KCP 双向线格式互通、QUIC 纯 Rust TLS 1.3 握手与证书 pin
  拒绝、overlay 承载的大流双向传输、多流并发复用、目标白名单拒绝，以及 KCP
  自适应参数对低延迟、高丢包和长 RTT 的切换。
- `bincore-proxy` 默认忽略的弱网基准通过内建 UDP 损伤模拟器（单程延迟、抖动、
  确定性丢包、乱序、带宽限制）分别验证标准 KCP 与 QUIC 完整载荷；串行运行命令为
  `cargo test --offline -p bincore-proxy --lib weak_network -- --ignored --nocapture --test-threads=1`。
- `wss_relay_runtime` 覆盖仅 WSS 入口下的发现、握手与端到端加密数据，`cluster_sync`
  覆盖双向反熵同步、原始来源地址保留、错误密钥拒绝、跨服务器多跳中继与 ACK、所有者
  路径切换；`cluster_relay_runtime` 覆盖入口服务器仅开放 TLS 或 WSS、节点所有者位于
  另一台 UDP 服务器时的双向中继交付。集群单元测试还覆盖原始 v1 字节流互操作、v3
  失败后依次重新连接探测 v2 与 v1，以及 v3 撤销消息的线格式。
- `crates/bincore-server/tests/revocation.rs` 覆盖服务器对 UDP 注册、查询、列表和
  双向中继的拒绝，控制面热加载后清理记录并阻止重注册，以及两台 v3 服务器同步签名
  名单后在备用服务器继续清理和拒绝被撤销节点。
- `crates/bincore-server/tests/relay_policy_state.rs` 覆盖热更新落盘、重启后覆盖
  静态默认值，以及状态文件写入失败时保留在线策略、累计修订号和原令牌状态。
- 状态机与运行时测试覆盖 IPv4/IPv6 虚拟地址、v4/v6 子网代理、IPv6 ACL、v2 `E2E`
  封装与周期 rekey；NAT 诊断测试覆盖后台网关发现结果的轮询和映射续约/清理。
- 可选公网测试通过 `BINCORE_TEST_RENDEZVOUS` 指向真实部署的 `bincored`，但不把
  测试服务器地址写入仓库；覆盖逐跳/端到端加密以及 ARQ、标准 KCP、QUIC 三种 TCP
  代理。
## 安全模型

- 长期身份：Ed25519 签名密钥 + 独立 X25519 静态 DH 密钥，节点 ID 取 Ed25519 公钥的
  BLAKE3 截断值；握手时用签名把 DH 静态键绑定到节点身份。
- 握手：Noise XX（X25519 + ChaCha20-Poly1305 + BLAKE2s），绑定 `family_id`、
  双方 Hello、协商版本与能力集。
- 会话数据：BLAKE3 从握手哈希派生方向独立密钥，ChaCha20-Poly1305，显式 64 位计数器，
  2048 位滑动防重放窗口（先认证后更新窗口）。
- 中继不可解密；组网内 ACL 在解密后、交付或转发前执行，支持默认拒绝、规则顺序、
  邻居节点身份、IPv4/IPv6 前缀、协议和目的端口匹配。
- 协调服务器校验节点记录签名，并以全局 `max-records` 与单来源 IP
  `max-records-per-ip` 双重配额限制注册表占用；已有节点刷新不受配额阻断。相同序列号
  的签名记录只能在相同来源 IP 上刷新端口与 TTL，来源 IP 变化必须由节点以更高序列号
  重新签名，避免截获公开记录后从其他 IP 重放并劫持其注册来源地址。
- LAN 信标必须通过 `network_key` 的 keyed BLAKE3 截断 MAC 和记录自身的 Ed25519
  签名验证；记录还须匹配 network ID、NodeId、非零 TTL，并受目录容量限制。
  peer exchange 只在已认证 Noise 会话且双方协商 `PEER_EXCHANGE` 后处理，每发送者
  至少间隔 2 秒，每帧最多 8 条记录且逐条重新验签，序列号不得回退。该认证不隐藏
  同网段观察者可见的网络/节点/候选元数据。
- QUIC 端点记录使用独立签名域并逐条验证 NodeId、Ed25519 公钥、network ID、TTL 与
  独立序列号；`0x35` 交换额外要求 `PEER_QUIC_EXCHANGE` 交集和每发送者 2 秒限频，
  `BCQX` 信标先验证 network key 的 keyed MAC，再验证记录签名。两类目录均有界，
  旧 `0x34` 记录不包含这些端点，避免混用签名域或触发旧解码器错误。
- 身份与组网密钥文件以独占方式随机生成，Unix 上权限固定为 `0600`；文件不内嵌口令
  加密。生成结果先 `sync_all`，Unix 再同步父目录；写入或同步失败会删除未完成文件，
  避免遗留半文件阻止重试。配置、密钥、TLS/QUIC 材料和客户端撤销文件均有读取大小
  上限，避免损坏或超大本地文件造成无界内存占用。生产部署仍需依赖目录 ACL、服务
  账户与磁盘加密保护。
- 共享组网密钥支持“新主密钥 + 一条旧兼容密钥”的逐节点滚动轮换。Noise 握手完成后，
  双方由同一握手哈希分别为两代候选派生会话，并通过加密 PING/PONG 认证确认共同
  持有的一代；未命中的候选不进入会话。滚动期间用显式 `network-id` 固定注册、
  发现、TLS/WSS 认证、LAN 信标记录与撤销名单使用的命名空间，LAN 信标按两代密钥
  分别发送和验证。配置加载强制旧密钥与主密钥不同，且最多保留两代；移除旧密钥后
  仍需保留显式 `network-id`。这是配置重载后的滚动迁移，不是在线热加载；旧密钥尚未
  从所有节点移除时，取得它的攻击者仍可按该代密钥接入。
- 节点身份撤销由独立 Ed25519 管理员钥匙签发完整名单；节点固定管理员公钥及密钥代次
  并在启动和运行时验签，同时核对 network ID、非零的 `(authority_epoch, sequence)`
  单调顺序和规范排序的 NodeId 集合。格式 v2 显式携带代次，已签发的 v1 名单兼容读取
  并等价于代次 1。节点固定最多 8 把互不重复代次的公钥，因此可先叠加新信任根再停用
  旧钥匙，旧代次钥匙不能覆盖已经接受的更高代次名单。
  已认证会话以 `0x36` 传播完整名单，验签并接受更高顺序后立即清除目标节点的链路
  和 E2E 会话、待完成握手、QUIC 映射、LSDB/派生路由、L2 FDB、去重状态与中继
  整形任务；以后认证通过的重新握手也会被拒绝。配置管理员公钥后，协商缺少
  `REVOCATION` 能力 bit12 的对端不能建链。可选 `revocation-state-file` 将启动选择
  与运行中接受的名单经临时文件 `sync_all` 后原子替换持久化，启动时合并配置文件和
  持久文件并拒绝同级同内容冲突；它保护单机重启不回退，不在多主机间复制。共享
  `network_key` 泄漏、尚未轮换的管理员私钥失陷和节点被完全接管后的终端伪造不在
  该机制的防护边界内。
- 服务器通过 `[server] revocation-authority` 固定自己的信任根，并可用
  `revocation-file` 与 `revocation-state-file` 装载按 network ID 隔离的完整名单。
  服务器在 UDP 注册、注册表持久化恢复和集群副本导入时拒绝被撤销节点，查询、列表、
  导出均过滤该节点，UDP/TLS/WSS/WS/HTTP/2/HTTP/3/轮询中继在认证及转发阶段检查源与
  目标。名单接受后删除注册记录并断开活动连接，轮询会话之后的 `Send`/`Poll` 也返回
  未授权；持久化失败时不发布新内存状态。v3 及以上集群同步携带签名快照，每台服务器
  仍以本机信任根独立验证，v1/v2 降级不提供这一同步。服务器撤销是资源准入与中继
  拒绝机制，不替代客户端仍须配置的撤销执行，也不提供共享网络密钥泄漏后的隔离。
- 默认（逐跳）模式下，盲中继服务器不能解密，但多跳路径中的 Core 转发节点能解密后
  再转发。启用 `overlay-e2e = true` 后，端到端 Noise XX 会话与新鲜临时密钥使中间
  Core 只能看到密文和路由元数据；代价是中间节点无法执行 L3 ACL，策略必须在通信
  两端实施，而且路径中每个转发节点都必须支持 `E2E` 消息。
- 控制面只使用本机端点：Windows 命名管道名称限定在 `bincore-` 命名空间，DACL 仅授予
  创建者当前用户、`SYSTEM` 与内置管理员组；Unix socket 必须是绝对路径、`bincore-`
  文件名、绑定后权限固定为 `0600` 并校验属主，只允许同一有效用户访问。
- 代理出口强制使用精确目标白名单；Service 节点不能创建出站代理或子网路由。
- QUIC 代理使用标准 TLS 1.3 证书校验或 SHA-256 证书 pin；TLS/443 中继使用
  `bincore-relay/1` ALPN、挑战签名认证与 CA/pin 校验，不信任未经校验的证书。
- 节点间 QUIC 同样强制 TLS 1.3 CA 或证书 pin 校验，但其只承载二次封装后的
  Noise 密文。节点身份与业务 AEAD 仍由 Noise 会话负责，入站 QUIC 只有在 Noise
  AEAD 和 Frame 解码通过后才绑定会话地址；当前没有 TLS 证书与 Noise NodeId 的
  额外显式绑定。
- WSS 使用 TLS 1.3 与标准 `wss://` HTTP/1.1 Upgrade，限制请求路径、头字段、帧长度、
  mask 与消息分片，中继层仍执行同一 Ed25519 挑战认证。集群端口使用独立共享密钥
  握手和 AEAD 帧保护，不接受客户端节点身份；集群密钥需要单独分发与轮换，并应通过
  防火墙限制为可信服务器之间可达。服务端与客户端 TLS/WSS 中继写操作均有 8 秒超时，
  对端停止读取时会断开并释放连接，不会永久占住中继任务。
- HTTP/2 Extended CONNECT 与 HTTP/3 WebSocket 复用 `wss-path`/`h3-path` 校验、
  `:protocol websocket`、版本 13、CA/pin 校验、挑战认证和撤销检查；HTTP/2 连接限制
  并发 stream、header 与 frame 大小，HTTP/3 另有独立 QUIC endpoint、有界桥接缓冲与
  admission。轮询使用独立会话 ID、一次性随机挑战和同一 Ed25519 认证，HTTP 头与正文
  均有上限，未确认发送批次保留在 2 MiB 出站队列中；同序号重传由服务端幂等确认。
- WireGuard 边缘对每个 peer 使用独立 X25519/ChaCha20-Poly1305 会话，可选 32 字节
  PSK 进入 IKpsk2；Cookie 只有在握手速率超过负载阈值时才要求有效 MAC2，Cookie Reply
  绑定最后一个 MAC1。TAI64N 时间戳拒绝回退/重复，响应中不匹配的索引或 AEAD 不改变
  pending 状态，重复 transport counter 在认证后被重放窗口拒绝。解密后强制校验该
  peer 的源地址前缀、长度和 ACL，并剥离协议填充后才交给 TUN/路由。WireGuard 私钥和
  PSK 文件使用独立读取路径、大小上限、Unix 权限检查与 `Zeroizing`，普通 BinCore
  十六进制密钥格式不变。该入口没有接入 BinCore Ed25519 节点撤销名单或使用者 ID
  数据库；撤销一个 WireGuard peer 需从静态配置删除并重启，随后轮换其密钥。

## 已知边界

- 已实现 L3 广播/组播洪泛与原生 Ethernet L2/TAP 桥接。Windows L2 后端直接使用
  预装 TAP-Windows6 设备；仓库不含驱动安装器，也不修改适配器 IP 或 Windows
  防火墙，默认自动化回归仅覆盖内存 L2 后端。双 Windows 主机的真实 TAP 验收入口
  已编译，但当前开发机未安装驱动，真实驱动实网仍待执行验证。非 Windows 没有
  真实 TAP 后端。L2 与 `overlay-e2e` 互斥，Service 节点不能挂载 L2；ARP 等
  非 IP EtherType 只按 ACL 默认 Allow/Deny 处理。
- WSS、HTTP/2 Extended CONNECT、HTTP/3 WebSocket 与轮询均已有本机真实 TLS/QUIC
  端到端回归和热撤销测试，但尚未在真实 CDN/WAF 上验证。仍不支持压缩扩展、HTTP/2/3
  流量伪装或 HTTP/2 轮询；已有仅限回环/私网的明文 WebSocket 反向代理回源入口。
  HTTP/3 使用 UDP/QUIC，不能替代 UDP 完全不可达时的 TCP 回退。
- 多服务器调度是客户端基于 RTT、健康和区域偏好的决策；集群同步是配置对等节点间的
  共享密钥周期反熵复制；v3 在前述流程前交换签名撤销名单，v2 及以上可转发已注册节点
  的盲中继信封并确认交付，v1 兼容会话只同步注册表；v4 承载 Raft 选举与成员发现。
  配置 `consensus-state-file` 后，leader 与成员集合由 Raft 协调，自动发现成员需要
  至少一个配置好的启动对端可达。注册表和撤销名单不由 Raft 状态机复制；每台服务器
  仍须独立配置集群密钥和管理员信任根。`state-file`、`revocation-state-file` 与
  `consensus-state-file` 都只提供单机本地持久化；备用服务器必须先同步并独立运行
  入口，故障转移不会自动更新 DNS 或外部负载均衡。v1/v2 降级不会传输撤销名单，
  v4 以下的节点也无法参加 Raft。
- 非 P2P 客户端在配置限速后使用有界 FIFO 整形队列，服务端默认仍为丢弃式令牌桶，需
  显式 `relay-queue = true` 启用按源公平队列；队列有容量与 2 秒时限，超出即丢弃。Linux
  `bincored` 可通过权限 `0600` 的 Unix domain socket 查询实时状态，Windows 使用
  命名管道控制面；服务端支持热更新速率和队列开关以及逐节点/逐网络计数，但运行时
  变更默认只在内存有效。配置 `relay-policy-state-file` 后会先原子保存再应用，重启
  恢复最后接受的策略；损坏或越界状态会拒绝启动。该快照仍只用于单机，不保证
  多服务器一致，也不跨服务器复制。
- `multipath` 仅做流级按流粘性分流，不做逐包 striping、跨路径乱序重组或带宽叠加；
  默认关闭。标准 KCP 已有会话内自适应参数调整，但弱网证据仍来自本机确定性损伤
  模拟，真实高丢包/高抖动/低带宽公网长期基线与参数调优仍待补充。
- 标准 QUIC 既用于 overlay 内 TCP 代理，也提供可选的节点间直连数据面。后者只
  接管已认证直连会话的数据帧，不替代主 UDP 握手、PING/PONG、信令、peer
  exchange、NAT 探测或中继，失败时回退主 UDP。QUIC 地址可由静态映射或独立的
  `0x35 PEER_QUIC_EXCHANGE` / `BCQX` 扩展获得，普通候选记录保持兼容；NAT 后的
  QUIC 监听端口仍需额外可达条件，不能保证自动穿透。
- 标准 WireGuard 接入当前仅作为 Core 的静态 L3 边缘入口，`allowed-ips` 禁止 `/0`、
  重叠和本地网段冲突，Service 不可用；它不提供动态 peer 注册、公钥发放、使用者 ID
  绑定、全隧道或自身 UDP 被封时的 TCP/TLS 回退，也没有接入 BinCore 撤销名单。
  本轮已由官方 Linux 6.8 内核 WireGuard 在标准 PSK/IKpsk2 下经真实 UDP 对真实
  `Node` + MemoryTUN 完成 IPv4 小包和 1280 字节 MTU 边界内大包双向 ping；Windows
  官方 WireGuard 客户端与真实 Wintun 的双机验收、IPv6 官方内核实网互操作和长期
  公网流量/重键压力测试仍待完成。
- LAN 信标与 peer exchange 可在无协调服务器时引导同一广播域或经已连通邻居可达的
  节点，但不提供选主、共识或强一致目录；跨 NAT 仍依赖可达候选、静态引导或中继。
- overlay 支持 IPv4 与显式配置的可选 IPv6 虚拟地址、v4/v6 子网代理、IPv6 ACL 与
  v2 端到端封装；底层 UDP 地址和候选也支持 IPv6。
- 端到端叠加加密需通信端点启用，并要求路径中的转发 Core 支持 `0x11 E2E` 消息；
  默认逐跳模式仍用于兼容旧版本或需要中继节点执行 L3 ACL 的部署。
- UDP 协调/注册信令、STUN 与 LAN 信标本身不隐藏元数据；LAN 信标的 keyed MAC
  和签名只保证真实性与完整性。网络路径上的被动观察者仍可看到网络 ID、节点 ID、
  候选地址与流量元数据；对元数据隐私有要求时优先使用 TLS/WSS 入口或在可信网络上
  传输。数据面载荷始终由链路或端到端 AEAD 保护。
- ACL 默认全部允许，且默认未启用 `overlay-e2e`；需要最小权限隔离时应显式配置默认
  拒绝规则并启用端到端加密。链路和端到端会话默认每 900 秒由发起方重新握手并轮换
  密钥，可通过 `rekey-interval-secs = 0` 禁用；核心配置、会话密钥与临时种子缓冲区
  使用 `Zeroizing`/主动清零，但没有内存锁定或完整的进程内防提取保证。节点身份
  撤销名单、管理员代次轮换、签名工具、运行时传播和可选单机持久化已经实现；服务器
  已能在注册和中继入口执行本地验签名单，v3 对等服务器可同步完整签名快照。跨主机
  同步仅覆盖配置的 v3 对等连接，离线服务器仍需在恢复服务前获得同一或更新的名单与
  信任根，不提供高可用撤销服务；共享组网密钥支持两代滚动轮换，但仍需逐节点重启，
  不支持同时保留三代密钥或热加载。自动密钥托管、高可用签发服务和硬件密钥存储尚未
  实现。
  Unix 运行路径会检查密钥文件 POSIX 权限，拒绝其他用户可读、可写或可执行的文件；
  Windows 文件 ACL、POSIX ACL 与磁盘加密仍由部署系统负责。
  当前尚未经过独立第三方密码学与渗透审计，不能声明已达到上线审计要求。
- Wintun 与 TAP-Windows6 的许可、驱动分发和安装需在打包阶段单独确认。
- Windows 服务 `--replace` 会保留账户、依赖、描述及未显式覆盖的启动模式/显示名称，
  运行、暂停或启动中的服务在更新配置后重启，停止中或已停止的服务保持停止。升级
  期间先清除 SCM 失败动作，稳定运行 3 秒后才写入新策略，避免坏版本被自动重复拉起。
  启动失败时恢复原始启动命令行、完整故障动作快照与非崩溃失败标志，再重启旧服务；
  明确退出会立即判定失败而不是等待完整超时。回滚覆盖停止、改配和启动阶段，但不替代
  针对长时运行故障的回滚策略。停止、改配或旧服务恢复失败会合并报告，运维方保留上一
  版本二进制后仍可人工恢复。实际 SCM 事务须在提权验收机上执行。

## 里程碑

1. 协议帧、版本协商、身份认证、Noise 握手与加密传输：已完成。
2. Wintun、双节点加密互通、信令、打洞和中继回退：已完成。
3. 多节点签名路由、子网代理、多路径选择与故障切换：已完成。
4. 非特权 Service 节点、虚拟 UDP 端口与白名单 TCP 代理：已完成。
5. ACL、本机控制面、Windows 服务化、Linux `bincored` 的 `systemd` 部署与可选
   端到端叠加加密：已完成。
6. 标准 KCP、QUIC 代理、原始 TLS/443 中继与多协调服务器故障切换：已完成。
7. 标准 WSS、多服务器 RTT/健康/区域调度、对等服务器注册表同步、v2 跨服务器中继与
   ACK、真实 v1 兼容以及 Linux 本机控制套接字：已完成。
8. L3 广播/组播代理、非 P2P 有界队列整形与流级多路径分担：已完成。
9. 原生 Ethernet L2/TAP、Windows TAP 数据面、签名 LAN 自发现、已认证 peer
   exchange、标准 KCP 会话自适应调优、可选节点间 QUIC 数据面、客户端与服务器侧
   签名节点身份撤销及 v3 对等撤销名单同步：已完成。
10. Windows release 打包、哈希清单、二进制烟雾检查、部署前预检、Unix 密钥权限检查
    与 Linux 服务器受控升级/回滚脚本：已完成。真实
    TAP-Windows6 驱动实网回归、CDN 实网验证与回源形态、真实弱网长期基线调优及独立
    密码学/渗透审计仍待完成。
11. Raft 已接入 `bincored` 的 v4 集群会话：稳定节点 ID、`consensus-state-file`
    持久任期/投票/日志、真实选举、联合成员变更和经已认证会话的自动成员发现均已
    完成。多进程测试覆盖 leader 终止后的切换与重启恢复，以及经可控 TCP 代理的真实
    双向网络分区、多数派继续提交和恢复后追平。HTTP 轮询已接入服务端和客户端配置、
    重连同序号重发、幂等确认与运行时撤销；HTTP/2 Extended CONNECT 与 HTTP/3
    WebSocket 也已接入真实 TLS/QUIC 端点。真实 CDN/WAF 适配和长期公网弱网验收仍待
    完成。
12. 标准 WireGuard v1 边缘接入已接入 Core：自研 Noise IKpsk2/Cookie/transport、
    静态多 peer、填充剥离、`allowed-ips` 发布与防源伪造、ACL/路由/回程集成、CLI
    密钥命令和状态快照已完成，并通过官方 Linux 内核 WireGuard 与真实 `Node` 的
    UDP/MemoryTUN 小包及大包互操作。Windows 官方客户端实网验收仍待完成。
