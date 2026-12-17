# 网络与 NAT 穿透

> 📍 **当前位置：** [BinCore Wiki](https://gitee.com/Ru_Liu/bin-core/wikis/首页) › 配置与网络 › 网络与 NAT 穿透  
> 🎯 **适合：** 想理解 P2P 优先级、打洞过程、IPv6、UPnP/NAT-PMP 与中继回退的网络管理员。  
> 🔗 **相关页面：** [配置参考](https://gitee.com/Ru_Liu/bin-core/wikis/配置参考) · [故障排查](https://gitee.com/Ru_Liu/bin-core/wikis/故障排查) · [典型场景与操作](https://gitee.com/Ru_Liu/bin-core/wikis/典型场景与操作)

BinCore 默认采用 P2P 优先策略：先尝试最低延迟和最高吞吐的可达路径，失败时自动回退中继。理解候选、NAT 类型和中继族的关系，比只打开一个“打洞开关”更重要。

## 1. 路径优先级和会话模型

典型优先级为：

1. 同一局域网或直接可达地址的直连。
2. 公网 UDP 打洞直连（IPv4 或 IPv6）。
3. TCP simultaneous open 直连（显式启用时）。
4. UDP、原始 TLS、WSS、HTTP/2、HTTP/3 或轮询中继。

一个端到端会话只有一套会话密钥，底层直连/中继路径可以切换而不重新建立业务会话。会话数据报计数器与防重放窗口跨路径保持，避免路径切换被当成全新会话。

## 2. 候选收集与 STUN

节点会收集并验证多类候选：

- 本机可用网卡地址。
- 通过协调服务器 STUN 观察到的服务器反射地址。
- 可路由的 IPv6 地址；过滤未指定、组播和链路本地地址。
- 协调服务器或已认证 peer exchange 提供的签名对端候选。
- 显式配置的 `advertised` 候选，以及 P2P 模式下可用的 UPnP/NAT-PMP 映射。

候选记录经过签名、网络 ID、NodeId、TTL 和序列号检查。UDP 协调与 STUN 默认不加密，签名只保护完整性和节点身份，不隐藏 NodeId、网络 ID 与候选地址等元数据。TLS/WSS 入口可提供更强的传输层元数据保护。

## 3. UDP 打洞算法

### 3.1 实际过程

协调服务器只帮助双方交换候选并盲转发加密信封，不替双方伪造直连。节点以事件驱动方式执行：

1. 收集本机、STUN 和已宣告候选，并通过协调服务器或已认证会话交换对方候选。
2. 向对方的可达候选发送经过签名的探测包，同时等待对方发来的探测。
3. 记录来自对端的来源地址，验证网络 ID、NodeId、签名、序列和 TTL。
4. 在两侧同时建立/刷新 NAT 映射后，使用已认证探测确认双向可达性。
5. 连通性通过后执行原有 Noise XX 握手与身份验证，建立直连会话。
6. 健康探测持续评估 RTT、丢包、抖动和超时；失效时切换或回退中继。

这不是固定等待几秒的“盲发一轮包”，而是重试、间隔与事件驱动状态机组合。丢包环境下可在有限重试内完成候选交换、探测和握手。双方同时发包是为了在锥形 NAT 上打出可被对方命中的映射；没有可达映射时不会伪造直连成功。

### 3.2 不同 NAT 的结果

| NAT 场景 | 典型结果 |
| --- | --- |
| 双方公网可达或同一局域网 | 直接建立 UDP 直连 |
| 至少一方 Full Cone / Address-Restricted / Port-Restricted Cone | 同时打洞成功后通常可直连，具体取决于映射和过滤策略 |
| 双方 Symmetric NAT，映射端口随目标变化 | 打洞通常失败，回退盲中继 |
| 一方 Symmetric、一方可预测锥形 NAT | 部分组合可能成功，但不应保证 |
| UDP 被完全封锁 | UDP 打洞和 UDP 中继都不可用；需要预先配置 TCP 类中继 |

成功与否取决于真实路由器和运营商，不由客户端单方面宣告决定。`nat_simulation` 自动化测试覆盖四种 NAT 模型和锥形 NAT 升级直连，但它不等于所有商用 NAT 组合的保证。

### 3.3 排查打洞失败的顺序

1. 两边 `status` 是否看到对方签名候选和 STUN 反射地址。
2. 本机防火墙、云安全组、上级路由器是否允许主 UDP 端口双向通行。
3. 若期望使用固定公网地址，检查 `advertised` 是否写对协议族和端口。
4. 是否出现对称 NAT 或 UDP 被过滤；此时尝试 TCP 类中继，而不是继续增加 UDP 重试次数。
5. 检查 `p2p` 是否被误设为 `false`，或节点是否为不支持 TCP 打洞的 Service 角色。

## 4. IPv6 双栈

### 4.1 底层双栈

配置 `listen = 0.0.0.0:51820` 时，客户端和服务器会在同端口补齐 `[::]:51820` 的独立 IPv6 socket；配置 `[::]` 同理补 IPv4。显式单播地址只绑定该地址族。IPv6 socket 使用 `IPV6_V6ONLY`，避免混合双栈重复绑定。

发送时按目标地址族选择 socket，接收循环同时驱动两个 socket；服务器 STUN、注册、信令和盲中继都使用同一逻辑端口。

### 4.2 overlay IPv6

如果需要 overlay 内 IPv6，不只是让物理 UDP 走 IPv6，还要显式配置：

```ini
virtual-ipv6 = fd00:144::2
ipv6-prefix-len = 64
subnet-proxy-v6 = fd00:145::/64
```

- overlay IPv6 地址需在节点间唯一。
- 底层 UDP 使用 IPv6 时，节点候选来自本机可路由 IPv6 地址。
- 公网 IPv6 直连仍受主机防火墙、路由器和 `advertised` 宣告影响。
- 端到端封装在 IPv6 时使用 v2 头，ACL 也支持 IPv6。
- 当前互操作实网验证主要覆盖 IPv4；部署 IPv6 前应做端到端自有环境验证。

## 5. UPnP IGD 与 NAT-PMP

### 5.1 UPnP IGD

```ini
upnp = true
upnp-gateway = 192.168.1.1
tcp-punch = true
```

启用后，后台任务在 P2P 模式下：

1. 发送 SSDP `M-SEARCH` 发现 IGD。
2. 解析 `WANIPConnection` / `WANPPPConnection` 设备描述。
3. 通过 SOAP 查询外部 IPv4。
4. 申请主端口的 UDP 映射；启用 `tcp-punch` 时同时申请同外部端口的 TCP 映射。
5. 半租期续约，退出时逐项删除。

UDP 和 TCP 映射独立报告。TCP 映射失败不会删除已成功的 UDP 映射。UPnP 只处理 IPv4 IGD；IPv6 直连不依赖 UPnP。部分路由器不启用 UPnP、禁用 NAT-PMP 或只允许管理员手工转发，此时可配置固定端口转发并让 `advertised` 与实际外部地址一致。

### 5.2 NAT-PMP

```ini
nat-pmp = true
nat-pmp-gateway = 192.168.1.1
```

支持自动网关发现、UDP 映射、续约和退出清理。`nat-pmp-gateway` 仅在需要指定网关时填写。是否可用取决于路由器是否支持 NAT-PMP/PCP 兼容行为。

## 6. TCP simultaneous open 打洞

```ini
tcp-punch = true
```

启用条件与行为：

- 仅 P2P 模式下的 Core 节点运行。
- 本地 TCP 临时端口号与主 UDP `listen` 端口号相同。
- 针对静态 `peers`、已发现候选和活动直连地址周期执行非阻塞 `connect`。
- 双方同时向对方可达候选的固定端口发起 TCP `connect`，交叉 SYN 后完成 simultaneous open。
- 连接建立后用 4 字节大端长度前缀携带完整 BinCore 帧；Noise 握手、身份签名、撤销、ACL、路由、多路径与统计继续复用。
- 成功路径仍归为 Direct，因此不受非 P2P 中继限速影响。
- `p2p = false` 或 `mode = service` 会禁用该任务。

失败条件：

- 只有一方发起，或对端没有可达 TCP 候选。
- 双方处于对称 NAT、端口映射不一致、候选端口不可达。
- 路由器或防火墙丢弃入站 SYN/TCP。
- 使用了 UPnP 但只成功映射 UDP、没有成功的 TCP 映射。

跨 NAT 时可让 UPnP 同时申请 UDP/TCP，或由管理员手工配置一致的 TCP 端口转发，并在 `advertised` 中声明正确端口。失败会继续重试并保留 UDP/中继路径，不会把未验证连接报告为直连。

## 7. 去中心化发现

P2P 模式下默认开启：

- `lan-discovery`：向 `224.0.0.251:<listen-port>` 与 `255.255.255.255:<listen-port>` 发送带 keyed MAC 的 `BCDN` 信标。只有同一二层广播域能收到。
- `peer-exchange`：已建立且双方支持该能力的会话可发送签名节点记录，每帧有数量和大小上限；接收端验证签名、网络 ID、TTL、序列并将其放入有界目录。

它们解决的是“少配静态 peers 或协调服务器”的引导问题，不是跨 NAT 的万能穿透。跨 NAT 仍需要可达候选、静态引导或中继，且该机制不提供选主、共识或强一致目录。

## 8. 中继回退与受限网络

### 8.1 各中继族放在什么位置

| 网络限制 | 优先尝试 |
| --- | --- |
| UDP 可用但 P2P 打洞失败 | UDP 盲中继 |
| UDP 不通、TCP 443 可用 | 原始 TLS 1.3 或 WSS |
| 代理只允许标准 HTTPS/WebSocket 路径 | WSS，必要时 HTTP/2 Extended CONNECT |
| WebSocket/长连接被禁但 HTTP POST 可用 | HTTP/1.1 POST 轮询 |
| 有可信反向代理/CDN 终止 TLS | 客户端连接 WSS 入口，服务端仅在本机/私网开启 `ws-listen` 回源 |
| UDP 完全被封 | 只能依赖 TCP 类中继；HTTP/3 仍使用 UDP，不能救场 |

H2/H3/轮询入口已通过本机真实 TLS/QUIC 状态机回归，但没有在真实 CDN/WAF 产品上完成全面验证。CDN 场景需重点验证路径、请求方法、帧长、长连接超时、压缩/变换和 WebSocket/Extended CONNECT 支持。

### 8.2 多服务器调度

客户端把 `rendezvous`、`tls-relay`、`wss-relay`、`h2-relay`、`h3-relay`、`poll-relay` 统一作为候选，维护 RTT EWMA、连续失败和最近失败时间。健康服务器需要明显更优才主动切换，当前失败则立即尝试最佳备用。`rendezvous-regions` 只提供客户端侧偏好，不会把节点位置上传给服务器，也不是服务器端全局调度。

### 8.3 服务端集群和 Raft

`[cluster]` 使用共享 32 字节密钥、随机 nonce、时间戳与 keyed MAC 相互认证，然后以方向独立的 ChaCha20-Poly1305 密钥保护同步流量。支持：

- 签名注册表反熵拉取/推送。
- v2 以上跨服务器盲中继信封转发、有限跳数、重试和 ACK。
- v3 以上由各接收服务器本地重新验签的撤销名单同步。
- v4 上的 Raft 共识消息和自动成员公告。

配置 `consensus-state-file` 后，Raft 持久化任期、投票、日志和成员配置，驱动 leader 与成员变更。注册表和撤销仍是反熵同步，不是强一致业务状态机。新服务器仍需要一个配置好的启动对端可达，所有服务器仍需独立配置集群密钥与自己的信任根。

## 9. 多路径与节点间 QUIC

### 9.1 多路径

`multipath = true` 时，同一 peer 会话可在最多 `multipath-max-paths` 条健康路径间按流分担。普通 L3 包按 IP 五元组稳定哈希并结合路径质量权重选择路径；同一流在路径健康期间保持粘性，不同流可分散。已知单播 L2 帧按源 VLAN/MAC 选择，广播/组播仍按泛洪语义复制。

限制：

- 这是流级分流，不是逐包 striping，不在接收端重组跨路径乱序包，也不会把多条链路带宽简单相加。
- 控制帧始终使用当前最佳路径。
- 路径失败后受影响流量自动重选其他健康路径。
- 端到端加密下中间节点看不到端口，哈希维度会减少。

### 9.2 节点间 QUIC

`peer-quic-listen` 与 `peer-quic-*` 提供可选的直连增量通道，标准 QUIC v1 + TLS 1.3 + BBR + DMTU。它只承载已经由原 Noise 会话加密的直连数据帧，不替代握手、路由、NAT 探测、PING/PONG、信令或中继。QUIC 失败时自动回退主 UDP；NAT 后的 QUIC 监听端口仍需可达或端口映射。

QUIC 代理（`quic-listen` / `protocol = quic`）与节点间 QUIC 是两套用途：前者承载应用 TCP 会话，后者承载节点直连数据帧。

## 10. 推荐的逐层验证顺序

1. 两边都能访问同一 `bincored` 的 UDP 端口，且 `status` 有健康候选。
2. `peers` 看到对端并逐步出现直连路径。
3. 直连失败但中继成功时，检查 NAT、防火墙、端口映射和 `advertised`。
4. 强制 `p2p = false` 验证中继与限速是否符合预期。
5. 分别增加 TCP/TLS/WSS/H2/H3/poll 候选，确认每种候选都能独立建立会话。
6. 最后再启用 `multipath`、`overlay-e2e` 或 L2 等高级组合，避免同时改变多个变量。

具体命令和异常处理见[故障排查](https://gitee.com/Ru_Liu/bin-core/wikis/故障排查)。

---

## 继续阅读

| 上一页 | 返回 | 下一页 |
| --- | --- | --- |
| [配置参考](https://gitee.com/Ru_Liu/bin-core/wikis/配置参考) | [BinCore Wiki](https://gitee.com/Ru_Liu/bin-core/wikis/首页) | [部署与升级](https://gitee.com/Ru_Liu/bin-core/wikis/部署与升级) |
