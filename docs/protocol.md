# BinCore 协议规范（草案 v0.1）

## 1. 内核种类与版本

- `family_id`：4 字节，当前为 `BINC`。它是“同种内核”的硬性标识；不兼容分叉必须更换。
- `version`：`u16`，高 8 位主版本、低 8 位次版本。
- `capabilities`：`u64` 位图。当前位定义：
  `SUBNET_PROXY=bit0`、`IPV6=bit1`、`SERVICE_NODE=bit2`、
  `TCP_PROXY_KCP=bit3`、`TCP_PROXY_QUIC=bit4`、`MULTIPATH=bit5`、
  `OVERLAY_E2E=bit6`、`SESSION_REKEY=bit7`、`L2_BRIDGE=bit8`、
  `PEER_EXCHANGE=bit9`、`PEER_QUIC=bit10`、`PEER_QUIC_EXCHANGE=bit11`、
  `REVOCATION=bit12`。
  - bit3（`TCP_PROXY_KCP`）是历史名称，声明节点支持 TCP 代理及标准 KCP 承载；
    标准 KCP 握手与线格式见第 6 节。
  - bit4（`TCP_PROXY_QUIC`）声明节点支持标准 QUIC v1 代理，当前 `current_defaults()`
    已声明该位。
  - bit1（`IPV6`）为历史保留位，当前默认不声明；overlay IPv6 虚拟地址、子网代理与
    ACL 已通过可选的 IPv6 配置、v2 LSA 和 v2 `E2E` 封装表达，不依赖该能力位。
  - bit6 只由启用了端到端叠加加密的端点声明；相邻链路握手不声明该位，端到端握手
    声明该位，用于分离两类 Noise 转录。
  - bit7 表示支持已建立会话的周期重新握手与密钥轮换，当前默认声明；只有双方交集
    包含该位且 `rekey-interval-secs != 0` 时，发起方才会调度 rekey。
  - bit8 仅在节点启用 `l2-bridge` 时由相邻链路握手声明，表示可处理 `0x13
    ETH_FRAME`；端到端握手不声明该位。双方交集不含 bit8 时不能发送或交付 L2 帧。
  - bit9 仅在启用 `peer-exchange` 时声明；只有已建立相邻链路会话的双方交集包含
    bit9 时才允许发送和处理 `0x34 PEER_EXCHANGE`。
  - bit10 仅在启用了节点间 QUIC 监听或出站映射时声明；有效 QUIC 数据面要求双方
    均启用并有 `PEER_QUIC` 交集，入站数据按交集检查。
  - bit11 同样仅在节点启用节点间 QUIC 时声明，表示支持与普通候选记录隔离的
    `0x35 PEER_QUIC_EXCHANGE` 与 `BCQX` 签名端点扩展；只有相邻会话交集包含该位时
    才发送或处理 `0x35`。新节点不会向未声明 bit11 的会话发送该帧，旧节点即使
    收到也会按未知非关键帧忽略。
  - bit12（`REVOCATION`）声明能验证、执行和转发管理员签名的节点撤销名单。节点
    配置了 `revocation-authority` 后，相邻会话协商结果缺少该位时不得安装会话；
    未配置信任根的节点仍可与旧节点建链，但不会采信或传播撤销名单。
- 节点声明的版本是闭区间 `[min, max]`。协商规则：
  1. `family_id` 不一致 → 拒绝（`FamilyMismatch`）。
  2. `hi = min(local.max, remote.max)`，`lo = max(local.min, remote.min)`；`hi < lo` → 拒绝
     （`NoCommonVersion`）。
  3. 协商版本取 `hi`；能力取双方位图交集。
- 同主版本内只做向后兼容扩展（新消息类型、新可选字段、新能力位），不改既有字段语义；
  破坏性变更提升主版本。

## 2. 线格式

所有多字节整数为大端。

### 2.1 Hello（68 字节）

```
magic "BCHL"(4) | family(4) | min_version(2) | max_version(2) | capabilities(8)
| nonce(16) | echo(16) | node_id(16)
```

- 发起方 Hello 的 `echo` 为全 0，`nonce` 随机。
- 响应方 Hello 的 `echo` 等于发起方 `nonce`，自身 `nonce` 随机。
- `node_id` 在 Hello 中只是声明，真正的身份由后续握手签名认证。

### 2.2 Prologue

```
"bincore-prologue-v1"
| initiator_hello(68) | responder_hello(68)
| negotiated_version(2) | negotiated_capabilities(8)
```

任一方篡改 Hello、版本或能力都会导致 prologue 不一致，握手失败，从而阻止降级。

### 2.3 握手封装

握手阶段 datagram 以 4 字节魔数开头：

- `BCHL` + Hello
- `BCSH` + Noise XX message

### 2.4 加密数据报（会话建立后）

```
magic "BCDA"(4) | session_id(8) | counter(8) | ciphertext(plaintext + 16 tag)
```

- 明文是 `Frame` 的编码。
- AEAD 参数：ChaCha20-Poly1305；key 为方向密钥；
  nonce = `0x00000000 || counter(8)`；AAD = `session_id(8) || counter(8)`。
- 发送计数器从 0 开始单调递增，耗尽（`u64::MAX` 已用）后必须重新握手。
- 接收方维护 2048 位滑动窗口；必须先通过 AEAD 认证再更新窗口，重复或过旧计数器拒绝。

### 2.5 TCP 直连帧流

启用 `tcp-punch` 的 Core 节点以主 UDP `listen` 的同一端口号作为本地 TCP 固定端口，
对候选地址执行同时打开；双方也可通过已经同时建立的 TCP 连接继续交换后续帧。
TCP 字节流不新增 BinCore 消息类型或能力位，每个长度前缀内的载荷与 UDP 数据报内容
完全相同：

```
frame_len(u32, 大端) | payload(frame_len 字节)
```

- `frame_len` 取值范围为 `1..=65575`，覆盖 4 字节 `Frame` 头、最大 65535 字节
  明文载荷、4 字节 `BCDA` 魔数、16 字节会话 ID/计数器头和 16 字节 AEAD 标签；
  零长度、超限、截断或流提前关闭都结束该 TCP 直连并清理对应路径。
- 握手阶段 `payload` 仍为 `BCHL || Hello` 或 `BCSH || Noise message`；会话建立后
  仍为完整的 `BCDA` 密文包。AEAD 计数器、重放窗口、会话 ID、撤销与 ACL 规则不变。
- 接收端只在解密并验证 `Frame` 后更新路径健康与会话状态；TCP 连接本身不作为身份
  认证。断线后该路径标记失败，有其他健康路径时无缝切换，否则重试打洞并重建握手。
- TCP 直连与 UDP 直连一样只在 P2P 模式启用，路径类型为 `Direct`，不经过非 P2P
  中继整形队列。NAT 侧的固定端口映射（例如 UPnP IGD 的 TCP 映射）属于标准
  UPnP IGD 本地控制协议，不属于 BinCore 节点间线协议。

## 3. 握手流程（Noise XX）

套件：`Noise_XX_25519_ChaChaPoly_BLAKE2s`，使用节点静态 X25519 密钥。

1. 发起方发送 `BCHL || Hello_A`，可重传。
2. 响应方协商参数，生成并发送 `BCHL || Hello_B(echo=nonce_A)`。
3. 双方用 prologue 初始化 Noise XX。
4. `-> BCSH || msg1`。
5. `<- BCSH || msg2 || AuthPayload_B`。
6. `-> BCSH || msg3 || AuthPayload_A`；发送方随即派生会话密钥。
7. 发起方发送加密 `PING`，响应方回加密 `PONG` 作为会话确认。

`AuthPayload`（112 字节）：

```
node_id(16) | ed25519_public(32) | signature(64)
```

- 签名内容：`"bincore-auth-v1" || blake3(prologue)(32) || dh_public(32)`。
- 验证要求：`node_id == blake3("bincore-node-id-v1" || ed25519_public)[..16]`；
  `dh_public` 等于 Noise 握手得到的远端静态公钥。

## 4. 会话密钥派生

握手完成后取 Noise handshake hash `h`，再与双方共享的网络密钥 `network_key(32)` 拼接为
`material = h || network_key`。`network_key` 不同则派生出的会话 ID 与方向密钥都不同，
确认阶段 AEAD 解密失败，握手无法完成（网络隔离）：

- `session_id = blake3_derive_key("bincore session id v1", material)[..8]`
- `i2r_key = blake3_derive_key("bincore session i2r v1", material)`
- `r2i_key = blake3_derive_key("bincore session r2i v1", material)`

发起方发送用 `i2r_key`、接收用 `r2i_key`；响应方相反。

### 4.1 周期重新握手（rekey）

链路会话与端到端会话默认每 900 秒由原发起方重新执行一次同端点 Noise XX 握手，可用
`rekey-interval-secs = 0` 关闭。新握手使用新鲜临时密钥和新的 Hello nonce，完成后
替换该会话的方向密钥与 `session_id`；旧会话在切换前继续服务，失败时按有限间隔重试，
不会通过重置整个节点连接来实现轮换。旧对端未声明 `SESSION_REKEY` 时不会调度 rekey。

### 4.2 共享网络密钥滚动轮换

节点可配置一个主 `network_key` 和一个可选的上一代兼容密钥。`HELLO` 与 Noise XX
消息格式保持不变，双方只有在握手完成后才从同一 handshake hash `h` 分别为最多两个
候选密钥派生 `SessionKeys`。发起方随 `msg3` 为每个候选发送一条加密 `PING`；响应方
保存全部候选 `SecureChannel`，逐项尝试认证 `PING`，只对认证成功的那一项回
`PONG` 并保留该会话，其余候选立即丢弃。发起方同样只接受能用其中一个候选解密的
匹配 `PONG`。候选耗尽但两端没有共同密钥时与旧行为一致，握手超时，不建立会话。

线格式不携带密钥编号或候选数量：匹配完全由会话 ID 与 ChaCha20-Poly1305 认证决定。
旧客户端只派生一个密钥，因此当双密钥节点把它配置在上一代位置时仍可互通；双方都
只持有不同新密钥时仍被隔离。该机制不改变“捕获握手与确认帧后离线猜测共享密钥”的
安全边界，部署仍须使用 256 位随机 `network_key`。实际命中的是本地状态
`network_key_index`：0 为主密钥，1 为旧密钥，只用于控制和故障排查，不进入线上格式。

滚动换钥必须把 `network-id` 固定为旧密钥派生值；否则依赖 `network_id` 的注册、
查询、中继认证、LAN 记录和撤销名单会错误地切到新命名空间。配置解析只允许一条
上一代密钥，且要求其与当前密钥不同、在给出一代密钥时必须给出 `network-id`。
换钥需要逐节点重启加载配置，不支持运行时热更新。

## 5. 帧格式

```
msg_type(1) | flags(1) | payload_len(2) | payload(payload_len)
```

- `flags` bit0 = `CRITICAL`：接收方不认识该消息类型时必须拒绝该帧；否则可忽略。
- 当前线上实际使用的消息类型：
  - `0x01 PING` / `0x02 PONG`：8 字节随机数，用作路径探测与保活。
  - `0x10 DATA`：逐跳模式下承载明文 overlay IP 包，由相邻会话保护。
  - `0x11 E2E`：承载端到端握手或密文 IP 包，格式见第 6 节。
  - `0x12 FLOOD`：L3 广播/组播洪泛帧，格式见第 7.1 节；与 `overlay-e2e` 互斥。
  - `0x13 ETH_FRAME`：完整 Ethernet II 帧的定向或泛洪封装，格式见第 7.2 节。
  - `0x20 ROUTE_ANNOUNCE`：签名链路状态公告，用于洪泛与选路。
  - `0x34 PEER_EXCHANGE`：已认证会话内的签名节点记录交换，格式见第 7.3 节。
  - `0x35 PEER_QUIC_EXCHANGE`：已认证会话内的签名 QUIC 端点交换，格式见第 7.3 节。
- `0x30..0x33` 与 `0x40..0x43` 常量保留供后续扩展，当前不发送。代理流量（ARQ、
  标准 KCP、QUIC）均被封装为虚拟 UDP/IP 包，经现有路由走 `DATA` 或 `E2E`，没有
  独立的线上 `STREAM_*` 消息。
- payload 需要扩展时使用 TLV：`kind(2, 高位为 critical 标志) | len(2) | value`。

## 6. 代理承载与服务器协同协议

三种 TCP 代理协议均只拨号出口 `exit-allow` 白名单中的精确目标，并在每条会话开始时
携带 16 字节随机令牌用于请求/响应绑定。协议之间独立选择，不要求两端使用同一种代理
协议承载。

### 6.1 自研 ARQ（`exit-listen`）

- `PacketKind::Syn` 载荷：`target_len(2, 大端) | target(UTF-8) | token(16)`，
  其中 `target` 为 `SocketAddr` 文本，长度上限 256。
- 出口校验白名单后回 `SynAck`（载荷为 16 字节 token）；拒绝或无法连接时回 `Rst`。
- 后续字节流由 `bincore-arq` 的可靠数据包承载，支持半关闭与 SACK。

### 6.2 标准 KCP（`kcp-listen` / `protocol = kcp`）

- 线上载荷为标准的 24 字节小端 KCP 头部（`conv(4) | cmd(1) | frg(1) | wnd(2) |
  ts(4) | sn(4) | una(4) | len(4)`），数据为 KCP stream 字节流。
- KCP 流起始处应用层握手请求：
  `target_len(2, 小端) | target(UTF-8) | token(16) | flags(1)`；
  `flags` bit0 表示请求 XOR FEC，bit1 表示请求 PMTU 探测。
- 握手响应：`token(16) | negotiated_flags(1) | status(1)`；`status=0` 表示成功，
  `status=1` 表示白名单拒绝或目标连接失败。
- FEC 数据/校验帧和 PMTU 请求/应答在 KCP 字节流内使用各自 4 字节魔数前缀区分。
- 每个 KCP 会话在发送/ACK 处理路径中每 200ms 根据拥塞控制器的 ACK、丢包事件、
  SRTT 与 RTTVAR 自动选择一组本地 KCP 参数，不增加握手字段，也不改变 24 字节
  KCP 线格式：

  | 模式 | 触发条件（按顺序匹配） | interval | fast resend | 收发窗口 | max resend |
  | --- | --- | ---: | ---: | ---: | ---: |
  | `high-loss` | 200ms 内新增丢包 ≥ 2，或丢包事件比例 ≥ 5% | 20ms | 1 | 512 | 32 |
  | `long-fat` | SRTT ≥ 180ms 或 RTTVAR ≥ 80ms | 15ms | 2 | 512 | 32 |
  | `low-latency` | 无新增丢包且 SRTT ≤ 60ms | 5ms | 2 | 256 | 20 |
  | `balanced` | 其他情况 | 10ms | 2 | 256 | 20 |

  每次模式参数变化时调用标准 KCP 的 nodelay、窗口与最大重传设置接口；拥塞控制、
  pacing、可选 XOR FEC 与 PMTU 探测逻辑继续独立生效。

### 6.3 标准 QUIC v1（`quic-listen` / `protocol = quic`）

- 使用标准 QUIC v1（TLS 1.3，ALPN `bincore-quic-proxy/1`），证书校验支持标准 CA
  证书链或服务器证书 DER 的 SHA-256 pin。
- 每条本地 TCP 会话占用一条双向 QUIC stream，多条 stream 复用同一 QUIC 连接。
- stream 起始处握手请求：`target_len(2, 大端) | target(UTF-8) | token(16)`；
  响应：`token(16) | status(1)`；`status=0` 表示成功，`status=1` 表示拒绝/失败。
- 响应成功后，stream 双向字节流直接承载原 TCP 载荷；半关闭映射为 QUIC stream FIN。

### 6.4 TLS/443 中继

- 独立 TCP 监听（`[server] tls-listen`）上运行 TLS 1.3，ALPN 为 `bincore-relay/1`。
- `tls-listen` 与 `wss-listen` 可配置为同一地址；此时证书和私钥文件必须完全相同，
  服务器在 TLS 1.3 协商后依据 ALPN 选择原始中继帧或 WebSocket 帧。未提供 ALPN
  时按原始中继处理。
- 客户端连接后先进行挑战认证（Ed25519 签名绑定节点身份），再交换中继信令与密文
  信封；服务器只能看到节点 ID 级别的路由信息，不能解密会话载荷。
- 客户端通过 `[interface] tls-relay` 配置候选地址，使用 `tls-ca-file` 或
  `tls-server-pin` 二选一校验服务器证书。

### 6.5 标准 WSS 中继

- 独立 TCP 监听（`[server] wss-listen`）运行 TLS 1.3，ALPN 为 `http/1.1`；客户端
  发起标准 RFC 6455 HTTP/1.1 Upgrade，路径由双方 `wss-path` 配置且默认 `/bincore`。
  `wss-listen` 的 TLS 配置同时公布 `h2` ALPN，选中 `h2` 时转入第 6.6 节，而不按
  HTTP/1.1 Upgrade 解析。
- 服务器严格校验方法、路径、`Host`、`Upgrade: websocket`、`Connection: Upgrade`、
  `Sec-WebSocket-Key` 与 `Sec-WebSocket-Version: 13`，不协商扩展或子协议。
- 握手成功后，客户端发送的帧必须掩码，服务器发送的帧必须不掩码；每个完整 Binary
  消息承载一个第 6.4 节使用的 `TlsFrame`。支持分片重组、Ping/Pong 与 Close，拒绝
  Text 消息、保留位、非法控制帧、非最短长度编码和超过中继帧上限的消息。
- 客户端通过 `[interface] wss-relay` 配置候选地址，使用 `wss-ca-file` 或
  `wss-server-pin` 二选一校验服务器证书；`wss-server-name` 可显式指定 SNI 与主机名
  校验名。重连成功后重新执行与原始 TLS 中继相同的 Ed25519 挑战认证。
- 可选 `[server] ws-listen` 提供明文 RFC 6455 回源入口，与 `wss-listen` 使用相同
  HTTP Upgrade、路径和 WebSocket 帧规则；配置仅允许绑定回环、私网或链路本地地址。
  它用于受信任的反向代理完成 TLS 终止后回源，不能让不可信网络直接访问。

### 6.6 HTTP/2 Extended CONNECT WebSocket

- 客户端 `h2-relay` 使用 TLS 1.3 与 ALPN `h2` 连接服务端 `wss-listen`，等待对端
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` 后发送 `CONNECT`。请求包含
  `:protocol websocket`、`:scheme https`、`:authority`、双方约定的 `:path` 以及
  `Sec-WebSocket-Version: 13`；不协商扩展或子协议。
- 服务端严格校验方法、协议、scheme、authority、路径、版本和禁止的头字段。成功时返回
  `200`；失败时以 HTTP 错误状态结束该 stream，连接上的其他 stream 不受影响。
- stream 内沿用第 6.5 节的 RFC 6455 帧与 `TlsFrame` 格式，并执行同一 Ed25519 挑战
  认证、撤销和中继逻辑。客户端通过 `h2-path` 设置路径（默认 `/bincore`），使用
  `h2-ca-file`/`h2-server-pin` 二选一校验服务器并在需要时用 `h2-server-name` 覆盖
  SNI 与主机名校验名。HTTP/2 连接限制并发 stream、header 列表和 frame 大小。

### 6.7 HTTP 轮询中继

- 服务端 `poll-listen` 运行 TLS 1.3（ALPN `http/1.1`），客户端 `poll-relay` 在
  `poll-path`（默认 `/bincore/poll`）连续发送 `POST`。请求和响应均为
  `application/octet-stream`、带 `Content-Length`、`Cache-Control: no-store` 和
  `Connection: keep-alive`；客户端复用一个 TLS 连接，响应丢失时重连并重发同一请求，
  客户端同时接受有界 chunked HTTP 响应。
- 每个请求正文以 `BCPL(4) | version=1(1) | message` 开头，消息类型为：

  ```
  1  Open                                           （空 body）
  2  Challenge       | session_id(16) | challenge(32)
  3  Authenticate    | session_id(16) | TlsAuthentication(128)
  4  AuthResult      | session_id(16) | accepted(1)
  5  Send            | session_id(16) | sequence(u64) | frames_len(u32) | frames
  6  SendAck         | session_id(16) | sequence(u64) | accepted(1)
  7  Poll            | session_id(16) | acknowledged_sequence(u64)
  8  PollData        | session_id(16) | sequence(u64) | frames_len(u32) | frames
  9  Close           | session_id(16)
  10 Error           | code(1)
  ```

  `frames` 是一组拼接的完整 `TlsFrame`，单批上限 256 KiB + 10 字节消息头；整条轮询
  消息上限 512 KiB，HTTP 正文上限 1 MiB。错误码 1..6 依次表示格式错误、会话不存在、
  未授权、过大、繁忙和协议错误。
- `Authenticate` 的消息布局与 `RelayWireMessage::Frame(TlsFrame::Authenticate)` 中的
  认证对象相同，签名绑定一次性挑战、network ID 与节点 ID。已认证会话才允许 `Send`
  和 `Poll`；被热撤销后旧会话立即返回未授权，重新认证也会得到 `accepted=false`。
- 客户端出站 `Send` 使用从 1 递增的 `sequence`，未收到匹配 `SendAck` 的批次保留在
  最多 2 MiB 的有界 outbox 中。响应丢失或连接重建后以相同 session/sequence/正文重发，
  服务端对 `sequence <= last_send_sequence` 幂等确认，不重复交付帧。服务端下行帧也按
  递增 sequence 分批返回，客户端用 `acknowledged_sequence` 确认，未确认批次可重传。

### 6.8 HTTP/3 WebSocket

- 服务端 `h3-listen` 绑定独立 UDP/QUIC 端口，必须配置 `h3-cert-file`、
  `h3-key-file`，且不能与主业务 `server.listen` 发生 UDP 端口冲突。QUIC 协商 ALPN
  `h3`，启用 HTTP/3 Extended CONNECT；客户端通过 `h3-relay` 连接，`h3-path` 默认
  `/bincore`。
- 客户端与 HTTP/2 一样发送 `CONNECT`、`:protocol websocket`、`https` scheme、
  authority、路径和版本 13，服务器成功后返回 `200`。成功后双向 HTTP/3 stream 上沿用
  同一 RFC 6455 帧与 `TlsFrame` 认证流程；自定义中继帧不额外使用 HTTP/3 datagram。
- 客户端使用 `h3-ca-file` 或 `h3-server-pin` 二选一校验 QUIC 服务器证书，并可用
  `h3-server-name` 设置 SNI 与主机名校验名。服务端限制 header 区、连接 admission
  与桥接缓冲（512 KiB）。HTTP/3 仍依赖 UDP，因此只适用于允许 UDP/QUIC、但不适合
  WebSocket 或长 TCP 连接的路径，不能替代 UDP 完全不可达时的 TCP 回退。

### 6.9 集群注册表与撤销名单同步

- `bincored` 的 `[cluster]` 使用独立 TCP 监听与 `peers` 列表，对端之间周期执行拉取和
  推送。共享密钥文件包含 32 字节密钥，由 `bincored cluster-keygen --file PATH` 生成。
- 服务端首包固定为 37 字节的 v1 兼容挑战：
  `BCCH(4) | 0x01(1) | server_nonce(32)`。新客户端按 v4、v3、v2、v1 从高到低尝试，
  每次失败都重新建立 TCP 连接。其 v2 及以上 Hello 为
  `BCCH | version(1) | client_server_id(16) | client_nonce(32) | timestamp(8) | MAC(32)`，
  v2、v3、v4 共用该布局；服务器以 53 字节响应确认最终版本与双方服务器 ID。
  若对端只理解 v1，新客户端最终重新连接并发送真实 v1 的 77 字节 Hello，服务端则按
  收到的 Hello 版本严格分支处理 v1..v4。v1 使用独立的握手、密钥派生和帧 AAD
  域标签；v2 及以上复用同一套域标签与握手布局。
- 挑战方验证 Unix 秒时间戳不超过正负 300 秒，并以共享密钥计算 BLAKE3 keyed MAC；
  双向应用密钥从共享密钥、双方 nonce、时间戳和方向域标签派生。
- 握手完成后帧格式为 `BCSY(4) | ciphertext_len(4, 大端) | ChaCha20-Poly1305 密文`，
  方向独立 64 位计数器作为 nonce 的一部分。明文消息只包括分页拉取/响应、批量推送与
  确认；v2 及以上另允许 `ForwardRelay` 与 `ForwardAck`，v3 及以上另允许
  `PullRevocations`、`RevocationSnapshot`、`PushRevocations` 与 `RevocationAck`，
  v4 另允许 `Consensus` 与 `MemberAnnounce`。
  单帧明文上限 4 MiB，每个同步页最多 128 条记录，握手和帧交换均有超时。
- 拉取与推送都使用基于节点 ID 的稳定游标。记录包含签名节点记录与原始 UDP 来源地址；
  导入仍验证节点身份签名、序列号、全局/单 IP 配额和剩余 TTL，且复制后的 TTL 不能
  大于源记录。v2 记录的复制信息还携带所有者服务器 ID；导入不改变原始来源地址。
- `ForwardRelay` 携带 `origin_server_id(16) | relay_id(8) | ttl(1) | target_owner(可选 16) |
  network_id(16) | envelope_len(4) | envelope`，用于把入口服务器收到的盲中继信封转发给
  节点记录的所有者或中间服务器。TTL 从 `[cluster] relay-hop-limit` 开始逐跳递减，
  `ForwardAck` 以 `origin | relay_id | delivered(1)` 向入口服务器确认最终交付或失败；
  入口按有限次数重试并统计重试与 ACK 超时。v1 会话禁止编码或解码这两类消息，因此
  真实 v1 对端只同步注册表，跨服务器业务中继和 ACK 要求两端至少协商为 v2。
- v3 撤销同步消息使用与 v2 相同的 `BCSY` AEAD 外层。消息类型为：

  ```
  7  PullRevocations                         （空 body）
  8  RevocationSnapshot | list_count(2)      | [list_len(2) | signed_list] * list_count
  9  PushRevocations    | list_count(2)      | [list_len(2) | signed_list] * list_count
  10 RevocationAck      | applied_count(2)
  ```

  `list_count <= 256`，所有 `signed_list` 长度合计不超过 2 MiB；单个元素仍必须是
  7.6 节规定、字节精确且可由本地信任根验证的完整签名信封。`applied_count` 是本次
  实际改变状态的网络名单数。v1/v2 会话禁止编码或解码这四类消息。合法 v3 会话先发送
  `PullRevocations` 并导入完整快照，再发送本机 `PushRevocations` 并等待
  `RevocationAck`，之后才继续注册表拉取和推送。接收服务器不得信任发送方已经完成
  验签，必须用本机 `[server] revocation-authority` 再验签并执行本地单调与持久化
  检查；对端为空名单或未启用撤销时，非空名单仍不能越过本机信任配置。
  v4 的消息类型增加：

  ```
  11 Consensus      | payload_len(u32) | payload
  12 MemberAnnounce | server_id(16) | ip_version(1) | ip(4/16) | port(2)
  ```

  `Consensus.payload` 是 `bincore-consensus` 的 `BCRF` Raft 消息，仅在双方协商 v4 后
  转发。`MemberAnnounce` 的 `server_id` 必须等于
  `BLAKE3-keyed(cluster_key, "bincore-cluster-node-id-v1" || encoded(advertise))[..16]`，
  且地址必须可拨号。节点由已认证会话按此关系学习成员，leader 通过 Raft 联合配置
  把新成员加入投票集合；仅收到公告不等于已提交成员。
- `[cluster] consensus-state-file` 是单机原子替换的 Raft 持久文件，布局为：

  ```
  "BCRAST01"(8) | current_term(u64) | has_vote(1) | [voted_for(16)]
  | log_count(u32) | [index(u64) | term(u64) | payload] * log_count
  | BLAKE3-256(32)
  ```

  日志 payload 种类为 `0 Noop`、`1 Command | len(u32) | bytes` 与
  `2 Config | joint(1) | count(u16) | server_id(16) * count`；校验覆盖末尾摘要之前的
  全部字节。文件上限 64 MiB、最多 1,000,000 条日志，恢复时校验索引连续、成员表规范、
  任期为非零及摘要。写入使用同目录临时文件、`sync_all` 和原子替换，Unix 权限为
  `0600`。该文件只保护单机重启不回退，不替代其他服务器的副本。
- 协商结果决定实际能力：v1 只同步注册表；v2 在此基础上支持跨服务器中继与 ACK；
  v3 再支持撤销名单同步；v4 再支持 Raft 共识和自动成员发现。降级到 v1/v2 不会传输
  撤销名单，降级到 v3 以下不会传输 Raft 消息；注册表同步本身仍可成功。部署要求
  服务器侧撤销时双方必须至少协商 v3，启用 Raft 时双方必须协商 v4。
- 同步协议不使用节点 `family_id` 握手，也不向其他服务器代理客户端信令请求。

### 6.10 本地流量策略与注册表快照

- 客户端与服务端的中继限速都不改变线上帧格式，也不新增协商能力：超限时直接静默
  丢弃数据/中继包并累计本地计数，不向对端发送独立的限流错误帧。
- 服务端注册表拒绝旧 `seq` 或同 `seq` 不同内容的记录；相同 `seq` 的同一签名记录
  只允许在相同来源 IP 上刷新 UDP 端口、TTL 与持久化快照，来源 IP 变化必须使用更高
  `seq` 重新签名，防止公开记录被重放后从其他地址覆盖节点来源。
- 客户端仅对 `0x10 DATA`、`0x12 FLOOD`、`0x13 ETH_FRAME` 与解密后 `kind=2` 的
  `E2E` 数据帧计费，按节点和方向维护令牌桶；服务端无法解密中继信封，因此对
  UDP/TLS/WSS 收到的全部盲中继信封按源 `NodeId` 计费。
- 可选 `state-file` 是服务端本地快照，不是跨服务器复制协议。布局为
  `BCREGST1(8) | count(u32, 大端) | records... | BLAKE3-256(32)`；每条记录为
  `signed_len(u32, 大端) | SignedPeerRecord | ip_version(1) | ip(4 或 16) |
  port(2, 大端) | expires_at(u64, 大端)`。校验覆盖最后 32 字节之前的全部内容；
  文件最大 64 MiB、最多 1,000,000 条记录，恢复时跳过 `expires_at <= now` 的记录，
  其余记录仍重新执行签名、序列号、配额与 TTL 校验。
- 可选 `relay-policy-state-file` 保存控制面 `set-relay-policy` 接受的本地策略，
  同样不改变线上协议。文件固定为 65 字节：

  ```
  "BCRPLST1"(8) | global_kbps(u64) | per_node_kbps(u64)
  | per_network_kbps(u64) | queue_enabled(1) | BLAKE3-256(32)
  ```

  所有整数均为大端，`queue_enabled` 只能为 0 或 1，校验和覆盖前 33 字节。写入使用
  同目录临时文件、`sync_all` 与原子替换，Unix 权限为 `0600`。启动时校验文件精确长度、
  校验和、魔数、标志与三项速率范围；有效快照覆盖配置文件中的初始速率与队列设置，
  损坏或越界文件拒绝启动。运行时更新先保存新快照，保存成功后才改变内存策略；
  保存失败向控制请求返回错误，原策略保持不变。未配置该文件时策略只存在于内存。

## 7. 端到端叠加加密（可选）

端点可在 `[interface]` 设置 `overlay-e2e = true`。两端都启用时，在相邻链路会话之上
再建立一组独立的 Noise XX 会话；握手报文和数据报文都装进 `0x11 E2E` 帧，经普通
overlay 路由到达目的节点。端到端握手使用同一身份体系、版本协商、`family_id`、
`network_key` 与能力协商，并要求协商结果包含 `OVERLAY_E2E`。

`E2E` payload 封装的固定头为 40 字节，随后是长度至少为 1 的 body：

```
version(1)=1 | kind(1) | ttl(1) | reserved(1)
| src_node(16) | dst_node(16) | destination_ipv4(4) | body
```

IPv6 目的地址使用 52 字节的 v2 头：

```
version(1)=2 | kind(1) | ttl(1) | reserved(1)
| src_node(16) | dst_node(16) | destination_ipv6(16) | body
```

- `kind=1`：`body` 是端到端握手状态机的数据报（内部仍是 BinCore 握手封装）。
- `kind=2`：`body` 是端到端 `SecureChannel` 输出（会话 ID、64 位计数器与 AEAD 密文），
  明文为完整 IP 包。
- 中间 Core 只根据目的 IP（IPv4 或 IPv6）查路由、确认路由 origin 等于 `dst_node`、
  防立即回环并递减 `ttl`，然后把整个封装转发给下一跳；它没有端到端密钥。
- 目的端校验路由归属、使用 `src_node` 对应端到端通道认证解密并执行防重放；解密后
  必须确认 IP 包目的地址等于封装中的目的 IP，再把 inner TTL / Hop Limit 恢复为
  封装递减后的值，最后执行目的端 ACL 与交付。
- 端到端握手生成新鲜的 Noise 临时密钥并重新派生方向密钥，因此重启后可重新建链，
  不依赖会回退的静态配对密钥。握手未完成时最多排队 16 个包或 64 KiB，超过 10 秒丢弃；
  没有通道时收到数据会触发重新握手。
- 启用端到端加密的节点只发送 `E2E`，目的节点未启用、握手失败或路径中出现不理解
  `E2E` 的旧节点时都不会回退为明文 `DATA`。所有需要转发该流量的 Core 节点都必须
  支持 `0x11`；一侧网络需要兼容旧节点时可关闭该选项，继续使用逐跳加密。
- 中间转发节点看不到 L3 明文，因而不能对经过的 `E2E` 流量执行地址、协议和端口 ACL；
  这些策略必须配置在通信源端和目的端。入站 ACL 的 `peer` 在 `E2E` 模式下表示原始
  加密对端节点，而不是上一跳。

### 7.1 L3 广播/组播洪泛（`FLOOD`）

启用 `[interface] broadcast = true` 或 `multicast = true` 的 Core 节点可以把符合
条件的 L3 IP 包封装为 `0x12 FLOOD` 帧（每条相邻链路仍由各自的 Noise 会话保护）。
该帧不用于逐包多路径分流，也不与 `overlay-e2e` 同时使用。

`FLOOD` payload 固定头为 26 字节，随后是完整 IP 包：

```
origin_node(16) | message_id(8) | ttl(1) | reserved(1)=0 | packet(...)
```

- `origin_node`：原始发起节点 ID；`message_id`：发起节点随机生成的 8 字节去重 ID。
- `ttl`：剩余转发跳数，发起时取 `flood-ttl`（默认 8，范围 `1..=16`）；每跳收到后
  验证地址类型（IPv4 受限/子网定向广播、IPv4/IPv6 组播）、TTL 非零与长度上限。
- 邻居按 `(origin_node, message_id)` 做 30 秒去重（最多 4096 项）；重复帧丢弃并计入
  `flood-duplicate`。通过入站 ACL 后，Core 交付本地 TUN，并在 `ttl > 1` 时把 TTL 减
  一后向除来源邻居与 origin 之外的所有会话转发。关闭对应代理的节点不发起、不交付也
  不转发。
- 出站发起、入站交付与转发前都执行现有 L3 ACL；Service 节点不把洪泛帧交付本地 TUN，
  但可以作为中间节点转发。

### 7.2 Ethernet L2 帧（`ETH_FRAME`）

启用 `[interface] l2-bridge = true` 的 Core 节点可以在协商到 `L2_BRIDGE` 的相邻
链路会话上发送 `0x13 ETH_FRAME`。Service 节点不能启用 L2，该帧也不得与
`overlay-e2e` 同时使用。payload 固定头与 `FLOOD` 相同，共 26 字节：

```
origin_node(16) | message_id(8) | ttl(1) | reserved(1)=0 | ethernet_frame(...)
```

- `ethernet_frame` 为不带 FCS 的 Ethernet II 帧，至少 14 字节；当前最大长度为
  `max(mtu - 22, 576)`，22 字节为 14 字节 Ethernet 头和两层 VLAN 标签预留。
  解析器要求源 MAC 为单播且非全零，支持最多两层 TPID `0x8100` / `0x88a8`；
  超长、截断标签或非法源 MAC 的帧拒绝。
- 每节点按 `(VLAN 栈, MAC)` 维护转发数据库：学习源 MAC 属于收到帧的邻居或本机，
  记录有容量上限、老化时间与 MAC 移动保护。已知单播发往对应邻居或交付本机；广播、
  组播与未知单播交付本机 TAP 后向除来源邻居与 `origin_node` 之外的会话泛洪。
  单播定向转发与泛洪均受 `ttl` 限制，`origin_node` / `message_id` 在 30 秒窗口内
  去重，容量上限 8192。相邻链路会话被移除时必须删除该邻居的全部 VLAN/MAC 表项；
  否则存活会话无法覆盖旧路径，断链期间的未知单播会被错误地定向丢弃。
- IPv4/IPv6 payload 按原 IP 头执行 ACL；ARP 等非 IPv4/IPv6 EtherType 不匹配
  具体协议规则，仅当默认 ACL 策略为 `Allow` 时放行，否则丢弃。出站、入站及转发前
  均检查 ACL，ACL 不符的帧不学习、不交付也不转发。
- 当前 L2 帧不使用 `multipath` 的逐流路径分流：未知/广播/组播始终泛洪，已知单播
  可携带源 VLAN/MAC 流哈希进入现有路径选择。L2 与 `overlay-e2e` 互斥，因为后者
  的中间节点不读取内层 MAC/ARP 信息且无法执行逐跳 L2 ACL。

### 7.3 签名发现与节点交换

LAN 信标与 peer exchange 复用签名节点记录。记录 body 至少 76 字节，后接候选列表
和 64 字节 Ed25519 签名：

```
network_id(16) | node_id(16) | ed25519_public(32) | seq(8) | ttl_secs(4)
| candidates(...) | signature(64)
```

- `candidates` 使用 `bincore-punch` 的候选编码，最多 32 项；`seq` 与 `ttl_secs`
  均为无符号大端整数。签名内容为
  `"bincore-register-v1" || body`，其中 `body` 不包含最后的 64 字节签名。
  验证必须同时检查 Ed25519 签名和 `node_id` 与 `ed25519_public` 的 BLAKE3 截断
  绑定。普通候选 kind 固定为 `1=Host`、`2=ServerReflexive`、
  `3=PeerReflexive`、`4=Relay`；不得复用这些记录携带 QUIC 端点。
- LAN 信标直接发送在主 UDP 监听端口，目标为 `224.0.0.251:<port>` 和
  `255.255.255.255:<port>`：

  ```
  "BCDN"(4) | version(1)=1 | beacon_mac(16) | signed_peer_record(...)
  ```

  `beacon_mac` 为 `blake3_keyed(network_key, "BCDN" || 0x01 ||
  signed_peer_record)` 的前 16 字节。接收方先做常数时间 MAC 比较，再验证
  `SignedPeerRecord`、network ID、非自身 NodeId 与 TTL；合格记录默认最多保留
  256 项，并将来源地址作为观察到的候选。P2P 模式下默认启用，信标周期为 5 秒，
  可自动向记录中的候选发起握手，不要求协调服务器或预设 peers。配置了上一代
  `network_key` 时，发送方为每条候选密钥各发一份相同签名记录的信标，接收方按
  当前主密钥优先逐项验证 MAC；记录中的 `network_id` 仍取显式固定值。
- `0x34 PEER_EXCHANGE` 只在双方相邻会话能力交集包含 `PEER_EXCHANGE` 时使用，
  外层受该会话 Noise AEAD 保护。payload 为：

  ```
  count(2, 大端) | [record_len(2, 大端) | signed_peer_record(...)] * count
  ```

  `count` 范围为 1..=8，每条 `record_len` 范围为 1..=2048，总长度不超过
  `MAX_FRAME_PAYLOAD`。发送方按稳定 NodeId 顺序选取本机及未过期目录记录并排除
  目标 peer；接收方按发送者至少间隔 2 秒处理一批，逐条重新验签并检查 network
  ID、TTL、序列号不回退及目录容量，再对每条合格新记录的候选地址发起连接（最多
  4 个）。
  协调服务器或静态 peers 学到的记录进入同一目录。
- QUIC 端点使用独立记录，不进入上述 `SignedPeerRecord`：

  ```
  network_id(16) | node_id(16) | ed25519_public(32) | seq(8) | ttl_secs(4)
  | count(2) | [family(1) | address | port(2)] * count | signature(64)
  ```

  `count` 范围为 1..=16；`family=4` 时 `address` 为 4 字节，`family=6` 时为 16
  字节，单条编码记录不超过 512 字节。签名内容为
  `"bincore-quic-endpoint-v1" || body`，`body` 为签名前的全部字段。验证同时检查
  Ed25519 签名、NodeId/公钥绑定、network ID、TTL 与独立序列号（不与该节点普通
  记录序列号混用），目录默认最多保存 256 个 peer 的端点。
- `BCQX` v1 是独立 LAN 信标：

  ```
  "BCQX"(4) | version(1)=1 | beacon_mac(16) | signed_quic_endpoint_record(...)
  ```

  `beacon_mac` 与 `BCDN` 算法相同，计算
  `blake3_keyed(network_key, "BCQX" || 0x01 || record)` 的前 16 字节。旧节点只
  识别 `BCDN`，会忽略该 datagram；新节点验 MAC 与签名后只更新 QUIC 端点目录，
  不从该报文学习主 UDP 候选。滚动换钥时与 `BCDN` 一样为每条候选密钥各发一份，
  并逐项验证。
- `0x35 PEER_QUIC_EXCHANGE` 只在已建立相邻会话且交集含 `PEER_QUIC_EXCHANGE`
  （bit11）时使用，外层由 Noise AEAD 保护。payload 与 `0x34` 采用相同批编码
  `count(2) | [record_len(2) | signed_quic_endpoint_record] * count`，每批
  1..=8 条，每条 1..=512 字节。接收端按发送者至少间隔 2 秒处理，逐条验签并检查
  network ID、TTL、序列号不回退与目录容量；转发方只向同样协商 bit11 的相邻会话
  发送该扩展。
- 该机制只做最终一致的、有界记录传播，没有投票、选主、共识、冲突仲裁或强一致
  目录。跨 NAT 的可达性仍取决于签名记录中的候选、静态引导或中继。

### 7.4 节点间 QUIC 数据面

- 该能力使用标准 QUIC v1、TLS 1.3 与 ALPN `bincore-peer-quic/1`。监听端需配置
  `peer-quic-listen` 及 `peer-quic-cert-file` / `peer-quic-key-file`，端口必须
  不同于主 UDP `listen`；出站端可用 `peer-quic-peers = 主UDP地址=QUIC地址` 提供
  静态覆盖，或在 P2P 模式下启用监听及 `peer-exchange`/`lan-discovery`，通过
  第 7.3 节的签名扩展动态发现端点。
  `peer-quic-ca-file` 与 `peer-quic-server-pin` 二选一用于校验远端证书。默认
  TLS 主机名/SNI 为 `bincore-peer`，可用 `peer-quic-server-name` 覆盖。QUIC
  使用 BBR 与 DMTU 发现。
- 一条 QUIC 连接每个方向使用一条单向流。每条消息编码为

  ```
  payload_len(4, 大端) | encrypted_packet(payload_len)
  ```

  其中 `encrypted_packet` 是完整的 `BCDA | session_id | counter | ciphertext`
  密文包，而不是明文 Frame。`payload_len` 范围为 12..=65535；QUIC stream 分片
  不是 BinCore 消息边界，接收端必须按长度完整重组一条 `BCDA` 包后再交给
  `NodeState`。
- 仅已建立相邻 Noise 会话、直连路径且双方协商 `PEER_QUIC` 的 `0x10 DATA`、
  `kind=2 E2E Data`、`0x12 FLOOD`、`0x13 ETH_FRAME` 可作为候选。握手、
  PING/PONG、路由、信令、LAN 信标（含 QUIC 端点扩展）、peer exchange、QUIC
  端点交换、`CANDIDATE_EXCHANGE`、`PROBE*`、中继信封和非直连路径都不进入该
  通道。QUIC 不改变这些帧的语义或多路径选择结果。
- 入站 `BCDA` 包先由 8 字节 `session_id` 找回该会话已记录的主 UDP 直连地址；
  通过 Noise AEAD、防重放和 Frame 解码后才把外层 QUIC 对端地址绑定为该会话的
  QUIC 地址。未经认证的包、错误会话或篡改包不得更新外层地址映射或路径表；入站
  数据始终按主 UDP 直连路径计费，不把 QUIC 临时端口学成主链路候选。
- QUIC 不可用、TLS/QUIC 握手失败、队列不可用或连接关闭时回退主 UDP。动态端点
  只由支持 bit11 的节点经 `0x35 PEER_QUIC_EXCHANGE` / `BCQX` 宣告；旧
  `SignedPeerRecord` 与 `0x34 PEER_EXCHANGE` 的候选编码不变，保证旧节点普通 UDP
  发现不受影响。动态地址在用于拨号前仍须通过上述 TLS CA/pin 校验；协议没有把
  TLS 证书身份额外绑定到 Noise NodeId，节点身份/业务加密与 QUIC TLS 校验分别
  执行。NAT 后的监听端口仍需可达宣告地址、端口映射或其他已验证路径。

### 7.5 多路径流选择（`multipath`）

`multipath` 不引入新的线格式或消息类型，复用现有 `PING`/`PONG` 探测与 `DATA`、
`E2E Data`、`FLOOD`、`ETH_FRAME` 帧；其中 L2 的广播、组播与未知单播仍按泛洪
语义复制到各邻居，不对同一 peer 的路径做逐包分流。客户端在
`[interface] multipath = true` 时为每个 peer 在
最多 `multipath-max-paths` 条健康路径（直连、中继或不同服务器路径）中，依据 IP
五元组流哈希（`overlay-e2e` 下使用源/目的节点与目的 IP 的稳定哈希）与路径质量权重
做加权 rendezvous 选择；同一流在路径健康期间保持粘性，不同流可分散，控制帧始终走
当前最佳路径。该机制不做逐包轮询或跨路径乱序重组，默认关闭。

### 7.6 节点撤销名单（`REVOCATION`）

- `0x36 REVOCATION` 只在双方相邻会话交集包含 bit12 时处理，外层仍由该会话的
  Noise AEAD 保护。payload 是下方完整签名二进制信封；不接受空值、截断、额外字节
  或非规范列表。磁盘上的 `revocation-file` 则使用同一信封的十六进制文本编码。接收方
  在应用前始终以本地固定的管理员 Ed25519 公钥及密钥代次重新验签，不因发送方已认证
  而跳过。
- 当前 `format=2` 的二进制 body 为：

  ```
  "BCRV"(4) | format(1)=2 | flags(1)=0 | reserved(2)=0
  | network_id(16) | authority_epoch(8) | sequence(8) | issued_at(8) | count(2)
  | [node_id(16)] * count
  ```

  `authority_epoch` 和 `sequence` 都必须非零；`count` 为 `0..=2048`；NodeId 按无符号
  16 字节字典序严格递增，重复项和乱序项都拒绝。`count=0` 是管理员显式签名的完整
  空名单，只能以单调顺序更高的名单清空旧状态，不是缺省或未初始化值。`issued_at` 是
  管理员提供的 Unix 秒，用于审计与运维排序，不代替代次和序列。完整信封为
  `body | authority_public_key(32) | ed25519_signature(64)`，签名对象严格是 body；
  `authority_public_key` 还必须等于节点所配置的信任根。network ID 必须等于当前
  网络。单份 `format=2` 信封最大 32914 字节，小于 `MAX_FRAME_PAYLOAD`。
- 节点可固定最多 8 组互不重复的 `(authority_epoch, public_key)`。信封内公钥和代次
  必须精确匹配其中一组，签名还须由该公钥通过 Ed25519 严格验证。为兼容已签发的旧
  格式，format=1 的 body 仍被接受；它没有显式代次字段，等价于 `authority_epoch=1`，
  其 `count` 紧跟在 `issued_at` 后。新签名只输出格式 2。
- 当前状态没有名单时接受第一个验签通过的名单；已有名单时只接受
  `(authority_epoch, sequence)` 字典序严格更大的名单，同级或旧级不改变状态也不转发。
  因此启用代次 2 后，被替换但仍留在过渡信任集合中的代次 1 钥匙无法用任意高序列
  覆盖代次 2。更新是完整快照，恢复节点也必须签发省略它的更高顺序完整名单；没有
  未签名的增量撤销或恢复。
- 配置 `revocation-state-file` 时，节点把启动选择结果和每次接受的新签名信封原子写入
  该文件。启动同时读取配置文件和持久文件，分别验签后选择顺序更高者；两者顺序相同
  但签名信封字节不同则视为管理员重复使用同一代次与序列签发冲突，节点拒绝启动。
  持久文件损坏也拒绝启动。客户端节点的该机制只保护单机重启不回退；离线节点仍须在
  恢复联网前获得同一或更新的受控配置分发。
- 接受更新后立即拆除名单内 NodeId 的既有主会话、待完成握手和端到端通道，删除其
  QUIC 认证映射、发现目录记录、LSDB 原项与经过它的派生路由、L2 MAC 表项、洪泛
  去重状态以及中继整形任务。后续 Hello 声明、Noise 最终认证、数据帧、发现目录
  导入和拨号都按撤销集合拒绝；Route Announce、Peer Exchange、FLOOD、ETH_FRAME
  和 E2E 帧的受信来源/目标也再次检查，防止旧状态重新导入。名单通过仍存在的
  已认证 bit12 会话向其他对端传播。被撤销节点无法收到后续名单更新，因此隔离它
  依赖每个执行节点具有相同的信任根并执行更新，而不是依赖被撤销者合作。
- `bincored` 的 `[server] revocation-authority` 同样固定最多 8 把不同代次的本地
  Ed25519 公钥。它可只配置信任根，再通过本机控制面 `apply-revocation PATH` 或 v3
  对等服务器热加载签名名单；可分别配置 `revocation-file` 或
  `revocation-state-file`，文件每行保存一个十六进制完整信封，合并后最多 256 份，
  网络范围取自名单自身的 `network_id`。启动时分别验签并按网络合并，同顺序不同签名内容、损坏文件或超过
  数量上限均拒绝服务启动。接受新状态前若配置持久文件，服务器先经同目录临时文件和
  `sync_all` 原子替换；写入失败使控制请求或集群同步报错，且不发布新内存状态。
- 服务器撤销状态按 `network_id` 隔离并应用到所有入口。UDP 注册、注册表持久化恢复
  与集群副本导入拒绝被撤销节点；查询、列表、副本导出与持久化导出过滤该节点；UDP
  中继检查源和目标，TLS/WSS/WS 在身份认证通过后、注册连接前检查，并在入站和出站
  转发前再次检查。名单接受后立即删除该网络的被撤销注册记录并关闭仍匹配的活动连接，
  随后到达的注册或中继尝试继续被拒绝。v3 集群只提供签名名单传输；信任根、持久化
  与应用结果均由接收服务器本地决定，v1/v2 降级不提供这一同步。

### 7.7 标准 WireGuard 边缘入口

- WireGuard 是 Core 网关在独立 UDP 端口提供的标准 L3 边缘协议，不复用 BinCore 主
  UDP 端口，也不进入 `BINC` Hello、版本或能力协商。它不新增 BinCore 消息类型或能力
  位；其他原生节点只通过现有 LSA 前缀路由把目标 IP 包发给网关，因此不要求它们实现
  WireGuard。
- 线格式遵循 WireGuard v1：消息类型为 little-endian `1` initiation（148 字节）、
  `2` response（92 字节）、`3` Cookie Reply（64 字节）和 `4` transport。握手名称为
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`，identifier 为
  `WireGuard v1 zx2c4 Jason@zx2c4.com`；使用 BLAKE2s keyed hashing/HMAC、KDF1/2/3、
  X25519、TAI64N 单调时间戳、`mac1----` 与 `cookie--` keyed BLAKE2s、XChaCha20-
  Poly1305 Cookie Reply 和可选 32 字节 PSK。
- transport 头为 `type=4(4) | receiver_index(4) | counter(8)`，均为 little-endian；
  nonce 是 4 个零字节后接 8 字节 little-endian counter，body 为
  ChaCha20-Poly1305 密文和 16 字节 tag。明文按 16 字节倍数补零，接收方必须先按
  IPv4 total length 或 IPv6 payload length 验证并剥离填充，再检查源地址属于该
  peer 的静态 `allowed-ips`、长度不超过网关 MTU 和执行 ACL。空明文只表示 keepalive。
  每会话使用 2048 位重放窗口；counter 在认证成功后进入窗口。
- 网关对每个 WireGuard peer 独立保存静态公钥、可选 PSK、允许前缀、观察到或配置的
  endpoint 与会话计数。`allowed-ips` 禁止 `/0`、peer 内外重叠以及与本机虚拟地址、
  `subnet-proxy`/`subnet-proxy-v6` 重叠。它们是该 peer 拥有的路由前缀：网关把全部
  前缀发布进本地 LSA，其他 BinCore 节点经网关转发；网关发出的目标包优先匹配本机
  WireGuard peer，再从独立 UDP actor 加密发送。
- WireGuard peer 不是 BinCore NodeId，不参与原生握手、注册表、节点撤销名单或共享
  `network_key`；跨 BinCore 路径时由网关使用自己的原生节点身份和会话，配置
  `overlay-e2e` 时也以网关为端到端端点。网关对另一个 WireGuard peer 或另一原生节点
  转发时递减 TTL；目的为本地 TUN 时不递减。边缘 peer 的准入和撤销由静态公钥配置
  管理，没有在线注册或使用者 ID 绑定；入口当前只做 L3，不桥接广播域。

## 8. 兼容性纪律

- 未知非关键消息类型/非关键 TLV：忽略。
- 未知关键消息类型/关键 TLV：拒绝并记录原因。
- 会话建立后版本固定；数据面按协商版本解释。
- 新可选能力通过能力位协商；未启用或没有共同能力的节点不能静默降级使用该能力。
