# BinCore

[![Apache License 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![GitHub](https://img.shields.io/badge/GitHub-houdun--binge%2FBinCore-181717?logo=github)](https://github.com/houdun-binge/BinCore)
[![Gitee](https://img.shields.io/badge/Gitee-Ru__Liu%2Fbin--core-C71D23?logo=gitee)](https://gitee.com/Ru_Liu/bin-core)

BinCore 是一个**完全自研、Windows 优先、P2P 优先**的加密内网穿透与异地组网内核，使用 Rust 实现。项目不基于 EasyTier，包含服务器端内核 `bincored` 与客户端/服务节点内核 `bincore`；只有相同 `family_id` 且能协商出公共协议版本的 BinCore 节点才能原生组网。

当前版本：**b1.0.0**。目标规模为几台到几十台设备，适合远程办公、异地访问 NAS/服务器、联机游戏、物联网设备互联与受限网络接入。当前通过了仓库内自动化、内存驱动、模拟 NAT/弱网与本机真实 TLS/QUIC 回归，但尚未完成独立安全审计和全部真实网络验收，见[上线边界](docs/deployment.md#8-上线门槛)。

**先选路线：** Windows 下载或构建发布包后，从下文[快速开始](#快速开始)完成三节点组网；需要访问 HTTP/SSH/数据库等具体服务时，看[组网完成后如何使用](#组网完成后如何使用)；部署为长期运行前看 [部署与升级](https://github.com/houdun-binge/BinCore/wiki/部署与升级)。命令字段拿不准时查 [命令与日常操作参考](https://github.com/houdun-binge/BinCore/wiki/命令与日常操作参考)，遇到失败按[故障排查](https://github.com/houdun-binge/BinCore/wiki/故障排查)定位。

## 核心能力

| 方向 | 能力 |
| --- | --- |
| P2P 优先 | 局域网/公网直连优先于中继；STUN、候选交换、UDP 同时打洞、TCP simultaneous open、IPv6 双栈直连、UPnP IGD、NAT-PMP，失败自动回退中继 |
| 自动发现 | 静态 `peers`、多个协调服务器、签名 LAN 信标、已认证会话内 peer exchange；支持无协调服务器的同广播域或已连通邻居组网 |
| 智能路由与高可用 | 签名 LSA、LSDB、Dijkstra、最长前缀路由、子网代理；RTT/健康评分、路径冷却与切换、可选流级多路径分担 |
| 受限网络中继 | UDP 盲中继、TLS 1.3、WSS、HTTP/2 Extended CONNECT、HTTP/3 WebSocket、HTTP/1.1 POST 轮询、可信反向代理 WebSocket 回源 |
| 多服务器与集群 | 客户端多候选择优、RTT EWMA、区域偏好和故障切换；服务器反熵同步签名注册表/撤销名单、跨服务器中继；Raft 选举、持久状态、联合成员变更与自动成员发现 |
| 安全与身份 | Ed25519 长期身份、X25519/Noise XX 握手、ChaCha20-Poly1305、防重放、默认 900 秒密钥轮换、ACL、可选 `overlay-e2e` 端到端叠加加密、签名撤销名单、共享网络密钥滚动轮换 |
| TCP 加速代理 | 自研 ARQ（默认）、标准 KCP（拥塞控制、pacing、可选 XOR FEC、PMTU）、标准 QUIC v1（TLS 1.3、BBR、多流、流控、DPLPMTUD） |
| 非 P2P 流量治理 | `p2p = false` 时提供双向流量统计、令牌桶、有界 FIFO 整形；服务端支持全局/逐节点/逐网络限速及可选公平队列。默认 P2P 直连不受限速影响 |
| L2/L3 能力 | IPv4 与可选 IPv6 overlay、L3 广播/组播代理；Windows TAP-Windows6 上的 Ethernet II/VLAN/ARP L2 桥接、MAC 学习与泛洪去重 |
| WireGuard 接入 | Core 网关在独立 UDP 端口接受标准 WireGuard v1 客户端，以 L3 边缘主机身份进入现有路由、ACL、P2P/中继与加密 overlay |
| 节点角色与运维 | Core 与无需管理员权限的 Service 角色；Windows 命名管道/Unix socket 控制面、Windows 服务与失败回滚升级、Linux systemd、部署预检、SHA-256 发布清单与验收脚本 |

更完整的实现说明见[架构设计](docs/architecture.md)与[使用手册](docs/user-guide.md)。

## 快速开始

以下是最小 Windows 三节点示例。`bincored` 运行在公网或有固定可达地址的服务器，两台 Core 客户端运行在不同主机上。实际部署请把示例地址替换为你的地址。

开始前请确认：

- 发布归档已解压；下文命令假设二进制约在 `PATH` 中，或你已经进入 `bin` 目录。若使用仓库构建产物，对应文件在 `target\release\` 或 `target\debug\`。
- 已准备与 Windows 架构匹配的 `wintun.dll`。Core 客户端需要它；服务器和 Service 节点不需要。
- 示例中的 `203.0.113.10`、`203.0.113.20` 和 `10.144.0.0/16` 都是文档保留值，必须换成自己的可达地址和不冲突网段。
- 每个节点使用不同主机、不同 `virtual-ip`、不同 `identity.key`；只有 `network.key` 在同一个网络内共享。

### 1. 启动服务器端内核

`bincored.conf`：

```ini
[bincore]
format = 1

[server]
listen = 0.0.0.0:51820

[control]
pipe = bincore-relay
```

```powershell
bincored.exe check --config bincored.conf
bincored.exe --config bincored.conf
```

防火墙至少放行 UDP `51820`。若只在 Linux 上运行服务器，请参考[Linux 部署](docs/user-guide.md#1-服务器端内核)与[部署与升级](docs/deployment.md)。

### 2. 准备共享网络密钥与节点身份

在第一台客户端生成两份密钥：

```powershell
bincore.exe keygen --identity identity.key --network network.key
```

把 `network.key` 安全复制给其他节点；每台设备必须生成并使用独立的 `identity.key`，不能共享节点私钥。

### 3. 启动 Core 客户端

第一台客户端的 `client.conf`：

```ini
[bincore]
format = 1

[interface]
mode = core
identity-file = identity.key
network-file = network.key
virtual-ip = 10.144.0.2
netmask = 255.255.0.0
listen = 0.0.0.0:51820
rendezvous = 203.0.113.10:51820

[control]
pipe = bincore-home
```

将 `rendezvous` 的地址替换为服务器公网地址，并以管理员终端执行：

```powershell
bincore.exe check --config client.conf
bincore.exe run --config client.conf
```

第二台设备使用同一份 `network.key`、不同的 `identity.key` 和不同的 `virtual-ip`（例如 `10.144.0.3`）。Core 模式需要 Windows 管理员权限、自行提供的架构匹配 `wintun.dll`，以及可用的 Wintun 驱动环境。发布包默认不附带驱动。

常用状态检查：

```powershell
bincore.exe control --pipe bincore-home status
bincore.exe control --pipe bincore-home peers
bincore.exe control --pipe bincore-home routes
bincore.exe control --pipe bincore-home traffic
bincored.exe control --pipe bincore-relay status
```

在两台客户端分别核对以下结果，再继续配置业务：

| 检查项 | 应看到什么 | 不正常时先查 |
| --- | --- | --- |
| `status` | `role: core`、预期 `virtual-ip`、`network-key-count: 1`，协调地址有 RTT 或已显示健康候选 | 地址/密钥、本机 UDP 出站、防火墙 |
| `peers` | 另一台客户端的 `NodeId`；握手和数据转发后出现会话或路径计数 | 两端 `network-id` 是否相同、协调服务器是否有注册记录 |
| `routes` | 对端虚拟地址或配置的 `subnet-proxy` 前缀 | 对端是否完成发现、路由是否仍在计算 |
| `ping 10.144.0.3` | 从 A 能收到 B 的回复；反向也应通过 | TUN/Wintun、系统路由、Windows 防火墙和 ACL |
| `traffic` | 发送/接收计数随 ping 或实际流量增长 | 是否有数据进入正确实例、管道是否对应 |

`status`、`peers` 和 `traffic` 是排错基线；如果状态正常但业务不通，不要反复改密钥，优先检查业务监听地址、端口、主机防火墙、ACL 和代理白名单。

## 组网完成后如何使用

overlay 虚拟 IP 是 BinCore 新建的三层网络，不等同于任一节点的物理局域网。下面的 Core A 指发起访问的一端，Core B 指被访问的一端。

### 访问对端主机上的服务

如果应用已经在 Core B 监听 `0.0.0.0:8080` 或 `10.144.0.3:8080`，Core A 直接访问 `http://10.144.0.3:8080` 即可；不需要先做端口转发。若应用只监听 `127.0.0.1`，或者你不希望目标服务直接绑定 overlay 地址，改用 BinCore TCP 代理。

例如在 Core B 暴露本机 SSH，只允许拨号 `127.0.0.1:22`：

```ini
# Core B 的 client.conf，追加到原配置
[proxy]
exit-listen = 10.144.0.3:41000
exit-allow = 127.0.0.1:22
```

在 Core A 创建到该出口的本地入口：

```ini
# Core A 的 client.conf，追加到原配置
[proxy.entry.b-ssh]
listen = 127.0.0.1:2222
remote = 10.144.0.3:41000
target = 127.0.0.1:22
```

两端都执行 `check` 并重启后，在 Core A 运行 `ssh -p 2222 YOUR_USER@127.0.0.1`，把 `YOUR_USER` 换成 Core B 上允许登录的用户名。这里的 `remote` 是 Core B 的 overlay 地址和代理出口端口，`target` 是 Core B 实际拨号的本机目标；`exit-allow` 必须精确允许该目标。只暴露 SSH、数据库等必要端口，不要把管理服务直接监听在公网。完整命令、Service 节点、KCP/QUIC 变体见 [Wiki：访问对方主机上的服务](wiki/典型场景与操作.md#1-访问对方主机上的服务)。

### 访问对端所在局域网

若 Core B 能访问站点 B 的 `192.168.50.0/24`，在 Core B 的 `[interface]` 增加：

```ini
subnet-proxy = 192.168.50.0/24
```

重启 Core B，在 Core A 用 `bincore.exe control --pipe bincore-home routes` 确认学习到该前缀，再执行 `ping 192.168.50.20`。目标主机和站点路由器还必须具备回到 Core B 的路径，必要时在站点侧配置静态路由或 NAT；`subnet-proxy` 不会自动修改目标主机网关、DNS 或上游路由器。步骤和前提见 [Wiki：访问对方局域网子网](wiki/典型场景与操作.md#2-访问对方局域网子网)。

### 接入后常用操作

| 我想…… | 应查看 | 主要做法 |
| --- | --- | --- |
| 不创建 TUN 的被访问端 | [Service 节点](wiki/典型场景与操作.md#3-非特权-service-节点与-tcp-代理) | 被访问端用 `mode = service` 和 `bincore service --config ...`，访问端仍用 Core 入口 |
| 在弱网下自动重传和拥塞控制 | [TCP 代理](wiki/典型场景与操作.md#4-kcp-与-quic-tcp-代理) | 入口设置 `protocol = kcp` 或 `quic`，出口配置对应 `kcp-listen`/`quic-listen` |
| 让标准 WireGuard 客户端接入 | [WireGuard L3 边缘接入](wiki/典型场景与操作.md#5-wireguard-l3-边缘接入) | Core 网关配置 `[wireguard]` 和静态 peer；客户端连接网关独立 UDP 端口 |
| UDP 不通，只有 TCP/443 可用 | [多服务器与受限网络中继](wiki/典型场景与操作.md#7-多服务器与受限网络中继) | 服务端开启 TLS/WSS/H2/轮询入口，客户端配置相应 `*-relay` 与证书校验 |
| 强制只走中继并限制速率 | [强制非 P2P 与流量控制](wiki/典型场景与操作.md#6-强制非-p2p-与流量控制) | 设置 `p2p = false`、至少一个中继，再配客户端速率或服务端策略 |
| 按来源、目的和端口限制访问 | [ACL 访问控制](wiki/典型场景与操作.md#8-acl-访问控制) | 从 `default = deny` 开始逐条放行，并用实际业务验证收发两个方向 |
| 把节点安装成 Windows 系统服务 | [Windows 服务](wiki/典型场景与操作.md#11-windows-服务安装与原位升级) | 先 `check`，再对新二进制执行 `service-install`，通过 `service-status` 验收 |

完整配置、静态直连、多服务器、TLS/WSS/H2/H3/轮询中继、KCP/QUIC 代理、WireGuard、L2、撤销与密钥轮换请从 [GitHub Wiki 首页](https://github.com/houdun-binge/BinCore/wiki/首页)、[Gitee Wiki 首页](https://gitee.com/Ru_Liu/bin-core/wikis/首页)、[Gitee 版 Wiki 源文件](wiki/首页.md)或[使用手册](docs/user-guide.md)进入。

## 运行模式

| 模式 | 配置 | 行为 |
| --- | --- | --- |
| P2P 优先（默认） | `p2p = true` | 优先直连，失败自动切换中继；直连与 P2P 模式不应用非 P2P 限速与整形 |
| 强制非 P2P | `p2p = false` | 不发布直连候选、不打洞并拒绝直连，只允许配置的 UDP/TLS/WSS/H2/H3/轮询中继；启用流量统计与可配置限速/队列 |
| Service 节点 | `mode = service` | 普通用户可运行，不创建 TUN、不写系统路由，不能发起出站访问，只作为被访问端；不可使用 L2、TCP 打洞或 WireGuard 入口 |

## 文档导航

| 文档 | 内容 |
| --- | --- |
| [GitHub Wiki](https://github.com/houdun-binge/BinCore/wiki/首页) | GitHub 上的完整中文使用文档，含快速开始、典型场景、命令参考、配置、网络、部署、安全、测试和排障 |
| [Gitee Wiki](https://gitee.com/Ru_Liu/bin-core/wikis/首页) | Gitee 镜像同步的在线 Wiki；Gitee 版源文件保存在 [wiki/首页.md](wiki/首页.md) |
| [Gitee 版 Wiki 源文件](wiki/首页.md) | 可离线阅读和通过 Pull Request 修改的 Markdown 文档 |
| [使用手册](docs/user-guide.md) | 完整配置块、命令、代理、WireGuard、L2、撤销、密钥轮换、控制面及全部基准测试命令 |
| [架构设计](docs/architecture.md) | 分层与 crate、数据面、P2P/中继、多路径、集群、L2、WireGuard、安全模型与里程碑 |
| [协议规范](docs/protocol.md) | `BINC` family、协商、Noise 握手、帧格式、代理、受限网络中继、集群共识、E2E、L2、WireGuard 与兼容性纪律 |
| [部署与升级](docs/deployment.md) | 发布包完整性、目录权限、预检、Windows 服务升级回滚、Linux 升级、备份恢复、共享网络密钥轮换与上线门槛 |

## 构建与测试

获取源码：

```bash
git clone https://github.com/houdun-binge/BinCore.git
cd BinCore
```

也可以从仓库页面选择 **Code → Local → SSH** 克隆。

Windows x64 使用仓库固定工具链，见 `rust-toolchain.toml` 与 `.cargo/config.toml`。首次构建或更新工具链后执行：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/bootstrap-lld.ps1
cargo build --offline --bins
cargo test --offline --workspace --all-targets
```

依赖未缓存时去掉 `--offline`。Linux 上单独构建服务器端内核：

```bash
RUSTUP_TOOLCHAIN=stable cargo build --release --locked -p bincore-server --bin bincored
```

生成并验收 Windows release 归档：

```powershell
.\scripts\build-release.ps1 -Offline
.\scripts\verify-release.ps1 -ReleaseDirectory .\dist\BinCore-b1.0.0-x86_64-pc-windows-gnu
```

`verify-release.ps1` 校验清单、文件大小与逐文件 SHA-256，并执行 `--version`/`--help` 烟雾检查。哈希仅提供完整性，不等同于 Authenticode 发布者身份；正式分发前仍需使用受控组织证书签名。

默认自动化回归之外，仓库还提供公网中继、本机 NAT 模拟、L2/发现/QUIC、弱网、延迟、轮询/H2/H3、Raft 进程级故障切换和 WireGuard 互操作测试。测试环境变量与逐条命令见[使用手册](docs/user-guide.md)或 Wiki 的[测试与性能](https://github.com/houdun-binge/BinCore/wiki/测试与性能)。

## 安全与上线边界

- 默认是逐跳加密；启用 `overlay-e2e` 后中间 Core 只能看到密文与必要的路由元数据，但要求路径上的节点均支持 `E2E`，且与 L2/广播组播及中间节点 L3 ACL 存在互斥或限制。
- `network.key` 是共享组网密钥，不能替代节点独立私钥；ACL 默认全部允许，`overlay-e2e` 默认关闭，部署时应按最小权限配置。
- 撤销名单、管理员密钥代次轮换、共享网络密钥两代滚动轮换和可选状态持久化均已实现；它们不是高可用撤销签发服务、硬件密钥托管或完整密钥生命周期系统。
- 当前未完成独立密码学、渗透与供应链审计；未在真实 CDN/WAF 上验证全部受限网络中继；未完成两台真实 Windows 主机的 Wintun/TAP-Windows6 与 SCM 升级回滚实网验收；真实复杂公网弱网与对称 NAT 的长期基线仍待补充。
- 原生组网仍限定兼容 BinCore 节点；WireGuard 是 Core 上的静态 L3 边缘入口，使用者 ID/数据库准入与自动密钥发放尚未实现。

因此 b1.0.0 适合测试网、内部试点和受控环境验证，不应在补齐上述外部验收与独立审计前宣称已完成生产级安全认证。

## 开源许可

BinCore 采用 [Apache License 2.0](LICENSE) 开源，允许在遵守许可证条款的前提下使用、修改、分发和商业使用。分发源码或衍生作品时应保留许可证及相关版权、商标和归属声明，修改过的文件需作出显著说明，并按许可证的免责声明承担自担风险责任。许可证全文以仓库根目录的 [`LICENSE`](LICENSE) 为准；第三方依赖分别遵循其自身许可证。

## 参与贡献

欢迎通过 [GitHub Issues](https://github.com/houdun-binge/BinCore/issues) 提交问题，或提交经过验证的代码与文档 Pull Request。提交前请运行相关测试与 `check` 预检，保持协议兼容性纪律，不在配置、日志、测试或提交记录中写入真实服务器地址、密码、私钥、Token 或用户数据。Gitee 版 Wiki 各页面的源文件位于 [`wiki/`](wiki/首页.md)，GitHub Wiki 页面则在独立 Wiki 仓库维护。
