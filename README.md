<h1 align="center">BinCore</h1>

<p align="center"><b>完全自研 · Windows 优先 · P2P 优先的加密内网穿透与异地组网内核</b></p>

<p align="center"><sub>Self-developed, Windows-first, P2P-first encrypted mesh networking core in Rust — not based on EasyTier.</sub></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/houdun-binge/BinCore?color=blue" alt="License"></a>
  <a href="https://github.com/houdun-binge/BinCore/releases"><img src="https://img.shields.io/badge/version-b1.0.0-orange" alt="Version"></a>
  <a href="https://github.com/houdun-binge/BinCore/stargazers"><img src="https://img.shields.io/github/stars/houdun-binge/BinCore?style=flat&logo=github" alt="GitHub Stars"></a>
  <a href="https://github.com/houdun-binge/BinCore/network/members"><img src="https://img.shields.io/github/forks/houdun-binge/BinCore?style=flat&logo=github" alt="GitHub Forks"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/language-Rust-orange?logo=rust" alt="Rust"></a>
</p>

<p align="center">
  <a href="#30-秒认识-bincore">30 秒认识</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="https://github.com/houdun-binge/BinCore/wiki/首页"><b>GitHub Wiki</b></a> ·
  <a href="https://github.com/houdun-binge/BinCore/issues">Issues</a> ·
  <a href="#开源许可">Apache-2.0</a>
</p>

> [!WARNING]
> **b1.0.0 · 受控试点版。** BinCore 已通过自动化回归、NAT/弱网模拟与本机真实 TLS/QUIC 回归，但**尚未完成独立安全审计、真实双机 Windows 驱动验收与长期公网弱网验收**。当前适合测试网、内部试点与受控环境，不应视为已完成生产安全认证的成品。

## 目录

- [30 秒认识 BinCore](#30-秒认识-bincore)
- [架构一览](#架构一览)
- [核心能力](#核心能力)
- [最新更新](#最新更新)
- [快速开始](#快速开始)
- [组网完成后如何使用](#组网完成后如何使用)
- [运行模式](#运行模式)
- [安全边界与上线门槛](#安全边界与上线门槛)
- [构建与测试](#构建与测试)
- [文档地图](#文档地图)
- [参与贡献](#参与贡献)
- [开源许可](#开源许可)

## 30 秒认识 BinCore

**一句话：** BinCore 让位于不同网络里的主机通过一个虚拟三层网络互相访问；能打洞就 P2P 直连，打不通就自动回退中继。

| 维度 | 说明 |
| --- | --- |
| 它是什么 | 自研加密内网穿透与异地组网内核，包含 `bincored` 服务器端与 `bincore` 客户端 / Service 角色 |
| 它不是什么 | 不是 EasyTier 的封装或分支；不是已通过独立安全审计的生产成品；不是账号制 SaaS |
| 技术栈 | Rust；Windows 桌面客户端使用 TUN / TAP-Windows6；Linux 可单独运行 `bincored` |
| 网络模型 | 默认 P2P 优先，失败自动回退 UDP / TLS / WSS / H2 / H3 / 轮询中继；可强制非 P2P 并限速 |
| 目标规模 | 几台到几十台设备的受控网络、远程办公、异地访问 NAS/服务器、联机游戏与物联网接入 |
| 当前版本 | **b1.0.0**，Apache License 2.0 开源 |

## 架构一览

```mermaid
flowchart LR
    subgraph Overlay["BinCore 原生加密 overlay"]
        A["Core A<br/>bincore run"]
        B["Core B<br/>bincore run"]
        S["bincored 协调与中继<br/>STUN · 发现 · 盲中继 · 集群"]
        A <-->|"P2P 直连优先（UDP / TCP / IPv6）"| B
        A -.->|"打洞失败 / 强制中继"| S
        B -.-> S
    end
    E["可选扩展<br/>Service 节点 · TCP 代理 ARQ/KCP/QUIC<br/>WireGuard L3 边缘 · L2 网桥 · ACL · overlay-e2e"]
    Overlay --- E
```

核心二进制与角色：

| 角色 | 入口 | 特点 |
| --- | --- | --- |
| 服务器端内核 | `bincored` | 提供 STUN、签名节点发现、UDP/TLS/WSS/H2/H3/轮询中继、撤销执行、注册表同步与集群协调 |
| Core 客户端 | `bincore run` | 创建 L3 TUN 或 L2 TAP，持有虚拟 IP，可主动访问其他节点，也可被访问 |
| Service 节点 | `bincore service` | 不创建 TUN、不写系统路由，普通用户可运行；只暴露显式配置的端口给其他节点访问 |

> [!NOTE]
> `bincore service --config ...` 表示**节点角色**；`bincore service-install` 表示**安装 Windows 系统服务**，两者不是一回事。

## 核心能力

| 方向 | 能力摘要 |
| --- | --- |
| P2P 与自动发现 | STUN、候选交换、UDP 同时打洞、TCP simultaneous open、IPv6 双栈、UPnP IGD、NAT-PMP、签名 LAN 信标、peer exchange |
| 路由与高可用 | 签名 LSA、LSDB、Dijkstra、最长前缀路由、子网代理、RTT/健康评分、路径冷却与切换、可选流级多路径 |
| 多服务器与集群 | 多协调候选取优、故障切换；服务器反熵同步签名注册表/撤销名单、跨服务器中继、Raft 选举与联合成员变更 |
| 受限网络中继 | UDP 盲中继、TLS 1.3、WSS、HTTP/2 Extended CONNECT、HTTP/3 WebSocket、HTTP/1.1 POST 轮询、可信反向代理回源 |
| 安全与身份 | Ed25519 身份、X25519 / Noise XX、ChaCha20-Poly1305、防重放、默认 900 秒换钥、ACL、可选 `overlay-e2e`、签名撤销、共享密钥滚动轮换 |
| TCP 代理加速 | 自研 ARQ（默认）、标准 KCP（拥塞控制、pacing、可选 XOR FEC、PMTU）、标准 QUIC v1（TLS 1.3、BBR、多流、DPLPMTUD） |
| 非 P2P 流量治理 | `p2p = false` 时启用双向统计、令牌桶、有界 FIFO 整形；服务端支持全局/逐节点/逐网络限速与可选公平队列 |
| L2 / L3 扩展 | IPv4 与可选 IPv6 overlay、L3 广播/组播代理；Windows TAP-Windows6 上的 Ethernet II / VLAN / ARP L2 桥接与 MAC 学习 |
| WireGuard 接入 | Core 网关在独立 UDP 端口接受标准 WireGuard v1 客户端，以 L3 边缘主机身份进入现有路由、ACL 与加密 overlay |
| 运维与发布 | Windows 服务与失败回滚升级、Linux systemd、命名管道 / Unix socket 控制面、部署预检、SHA-256 发布清单与验收脚本 |

更完整的实现说明见[架构设计](docs/architecture.md)、[协议规范](docs/protocol.md)与[使用手册](docs/user-guide.md)。

## 最新更新

本轮更新聚焦数据面热路径与 Linux 可靠性，不改变配置格式和既有协议语义：

- **减少每包复制与分配**：客户端 UDP 接收、Peer QUIC 帧收发，以及服务端中继与集群转发复用接收缓冲或共享只读帧缓冲；`bincore-proto` 新增帧/TLV 编码缓冲池，并为已知 TLV 预留容量。
- **集群成员发现更稳**：Raft 成员目录增加周期性同步兜底，避免对端连接尚未建立时一次性目录广播丢失，导致已发现成员无法加入共识。
- **测试可在 Linux 稳定回归**：`bincore-punch` TCP 打洞用例改为确定性的“重试直至对端监听 / 无对端超时”验证，并修复 Unix IPC 与 IPv4/IPv6 双栈用例在 Linux 上的运行环境依赖。
- **当前验证结果**：Ubuntu 24.04（x86_64，Rust stable）全量测试 `cargo test --workspace --all-targets --no-fail-fast` 共 63 个测试套件，386 通过、0 失败、17 个 `ignored`、0 编译警告。

部署与配置方式不变；更多测试说明见 [Wiki：测试与性能](https://github.com/houdun-binge/BinCore/wiki/测试与性能)。

## 快速开始

下面用 **一台 `bincored` 服务器 + 两台 Windows Core 客户端**跑通最小三节点网络。示例地址均为文档保留值，部署时请换成你自己的地址：

- 服务器公网地址：`203.0.113.10`，UDP `51820`
- Core A：`10.144.0.2/16`
- Core B：`10.144.0.3/16`
- 同网络共享一份 `network.key`；每台节点使用**各自独立**的 `identity.key`、`virtual-ip` 与主机

> [!TIP]
> 开始前确认：已从发布包解压出 `bin\bincore.exe` 与 `bin\bincored.exe`；Windows Core 客户端需要管理员终端与匹配架构的 `wintun.dll`（发布包不附带驱动）；服务器和 Service 节点不需要 Wintun；防火墙放行服务器 UDP `51820`。

### 第 1 步：启动服务器端 `bincored`

创建 `bincored.conf`：

```ini
[bincore]
format = 1

[server]
listen = 0.0.0.0:51820

[control]
pipe = bincore-relay
```

预检并启动：

```powershell
bincored.exe check --config bincored.conf
bincored.exe --config bincored.conf
```

Linux 服务器只需要 `bincored`，把 `bincored.exe` 换成 `./bincored` 即可；systemd 与升级步骤见 [Wiki：部署与升级](https://github.com/houdun-binge/BinCore/wiki/部署与升级)。

### 第 2 步：生成共享网络密钥与节点身份

在第一台客户端生成两份密钥：

```powershell
bincore.exe keygen --identity identity.key --network network.key
```

把 `network.key` 通过安全渠道分发给同网络的其他节点；**不要复制 `identity.key`**，每台设备各自生成一份。

### 第 3 步：启动 Core A

创建 `client.conf`：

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

以管理员终端执行：

```powershell
bincore.exe check --config client.conf
bincore.exe run --config client.conf
```

### 第 4 步：启动 Core B 并验证互通

Core B 使用同一份 `network.key`、新生成的 `identity.key`、`virtual-ip = 10.144.0.3`，并将 `pipe` 改为 `bincore-home-b`，启动方式同上。

分别执行常用状态检查：

```powershell
bincore.exe control --pipe bincore-home status
bincore.exe control --pipe bincore-home peers
bincore.exe control --pipe bincore-home routes
bincore.exe control --pipe bincore-home traffic
bincored.exe control --pipe bincore-relay status
```

在两台客户端核对：

| 检查项 | 正常表现 | 异常时优先检查 |
| --- | --- | --- |
| `status` | `role: core`、预期 `virtual-ip`、`network-key-count: 1`，协调地址有 RTT 或健康候选 | 密钥 / 地址、本机 UDP 出站、防火墙 |
| `peers` | 能看到另一端的 `NodeId`，握手后有会话与路径计数 | 两端 `network-id` 是否一致、服务器是否有注册记录 |
| `routes` | 出现对端虚拟地址或 `subnet-proxy` 前缀 | 对端是否完成发现、路由是否仍在计算 |
| `ping 10.144.0.3` | A 能 ping 通 B，反向同样通过 | Wintun、系统路由、Windows 防火墙、ACL |
| `traffic` | 发送 / 接收计数随着 ping 或实际流量增长 | 是否进入正确实例、控制管道是否对应 |

> [!IMPORTANT]
> 若状态正常但业务不通，**不要先反复改密钥**。优先检查业务监听地址、主机防火墙、ACL 与代理白名单。

完整步骤、Linux 服务器、静态直连、Service 节点与 `check` 输出解读见 [Wiki：快速开始](https://github.com/houdun-binge/BinCore/wiki/快速开始)。

## 组网完成后如何使用

overlay 虚拟 IP 是 BinCore 新建的三层网络，不等同于任一节点的物理局域网。按目标选择入口：

| 我想…… | 主要做法 | 详细说明 |
| --- | --- | --- |
| 访问对端主机上的 HTTP / SSH / 数据库 | 应用监听 `0.0.0.0` 或 overlay IP 后直接访问对端虚拟 IP；只监听 `127.0.0.1` 时走 TCP 代理 | [访问对方主机上的服务](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#1-访问对方主机上的服务) |
| 访问对端所在局域网 | 在对端 Core 配置 `subnet-proxy = 192.168.50.0/24`，确认路由并在站点侧补齐回程路径 | [访问对方局域网子网](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#2-访问对方局域网子网) |
| 被访问端不想用管理员权限 / 不想创建 TUN | 使用 `mode = service` + `bincore service --config ...`，只暴露显式端口 | [Service 节点与 TCP 代理](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#3-非特权-service-节点与-tcp-代理) |
| 弱网下让 SSH / RDP 更稳定 | 入口配置 `protocol = kcp` 或 `quic`，出口配置对应 `kcp-listen` / `quic-listen` | [KCP 与 QUIC TCP 代理](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#4-kcp-与-quic-tcp-代理) |
| 让官方 WireGuard 客户端接入 | Core 网关开启 `[wireguard]`，客户端连接独立 UDP 端口 | [WireGuard L3 边缘接入](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#5-wireguard-l3-边缘接入) |
| UDP 不通，只能走 TCP / 443 / 代理 | 配置 TLS / WSS / H2 / H3 / 轮询中继候选 | [多服务器与受限网络中继](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#7-多服务器与受限网络中继) |
| 只允许中继，并限制速率 | `p2p = false` + 至少一个中继 + 客户端或服务端限速策略 | [强制非 P2P 与流量控制](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#6-强制非-p2p-与流量控制) |
| 按来源、目的和端口做访问控制 | 从 `default = deny` 开始逐条放行并验证双向业务 | [ACL 访问控制](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#8-acl-访问控制) |
| 把节点安装成 Windows 系统服务 | 先 `check`，再 `service-install`，用 `service-status` 验收 | [Windows 服务安装与原位升级](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作#11-windows-服务安装与原位升级) |

完整配置、静态直连、多服务器、TLS/WSS/H2/H3/轮询中继、KCP/QUIC 代理、WireGuard、L2、撤销与换钥，请从 [GitHub Wiki 首页](https://github.com/houdun-binge/BinCore/wiki/首页)进入。

## 运行模式

| 模式 | 配置 | 行为与适用场景 |
| --- | --- | --- |
| P2P 优先（默认） | `p2p = true` | 优先直连，失败自动回退中继；P2P 直连不应用非 P2P 限速与整形 |
| 强制非 P2P | `p2p = false` | 不发布直连候选、不打洞并拒绝直连，只允许配置的 UDP / TLS / WSS / H2 / H3 / 轮询中继；启用流量统计、限速与可选队列 |
| Service 节点 | `mode = service` | 普通用户可运行，不创建 TUN、不写系统路由，不能发起出站访问，只作为被访问端；不可使用 L2、TCP 打洞或 WireGuard 入口 |

## 安全边界与上线门槛

> [!CAUTION]
> **先看边界，再谈上线。** b1.0.0 适合测试网、内部试点、实验室与受控环境验证；暂不应宣称已完成生产级安全认证、适用于所有对抗网络或具备电信级 SLA。

- 默认是**逐跳加密**：中继服务器看不到业务载荷，但默认模式下的多跳 Core 可以读取经过它的 L3 明文。需要隐藏时启用 `overlay-e2e`，并要求路径节点都支持 `E2E`；它与 L2 / 广播组播及中间节点 L3 ACL 存在互斥或限制。
- `network.key` 是**共享组网密钥**，不能替代节点独立私钥；ACL 默认全部允许，`overlay-e2e` 默认关闭。部署时请按最小权限显式配置。
- 撤销名单、管理员密钥代次轮换、共享网络密钥两代滚动轮换和可选状态持久化均已实现；它们**不是**高可用撤销签发服务、硬件密钥托管或完整密钥生命周期系统。
- 尚未完成：独立密码学 / 渗透 / 供应链审计、真实双机 Windows Wintun/TAP-Windows6 与 SCM 升级回滚实网验收、真实 CDN/WAF 受限中继验收、长期复杂公网弱网与对称 NAT 基线。
- 原生组网仅限兼容 BinCore 节点；WireGuard 是 Core 上的静态 L3 边缘入口，使用者 ID / 数据库准入与自动密钥发放尚未实现。

正式部署前请按[部署与上线门槛](docs/deployment.md#8-上线门槛)与 [Wiki：安全模型](https://github.com/houdun-binge/BinCore/wiki/安全模型)逐项核对。

## 构建与测试

获取源码：

```bash
git clone https://github.com/houdun-binge/BinCore.git
cd BinCore
```

Windows x64 使用仓库固定工具链（见 `rust-toolchain.toml` 与 `.cargo/config.toml`）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/bootstrap-lld.ps1
cargo build --offline --bins
cargo test --offline --workspace --all-targets
```

依赖尚未缓存时去掉 `--offline`。Linux 上单独构建服务器端：

```bash
RUSTUP_TOOLCHAIN=stable cargo build --release --locked -p bincore-server --bin bincored
```

生成并验收 Windows release 归档：

```powershell
.\scripts\build-release.ps1 -Offline
.\scripts\verify-release.ps1 -ReleaseDirectory .\dist\BinCore-b1.0.0-x86_64-pc-windows-gnu
```

`verify-release.ps1` 校验清单、文件大小与逐文件 SHA-256，并执行 `--version` / `--help` 烟雾检查。哈希只证明完整性，不等同于 Authenticode 发布者身份；正式分发前仍需使用受控组织证书签名。

<details>
<summary><b>展开：完整测试矩阵与性能基准入口</b></summary>

默认自动化回归之外，仓库还提供公网中继、本机 NAT 模拟、L2/发现/QUIC、弱网、延迟、轮询/H2/H3、Raft 进程级故障切换和 WireGuard 互操作测试。测试环境变量、逐条命令与结果解读见 [Wiki：测试与性能](https://github.com/houdun-binge/BinCore/wiki/测试与性能) 或 [使用手册](docs/user-guide.md)。

</details>

## 文档地图

| 想查什么 | 去哪里 |
| --- | --- |
| 第一次部署、三节点跑通 | [Wiki：快速开始](https://github.com/houdun-binge/BinCore/wiki/快速开始) |
| 按场景找配置与步骤 | [Wiki：典型场景与操作](https://github.com/houdun-binge/BinCore/wiki/典型场景与操作) |
| 命令参数、输出含义、退出码 | [Wiki：命令与日常操作参考](https://github.com/houdun-binge/BinCore/wiki/命令与日常操作参考) |
| 配置字段、约束与优先级 | [Wiki：配置参考](https://github.com/houdun-binge/BinCore/wiki/配置参考) |
| 打洞、NAT、IPv6 与中继回退 | [Wiki：网络与 NAT 穿透](https://github.com/houdun-binge/BinCore/wiki/网络与NAT穿透) |
| 长期部署、升级回滚、权限与备份 | [Wiki：部署与升级](https://github.com/houdun-binge/BinCore/wiki/部署与升级) |
| 安全边界、密钥、ACL 与审计缺口 | [Wiki：安全模型](https://github.com/houdun-binge/BinCore/wiki/安全模型) |
| 自动化测试、公网验收与性能 | [Wiki：测试与性能](https://github.com/houdun-binge/BinCore/wiki/测试与性能) |
| 故障定位顺序与常见问题 | [Wiki：故障排查](https://github.com/houdun-binge/BinCore/wiki/故障排查) |
| 当前限制与路线图 | [Wiki：已知边界与路线图](https://github.com/houdun-binge/BinCore/wiki/已知边界与路线图) |
| 参与开发与发布 Wiki | [Wiki：贡献与开发](https://github.com/houdun-binge/BinCore/wiki/贡献与开发) |
| 完整配置与实现细节 | [使用手册](docs/user-guide.md) · [架构设计](docs/architecture.md) · [部署文档](docs/deployment.md) · [协议规范](docs/protocol.md) |

## 参与贡献

欢迎通过 [GitHub Issues](https://github.com/houdun-binge/BinCore/issues) 反馈问题，或提交经过验证的 Pull Request：

- 提交前运行相关 `cargo test` 与配置 `check` 预检。
- 保持协议兼容性纪律；涉及线格式、能力位或配置字段的改动要说明兼容影响。
- 不在配置、日志、测试、Issue 或提交记录中写入真实服务器地址、密码、私钥、Token 或用户数据。
- 文档改动同步检查 `docs/`、Wiki 与 README 中的结论是否一致。

## 开源许可

BinCore 使用 [Apache License 2.0](LICENSE) 开源，允许在遵守许可证条款的前提下使用、修改、分发和商业使用。分发源码或衍生作品时请保留许可证、版权、商标与归属声明，修改过的文件需显著标注，并按许可证的免责声明自担风险。

许可证全文以仓库根目录的 [`LICENSE`](LICENSE) 为准；第三方依赖分别遵循其自身许可证。

---

<p align="center"><sub>BinCore · 自研加密组网内核 · Apache-2.0 · <a href="https://github.com/houdun-binge/BinCore">GitHub 仓库</a> · <a href="https://github.com/houdun-binge/BinCore/wiki/首页">GitHub Wiki</a> · <a href="https://github.com/houdun-binge/BinCore/issues">问题反馈</a></sub></p>
