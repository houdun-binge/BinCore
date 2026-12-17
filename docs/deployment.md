# BinCore 部署与升级

本文面向在 Windows 主机部署 `bincore` Core/Service 节点和 `bincored` 协调/中继
服务器，并给出最小上线检查表。协议和配置字段分别见 `protocol.md` 与仓库
`docs/user-guide.md`。

## 1. 发布包与完整性

从仓库根目录构建并验收：

```powershell
.\scripts\build-release.ps1 -Offline
.\scripts\verify-release.ps1 -ReleaseDirectory .\dist\BinCore-b1.0.0-x86_64-pc-windows-gnu
```

`verify-release.ps1` 会核对未列入 `manifest.json` 的额外文件、文件大小、逐文件
SHA-256、`SHA256SUMS.txt` 覆盖范围，并执行两个二进制的 `--version` 与 `--help`。
发布目录应只从校验通过的 ZIP 重建；不要从开发机复制临时配置文件、密钥或状态文件。
这些哈希只提供完整性，不证明发布者身份。正式分发前应使用受控组织证书对两个
`.exe` 做 Authenticode 签名，再执行 `verify-release.ps1 -RequireAuthenticode`；可对
签好名的 `target\release` 使用 `build-release.ps1 -SkipBuild` 重新生成与签名文件
一致的清单和归档。

发布包默认不携带 Wintun/TAP-Windows6。若运维方有符合许可且架构匹配的
`wintun.dll`，可在构建时显式传入 `-WintunDll PATH`；随后仍由部署配置指定 DLL、
安装 TAP 驱动和配置防火墙。任何驱动都不得从未经校验的第三方镜像获取。

## 2. 目录与权限

建议把程序、配置和可变状态分开：

```text
C:\BinCore\
  bin\bincore.exe
  bin\bincored.exe
  config\client.conf
  config\server.conf
  secrets\identity.key
  secrets\network.key
  secrets\cluster.key
  state\registry.state
  state\revocations.state
  state\relay-policy.state
```

- `secrets`、配置文件和状态目录只授予服务账户及必要的管理员读取权限；普通用户不得
  读取 `identity.key`、`network.key`、`cluster.key`、TLS 私钥或撤销权威私钥。
- Unix 上 `bincore`/`bincored` 读取密钥时会拒绝其他用户可读、可写或可执行的文件，
  推荐 `0600`；服务账户与专用组共享时可使用 `0640`。POSIX ACL、挂载权限与容器卷
  权限仍须由部署系统验证，权限检查不替代磁盘加密。
- 撤销权威私钥应离线保存，不复制到运行节点。
- 旧版本二进制保留在独立版本目录中，确认升级稳定后再按保留策略清理。
- `state-file`、`revocation-state-file` 和 `relay-policy-state-file` 应位于本地可靠
  磁盘；不要将损坏或截断文件替换为空文件，节点会拒绝启动以避免静默丢失状态。
  Unix 上这些运行时状态文件以 `0600` 原子写入并同步文件和父目录。配置、密钥、
  TLS/QUIC 材料、服务器 TLS/WSS 中继写操作和客户端撤销文件读取均有明确大小或时间
  上限；仍应按备份策略保留经验证的上一份撤销与策略快照。

## 3. 部署前预检

对每个配置执行实际二进制检查：

```powershell
.\bin\bincore.exe check --config .\config\client.conf
.\bin\bincored.exe check --config .\config\server.conf
```

`bincore check` 验证配置、密钥文件、撤销状态和节点角色约束。`bincored check` 还验证
集群密钥、注册表/撤销/中继策略状态以及 TLS/WSS 证书、私钥、共享端口约束和 Unix
私钥权限。运行路径也会执行相同密钥权限和 TLS 检查，因此绕过 `check` 不会绕过关键
安全校验。检查不会绑定监听端口或打开 TUN/TAP，不能替代端口占用、驱动和实际链路
测试。

上线前至少确认：

- 客户端虚拟地址、网络密钥和节点身份在各设备间唯一且匹配。
- 服务器 UDP、TLS/WSS、集群和本机控制端点只对外开放所需端口；集群与控制端口不得
  暴露到不可信网络。
- 防火墙仅允许预期的 UDP/TCP 入口；Windows 服务安装不自动创建防火墙规则。
- Core 节点在真实管理员会话验证 Wintun 或 TAP-Windows6；普通用户下的 `mode =
  service` 不创建虚拟网卡。
- 服务器所有副本都配置一致的撤销信任根，并在上线前同步同一份或经各自验证的签名
  撤销状态。
- 用 `control ... status`、`traffic`、`peers`、`routes` 和 `clients` 留下基线快照。

## 4. 首次安装

以管理员终端运行：

```powershell
.\bin\bincore.exe service-install --config C:\BinCore\config\client.conf --name BinCore --start auto
.\bin\bincore.exe service-start --name BinCore
.\bin\bincore.exe service-status --name BinCore
```

服务器把 `bincore.exe`/`BinCore` 替换为 `bincored.exe`/`BinCoreD`。服务安装前会再次
执行配置预检；失败不会创建或修改 SCM 服务。服务安装默认账户为 `LocalSystem`，只
应把受保护配置文件放在该账户可读取的位置。

随后使用真实业务流量验证直连、中继回退、目标端口、ACL、TAP/Wintun 和撤销行为。
不要仅凭 `service-status` 显示 `running` 判定业务可用。

## 5. 原位升级与回滚

把新版本放在独立目录，例如 `C:\BinCore\releases\0.1.1\bincore.exe`，先停止业务窗口
或确认可接受短暂中断，再用新二进制执行：

```powershell
.\releases\0.1.1\bincore.exe service-install --replace `
  --config C:\BinCore\config\client.conf --name BinCore
```

替换行为：

- 原服务正在运行、暂停或启动中：停止旧进程，更新可执行文件与参数，再启动新进程。
- 原服务已停止或正在停止：只更新配置，保持停止状态，不会把运维方的停止操作改成重启。
- 未显式传入 `--start`/`--display-name` 时保留原启动模式和显示名称；账户、依赖和
  描述保持不变。
- 更新期间暂时清除 SCM 失败动作，避免坏版本被自动重复拉起；新进程在 3 秒稳定窗口
  结束后才写入新的失败重启策略。
- 新进程明确退出、停止或在 3 秒窗口内失败：恢复原启动命令、故障动作、重置周期、
  重启命令及非崩溃失败标志，并尝试重启旧服务。
- 停止、改配或旧服务恢复失败：命令返回合并错误，人工检查 `service-status` 和事件日志
  后选择旧版本修复。

自动回滚只覆盖替换过程的即时启动阶段。长时间运行后出现的业务故障应由运维系统触发
人工回滚：用旧版本二进制执行同样的 `service-install --replace`，并保持旧版本配置和
兼容的状态文件备份。协议升级期间应先在实验环境验证混合版本互操作。

Linux 服务器可使用同一仓库中的升级脚本执行受控替换：

```bash
sudo bash scripts/upgrade-bincored.sh \
  --binary /tmp/release/bincored \
  --config /etc/bincore/bincored.conf \
  --unit deploy/bincored.service \
  --destination /opt/bincore/bin/bincored \
  --service bincored \
  --socket /run/bincore/bincore-relay.sock
```

脚本持有独占升级锁，先以 systemd 单元声明的服务账户运行新二进制的 `--version`、
`--help` 和完整 `check`，通过后才原子替换二进制与可选单元。运行中的服务重启后必须
连续 3 秒保持同一 PID，并在提供 `--socket` 时成功返回控制面 `status`；任一失败都会
恢复旧二进制、旧单元并重新启动旧服务。原服务本来为 `inactive` 时只安装并预检，
不会擅自启动。配置、证书和私钥不会被修改；脚本不替代前面的备份与混合版本兼容验证。

在一次性 Windows 验收机上，可用提权管理员终端运行：

```powershell
.\scripts\test-windows-service-upgrade.ps1 -Force
```

脚本会创建随机命名的临时 `mode = service` 服务：先验证成功替换会启动新 PID，再占用
新配置的 UDP 端口使替换后的进程立即失败，确认旧配置、旧控制管道与服务进程被恢复，
最后卸载临时服务并删除其临时目录。该脚本会修改本机 SCM，不应在生产主机上运行。

## 6. 备份与恢复

需要备份：

- 配置、身份/网络/集群密钥、换钥窗口中仍在使用的上一代网络密钥和 TLS 材料
  （按密钥管理策略加密保存）。
- `registry.state`、`revocations.state`、`relay-policy.state`。
- 当前服务名称、显示名称、启动模式、可执行文件版本和最近一次健康快照。

恢复前停止服务，把状态文件放回原路径并满足权限要求，执行 `check` 后再启动。服务端
注册表是从节点注册刷新得到的可重建数据，但撤销名单和热更新策略快照不能被旧副本或
空文件静默覆盖；应保留单调序列和受信任的权威副本。

## 7. 共享网络密钥滚动轮换

前置条件：先把全部客户端升级到支持 `previous-network-file` 与 `network-id` 的版本；
服务器不持有客户端 `network_key`，只要客户端保持同一稳定 `network-id` 并继续使用
原有协调/中继入口，服务器无需换钥。不要把新旧密钥写入服务器配置或回滚配置中。

1. 离线生成新密钥并记录旧网络 ID：

   ```powershell
   .\bin\bincore.exe network-id --network .\secrets\network.key
   .\bin\bincore.exe network-keygen --output .\secrets\network.next.key
   ```

2. 安全分发 `network.next.key`。逐节点把 `[interface]` 改为新主密钥、旧兼容密钥和
   显式稳定 ID，执行 `bincore check` 后重启并检查 `control ... status` 的
   `network-key-count: 2`：

   ```ini
   network-file = network.next.key
   previous-network-file = network.key
   network-id = <旧网络 ID>
   ```

3. 全部节点都确认 `network-key-count: 2` 后，再逐节点删除 `previous-network-file`，
   保留 `network-file = network.next.key` 和原 `network-id`，重启并检查状态恢复为
   `network-key-count: 1`。在全部节点完成本步前，回滚只能退回“新密钥 + 旧兼容密钥”
   的两代配置，不能退回仅旧密钥。全部完成后使用 `control ... peers` 确认新建会话
   为 `key=current`，再安全销毁旧 `network.key`。

4. 换钥期间若签发撤销名单，给 `revocation-sign` 显式传入旧稳定 ID：

   ```powershell
   .\bin\bincore.exe revocation-sign --authority-key .\offline\revocation-authority.key `
     --network .\secrets\network.next.key --network-id <旧网络 ID> `
     --sequence 12 --revoke none --output .\revocations.txt
   ```

   服务器与客户端仍按该稳定 ID 校验并同步同一名单。换钥不是热加载，最多同时接受
   主密钥和一条旧密钥；在旧密钥从所有节点删除前，旧密钥仍可用于接入，不能把它当作
   已经吊销。

## 8. 上线门槛

代码和仓库内自动化可以证明配置、协议状态机、内存 L2、模拟 NAT/丢包、回滚前置条件
和发布完整性。以下外部验收完成前，不应把“全部测试通过”等同于生产审计通过：

- 两台真实 Windows 主机的 Wintun/TAP-Windows6 数据面、驱动权限和恢复测试。
- 受控提权主机上的 Windows 服务安装、替换、失败回滚、卸载和重启策略实测。
- 真实公网下的长期弱网、高丢包、高抖动、低带宽、对称 NAT 和 TCP/443/WSS 测试。
- 真实 CDN/WAF 环境下的 TLS/WSS 入口与回源验证。
- 独立密码学、渗透和供应链审计，以及 Wintun/TAP 与全部依赖的许可确认。
