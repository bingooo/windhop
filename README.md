<p align="center">
  <img src="assets/windhop-icon.svg" width="84" height="84" alt="Windhop Logo" />
</p>

<h1 align="center">Windhop</h1>

<p align="center">
  <strong>轻量、高性能、抗高丢包的全平台私有代理协议与客户端套件</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Protocol-v1-111318?style=flat-square" alt="Protocol v1" />
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Android-2563EB?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="License: MIT" />
</p>

---

**Windhop** 是一套基于 Rust 打造的私有代理协议与全平台客户端，面向高丢包、存在网络抖动与乱序的跨境网络环境设计，兼顾传输效率、抗封锁伪装与低资源占用。

## 核心特性

### 协议与传输
- **单层 TLS 1.3 加密与零拷贝直通**：完全依托标准 TLS 1.3（QUIC v1 内置或 TCP TLS 1.3），握手首包附带随机长度填充，建连后直接裸流转发。
- **QUIC v1 主力通道 + HTTP/3 伪装**：支持客户端 IP 变更无缝连接迁移（Wi-Fi ↔ 5G）以及原生 UDP Datagram 转发，超大 UDP 报文自动平滑切换到流式通道。
- **自适应抗丢包拥塞控制（Auto BBR / Brutal）**：支持按链路实时状态在标准 **BBR** 与高丢包补偿 **Windhop-Brutal** 之间自动切换，也支持固定 `brutal` 或 `bbr` 模式。
- **1:1 TLS 1.3 TCP 兜底通道**：在屏蔽 UDP 的网络环境下自动降级，每条流使用独立 TLS 1.3 连接并配合空闲预热池实现秒开，网络恢复后自动切回 QUIC。
- **会话绑定无状态鉴权**：基于 TLS Keying Material Exporter 为每次连接派生唯一 32 字节令牌，防重放且支持多用户密钥。
- **双栈无痕回落 & 任意端口**：未认证请求自动回落到真实 Web 站点或内置静态站点；UDP 与 TCP 均支持任意自定义端口（同端口或独立端口均可）。

### 客户端与服务端能力
- **智能分流与流量嗅探**：支持 `rule`（规则分流）、`global`（全局代理）、`direct`（直连）模式，内置常用直连/代理域名与 IP 库，支持 TLS SNI / HTTP `Host` 嗅探、规则自动更新及可选广告拦截。
- **双上游防污染 DNS**：国内域名直连本地 DoH 上游，海外域名经加密代理隧道解析，未知域名通过 GeoIP 校验自动回退，配合乐观缓存与反向域名学习提升响应速度。
- **服务端自动证书与安全防护**：服务端内置全自动 ACME（Let's Encrypt）证书签发与无感续期，签发完成后自动释放 80 端口；同时支持本地证书热重载、SSRF 私网防护与 DNS Pinning。
- **全平台原生客户端**：
  - **macOS / Windows / Linux 桌面端**：原生系统托盘菜单、自动系统代理管理、跨平台 TUN 透明代理，内置浅色/深色自适应单页 Web 控制台。
  - **Linux 无图形客户端**：单文件静态运行，适合路由器、网关与无桌面 Linux 服务器。
  - **Android 客户端**：原生 `VpnService` 直接驱动纯 Rust 核心，支持分应用代理、系统快捷开关磁贴、实时状态通知及息屏低功耗优化。

---

## 快速开始

### 1. 部署服务端（Linux）

准备一台具有公网 IP 的 Linux 服务器（`amd64` 或 `arm64`），将域名解析指向服务器 IP，并放行服务端口的 **TCP + UDP**（以及自动签发证书时使用的 **TCP 80** 端口）。

解压服务端安装包后一键安装：

```bash
mkdir -p /tmp/windhop && tar -xzf windhop-server-linux-amd64.tar.gz -C /tmp/windhop
cd /tmp/windhop
sudo bash install-server.sh --domain your.domain.com --port 8881
```

安装完成后会自动生成配置 `/etc/windhop/server.toml`、优化内核网络参数并启动 `windhop-server` 服务。核心配置示例如下：

```toml
quic_listen = "[::]:8881"
tcp_listen  = "[::]:8881"
psk         = "YOUR_STRONG_SECRET"
acme_domain = "your.domain.com"

congestion  = "auto"   # 可选 auto / brutal / bbr
max_tx_mbps = 100      # 服务端 -> 客户端下载上限 (Mbps)
max_rx_mbps = 100      # 客户端 -> 服务端上传上限 (Mbps)
```

常用服务管理命令：

```bash
systemctl status windhop-server
journalctl -u windhop-server -f
systemctl restart windhop-server
```

> 完整服务端参数参考 [examples/server.example.toml](examples/server.example.toml)。

---

### 2. 桌面端使用（macOS / Windows / Linux）

1. **启动应用**：
   - **macOS**：下载 `windhop-macos-arm64.dmg`（Apple Silicon）或 `windhop-macos-amd64.dmg`（Intel），拖入 **Applications** 后打开 `Windhop.app`，顶部菜单栏会出现 Windhop 图标。
   - **Windows**：下载解压 `windhop-windows-amd64.zip`，直接运行 `windhop.exe`（开启 TUN 透明代理时请以管理员身份运行），右下角托盘会出现 Windhop 图标。
   - **Linux**：运行 `./windhop`（带桌面环境自动托盘，无桌面环境自动进入命令行模式）。
2. **添加节点**：
   - 应用支持零配置直接启动；点击托盘菜单中的 **打开 Web 控制台**（或浏览器访问 `http://127.0.0.1:9090`），在 **节点管理** 中填写服务端地址（如 `your.domain.com:8881`）与 `psk` 保存即可生效。
3. **开始代理**：
   - 在托盘菜单或 Web 控制台一键开启 **系统代理** 或 **TUN 全局透明代理**，即可根据分流规则自动工作。

桌面端默认本地监听端口（可在配置文件或 Web 控制台中调整）：
- **Web 控制台**：`http://127.0.0.1:9090`
- **SOCKS5 代理（TCP + UDP）**：`127.0.0.1:1080`
- **HTTP / HTTPS 代理**：`127.0.0.1:8080`
- **本地 DNS**：`127.0.0.1:1053`

> 完整客户端参数参考 [examples/client.example.toml](examples/client.example.toml)。

---

### 3. Linux 无界面环境（服务器 / 软路由）

在无桌面环境的 Linux 设备上，可使用安装脚本注册为后台服务：

```bash
mkdir -p /tmp/windhop-client && tar -xzf windhop-client-linux-amd64.tar.gz -C /tmp/windhop-client
cd /tmp/windhop-client

sudo bash install-linux-client.sh \
  --server your.domain.com:8881 \
  --psk "YOUR_STRONG_SECRET"
```

如需开启网关透明 TUN 模式，可在安装时追加 `--tun`；需要远程打开 Web 控制台时，可通过 SSH 端口转发访问：

```bash
ssh -N -L 9090:127.0.0.1:9090 user@YOUR_LINUX_HOST
# 本地浏览器打开 http://127.0.0.1:9090/
```

命令行快速使用代理环境变量：

```bash
export http_proxy=http://127.0.0.1:8080
export https_proxy=http://127.0.0.1:8080
export all_proxy=socks5h://127.0.0.1:1080
```

---

### 4. Android 客户端

1. 在手机上下载并安装 `windhop-android-arm64-v8a.apk`。
2. 打开应用并在 **节点** 页面添加节点，填写服务器地址、端口、`psk` 及传输/拥塞控制参数。
3. 可按需在 **设置** 中配置分流模式、带宽目标以及 **分应用代理**（绕过或仅代理指定应用）。
4. 回到 **首页** 点击连接并授予 VPN 权限即可使用，也可通过下拉控制中心快捷磁贴一键开关。

---

## License

本项目采用 [MIT License](Cargo.toml) 开源。
