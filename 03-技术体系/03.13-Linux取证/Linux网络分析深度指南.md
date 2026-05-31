---
tags: [技术体系, Linux, 网络, 取证]
category: Linux取证
aliases: [Linux网络取证, Linux Network Forensics]
related: [Linux取证框架, Linux进程与内存取证, 网络流量分析深度指南]
---

# Linux 网络分析深度指南

## 概述

网络是攻击者进入、移动、外传的唯一通道。Linux 网络取证围绕五个维度展开：基本配置还原网络拓扑、无线分析重建设备移动轨迹、VPN 分析追溯匿名化跳板、防火墙分析还原防御态势与攻击阻断、抓包分析提取Payload级攻击证据。

---

## 一、基本网络配置取证

### 1.1 网络栈架构

现代 Linux 网络管理已从单一 `ifconfig` + `/etc/network/interfaces` 演进为多层架构：

```
应用层: NetworkManager / systemd-networkd / netplan / ifupdown
         ↓ 生成配置
内核层: iproute2 (ip/ss) / netfilter (iptables/nftables)
         ↓ 驱动
硬件层: 网卡驱动 → PCI/USB总线
```

取证时需先识别使用的是哪套网络管理方案，证据位置完全不同。

### 1.2 网络管理方案识别

```bash
# 方法1: 检查管理守护进程
ps aux | grep -E "NetworkManager|systemd-networkd|dhclient|dhcpcd|wpa_supplicant"

# 方法2: 检查配置文件布局
# NetworkManager:     /etc/NetworkManager/
# systemd-networkd:   /etc/systemd/network/*.network
# netplan (Ubuntu):   /etc/netplan/*.yaml
# ifupdown (遗留):    /etc/network/interfaces
# wicked (openSUSE):  /etc/sysconfig/network/
# RHEL传统:           /etc/sysconfig/network-scripts/ifcfg-*

# 方法3: systemd 网络服务状态
systemctl status NetworkManager 2>/dev/null
systemctl status systemd-networkd 2>/dev/null
networkctl list 2>/dev/null        # systemd-networkd 专用
```

### 1.3 接口配置证据

```bash
# === 当前接口状态（Live系统） ===
ip addr show                        ← 所有接口IP+MAC+状态
ip link show                        ← 接口链路层状态（UP/DOWN）
ip -s link show                     ← 含收发统计
ip route show table all             ← 完整路由表（含策略路由）
ip neigh show                       ← ARP/NDP邻居缓存
ip -6 neigh show                    ← IPv6邻居

# === 静态配置证据（离线） ===
# Netplan (Ubuntu 18.04+)
cat /etc/netplan/*.yaml
grep -r "password\|psk\|auth" /etc/netplan/ 2>/dev/null  # WiFi密码

# NetworkManager
ls /etc/NetworkManager/system-connections/
cat /etc/NetworkManager/system-connections/*.nmconnection
# ⚠ 此文件包含WiFi密码(psk=明文!)，权限为root-only 600
# 取证关键字段:
# [connection] id=, uuid=, type=, timestamp=  ← 最后连接时间戳
# [wifi] ssid=, mode=
# [wifi-security] psk= ← 明文WiFi密码
# [ipv4] method=, dns=
# [ethernet] mac-address= ← 可能被克隆

# ifupdown (遗留)
cat /etc/network/interfaces
cat /etc/network/interfaces.d/*

# systemd-networkd
cat /etc/systemd/network/*.network
cat /etc/systemd/network/*.netdev

# RHEL传统
cat /etc/sysconfig/network-scripts/ifcfg-*
cat /etc/sysconfig/network
```

### 1.4 DNS 配置取证

```bash
# === 多层DNS配置 ===
# systemd-resolved (Ubuntu 18.04+, Fedora 33+)
resolvectl status                    ← 每个接口的DNS配置
resolvectl statistics                ← DNS查询统计（命中率/TLS状态）
resolvectl query example.com         ← 测试查询
ls /etc/systemd/resolved.conf
# 缓存: resolvectl flush-caches 之前的数据在内存中
# 本地存根: 127.0.0.53

# resolvconf (Debian遗留)
cat /etc/resolvconf/resolv.conf.d/*

# 静态 /etc/resolv.conf
cat /etc/resolv.conf
# systemd-resolved下此文件是→/run/systemd/resolve/stub-resolv.conf的符号链接

# /etc/hosts (本地DNS覆盖) ★ 攻击者常用
cat /etc/hosts | grep -v "^#" | grep -v "^$" | grep -v "localhost"
# 恶意条目: 将银行/邮箱域名指向钓鱼IP
# 排查: sslstrip/MITM本地版常配合/etc/hosts劫持

# /etc/nsswitch.conf — 名称解析顺序
cat /etc/nsswitch.conf | grep "^hosts:"
# hosts: files dns → 先查/etc/hosts再DNS
# hosts: files mdns4_minimal dns → macOS风格
# 异常: hosts: files → DNS被禁用（攻击者可能修改）

# systemd-resolved DNS over TLS (DoT) 配置
cat /etc/systemd/resolved.conf | grep -E "DNS=|DNSOverTLS=|DNSSEC="
# DoT 服务器: 攻击者可能设置恶意DNS over TLS服务器绕过检测
```

### 1.5 网络连接状态（Live取证优先）

```bash
# === ss (现代替代netstat) ===
ss -tunap                           ← TCP+UDP 所有连接含进程
ss -tunap state established         ← 仅ESTABLISHED连接
ss -tunlp                           ← 监听端口
ss -s                               ← 统计摘要
ss -tie                             ← TCP详细信息含RTT/cwnd

# 取证关注模式:
# 1. 非标准端口上的LISTEN → 后门/反向Shell
# 2. 外连到境外IP + 高位端口 → C2通信
# 3. /dev/tcp 连接 → Bash反向Shell
# 4. 大量TIME_WAIT → 端口扫描痕迹
# 5. 进程路径在/tmp/或/dev/shm/ → 恶意进程

# 分析命令:
ss -tunap | grep -E "ESTAB|LISTEN" | awk '{print $5, $6, $7}' | sort -u
ss -tunap | awk '{print $6}' | grep -oP 'pid=\K[0-9]+' | sort -u | while read p; do
    echo "PID $p: $(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')"
done

# === 网络连接与进程关联 ===
lsof -i -P -n                       ← 所有网络文件描述符
lsof -i @192.168.1.100              ← 到特定主机的连接
lsof -i TCP:4444                    ← 特定端口的连接

# === 检查 /proc/net/ (绕过用户空间工具) ===
cat /proc/net/tcp                   ← TCP连接（十六进制IP+端口）
cat /proc/net/udp                   ← UDP
cat /proc/net/raw                   ← RAW socket (可疑!)
cat /proc/net/unix                  ← Unix domain socket
cat /proc/net/packet                ← packet socket (抓包程序)
# 十六进制解码: 
# IP = 每2字节一组倒序的hex → 如 0100A8C0 → 192.168.0.1
# Port = hex → 如 0016 → 22

# === 检查内核路由缓存 ===
cat /proc/net/rt_cache 2>/dev/null   ← 路由缓存（遗留内核）
ip route show cache 2>/dev/null      ← 新内核
```

### 1.6 ARP/NDP 缓存取证

```bash
# === ARP表（IPv4邻居）===
ip neigh show
arp -n
cat /proc/net/arp
# 字段: IP地址 设备 MAC地址 FLAGS
# FLAGS: PERMANENT(静态绑定) / REACHABLE / STALE / DELAY
# 取证关注:
# - PERMANENT 条目 → 可能ARP欺骗防护或攻击者静态绑定
# - 同一个IP对应多个MAC → ARP欺骗进行中
# - 未知MAC地址在网关IP上 → MITM攻击

# === NDP表（IPv6邻居）===
ip -6 neigh show
```

### 1.7 网卡混杂模式检测

```bash
# 检测是否有人在抓包（网卡处于混杂模式）
ip link show | grep PROMISC
# eth0: <BROADCAST,MULTICAST,PROMISC,UP,LOWER_UP>

# 检查promiscuous模式的内核计数
grep -r "" /sys/class/net/*/flags 2>/dev/null
# 0x1003 = IFF_UP|IFF_BROADCAST|IFF_MULTICAST|IFF_PROMISC

# 进程级别的packet socket（抓包进程）
ss -l -0 | grep "packet"
lsof | grep "packet_sock"
```

---

## 二、无线网与蓝牙取证

### 2.1 WiFi 连接历史（NetworkManager）

WiFi 连接历史是移动设备取证的核心——SSID列表 + 时间戳 = 设备物理位置轨迹。

```bash
# === NetworkManager 连接配置目录 ===
ls /etc/NetworkManager/system-connections/
# 每个 .nmconnection 文件是一个已知WiFi网络

# === 提取所有WiFi网络及其最后连接时间 ===
for f in /etc/NetworkManager/system-connections/*.nmconnection; do
    echo "=== $(basename "$f") ==="
    grep -E "^ssid=|^timestamp=|^mac-address=|^autoconnect=" "$f"
    grep "psk=" "$f" 2>/dev/null  #  ⚠ 含明文密码
done

# 取证时间线解读:
# timestamp= 是Unix epoch（秒），需转换为可读时间
date -d @$(grep "^timestamp=" /etc/NetworkManager/system-connections/MyWiFi.nmconnection | cut -d= -f2)
# timestamp更新规则: 每次成功连接时更新

# === 从GDM/SDDM登录前WiFi连接 ===
# NetworkManager 可配置系统级连接（登录前生效）:
ls /etc/NetworkManager/system-connections/
# 权限: root:root 600（含明文WiFi密码）

# === WiFi连接日志 ===
journalctl -u NetworkManager --since "7 days ago" | grep -E "Connected|Disconnected|Activation|device.*wlan"
# 输出含: device (wlan0): Activation: (wifi) MyWiFi 关联成功
# 设备MAC、SSID、连接成功/失败时间

# 从syslog提取WiFi历史
grep -E "wlan|wifi|NetworkManager" /var/log/syslog* | grep -i "connect\|disconnect\|assoc" 2>/dev/null
```

### 2.2 wpa_supplicant 证据（底层WiFi管理）

```bash
# wpa_supplicant 配置文件
cat /etc/wpa_supplicant/wpa_supplicant.conf
cat /etc/wpa_supplicant/wpa_supplicant-*.conf
# 每个 network={} 块含:
# ssid="WiFi名"
# psk="明文密码" 或 psk=hash 或 key_mgmt=
# priority= (连接优先级)
# disabled=1 (用户手动禁用的网络)

# wpa_supplicant 运行时日志
journalctl -u wpa_supplicant 2>/dev/null
# 含扫描结果、关联尝试、四次握手详情

# iwd (Intel WiFi守护进程, 替代wpa_supplicant)
ls /var/lib/iwd/
cat /var/lib/iwd/*.psk              ← 每个网络一个文件，含明文密码
```

### 2.3 WiFi 地理位置推断

```bash
# === 从SSID列表推断位置 ===
# Step 1: 收集所有已知SSID
grep -r "^ssid=" /etc/NetworkManager/system-connections/ | cut -d= -f2 | sort -u > known_ssids.txt

# Step 2: BSSID-MAC与厂商信息
grep -r "^mac-address=" /etc/NetworkManager/system-connections/ | cut -d= -f2 | sort -u
# 前3字节 = OUI → 查询IEEE OUI数据库对应厂商（如Cisco/TP-Link/Xiaomi）

# Step 3: WiGLE映射 (https://wigle.net)
# 将BSSID提交WiGLE API查询物理位置（WiGLE已收录全球数十亿WiFi热点坐标）
# 在取证工作站上离线进行（不要直接用目标机器联网!）

# Step 4: SSID命名规律推断
# 中文SSID → 中文地区的WiFi
# 含运营商名称 (CMCC/ChinaNet/ChinaUnicom) → 中国
# eduroam → 教育机构
```

### 2.4 无线监管域（物理位置法律证据）

```bash
# WiFi监管域 — 由BIOS/ACPI表和WiFi网卡固件自动设置
iw reg get
# country CN: DFS-FCC
#   (2402 - 2482 @ 40), (N/A, 20)
#   (5170 - 5250 @ 80), (N/A, 23)
# country 代码符合 ISO 3166-1 alpha2

# 交叉验证:
cat /sys/class/ieee80211/*/device/uevent | grep COUNTRY
dmesg | grep "regulatory"
# 如果用户修改过监管域，dmesg中会有CRDA记录

# === 取证意义 ===
# CN=中国 → 5GHz信道149-165可用，信道36-48不可用（法规不同）
# US=美国 → 2.4GHz信道1-11可用（与欧洲1-13不同）
# 如果一台机器声称在中国但WiFi监管域为US → VPN/代理伪装痕迹
```

### 2.5 WPS与WiFi Direct痕迹

```bash
# WPS (WiFi Protected Setup) — 有已知漏洞
ls /var/lib/wpasupplicant/
grep -r "wps" /etc/NetworkManager/system-connections/

# WiFi Direct / P2P
journalctl -u wpa_supplicant | grep -i "p2p\|wfd\|wifi-direct\|miracast"
# P2P连接可能揭示设备之间的直接通信（如文件传输）
```

### 2.6 蓝牙取证

```bash
# === 蓝牙守护进程 ===
systemctl status bluetooth
journalctl -u bluetooth --since "30 days ago"

# === 蓝牙设备配对历史 ===
ls /var/lib/bluetooth/
# 每级目录: /var/lib/bluetooth/<本地适配器MAC>/<远程设备MAC>/
cat /var/lib/bluetooth/*/*/info
# [General]
# Name=Pixel 7              ← 远程设备名
# Class=0x5a020c            ← 设备类别 (Phone/Smartphone)
# Trusted=true              ← 用户主动信任
# Blocked=false
# [LinkKey] / [LongTermKey] ← 配对密钥

# === 从配对历史提取时间线 ===
for dev in /var/lib/bluetooth/*/*/info; do
    echo "=== $(dirname "$dev" | xargs basename) ==="
    grep -E "Name=|Trusted=" "$dev"
    stat -c "%y %n" "$dev"           ← info文件的mtime = 配对/最后连接时间
done

# === 蓝牙设备类别代码解码 ===
# 0x5a020c → ServiceClass: Telephony+ObjectTransfer+Capturing
#           MajorDeviceClass: Phone (0x02)
#           MinorDeviceClass: Smartphone (0x0c)
# 完整表: https://www.bluetooth.com/specifications/assigned-numbers/

# === bluetoothctl 查询（Live）===
bluetoothctl devices                ← 所有已配对设备
bluetoothctl show                   ← 本地适配器信息
bluetoothctl info <MAC>             ← 特定设备详情

# === 蓝牙日志证据 ===
grep -E "bluetooth|btusb|hci" /var/log/syslog* 2>/dev/null | head -50
journalctl -u bluetooth | grep -E "connect|disconnect|pair|trust|bond"
```

---

## 三、VPN 分析

VPN 在取证中的双重角色：**防御工具**（用户隐私保护）和**攻击工具**（掩盖真实IP、绕过地理封锁）。需要同时分析服务端和客户端。

### 3.1 VPN 类型识别

```bash
# === 检查活跃VPN连接 ===
ip addr show | grep -E "tun|tap|ppp|wg"     ← VPN虚拟接口
ip link show type wireguard 2>/dev/null      ← WireGuard接口
ip link show type tun                         ← OpenVPN/IPsec接口
ss -tunap | grep -E "openvpn|wg|charon|xl2tpd|pppd"

# === 检查VPN进程 ===
ps aux | grep -E "openvpn|wg-quick|charon|strongswan|libreswan|xl2tpd|pptpd|ocserv|tailscaled|zerotier"

# === 检查已安装的VPN客户端 ===
dpkg -l 2>/dev/null | grep -E "openvpn|wireguard|strongswan|libreswan|ipsec|pptpd|xl2tpd|tailscale|zerotier"
rpm -qa 2>/dev/null | grep -E "openvpn|wireguard|strongswan|libreswan|ipsec|pptpd|xl2tpd|tailscale|zerotier"
```

### 3.2 OpenVPN 取证

```bash
# === 配置文件（客户端） ===
ls /etc/openvpn/
cat /etc/openvpn/*.conf
cat /etc/openvpn/client/*.conf
ls ~/.openvpn/ 2>/dev/null

# 取证关键字段:
# remote <IP> <port>         ← VPN服务器地址（攻击者C2或受害者跳板）
# proto udp|tcp              ← 协议
# dev tun|tap                ← 虚拟接口类型
# ca/cert/key                ← 证书和密钥文件路径
# auth-user-pass <file>      ← 用户凭证文件（含明文密码!）
# tls-crypt / tls-auth       ← TLS封装/认证
# cipher / data-ciphers      ← 加密套件
# log / status               ← 日志文件位置
# script-security 2 + up/down脚本 ← 可能的持久化
# connect-retry / ping        ← 重连间隔和心跳

# === OpenVPN 日志 ===
cat /var/log/openvpn.log 2>/dev/null
cat /var/log/openvpn-status.log 2>/dev/null   ← 当前连接状态
journalctl -u openvpn* --since "30 days ago"
# 日志含: 连接时间戳、服务器IP、分配的内网IP、TLS握手证书CN、断开原因

# === 从日志重建OpenVPN连接时间线 ===
grep -E "Peer Connection Initiated|TLS: Initial packet|SIGUSR1|Connection reset" \
  /var/log/openvpn.log 2>/dev/null

# === 检测OpenVPN配置文件中的凭证 ===
grep -r "auth-user-pass" /etc/openvpn/ ~/.openvpn/ 2>/dev/null
# 如果 auth-user-pass 后直接跟文件路径，该文件含明文用户名+密码
find /etc/openvpn/ -name "*.txt" -o -name "*.pass" -o -name "*.auth" 2>/dev/null
cat /etc/openvpn/*.txt /etc/openvpn/*.pass /etc/openvpn/*.auth 2>/dev/null

# === OpenVPN客户端残留 ===
# ~/.cache/openvpn/ 可能含缓存配置
# 系统托盘applet数据: Flatpak/Snap安装的GUI客户端数据在 ~/.var/app/ 或 ~/.local/share/
```

### 3.3 WireGuard 取证

```bash
# === WireGuard 接口 ===
ip link show type wireguard
wg show                             ← 简要状态
wg showconf <interface>             ← 完整配置（含私钥! 取证危险）
wg show <interface> dump            ← 配置dump

# WireGuard 取证输出解读:
# interface: wg0
#   public key: xTIBA5rboUvnH4ht...   ← 本机公钥
#   private key: (hidden)             ← 需要root才能看到
#   listening port: 51820             ← WireGuard默认端口
#
# peer: xTIBA5rboUvnH4ht...
#   endpoint: 198.51.100.1:51820      ← 对端IP地址！★
#   allowed ips: 0.0.0.0/0            ← 默认路由 → 全隧道
#   latest handshake: 2 minutes, 30 seconds ago  ← 最后握手时间
#   transfer: 1.23 GiB received, 4.56 GiB sent  ← 流量统计

# === WireGuard 配置文件 ===
cat /etc/wireguard/*.conf
cat /etc/wireguard/*.conf.bak        ← 可能含历史配置
# ⚠ WireGuard配置文件含私钥! 权限应为600
# [Interface]
# PrivateKey = <base64私钥>         ← 可导出VPN身份
# Address = 10.0.0.2/24
# DNS = 10.0.0.1
# [Peer]
# PublicKey = ...
# Endpoint = vpn.example.com:51820   ← VPN服务器
# AllowedIPs = 0.0.0.0/0            ← 0.0.0.0/0表示全隧道
# PersistentKeepalive = 25

# === wg-quick 服务日志 ===
journalctl -u wg-quick@* --since "30 days ago"
# 含接口启动/停止时间和错误信息

# === WireGuard 内核模块检测 ===
lsmod | grep wireguard
modinfo wireguard
```

### 3.4 IPsec (StrongSwan / Libreswan) 取证

```bash
# === StrongSwan ===
cat /etc/ipsec.conf                  ← 主配置
cat /etc/ipsec.secrets               ← ⚠ 含预共享密钥(PSK)或私钥
ls /etc/ipsec.d/                     ← 证书/密钥目录
cat /etc/strongswan.conf

# StrongSwan日志:
journalctl -u strongswan --since "30 days ago"
cat /var/log/charon.log 2>/dev/null
# 日志含: IKE SA建立、子SA建立、证书DN、对端IP、加密套件协商

# === Libreswan ===
cat /etc/ipsec.conf
cat /etc/ipsec.secrets
journalctl -u ipsec --since "30 days ago"

# === IPsec连接状态 ===
ipsec status 2>/dev/null            ← StrongSwan
ipsec auto --status 2>/dev/null     ← Libreswan
swanctl --list-conns 2>/dev/null    ← StrongSwan swanctl (v5+)
swanctl --list-sas 2>/dev/null      ← 当前安全关联列表

# === IPsec 日志取证 ===
# 从SYN→IKE_SA_INIT→IKE_AUTH→CREATE_CHILD_SA的生命周期中重建连接时间线
grep -E "IKE_SA|CHILD_SA|initiating|establish" /var/log/charon.log 2>/dev/null | head -50
```

### 3.5 L2TP/PPTP/SSTP 遗留协议

```bash
# === xl2tpd ===
cat /etc/xl2tpd/xl2tpd.conf
cat /etc/ppp/chap-secrets          ← ⚠ 含明文用户名+密码
cat /etc/ppp/pap-secrets           ← ⚠ 同上
cat /etc/ppp/options.l2tpd.client
journalctl -u xl2tpd

# === PPTP ===
cat /etc/ppp/peers/*               ← PPTP对等体配置
journalctl -u pptp

# === SSTP ===
cat /etc/sstp-client.conf 2>/dev/null
```

### 3.6 Tailscale / ZeroTier (SD-WAN/Overlay网络)

```bash
# === Tailscale (WireGuard-based overlay) ===
tailscale status 2>/dev/null
cat /var/lib/tailscale/tailscaled.state 2>/dev/null  ← 含节点密钥+网络状态
journalctl -u tailscaled --since "30 days ago"
# 取证关键: MagicDNS名、节点IP、对等节点列表、最后连接、exit node配置

# === ZeroTier ===
zerotier-cli listnetworks 2>/dev/null
zerotier-cli listpeers 2>/dev/null
cat /var/lib/zerotier-one/identity.secret 2>/dev/null   ← ⚠ 节点私钥
cat /var/lib/zerotier-one/authtoken.secret 2>/dev/null  ← ⚠ API令牌
```

### 3.7 VPN 取证要点汇总

| 证据维度 | OpenVPN | WireGuard | IPsec | Tailscale |
|---------|---------|-----------|-------|-----------|
| 服务器IP | remote指令 | endpoint字段 | right=或remote= | coordination server |
| 私钥位置 | .key/.pem文件 | .conf文件内 | /etc/ipsec.secrets | state文件 |
| 连接日志 | openvpn.log | journalctl wg-quick | charon.log | journalctl tailscaled |
| 时间戳 | TLS握手时间 | latest handshake | IKE SA建立时间 | 最后心跳 |
| 凭证存储 | auth-user-pass文件 | 无(仅公私钥) | PSK/RSA | 设备密钥+auth token |
| 隧道类型 | tun(IP)/tap(以太) | IP only | tun | WireGuard tun |

### 3.8 VPN 流量残留检测

```bash
# 检查是否有进程仍在通过已断开的VPN接口通信（泄漏）
ss -tunap | grep -E "tun|tap|wg|ppp"

# 检查路由表中残留的VPN路由
ip route show | grep -E "tun|tap|wg|ppp"

# DNS泄漏检测
resolvectl status | grep "DNS Servers"
# 如果VPN断开但DNS仍是VPN内网的DNS服务器 → DNS泄漏

# 检查 IPv6 泄漏（VPN通常不处理IPv6）
ip -6 route show default
ss -tunap -6
```

---

## 四、防火墙取证分析

防火墙在取证中扮演双重角色：**攻击前的防御态势**（为什么攻击没被阻止）和**攻击后的阻断证据**（攻击者被主动封锁的时间线）。

### 4.1 防火墙方案识别

```bash
# === 主流Linux防火墙方案 ===
# nftables (内核原生, 现代标准 — RHEL 8+/Debian 10+/Ubuntu 20.04+ 默认)
# iptables (遗留, 仍广泛兼容 — 内核中由nftables后端模拟)
# ufw (Ubuntu简化前端, 后端调用iptables/nftables)
# firewalld (RHEL/CentOS/Fedora默认, 支持zone概念)
# bpfilter (实验性, eBPF实现)

# === 识别当前使用的防火墙 ===
# 方法1: 检查规则集
nft list ruleset 2>/dev/null | head -5
iptables -L -n 2>/dev/null | head -5

# 方法2: 检查管理服务
systemctl status nftables 2>/dev/null
systemctl status iptables 2>/dev/null
systemctl status ufw 2>/dev/null
systemctl status firewalld 2>/dev/null

# 方法3: 检查默认策略
nft list ruleset 2>/dev/null | grep "policy"
iptables -L INPUT -n 2>/dev/null | head -1
```

### 4.2 nftables 深度取证

nftables 是 Linux 防火墙的现代标准（Linux 3.13+），取证能力优于 iptables。

```bash
# === 完整规则集dump（取证实战第一步） ===
nft list ruleset -a > nftables_full_dump_$(date +%Y%m%d_%H%M%S).txt
# -a 标志输出每个规则的唯一handle → 提供精确审计线索

# === 分表分析 ===
nft list table inet filter -a       ← 最常见: inet族filter表
nft list table ip filter -a          ← IPv4-only表
nft list table ip6 filter -a         ← IPv6-only表
nft list table ip nat -a             ← NAT表
nft list table bridge filter -a      ← 桥接防火墙

# === 提取所有规则（仅规则行，不含声明） ===
nft list ruleset -a | grep -E "^[[:space:]]+[a-z].*# handle"

# === 分析默认策略 ===
nft list chain inet filter input | grep "policy"
# policy accept → 默认允许入站（宽松）
# policy drop   → 默认拒绝入站（严格）
nft list chain inet filter output | grep "policy"
# policy accept → 默认允许出站！（数据外传风险）
# policy drop   → 默认拒绝出站 → 需要显式放行 → 攻击者C2被阻断

# === 提取所有DROP规则（阻断证据） ===
nft list ruleset -a | grep -B2 "drop\|reject"

# === 具名计数器分析（nftables独有特性） ===
nft list counters                   ← 所有具名计数器
nft list counter inet filter suspicious_inbound 2>/dev/null
# 具名计数器可持久化并跨规则复用 → 精确量化某类流量

# === 具名集合分析 ===
nft list sets                       ← 所有IP/端口集合
nft list set inet filter blackhole 2>/dev/null
nft list set inet filter allowed_ssh 2>/dev/null
# 集合可能动态更新（如自动封禁IP） → 分析集合内容可知攻击者IP

# === JSON输出（程序化处理） ===
nft -j list ruleset > nftables_forensic.json
# 便于导入SIEM/ELK进行自动化分析

# === 连接跟踪表取证 ===
cat /proc/net/nf_conntrack | head -100
conntrack -L 2>/dev/null | head -100
conntrack -L -p tcp --dport 22 2>/dev/null   ← SSH连接跟踪
conntrack -S 2>/dev/null                      ← 统计摘要
# 取证关注:
# - 大量ESTABLISHED连接 → 可能的C2长连接
# - UNREPLIED状态 → SYN扫描痕迹
# - ASSURED标记 → 已确认的双向通信

# === nftables 日志追踪 ===
# nftables支持nftrace机制（比iptables LOG强大）
# 启用trace后可以看到包在规则链中的完整路径
nft monitor trace 2>/dev/null       ← 实时追踪（取证时直接采集）
# 输出含: rule handle、verdict类型、包元数据
```

### 4.3 iptables 取证（遗留系统）

```bash
# === 完整规则集dump ===
iptables-save > iptables_dump_$(date +%Y%m%d_%H%M%S).txt
iptables -L -v -n --line-numbers    ← 含命中计数器和行号
ip6tables-save
iptables -t nat -L -v -n
iptables -t mangle -L -v -n          ← 可能含TTL修改/TOS标记(隐蔽通道)

# === 分析所有表的默认策略 ===
for table in filter nat mangle raw; do
    echo "=== Table: $table ==="
    iptables -t $table -L -n 2>/dev/null | grep "^Chain"
done

# === 防火墙命中计数分析 ===
iptables -L -v -n --line-numbers | grep -v "^$" | awk '{print NR, $0}'
# pkts和bytes列 → 哪些规则被触发过
# 如果某条DROP规则的pkts=0 → 防御失效 → 可能规则顺序错误

# === UFW（Ubuntu Uncomplicated Firewall） ===
ufw status verbose 2>/dev/null
ufw status numbered 2>/dev/null
cat /etc/ufw/ufw.conf
cat /etc/ufw/user.rules             ← 实际iptables规则文件
cat /etc/ufw/before.rules
cat /etc/ufw/after.rules
# UFW日志位置:
cat /var/log/ufw.log
grep "UFW BLOCK" /var/log/ufw.log* | head -50
```

### 4.4 firewalld 取证（RHEL系）

```bash
# === firewalld 状态与配置 ===
firewall-cmd --state 2>/dev/null
firewall-cmd --list-all 2>/dev/null         ← 默认zone完整配置
firewall-cmd --list-all-zones 2>/dev/null   ← 所有zone
firewall-cmd --get-active-zones 2>/dev/null

# === firewalld 配置文件 ===
cat /etc/firewalld/firewalld.conf
ls /etc/firewalld/zones/
cat /etc/firewalld/zones/*.xml
# XML格式，含source(来源IP)、service、port、rule(family/action)

# === firewalld 富规则（rich-rules） ===
firewall-cmd --list-rich-rules 2>/dev/null
# 富规则支持: 源IP过滤、日志前缀、速率限制、审计

# === firewalld 日志 ===
journalctl -u firewalld --since "30 days ago"
# 被拒绝的连接: "FINAL_REJECT: IN=..."
```

### 4.5 防火墙日志取证分析

```bash
# === 从syslog/kern.log提取防火墙丢弃记录 ===
# iptables LOG target → /var/log/syslog (Debian) / /var/log/messages (RHEL)
grep -E "DROP|BLOCK|REJECT|IN=.*OUT=" /var/log/syslog* 2>/dev/null | head -50
grep -E "DROP|BLOCK|REJECT" /var/log/kern.log* 2>/dev/null | head -50

# === 提取防火墙日志中的关键字段 ===
# 示例日志条目:
# kernel: [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=185.220.101.1 DST=192.168.1.100 LEN=40 TOS=0x00 TTL=241 PROTO=TCP SPT=57284 DPT=22 WINDOW=1024 SYN

# === 统计被封禁最多的源IP ===
grep "UFW BLOCK\|DROP\|REJECT" /var/log/syslog* 2>/dev/null | \
  grep -oP 'SRC=\K[0-9.]+' | sort | uniq -c | sort -rn | head -20

# === 统计被攻击最多的目标端口 ===
grep "UFW BLOCK\|DROP\|REJECT" /var/log/syslog* 2>/dev/null | \
  grep -oP 'DPT=\K[0-9]+' | sort | uniq -c | sort -rn | head -20

# === 按时间线排列SYN扫描 ===
grep "SYN" /var/log/syslog* 2>/dev/null | \
  grep -oP 'SRC=\K[0-9.]+' | sort | uniq -c | sort -rn | head -20

# === 检测UDP洪水 ===
grep "PROTO=UDP" /var/log/syslog* 2>/dev/null | \
  grep -oP 'SRC=\K[0-9.]+' | sort | uniq -c | sort -rn | head -20

# === nftables 规则审计自动化 ===
# 检测不良防火墙实践:
nft list ruleset -a | grep -E "^[[:space:]]+.*accept" | grep -v "ct state.*established"
# ↑ 不符合 "先允许established再accept新连接" 最佳实践的规则
```

### 4.6 防火墙规则取证实战脚本

```bash
#!/bin/bash
# FirewallForensicCollector.sh — 防火墙取证一键采集

OUTDIR="/tmp/firewall_forensics_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

{
    echo "========== [1] nftables =========="
    nft list ruleset -a 2>/dev/null
    nft list counters 2>/dev/null
    nft list sets 2>/dev/null
    echo "--- Connection Tracking ---"
    cat /proc/net/nf_conntrack 2>/dev/null | head -200
    conntrack -S 2>/dev/null

    echo "========== [2] iptables =========="
    iptables-save 2>/dev/null
    ip6tables-save 2>/dev/null
    iptables -t nat -L -v -n 2>/dev/null
    iptables -t mangle -L -v -n 2>/dev/null

    echo "========== [3] UFW =========="
    ufw status verbose 2>/dev/null
    cat /var/log/ufw.log 2>/dev/null | tail -200

    echo "========== [4] firewalld =========="
    firewall-cmd --list-all-zones 2>/dev/null
    firewall-cmd --list-rich-rules 2>/dev/null

    echo "========== [5] Kernel Firewall Logs =========="
    grep -E "DROP|BLOCK|REJECT|UFW" /var/log/syslog 2>/dev/null | tail -200
    grep -E "DROP|BLOCK|REJECT|UFW" /var/log/kern.log 2>/dev/null | tail -200
    journalctl -k | grep -E "DROP|BLOCK|REJECT|UFW" 2>/dev/null | tail -200

    echo "========== [6] Top Firewall Statistics =========="
    echo "--- Top Blocked Source IPs ---"
    grep -E "UFW BLOCK|DROP|REJECT" /var/log/syslog* 2>/dev/null | \
      grep -oP 'SRC=\K[0-9.]+' | sort | uniq -c | sort -rn | head -20
    echo "--- Top Targeted Ports ---"
    grep -E "UFW BLOCK|DROP|REJECT" /var/log/syslog* 2>/dev/null | \
      grep -oP 'DPT=\K[0-9]+' | sort | uniq -c | sort -rn | head -20
} > "$OUTDIR/firewall_forensics.txt" 2>&1

echo "Report saved to: $OUTDIR/firewall_forensics.txt"
```

### 4.7 eBPF防火墙取证的展望（2025-2026）

```bash
# bpftool 查看加载的BPF程序（可能充当防火墙/过滤器）
bpftool prog list 2>/dev/null
bpftool net list 2>/dev/null          ← 附着在网络接口上的BPF程序

# 取证关注: 未知的BPF程序可能:
# - 在内核层面过滤/重定向流量（绕过iptables/nftables）
# - 隐藏端口或连接（Rootkit功能）
# - 实施隐蔽的数据外传隧道
```

---

## 五、抓包分析

### 5.1 抓包行动检测

在取证之前先回答关键问题：**被调查系统是否被人抓包过？** 抓包工具的存在是攻击者窃听网络流量的直接证据。

```bash
# === 检测活跃的抓包进程 ===
ps aux | grep -E "tcpdump|tshark|dumpcap|wireshark|ettercap|dsniff|bettercap|ngrep|tcpflow|netsniff"

# === 检测网卡混杂模式 ===
ip link show | grep PROMISC
grep -r "0x1003" /sys/class/net/*/flags 2>/dev/null
# 0x1003 = UP + BROADCAST + MULTICAST + PROMISC

# === 检测packet socket ===
ss -l -0 | grep "packet"
lsof 2>/dev/null | grep -i "packet_sock\|AF_PACKET"

# === 检测已保存的PCAP文件 ===
find / -name "*.pcap" -o -name "*.pcapng" -o -name "*.cap" 2>/dev/null | head -30
find / -name "dump*" -path "*/tmp/*" -o -name "*.pcap" -path "*/dev/shm/*" 2>/dev/null

# === 检查tcpdump是否被安装 ===
which tcpdump 2>/dev/null
stat /usr/sbin/tcpdump 2>/dev/null
# 取证关注: tcpdump被安装在非标准路径 → 可能被攻击者编译部署
dpkg -V tcpdump 2>/dev/null  # 包完整性验证
rpm -V tcpdump 2>/dev/null
```

### 5.2 tcpdump 取证采集

```bash
# === 基础采集（取证响应时优先运行） ===
# 限制采集量：每1000个包为一个PCAP，避免撑满磁盘
tcpdump -i any -s 0 -c 10000 -w evidence_$(date +%Y%m%d_%H%M%S).pcap

# === BPF过滤器（精准采集） ===
# 仅采集到可疑IP的流量
tcpdump -i eth0 host 185.220.101.1 -w target_ip.pcap
# 仅采集可疑端口
tcpdump -i eth0 port 4444 or port 1337 or port 8080 -w suspicious_ports.pcap
# 仅采集TCP SYN（扫描检测）
tcpdump -i eth0 'tcp[tcpflags] & (tcp-syn) != 0 and tcp[tcpflags] & (tcp-ack) == 0' -w syn_packets.pcap
# 排除SSH流量（减少噪音）
tcpdump -i eth0 not port 22 -w no_ssh.pcap
# DNS流量
tcpdump -i eth0 port 53 -w dns_traffic.pcap
# ICMP（隧道检测）
tcpdump -i eth0 icmp -w icmp_traffic.pcap

# === 取证级滚动采集（持续证据保全） ===
tcpdump -i eth0 -s 0 -C 500 -W 100 -Z root -w /evidence/forensic_ring.pcap &
# -s 0        : 抓取完整包
# -C 500      : 每500MB轮转一个文件
# -W 100      : 保留100个文件(50GB滚动窗口)
# -Z root     : 降低权限风险
```

### 5.3 tshark PCAP分析

```bash
# === 统计信息 ===
tshark -r capture.pcap -q -z io,phs               ← 协议层次统计
tshark -r capture.pcap -q -z conv,tcp             ← TCP对话统计
tshark -r capture.pcap -q -z conv,ip              ← IP对统计
tshark -r capture.pcap -q -z endpoints,ip         ← 端点IP统计
tshark -r capture.pcap -q -z io,stat,10           ← 每10秒IO统计

# === 字段提取 ===
# HTTP请求
tshark -r capture.pcap -Y "http.request" -T fields \
  -e frame.time -e ip.src -e http.host -e http.request.uri

# DNS查询
tshark -r capture.pcap -Y "dns.flags.response == 0" -T fields \
  -e frame.time -e ip.src -e dns.qry.name -e dns.qry.type

# TLS SNI（加密流量中的域名指示）
tshark -r capture.pcap -Y "tls.handshake.extensions_server_name" -T fields \
  -e frame.time -e ip.src -e ip.dst -e tls.handshake.extensions_server_name

# DHCP请求（主机名发现）
tshark -r capture.pcap -Y "dhcp.option.dhcp == 12" -T fields \
  -e frame.time -e dhcp.option.hostname -e dhcp.option.dhcp_server

# === 异常检测 ===
# 超长DNS名（DNS隧道指标）
tshark -r capture.pcap -Y "dns.qry.name.len > 50" -T fields \
  -e ip.src -e dns.qry.name

# DNS TXT查询（DNS隧道常用）
tshark -r capture.pcap -Y "dns.qry.type == 16" -T fields \
  -e ip.src -e dns.qry.name

# SYN扫描检测（大量SYN，无ACK）
tshark -r capture.pcap -q -z conv,tcp | awk '$2 > 50 {print}'
# 单个IP发起超过50个TCP会话 → 可能端口扫描

# === 文件提取 ===
# 从HTTP流量提取对象
tshark -r capture.pcap --export-objects "http,/tmp/http_objects/"
ls -la /tmp/http_objects/

# 从SMB提取文件
tshark -r capture.pcap --export-objects "smb,/tmp/smb_objects/" 2>/dev/null

# === 特定TCP流的原始data提取 ===
tshark -r capture.pcap -Y "tcp.stream eq 5" -T fields -e data > stream5_hex.txt
cat stream5_hex.txt | tr -d ':\n' | xxd -r -p > stream5_raw.bin
file stream5_raw.bin
```

### 5.4 PCAP证据完整性

```bash
# === 哈希（采集后立即执行） ===
sha256sum capture.pcap > capture.pcap.sha256
sha256sum -c capture.pcap.sha256     ← 验证完整性

# === PCAP文件头验证 ===
xxd capture.pcap | head -5
# 正确: a1 b2 c3 d4 (big-endian) 或 d4 c3 b2 a1 (little-endian)
#   + 版本号 00 02 00 04 (v2.4)
# 异常: 文件头被破坏 → 可能被截断或篡改

# capinfos (Wireshark工具集)
capinfos capture.pcap
# 输出: 文件大小、包数、时间范围、平均包速率、接口名等
```

### 5.5 PCAP深度分析：攻击模式识别

```bash
# === C2 Beacon 检测 ===
# 规律性心跳连接 → 定期外连到同一IP/端口
tshark -r capture.pcap -q -z conv,tcp | \
  awk '{print $1, $2, $3, $4}' | sort -u
# 手动检查是否有固定间隔的连接模式

# === DNS隧道检测 ===
# 大量DNS TXT查询到同一域名
tshark -r capture.pcap -Y "dns.qry.type == 16" -T fields \
  -e ip.src -e dns.qry.name | sort | uniq -c | sort -rn
# 单个域名被查询数百次 → 极可疑

# === 数据外传检测 ===
# 出站流量远大于入站流量
tshark -r capture.pcap -q -z conv,tcp | \
  awk '{if ($5 > 1000000) print $1, $2, "Bytes sent:", $5}'

# === HTTP POST大文件（数据外传） ===
tshark -r capture.pcap -Y "http.request.method == POST" -T fields \
  -e frame.time -e ip.src -e ip.dst -e http.content_length | \
  awk '$4 > 1000000 {print}'   ← 大于1MB的POST

# === 恶意User-Agent ===
tshark -r capture.pcap -Y "http.user_agent" -T fields \
  -e http.user_agent | sort -u
# 非浏览器UA: python-requests, curl, wget, nmap, sqlmap, nikto, gobuster

# === Beacon间隔分析（检测C2规律性） ===
tshark -r capture.pcap -Y "tcp.flags.push == 1" -T fields \
  -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport | \
  grep "185.220" | awk '{print $1}' | sort -n
# 用相邻时间戳差值检测固定间隔 → 自动化Beacon的指标
```

### 5.6 tcpdump/tshark 一键取证脚本

```bash
#!/bin/bash
# PacketCaptureForensics.sh — 取证级抓包+分析

OUTDIR="/tmp/pcap_forensics_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[1/6] Detecting existing captures and sniffers..."
ps aux | grep -E "tcpdump|tshark|dumpcap|wireshark|ettercap" > "$OUTDIR/sniffer_processes.txt"
ip link show | grep PROMISC > "$OUTDIR/promiscuous_interfaces.txt"
find / -maxdepth 5 -name "*.pcap" -o -name "*.pcapng" 2>/dev/null > "$OUTDIR/existing_pcaps.txt"

echo "[2/6] Capturing live traffic sample (60 seconds)..."
timeout 60 tcpdump -i any -s 0 -c 5000 -w "$OUTDIR/live_sample.pcap" 2>/dev/null

echo "[3/6] Generating PCAP statistics..."
capinfos "$OUTDIR/live_sample.pcap" > "$OUTDIR/capinfos.txt" 2>/dev/null
tshark -r "$OUTDIR/live_sample.pcap" -q -z io,phs > "$OUTDIR/protocol_hierarchy.txt" 2>/dev/null
tshark -r "$OUTDIR/live_sample.pcap" -q -z conv,tcp > "$OUTDIR/tcp_conversations.txt" 2>/dev/null
tshark -r "$OUTDIR/live_sample.pcap" -q -z conv,ip > "$OUTDIR/ip_conversations.txt" 2>/dev/null

echo "[4/6] Extracting DNS queries..."
tshark -r "$OUTDIR/live_sample.pcap" -Y "dns.flags.response == 0" -T fields \
  -e frame.time -e ip.src -e dns.qry.name 2>/dev/null > "$OUTDIR/dns_queries.txt"

echo "[5/6] Extracting HTTP requests..."
tshark -r "$OUTDIR/live_sample.pcap" -Y "http.request" -T fields \
  -e frame.time -e ip.src -e ip.dst -e http.host -e http.request.uri 2>/dev/null > "$OUTDIR/http_requests.txt"

echo "[6/6] Extracting TLS SNI..."
tshark -r "$OUTDIR/live_sample.pcap" -Y "tls.handshake.extensions_server_name" -T fields \
  -e frame.time -e ip.src -e ip.dst -e tls.handshake.extensions_server_name 2>/dev/null > "$OUTDIR/tls_sni.txt"

echo "=== Summary ==="
echo "Total packets captured: $(tshark -r "$OUTDIR/live_sample.pcap" -q -z io,stat,0 2>/dev/null | tail -1)"
echo "DNS queries: $(wc -l < "$OUTDIR/dns_queries.txt")"
echo "HTTP requests: $(wc -l < "$OUTDIR/http_requests.txt")"
echo "TLS SNI entries: $(wc -l < "$OUTDIR/tls_sni.txt")"
echo "Report saved to: $OUTDIR"
```

### 5.7 高级抓包：SSL/TLS解密

```bash
# === 使用SSLKEYLOGFILE解密（需要端点权限） ===
# 在目标浏览器/应用启动前设置环境变量:
export SSLKEYLOGFILE=/tmp/sslkeylog_forensic.txt
# 然后启动浏览器/curl/wget，密钥自动写入该文件
# 在Wireshark中: Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename

# === 取证要点 ===
# - SSLKEYLOGFILE 仅对支持此功能的应用有效（Chromium/Firefox/libcurl）
# - 这是解密TLS流量的最干净方法（不解密非目标流量）
# - 该方法只能在受控的取证环境中使用（需要重启目标应用）
# - 文件包含pre-master secrets → 安全销毁
```

---

## 六、2025-2026 网络取证前沿

### 6.1 eBPF网络可观测性

```bash
# bpftrace 网络事件追踪
bpftrace -e 'kprobe:tcp_connect { printf("PID %d connecting to %s:%d\n", pid, comm, arg1); }'
# 实时追踪所有TCP连接发起，对Rootkit透明！
# 取证应用: 即使攻击者篡改了netstat/ss，eBPF仍能捕获连接事件

# Cilium/Tetragon — eBPF-based网络安全可观测性
# 可记录每个网络流、DNS请求、TLS SNI，甚至应用层协议
# 这些数据保存在内核eBPF maps中，攻击者难以清理
```

### 6.2 加密流量分析（ETA/Encrypted Traffic Analysis）

- **TLS指纹（JA3/JA4）**: 从ClientHello的密码套件+扩展字段计算指纹 → 识别恶意软件C2（即使使用TLS 1.3）
- **SNI明文泄露**: 尽管TLS 1.3加密了证书，但SNI在ClientHello中明文 → 可记录C2域名
- **Encrypted ClientHello (ECH)** : TLS 1.3的ECH扩展可加密SNI → 但2025年仍未广泛部署
- **QUIC/HTTP3取证**: UDP 443上的QUIC流量日益增长 → 传统TLS分析工具失效

### 6.3 Linux网络命名空间（容器取证）

```bash
# 每个容器/Pod有独立网络命名空间
lsns -t net                          ← 列出所有网络命名空间
ip netns list                        ← 命名网络命名空间
# 取证影响: 需要进入每个命名空间独立采集网络证据
# nsenter -t <PID> -n -- <命令> ← 进入目标进程的网络命名空间
```

### 6.4 网络取证自动化

- **Stenographer**: Google开发的网络包记录器，高速完整包捕获
- **Moloch/Arkime**: 大规模PCAP索引和检索
- **Zeek + Kafka**: 实时网络元数据采集管道 → SIEM
- **eBPF + Tetragon**: 内核层网络可观测性 + 安全策略执行

---

## 七、网络取证要点速查表

| 维度 | 关键命令 | 关键文件 |
|------|---------|---------|
| 接口配置 | `ip addr; ip route; networkctl` | `/etc/netplan/*.yaml`, `/etc/NetworkManager/system-connections/` |
| DNS | `resolvectl status; cat /etc/resolv.conf` | `/etc/hosts`, `/etc/nsswitch.conf` |
| 连接状态 | `ss -tunap; lsof -i` | `/proc/net/tcp`, `/proc/net/udp` |
| WiFi历史 | `grep ssid /etc/NetworkManager/system-connections/*` | `.nmconnection`文件 + `timestamp=` |
| 蓝牙配对 | `ls /var/lib/bluetooth/*/*/info` | `info`文件 + 设备名/信任状态 |
| OpenVPN | `grep remote /etc/openvpn/*.conf` | `.conf`文件 + `auth-user-pass`凭证文件 |
| WireGuard | `wg show; wg showconf` | `/etc/wireguard/*.conf` (含私钥!) |
| IPsec | `swanctl --list-sas; ipsec status` | `/etc/ipsec.secrets` (含PSK/私钥) |
| Tailscale | `tailscale status` | `/var/lib/tailscale/tailscaled.state` |
| nftables | `nft list ruleset -a; nft list counters` | `/etc/nftables.conf` |
| iptables | `iptables-save; iptables -L -v -n` | `/etc/iptables/rules.v4` |
| UFW | `ufw status verbose` | `/var/log/ufw.log` |
| firewalld | `firewall-cmd --list-all-zones` | `/etc/firewalld/zones/*.xml` |
| 抓包检测 | `ip link show \| grep PROMISC; ss -l0 \| grep packet` | 现有 `*.pcap`/`*.pcapng` 文件 |
| PCAP分析 | `tshark -r capture.pcap -q -z ...` | 对象导出: `tshark --export-objects` |

---

## 相关页面

- [[03-技术体系/03.2-操作系统取证/Linux取证框架|Linux 取证框架]]
- [[03-技术体系/03.13-Linux取证/Linux基本信息分析深度指南|Linux 基本信息分析]]
- [[03-技术体系/03.13-Linux取证/Linux进程与内存取证|Linux 进程与内存取证]]
- [[03-技术体系/03.13-Linux取证/Linux日志体系|Linux 日志体系]]
- [[03-技术体系/03.13-Linux取证/Linux容器取证|Linux 容器取证]]
- [[03-技术体系/03.4-网络取证/网络流量分析深度指南|网络流量分析深度指南]]
- [[03-技术体系/03.3-内存取证/网络连接与Socket分析|网络连接与Socket分析]]
- [[03-技术体系/03.11-二进制逆向分析/网络抓包分析深度指南|网络抓包分析深度指南]]
- [[03-技术体系/03.12-服务器取证/服务器集群架构与负载均衡取证深度指南|服务器集群与负载均衡取证]]
- [[03-技术体系/03.12-服务器取证/Docker与容器取证固定深度指南|Docker 容器取证]]
