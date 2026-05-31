---
tags: [技术体系, 内存取证, 网络]
category: 内存取证
aliases: [Netscan, 网络连接分析]
related: [内存取证基础, 进程枚举与分析, 网络取证]
---

# 网络连接与 Socket 分析

内存中的网络连接信息不受主机防火墙和日志篡改的影响，是最可靠的网络活动证据。

## 关键命令

### Volatility 3
```bash
vol3 -f mem.dmp windows.netscan          # 网络连接和监听端口
vol3 -f mem.dmp windows.netstat          # TCP/UDP 连接（ActiveProcessLinks 方式）
```

### Volatility 2
```bash
vol2 -f mem.dmp --profile=Win10x64 netscan
vol2 -f mem.dmp --profile=Win10x64 connections   # 仅 TCP（XP/2003）
vol2 -f mem.dmp --profile=Win10x64 connscan      # 扫描方式（含已关闭连接）
vol2 -f mem.dmp --profile=Win10x64 sockets       # 所有 socket
```

## 分析要点

### 1. 识别 C2 通信
- 出站连接到非标准端口（如端口 4444、1337、8080、8443 等）
- 连接到已知恶意 IP（查询威胁情报）
- 规律的 Beacon 行为（固定间隔的心跳连接）
- 连接已关闭的 IP：旧的 C2 切换了服务器

### 2. 反向 Shell 检测
```
# 典型反向 shell 模式
src: victim_ip:high_port → dst: attacker_ip:4444  (外连到攻击者)
src: attacker_ip:any → dst: victim_ip:4444        (攻击者连接绑定 shell)
```

### 3. 横向移动证据
- SMB（445）、RDP（3389）、WinRM（5985/5986）的内部连接
- PsExec 使用 ADMIN$ 共享（445）→ 内存中残留连接状态
- WMI 远程执行 → 出站 DCOM 连接（135）

### 4. 数据窃取检测
- 大量数据流向外部 IP 的长连接
- FTP 数据端口（20）、HTTP POST 巨量数据
- DNS 隧道（大量 DNS TXT 查询，单一域名）

## 与其他证据交叉验证
```bash
# 提取 IP 和时间 → 与防火墙日志比对
# 提取 DNS 查询 → 与 DNS 缓存比对
# 提取进程 + PID → 与 netscan 的 Owner 字段关联
```

## 相关页面

- [[03-技术体系/03.3-内存取证/内存取证基础|内存取证基础]]
- [[03-技术体系/03.4-网络取证/入侵检测与流量异常|入侵检测]]
- [[03-技术体系/03.3-内存取证/恶意代码内存检测|恶意代码检测]]
