---
tags: [基础, Windows, 网络编程, Winsock, C2, 恶意软件]
category: 二进制逆向
aliases: [Windows Network Programming, Winsock API, C2 Communication]
related: [动态调试-x64dbg-lldb, PE文件分析-Windows, 流量捕获基础]
---

# Windows 网络编程基础

Winsock2 API 是 Windows 恶意软件 C2 通信的底层基础。本页聚焦逆向分析中如何识别和追踪网络行为，配合 [[03-技术体系/03.4-网络取证/流量捕获基础|流量捕获]] 形成闭环。

---

## 一、Winsock2 API 调用链

### 1.1 标准 TCP 客户端调用序列

```
WSAStartup()        ← 初始化 Winsock 库
    │
socket()            ← 创建套接字 (AF_INET, SOCK_STREAM, IPPROTO_TCP)
    │
    ├── gethostbyname() / getaddrinfo()    ← DNS 解析域名→IP
    │
connect()           ← ★ 连接 C2 服务器 (sockaddr_in 中含 IP:Port)
    │
send()              ← ★ 发送数据 (主机指纹/心跳/命令结果)
    │
recv()              ← ★ 接收数据 (C2 命令/载荷)
    │
closesocket()       ← 关闭连接
    │
WSACleanup()        ← 清理 Winsock
```

### 1.2 核心数据结构

```c
// sockaddr_in — 连接目标的 IP 和端口
struct sockaddr_in {
    short    sin_family;   // AF_INET (0x0002)
    uint16_t sin_port;     // ★ 端口号（网络字节序 = 大端）
    struct in_addr sin_addr; // ★ IP 地址
};
// 取证关键: 在 connect() 断点处，sockaddr_in 中包含 C2 地址

// sockaddr_in 在内存中的布局:
// +0  02 00          ← AF_INET
// +2  1F 90          ← 端口 0x1F90 = 8080 (大端 → 小端转换)
// +4  7F 00 00 01    ← IP 127.0.0.1
```

### 1.3 识别 Import Table 中的网络 API

```python
import pefile

NETWORK_IMPORTS = {
    'WS2_32.dll': ['connect', 'send', 'recv', 'socket', 'WSAStartup',
                   'WSASocket', 'gethostbyname', 'getaddrinfo',
                   'inet_pton', 'inet_addr', 'htons', 'WSAConnect'],
    'wininet.dll': ['InternetOpen', 'InternetConnect', 'HttpOpenRequest',
                    'HttpSendRequest', 'InternetReadFile'],
    'winhttp.dll': ['WinHttpOpen', 'WinHttpConnect', 'WinHttpOpenRequest',
                    'WinHttpSendRequest', 'WinHttpReceiveResponse'],
}

def check_network_capability(filepath):
    """检测 PE 文件的网络能力"""
    pe = pefile.PE(filepath)
    findings = {}
    
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry.dll.decode()
        if dll_name in NETWORK_IMPORTS:
            imports = []
            for imp in entry.imports:
                if imp.name and imp.name.decode() in NETWORK_IMPORTS[dll_name]:
                    imports.append(imp.name.decode())
            if imports:
                findings[dll_name] = imports
    
    # 评估风险
    risk = 'NONE'
    if 'WS2_32.dll' in findings:
        has_all = all(api in findings['WS2_32.dll'] 
                      for api in ['connect', 'send', 'recv'])
        if has_all:
            risk = 'FULL_C2_CAPABLE'  # 具备完整 C2 通信能力
    
    return findings, risk
```

---

## 二、C2 通信逆向分析

### 2.1 动态 API 解析检测

恶意软件常使用 `GetProcAddress` 动态获取 API 地址以逃避静态 IAT 检测：

```c
// 恶意软件模式：运行时加载 ws2_32.dll → 解析 API
HMODULE hWS2 = LoadLibraryA("ws2_32.dll");
// 字符串 "ws2_32.dll" "connect" "send" 可能被 XOR 加密
typedef int (WINAPI *pConnect)(SOCKET, const struct sockaddr*, int);
pConnect _connect = (pConnect)GetProcAddress(hWS2, "connect");
```

```python
# 逆向检测: IDA 中搜索 GetProcAddress 调用
# IDA Python:
import idautils

def find_dynamic_resolution():
    """查找所有 GetProcAddress 调用"""
    gpa_ea = idc.get_name_ea_simple("GetProcAddress")
    for xref in idautils.XrefsTo(gpa_ea):
        print(f"GetProcAddress called from {hex(xref.frm)}")
        # 回溯列出被解析的 API 名
```

### 2.2 connect 断点获取 C2 地址

```python
# x64dbg 脚本: 在 connect 处下断，自动记录 C2 地址
# x64dbg Python 插件:
"""
from x64dbgpy import *

# 在 WS2_32.connect 下断点
SetBreakpoint('ws2_32.dll', 'connect')

def on_connect():
    # ESP+4 = sockaddr_in 指针
    sockaddr = ReadDword(ESP + 4)
    port = ReadWord(sockaddr + 2)
    port = ((port & 0xFF) << 8) | ((port >> 8) & 0xFF)  # ntohs
    ip_octets = [ReadByte(sockaddr + 4 + i) for i in range(4)]
    ip = '.'.join(str(b) for b in ip_octets)
    print(f'[C2] connect to {ip}:{port}')
"""
```

### 2.3 加密通信检测

**send/recv 前后加解密常见模式**：

```c
// 模式 1: XOR 单字节
for (int i = 0; i < len; i++) data[i] ^= 0x5A;

// 模式 2: Base64 编码 (send 前)
// 搜索特征: 包含 "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" 的表

// 模式 3: RC4 流密码
// 特征: 256 字节的 S-box 初始化循环 (i=0; i<256; i++)
```

**IDA 中识别加密**：

| 加密模式 | IDA 中特征 |
|---|---|
| XOR | 循环中对每个字节 `xor [reg], const` |
| Base64 | 65 字节字母表 + 位操作 `shl/shr` |
| RC4 | 256 字节 S-box + swap 循环 + XOR |
| AES | `aesenc` / `aesenclast` 指令（Intel AES-NI）或 S-box 表查找 |

---

## 三、常见 C2 协议模式

### 3.1 HTTP/HTTPS C2

```
HTTP C2 特征:
- User-Agent: 自定义或伪造浏览器
- URL: 看似正常的路径 (/news.php, /api/v1/data, /index.html)
- Cookie: 可能承载加密的指令/数据
- POST Body: 加密或 Base64 编码的数据

恶意指标:
- 非浏览器进程发起 HTTP 请求
- 固定的周期心跳（Beacon interval）
- User-Agent 与进程强相关但不匹配
```

**Wireshark 显示过滤器**：

```
# HTTP 请求
http.request

# HTTP POST 请求
http.request.method == "POST"

# 特定 User-Agent
http.user_agent contains "Mozilla"

# DNS 查询
dns && !dns.resp

# HTTPS Client Hello (SNI)
tls.handshake.type == 1 && tls.handshake.extensions_server_name
```

### 3.2 原始 TCP C2

```
原始 TCP C2 特征:
- 非标准端口上的 TCP 流
- 无 HTTP 头的二进制数据
- 端口伪装: 使用 80/443 端口但非 HTTP/HTTPS 协议
- 短连接: 仅在需要通信时连接

tshark 批处理:
tshark -r capture.pcap -Y "tcp && !http && !tls" \
  -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport
```

### 3.3 DNS 隧道检测

```
DNS 隧道特征:
- 过长的子域名请求（> 50 字符）
- 异常大量的 TXT/MX/CNAME 查询
- 单一域的高频查询

tshark 批量分析:
tshark -r capture.pcap -Y "dns" \
  -T fields -e dns.qry.name | sort | uniq -c | sort -rn
```

---

## 四、恶意网络行为指标

| 指标 | 检测方法 | 风险 |
|---|---|---|
| 非浏览器进程调用 `connect` | IAT 分析 + Process Monitor | 🔴 C2 连接 |
| `GetProcAddress` + `ws2_32` | IDA 交叉引用 | 🟡 隐瞒网络意图 |
| 固定周期网络请求 | Wireshark I/O Graph | 🔴 Beacon 心跳 |
| HTTP 端口上的非 HTTP 流量 | tshark 协议统计 | 🟡 端口伪装 |
| DNS TXT 查询过大 | tshark DNS 统计 | 🔴 DNS 隧道 |
| SSL 证书自签名 + 非标准 CA | Wireshark TLS 解析 | 🟡 自定义 C2 |
| XOR/Base64 操作在 send/recv 附近 | IDA 交叉引用 | 🔴 加密通信 |

---

## 五、实战：分析一个 C2 样本

```
分析流程:
1. PE-bear 检查 IAT → WS2_32.connect/send/recv 存在 → 网络能力确认
2. x64dbg 在 connect 设断 → 运行 → 捕获 sockaddr_in (IP:Port)
3. 在 send 设断 → 检查缓冲区（可能是主机信息: hostname/username/OS）
4. 在 recv 设断 → 检查接收到的数据（C2 命令）
5. 分析 send/recv 前后的数据处理（加密/解密循环）
6. Wireshark 抓包验证 → 确认 C2 通信模式
7. 提取 IOC: C2 IP/Domain/Port/User-Agent/加密密钥/心跳间隔
```

---

## 相关页面

- [[03-技术体系/03.4-网络取证/流量捕获基础|流量捕获基础]]
- [[03-技术体系/03.4-网络取证/入侵检测与流量异常|入侵检测与流量异常]]
- [[03-技术体系/03.11-二进制逆向分析/PE文件分析-Windows|PE 文件分析]]
- [[03-技术体系/03.11-二进制逆向分析/动态调试-x64dbg-lldb|动态调试 x64dbg/lldb]]
- [[05-工具平台/05.2-开源取证工具/Wireshark|Wireshark]]
