---
tags: [技术体系, 移动取证, Android, 抓包, 云数据, 流量分析, 证据固定]
category: 移动取证
aliases: [App Cloud Data Forensics, 流量分析, 抓包取证, API逆向, 云数据固定]
related: [安卓APK程序分析, APK应用类型与逆向策略, Android逆向分析深度指南, 手机云取证总览]
---

# APP 云数据分析

现代 App 的核心数据和业务逻辑都在云端。抓包分析是打通"客户端→服务端"数据链路的关键取证技能。

---

## 一、数据抓包

### 1.1 抓包基础原理

```
App 网络请求路径:
┌──────────┐     ┌──────────────┐     ┌──────────┐
│  App     │ ──→ │ 代理/MITM    │ ──→ │  服务器   │
│ (客户端)  │ ←── │ (抓包工具)    │ ←── │ (云端)   │
└──────────┘     └──────────────┘     └──────────┘

抓包前提:
1. App 的 HTTPS 请求走系统代理
2. 代理的 CA 证书被设备信任
3. App 没有 SSL Pinning（证书锁定）
4. 没有代理检测/VPN检测
```

### 1.2 代理抓包工具对比

| 工具 | 适用场景 | 优势 | 劣势 |
|---|---|---|---|
| **Charles** | 快速日常分析 | 界面直观、Rewrite/Map Local 好用 | 付费，不支持透明代理 |
| **Burp Suite** | 安全测试/重放攻击 | 功能最全（Repeater/Intruder/Scanner） | 社区版限速 |
| **mitmproxy** | 命令行/自动化/脚本化 | 开源、Python API、透明代理 | 无 GUI |
| **Reqable** | 国产替代、新体验 | 界面现代、支持 HTTP/2、性能好 | 较新，生态小 |
| **Fiddler Everywhere** | Windows 用户 | 跨平台、界面好 | 付费，功能不如 Burp |
| **Proxyman** | macOS/iOS | Apple 生态原生 | 仅 macOS |

```bash
# mitmproxy 安装与基础使用
pip install mitmproxy

# 启动 Web 界面代理（端口 8080）
mitmweb --listen-port 8080

# 透明代理模式（捕获所有流量，无需设置系统代理）
mitmproxy --mode transparent --listen-port 8080

# Python 脚本模式（全自动化分析）
mitmdump -s analyze_script.py -w traffic.flow

# CA 证书安装
# 1. 手机浏览器访问 mitm.it
# 2. 下载对应平台证书
# 3. Android: 设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书
# 4. 如果是系统证书（Android 14+ 需要 Magisk 模块）
```

### 1.3 Burp Suite 完整配置

```bash
# 1. Burp Proxy 设置
# Proxy → Options → Add listener: 0.0.0.0:8080
# 勾选 "Support invisible proxying"

# 2. 导出 CA 证书
# Proxy → Options → Import/Export CA certificate
# 导出为 DER 格式 → cacert.der

# 3. 推送证书到设备
adb push cacert.der /sdcard/

# 4. 在设备上安装
# 设置 → 安全 → 加密与凭据 → 从存储设备安装

# 5. 设置 WiFi 代理
# Settings → WiFi → 修改网络 → 手动代理
# 主机: <PC_IP> 端口: 8080

# 6. 验证
# 设备浏览器访问 http://burpsuite
# → 看到 Burp 欢迎页 = 配置成功
```

### 1.4 SSL Pinning 绕过 — 完整对抗方案

#### 1.4.1 SSL Pinning 原理

```
App 中常见的 4 种证书锁定方式:
├── OkHttp CertificatePinner
│   └── certificatePinner("sha256/AAAAAAA...")
├── TrustManager 自定义
│   └── checkServerTrusted() 方法中自定义校验
├── Network Security Config (Android 7+)
│   └── res/xml/network_security_config.xml
│       └── <pin-set><pin digest="SHA-256">AAAAAAA...</pin>
└── Native 层 SSL (BoringSSL / OpenSSL)
    └── Flutter、React Native、纯 C++ 网络库
```

#### 1.4.2 绕过方案层次

| 层次 | 方法 | 工具 | 适用场景 |
|---|---|---|---|
| **L1: 快速绕过** | 预修改 APK（去除 Pinning） | apk-mitm / reFlutter | 无加固、可重打包 |
| **L2: Java 层 Hook** | Hook OkHttp/TrustManager | Frida / Objection | 标准 Java 网络库 |
| **L3: Native 层 Hook** | Hook BoringSSL | Frida SSL-KillSwitch | Flutter / NDK 网络 |
| **L4: 内核旁路** | eBPF uprobe | eCapture | 反Frida检测/加固 |
| **L5: 加密函数截获** | Hook SSL_read/SSL_write | r0capture | 万能方案 |

#### 1.4.3 Objection — 一键绕过

```bash
# 最简单的方式
objection -g com.target.app explore
# 在 objection shell 中:
android sslpinning disable

# 等同于自动 Hook:
# - OkHttp3 CertificatePinner.check()
# - TrustManagerImpl.checkServerTrusted()
# - X509TrustManagerExtensions.checkServerTrusted()
# - conscrypt TrustManagerImpl.verifyChain()
```

#### 1.4.4 Frida 通用 SSL Bypass 脚本

```javascript
// universal_ssl_bypass.js
Java.perform(function() {
    // === OkHttp3 ===
    try {
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function(hostname, list) {
            console.log("[+] OkHttp pinning bypassed: " + hostname);
            return;
        };
    } catch (e) {}

    // === TrustManager (系统) ===
    try {
        var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
        TrustManagerImpl.verifyChain.implementation = function(untrustedChain, trustAnchor, host, clientAuth, isClientTrusted, optional) {
            console.log("[+] TrustManager bypassed: " + host);
            return untrustedChain;
        };
    } catch (e) {}

    // === X509TrustManagerExtensions ===
    try {
        var Extensions = Java.use("android.net.http.X509TrustManagerExtensions");
        Extensions.checkServerTrusted.implementation = function(chain, authType, host) {
            console.log("[+] X509Extensions bypassed: " + host);
            return chain;
        };
    } catch (e) {}

    // === Custom TrustManager (常见第三方) ===
    var TrustManager = Java.use("javax.net.ssl.X509TrustManager");
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    var TrustManagers = SSLContext.getInstance("TLS").getTrustManagers();
    // ... 替换所有 TrustManager 为空实现
});

// === Native 层 BoringSSL (Flutter 等) ===
setTimeout(function() {
    var libflutter = Module.findBaseAddress("libflutter.so");
    if (libflutter) {
        var verify = Module.findExportByName("libflutter.so", 
            "ssl_crypto_x509_session_verify_cert_chain");
        if (verify) {
            Interceptor.attach(verify, {
                onLeave: function(retval) {
                    retval.replace(1); // 强制返回 true
                }
            });
        }
    }
}, 3000);
```

#### 1.4.5 Android 系统证书注入

```bash
# Android 11: 挂载系统分区注入
adb root
adb remount
# 计算证书 hash
HASH=$(openssl x509 -inform DER -subject_hash_old -in burp.der | head -1)
adb push burp.der /system/etc/security/cacerts/${HASH}.0
adb shell chmod 644 /system/etc/security/cacerts/${HASH}.0
adb reboot

# Android 12-13: Magisk 模块
# 安装 "Always Trust User Certificates" 模块
# → 自动将用户 CA 提升为系统 CA

# Android 14+: Magisk + overlay 模块
# Tim Perry 方法:
# https://timjperry.com/android-14-system-certificate-injection
```

### 1.5 r0capture — Hook 层万能抓包

> **核心原理**：Hook `libssl.so` 中 `SSL_read()` / `SSL_write()`，在 TLS 加密前/解密后直接获取明文。**不依赖代理、不修改系统证书**。

```bash
# 安装
git clone https://github.com/r0ysue/r0capture.git
cd r0capture
pip install -r requirements.txt

# Spawn 模式（从启动开始抓）
python r0capture.py -U -f com.target.app -pcap output.pcap

# Attach 模式（附加到运行中的进程）
python r0capture.py -U com.target.app -pcap output.pcap

# 远程连接
python r0capture.py -host 192.168.1.100:27042 com.target.app -pcap output.pcap

# 详细输出（显示明文内容）
python r0capture.py -U -f com.target.app -pcap output.pcap -v
```

**r0capture 核心优势**：
- 通杀 Android 7-16 全版本
- 无视证书校验/SSL Pinning/mTLS
- 通杀 HTTP/WebSocket/FTP/Protobuf/gRPC
- 支持 OkHttp/Retrofit/Volley/HttpURLConnection
- 无视加固（整体壳/二代壳/VMP）
- 自动导出客户端证书（.p12）
- 输出标准 PCAP → Wireshark 分析

### 1.6 eCapture — eBPF 内核级抓包（反检测王牌）

> **核心原理**：Linux eBPF uprobe 在内核态钩住加密库函数，**完全旁观、不修改目标进程**。因无 Frida 特征，加固 App 无法检测。

```bash
# 安装
# 设备需要: Android 13+ 或内核 ≥5.10
adb push ecapture /data/local/tmp/
adb shell chmod 755 /data/local/tmp/ecapture

# TLS 流量捕获
adb shell /data/local/tmp/ecapture tls -p <PID> -m text

# Go 语言应用 TLS (crypto/tls)
adb shell /data/local/tmp/ecapture gotls -p <PID>

# MySQL 查询审计
adb shell /data/local/tmp/ecapture mysqld -p <PID>

# PostgreSQL 查询审计
adb shell /data/local/tmp/ecapture postgres -p <PID>
```

**eCapture vs r0capture 选择**：

| 维度 | r0capture | eCapture |
|---|---|---|
| 原理 | Frida Hook | eBPF uprobe |
| 检测风险 | 中（有 Frida 特征） | 极低（内核旁观） |
| 设备要求 | Root + Frida Server | Android 13+ / 内核 5.10+ |
| 协议支持 | HTTP/WS/FTP/Protobuf | TLS/GoTLS/DB 查询 |
| 输出格式 | PCAP | 明文文本 |
| 加固对抗 | ✅ 大部分有效 | ✅ 几乎通杀 |

### 1.7 各网络库抓包策略

| 网络库 | SSL Pinning 绕过点 | 抓包方案 |
|---|---|---|
| **OkHttp3** | `CertificatePinner.check()` | Frida Hook |
| **OkHttp4 (Kotlin)** | `CertificatePinner` (Kotlin 协程) | Frida + Kotlin 协程适配 |
| **Retrofit** | 底层 OkHttp | 同 OkHttp |
| **HttpURLConnection** | `HttpsURLConnection.setHostnameVerifier()` | Frida Hook |
| **Volley** | 自定义 `HurlStack` | Frida / Burp |
| **Cronet (Google)** | `CronetEngine.Builder` 证书固定 | 难度高 → r0capture |
| **Flutter BoringSSL** | `ssl_crypto_x509_session_verify_cert_chain` | reFlutter / r0capture |
| **React Native Hermes** | `RCTNetwork` 模块 | Frida / r0capture |
| **Go `crypto/tls`** | Go 标准库自定义校验 | eCapture gotls |
| **C++ libcurl** | `CURLOPT_SSL_VERIFYPEER` | r0capture |

### 1.8 非 HTTP 协议抓包

```bash
# === tcpdump 原始包 ===
adb shell su -c "tcpdump -i any -w /sdcard/capture.pcap"
adb pull /sdcard/capture.pcap ./
# Wireshark 分析

# === WebSocket 流量 ===
# 通过 Burp 代理可直接查看 WebSocket 帧
# 或用 r0capture 直接抓（支持 WebSocket）

# === MQTT ===
tcpdump -i any port 1883 -w mqtt.pcap
# Wireshark 内置 MQTT 解析器

# === gRPC/Protobuf ===
# r0capture 可抓 HTTP/2 (gRPC)
# 然后用 protoc 解码 Protobuf body
protoc --decode_raw < captured_body.bin

# === 自定义 TCP 协议 ===
tcpdump + Wireshark → Analyze → Follow TCP Stream
# 十六进制分析 → 推断协议结构
```

### 1.9 抓包决策树

```
                   需要抓包
                      │
         ┌────────────┼────────────┐
         ▼            ▼            ▼
    无SSL Pinning  SSL Pinning  加固+反Frida
         │            │            │
         ▼            ▼            ▼
    Burp/Charles  Frida Hook   eCapture
    代理模式     Objection    (eBPF 内核)
         │            │            │
         └────────────┼────────────┘
                      ▼
              r0capture 万能兜底
         (Hook SSL_read/write)
                      │
                      ▼
              Wireshark 分析
```

---

## 二、APP 云数据分析

### 2.1 云 API 通信协议分析

现代 App 的云 API 通信模式：

```
常见云 API 类型:
├── REST API (HTTP/HTTPS + JSON)
│   ├── 80%+ App 使用
│   ├── 抓包即可分析
│   └── 格式: GET/POST /api/v1/data
├── gRPC (HTTP/2 + Protobuf)
│   ├── 高性能 App（社交/直播/支付）
│   ├── 二进制编码 → 需 protoc 解码
│   └── 特征: Content-Type: application/grpc
├── WebSocket
│   ├── 实时通信（聊天/推送/交易）
│   ├── Upgrade: websocket
│   └── 帧格式：文本 JSON 或 Protobuf
├── GraphQL
│   ├── 灵活查询 API
│   ├── POST /graphql
│   └── 特征: {"query": "..."}
├── MQTT
│   ├── IoT/推送服务
│   └── 端口: 1883/8883
└── 自定义 TCP/UDP 协议
    ├── 游戏/音视频
    └── 需逆向 .so 中的协议实现
```

### 2.2 API 逆向分析实战

```bash
# === 步骤1: 识别 API 端点 ===
# 从抓包结果中提取所有 URL
tshark -r capture.pcap -Y "http.request" -T fields \
    -e http.host -e http.request.uri | sort | uniq

# === 步骤2: 分析请求/响应结构 ===
# 在 Burp 中:
# Target → Site map → 查看每个 endpoint
# 重点关注: 认证头 / 签名参数 / 加密字段

# === 步骤3: 定位客户端签名/加密逻辑 ===
# 搜索 APK 代码中的关键字段
grep -r "sign\|signature\|token\|timestamp\|nonce" app_java/
grep -r "MD5\|SHA\|HMAC\|AES\|RSA" app_java/

# === 步骤4: 动态验证 (Frida) ===
frida -U -f com.target.app -l api_hook.js
# Hook OkHttp RequestBody.create 和 Response.body

# === 步骤5: 构造请求 (Python) ===
import requests
import hashlib
import time

def generate_sign(params, secret):
    # 从逆向代码中还原的签名算法
    sorted_params = sorted(params.items())
    sign_str = "&".join([f"{k}={v}" for k, v in sorted_params])
    sign_str += "&key=" + secret
    return hashlib.md5(sign_str.encode()).hexdigest()

# 测试
params = {"user_id": "123", "timestamp": str(int(time.time()))}
params["sign"] = generate_sign(params, "extracted_secret_key")
resp = requests.post("https://api.example.com/v1/data", data=params)
print(resp.json())
```

### 2.3 gRPC / Protobuf 分析

```bash
# === 识别 gRPC 流量 ===
# 抓包特征:
# - Content-Type: application/grpc
# - HTTP/2 (h2)
# - 二进制 body（不可读）

# === 方案1: 从 APK 提取 .proto 文件 ===
# jadx 反编译后搜索
find app_java/ -name "*.proto"
# 或从 assets/ 提取
find extracted/assets/ -name "*.proto"

# 若有 .proto 文件 → 用 protoc 解码消息
protoc --decode=<MessageType> -I. myapi.proto < captured_body.bin

# === 方案2: protoc --decode_raw (无 .proto) ===
# 提取 HTTP/2 的 body → .bin
protoc --decode_raw < request_body.bin
# 输出:
# 1: "string_value"
# 2: 42
# 3 {
#   1: "nested"
#   2: 100
# }

# === 方案3: Frida Hook Protobuf 序列化 ===
Java.perform(function() {
    var GeneratedMessage = Java.use("com.google.protobuf.GeneratedMessage");
    GeneratedMessage.toByteArray.implementation = function() {
        var bytes = this.toByteArray();
        console.log("[Proto] " + this.getClass().getName());
        console.log("[Proto] " + this.toString());  // 人类可读
        return bytes;
    };
});

# === 方案4: 专业工具 ===
# - Protobuf Decoder (Burp 插件)
# - gRPC-Web Fiddler Inspector
# - mitmproxy protobuf 脚本
```

### 2.4 WebSocket 流量分析

```bash
# === 抓包识别 ===
# WireShark 过滤: websocket
# Burp: WebSockets history 标签页

# === Frida Hook WebSocket ===
Java.perform(function() {
    // OkHttp WebSocket
    var WebSocket = Java.use("okhttp3.WebSocket");
    var RealWebSocket = Java.use("okhttp3.internal.ws.RealWebSocket");
    
    RealWebSocket.send.overload('java.lang.String').implementation = function(text) {
        console.log("[WS OUT] " + text);
        return this.send(text);
    };
    
    // 接收消息
    var WebSocketListener = Java.use("okhttp3.WebSocketListener");
    WebSocketListener.onMessage.overload('okhttp3.WebSocket', 'java.lang.String').implementation = function(ws, text) {
        console.log("[WS IN] " + text);
        this.onMessage(ws, text);
    };
});

# === 分析要点 ===
# - 握手过程中的认证 token
# - 心跳机制 (ping/pong)
# - 消息帧格式 (JSON / protobuf / 自定义)
# - 首次连接时交换的密钥/配置
```

### 2.5 云存储 SDK 识别与分析

常见云服务 SDK 及其数据流：

| 云服务 | 包名/特征 | 数据流 | 分析重点 |
|---|---|---|---|
| **Firebase** | `com.google.firebase` | Realtime DB / Firestore / Storage | HTTP 抓包 + API Key |
| **Google Drive** | `com.google.api.services.drive` | 文件上传/下载 | OAuth Token 获取 |
| **AWS S3** | `com.amazonaws` | 文件存储 + API | Access Key / Secret Key |
| **阿里云 OSS** | `com.alibaba.sdk.android.oss` | 对象存储 | STS Token 机制 |
| **七牛云** | `com.qiniu.android` | 文件上传/下载 | Upload Token |
| **腾讯云 COS** | `com.tencent.cos` | 对象存储 | 临时密钥 |
| **LeanCloud** | `cn.leancloud` | BaaS | AppId / AppKey |
| **环信/融云** | `com.hyphenate` / `io.rong` | IM 服务 | AppKey + Token |
| **声网/即构** | `io.agora` / `im.zego` | 音视频 | AppId + Token |
| **Bugly/Sentry** | `com.tencent.bugly` | 崩溃/日志上报 | 包含敏感数据? |

```bash
# 快速识别 APK 使用的云服务
grep -rE "firebase|aws|aliyun|qiniu|tencent.cos|leancloud|agora|huanxin" app_java/ | grep -i "key\|id\|secret\|token"

# 提取 Firebase 实时数据库 URL
grep -rE "firebaseio\.com|firebasedatabase\.app" app_java/
# → 可尝试读取 .json 端点（若权限配置不当）
```

### 2.6 云 API 数据流还原

```
完整的云 API 数据流分析:

1. 抓包获取原始流量
        │
2. 识别 API 协议类型
   (REST/gRPC/WebSocket/MQTT)
        │
3. 提取认证机制
   ├── Bearer Token → 提取 Token 生成逻辑
   ├── OAuth 2.0 → 抓取 token 刷新流程
   ├── 自定义签名 → 逆向签名算法
   └── mTLS → Frida Hook 提取客户端证书
        │
4. 解析请求/响应结构
   ├── JSON → 直接可读
   ├── Protobuf → .proto 或 decode_raw
   ├── 加密字段 → Hook 解密函数
   └── 压缩 → 识别压缩算法 + Hook 解压
        │
5. 还原完整 API 文档
   ├── 所有 endpoint
   ├── 请求参数与类型
   ├── 响应字段与含义
   └── 错误码定义
        │
6. 取证数据提取
   ├── 用户信息 (从响应中提取)
   ├── 文件元数据 (URL, hash, 大小)
   ├── 通信对象 (user_id, group_id)
   └── 时间线 (timestamp 字段)
```

---

## 三、APP 云数据固定

### 3.1 数据固定原则

```
电子证据固定三原则:

1. 完整性 (Integrity)
   ├── 原始数据不被修改
   ├── 哈希校验 (SHA-256)
   └── 只读操作优先

2. 连续性 (Continuity)
   ├── 完整的证据链
   ├── 时间戳记录
   └── 操作日志

3. 可重现性 (Reproducibility)
   ├── 操作步骤文档化
   ├── 工具和版本记录
   └── 第三方可复现
```

### 3.2 设备端流量数据固定

```bash
# === 方法1: PCAP 文件固定 ===
# 使用 tcpdump 或 r0capture 输出 PCAP
# 立即计算哈希
sha256sum capture.pcap > capture.pcap.sha256

# 创建证据记录
echo "=== 证据固定记录 ===" > evidence_log.txt
echo "时间: $(date -Iseconds)" >> evidence_log.txt
echo "设备: $(adb shell getprop ro.product.model)" >> evidence_log.txt
echo "App: com.target.app" >> evidence_log.txt
echo "抓包工具: r0capture v1.2" >> evidence_log.txt
echo "SHA-256: $(cat capture.pcap.sha256)" >> evidence_log.txt

# === 方法2: mitmproxy 流量固定 ===
mitmdump -w evidence.flow
# .flow 文件包含完整的请求/响应
# 导出为多种格式
mitmdump -r evidence.flow --set flow_detail=3 -w evidence.json

# === 方法3: Burp Suite 项目保存 ===
# Burp → Project → Save project file → evidence.burp
# 包含完整的请求/响应 + Scope + 注释

# === 方法4: Wireshark 会话导出 ===
# Wireshark → File → Export Specified Packets
# 或命令行:
tshark -r capture.pcap -Y "http" -w http_only.pcap
```

### 3.3 云 API 数据固定脚本

```python
#!/usr/bin/env python3
# cloud_api_preserver.py — 云 API 数据固定工具
"""
功能:
1. 从 mitmproxy flow 文件读取 API 流量
2. 按 endpoint 分组导出请求/响应
3. 生成 SHA-256 证据清单
4. 输出 JSON 格式的取证报告
"""
import json
import hashlib
import time
from pathlib import Path
from mitmproxy import io
from mitmproxy.exceptions import FlowReadException

EVIDENCE_DIR = Path("./cloud_evidence")
EVIDENCE_DIR.mkdir(exist_ok=True)

evidence_manifest = {
    "case_id": "CASE-2025-XXXX",
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
    "source_file": "",
    "source_hash": "",
    "endpoints": [],
    "total_requests": 0
}

def process_flow_file(flow_path):
    """处理 mitmproxy flow 文件"""
    source_hash = hashlib.sha256(Path(flow_path).read_bytes()).hexdigest()
    evidence_manifest["source_file"] = flow_path
    evidence_manifest["source_hash"] = source_hash
    
    endpoints = {}
    
    with open(flow_path, "rb") as f:
        reader = io.FlowReader(f)
        for flow in reader.stream():
            try:
                request = flow.request
                response = flow.response
                if not request or not response:
                    continue
                
                # 按 endpoint 分组
                key = f"{request.method} {request.host}{request.path}"
                if key not in endpoints:
                    endpoints[key] = []
                
                entry = {
                    "timestamp": flow.request.timestamp_start,
                    "request_headers": dict(request.headers),
                    "request_body": request.get_text() if request.content else None,
                    "response_status": response.status_code,
                    "response_headers": dict(response.headers),
                    "response_body": response.get_text() if response.content else None,
                    "response_size": len(response.content) if response.content else 0
                }
                endpoints[key].append(entry)
                evidence_manifest["total_requests"] += 1
                
            except FlowReadException:
                continue
    
    return endpoints

def save_evidence(endpoints):
    """保存证据并生成报告"""
    for i, (endpoint, reqs) in enumerate(endpoints.items()):
        # 保存每个 endpoint 的数据
        safe_name = endpoint.replace("/", "_").replace(":", "_").replace("?", "_")[:100]
        endpoint_file = EVIDENCE_DIR / f"endpoint_{i:04d}_{safe_name}.json"
        
        endpoint_data = {
            "endpoint": endpoint,
            "requests": reqs,
            "count": len(reqs)
        }
        
        with open(endpoint_file, "w", encoding="utf-8") as f:
            json.dump(endpoint_data, f, ensure_ascii=False, indent=2)
        
        # 计算哈希
        file_hash = hashlib.sha256(endpoint_file.read_bytes()).hexdigest()
        
        evidence_manifest["endpoints"].append({
            "endpoint": endpoint,
            "request_count": len(reqs),
            "file": str(endpoint_file),
            "sha256": file_hash
        })
    
    # 保存证据清单
    manifest_file = EVIDENCE_DIR / "manifest.json"
    with open(manifest_file, "w", encoding="utf-8") as f:
        json.dump(evidence_manifest, f, ensure_ascii=False, indent=2)
    
    manifest_hash = hashlib.sha256(manifest_file.read_bytes()).hexdigest()
    
    # 最终报告
    report = {
        "evidence_manifest": evidence_manifest,
        "manifest_sha256": manifest_hash,
        "evidence_directory": str(EVIDENCE_DIR.absolute()),
        "tools_used": ["mitmproxy", "cloud_api_preserver.py"],
        "operator": "Forensic Examiner",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S")
    }
    
    report_file = EVIDENCE_DIR / "forensic_report.json"
    with open(report_file, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    
    print(f"[+] Evidence saved to: {EVIDENCE_DIR}")
    print(f"[+] Total endpoints: {len(endpoints)}")
    print(f"[+] Total requests: {evidence_manifest['total_requests']}")
    print(f"[+] Manifest SHA-256: {manifest_hash}")
    
    return report

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python cloud_api_preserver.py <flow_file>")
        sys.exit(1)
    
    endpoints = process_flow_file(sys.argv[1])
    report = save_evidence(endpoints)
```

### 3.4 云端数据远程固定

```
远程固定 (Remote Preservation) — 2025 年取证新技术:

┌── 商业工具远程采集
│   ├── Oxygen Remote Explorer → WhatsApp/Signal/Slack/Discord
│   ├── Cellebrite Guardian → Agentic AI 多证据分析
│   └── MD-CLOUD → iCloud/Google 数据采集
│
├── 开源方案
│   ├── MESH (BARGHEST) → 去中心化 Mesh 网络 + ADB-over-WiFi
│   ├── air-ff (GPL-3.0) → iOS 18 无线采集 (Raspberry Pi 5)
│   └── saas-exporter → M365 / Google Vault CLI 导出
│
├── API 取证 (通过合法 API 接口固定)
│   ├── Google Takeout → 全面数据导出
│   ├── Facebook Download Your Information
│   ├── Apple Privacy Portal → iCloud 数据
│   └── 微信/QQ 导出功能
│
└── 执法请求 (正式法律程序)
    ├── 搜查令 → 云服务商
    ├── 紧急披露请求 (EULA)
    └── MLAT (国际司法协助)
```

### 3.5 证据链维护

```bash
# === 证据链完整性记录模板 ===
cat > chain_of_custody.md << 'EOF'
# 证据链记录

## 基本信息
- 案件编号: CASE-2025-XXXX
- 证据编号: E-001
- 证据类型: APP 云 API 通信数据
- 数据来源: 设备端网络抓包

## 采集记录
- 采集时间: 2025-XX-XX XX:XX:XX UTC
- 采集工具: r0capture v1.2
- 采集人: [姓名]
- 设备标识: IMEI/序列号
- 原始文件: capture.pcap
- 原始哈希 (SHA-256): abc123...

## 处理记录
| 时间 | 操作 | 工具 | 操作人 | 哈希 |
|------|------|------|--------|------|
| T0 | 原始数据采集 | r0capture | A | abc123 |
| T1 | 导出为 JSON | mitmdump | A | def456 |
| T2 | API 解析 | cloud_api_preserver | B | ghi789 |
| T3 | 生成报告 | 自研脚本 | B | jkl012 |

## 存储记录
- 存储位置: /secure_evidence/CASE-2025-XXXX/
- 访问控制: 仅授权人员
- 备份: 异地备份 + 离线备份
EOF
```

### 3.6 取证工具数据固定能力矩阵

| 工具 | 流量抓包 | API 解析 | 云端固定 | 证据链维护 |
|---|---|---|---|---|
| **r0capture** | ✅ PCAP | ❌ | ❌ | ❌ (手动) |
| **Burp Suite Pro** | ✅ 完整 | ✅ 半自动 | ❌ | ⚠️ 项目文件 |
| **mitmproxy** | ✅ .flow | ✅ Python | ❌ | ⚠️ 脚本化 |
| **Wireshark** | ✅ PCAP | ⚠️ 手动 | ❌ | ❌ |
| **Oxygen Forensic** | ✅ Agent | ✅ 自动 | ✅ 远程 | ✅ 内置 |
| **Cellebrite UFED** | ❌ | ✅ 自动 | ✅ Premium | ✅ 内置 |
| **GMDSOFT MD-Cloud** | ❌ | ✅ 自动 | ✅ iCloud | ✅ 内置 |
| **自研脚本** | ✅ 可定制 | ✅ 可定制 | ⚠️ | ⚠️ 需自行实现 |

---

## 四、综合取证工作流

```
                    APP 云数据分析全景工作流
                           │
           ┌───────────────┼───────────────┐
           ▼               ▼               ▼
       数据抓包         API 分析        数据固定
           │               │               │
    ┌──────┼──────┐   ┌────┼────┐   ┌─────┼─────┐
    ▼      ▼      ▼   ▼    ▼    ▼   ▼     ▼     ▼
  Burp  r0capture eCap  静态 动态  还原  设备端 云端 远程
  代理   Hook    eBPF  APK  Frida  API   PCAP  API  采集
           分析        验证  文档  固定  固定  固定
           │               │               │
           └───────────────┼───────────────┘
                           ▼
                     证据链完整性验证
                           │
                           ▼
                       取证报告
```

---

## 相关页面

### 程序分析模块
- [[03-技术体系/03.5-移动取证/安卓APK程序分析|APK 程序分析 (MOC)]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/基础环境搭建|基础环境搭建]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/APK应用类型与逆向策略|APK 应用类型与逆向策略]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/Android逆向分析深度指南|Android 逆向分析深度指南]]

### 网络取证
- [[03-技术体系/03.4-网络取证/流量捕获基础|流量捕获基础]]
- [[03-技术体系/03.4-网络取证/协议分析-HTTP-DNS-TLS|协议分析 HTTP/DNS/TLS]]
- [[03-技术体系/03.4-网络取证/入侵检测与流量异常|入侵检测与流量异常]]

### 云取证
- [[03-技术体系/03.7-云取证/手机云取证总览|手机云取证总览]]
- [[03-技术体系/03.7-云取证/手机云数据提取|手机云数据提取]]
- [[03-技术体系/03.7-云取证/容器与K8s取证|容器与 K8s 取证]]

### 应用分析
- [[03-技术体系/03.5-移动取证/Android/应用分析/应用分析总览|应用分析总览]]
- [[03-技术体系/03.5-移动取证/Android/应用分析/应用数据加密与解密|应用数据加密与解密]]
- [[03-技术体系/03.5-移动取证/iOS/应用分析/云应用数据手工固定|云应用数据手工固定]]

### 取证实务
- [[04-取证实务/04.2-证据固定/磁盘镜像制作|磁盘镜像制作]]
- [[04-取证实务/04.2-证据固定/哈希校验与验证|哈希校验与验证]]
- [[04-取证实务/04.4-证据链/证据链表单模板|证据链表单模板]]
