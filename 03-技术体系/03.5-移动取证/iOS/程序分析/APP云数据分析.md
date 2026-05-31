---
tags: [技术体系, 移动取证, iOS, 云数据, 抓包, 流量分析]
category: 移动取证
aliases: [iOS Cloud Data Analysis, iOS 云数据分析, iOS 抓包]
related: [APP云数据分析(Android), IPA文件结构深度解析, iOS逆向工具与Hook技术]
---

# APP 云数据分析（iOS）

iOS 专属的流量抓包、云 API 分析与证据固定。通用网络协议基础、SSL Pinning 绕过框架（Objection/Frida/r0capture/eCapture）和云数据固定原则见 [[03-技术体系/03.5-移动取证/Android/程序分析/APP云数据分析|APP 云数据分析（Android 对照）]]，本页聚焦 iOS 特有技术。

---

## 一、iOS 流量抓包方案

### 1.1 方案决策树

```
iOS 设备
│
├── 免越狱?
│   ├── YES → rvictl (全流量镜像，最干净)
│   │         Wi-Fi 代理 + Charles (HTTP/HTTPS)
│   │         FridaGadget 注入 + Hook (需重签名)
│   └── NO (已越狱) → 以上所有 +
│                      tcpdump 直接在设备上抓
│                      Frida + Objection (无限制)
│
├── 需要全流量 (含 UDP/TCP 非 HTTP)?
│   └── YES → rvictl
│
├── 需要解密 HTTPS?
│   └── YES → Charles Proxy + SSL Pinning Bypass
│
└── 需要内核级不可检测?
    └── YES → eCapture (eBPF) 或透明代理
```

### 1.2 rvictl — iOS 远程虚拟接口

Apple 内置的免越狱全流量镜像方案。创建 macOS 上的虚拟网卡，映射 iOS 设备的全部网络流量。

```bash
# 1. 获取设备 UDID
idevice_id -l
# 或
system_profiler SPUSBDataType | grep "Serial Number"

# 2. 启动 rvictl
rvictl -s <UDID>
# 输出: Starting device <UDID> [SUCCEEDED] with interface rvi0

# 3. 验证虚拟接口
ifconfig rvi0
# rvi0: flags=3005<UP,DEBUG,LOWER_UP> mtu 0

# 4. 开始抓包
sudo tcpdump -i rvi0 -s 0 -w capture_$(date +%Y%m%d_%H%M%S).pcap

# 5. 过滤特定流量
sudo tcpdump -i rvi0 -s 0 -w capture.pcap \
  'host 192.168.1.100 or port 443 or port 80'

# 6. 停止 + 清理
# Ctrl+C 停止 tcpdump
rvictl -x <UDID>
# 输出: Stopping device <UDID> [SUCCEEDED]

# 7. 验证包完整性
shasum -a 256 capture.pcap > capture.pcap.sha256
```

**rvictl 特点**：

| 优势 | 限制 |
|---|---|
| 免越狱 | 仅 USB 连接（非 Wi-Fi） |
| 全流量（TCP+UDP+ICMP） | 仅 macOS 可用 |
| 不修改设备网络配置 | 仅捕获，不解密 HTTPS |
| 取证痕迹最小 | 需配合 SSL Pinning 绕过才能看到 HTTPS 明文 |
| 实时或离线分析 | iOS 17+ 对某些系统服务流量做了隔离 |

### 1.3 Wi-Fi 代理方案

#### Charles Proxy（iOS 最友好）

```
1. Mac 端:
   - Charles → Proxy → SSL Proxying Settings → 添加 *.* (端口 443)
   - Help → SSL Proxying → Install Charles Root Certificate on a Mobile Device
   - 弹出提示框显示 IP:Port

2. iOS 端:
   - Settings → Wi-Fi → 点击当前网络的 ⓘ
   - HTTP 代理 → 手动
   - 服务器: Mac_IP, 端口: 8888

3. 安装 Charles 证书:
   - Safari 打开 http://chls.pro/ssl
   - 下载配置描述文件
   - Settings → General → VPN & Device Management → 安装证书

4. 信任证书:
   - Settings → General → About → Certificate Trust Settings
   - 开启 Charles Proxy CA 的完全信任
```

#### mitmproxy 透明代理（macOS pfctl）

```bash
# 1. 启动 mitmproxy 透明模式
mitmproxy --mode transparent --listen-port 8080

# 2. macOS 启用 IP 转发 + 端口重定向 (pfctl)
echo "rdr pass on bridge100 inet proto tcp from any to any port 80 -> 127.0.0.1 port 8080" | sudo pfctl -ef -
echo "rdr pass on bridge100 inet proto tcp from any to any port 443 -> 127.0.0.1 port 8080" | sudo pfctl -ef -

# 3. iOS 设备设置网关为 Mac IP
# Settings → Wi-Fi → ⓘ → 配置 IP → 手动
# 路由器: Mac_IP

# 4. 安装 mitmproxy 证书
# iOS Safari 打开 http://mitm.it → 下载证书 → 安装+信任

# 5. 清理
sudo pfctl -d  # 禁用 pf 规则
```

### 1.4 各方案对比

| 方案 | 免越狱 | 全流量 | HTTPS 解密 | 设置复杂度 | 取证痕迹 |
|---|---|---|---|---|---|
| **rvictl** | ✅ | ✅ TCP+UDP | ❌ (需额外 bypass) | 低 | 极低 |
| **Charles 代理** | ✅ | ❌ HTTP only | ✅ (with cert) | 中 (需装证书) | Wi-Fi 设置变更 |
| **mitmproxy 透明** | ✅ | ❌ HTTP only | ✅ (with cert) | 高 (pfctl) | Wi-Fi + 网关变更 |
| **tcpdump (越狱)** | ❌ | ✅ | ❌ | 低 | device 上运行 |
| **Frida + r0capture** | ❌ | Hook 层 | ✅ (before TLS) | 高 | 进程注入痕迹 |
| **eCapture eBPF** | ❌ | ✅ | ✅ (内核级) | 极高 | 几乎不可检测 |

---

## 二、iOS ATS（App Transport Security）分析

ATS 是 iOS 强制 TLS 的机制。App 可在 `Info.plist` 中配置例外。

### 2.1 ATS 配置检测

```bash
# 提取 ATS 配置
plutil -p Payload/App.app/Info.plist | grep -A30 "NSAppTransportSecurity"
```

### 2.2 ATS 配置项取证意义

```xml
<!-- Info.plist 中的 ATS 配置 -->
<key>NSAppTransportSecurity</key>
<dict>
    <!-- ★ 完全禁用 ATS → 所有 HTTP 明文 -->
    <key>NSAllowsArbitraryLoads</key>
    <true/>
    
    <!-- ★ 指定域名例外 -->
    <key>NSExceptionDomains</key>
    <dict>
        <key>api.example.com</key>
        <dict>
            <!-- 允许 HTTP -->
            <key>NSExceptionAllowsInsecureHTTPLoads</key>
            <true/>
            <!-- 降低 TLS 最低版本 -->
            <key>NSExceptionMinimumTLSVersion</key>
            <string>TLSv1.0</string>
            <!-- 允许不完美的前向保密 -->
            <key>NSExceptionRequiresForwardSecrecy</key>
            <false/>
        </dict>
    </dict>
    
    <!-- 允许任意 WebView 加载 -->
    <key>NSAllowsArbitraryLoadsInWebContent</key>
    <true/>
</dict>
```

| ATS 配置 | 取证意义 | 风险等级 |
|---|---|---|
| `NSAllowsArbitraryLoads = true` | 所有域名可走 HTTP → 全面 MITM | 🔴 高 |
| `NSExceptionAllowsInsecureHTTPLoads` | 指定域名明文 → 定向 MITM | 🟡 中 |
| `NSExceptionMinimumTLSVersion = TLSv1.0` | 未强制 TLS 1.2+ → 降级攻击 | 🟡 中 |
| `NSExceptionRequiresForwardSecrecy = false` | 放弃 PFS → 私钥泄露后可解密历史流量 | 🟡 中 |
| `NSAllowsArbitraryLoadsInWebContent` | WebView 内容可走 HTTP → XSS + MITM | 🟠 中高 |
| `NSAllowsLocalNetworking` | 允许本地网络明文 | 🟢 低 |

### 2.3 ATS 绕过

```bash
# 对 ATS 强制 HTTPS 的 App，抓包时需先绕过
# 方案 1: Objection
objection -g com.target.app explore
ios sslpinning disable

# 方案 2: Frida SSL Pinning bypass script (SecTrustEvaluate)
frida -U -f com.target.app -l ssl_bypass.js --no-pause

# 方案 3: SSL Kill Switch 2 (越狱 tweak)
# Cydia/Sileo 安装，全局 SSL Pinning 绕过
```

---

## 三、iOS 云服务 SDK 识别

### 3.1 SDK 依赖检测

```bash
# 从 Mach-O 动态库链接中识别云 SDK
otool -L AppName | grep -iE \
  "firebase|aws|azure|aliyun|tencent|qcloud|aws|cloudkit|apns|onesignal|pushwoosh|adjust|appsflyer|branch"

# 从符号表中识别
nm -m AppName | grep -iE \
  "AWSCore|FIRApp|Aliyun|TencentOAuth|WXApi|QCloud|CloudKit"
```

### 3.2 常见 iOS 云 SDK 特征

| 云服务 | Mach-O 库特征 | 符号特征 |
|---|---|---|
| **iCloud / CloudKit** | `CloudKit.framework` | `CKContainer`, `CKDatabase`, `CKRecord` |
| **Firebase** | `FirebaseCore.framework` | `FIRApp`, `FIRAnalytics`, `-[FIRConfiguration sharedInstance]` |
| **AWS SDK** | `AWSCore.framework` | `AWSServiceManager`, `AWSCognitoCredentialsProvider` |
| **阿里云** | `AliyunOSSiOS.framework` | `OSSClient`, `AliyunVodPlayer` |
| **腾讯云** | `QCloudCore.framework`, `QCloudCOSXML.framework` | `QCloudCOSXMLService` |
| **七牛** | `QiniuSDK.framework` | `QNUploadManager`, `QN_GTM_Base64` |
| **极光推送** | `JPUSHService.h` (header) | `JPUSHService`, `jpush_register_remote_notification` |
| **Bugly** | `Bugly.framework` | `Bugly`, `-[Bugly startWithAppId:]` |
| **Sentry** | `Sentry.framework` | `SentrySDK`, `-[SentrySDK startWithOptions:]` |
| **Adjust** | `AdjustSdk.framework` | `ADJConfig`, `-[Adjust appDidLaunch:]` |
| **AppsFlyer** | `AppsFlyerLib.framework` | `AppsFlyerTracker`, `-[AppsFlyerTracker sharedTracker]` |

### 3.3 URL Scheme 取证

```bash
# 提取所有自定义 URL Scheme
plutil -p Info.plist | grep -A10 "CFBundleURLTypes"
# iOS 常见第三方 SDK URL Scheme:
# wx[AppID]://      → 微信
# tencent[AppID]:// → QQ
# alipay://         → 支付宝
# sinaweibo://      → 微博
```

---

## 四、iOS 专属证据固定

### 4.1 rvictl 抓包固定清单

```bash
#!/bin/bash
# iOS 抓包证据固定脚本
UDID=$(idevice_id -l | head -1)
SESSION_ID="case_$(date +%Y%m%d_%H%M%S)"
EVIDENCE_DIR="./evidence_$SESSION_ID"

mkdir -p $EVIDENCE_DIR

# 1. 记录会话元数据
cat > $EVIDENCE_DIR/session_metadata.txt << EOF
Case ID: $SESSION_ID
Device UDID: $UDID
Date: $(date -Iseconds)
Operator: _______________
Tool: Apple rvictl + tcpdump (macOS)
EOF

# 2. 获取设备信息
ideviceinfo -u $UDID > $EVIDENCE_DIR/device_info.txt

# 3. 启动 rvictl
rvictl -s $UDID
echo "rvi0 created at $(date -Iseconds)" >> $EVIDENCE_DIR/session_metadata.txt

# 4. 开始抓包
sudo tcpdump -i rvi0 -s 0 -w $EVIDENCE_DIR/capture.pcap &
TCPDUMP_PID=$!

# 5. 执行 App 操作...
echo "Recording... Press Enter to stop."
read

# 6. 停止抓包
sudo kill $TCPDUMP_PID
rvictl -x $UDID

# 7. 文件哈希固定
shasum -a 256 $EVIDENCE_DIR/capture.pcap > $EVIDENCE_DIR/capture.pcap.sha256
md5 $EVIDENCE_DIR/capture.pcap > $EVIDENCE_DIR/capture.pcap.md5

# 8. 生成文件清单
ls -la $EVIDENCE_DIR/ > $EVIDENCE_DIR/file_manifest.txt

echo "Evidence preserved at: $EVIDENCE_DIR"
```

### 4.2 mitmproxy 证据固定

```bash
# mitmproxy 流保存为可回放格式
mitmdump --mode transparent --listen-port 8080 \
  --set streamfile=@./evidence_$SESSION_ID/flows.mitm \
  --set rfile=./evidence_$SESSION_ID/flows.readable \
  --set save_stream_file=./evidence_$SESSION_ID/flows.stream

# 回放验证
mitmproxy -r evidence_$SESSION_ID/flows.mitm
```

### 4.3 证据链维护模板

```markdown
## iOS 流量取证证据链

| 编号 | 时间 | 操作 | 工具 | 产出 | 哈希 (SHA-256) |
|---|---|---|---|---|---|
| 1 | 2025-01-01 10:00 | 设备信息采集 | ideviceinfo | device_info.txt | abc123... |
| 2 | 2025-01-01 10:05 | rvictl 启动 | rvictl -s UDID | rvi0 interface | N/A |
| 3 | 2025-01-01 10:05 | 开始抓包 | tcpdump -i rvi0 | capture.pcap | def456... |
| 4 | 2025-01-01 10:30 | 停止抓包 | kill tcpdump | - | - |
| 5 | 2025-01-01 10:31 | rvictl 停止 | rvictl -x UDID | - | - |
| 6 | 2025-01-01 10:32 | 哈希固定 | shasum -a 256 | capture.pcap.sha256 | - |

操作人: _______________
见证人: _______________
日期: _______________
```

---

## 五、iOS 云数据分析 Checklist

### 抓包前
- [ ] 确认设备 UDID（`idevice_id -l`）
- [ ] 记录设备信息（iOS 版本、型号、越狱状态）
- [ ] 分析 Info.plist 中 ATS 配置（是否需要 HTTPS 解密）
- [ ] 识别 App 网络库（`otool -L | grep -iE "socket|cfnetwork|alamofire"`）

### 抓包中
- [ ] rvictl 已启动并验证 `ifconfig rvi0`
- [ ] SSL Pinning 绕过已生效（Frida / Objection）
- [ ] 记录每个操作的时间戳（`script` 命令）
- [ ] 覆盖冷启动→登录→核心操作→后台→退出全生命周期

### 抓包后
- [ ] 停止 rvictl 并验证接口已清除
- [ ] PCAP 文件 SHA-256 哈希固定
- [ ] 提取 HTTP 对象列表（`tshark -r capture.pcap -q -z io,http`）
- [ ] 识别云 API 端点（DNS 查询 + HTTP Host 头）
- [ ] 检测 Protobuf/gRPC 流量（`tshark -r capture.pcap -Y "grpc || http2.content_type contains protobuf"`）
- [ ] 填写证据链表单

---

## 相关页面

- [[03-技术体系/03.5-移动取证/Android/程序分析/APP云数据分析|APP 云数据分析（Android 对照）]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/抓包分析深度指南|抓包分析深度指南（通用）]]
- [[03-技术体系/03.5-移动取证/iOS/程序分析/iOS逆向工具与Hook技术|iOS 逆向工具与 Hook 技术]]
- [[03-技术体系/03.5-移动取证/iOS/程序分析/IPA文件结构深度解析|IPA 文件结构深度解析]]
- [[03-技术体系/03.5-移动取证/iOS/iOS取证基础|iOS 取证基础]]
