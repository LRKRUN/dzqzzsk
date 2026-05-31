---
tags: [MOC, 技术体系, 移动取证, Android, 逆向]
category: 移动取证
aliases: [APK Analysis, APK分析, Android程序分析]
related: [Android取证框架, 苹果IPA程序分析]
---

# 安卓 APK 程序分析

APK 程序分析是移动取证的核心技能。不理解 APK 的构成和代码逻辑，就无法准确判断 App 的功能与数据流向。

本模块按学习顺序分为七篇，建议依次阅读。

---

## 模块导航

### 1. [[03-技术体系/03.5-移动取证/Android/程序分析/基础环境搭建|基础环境搭建]]

搭建完整的 APK 分析环境：

- **JDK 17** — Java 工具链基础
- **Android SDK** — `aapt` / `apksigner` / `dexdump` / `apkanalyzer`
- **ADB 环境** — `adb` 架构、USB/WiFi 连接、常见问题诊断
- **模拟器环境** — 5 种模拟器对比（AVD/Genymotion/Waydroid/MuMu/Corellium），AVD 创建与 root
- **Hook 环境** — Frida 安装 + SSL Pinning 绕过脚本模板 + SQLCipher 密钥捕获；Xposed / LSPosed 对比
- **真机环境** — Pixel/Xiaomi/OnePlus/Samsung 推荐配置，真机 vs 模拟器对比表

---

### 2. [[03-技术体系/03.5-移动取证/Android/程序分析/APK文件结构深度解析|APK 文件结构深度解析]]

从 ZIP 到字节码的完整解剖：

- **APK ZIP 顶层结构** — 目录树速查
- **签名方案 v1/v2/v3/v4** — `apksigner verify` 验证
- **AndroidManifest.xml 深度解析** — 二进制 XML 格式、取证关键节点（`allowBackup`/`debuggable`/`exported`）、四大组件、可疑权限组合表
- **DEX 文件深度解析** — 0x70 字节 Header 字段级分析、Magic 版本演变（035~041）、取证异常检测（Magic 篡改/索引越界/伪加密/动态加载/隐藏 API）
- **SO 文件 (ELF) 深度解析** — 加载执行顺序（`.preinit_array` → `.init` → `.init_array` → `JNI_OnLoad`）、JNI 静态/动态注册、加壳 SO 特征
- **resources.arsc 深度解析** — Chunk 结构、资源 ID 格式（0xPPTTEEEE）、取证价值
- **META-INF 签名分析** — MANIFEST.MF / CERT.SF / CERT.RSA、`keytool -printcert`
- **文件扩展名伪装检测** — DEX 伪装成 .png / .so 伪装成 .dat，检测命令

---

### 3. [[03-技术体系/03.5-移动取证/Android/程序分析/APK应用类型与逆向策略|APK 应用类型与逆向策略]]

每种框架的代码位置不同，用错工具等于白费力气：

| 框架 | 核心文件 | 首选工具 |
|---|---|---|
| **Native Java/Kotlin** | `classes*.dex` | jadx + apktool |
| **Flutter** | `libapp.so` | Blutter + reFlutter |
| **React Native** | `index.android.bundle` (Hermes) | hermes-dec / hbctool |
| **Xamarin / MAUI** | `assemblies/*.dll` | XamarinExtractor + ILSpy |
| **Cordova / Ionic** | `assets/www/` | 直接读 JS/HTML |

包含：
- 框架自动识别脚本 (`detect_framework.sh`)
- Flutter BoringSSL 抓包绕过（Frida 脚本）
- Hermes 字节码反编译（`hermes-dec` / `hbctool`）
- Xamarin/MAUI DLL 提取与 C# 反编译（`ilspycmd` / `dnSpy`）
- WebView 安全风险检测（`addJavascriptInterface` / 同源策略绕过）
- 通用取证分析 Checklist（14 项必查清单）

---

### 4. [[03-技术体系/03.5-移动取证/Android/程序分析/Android逆向分析深度指南|Android 逆向分析深度指南]]

从代码分析到对抗绕过的全链路逆向技术：

- **代码分析基础** — 静态分析工具矩阵（jadx/APKiD/Ghidra/DalvikFLIRT+LLM）、动态调试工具全景（JDWP/Frida/Objection/IDA/GDB/unidbg/Stalker）
- **技术行为对抗** — 静态对抗（ProGuard/OLLVM/包层次混淆/ApkArmor/AndroWasm）、动态对抗（反Frida三层检测体系 + 5种绕过技术 + ZygiskFrida隐藏）、OLLVM字符串解密、加固取证对策
- **程序同一性分析** — 同一性比对（APK-Inspector/ApkDiffer函数级Diff/OAT级二进制比对/7步手工比对流程）、同源性比对（Jaccard多维相似度脚本/重打包检测/SDK重叠/资源指纹）、2025前沿（TU Wien OAT方法/Bleier代码相似性危机）

---

### 5. [[03-技术体系/03.5-移动取证/Android/程序分析/APP云数据分析|APP 云数据分析]]

从流量抓包到云端证据固定的完整链路：

- **数据抓包** — Burp/Charles/mitmproxy 代理配置、SSL Pinning 4 层绕过方案（Objection/Frida/r0capture/eCapture eBPF）、各网络库抓包策略表、非 HTTP 协议（WebSocket/MQTT/gRPC）抓包
- **云 API 分析** — REST/gRPC/WebSocket/GraphQL 协议识别与解析、Protobuf decode_raw 与 Frida Hook、云服务 SDK 识别（Firebase/AWS/阿里云/腾讯云等 10+ 种）、API 签名算法还原
- **云数据固定** — 证据固定三原则（完整性/连续性/可重现性）、PCAP/mitmproxy/Burp 项目固定、Python 自动化证据清单脚本、云端数据远程固定方案、证据链维护模板

---

### 6. [[03-技术体系/03.5-移动取证/Android/程序分析/Android-Hook技术深度指南|Android Hook 技术深度指南]]

动态插桩是取证分析的核心战斗力：

- **Frida Hook** — 架构原理、Java 层 4 种 Hook 模式、Native 层 Inline/PLT/GOT Hook、取证脚本集（SQL/SharedPreferences/WebView/DEX 加载捕获）、反检测绕过方案、Frida-Gadget 免 Root 注入、Stalker 指令级追踪
- **Xposed / LSPosed Hook** — Zygote 注入原理、生态演变史（Xposed→EdXposed→LSPosed→Vector）、LSPosed v2.0 API 101 破坏性变更、模块开发完整配置、LSPatch 免 Root 方案
- **Cydia Substrate** — MSHookFunction 原理、Android 平台现状（已淘汰）、现代替代品（Dobby/HookZz/ShadowHook/ByteHook）

---

### 7. [[03-技术体系/03.5-移动取证/Android/程序分析/抓包分析深度指南|抓包分析深度指南]]

从网络协议到流量取证的完整抓包分析体系：

- **网络协议基础** — TCP/IP 协议栈与 OSI 模型、TCP 三次握手与四次挥手时序、HTTP/1.x-2-3 请求响应结构与取证关注点、TLS 1.3 握手流程与 PFS 取证影响、QUIC/UDP 协议、DNS 与 DoH/DoT 加密 DNS（2025 年 81% 加密率）、WebSocket/gRPC/MQTT 等非 HTTP 协议
- **抓包技术方案** — 6 种抓包方案决策树与 8 维度对比矩阵：tcpdump（Root 级）、PCAPdroid（免 Root VPN 模式）、代理抓包（Burp/mitmproxy）、透明代理（iptables redirect）、路由器镜像口、Hook 层抓包（r0capture/SSLKEYLOGFILE）、eCapture eBPF 内核级抓包
- **Wireshark/tshark 分析** — 显示过滤器语法速查、10 个 tshark 批量分析一行命令、pyshark Python 取证流量分析类（~130 行，DNS/TLS/HTTP/IP 分析、可疑模式/C2 信标/数据泄露/证书固定检测）
- **移动取证专项分析** — 协议识别与分类统计、DNS 恶意查询检测（DGA 域名）、HTTP 明文数据提取、TLS 证书固定检测、C2 信标周期性检测（Beaconing Detection）、数据泄露/渗透检测（Data Exfiltration Detection）、在线沙箱联动（ANY.RUN/Triage/VirusTotal）

---

## 快速参考

### APK 分析的 5 大取证用途

1. **确定 App 功能** — 它到底做了什么（声明 vs 实际行为）
2. **定位 C2 服务器** — 硬编码的域名/IP/回调地址
3. **获取加密密钥** — 解密设备上的 App 数据库/文件
4. **发现数据窃取目标** — 代码中收集了哪些信息（联系人/SMS/位置/相册/文件）
5. **版本差异对比** — 确定恶意功能何时被加入

### 一键命令

```bash
# 从零开始分析一个 APK 的推荐命令序列
# 1. 基本信息
aapt dump badging app.apk
apksigner verify --verbose app.apk
keytool -printcert -jarfile app.apk

# 2. 解压 + 识别框架
7z x app.apk -oextracted/ -y
ls extracted/lib/arm64-v8a/ | grep -E "flutter|hermes|mono|react"

# 3. 反编译（按框架类型选择）
jadx app.apk -d app_java/                    # Native
python blutter.py libapp.so libflutter.so     # Flutter
hbc-decompiler index.android.bundle out.js    # React Native
ilspycmd MyApp.dll -o source_output/         # Xamarin/MAUI

# 4. 取证搜索
grep -rE "https?://" app_java/               # URL/IP
grep -rE "(key|secret|token|password|api)" app_java/  # 凭证
grep -rn "Cipher\|MessageDigest\|AES\|Crypto" app_java/  # 加密
grep -rn "DexClassLoader\|Runtime.exec" app_java/        # 动态加载
```

---

## 相关页面

### 本模块
- [[03-技术体系/03.5-移动取证/Android/程序分析/基础环境搭建|基础环境搭建]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/APK文件结构深度解析|APK 文件结构深度解析]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/APK应用类型与逆向策略|APK 应用类型与逆向策略]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/Android逆向分析深度指南|Android 逆向分析深度指南]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/APP云数据分析|APP 云数据分析]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/Android-Hook技术深度指南|Android Hook 技术深度指南]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/抓包分析深度指南|抓包分析深度指南]]

### Android 取证
- [[03-技术体系/03.5-移动取证/Android/安卓取证基础|安卓取证基础]]
- [[03-技术体系/03.5-移动取证/Android/应用分析/应用分析总览|应用分析总览]]
- [[03-技术体系/03.5-移动取证/Android/数据提取/数据提取总览|数据提取总览]]

### 逆向工具
- [[05-工具平台/05.3-逆向分析工具/jadx-APK反编译|jadx]]
- [[05-工具平台/05.3-逆向分析工具/apktool|apktool]]
- [[05-工具平台/05.3-逆向分析工具/IDA-Pro|IDA Pro]]
- [[05-工具平台/05.3-逆向分析工具/Ghidra|Ghidra]]
- [[03-技术体系/03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|IDA/Ghidra 使用指南]]
- [[03-技术体系/03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]

### 交叉领域
- [[03-技术体系/03.5-移动取证/手机取证基础/屏幕锁与生物识别取证|屏幕锁与生物识别取证]]
- [[03-技术体系/03.5-移动取证/手机取证基础/应用锁与隐私空间取证|应用锁与隐私空间取证]]
- [[03-技术体系/03.6-数据库取证/SQLite加密解密|SQLite 加密解密]]
- [[03-技术体系/03.5-移动取证/苹果IPA程序分析|苹果 IPA 程序分析]]
