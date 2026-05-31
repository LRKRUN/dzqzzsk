---
tags: [技术体系, 移动取证, iOS, 逆向, Frida, Hook, 动态分析]
category: 移动取证
aliases: [iOS Reverse Engineering Tools, iOS Hook, Frida iOS, Cydia Substrate]
related: [IPA文件结构深度解析, Android-Hook技术深度指南, iOS取证基础]
---

# iOS 逆向工具与 Hook 技术

iOS 动态插桩与逆向分析工具全景，覆盖 Frida/Objection/Substrate/ElleKit 四大 Hook 框架，IDA/Ghidra/Hopper 反编译器，Mach-O 查看/编辑工具，UI 运行时分析工具。

---

## 一、Hook 框架体系

### 1.1 iOS Hook 技术演进

```
2010         2015           2020          2023          2025
 │             │              │             │             │
Cydia         Cydia          libhooker     ElleKit       Dopamine-
Substrate     Substrate      (Odyssey/     (Dopamine/    RootHide
(经典架构)     (逐渐失修)      Taurine)      XinaA15)      (选择性隐藏)
                              │             │             │
                              │             │             └── 进程级注入控制
                              │             └── rootless jailbreak 适配
                              └── checkra1n/Odyssey 生态
```

### 1.2 四大框架对比

| 特性 | **Cydia Substrate** | **libhooker** | **ElleKit** | **Frida** |
|---|---|---|---|---|
| **状态** | ⚠️ 已淘汰 | 维护中 | ✅ 主流 (2025) | ✅ 绝对主流 |
| **开发者** | Saurik | CoolStar | Évelyne + Dopamine | Frida 团队 |
| **越狱生态** | 传统 untethered | checkra1n/Odyssey/Taurine | Dopamine/XinaA15/palera1n | 越狱 + 免越狱 |
| **注入原理** | DYLD_INSERT_LIBRARIES | libhooker 自定义 loader | launchd hook + 进程级控制 | ptrace attach + GumJS |
| **Java 层** | N/A (iOS 无 Java) | N/A | N/A | N/A |
| **ObjC 层** | ✅ MSHookMessageEx | ✅ | ✅ | ✅ ObjC.classes |
| **Native 层** | ✅ MSHookFunction | ✅ | ✅ | ✅ Interceptor.attach |
| **Swift 层** | ❌ 有限 | ❌ 有限 | ❌ 有限 | ✅ @objc + 符号反混淆 |
| **免越狱** | ❌ | ❌ | ❌ | ✅ FridaGadget |
| **arm64e PAC** | ❌ | ⚠️ 部分 | ✅ (Dobby 集成) | ✅ Frida 16.2+ |
| **反检测** | ❌ 弱 | ❌ 弱 | ✅ RootHide 隐性 | ⚠️ 需配置 |
| **学习曲线** | 中等 | 中等 | 较低 | 低（JS API） |

### 1.3 核心技术对比

**Cydia Substrate — MSHookFunction 原理**：
```
原始函数 prologue 被覆盖为跳转指令
→ 跳转到替换函数
→ 替换函数调用原始函数（通过备份的 prologue）
```

```c
// Substrate 经典 API（已淘汰，仅供历史参考）
void (*original_func)(void *self, SEL _cmd);
MSHookMessageEx([TargetClass class], @selector(targetMethod:),
    IMPLICATION(^{ NSLog(@"Hooked!"); original_func(self, _cmd); })
);
```

**ElleKit — Dopamine 生态（2025 主流）**：
```
Dopamine RootHide 模式:
launchd hook → 每个进程启动时检查"隐藏越狱"开关
  ├── 关闭：正常注入 ElleKit + 所有 tweaks
  └── 开启：零注入 — 无 hook、无 dylib、无越狱代码进入进程
      → App 运行在真正干净的进程空间中（非隐藏，而是不存在）
```

**Frida — GumJS 引擎（跨平台标准）**：
```
Frida CLI
  └── frida-server (设备端 daemon，监听 27042)
        └── frida-agent (JS 引擎，由 CLI 推送至目标进程)
              └── Gum 引擎
                    ├── Interceptor (Inline Hook)
                    ├── Stalker (指令级追踪)
                    ├── ObjC 运行时桥接
                    └── Memory API (读/写/分配)
```

---

## 二、Frida on iOS 实战

### 2.1 环境搭建

```bash
# macOS 宿主机
pip3 install frida-tools objection

# 越狱设备
# Cydia/Sileo 添加 https://build.frida.re
# 安装 Frida (自动匹配版本)

# 验证连接
frida-ps -U          # USB 连接
frida-ps -H 192.168.1.100  # WiFi 连接

# 免越狱方案 (FridaGadget)
# 将 FridaGadget.dylib 注入 IPA + 重签名
```

### 2.2 ObjC 层 4 种 Hook 模式

```javascript
// ============ 模式 1: ObjC.classes 直接 Hook ============
// 最常用，适用于 ObjC 类方法

var AuthManager = ObjC.classes.AuthManager;
Interceptor.attach(AuthManager["- validateToken:"].implementation, {
    onEnter: function(args) {
        // args[0]=self, args[1]=_cmd, args[2]=first_arg
        var token = new ObjC.Object(args[2]);
        console.log("[+] validateToken: " + token.toString());
    },
    onLeave: function(retval) {
        console.log("[+] Returned: " + retval);
        // retval.replace(ptr(1)); // 强制返回 true
    }
});

// ============ 模式 2: ObjC.classes 遍历 + 批量 Hook ============
// 搜索所有包含特定关键词的类

var classes = ObjC.classes;
for (var klass in classes) {
    if (klass.toLowerCase().includes("jail") || 
        klass.toLowerCase().includes("detect")) {
        console.log("[*] Found: " + klass);
        var methods = classes[klass].$ownMethods;
        methods.forEach(function(m) {
            console.log("    - " + m);
        });
    }
}

// ============ 模式 3: Native Interceptor (C 函数) ============
// Hook 底层 C 函数，适用性最广

var SecTrustEvaluate = Module.findExportByName("Security", "SecTrustEvaluate");
if (SecTrustEvaluate) {
    Interceptor.attach(SecTrustEvaluate, {
        onEnter: function(args) { this.trust = args[0]; },
        onLeave: function(retval) {
            retval.replace(0);  // kSecTrustResultProceed → Trust
            console.log("[+] SecTrustEvaluate bypassed");
        }
    });
}

// ============ 模式 4: Module.findExportByName 精准 Hook ============
// Hook dlopen 捕获动态加载

var dlopen = Module.findExportByName(null, "dlopen");
Interceptor.attach(dlopen, {
    onEnter: function(args) {
        this.path = Memory.readUtf8String(args[0]);
        console.log("[dlopen] " + this.path);
    }
});
```

### 2.3 Swift 层 Hook（2025 实战）

```javascript
// Swift 类如果继承 NSObject 或标记 @objc，可通过 ObjC.classes 访问
// 类名格式: ModuleName.ClassName
var SwiftVC = ObjC.classes.TargetApp.ViewController;
if (SwiftVC) {
    console.log("[+] Found Swift ViewController");
    Interceptor.attach(SwiftVC["- viewDidLoad"].implementation, {
        onEnter: function() { console.log("[+] viewDidLoad called"); }
    });
}

// 纯 Swift 方法（非 @objc）→ 使用符号名
// Swift 符号格式: $s + 模块名长度 + 模块名 + 类名长度 + 类名 + 方法名长度 + 方法名
// 先用 nm + swift-demangle 获取符号
// 示例: $s9TargetApp14ViewControllerC08validateD5TokenSSSgSS_tF
var swiftFunc = Module.findExportByName("TargetApp", 
    "$s9TargetApp14ViewControllerC08validateD5TokenSSSgSS_tF");
if (swiftFunc) {
    Interceptor.attach(swiftFunc, {
        onEnter: function(args) {
            // Swift 参数的寄存器分配不同于 ObjC
            console.log("[Swift] validateToken called, x0=" + args[0]);
        }
    });
}
```

### 2.4 取证 Hook 脚本集

```javascript
// ============ 1. Keychain 访问捕获 ============
var SecItemCopyMatching = Module.findExportByName("Security", "SecItemCopyMatching");
var SecItemAdd = Module.findExportByName("Security", "SecItemAdd");

Interceptor.attach(SecItemCopyMatching, {
    onEnter: function(args) {
        this.query = new ObjC.Object(args[0]);
        console.log("[Keychain Read] " + this.query);
    },
    onLeave: function(retval) {
        if (retval.toInt32() === 0) {
            var result = new ObjC.Object(retval);
            console.log("[Keychain Read Result] " + result);
        }
    }
});

Interceptor.attach(SecItemAdd, {
    onEnter: function(args) {
        console.log("[Keychain Write] " + new ObjC.Object(args[0]));
    }
});

// ============ 2. NSUserDefaults 读写捕获 ============
var NSUserDefaults = ObjC.classes.NSUserDefaults;
Interceptor.attach(NSUserDefaults["- setObject:forKey:"].implementation, {
    onEnter: function(args) {
        var key = new ObjC.Object(args[3]).toString();
        var val = new ObjC.Object(args[2]);
        console.log("[UserDefaults Set] " + key + " = " + val);
    }
});

// ============ 3. SQLite 数据库操作捕获 ============
var sqlite3_exec = Module.findExportByName("libsqlite3.dylib", "sqlite3_exec");
Interceptor.attach(sqlite3_exec, {
    onEnter: function(args) {
        this.sql = Memory.readUtf8String(args[1]);
        if (this.sql && this.sql.length < 500) {
            console.log("[SQLite] " + this.sql);
        }
    }
});

// ============ 4. 网络请求捕获 (NSURLSession) ============
var NSMutableURLRequest = ObjC.classes.NSMutableURLRequest;
Interceptor.attach(NSMutableURLRequest["- setHTTPBody:"].implementation, {
    onEnter: function(args) {
        var body = new ObjC.Object(args[2]);
        if (body) {
            console.log("[NSURLRequest Body] " + body.toString());
        }
    }
});

// ============ 5. CCCrypt 加密操作捕获 ============
var CCCrypt = Module.findExportByName("libcommonCrypto.dylib", "CCCrypt");
Interceptor.attach(CCCrypt, {
    onEnter: function(args) {
        this.op = args[0].toInt32();       // 0=encrypt, 1=decrypt
        this.keyLen = args[4].toInt32();
        this.key = Memory.readByteArray(args[3], this.keyLen);
        console.log("[CCCrypt] op=" + (this.op ? "DECRYPT" : "ENCRYPT") + 
                    " key=" + hexdump(this.key, { offset: 0, length: this.keyLen, header: false }));
    }
});

// ============ 6. WKWebView JS 交互捕获 ============
var WKWebView = ObjC.classes.WKWebView;
if (WKWebView) {
    // Hook WKUserContentController
    var WKUserContentController = ObjC.classes.WKUserContentController;
    Interceptor.attach(WKUserContentController["- addScriptMessageHandler:name:"].implementation, {
        onEnter: function(args) {
            var name = new ObjC.Object(args[3]).toString();
            console.log("[WKWebView] ScriptMessageHandler registered: " + name);
        }
    });
}
```

### 2.5 Objection — Frida 的高级封装

```bash
# 启动
objection --gadget com.target.app explore

# ====== 安全绕过 ======
ios sslpinning disable          # SSL Pinning 绕过
ios jailbreak disable            # 越狱检测绕过
ios jailbreak simulate           # 模拟越狱环境

# ====== 数据提取 ======
ios keychain dump                # 导出所有 Keychain 项
ios keychain dump --json out.json
ios nsuserdefaults get           # 导出 NSUserDefaults
ios cookies get                  # 提取 Cookies
ios nsurlcredentialstorage dump  # 导出 URL 凭据

# ====== 文件系统 ======
ios plist cat path/to/file.plist # 读取 plist
ios bundles list                 # 列出所有 Bundle
env                              # 显示 App 路径

# ====== Hook ======
ios hooking list classes         # 列出所有已加载类
ios hooking search classes auth  # 搜索关键词
ios hooking watch class AuthManager
ios hooking watch method "-[AuthManager authenticate:]" --dump-args --dump-return
ios hooking set return_value "-[JailbreakDetect isJailbroken]" false

# ====== SQLite ======
sqlite connect /var/mobile/Containers/Data/Application/UUID/Documents/app.db
sqlite execute query "SELECT * FROM user_session;"
```

### 2.6 免越狱 FridaGadget 注入

```bash
# 方法 1: objection patchipa
objection patchipa --source app.ipa --codesign-signature "iPhone Developer: xxx"

# 方法 2: 手动注入 + IPAPatch（2025 推荐）
# 1. 解压 IPA
unzip app.ipa -d extracted/

# 2. 插入 FridaGadget.dylib
insert_dylib --weak --all-yes \
  @executable_path/FridaGadget.dylib \
  Payload/App.app/App \
  Payload/App.app/App_patched

# 3. 重命名
mv Payload/App.app/App_patched Payload/App.app/App

# 4. 复制 dylib 和配置文件
cp FridaGadget.dylib Payload/App.app/
cat > Payload/App.app/FridaGadget.config << 'EOF'
{
  "interaction": {
    "type": "listen",
    "address": "127.0.0.1:27042",
    "on_load": "resume"
  }
}
EOF

# 5. 重签名
codesign -f -s "iPhone Developer: xxx" --entitlements entitlements.plist Payload/App.app
codesign -f -s "iPhone Developer: xxx" Payload/App.app/FridaGadget.dylib

# 6. 重新打包 + 安装
zip -qr patched.ipa Payload/
ios-deploy --bundle Payload/App.app
```

---

## 三、静态反编译器

### 3.1 IDA Pro

iOS/Mac ARM64 逆向的工业标准。

```python
# IDA Python 脚本：自动重命名 ObjC 方法
import idautils, idc, ida_name

# 查找 __objc_methname 节
for seg in idautils.Segments():
    seg_name = idc.get_segm_name(seg)
    for ea in idautils.Heads(seg, idc.get_segm_end(seg)):
        name = idc.get_name(ea)
        if '_objc_methname' in name or '_objc_classname' in name:
            s = idc.get_strlit_contents(ea)
            if s:
                print(f"Found: {s.decode()} @ {hex(ea)}")
```

**IDA 常用快捷键**：

| 快捷键 | 功能 |
|---|---|
| `Space` | 切换反汇编/图形视图 |
| `X` | 交叉引用（谁在调用这段代码） |
| `F5` | 伪代码生成（Hex-Rays Decompiler） |
| `N` | 重命名变量/函数 |
| `G` | 跳转到地址 |
| `Shift+F12` | 字符串窗口 |
| `Ctrl+S` | 段视图 |

### 3.2 Ghidra

NSA 开源反编译器，免费替代 IDA。

```bash
# Ghidra Headless 批量分析
analyzeHeadless /path/to/project iOSApp -import AppName \
  -postScript DumpStrings.java -noanalysis

# 关键特性
# - dyld_shared_cache 导入（iOS 系统库一次性导入）
# - ARM64 反汇编 + 伪代码
# - Python (Jython) / Java 脚本扩展
# - 协作服务器（GRPC-based）
```

### 3.3 Hopper

macOS 原生反编译器，ObjC 识别率极高。

```bash
# Hopper 命令行
hopper -e AppName              # 直接打开
hopper -d AppName -o output/   # 反编译输出
```

**Hopper 对 ObjC 的优势**：
- 自动识别 `msgSend` 调用井恢复选择器名
- CFString / NSString 自动内联注释
- Block 分析（`__block_descriptor` 识别）
- 比 IDA 更快的 ObjC 初次分析

---

## 四、Mach-O 查看与编辑工具

### 4.1 MachO-Explorer（MachOView 替代品）

```bash
# macOS 图形界面 Mach-O 查看器
# 功能: Header 字段解析、Load Commands 树形浏览、Segment/Section 十六进制查看、
#       符号表搜索、Entitlements 提取、签名 Blob 解析会
```

### 4.2 ipsw（2025 最佳 CLI）

```bash
# 安装
brew install blacktop/tap/ipsw

# Mach-O 信息
ipsw macho info AppName               # 综合信息
ipsw macho dump --header AppName      # Header
ipsw macho dump --loads AppName       # Load Commands
ipsw macho dump --sig AppName         # 代码签名
ipsw macho dump --ent AppName         # Entitlements
ipsw macho dump --symbols AppName     # 符号表

# ObjC/Swift 类 dump
ipsw macho objc --classes AppName
ipsw macho objc --protocols AppName
ipsw macho swift --demangle AppName

# ARM v9-a AI 反汇编
export OPENAI_API_KEY=sk-xxx
ipsw macho disass --ai AppName        # AI 辅助分析

# dyld_shared_cache 提取
ipsw dyld extract --all /path/to/dyld_shared_cache

# Frida 集成
ipsw idev frida --list
```

### 4.3 jtool2

```bash
# arm64e PAC 感知的 Mach-O 分析
jtool2 -l AppName           # Load Commands
jtool2 --sig AppName        # 代码签名详细分析
jtool2 -S AppName           # 符号表
jtool2 -d AppName           # 反汇编
jtool2 --ent AppName        # Entitlements
```

### 4.4 ktool

```bash
# Python 终端 TUI / 库
ktool AppName               # 交互式终端 UI
# 功能: ObjC 类/Swift 符号列表、Load Command 修改、签名 info
```

### 4.5 iblessing

```bash
# iOS 安全分析框架
iblessing scan AppName \
  --crypto-detect \         # 加密算法检测
  --network-analyze \       # 网络活动分析
  --objc-parse              # ObjC 运行时解析

# 输出 IDA Xref 脚本
iblessing ida-script AppName > xrefs.py
# 输出 Frida Hook 模板
iblessing frida-script AppName > hooks.js
```

---

## 五、UI 运行时分析工具

### 5.1 Reveal

macOS UI 调试器，连接 iOS 设备/模拟器：

- **3D 视图层级**：可视化所有 UIView/UIViewController 的嵌套关系
- **实时属性编辑**：颜色、frame、文本、hidden — 修改后即时反映在设备上
- **约束检查**：Auto Layout 约束详情、优先级、冲突检测
- **逆向用途**：识别私有 API 视图、分析 UI 交互逻辑、定位视图控制器

### 5.2 FLEX (Flipboard)

嵌入 App 的调试工具栏，免外部工具：

```bash
# 安装 (Cydia/Sileo)
# 搜索 FLEXing / FLEXible 安装

# 使用方法: 在任意 App 界面上状态栏长按 → 弹出 FLEX 菜单
# 功能: 视图树浏览、网络请求监控、文件浏览器、日志查看器、
#       数据库浏览器、NSUserDefaults 编辑、类浏览器
```

### 5.3 RuntimeViewer

针对逆向工程的运行时检查工具：

- arm64e 代码注入（带 PAC 支持）
- Swift Interface 模块完整解析
- 类结构/方法/属性/字段偏移 dump
- 生成 Frida/Objection hook 脚本模板

---

## 六、工具矩阵速查

| 场景 | 首选工具 | 备选 |
|---|---|---|
| 查看 Mach-O 结构 (GUI) | MachO-Explorer | XMachOViewer |
| 查看 Mach-O 结构 (CLI) | ipsw | jtool2 |
| 反编译 (商业) | IDA Pro | Hopper |
| 反编译 (开源) | Ghidra | ReDyne (iOS 设备端) |
| ObjC 类导出 | class-dump | ipsw macho objc |
| Swift 符号恢复 | swift-demangle | ipsw macho swift |
| 动态 Hook (越狱) | Frida + Objection | ElleKit + tweak |
| 动态 Hook (免越狱) | FridaGadget + IPAPatch | Theos + FridaGadget |
| UI 视图分析 (macOS) | Reveal | Xcode View Debugger |
| UI 视图分析 (设备端) | FLEX | ReveFlex |
| 运行时元数据 | RuntimeViewer | Frida Objection |
| 安全扫描 (自动化) | MobSF | iblessing |
| 签名分析 | codesign + jtool2 | ipsw macho sig |
| AI 辅助分析 | ipsw macho disass --ai | Ghidra + Claude MCP |

---

## 七、完整逆向分析工作流

```
IPA 文件
│
├── 1. 静态分析 ──────────────────────────────
│   ├── 解压 + 结构检查
│   ├── Info.plist / Entitlements 审计
│   ├── Mach-O: otool/ipsw 结构分析
│   ├── class-dump 导出 ObjC 头文件
│   ├── strings + 关键词 grep
│   ├── Ghidra/IDA/Hopper 反编译
│   └── 构建风险假设 + Hook 计划
│
├── 2. 动态分析 ──────────────────────────────
│   ├── 部署 frida-server / 注入 FridaGadget
│   ├── Objection: keychain dump / SSL bypass / 类搜索
│   ├── Frida 脚本: 加密函数 / 网络请求 / 数据库 Hook
│   ├── Reveal / FLEX: UI 视图分析
│   └── 验证风险假设 (客户端绕过 → 服务端是否有强制)
│
├── 3. 网络分析 ──────────────────────────────
│   ├── rvictl 虚拟网卡 (免越狱)
│   ├── mitmproxy/Burp + SSL pinning 绕过
│   ├── Charles Proxy iOS 证书安装
│   └── 分析 API 调用 → Protobuf/gRPC 识别
│
└── 4. 证据固定 ──────────────────────────────
    ├── 截图/录屏 (时间戳)
    ├── PCAP 文件 (SHA-256 哈希)
    ├── Hook 日志 (Frida 输出 → 文件)
    └── 证据链文档
```

---

## 相关页面

- [[03-技术体系/03.5-移动取证/iOS/程序分析/IPA文件结构深度解析|IPA 文件结构深度解析]]
- [[03-技术体系/03.5-移动取证/iOS/iOS取证基础|iOS 取证基础]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/Android-Hook技术深度指南|Android Hook 技术深度指南（对照）]]
- [[03-技术体系/03.5-移动取证/苹果IPA程序分析|苹果 IPA 程序分析 (MOC)]]
- [[05-工具平台/05.3-逆向分析工具/IDA-Pro|IDA Pro]]
- [[05-工具平台/05.3-逆向分析工具/Ghidra|Ghidra]]
- [[05-工具平台/05.3-逆向分析工具/Hopper-Disassembler|Hopper]]
- [[03-技术体系/03.11-二进制逆向分析/Mach-O文件分析-macOS-iOS|Mach-O 文件分析]]
