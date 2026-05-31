---
tags: [技术体系, 移动取证, iOS, 逆向, 反调试, 混淆, 同一性分析]
category: 移动取证
aliases: [iOS Reverse Engineering, iOS 反逆向, iOS 程序同一性]
related: [Android逆向分析深度指南, IPA文件结构深度解析, iOS逆向工具与Hook技术]
---

# iOS 逆向分析深度指南

全链路 iOS 逆向技术：静态分析对抗（混淆/加固）、动态分析对抗（反调试/Frida 检测绕过）、程序同一性分析（二进制 diffing/签名比对/重打包检测）。

> 通用逆向分析基础（静态分析工具、动态调试原理、Frida/Objection 用法）见 [[03-技术体系/03.5-移动取证/iOS/程序分析/iOS逆向工具与Hook技术|iOS 逆向工具与 Hook 技术]]。Android 端对抗技术见 [[03-技术体系/03.5-移动取证/Android/程序分析/Android逆向分析深度指南|Android 逆向分析深度指南]]。

---

## 一、静态分析对抗

### 1.1 iOS 混淆技术三角

```
                    ┌─────────────────┐
                    │   源码层混淆     │
                    │ SwiftShield     │
                    │ obfuscator-llvm │
                    └───────┬─────────┘
                            │
          ┌─────────────────┼─────────────────┐
          ▼                 ▼                   ▼
┌─────────────────┐ ┌─────────────────┐ ┌─────────────────┐
│   成品 IPA 混淆   │ │   资源混淆       │ │   JS/H5 混淆    │
│   Ipa Guard CLI  │ │   MD5 扰动       │ │   字符串替换     │
│   - parse        │ │   路径随机化      │ │   引用同步       │
│   - protect      │ │                 │ │                │
└─────────────────┘ └─────────────────┘ └─────────────────┘
```

#### SwiftShield（源码层）

```bash
# 集成到 Xcode Build Phase
# Podfile:
#   pod 'SwiftShield'

# 自动混淆所有 Swift 类名、方法名、属性名
# 生成映射表: swiftshield-output/conversionMap.txt
```

**效果**：`class PaymentValidator` → `class aB3xK`，所有编译产物中的符号全部随机化。

**限制**：
- 必须有源码
- 不能混淆 `@objc` 桥接符号
- 不能混淆 Storyboard/XIB 中的 class name 引用
- 不能混淆被反射使用的符号

#### obfuscator-llvm（IR 级）

编译时在 LLVM IR 层插入混淆：

| 混淆技术 | 效果 | 对逆向影响 |
|---|---|---|
| **控制流平坦化**（-mllvm -fla） | 将 if/else/loop 转为 switch-case 状态机 | IDA 伪代码几乎不可读 |
| **指令替换**（-mllvm -sub） | 简单运算替换为复杂等效运算序列 | 加法可能变成数十条指令 |
| **虚假控制流**（-mllvm -bcf） | 插入永不执行的分支 | 干扰反编译器分析 |
| **字符串加密**（-mllvm -sobf） | 编译时加密字符串常量 | `strings` 命令失效 |

```bash
# Xcode 集成 obfuscator-llvm（需替换 toolchain）
# Build Settings → Other C Flags:
# -mllvm -fla -mllvm -sub -mllvm -bcf -mllvm -sobf
```

**限制**：
- 编译时间暴增 3-10x
- Swift 兼容性不如 ObjC
- 控制流平坦化严重影响性能
- **必须有源码**

#### Ipa Guard CLI（成品层，无源码可用）

这是 2025 年 iOS 逆向对抗的**核心工具**——可直接对成品 IPA 进行混淆，无需源码。

```bash
# 第一步：扫描 IPA 导出可混淆符号
ipaguard_cli parse app.ipa -o sym.json

# sym.json 结构：
# {
#   "classes": [
#     {"name": "PaymentHandler", "confuse": true, "refactorName": "aB3xK7mQ"},
#     {"name": "AppDelegate", "confuse": false},    // 白名单
#   ],
#   "fileReferences": { ... },   // JS/H5 中通过字符串引用的符号
#   "stringReferences": { ... }  // 代码中通过反射使用的符号
# }

# 第二步：编辑 sym.json（白名单管理）
# - 排除 App 入口类（AppDelegate / SceneDelegate）
# - 排除 Storyboard / XIB 引用的类
# - 排除 ObjC 反射 / KVO 依赖的符号
# - 确保 refactorName 长度不变

# 第三步：执行混淆
ipaguard_cli protect app.ipa \
  -c sym.json \
  --image \          # MD5 扰动图片资源
  --js \             # 混淆 JS/H5 资源
  --email dev@team.com \
  -o protected.ipa

# 第四步：重签名
codesign -f -s "iPhone Distribution: Team" protected.ipa
```

**Ipa Guard 检测**：逆向中遇到类名 `aB3xK7mQ`、方法名 `xY9wP2` 等随机字符串，说明 App 经过 IPA Guard 混淆。此时 class-dump 输出基本无用，需通过以下方式定位关键逻辑：

1. 查找未被混淆的系统 API 调用链（网络请求必走 `NSURLSession`）
2. 通过 UI 触发点反推（Reveal/FLEX 定位视图控制器 → 回溯调用链）
3. Frida Hook 系统底层函数（CCCrypt / SecItemCopyMatching）监控数据流
4. 字符串解密（见下文）

### 1.2 字符串加密对抗

**混淆后的字符串**：

```bash
# 正常 App
strings App | grep "api.example.com"
# → https://api.example.com/v1/login

# 混淆后
strings App | grep "api.example.com"
# → (无输出 — 字符串被编译时加密)

# 常见加密模式：函数调用时动态解密
# 查找可能包含解密逻辑的函数
nm -m App | grep -iE "decrypt|xor|deobfuscate|string"
```

**Frida 字符串解密 Hook**：

```javascript
// Hook 可能的字符串解密函数
// 常见模式 1: 栈上构建字符串（char array XOR）
// 常见模式 2: __attribute__((constructor)) 初始化时解密 .data 段

// 监控所有 C 字符串构造
var strlen = Module.findExportByName(null, "strlen");
Interceptor.attach(strlen, {
    onEnter: function(args) {
        try {
            var s = Memory.readUtf8String(args[0]);
            if (s && s.length > 3 && /[a-zA-Z0-9]/.test(s)) {
                // 过滤通用库字符串
                if (!s.startsWith("/usr/") && !s.startsWith("/System/")) {
                    console.log("[strlen] " + s);
                }
            }
        } catch(e) {}
    }
});

// 针对 CCCrypt 的解密操作（字符串很可能在解密后被访问）
var CCCrypt = Module.findExportByName("libcommonCrypto.dylib", "CCCrypt");
Interceptor.attach(CCCrypt, {
    onEnter: function(args) {
        if (args[0].toInt32() === 1) {  // kCCDecrypt
            console.log("[DECRYPT] Possible string decryption");
        }
    }
});
```

### 1.3 加固壳检测

2025 年 iOS App 加固方案：

| 加固方案 | 检测特征 | 脱壳难度 |
|---|---|---|
| **无加固** | `cryptid=1` 仅 FairPlay | ipadecrypt / frida-ios-dump |
| **Ipa Guard** | 随机类名/方法名 | 无需脱壳，需对抗混淆 |
| **iXGuard** (Guardsquare) | 完整性校验 + RASP + 控制流混淆 | 高 |
| **DexProtector** (iOS) | 字符串加密 + 反调试 | 高 |
| **Virbox Protector** | VM 保护 + 代码虚拟化 | 极高 |

**加固检测方法**：

```bash
# 1. 符号随机性检测
class-dump -H AppName -o headers/
# 查看是否有大量随机字符串命名的类

# 2. 完整性校验检测
otool -L AppName | grep -iE "ixguard|dexprotector|virbox"

# 3. 反调试代码检测
grep -E "ptrace|PT_DENY_ATTACH|sysctl|P_TRACED" all_strings.txt

# 4. 段异常检测
otool -l AppName | grep -A5 segname
# 非常规段名（如 __iXGuard, __protected）表明存在加固
```

---

## 二、动态分析对抗

### 2.1 iOS 反调试技术体系

```
Layer 1: 编译时防护（constructor）
  └── ptrace(PT_DENY_ATTACH)  → svc #0x80 直接系统调用
Layer 2: 运行时检测（周期性）
  └── sysctl(P_TRACED) → 检测 debugserver/lldb attach
  └── getppid() → 检测父进程是 launchd(1) 还是 debugserver
  └── isatty() → 检测标准输出是否重定向
Layer 3: 完整性验证
  └── SecStaticCodeCheckValidity → 验证代码签名未被篡改
Layer 4: Frida 检测
  └── 端口扫描(27042) → frida-server 默认端口
  └── 进程名扫描 → frida-server / frida-helper
  └── dylib 列表检查 → FridaGadget.dylib / frida-agent.dylib
  └── 内存扫描 → "frida:rpc" / "LIBFRIDA" 特征字符串
```

#### ptrace PT_DENY_ATTACH（swc #0x80）

最经典的反调试技术，2025 年仍广泛使用。关键是从 `__attribute__((constructor))` 中用 `svc #0x80` 直接系统调用，而非调用 libc 的 `ptrace()`：

```c
// iOS 反调试 — 不会被 Frida 轻易 Hook
__attribute__((constructor)) static void deny_debug() {
    // ARM64: x0=26 (ptrace syscall number)
    //        x1=31 (PT_DENY_ATTACH)
    //        x2=0, x3=0
    //        x16=0
    //        svc #0x80 (supervisor call)
    __asm__ volatile(
        "mov x0, #26\n"    // SYS_ptrace
        "mov x1, #31\n"    // PT_DENY_ATTACH
        "mov x2, #0\n"
        "mov x3, #0\n"
        "mov x16, #0\n"
        "svc #0x80\n"
    );
}
```

**绕过方案**：

```javascript
// 方案 1: Hook svc #0x80 指令（需定位地址）
// 反汇编找到 svc 指令地址后：
Interceptor.replace(svc_addr, new NativeCallback(function() {
    // 检查 x0 == 26 (ptrace) 且 x1 == 31 (DENY_ATTACH)
    // 若是，直接返回 0（无效操作）; 否则正常执行
}, 'void', []));

// 方案 2: Hook ptrace libc 包装（如果 App 使用了 libc 版本）
var ptrace = Module.findExportByName(null, "ptrace");
if (ptrace) {
    Interceptor.attach(ptrace, {
        onEnter: function(args) {
            if (args[0].toInt32() === 31) { // PT_DENY_ATTACH
                args[0] = ptr(0x0); // 改为无害调用
                console.log("[+] ptrace(PT_DENY_ATTACH) blocked");
            }
        }
    });
}

// 方案 3: IPAPatch 自动绕过（2025 最新）
// IPAPatch 内置了 svc 0x80 的 bypass，注入后自动生效
```

#### sysctl P_TRACED 检测

```c
// App 端周期性检测
int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
struct kinfo_proc info;
size_t size = sizeof(info);
if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
    if ((info.kp_proc.p_flag & P_TRACED) != 0) {
        // 检测到调试器 → exit(0) / crash / 行为改变
    }
}
```

```javascript
// Frida 绕过
var sysctl = Module.findExportByName(null, "sysctl");
Interceptor.attach(sysctl, {
    onLeave: function(retval) {
        // 修改 kinfo_proc 结构体中的 p_flag，清除 P_TRACED 位
        // P_TRACED = 0x800，在 offset 32 处
        if (this.mib0 === 1) { // CTL_KERN
            var infoPtr = Memory.readPointer(this.args[1].add(32));
            if (infoPtr) {
                var flags = Memory.readU32(infoPtr);
                Memory.writeU32(infoPtr, flags & ~0x800); // 清除 P_TRACED
            }
        }
    }
});
```

### 2.2 Frida 检测与反检测

**App 端检测 Frida 的常见手段**：

```c
// 1. 端口扫描
int fd = socket(AF_INET, SOCK_STREAM, 0);
struct sockaddr_in addr;
addr.sin_family = AF_INET;
addr.sin_port = htons(27042);  // frida-server 默认端口
addr.sin_addr.s_addr = inet_addr("127.0.0.1");
if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
    // Frida 检测到！
}

// 2. dylib 列表检查
for (int i = 0; i < _dyld_image_count(); i++) {
    const char *name = _dyld_get_image_name(i);
    if (strstr(name, "FridaGadget") || strstr(name, "frida-agent")) {
        // Frida 注入检测
    }
}

// 3. 内存扫描
// 在进程中搜索 "frida:rpc" 字符串

// 4. /proc/pid/maps 检查
// 检查 frida-agent 的内存映射
```

**Frida 反检测绕过模板**：

```javascript
// === 综合反检测脚本（iOS 2025）===

// 1. 端口隐藏 — frida-server 换端口
// 启动 frida-server 时: frida-server -l 0.0.0.0:12345

// 2. 进程名伪装 — 重命名 frida-server
// mv /usr/sbin/frida-server /usr/sbin/mediaserverd

// 3. FridaGadget 配置（免检测模式）
// FridaGadget.config:
// {
//   "interaction": { "type": "script", "path": "/path/to/script.js" },
//   "rpc": { "enabled": false },  // 关闭 RPC 暴露
//   "log": { "level": "off" }     // 关闭日志减少特征
// }

// 4. 内存清理 — 擦除 Frida 特征字符串
// 在某些检测之前主动 overwrite 内存中的 "frida" 字符串

// 5. IPAPatch 一键绕过（2025 推荐）
// IPAPatchBypassAntiDebugging.m 内置了所有检测的 bypass
```

### 2.3 arm64e PAC 对抗

A12+ 芯片引入 PAC（Pointer Authentication Code），对 Hook 的影响：

| 操作 | arm64 (A11-) | arm64e (A12+) |
|---|---|---|
| 函数指针直接替换 | ✅ 可行 | ❌ 需 PAC 签名 |
| Inline Hook 修改 prologue | ⚠️ 部分可行 | ❌ PAC 校验失败 |
| GOT/PLT Hook | ✅ | ✅（数据指针） |
| ObjC Method Swizzling | ✅ | ✅（运行时机制） |
| Frida Interceptor.attach | ✅ | ✅ Frida 16.2+ 支持 |
| Dobby Hook | ✅ | ✅ Dobby arm64e 支持 |
| 直接修改 `__TEXT` | ✅ | ❌ 页面签名校验 |

**实践建议**：在 arm64e 设备上，优先使用 Frida 的 ObjC Hook 模式（`ObjC.classes`）和 Native Interceptor（`Interceptor.attach`），避免直接修改 `__TEXT` 段。

---

## 三、程序同一性分析

### 3.1 Mach-O 二进制 Diffing

```bash
# 方法 1: 结构级对比
# 对比两个版本的 Mach-O 差异

diff <(otool -l App_v1 | grep -E "cmd|segname|sectname|size") \
     <(otool -l App_v2 | grep -E "cmd|segname|sectname|size")

# 方法 2: 符号表对比
diff <(nm -m App_v1 | sort) <(nm -m App_v2 | sort)

# 方法 3: 类列表对比
diff <(class-dump -H App_v1 2>/dev/null | grep "^@interface" | sort) \
     <(class-dump -H App_v2 2>/dev/null | grep "^@interface" | sort)

# 方法 4: 字符串差异
diff <(strings App_v1 | sort -u) <(strings App_v2 | sort -u)

# 方法 5: ipsw 二进制签名对比
ipsw macho diff App_v1 App_v2
```

### 3.2 代码签名同一性

```bash
# 1. Team ID 对比（同一开发者？）
codesign -dv App1.app 2>&1 | grep TeamIdentifier
codesign -dv App2.app 2>&1 | grep TeamIdentifier

# 2. 签名证书对比
codesign -d --extract-certificates App.app
# 对比两个 .pem 证书是否相同

# 3. Entitlements 差异
diff <(codesign -d --entitlements :- App1.app 2>/dev/null | plutil -p -) \
     <(codesign -d --entitlements :- App2.app 2>/dev/null | plutil -p -)

# 4. Provisioning Profile 对比
security cms -D -i App1.app/embedded.mobileprovision > prov1.plist
security cms -D -i App2.app/embedded.mobileprovision > prov2.plist
diff <(plutil -p prov1.plist) <(plutil -p prov2.plist)
```

### 3.3 重打包检测

检测 App 是否被重打包（修改后重新签名分发）：

| 检测维度 | 方法 | 异常条件 |
|---|---|---|
| CodeDirectory 哈希 | 运行时自校验代码页哈希 | 任何代码修改 → 哈希不匹配 |
| Info.plist 哈希 | `nSpecialSlots[-1]` 中的 plist 哈希 | Info.plist 被修改 |
| CodeResources 哈希 | `nSpecialSlots[-2]` | 资源文件被替换 |
| 证书链 | 对比期望的 Team ID | 不同证书签名 |
| Bundle ID | `CFBundleIdentifier` 检查 | 包名被修改 |
| 签名时间戳 | CMS 签名中的时间戳 | 与原始构建时间不符 |
| embedded.mobileprovision | 检查是否为合法的分发证书 | 使用个人开发证书签名企业应用 |

```swift
// App 端运行时重打包检测（Swift）
import Security

func verifyCodeSignature() -> Bool {
    guard let bundleURL = Bundle.main.bundleURL as NSURL? else { return false }
    var codeRef: SecStaticCode?
    guard SecStaticCodeCreateWithPath(bundleURL as CFURL, .init(rawValue: 0), &codeRef) == errSecSuccess,
          let code = codeRef else { return false }
    
    // 严格验证（包括资源完整性）
    let result = SecStaticCodeCheckValidity(code, .init(rawValue: 0), nil)
    return result == errSecSuccess
}
```

### 3.4 同源性分析（iOS 特有维度）

iOS App 的同源性分析相比 Android 多了独占的签名维度：

```python
#!/usr/bin/env python3
"""iOS App 同源性分析脚本"""
import hashlib

class iOSAppFingerprint:
    def __init__(self, ipa_path):
        self.path = ipa_path
        self.team_id = None
        self.bundle_id = None
        self.embedded_frameworks = []
        self.linked_dylibs = []
        self.entitlements = set()
        self.url_schemes = []
        self.class_list = set()
    
    def extract(self, app_path):
        """提取 IPA 指纹"""
        bin_path = f"{app_path}/AppName"
        
        # 1. Team ID（最强身份标识）
        import subprocess
        out = subprocess.check_output(['codesign', '-dv', app_path], stderr=subprocess.STDOUT)
        for line in out.decode().split('\n'):
            if 'TeamIdentifier' in line:
                self.team_id = line.split('=')[-1].strip()
        
        # 2. SDK 指纹
        out = subprocess.check_output(['otool', '-L', bin_path]).decode()
        self.linked_dylibs = [l.strip().split()[0] for l in out.split('\n') if '\t' in l]
        
        # 3. Entitlements 指纹
        out = subprocess.check_output(['codesign', '-d', '--entitlements', ':-', app_path], 
                                       stderr=subprocess.DEVNULL).decode()
        for line in out.split('\n'):
            if '<key>' in line:
                self.entitlements.add(line.split('<key>')[1].split('</key>')[0])
        
        # 4. 类列表指纹
        try:
            out = subprocess.check_output(['class-dump', '-H', bin_path]).decode()
            import re
            self.class_list = set(re.findall(r'@interface (\w+)', out))
        except:
            pass

# Jaccard 相似度
def jaccard_similarity(set1, set2):
    if not set1 or not set2:
        return 0.0
    intersection = len(set1 & set2)
    union = len(set1 | set2)
    return intersection / union if union > 0 else 0.0

# 使用
app1 = iOSAppFingerprint("app1.ipa")
app2 = iOSAppFingerprint("app2.ipa")

# 多维相似度
team_match = 1.0 if app1.team_id == app2.team_id else 0.0
sdk_sim = jaccard_similarity(set(app1.linked_dylibs), set(app2.linked_dylibs))
ent_sim = jaccard_similarity(app1.entitlements, app2.entitlements)
class_sim = jaccard_similarity(app1.class_list, app2.class_list)

# 加权综合
overall = 0.4 * team_match + 0.3 * sdk_sim + 0.15 * ent_sim + 0.15 * class_sim
print(f"Overall Similarity: {overall:.2%}")
```

### 3.5 重打包检测关键指标

| 指标 | 权重 | 取证意义 |
|---|---|---|
| Team ID 不同 | 决定性 | 重签名（来自不同开发者） |
| Entitlements 变化 | 高 | 新增权限（如 `get-task-allow`）可能用于调试 |
| SDK 依赖差异 | 中 | 新增/移除网络/加密 SDK |
| 类列表差异 | 中 | 注入代码（FridaGadget / tweak 类） |
| Info.plist 新增 URL Scheme | 中 | 新增跨应用通信入口 |
| 证书链差异 | 高 | 确认重签名行为 |

---

## 四、7 步手工比对流程

```
原始 IPA                          可疑 IPA
    │                                 │
    ├─ 1. 哈希比对 ─────────────────┤  shasum -a 256
    │                                 │
    ├─ 2. 结构对比 ─────────────────┤  unzip + 目录树 diff
    │                                 │
    ├─ 3. 签名验证 ─────────────────┤  codesign -dv / Team ID / 证书链
    │                                 │
    ├─ 4. Entitlements 差异 ────────┤  get-task-allow / Keychain Groups
    │                                 │
    ├─ 5. Mach-O 结构 ──────────────┤  段/节/Load Commands 差异
    │                                 │
    ├─ 6. 符号/类对比 ──────────────┤  class-dump + nm 输出 diff
    │                                 │
    └─ 7. 行为验证 ─────────────────┤  动态运行 + Frida Hook 对比
```

---

## 相关页面

- [[03-技术体系/03.5-移动取证/Android/程序分析/Android逆向分析深度指南|Android 逆向分析深度指南（对照）]]
- [[03-技术体系/03.5-移动取证/iOS/程序分析/IPO文件结构深度解析|IPA 文件结构深度解析]]
- [[03-技术体系/03.5-移动取证/iOS/程序分析/iOS逆向工具与Hook技术|iOS 逆向工具与 Hook 技术]]
- [[03-技术体系/03.5-移动取证/iOS/程序分析/IPA应用类型与逆向策略|IPA 应用类型与逆向策略]]
