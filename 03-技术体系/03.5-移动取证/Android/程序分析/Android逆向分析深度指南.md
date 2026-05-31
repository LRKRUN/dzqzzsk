---
tags: [技术体系, 移动取证, Android, 逆向, 反编译, 动态调试, 反对抗, 程序同一性]
category: 移动取证
aliases: [Android Reverse Engineering, 安卓逆向分析, 代码分析, 反逆向对抗]
related: [安卓APK程序分析, APK文件结构深度解析, APK应用类型与逆向策略, 基础环境搭建]
---

# Android 逆向分析深度指南

APK 逆向分析是移动取证的核心战场，涵盖从代码还原到对抗绕过的全链路技术。

---

## 一、代码分析基础

### 1.1 反编译分析工具（静态分析）

#### 1.1.1 工具矩阵

| 工具 | 层次 | 能力 | 适用场景 |
|---|---|---|---|
| **jadx** | Java | DEX → Java 源码，GUI + 命令行，支持去混淆 | 日常分析首选 |
| **apktool** | Smali | 反编译为 Smali + 资源，可修改重打包 | 修改/重打包/Smali 注入 |
| **Ghidra** | Native + DEX | NSA 开源，DEX 插件 + ARM 反汇编 | Native .so 深度分析 |
| **IDA Pro** | Native | ARM/ARM64 反汇编 + Hex-Rays 反编译 | .so 商业级分析 |
| **JEB** | Java + Native | DEX + ARM + Dart AOT 多插件 | 全能商业工具 |
| **Binary Ninja** | Native | 中端反汇编，API 友好 | .so 自动化分析 |
| **bytecode-viewer** | Java | 集成 6 种反编译器（jadx/CFR/Procyon 等） | 交叉验证反编译结果 |
| **APKiD v3** | 检测 | 识别加壳/混淆/OLLVM/编译器 | Packer 识别第一站 |
| **MobSF** | 综合 | 自动化安全扫描 + 组件分析 + 漏洞检测 | 批量扫描 |
| **Androguard** | Python | 程序化 APK 分析，Python API | 脚本化批量分析 |
| **dex2jar** | 转换 | DEX → JAR | 配合 JD-GUI 备选 |

#### 1.1.2 jadx 进阶用法

```bash
# 基础反编译
jadx app.apk -d output/
jadx-gui app.apk                              # GUI 浏览（推荐）

# 去混淆增强
jadx app.apk -d output/ --deobf                # 自动去混淆
jadx app.apk -d output/ --deobf-min 3          # 最短名称长度
jadx app.apk -d output/ --deobf-max 64         # 最长名称长度
jadx app.apk -d output/ --deobf-rewrite-cfg    # 重写控制流

# 反编译选项
jadx app.apk -d output/ --escape-unicode       # Unicode 转义
jadx app.apk -d output/ --show-bad-code        # 显示无法反编译的代码
jadx app.apk -d output/ --threads-count 8      # 多线程加速

# 资源导出
jadx app.apk -d output/ --export-gradle        # 导出为 Gradle 项目
```

#### 1.1.3 APKiD — Packer/混淆器识别第一站

```bash
# 安装
pip install apkid

# 基础扫描
apkid app.apk

# 输出示例:
# [!] anti_vm: Build.FINGERPRINT check
# [!] obfuscator: DexGuard
# [!] packer: Jiagu (360)
# [!] compiler: OLLVM (obfuscated)

# 扫描所有 DEX
apkid --scan-depth all app.apk

# JSON 输出（便于脚本处理）
apkid -j app.apk | python3 -m json.tool
```

APKiD v3.0 "Black Hawk" (2025.06) 新增 30+ 签名：
`Tencent Legu VMP`, `DexProtector DPLF`, `DexGuard 9.x`, `BlackObfuscator`, `FreeRASP Dart`, 多种区域性加固。

#### 1.1.4 Ghidra DEX 分析

```
Ghidra 加载 DEX:
1. File → Import File → classes.dex
2. 安装 DEX 扩展: https://github.com/agatti/ghidra-dex
3. 优势: 函数图 + 交叉引用 + 反编译 → Java 伪代码
4. 配合 .so: 同一项目中加载 lib/arm64-v8a/*.so → JNI 交叉引用
```

#### 1.1.5 DalvikFLIRT + LLM 去混淆（2025 前沿）

Ostorlab 2025 年提出的新方法：
- 使用 **FLIRT 签名** 识别常见库函数（即使被混淆）
- **LLM 驱动重写** — 将被混淆的 Dalvik 字节码还原为可读的 Java 代码
- 自动恢复混淆的方法名/类名

```bash
# Ostorlab 工具链
ostorlab scan --android-apk app.apk
# → 自动识别混淆级别 → 生成 FLIRT 签名 → LLM 辅助去混淆
```

---

### 1.2 动态调试分析

#### 1.2.1 工具全景

```
动态分析工具箱:
├── Java 层调试
│   ├── Android Studio Debugger (JDWP) — attach 到运行中进程
│   ├── jdb (命令行 JDWP) — 设置断点/单步/查看变量
│   └── Objection — Frida 高级包装，一键 SSL bypass / root 检测绕过
├── Native 层调试
│   ├── IDA Pro android_server — 远程调试 .so
│   ├── Ghidra Debugger — 2025 新增，逐步追赶 IDA
│   ├── GDB + gdbserver — 传统 Linux 调试
│   └── LLDB — Android NDK 自带，lldb-server 推送
├── Hook 框架
│   ├── Frida — 跨平台动态插桩 (主力)
│   ├── Frida-trace — 快速函数追踪
│   ├── Objection — Frida 语义桥接层
│   └── Xposed / LSPosed — Java 层持久 Hook
├── 指令级追踪
│   ├── Frida Stalker — 动态二进制翻译
│   ├── VM Trace — 基于虚拟机的指令模拟（更低检测风险）
│   └── ProfTrace — Linux uprobes 轻量追踪
└── 模拟执行
    ├── unidbg — Java 实现的 Android Native 模拟
    ├── Qiling Framework — Python 跨架构模拟
    └── ExAndroidNativeEmu — 教育/轻量用途
```

#### 1.2.2 Android Studio Debugger (JDWP)

```bash
# 1. 启动 App 并获取 PID
adb shell ps | grep com.target.app

# 2. 端口转发
adb forward tcp:8700 jdwp:<PID>

# 3. 用 jdb 连接
jdb -connect com.sun.jdi.SocketAttach:hostname=localhost,port=8700

# 4. 设置断点 + 调试
> stop in com.example.MainActivity.onCreate
> stop at com.example.Encryptor:42
> locals                           # 查看局部变量
> print <expression>               # 求值

# 也可以在 Android Studio 中:
# Run → Attach Debugger to Android Process → 选择目标进程
```

#### 1.2.3 Frida — 取证常用脚本模式

```javascript
// === 模式1: 捕获加密参数 ===
Java.perform(function() {
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.doFinal.overload('[B').implementation = function(input) {
        console.log("[Cipher.doFinal] input: " + bytesToHex(input));
        console.log("[Cipher.doFinal] mode: " + this.getOpMode());
        var key = this.getIV();
        if (key) console.log("[Cipher.doFinal] IV: " + bytesToHex(key.getIV()));
        var result = this.doFinal(input);
        console.log("[Cipher.doFinal] output: " + bytesToHex(result));
        return result;
    };
});

// === 模式2: 捕获 HTTP 请求体 ===
Java.perform(function() {
    var RequestBody = Java.use("okhttp3.RequestBody");
    RequestBody.create.overload('okhttp3.MediaType', 'java.lang.String').implementation = function(mediaType, content) {
        console.log("[OkHttp Body] " + content);
        return this.create(mediaType, content);
    };
});

// === 模式3: Native 函数参数追踪 ===
var targetFunc = Module.findExportByName("libnative.so", "encryptData");
Interceptor.attach(targetFunc, {
    onEnter: function(args) {
        console.log("[encryptData] arg0: " + hexdump(args[0], {length: 32}));
        console.log("[encryptData] arg1 (len): " + args[1]);
        console.log("[encryptData] LR: " + this.context.lr);  // 调用来源
    },
    onLeave: function(retval) {
        console.log("[encryptData] return: " + hexdump(retval, {length: 64}));
    }
});

// === 模式4: LR 寄存器定位调用点 ===
var lib = Process.findModuleByName("libtarget.so");
var target = Module.findExportByName(null, "memcpy");
Interceptor.attach(target, {
    onEnter: function(args) {
        var lr = ptr(this.context.lr);
        if (lr.compare(lib.base) > 0 && lr.compare(lib.base.add(lib.size)) < 0) {
            console.log("[Caller in libtarget.so] " + lr.sub(lib.base));
            console.log("[Dest buffer]: " + args[0]);
            console.log("[Length]: " + args[2]);
        }
    }
});
```

#### 1.2.4 Objection — 行为测绘自动化

```bash
# 启动
objection -g com.target.app explore

# 环境检测绕过
android sslpinning disable              # SSL Pinning
android root disable                     # Root 检测

# 类与方法的快速发现
android hooking list classes             # 列出所有加载的类
android hooking search classes <keyword> # 搜索类
android hooking list class_methods <cls> # 列出方法
android hooking watch class <cls>        # 实时监控方法调用

# 一键高危行为测绘
android hooking generate simple <search> # 生成 Hook 代码
```

**2025-2026 Objection 语义桥接演进**：

Objection 在四大启动主干道建立上下文拓扑，实现跨线程上下文传播：
- `Zygote.fork()` → 进程孵化源
- `ActivityThread.main()` → 主线程入口
- `LoadedApk.makeApplication()` → 读取 ContextImpl
- `Application.onCreate()` → 注册全局 Instrumentation

当 `getDeviceId()` 被调用时，Objection 不仅能记录调用，还能区分：
> - **Activity 主线程调用** → 风险：中（用户可见）
> - **IntentService 后台调用** → 风险：高（无声收集）
> - **WebView JS 桥接调用** → 风险：严重（接口滥用）

#### 1.2.5 Native 层调试 (IDA Pro / GDB)

```bash
# === IDA Pro 远程调试 .so ===
# 1. 推送 android_server
adb push android_server64 /data/local/tmp/
adb shell chmod 755 /data/local/tmp/android_server64
adb shell su -c "/data/local/tmp/android_server64"

# 2. 端口转发
adb forward tcp:23946 tcp:23946

# 3. 以调试模式启动 App
adb shell am start -D -n com.target.app/.MainActivity

# 4. IDA → Debugger → Attach → Remote ARM Linux/Android debugger
#    Host: localhost, Port: 23946

# === GDB + gdbserver ===
# 1. 从 NDK 提取 gdbserver
cp $ANDROID_NDK/prebuilt/android-arm64/gdbserver/gdbserver ./
adb push gdbserver /data/local/tmp/

# 2. 附加到进程
adb shell su -c "/data/local/tmp/gdbserver :5039 --attach <PID>"
adb forward tcp:5039 tcp:5039

# 3. 连接
$ANDROID_NDK/prebuilt/linux-x86_64/bin/aarch64-linux-android-gdb
(gdb) target remote :5039
(gdb) info sharedlibrary
(gdb) break *0x7abc1234
(gdb) continue
```

#### 1.2.6 unidbg — Native 模拟执行（无需真机）

> **核心价值**：不用真机、不用 Frida、不怕反调试，在 PC 上模拟执行 .so 中的函数。

```java
// 基础模板
public class MyAnalysis extends AbstractJni {
    private final AndroidEmulator emulator;
    private final Module module;
    private final VM vm;

    public MyAnalysis() {
        emulator = AndroidEmulatorBuilder
            .for64Bit()
            .setProcessName("com.target.app")
            .build();
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(
            new AndroidResolver(23)
        );

        vm = emulator.createDalvikVM(new File("app.apk"));
        vm.setJni(this);
        vm.setVerbose(false);

        // 加载目标 .so
        DalvikModule dm = vm.loadLibrary("libtarget", false);
        module = dm.getModule();

        // 调用 JNI_OnLoad
        dm.callJNI_OnLoad(emulator);
    }

    // 调用 Native 函数
    public byte[] callEncrypt(byte[] input) {
        Number result = module.callFunction(
            emulator,
            module.findSymbolByName("encryptData").getAddress(),
            vm.addLocalObject(new String(input))
        );
        return (byte[]) vm.getObject(result.intValue()).getValue();
    }

    public void close() {
        emulator.close();
    }

    public static void main(String[] args) {
        MyAnalysis analysis = new MyAnalysis();
        byte[] result = analysis.callEncrypt("test".getBytes());
        System.out.println("Result: " + bytesToHex(result));
        analysis.close();
    }
}
```

**2025-2026 unidbg 重大更新**：
- **MCP 协议支持** — AI 工具（Cursor/Claude Code）可直接操控模拟器调试，支持断点/单步/寄存器/内存读写/函数调用
- **Worker Pool** — 线程安全对象池，支持生产级高并发调用（每秒数千次）
- **Memory Leak Detection** — 自动追踪 SO 的内存泄漏，含 backtrace

#### 1.2.7 Stalker 与 VM Trace — 指令级追踪

当 Hook 被检测阻断时，指令级追踪是最后手段：

| 方式 | 原理 | 检测风险 | 性能 |
|---|---|---|---|
| **Frida Stalker** | 动态二进制翻译 (DBT) | 较高（修改代码段） | 开销大 |
| **VM Trace** | 基于虚拟机指令模拟 | 较低（不修改原始代码） | 中等 |
| **ProfTrace** | Linux kernel uprobes | 低（内核级机制） | 低 |

```bash
# Frida Stalker 使用
frida -U -f com.target.app -l stalker_trace.js

# VM Trace 流程
# 1. 部署 test.so 到 /data/data/<pkg>/
# 2. 追踪 JNI_OnLoad 完整指令流
# 3. 从 GB 级日志定位检测触发点
```

---

## 二、技术行为对抗

### 2.1 静态分析对抗（防护视角）

#### 2.1.1 对抗技术层次

```
静态分析对抗金字塔:
│
├─ L1: 标识符混淆 (ProGuard/R8)
│   └── 类名/方法名/变量名 → a/b/c/d... 
│       默认集成在 Android Gradle 插件中，~62% App 使用
│
├─ L2: 字符串加密 (DexGuard/ByteHide)
│   └── 加密字符串常量 + 运行时解密函数
│       使 grep/strings 搜索失效
│
├─ L3: 控制流混淆 (OLLVM/DexGuard)
│   ├── 控制流平坦化 (Control Flow Flattening)
│   ├── 虚假控制流 (Bogus Control Flow)
│   └── 指令替换 (Instruction Substitution)
│
├─ L4: 包层次混淆 (ICSE 2026 前沿研究)
│   └── 重命名整个包结构 → 破坏第三方库检测工具
│       TPL 检测工具 F1 分数降至 <10%
│
├─ L5: 代码虚拟化 (VMP)
│   ├── Tencent Legu VMP
│   └── DexProtector DPLF
│   └── 自定义字节码解释器 → 原始代码完全消失
│
├─ L6: 结构突变 (ApkArmor — ASE 2025)
│   ├── 破坏 jadx/apktool/Androguard 解析器
│   ├── 伪加密 / 未知压缩方法 / 脏字节码替换
│   └── 恶意修改 stringChunk 偏移字段
│
└─ L7: 非传统载体 (AndroWasm — 2026)
    └── WebAssembly 模块隐藏逻辑 → 完全绕过 DEX 级静态分析
```

#### 2.1.2 检测对抗手段的方法

```bash
# 1. APKiD 识别
apkid app.apk → 输出 packer/obfuscator 类型

# 2. 检查 ProGuard 映射文件
# 如果 App 发布时保留了 mapping.txt → 可从映射还原名称

# 3. DEX 结构异常检测
dexdump -f classes.dex → 检查 header checksum/signature/大小

# 4. 字符串加密检测
strings classes.dex | wc -l
# → 若可读字符串极少 (<100) 而 classes.dex 很大 → 加密

# 5. 控制流复杂度检测
# 用 Androguard 计算方法平均圈复杂度
python3 -c "
from androguard.misc import AnalyzeAPK
a, d, dx = AnalyzeAPK('app.apk')
for method in dx.get_methods():
    # 分析每个方法的控制流复杂度
"

# 6. 检测 .init_array 异常（SO 加壳）
readelf -d libnative.so | grep INIT_ARRAY
# → 如果 .init_array 函数数量异常多 → 可能为解密函数
```

#### 2.1.3 OLLVM 字符串解密实战

OLLVM 的字符串在 `.init_array` 阶段由 `.datadiv_decode` 函数批量解密：

```javascript
// Frida 方案: Hook NewStringUTF 捕获 Native→Java 字符串
var newString = Module.findExportByName("libart.so", 
    "_ZN3art9JNIEnv12NewStringUTFEPKc");
if (!newString) newString = Module.findExportByName("libart.so", "NewStringUTF");
Interceptor.attach(newString, {
    onEnter: function(args) {
        console.log("[NewStringUTF]: " + Memory.readUtf8String(args[1]));
    }
});

// unidbg 方案: 直接 HOOK .datadiv_decode 后 dump 内存
// 或运行到 JNI_OnLoad 入口地址后直接 dump 解密后的数据段
```

---

### 2.2 动态分析对抗

#### 2.2.1 加固检测体系全景

```
2025-2026 主流加固检测层次:
┌──────────────────────────────────────────────┐
│ 第三层: 运行时行为检测                          │
│ ├── ptrace 自附加 (反调试)                     │
│ ├── 执行时间差异 (检测单步/断点延迟)              │
│ └── syscall 拦截监控                           │
├──────────────────────────────────────────────┤
│ 第二层: Hook 完整性检测                         │
│ ├── 入口指令校验 (检测 INT3 / 0xD4200000)       │
│ ├── libc/libart 代码段哈希校验                   │
│ └── RegisterNatives / FixupStaticTrampolines   │
├──────────────────────────────────────────────┤
│ 第一层: 特征检测                                │
│ ├── /proc/self/maps 扫描 (frida-agent)         │
│ ├── TCP 27042 端口检测                         │
│ ├── 线程名检测 (gum-js-loop / gmain)            │
│ ├── 命名管道检测 (linjector)                     │
│ └── D-Bus 检测                                 │
└──────────────────────────────────────────────┘
```

#### 2.2.2 绕过反调试（攻击视角）

```javascript
// === 绕过1: Hook clone() 替代 pthread_create ===
// 加固壳监控 pthread_create 但对底层 clone 检测弱
var clone = Module.findExportByName('libc.so', 'clone');
Interceptor.attach(clone, {
    onEnter: function(args) {
        if (args[3] != 0) {
            // TCB + 96 偏移读取线程函数地址 (ARM64)
            var thread_func = args[3].add(96).readPointer();
            console.log("[clone] New thread: " + thread_func);
        }
    }
});

// === 绕过2: RET 替换策略 ===
// 在检测函数入口直接写入 RET 指令（ARM64: 0xD65F03C0）
function nopFunc(addr) {
    Memory.protect(addr, 4, 'rwx');
    var writer = new Arm64Writer(addr);
    writer.putRet();
    writer.flush();
    writer.dispose();
}

// === 绕过3: Interceptor.replace 替代 Hook ===
// 针对检测函数的完全替换（不存在被检测的 Inline Hook 痕迹）
var patch = new NativeCallback(function(arg0) {
    return 0;  // 强制返回"未检测到异常"
}, 'int', ['pointer']);
Interceptor.replace(targetAddr, patch);

// === 绕过4: 自定义 syscall 替代 libc ===
// 直接使用 ARM svc #0 指令读取文件
// 绕过所有 libc 层 Hook
```

#### 2.2.3 Frida 自身隐藏

```bash
# 1. 重命名 frida-server
mv frida-server-16.x.x-android-arm64 frida-server
→ mv frida-server-16.x.x-android-arm64 /data/local/tmp/adbd

# 2. 修改默认端口
./frida-server -l 0.0.0.0:12345     # 不用默认 27042

# 3. 线程名伪装
# 编译时修改 Frida 源码 → 替换 "gum-js-loop" → "wifi_manager"

# 4. ZygiskFrida (高层次隐藏)
# 通过 Magisk Zygisk 注入 → Frida 代码在 Zygote 中运行
# 绕过大部分 frida-server 检测（但需要 Magisk 环境）

# 5. frida-gadget 注入 (无独立进程)
# 将 frida-gadget.so 注入 APK → 无 frida-server 进程
apktool d app.apk -o app_patched/
cp frida-gadget-arm64.so app_patched/lib/arm64-v8a/
# 修改 Smali 加载 System.loadLibrary("frida-gadget")
apktool b app_patched/ -o app_patched.apk
```

#### 2.2.4 常用反检测 Frida 脚本

```javascript
// === 通用反调试/反检测脚本模板 ===
Java.perform(function() {
    // 1. 绕过 TracerPid 检测
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getPath();
        if (path.indexOf("status") >= 0 && path.indexOf("proc") >= 0) {
            return false;  // 让检测代码读不到 /proc/self/status
        }
        return this.exists.call(this);
    };

    // 2. 绕过 isDebuggerConnected
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function() {
        return false;
    };

    // 3. 绕过 System.exit / Process.killProcess
    var System = Java.use("java.lang.System");
    System.exit.implementation = function(code) {
        console.log("[BYPASS] System.exit(" + code + ") blocked");
        // 不退出
    };

    var Process = Java.use("android.os.Process");
    Process.killProcess.implementation = function(pid) {
        console.log("[BYPASS] Process.killProcess(" + pid + ") blocked");
    };

    // 4. 绕过 Flutter 崩溃
    // 捕获 SIGABRT
    Process.setSignalHandler(6, function() {
        console.log("[BYPASS] SIGABRT caught, continuing...");
    });
});

// Native 层绕过
var exit = Module.findExportByName("libc.so", "exit");
Interceptor.replace(exit, new NativeCallback(function(code) {}, 'void', ['int']));

var abort = Module.findExportByName("libc.so", "abort");
Interceptor.replace(abort, new NativeCallback(function() {}, 'void', []));

// pthread_create 绕过（防止检测线程创建）
var pthread_create = Module.findExportByName("libc.so", "pthread_create");
Interceptor.attach(pthread_create, {
    onEnter: function(args) {
        // args[2] = 线程函数指针
        var thread_fn = args[2];
        console.log("[pthread_create] New thread at: " + thread_fn);
        // 可选: 暂停执行以分析检测逻辑
    }
});
```

---

### 2.3 加固/混淆的取证对策

```
面对加固/混淆时的取证策略:
├── 加固 ≠ 不可分析，换一个角度切入:
├── 静态无法分析 → 动态 Dump 内存
├── Java 层加固 → Native 层可能未加固
├── Flutter App → 加固不影响 libapp.so → 直接 Blutter
├── 真机检测强 → 模拟器 (unidbg) 执行
├── 加密资源 → Frida Hook 解密函数
├── VMP → 不还原，直接 Hook 输入输出
└── 核心原则: 绕过，不要硬刚
```

---

## 三、程序同一性分析

程序同一性分析是判定两个 APK 是否"相同"或"同源"的关键取证技术。

### 3.1 程序同一性比对

判断两个 APK 是否为同一程序的不同版本（同一开发者）。

#### 3.1.1 比对维度

```
同一性比对维度 (按精确度从高到低):

1. APK 哈希比对 (SHA-256)
   → 字节级完全一致 → 同一文件

2. 签名证书比对
   → 同一签名证书 → 同一开发者（高置信度）

3. 包名 + 版本号比对
   → 同一包名 → 同一应用的不同版本

4. DEX 代码结构比对
   → 类结构/方法签名相似度 → 同一应用演化版本

5. Native 库比对
   → .so 文件哈希/导出函数 → 使用的技术栈一致性

6. 资源文件比对
   → 图标/layout/string 相似度 → UI 一致性

7. 第三方 SDK 清单比对
   → SDK 集合重叠度 → 开发习惯相似性
```

#### 3.1.2 APK-Inspector 实战

```bash
# 安装
git clone https://github.com/D4T4-L34K/APK-Inspector.git
cd APK-Inspector
pip install -r requirements.txt

# 比对两个 APK
python apk_inspector.py --apk1 app_v1.apk --apk2 app_v2.apk

# 输出内容:
# ├── SHA-256 哈希预检 → 相同? 跳过后续
# ├── Identity 比对: 包名 / 版本号 / 应用名
# ├── Manifest 比对: SDK 级别 / 权限 / 四大组件
# ├── 签名证书: SHA-256 / 签名方案 (v1/v2/v3)
# ├── 结构比对: DEX 数量 / Native ABI / 库列表
# ├── GMS ↔ HMS 迁移检测 (Google Play vs 华为商店)
# └── 代码符号 Diff: 新增/删除/修改的类和方法
```

#### 3.1.3 ApkDiffer — 函数级精确 Diff

```bash
# 2025 年 ACM 发表 (DOI: 10.1145/3763141)
# 方法级对齐 + 功能单元分解

# 原理:
# 1. 将 APK 代码分解为"功能单元"(functionality units)
# 2. 在不同版本间对齐等价方法
# 3. 精确度超越传统对齐算法

# 应用场景:
# - N-day 漏洞定位（哪次修改引入了漏洞）
# - 软件抄袭检测
# - 隐私威胁追踪（100 个 Google Play App 的一年演化）
```

#### 3.1.4 手工比对流程

```bash
# === 步骤1: 哈希预检 ===
sha256sum app1.apk app2.apk

# === 步骤2: 签名证书比对 ===
keytool -printcert -jarfile app1.apk | grep SHA256
keytool -printcert -jarfile app2.apk | grep SHA256
# → 签名相同 → 同一开发者（高置信度）

# === 步骤3: Manifest 比对 ===
aapt dump badging app1.apk | grep -E "package:|versionCode|versionName"
aapt dump badging app2.apk | grep -E "package:|versionCode|versionName"

# === 步骤4: 权限变化 ===
aapt dump permissions app1.apk | sort > perms1.txt
aapt dump permissions app2.apk | sort > perms2.txt
diff perms1.txt perms2.txt
# → 新增权限 → 功能变化

# === 步骤5: DEX 结构比对 ===
dexdump -f classes.dex | grep -E "file_size|method_ids_size|class_defs_size"

# === 步骤6: 代码级 Diff (jadx + diff) ===
jadx app1.apk -d src1/ --no-res
jadx app2.apk -d src2/ --no-res
diff -rq src1/ src2/ > code_diff.txt

# === 步骤7: Native 库一致性 ===
md5sum app1_extracted/lib/arm64-v8a/*.so | sort > libs1.md5
md5sum app2_extracted/lib/arm64-v8a/*.so | sort > libs2.md5
diff libs1.md5 libs2.md5
```

---

### 3.2 程序同源性比对

判断两个 APK 是否由同一代码库/技术栈/开发者产出（可能包名不同）。

#### 3.2.1 同源性判定指标

```
同源性判定方法 (按可信度排列):

1. 签名证书相同 → 同一开发者 ★★★★★
2. 代码克隆率 >85% → 高度同源 ★★★★
3. 相同 SDK 集 + 相同包结构 → 同开发团队 ★★★★
4. 相同加密算法 + 相同密钥/IV → 同开发框架 ★★★★
5. 相同 Native 库 (md5 一致) → 同代码库 ★★★★★
6. OAT 级二进制相似度 >70% → 绕过混淆的同源判定 ★★★★
7. 资源指纹相似度 >90% → 同 UI 模板 ★★★
8. 功能-API 映射重叠 → 同功能集合 ★★★
```

#### 3.2.2 OAT 级二进制比对（TU Wien 2025 前沿方法）

> **核心思想**：传统字节码比对被 R8 混淆/裁剪破坏。将 APK 编译为 OAT (ELF 二进制)，直接用 `BinDiff` / `Diaphora` 进行二进制 Diff。

```bash
# 1. 将 APK 安装到设备并编译为 OAT
adb install app.apk
adb shell cmd package compile -m speed -f com.target.app

# 2. 提取 OAT 文件
adb pull /data/app/.../oat/arm64/base.odex ./

# 3. 反汇编 OAT (ELF → 汇编)
aarch64-linux-gnu-objdump -d base.odex > base.asm

# 4. 用 BinDiff / Diaphora 比对两个 OAT
# (IDA Pro + BinDiff 插件)
# 优势: 绕过字节码混淆 → 直接对比编译后的二进制结构
```

#### 3.2.3 Androguard 脚本化批量比对

```python
# similarity_analysis.py
# 使用 Androguard 进行同源性打分
from androguard.misc import AnalyzeAPK
from androguard.core.analysis.analysis import Analysis
import hashlib

def extract_signature(apk_path):
    """提取 APK 多维签名"""
    a, d, dx = AnalyzeAPK(apk_path)
    
    sig = {
        'package': a.get_package(),
        'version_code': a.get_androidversion_code(),
        'methods': set(),
        'classes': set(),
        'permissions': set(a.get_permissions()),
        'activities': set(),
        'services': set(),
        'receivers': set(),
        'providers': set(),
        'native_libs': set(),
    }
    
    # 提取方法名集合
    for method in dx.get_methods():
        sig['methods'].add(method.get_name())
        sig['classes'].add(method.get_class_name())
    
    # 提取组件
    for a_name in a.get_activities():
        sig['activities'].add(a_name)
    for s_name in a.get_services():
        sig['services'].add(s_name)
    
    return sig

def jaccard_similarity(set1, set2):
    """Jaccard 相似度"""
    if not set1 and not set2:
        return 1.0
    intersection = len(set1 & set2)
    union = len(set1 | set2)
    return intersection / union if union > 0 else 0

def compare_apks(apk1_path, apk2_path):
    """多维相似度评分"""
    sig1 = extract_signature(apk1_path)
    sig2 = extract_signature(apk2_path)
    
    scores = {
        'method_similarity': jaccard_similarity(sig1['methods'], sig2['methods']),
        'class_similarity': jaccard_similarity(sig1['classes'], sig2['classes']),
        'permission_similarity': jaccard_similarity(sig1['permissions'], sig2['permissions']),
        'activity_similarity': jaccard_similarity(sig1['activities'], sig2['activities']),
        'service_similarity': jaccard_similarity(sig1['services'], sig2['services']),
    }
    
    # 加权综合分
    weights = {'method_similarity': 0.35, 'class_similarity': 0.30,
               'permission_similarity': 0.15, 'activity_similarity': 0.10,
               'service_similarity': 0.10}
    
    overall = sum(scores[k] * weights[k] for k in weights)
    
    return {
        'overall_similarity': overall,
        'detail_scores': scores,
        'conclusion': 'HIGH' if overall > 0.85 else 'MEDIUM' if overall > 0.60 else 'LOW'
    }

# 使用
result = compare_apks('app1.apk', 'app2.apk')
print(f"Overall Similarity: {result['overall_similarity']:.2%}")
print(f"Conclusion: {result['conclusion']}")
for k, v in result['detail_scores'].items():
    print(f"  {k}: {v:.2%}")
```

#### 3.2.4 重打包检测 (Repackaging Detection)

```
重打包检测 — 区分正版 App vs 被恶意修改的 App:

检测指标:
├── 签名证书不一致（与原版对比）
├── classes.dex 中新增类（注入代码）
├── AndroidManifest.xml 新增权限/组件/广播接收器
├── 新增 Native .so（恶意载荷）
├── assets/ 中新增文件
├── META-INF/ 签名文件不一致
└── resources.arsc 被修改（注入钓鱼页面）

2025年《Android app repackaging detection: A comprehensive survey》总结:
├── 语义指纹方法 > 二进制指纹方法（对抗混淆后效果更好）
├── 功能-API 映射 (MDADroid) → 不依赖字节码结构
└── 多模态检测（代码+UI+资源）→ 抗单维度伪造
```

#### 3.2.5 第三方 SDK 同源检测

```bash
# 两个 APK 使用了相同的第三方 SDK → 同开发模板/团队
# 检测方法:
# 1. 识别 SDK 包名
jadx app.apk -d src/
grep -r "^package " src/sources/ | grep -v "com.target.app" | sort | uniq > sdk_packages.txt

# 2. 用 LibScout / LibPecker 自动识别 TPL (Third-Party Library)
# 3. 对比两个 APK 的 SDK 集合 → SDK 重叠度

# 注意事项 (ICSE 2026):
# 包层次混淆会破坏 TPL 检测工具
# → 需要语义级方法（功能-API映射）作为补充
```

#### 3.2.6 资源指纹比对

```bash
# 提取图标指纹
unzip -p app.apk res/mipmap-*/ic_launcher.webp > icon.webp
identify -verbose icon.webp | grep -E "Signature"

# 提取所有资源 ID + 名称
aapt dump resources app.apk > resources.txt

# 对比字符串资源
aapt dump resources app1.apk | grep "config=" > res1.txt
aapt dump resources app2.apk | grep "config=" > res2.txt
diff res1.txt res2.txt
```

---

## 四、取证分析综合工作流

```
                    获得 APK
                        │
           ┌────────────┼────────────┐
           ▼            ▼            ▼
      基本信息      框架识别      加壳检测
      (aapt)     (lib/assets)   (APKiD)
           │            │            │
           └────────────┼────────────┘
                        ▼
              逆向策略选择（按框架类型）
           ┌───────┬───────┬───────┬───────┐
           ▼       ▼       ▼       ▼       ▼
        Native  Flutter   RN   Xamarin  WebView
        jadx    Blutter hermes- ILSpy   直接读
                        │
           ┌────────────┼────────────┐
           ▼            ▼            ▼
      静态分析      动态分析       同一性
      (代码逻辑)    (Frida/Hook)   (比对)
           │            │            │
           └────────────┼────────────┘
                        ▼
                  取证报告
              (功能/密钥/数据流/同源判定)
```

---

## 相关页面

### 程序分析模块
- [[03-技术体系/03.5-移动取证/安卓APK程序分析|APK 程序分析 (MOC)]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/基础环境搭建|基础环境搭建]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/APK文件结构深度解析|APK 文件结构深度解析]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/APK应用类型与逆向策略|APK 应用类型与逆向策略]]

### 二进制逆向
- [[03-技术体系/03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|IDA/Ghidra]]
- [[03-技术体系/03.11-二进制逆向分析/动态调试-x64dbg-lldb|x64dbg/lldb]]
- [[03-技术体系/03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]
- [[03-技术体系/03.11-二进制逆向分析/加壳与脱壳|加壳与脱壳]]
- [[03-技术体系/03.11-二进制逆向分析/反逆向与混淆对抗|反逆向与混淆对抗]]

### 工具平台
- [[05-工具平台/05.3-逆向分析工具/jadx-APK反编译|jadx]]
- [[05-工具平台/05.3-逆向分析工具/apktool|apktool]]
- [[05-工具平台/05.3-逆向分析工具/IDA-Pro|IDA Pro]]
- [[05-工具平台/05.3-逆向分析工具/Ghidra|Ghidra]]
- [[05-工具平台/05.3-逆向分析工具/Hopper-Disassembler|Hopper]]

### 移动取证关联
- [[03-技术体系/03.5-移动取证/Android/安卓取证基础|安卓取证基础]]
- [[03-技术体系/03.5-移动取证/手机取证基础/屏幕锁与生物识别取证|屏幕锁与生物识别取证]]
- [[03-技术体系/03.6-数据库取证/SQLite加密解密|SQLite 加密解密]]
