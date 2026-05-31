---
tags: [技术体系, 移动取证, Android, Hook, Frida, Xposed, Substrate, 动态插桩]
category: 移动取证
aliases: [Android Hook Framework, 动态插桩技术, Frida Hook, Xposed Hook, Cydia Substrate]
related: [安卓APK程序分析, Android逆向分析深度指南, 基础环境搭建, APP云数据分析]
---

# Android Hook 技术深度指南

Hook 是 Android 动态分析的核心技术。通过拦截函数调用，获取参数、返回值、修改行为、绕过检测。

---

## 一、Hook 技术基础

### 1.1 什么是 Hook

```
Hook（钩子） = 在函数执行路径上插入自定义代码

原理:
  正常调用: Caller → Callee → Return
  加入Hook: Caller → Proxy (你的代码) → Callee → Proxy → Return

核心价值:
├── 获取函数参数（密钥/数据/URL）
├── 获取返回值（解密结果/签名）
├── 修改参数（绕过限制）
├── 修改返回值（绕过检测）
├── 阻止原函数执行（禁用危险操作）
└── 记录调用栈（定位调用来源）
```

### 1.2 分层架构

```
Hook 层次全景:
┌────────────────────────────────────┐
│  Java 层                            │
│  ├── ART Method Entrypoint 替换     │ ← Xposed / LSPosed / SandHook
│  ├── Java.use() 包装               │ ← Frida Java Bridge
│  └── JNI 表篡改                    │ ← Frida / 自研框架
├────────────────────────────────────┤
│  JNI 桥接层                         │
│  └── RegisterNatives Hook          │ ← Frida Native
├────────────────────────────────────┤
│  Native 层 (C/C++)                  │
│  ├── Inline Hook (修改入口指令)      │ ← Frida Gum / Dobby / HookZz
│  ├── PLT/GOT Hook (重定向导入表)     │ ← ByteHook / Dobby
│  └── Symbol Hook (替换导出符号)      │ ← Frida / Substrate
├────────────────────────────────────┤
│  Linux 内核层                        │
│  ├── Syscall Hook (系统调用拦截)     │ ← eBPF / Kprobe / LKM
│  └── uprobe (内核态函数探针)         │ ← eCapture
└────────────────────────────────────┘
```

### 1.3 底层 Hook 技术汇总

| 技术 | 层级 | 原理 | 代表实现 |
|---|---|---|---|
| **ArtMethod Entrypoint 替换** | ART/Java | 修改 `entry_point_from_quick_compiled_code` | Xposed, LSPosed, SandHook, YAHFA, Epic, Pine |
| **Inline Hook** | Native | 修改函数入口指令跳转到 Trampoline | Frida-Gum, Dobby, HookZz, BHook, ShadowHook |
| **PLT/GOT Hook** | Native | 修改 ELF 导入表的函数地址 | ByteHook (字节跳动), GotHook, Dobby |
| **JNI 表篡改** | JNI | 替换 `JNINativeInterface` 中的函数指针 | Frida, 自研框架 |
| **Syscall Hook** | Kernel | 替换 `sys_call_table` 或用 eBPF | LKM, Kprobe, eBPF |
| **Method Swizzling** | iOS/ObjC | 交换 IMP 指针 | Substrate, libhooker |

---

## 二、Frida Hook

### 2.1 架构

```
┌──────────────────┐                    ┌─────────────────────┐
│   PC 控制端       │    USB/WiFi        │   Android 设备       │
│                   │ ◄══════════════►  │                     │
│  Python 脚本      │  frida-core       │   frida-server      │
│  或 JS 脚本       │  通信协议           │        │ ptrace     │
│  或 frida-tools   │                    │   ┌────▼─────────┐  │
│                   │                    │   │ 目标 App 进程  │  │
│                   │                    │   │              │  │
│                   │                    │   │ Gum 引擎       │  │
│                   │                    │   │ ├─ Inline Hook │  │
│                   │                    │   │ ├─ JNI Bridge  │  │
│                   │                    │   │ └─ JS 解释器   │  │
│                   │                    │   └──────────────┘  │
└──────────────────┘                    └─────────────────────┘
```

**核心原理**：
- 通过 `ptrace` 将 frida-agent (Gum 引擎) 注入目标进程
- Gum 引擎使用 **Inline Hook** + **JNI 表篡改** 劫持函数调用
- **不修改系统**，仅操作目标进程内存
- **无需重启**，脚本修改即时生效

### 2.2 安装与配置

```bash
# PC 端
pip install frida-tools
frida --version

# 设备端 (需要 root)
# 1. 下载 frida-server
# https://github.com/frida/frida/releases
# frida-server-16.x.x-android-arm64.xz

# 2. 推送并启动
adb push frida-server-16.x.x-android-arm64 /data/local/tmp/fs
adb shell chmod 755 /data/local/tmp/fs
adb shell su -c "/data/local/tmp/fs &"

# 3. 验证
frida-ps -U  # 列出 USB 设备进程

# 免 Root 方案 (frida-gadget)
# 将 frida-gadget.so 嵌入 APK
# apktool d app.apk → 放入 lib/ 目录 → apktool b
```

### 2.3 Java 层 Hook — 四种模式

```javascript
// === 模式1: 方法覆写 (常用) ===
Java.perform(function() {
    var Activity = Java.use("android.app.Activity");
    Activity.onCreate.overload('android.os.Bundle').implementation = function(savedInstanceState) {
        console.log("[+] " + this.getClass().getName() + ".onCreate()");
        // 调用原方法
        this.onCreate(savedInstanceState);
    };
});

// === 模式2: 重载定位 ===
Java.perform(function() {
    var Cipher = Java.use("javax.crypto.Cipher");
    // 必须匹配参数签名
    Cipher.doFinal.overload('[B').implementation = function(input) {
        console.log("[Cipher.doFinal] input length: " + input.length);
        return this.doFinal(input);
    };
    // 多个重载分别 Hook
    Cipher.doFinal.overload().implementation = function() {
        console.log("[Cipher.doFinal] no-arg");
        return this.doFinal();
    };
});

// === 模式3: 构造函数 Hook ===
Java.perform(function() {
    var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
    SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(key, algorithm) {
        console.log("[SecretKeySpec] key: " + bytesToHex(key));
        console.log("[SecretKeySpec] algorithm: " + algorithm);
        console.log("[SecretKeySpec] stack:\n" + Java.use("android.util.Log").getStackTraceString(
            Java.use("java.lang.Exception").$new()));
        return this.$init(key, algorithm);
    };
});

// === 模式4: 反射式调用 (避免被检测) ===
Java.perform(function() {
    // 不使用 Java.use() 而是通过反射间接获取
    var cls = Java.use("java.lang.Class").forName("com.target.SecretClass");
    var method = cls.getDeclaredMethod("secretMethod", 
        Java.array('Ljava.lang.Class;', [Java.use("java.lang.String").class]));
    method.setAccessible(true);
    // ...
});
```

### 2.4 Frida Hook 取证常用脚本集

```javascript
// === 1. 信用卡/敏感信息捕获 ===
Java.perform(function() {
    var EditText = Java.use("android.widget.EditText");
    EditText.getText.implementation = function() {
        var result = this.getText();
        if (result && result.toString().length > 4) {
            console.log("[EditText.getText]: " + result.toString());
        }
        return result;
    };
});

// === 2. SQL 查询捕获 ===
Java.perform(function() {
    var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");
    SQLiteDatabase.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').implementation = function(sql, args) {
        console.log("[SQL] " + sql);
        if (args) {
            for (var i = 0; i < args.length; i++) {
                console.log("[SQL arg" + i + "] " + args[i]);
            }
        }
        return this.rawQuery(sql, args);
    };
});

// === 3. SharedPreferences 读写捕获 ===
Java.perform(function() {
    var SharedPreferences = Java.use("android.app.SharedPreferencesImpl");
    SharedPreferences.getString.overload('java.lang.String', 'java.lang.String').implementation = function(key, def) {
        var value = this.getString(key, def);
        if (key && (key.toLowerCase().indexOf("token") >= 0 || 
                    key.toLowerCase().indexOf("key") >= 0 ||
                    key.toLowerCase().indexOf("password") >= 0)) {
            console.log("[Pref GET] " + key + " = " + value);
        }
        return value;
    };
});

// === 4. WebView JS Bridge 捕获 ===
Java.perform(function() {
    var WebView = Java.use("android.webkit.WebView");
    WebView.addJavascriptInterface.overload('java.lang.Object', 'java.lang.String').implementation = function(obj, name) {
        console.log("[WebView JS Bridge] name: " + name + ", obj: " + obj.getClass().getName());
        return this.addJavascriptInterface(obj, name);
    };
    WebView.loadUrl.overload('java.lang.String').implementation = function(url) {
        console.log("[WebView loadUrl] " + url);
        return this.loadUrl(url);
    };
});

// === 5. 动态 DEX 加载捕获 ===
Java.perform(function() {
    var DexClassLoader = Java.use("dalvik.system.DexClassLoader");
    DexClassLoader.$init.overload('java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.ClassLoader').implementation = function(dexPath, optDir, libPath, parent) {
        console.log("[DEX Load] " + dexPath);
        return this.$init(dexPath, optDir, libPath, parent);
    };
});
```

### 2.5 Native 层 Hook

```javascript
// === 模式1: 拦截函数参数与返回值 ===
var target = Module.findExportByName("libnative.so", "encryptData");
Interceptor.attach(target, {
    onEnter: function(args) {
        console.log("[encryptData] input ptr: " + args[0]);
        console.log("[encryptData] input len: " + args[1].toInt32());
        console.log("[encryptData] input hex: " + hexdump(args[0], {length: 64}));
        // 保存 LR 寄存器 → 定位调用来源
        this.lr = this.context.lr;
    },
    onLeave: function(retval) {
        console.log("[encryptData] output hex: " + hexdump(retval, {length: 128}));
        console.log("[encryptData] called from: " + this.lr.sub(libbase));
    }
});

// === 模式2: 替换整个函数 ===
var originalFunc = new NativeFunction(addr, 'int', ['int', 'pointer']);
Interceptor.replace(addr, new NativeCallback(function(arg0, arg1) {
    console.log("[Replaced] arg0=" + arg0);
    return 0; // 强制返回 0
}, 'int', ['int', 'pointer']));

// === 模式3: PLT/GOT Hook ===
// Hook libc 中的 open() → 拦截文件访问检测
var open = Module.findExportByName("libc.so", "open");
Interceptor.attach(open, {
    onEnter: function(args) {
        var path = Memory.readUtf8String(args[0]);
        if (path && path.indexOf("frida") >= 0) {
            args[0] = Memory.allocUtf8String("/dev/null"); // 替换路径
        }
    }
});

// === 模式4: LR 寄存器定位调用来源 ===
var lib = Process.findModuleByName("libtarget.so");
var memcpy = Module.findExportByName(null, "memcpy");
Interceptor.attach(memcpy, {
    onEnter: function(args) {
        var lr = ptr(this.context.lr);
        if (lr.compare(lib.base) > 0 && lr.compare(lib.base.add(lib.size)) < 0) {
            var offset = lr.sub(lib.base);
            console.log("[Caller] libtarget.so + 0x" + offset.toString(16));
            console.log("[memcpy] dst=" + args[0] + " src=" + args[1] + " len=" + args[2]);
        }
    }
});
```

### 2.6 Frida 去检测 / 对抗

```javascript
// === 综合反检测模板 ===
function bypassDetection() {
    // 1. 绕过端口检测
    var connect = Module.findExportByName("libc.so", "connect");
    Interceptor.attach(connect, {
        onEnter: function(args) {
            var sockfd = args[0].toInt32();
            var port = args[1].add(2).readU16();
            if (port === 27042) {
                args[1].add(2).writeU16(0); // 修改端口
            }
        }
    });

    // 2. 绕过 /proc/self/maps 检测
    var fopen = Module.findExportByName("libc.so", "fopen");
    Interceptor.attach(fopen, {
        onEnter: function(args) {
            var path = Memory.readUtf8String(args[0]);
            if (path && (path.indexOf("maps") >= 0 || path.indexOf("status") >= 0)) {
                this.block = true;
            }
        },
        onLeave: function(retval) {
            if (this.block) retval.replace(ptr(0));
        }
    });

    // 3. 隐藏 frida 线程名
    var prctl = Module.findExportByName("libc.so", "prctl");
    Interceptor.attach(prctl, {
        onEnter: function(args) {
            if (args[0].toInt32() === 15) { // PR_SET_NAME
                var name = Memory.readUtf8String(args[1]);
                if (name && name.indexOf("gum") >= 0) {
                    args[1].writeUtf8String("worker"); // 伪装
                }
            }
        }
    });
}

// Java 层绕过
Java.perform(function() {
    // 4. 绕过文件存在检测
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getPath();
        var kw = ["frida", "magisk", "su", "xposed", "substrate"];
        if (kw.some(function(k) { return path.toLowerCase().indexOf(k) >= 0; })) {
            return false;
        }
        return this.exists.call(this);
    };

    // 5. 绕过调试检测
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function() {
        return false;
    };

    // 6. 阻止进程自杀
    var Process = Java.use("android.os.Process");
    Process.killProcess.implementation = function(pid) {
        console.log("[BLOCKED] Process.killProcess(" + pid + ")");
    };
    var System = Java.use("java.lang.System");
    System.exit.implementation = function(code) {
        console.log("[BLOCKED] System.exit(" + code + ")");
    };
});

function bytesToHex(bytes) {
    return Array.from(bytes).map(function(b) {
        return ('0' + (b & 0xFF).toString(16)).slice(-2);
    }).join(' ');
}
```

### 2.7 Frida 部署模式对比

| 模式 | 原理 | 需要 Root | 检测难度 | 适用场景 |
|---|---|---|---|---|
| **frida-server** | 独立守护进程，ptrace 注入 | ✅ 需要 | 易被检测 | 真机临时分析 |
| **frida-gadget** | 嵌入 APK 内，进程启动时自加载 | ❌ 不需要 | 中等 | 加固 App / 无 Root 设备 |
| **ZygiskFrida** | 通过 Magisk Zygisk 模块加载 | ✅ Magisk | 低 | 长期部署 |
| **Frida Node Compile** | 编译 Frida 到自定义二进制 | ⚠️ | 极低 | 高级对抗 |

```bash
# frida-gadget 免 Root 注入
# 1. 下载 frida-gadget-arm64.so
# 2. 注入到 APK
apktool d app.apk -o app_patched/
cp frida-gadget-arm64.so app_patched/lib/arm64-v8a/libfrida-gadget.so
# 3. 修改 Smali 入口加载 gadget
# 在 Application/主 Activity 的 static 块插入:
# System.loadLibrary("frida-gadget");
# 4. 配置 JSON (libfrida-gadget.config.so 同目录)
# {"interaction":{"type":"listen","address":"127.0.0.1:27042"}}
apktool b app_patched/ -o app_patched.apk
jarsigner -keystore debug.keystore app_patched.apk androiddebugkey
```

### 2.8 Frida Stalker — 指令级追踪

```javascript
// Frida Stalker 用于指令级追踪（最后手段）
Stalker.follow(threadId, {
    transform: function(iterator) {
        var instruction;
        while ((instruction = iterator.next()) !== null) {
            // 在每条指令前插入回调
            iterator.putCallout(function(context) {
                console.log(Instruction.parse(context.pc).toString());
            });
            iterator.keep();
        }
    },
    events: {
        call: true, // 只追踪调用事件 (性能)
        // compile: true 可追踪所有基本块
    }
});
// Stalker 性能开销较大,仅在需要精确定位时使用
```

---

## 三、Xposed / LSPosed Hook

### 3.1 架构原理

```
┌──────────────────────────────────────────┐
│              Zygote 进程                  │
│  (所有 Android App 的父进程)              │
│                                          │
│  app_process 被替换为:                    │
│  ┌─────────────────────────────────┐     │
│  │ XposedBridge.jar 早期加载        │     │
│  │   → 劫持 ClassLoader             │     │
│  │   → 劫持 ArtMethod Entrypoint    │     │
│  │   → 每个新 fork 的 App 自动 Hook  │     │
│  └─────────────────────────────────┘     │
│                    ↓                     │
│          App 1  App 2  App 3  ...        │
│        (全部自动继承 Hook 环境)            │
└──────────────────────────────────────────┘

核心优势:
├── 全局生效: 一次安装, 所有 App 自动 Hook
├── 持久稳定: 无需保持 USB 连接
└── 模块生态: 成熟的模块分发体系

核心限制:
├── 需要 Root + 修改系统分区
├── 需要重启设备 (每次安装/更新模块)
├── 仅 Hook Java 层 (原生 Xposed)
└── 容易被检测 (文件/进程/类特征)
```

### 3.2 Xposed 生态演变

| 框架 | 活跃期 | 最高 Android | 当前状态 |
|---|---|---|---|
| **Xposed Framework (rovo89)** | 2012-2017 | Android 8.x | ❌ 停更 |
| **EdXposed** | 2019-2022 | Android 11 | ❌ 停更 (依赖 Riru) |
| **LSPosed** | 2021-至今 | **Android 17** ✅ | ✅ **主流** |
| **LSPatch** | 2022-至今 | Android 15+ | ✅ 免 Root 方案 |
| **VirtualXposed** | 2017-至今 | Android 12+ | ✅ 免 Root 沙盒 |
| **Vector** | 2024-至今 | Android 17 | ✅ LSPosed 的 Kotlin 分叉 |
| **TaiChi (太极)** | 2018-2022 | Android 10 | ❌ 停更 |
| **Dreamland** | 2022-至今 | Android 15+ | ✅ Zygisk 实现 |

### 3.3 LSPosed v2.0 重大变化 (2025)

```
LSPosed v2.0.1-7639 更新要点:
├── 时隔两年回归, 原班团队维护
├── 支持 Android 8.1 ~ 17 Beta 3
├── 新增 16K page size 支持 (Android 15+ 新设备)
├── 完整支持 libxposed API 101
├── 移除 Riru 支持 (仅 Zygisk)
├── 移除 libxposed API 100 支持 (破坏性变更!)
├── 大幅增强被注入应用的隐藏能力
└── 新增安全模式 (用于框架异常应急)
```

**API 101 核心变化**：

| 变化 | 影响 |
|---|---|
| `xposedminversion` 升级 | 基于 API 100 的模块需重新编译 |
| 调用栈深度增加 | 可能破坏硬编码调用栈深度的模块 |
| 新增注解驱动 API | 替代传统的 `IXposedHookLoadPackage` |
| 新增 `XposedModule` 基类 | 简化模块入口 |

```java
// 传统 Xposed 模块入口
public class MyModule implements IXposedHookLoadPackage {
    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!lpparam.packageName.equals("com.target.app")) return;
        XposedHelpers.findAndHookMethod("com.target.MainActivity", 
            lpparam.classLoader, "onCreate", Bundle.class,
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    XposedBridge.log("onCreate called");
                }
            });
    }
}

// API 101 新式模块入口
public class MyModule extends XposedModule {
    public MyModule(XposedInterface xposedInterface, ModuleLoadedParam param) {
        super(xposedInterface, param);
    }
    @Override
    public void onPackageLoaded(PackageLoadedParam param) {
        // Hook 逻辑
    }
}
```

### 3.4 Xposed 取证常用 Hook 示例

```java
// === 1. 捕获所有 Activity 创建 ===
XposedHelpers.findAndHookMethod(Activity.class, "onCreate", Bundle.class,
    new XC_MethodHook() {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            Activity activity = (Activity) param.thisObject;
            XposedBridge.log("[Activity] " + activity.getClass().getName());
        }
    });

// === 2. 捕获网络请求 (OkHttp3) ===
XposedHelpers.findAndHookMethod("okhttp3.Request$Builder", lpparam.classLoader,
    "build", new XC_MethodHook() {
        @Override
        protected void afterHookedMethod(MethodHookParam param) {
            Request request = (Request) param.getResult();
            XposedBridge.log("[OkHttp] " + request.method() + " " + request.url());
            // 读取 body
            RequestBody body = request.body();
            if (body != null) {
                Buffer buffer = new Buffer();
                body.writeTo(buffer);
                XposedBridge.log("[OkHttp Body] " + buffer.readUtf8());
            }
        }
    });

// === 3. 捕获加密参数 ===
XposedHelpers.findAndHookMethod("javax.crypto.Cipher", lpparam.classLoader,
    "doFinal", byte[].class, new XC_MethodHook() {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            byte[] input = (byte[]) param.args[0];
            XposedBridge.log("[Cipher.doFinal] input: " + bytesToHex(input));
        }
        @Override
        protected void afterHookedMethod(MethodHookParam param) {
            byte[] output = (byte[]) param.getResult();
            XposedBridge.log("[Cipher.doFinal] output: " + bytesToHex(output));
        }
    });
```

### 3.5 Xposed 模块开发完整配置

```bash
# build.gradle 关键配置
android {
    compileSdk 34
}
dependencies {
    // LSPosed API 101
    compileOnly 'org.lsposed:lsplant:2.0.0'
}
```

```xml
<!-- AndroidManifest.xml 元数据 -->
<meta-data
    android:name="xposedmodule"
    android:value="true" />
<meta-data
    android:name="xposeddescription"
    android:value="取证分析模块" />
<meta-data
    android:name="xposedminversion"
    android:value="101" />  <!-- 注意: API 101 -->
<meta-data
    android:name="xposedscope"
    android:resource="@array/scope" />
```

```xml
<!-- res/values/arrays.xml — Hook 作用域 -->
<resources>
    <string-array name="scope">
        <item>com.tencent.mm</item>
        <item>com.tencent.mobileqq</item>
        <item>com.target.app</item>
    </string-array>
</resources>
```

### 3.6 LSPatch — 免 Root 部署

```bash
# LSPatch 允许在非 Root 设备上使用 Xposed 模块
# 原理: 将 Xposed 模块注入到目标 APK 中

# 1. 安装 LSPatch Manager
# 2. 在 Manager 中选择目标 APK → 修补模式
#    - 本地模式: 直接修补已安装 App
#    - 便携模式: 生成新 APK
# 3. 激活需要的 Xposed 模块
# 4. 安装修补后的 APK

# 限制:
# - 模块代码运行在 App 进程内 (非系统级)
# - 部分系统级 Hook 可能不可用
# - Android 14+ 签名限制
```

---

## 四、Cydia Substrate Hook

### 4.1 架构与定位

```
Cydia Substrate:
├── iOS: MobileSubstrate (越狱生态核心, Method Swizzling)
├── Android: libsubstrate.so (主要通过 LD_PRELOAD / dlopen 注入)
└── 原理:
    ├── Native: MSHookFunction() — Inline Hook
    ├── ObjC: MSHookMessageEx() — Method Swizzling
    └── Java: 修改 DEX ClassDefItem → 已过时

Android 现状:
├── ❌ 官方 Android 支持基本停滞
├── ❌ 不如 Frida/Xposed 适合 Android
├── ⚠️ 部分旧工具/项目仍引用
└── ✅ iOS 越狱社区仍在使用 (但 libhooker 兴起)
```

### 4.2 Substrate vs 现代框架

| 维度 | Substrate (Android) | Frida | LSPosed |
|---|---|---|---|
| **活跃度** | ❌ 停更 | ✅ 极活跃 | ✅ 活跃 |
| **Android 版本** | 最高约 Android 8 | Android 7-16 | Android 8-17 |
| **Java Hook** | ⚠️ 有限/过时 | ✅ 完善 | ✅ **最完善** |
| **Native Hook** | ✅ 核心能力 | ✅ **最强** | ❌ 不直接支持 |
| **无需 Root** | ❌ | ✅ (gadget) | ✅ (LSPatch) |
| **跨平台** | ✅ Android+iOS | ✅ 全平台 | ❌ Android only |
| **注入方式** | LD_PRELOAD/ptrace | ptrace/gadget | Zygote |
| **检测难度** | 中等 (已知特征) | 中高 (需定制) | 高 (特征明显) |

### 4.3 MSHookFunction 示例 (仅作参考)

```c
// Substrate Native Hook — Android C 代码
// 编译: ndk-build (产生 libsubstrate_hook.so)
#include <substrate.h>
#include <android/log.h>

// 原函数类型
typedef int (*original_func_t)(int, const char*);
original_func_t original_func = NULL;

// 替换函数
int replaced_func(int arg1, const char* arg2) {
    __android_log_print(ANDROID_LOG_INFO, "Hook", 
                        "replaced_func: arg1=%d, arg2=%s", arg1, arg2);
    return original_func(arg1, arg2); // 调用原函数
}

// 初始化时注册 Hook
MSInitialize {
    void* addr = MSFindSymbol(NULL, "target_func_name");
    if (addr) {
        MSHookFunction(addr, (void*)&replaced_func, (void**)&original_func);
    }
}
```

### 4.4 Substrate 的替代品

```
现代 Android Native Hook 替代 Substrate 的方案:

├── Dobby (推荐) — 跨平台 Inline Hook
│   └── https://github.com/jmpews/Dobby
├── HookZz — ARM/ARM64 Hook
│   └── https://github.com/jmpews/HookZz
├── ShadowHook — 字节跳动开源
│   └── https://github.com/bytedance/android-inline-hook
├── ByteHook — 字节跳动 PLT Hook
│   └── https://github.com/bytedance/bhook
├── BHook — 百度开源
│   └── https://github.com/bytedance/bhook
└── xDL — 增强版 dlopen
    └── https://github.com/jmpews/xDL
```

---

## 五、三框架全景对比

### 5.1 决策矩阵

| 决策因素 | Frida | LSPosed | Substrate |
|---|---|---|---|
| **快速探索/调试** | ⭐⭐⭐⭐⭐ | ⭐ (需重启) | ⭐ (需编译) |
| **持久化 Hook** | ⭐⭐ (需保持连接) | ⭐⭐⭐⭐⭐ | ⭐⭐⭐ |
| **Java 层 Hook** | ⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ | ⭐⭐ |
| **Native 层 Hook** | ⭐⭐⭐⭐⭐ | ⭐ (不直接支持) | ⭐⭐⭐⭐ |
| **免 Root 使用** | ✅ (gadget) | ✅ (LSPatch) | ❌ |
| **绕过检测能力** | ⭐⭐⭐⭐ (定制后) | ⭐⭐ (特征明显) | ⭐⭐⭐ |
| **Android 15+ 支持** | ✅ | ✅ (v2.0) | ❌ |
| **跨平台 (iOS 等)** | ✅ 全平台 | ❌ Android only | ✅ Android+iOS |
| **学习曲线** | 中等 (JS 即可) | 较高 (APK 开发) | 较高 (C/C++) |
| **取证场景** | 一次性深入分析 | 长期监控/监控 | 几乎不用 |

### 5.2 推荐组合策略

```
取证场景选型:

临时分析 (单次,某 App)
    → Frida (秒级迭代, 无需重启)

长期监控 (持续收集某 App 数据)
    → LSPosed 模块 (持久化, 自动 Hook)

Native .so 深度分析
    → Frida (Inline Hook + Stalker + Dobby 辅助)

加固/反检测 App
    → Frida-Gadget 免 Root + 脚本定制

批量设备部署
    → LSPosed 模块 APK (分发安装即可)

iOS App 分析
    → Frida iOS + libhooker (Substrate 替代品)

最佳组合: Frida 探索 → → LSPosed 固化
    先用 Frida 快速定位 Hook 点和验证逻辑
    再写成 LSPosed 模块发布安装

不要用 Substrate 做 Android 开发 → 用 Dobby/ShadowHook 替代
```

### 5.3 框架检测与被检测

| 框架 | 典型检测特征 | 绕过难度 |
|---|---|---|
| **Frida** | 端口 27042, /proc/maps 中的 frida-agent, D-Bus, 线程名 gum-js-loop | 中等 (需定制) |
| **Xposed/LSPosed** | app_process 被修改, /proc/maps 中的 XposedBridge, 类加载器异常 | 较高 (特征多且深) |
| **Substrate** | /proc/maps 中的 libsubstrate.so, MSHookFunction 导出, LD_PRELOAD | 较低 (可用替代框架) |

---

## 相关页面

### 程序分析模块
- [[03-技术体系/03.5-移动取证/安卓APK程序分析|APK 程序分析 (MOC)]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/基础环境搭建|基础环境搭建]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/Android逆向分析深度指南|Android 逆向分析深度指南]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/APP云数据分析|APP 云数据分析]]

### 相关技术
- [[03-技术体系/03.11-二进制逆向分析/动态调试-x64dbg-lldb|动态调试 x64dbg/lldb]]
- [[03-技术体系/03.11-二进制逆向分析/反逆向与混淆对抗|反逆向与混淆对抗]]
- [[03-技术体系/03.11-二进制逆向分析/加壳与脱壳|加壳与脱壳]]
- [[03-技术体系/03.10-反取证技术/反取证技术综述|反取证技术]]

### 工具平台
- [[05-工具平台/05.3-逆向分析工具/jadx-APK反编译|jadx]]
- [[05-工具平台/05.3-逆向分析工具/apktool|apktool]]
