---
tags: [技术体系, 移动取证, Android, 逆向, APK, Flutter, ReactNative, Xamarin]
category: 移动取证
aliases: [APK App Types, 应用类型识别, 框架逆向策略]
related: [安卓APK程序分析, APK文件结构深度解析, 基础环境搭建, 安卓取证基础]
---

# APK 应用类型与逆向策略

不同类型的 APK 代码存放位置完全不同，逆向策略也随之不同。识别错误会浪费大量时间。

## 一、快速识别框架类型

### 1.1 解压后目录特征

```bash
# 解压 APK
7z x app.apk -oextracted/ -y

# 一瞥即知
ls extracted/lib/arm64-v8a/     # .so 文件判断
ls extracted/assets/             # 资源文件判断
ls extracted/classes.dex         # DEX 是否存在
```

### 1.2 框架识别决策表

| 特征文件/目录 | 框架类型 | 核心代码位置 | 首选工具 |
|---|---|---|---|
| `classes.dex` 存在，`lib/` 无特殊 `.so` | **Native (Java/Kotlin)** | `classes*.dex` | jadx / apktool |
| `lib/arm64-v8a/libflutter.so` | **Flutter** | `lib/arm64-v8a/libapp.so` | Blutter / reFlutter |
| `lib/arm64-v8a/libhermes.so` 或 `libjsc.so` | **React Native** | `assets/index.android.bundle` | hermes-dec / hbctool |
| `assemblies/` 目录含 `.dll`，`libmonodroid.so` | **Xamarin** | `assemblies/*.dll` | XamarinExtractor / dnSpy |
| `assemblies/` 含 `Microsoft.Maui.dll` | **.NET MAUI** | `assemblies/*.dll` | XamarinExtractor / ILSpy |
| `assets/www/` 含 `index.html` | **Cordova / Ionic** | `assets/www/` | 浏览器直接查看 |
| `assets/flutter_assets/` | **Flutter** (验证) | 同上 Flutter | 同上 |
| `lib/` 含 `libreactnativejni.so` | **React Native** (验证) | 同上 RN | 同上 |
| `kotlin/` 目录存在 | **Kotlin** (语言标记) | `classes*.dex` | jadx |
| 仅有 `classes.dex` + `lib/` 大量 `.so` | **Native + NDK** 混合 | DEX + .so | jadx + IDA/Ghidra |

### 1.3 自动化识别脚本

```bash
#!/bin/bash
# detect_framework.sh — 自动识别 APK 框架类型

APK_DIR="$1"

# 1. Flutter
if [ -f "$APK_DIR/lib/arm64-v8a/libflutter.so" ] || [ -d "$APK_DIR/assets/flutter_assets" ]; then
    echo "[+] 框架: Flutter"
    echo "[+] 核心文件: lib/arm64-v8a/libapp.so"
    echo "[+] 建议工具: Blutter + reFlutter"
fi

# 2. React Native
if [ -f "$APK_DIR/lib/arm64-v8a/libhermes.so" ] || [ -f "$APK_DIR/lib/arm64-v8a/libreactnativejni.so" ]; then
    echo "[+] 框架: React Native (Hermes引擎)"
    echo "[+] 核心文件: assets/index.android.bundle"
    echo "[+] 建议工具: hermes-dec / hbctool"
fi

# 3. Xamarin / MAUI
if [ -d "$APK_DIR/assemblies" ]; then
    if grep -q "Microsoft.Maui" "$APK_DIR/assemblies/"*.dll 2>/dev/null; then
        echo "[+] 框架: .NET MAUI"
    else
        echo "[+] 框架: Xamarin"
    fi
    echo "[+] 核心文件: assemblies/*.dll"
    echo "[+] 建议工具: XamarinExtractor + ILSpy/dnSpy"
fi

# 4. Cordova / Ionic
if [ -f "$APK_DIR/assets/www/index.html" ]; then
    echo "[+] 框架: Cordova / Ionic (WebView Hybrid)"
    echo "[+] 核心文件: assets/www/"
    echo "[+] 建议工具: 直接阅读 HTML/JS"
fi

# 5. Native
if [ -f "$APK_DIR/classes.dex" ] && [ ! -f "$APK_DIR/lib/arm64-v8a/libflutter.so" ] && [ ! -f "$APK_DIR/lib/arm64-v8a/libhermes.so" ] && [ ! -d "$APK_DIR/assemblies" ] && [ ! -f "$APK_DIR/assets/www/index.html" ]; then
    echo "[+] 框架: Native Java/Kotlin"
    echo "[+] 核心文件: classes*.dex"
    echo "[+] 建议工具: jadx + apktool"
fi
```

---

## 二、Native (Java/Kotlin)

### 2.1 特征

```
APK 结构:
├── classes.dex / classes2.dex ...   ← 核心逻辑
├── lib/arm64-v8a/*.so              ← 可选 NDK 库
├── res/                             ← 资源
├── resources.arsc                   ← 资源索引
└── META-INF/                        ← 签名
```

### 2.2 逆向工具链

```bash
# 步骤1: apktool → Smali 级（可修改/重打包）
apktool d app.apk -o app_smali/

# 步骤2: jadx → Java 级（推荐日常分析）
jadx app.apk -d app_java/
jadx-gui app.apk                    # GUI 浏览

# 步骤3: dex2jar + JD-GUI（备选）
d2j-dex2jar classes.dex -o app.jar

# 步骤4: Native 层（如果有 .so）
# 用 IDA Pro / Ghidra 加载 lib/arm64-v8a/*.so
# 关注 JNI 导出函数: Java_<包名>_<类名>_<方法名>
```

### 2.3 取证分析重点

| 搜索目标 | jadx 中搜索 | 取证意义 |
|---|---|---|
| C2 服务器 | `grep -rE "https?://" app_java/` | 远程控制地址 |
| 硬编码密钥 | `grep -rE "(key|secret|token|password|api)" app_java/` | 加密密钥/API凭证 |
| 加密逻辑 | `Cipher`, `MessageDigest`, `SecretKeySpec` | 解密 App 数据 |
| 动态加载 | `DexClassLoader`, `PathClassLoader`, `Runtime.exec` | 恶意代码加载 |
| 反射调用 | `java.lang.reflect`, `Method.invoke` | 隐藏行为 |
| WebView 风险 | `addJavascriptInterface`, `evaluateJavascript` | JS 注入风险 |
| 网络请求 | `OkHttp`, `Retrofit`, `HttpURLConnection`, `Socket` | 数据外传通道 |

### 2.4 Kotlin 特有痕迹

```bash
# Kotlin 元数据目录
ls extracted/kotlin/
# → kotlin-stdlib 版本等

# 协程 (Coroutines) — 搜索
grep -r "Continuation" app_java/
grep -r "suspend" app_java/
```

---

## 三、Flutter

### 3.1 特征识别

```
Flutter APK 特征:
├── lib/arm64-v8a/libflutter.so     ← Flutter 引擎 (必定存在)
├── lib/arm64-v8a/libapp.so         ← ★ Dart AOT 编译的核心代码
├── assets/flutter_assets/          ← Flutter 资源
│   ├── AssetManifest.json
│   ├── FontManifest.json
│   └── ...
├── classes.dex                     ← 仅包含启动逻辑（极小）
└── AndroidManifest.xml             ← io.flutter.embedding
```

### 3.2 核心原理

Dart 代码 AOT 编译为 `libapp.so`，不是 Java/DEX。传统 jadx 只能看到启动壳。真正的业务逻辑在 **Dart AOT 快照** 中，包含：
- `vm_snapshot_data` — VM 隔离区数据（类型信息等）
- `vm_isolate_snapshot` — 编译后的函数机器码
- `Object Pool` — 字符串/常量池（逆向关键）

### 3.3 工具对比

| 工具 | 方式 | 能力 | 状态 |
|---|---|---|---|
| **Blutter** | 静态分析 `libapp.so` | 生成符号化 ARM 汇编 + Object Pool + Frida Hook 脚本 | ⭐ 最活跃 (2025-2026) |
| **reFlutter** | 动态重打包 | 自动注入代理 + Dump 函数偏移映射 (`dump.dart`) | ⭐ 活跃 |
| **Flutterdec** | 静态反编译 | `libapp.so` → 类 Dart 伪代码，支持混淆 | ⚡ 2026 年更新 |
| **JEB** | 商业 GUI | Dart AOT 插件直接加载 `libapp.so` (Dart 2.10-2.17) | 💰 商业 |
| **Doldrums** | 静态 | 仅支持 Dart 2.10/2.12 | ❌ 已停维 |
| **RevEngi App** | 安卓端集成 | 集成 Blutter + JNI + Smali 参考 | 🆕 2026-05 |

### 3.4 实战流程

```bash
# === 阶段1: 提取核心文件 ===
7z x app.apk -oextracted/
cp extracted/lib/arm64-v8a/libapp.so ./
cp extracted/lib/arm64-v8a/libflutter.so ./

# === 阶段2: Blutter 静态分析（主力） ===
git clone https://github.com/worawit/blutter.git
cd blutter
pip install -r requirements.txt
python blutter.py ../libapp.so ../libflutter.so -o blutter_output/

# 输出文件:
# blutter_output/
# ├── asm/                ← 符号化 ARM64 汇编（每个函数一个文件）
# ├── objs.txt            ← Object Pool 结构
# ├── pp.txt              ← 对象池内容（字符串/常量）
# ├── blutter_frida.js    ← 自动生成的 Frida Hook 脚本
# └── analysis.json       ← 类/方法结构信息

# 关键分析步骤:
# 1. 先读 pp.txt — 提取所有硬编码字符串、URL、API Key
grep -E "https?://|api|key|secret|token|password|encrypt" blutter_output/pp.txt

# 2. 搜索关键函数名
grep -r "login\|pay\|encrypt\|decrypt\|sign\|verify" blutter_output/asm/

# 3. 在 IDA/Ghidra 中加载 libapp.so，参考 Blutter 输出的符号标注

# === 阶段3: reFlutter 动态分析（抓包/函数映射） ===
git clone https://github.com/Impact-I/reFlutter.git
cd reFlutter
python reflutter.py app.apk
# → 自动重打包，注入代理，输出 dump.dart（函数偏移映射表）

# === 阶段4: Frida 动态 Hook ===
# 使用 Blutter 自动生成的 blutter_frida.js
frida -U -f com.target.app -l blutter_frida.js

# Flutter SSL Pinning 绕过 (BoringSSL)
# Hook libflutter.so 中的 ssl_crypto_x509_session_verify_cert_chain
frida -U -f com.target.app -l flutter_ssl_bypass.js
```

### 3.5 Flutter 抓包要点

Flutter 使用 **BoringSSL**（不是系统 CA），系统代理设置和 Burp Suite 安装的 CA 证书对 Flutter 无效：

```
绕过方案:
├── reFlutter 自动注入代理 → 最省力
├── Frida Hook BoringSSL 证书验证函数 → 通用
├── iptables 强制转发 → 部分有效
└── 修改 libflutter.so → 复杂，不推荐
```

```javascript
// flutter_ssl_bypass.js — BoringSSL 证书校验绕过
function bypass_ssl() {
    var libflutter = Module.findBaseAddress("libflutter.so");
    if (libflutter) {
        // ssl_crypto_x509_session_verify_cert_chain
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
}
setTimeout(bypass_ssl, 1000);
```

### 3.6 Flutter 加固情况

Flutter 核心代码在 `libapp.so`（AOT 机器码），Java 层的加固（360/梆梆等）主要影响启动壳。**即使不脱壳，仍可直接分析 `libapp.so`**。

---

## 四、React Native

### 4.1 特征识别

```
React Native APK 特征 (2025):
├── lib/arm64-v8a/libhermes.so      ← Hermes 引擎 (RN 0.69+ 默认)
├── lib/arm64-v8a/libreactnativejni.so ← RN JNI 桥接
├── assets/index.android.bundle     ← ★ JS Bundle (可能是 Hermes 字节码)
├── classes.dex                     ← 桥接逻辑
└── AndroidManifest.xml             ← com.facebook.react 相关
```

早期版本可能使用 `libjsc.so`（JavaScriptCore 引擎），但 2022 年起 Hermes 为默认引擎。

### 4.2 判断 JS 引擎类型

```bash
# 方法1: 检查 bundle 文件头
file assets/index.android.bundle
# 输出: "Hermes JavaScript bytecode, version 84" → Hermes
# 输出: "JavaScript source" 或 "ASCII text" → 明文 JS (老版或未压缩)

# 方法2: 检查 .so 库
ls lib/arm64-v8a/libhermes.so      # 存在 → Hermes
ls lib/arm64-v8a/libjsc.so         # 存在 → JavaScriptCore

# 方法3: 搜索 Java 层
grep -r "HermesInternal\|isHermesEnabled" app_java/
```

### 4.3 逆向工具链

```bash
# === 情况A: 明文 JS Bundle（老版本 / 非生产包） ===
# 直接阅读 + 美化
cat assets/index.android.bundle | python3 -m json.tool
# 或 npm install -g js-beautify
js-beautify index.android.bundle > bundle_readable.js

# === 情况B: Hermes 字节码（主流情况） ===
# 工具1: hermes-dec (P1sec) — 推荐
pip install git+https://github.com/P1sec/hermes-dec
hbc-decompiler index.android.bundle output.js

# 工具2: hbctool (bongtrop)
git clone https://github.com/bongtrop/hbctool.git
cd hbctool
python3 hbctool.py -d index.android.bundle -o output/

# === 通用分析 (无论何种格式) ===
# 1. 字符串提取
strings -n 8 index.android.bundle | grep -iE "https?://|api|key|secret|token|password|endpoint"

# 2. URL 提取
grep -Eo "https?://[^\"]+" output/*.js > endpoints.txt

# 3. API Key 搜索
grep -rn "api[_-]?key\|API_KEY\|apiKey" output/

# 4. 定位加密逻辑
grep -rn "encrypt\|decrypt\|AES\|cipher\|CryptoJS" output/
```

### 4.4 Hermes 版本演进

| Hermes 版本 | 对应 RN 版本 | hbctool | hermes-dec |
|---|---|---|---|
| 0.7.x ~ 0.10.x | RN 0.64-0.68 | ✅ | ✅ |
| 0.11.x | RN 0.69-0.71 | ✅ | ✅ |
| 0.12+ | RN 0.72+ | ⚠️ 部分 | ✅ |
| Bytecode v84+ | RN 0.76+ (2025) | ❌ | ✅ |

### 4.5 React Native 取证要点

```bash
# Manifest 分析 — 检查 JS 加载方式
grep -r "getJSBundleFile\|JSBundleLoader\|loadScriptFromFile" app_java/

# → 如果存在自定义 loader → 可能是从外部加载 JS Bundle（CodePush/热更新）
# → assets/index.android.bundle 可能是旧版本，实际代码在远程

# CodePush 热更新检测
grep -rn "CodePush\|appcenter\|codepush" app_java/
# 如果使用 CodePush → 检查 shared_prefs 中的更新记录
# /data/data/<pkg>/shared_prefs/com.microsoft.codepush.xml
```

---

## 五、Xamarin / .NET MAUI

### 5.1 特征识别

| 特征 | Xamarin.Forms | .NET MAUI |
|---|---|---|
| **assemblies/ 目录** | `Xamarin.Forms.Core.dll`, `Mono.Android.dll` | `Microsoft.Maui.dll`, `Microsoft.Maui.Controls.dll` |
| **Native .so** | `libmonodroid.so`, `libmonosgen-2.0.so` | `libmono-android*.so`, `libxa-internal-api.so` |
| **MainActivity 父类** | `FormsAppCompatActivity` | `MauiAppCompatActivity` |
| **Manifest metadata** | — | `<meta-data android:name="maui_application" android:value="true" />` |

### 5.2 核心原理

`.NET` 代码编译为 DLL（CIL 中间语言），嵌入 APK。不像 Native App 的 DEX，DLL 可以直接反编译为高质量的 C# 源码。**这是最容易逆向的框架之一**。

### 5.3 逆向工具链

```bash
# === 阶段1: 提取 DLL ===
7z x app.apk -oextracted/
ls extracted/assemblies/

# 如果 assemblies/ 有 assemblies.dll 或 assemblies.blob → 需要解包
# 工具: XamarinExtractor (GitHub 搜索下载)
python xamarin_extractor.py extracted/assemblies/assemblies.dll -o dlls/

# MAUI 9+ 可能使用 assemblies.blob.so
# 工具: pymauistore
pip install pymauistore
pymauistore extract extracted/lib/arm64-v8a/libassemblies.blob.so -o dlls/

# === 阶段2: 反编译 DLL ===
# 工具1: ILSpy (推荐，dnSpy 已停维)
dotnet tool install -g ilspycmd
ilspycmd dlls/MyApp.dll -o source_output/ --project --recurse

# 工具2: dnSpy (存档版仍可用)
# 直接 GUI 打开 DLL 即可浏览

# 工具3: dotPeek (JetBrains，商业免费)
# GUI 浏览，支持导出为 VS 项目

# === 阶段3: 代码分析 ===
grep -rn "password\|token\|secret\|key\|encrypt\|decrypt" source_output/
grep -rn "http://\|https://" source_output/
grep -rn "Aes.Create\|DES\|CryptoStream\|RijndaelManaged" source_output/
```

### 5.4 Xamarin vs MAUI 核心 DLL 对比

```
Xamarin.Forms:
├── Xamarin.Forms.Core.dll       ← UI 框架
├── [AppName].dll                ← 业务逻辑 ★
├── Mono.Android.dll             ← Android 绑定
└── Newtonsoft.Json.dll          ← 常伴随

.NET MAUI:
├── Microsoft.Maui.dll           ← UI 框架
├── Microsoft.Maui.Controls.dll  ← 控件库
├── [AppName].dll                ← 业务逻辑 ★
├── MauiProgram.dll              ← 启动配置 ★
└── Microsoft.Maui.Essentials.dll ← 平台功能
```

### 5.5 动态分析

```javascript
// Frida Hook Xamarin/MAUI — AES 密钥捕获
Java.perform(function() {
    var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
    SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(key, alg) {
        console.log("[*] AES Key:", bytesToHex(key));
        return this.$init(key, alg);
    };
});

// Hook Mono 运行时字符串分配
// 捕获通过 mono_string_new 创建的字符串（包括解密后的）
var mono = Module.findExportByName("libmonosgen-2.0.so", "mono_string_new");
if (mono) {
    Interceptor.attach(mono, {
        onEnter: function(args) {
            var str = Memory.readUtf8String(args[0]);
            if (str.length > 4) {
                console.log("[mono_string_new]: " + str);
            }
        }
    });
}
```

### 5.6 MAUI 9 新变化（2025）

```
MAUI 9 引入 assemblies.blob.so:
├── DLL 以 SO 段形式嵌入 libassemblies.blob.so
├── 不再在 assemblies/ 目录中暴露独立 DLL
├── 需要 pymauistore 专门提取
└── 少数项目启用 NativeAOT → 几乎无托管 DLL → 逆向接近 Native .so 分析
```

---

## 六、WebView 混合开发 (Cordova / Ionic / PhoneGap)

### 6.1 特征识别

```
Cordova/Ionic APK 特征:
├── assets/www/index.html          ← ★ 主页面 (必定存在)
├── assets/www/js/                 ← JS 文件
├── assets/www/css/                ← CSS 文件
├── assets/www/cordova.js          ← Cordova 桥接
├── assets/www/plugins/            ← Cordova 插件
├── classes.dex                    ← 仅启动 WebView + 少量原生插件
└── lib/ 通常为空或仅有系统库
```

### 6.2 逆向分析

```bash
# === 最简单: 直接在浏览器中打开 ===
# 1. 提取 www 目录
cp -r extracted/assets/www ./www_app/

# 2. 用浏览器打开（部分功能可能需要 WebView API）
firefox www_app/index.html

# 3. 美化和分析 JS
npm install -g js-beautify
find www_app/ -name "*.js" -exec js-beautify {} -o {}.beautified \;

# === 取证分析 ===
# URL / API 端点
grep -rn "https\?://" www_app/

# 硬编码凭证
grep -rn "password\|token\|secret\|apiKey\|authorization" www_app/ -i

# 本地存储 / WebSQL
grep -rn "localStorage\|sessionStorage\|indexedDB\|openDatabase\|websql" www_app/

# Cordova 插件 (判断原生能力)
grep -rn "cordova.exec\|Cordova.exec" www_app/
# → 找出使用了哪些原生 Bridge → 检查对应的 Java 类

# 加密模式识别
grep -rn "CryptoJS\|forge\|tweetnacl\|sjcl\|AES\|PBKDF2" www_app/
```

### 6.3 Cordova/Ionic 取证优势

WebView Hybrid App 对取证最友好：
- 代码明文（JS/HTML/CSS），无需反编译
- 业务逻辑、加密算法、API 端点一览无余
- `cordova.js` + plugin 声明可直接定位原生 Bridge
- 常见弱点：本地存储明文 token、硬编码密钥、无证书校验

### 6.4 WebView 风险检测

```bash
# WebView 设置风险检查
grep -rn "setJavaScriptEnabled\|addJavascriptInterface\|setAllowFileAccess\|setAllowUniversalAccessFromFileURLs" app_java/

# setJavaScriptEnabled(true)                                   → XSS 风险
# addJavascriptInterface(jsObj, "android")                     → JS 可调用 Java (RCE 风险)
# setAllowFileAccessFromFileURLs(true)                         → 同源策略绕过
# setAllowUniversalAccessFromFileURLs(true)                    → 任意来源访问 (极其危险)
```

---

## 七、逆向策略决策树

```
                    解压 APK
                        │
                        ▼
           ┌── 有 libflutter.so? ──→ Flutter ─→ Blutter + reFlutter
           │
           ├── 有 libhermes.so / libreactnativejni.so? ──→ React Native ─→ hermes-dec / hbctool
           │
           ├── 有 assemblies/ 目录? ──→ Xamarin/MAUI ─→ XamarinExtractor + ILSpy
           │
           ├── 有 assets/www/index.html? ──→ Cordova/Ionic ─→ 直接读 JS
           │
           ├── libapp.so 但无 libflutter.so? ──→ 可能是自定义引擎 ─→ ELF 分析
           │
           └── 以上皆非 ──→ Native (Java/Kotlin) ─→ jadx + apktool
                            │
                            └── lib/ 有 .so? ──→ 也有 NDK 层 ─→ + IDA/Ghidra
```

---

## 八、通用取证分析 Checklist

无论哪种框架，完成逆向后都应检查以下清单：

```
[ ] C2 服务器地址 (URL / IP / domain)
[ ] 硬编码密钥 (AES Key / IV / RSA Private Key / API Token)
[ ] 加密算法与参数 (算法/模式/填充/密钥派生方式)
[ ] 权限实际使用情况 (Manifest 声明 vs 代码中调用)
[ ] 第三方 SDK 清单 (通过包名识别)
[ ] 数据存储路径 (SharedPreferences / SQLite / 文件)
[ ] 网络请求格式 (JSON字段 / 加密方式 / 签名算法)
[ ] 动态加载行为 (DexClassLoader / 远程 JS Bundle)
[ ] WebView 安全风险 (JS Bridge / 文件访问 / 证书校验)
[ ] 代码混淆程度 (ProGuard/R8 映射文件 / 字符串加密)
[ ] 签名证书信息 (keytool -printcert -jarfile app.apk)
[ ] 组件导出状态 (Activity/Service/Receiver/Provider exported)
[ ] 加固/加壳检测 (见 APK文件结构深度解析.md 异常检测)
```

---

## 九、混合开发识别要点

部分 APK 同时使用多种技术：

```
常见混合场景:
├── Native + Flutter (Add-to-App) → 部分页面用 Flutter
│   └── 检测: 同时存在 classes.dex + libflutter.so
├── Native + React Native → 部分功能用 RN
│   └── 检测: 同时存在 classes.dex + libhermes.so
├── Native + WebView → 仅部分 WebView 页面
│   └── 检测: assets/www/ 有内容但不是全量业务
└── Flutter + Native Plugin → Flutter 调用原生 SDK
    └── 检测: libapp.so + 大量原生 .so 库
```

对于混合应用，**按模块分别分析**：原生部分用 jadx，Flutter 部分用 Blutter，WebView 部分直接读 JS。

---

## 相关页面

- [[03-技术体系/03.5-移动取证/Android/程序分析/APK文件结构深度解析|APK 文件结构深度解析]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/基础环境搭建|基础环境搭建]]
- [[03-技术体系/03.5-移动取证/安卓APK程序分析|安卓 APK 程序分析 (MOC)]]
- [[03-技术体系/03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]
- [[03-技术体系/03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|IDA/Ghidra]]
- [[05-工具平台/05.3-逆向分析工具/jadx-APK反编译|jadx]]
- [[05-工具平台/05.3-逆向分析工具/apktool|apktool]]
