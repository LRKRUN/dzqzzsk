---
tags: [技术体系, 移动取证, Android, 逆向, APK, DEX, ELF]
category: 移动取证
aliases: [APK Structure Deep Dive, APK内部结构, DEX文件格式, SO文件分析]
related: [安卓APK程序分析, 基础环境搭建, ELF文件分析-Linux, APK应用类型与逆向策略]
---

# APK 文件结构深度解析

## 一、APK 顶层结构

APK 本质是 ZIP 压缩包，使用 `unzip` 或 `7z` 直接解压：

```
app.apk (ZIP)
├── AndroidManifest.xml       # ★ 二进制 XML — 应用清单
├── classes.dex               # ★ Dalvik 字节码 (主)
├── classes2.dex~classesN.dex # 多 DEX (方法数 > 64K)
├── resources.arsc            # ★ 编译后的资源索引表
├── res/                      # 资源文件
│   ├── layout/               # 布局 XML (二进制)
│   ├── drawable/             # 图片
│   ├── values/               # 字符串/颜色/尺寸 (编译到 arsc)
│   ├── xml/                  # 其他 XML
│   └── raw/                  # 原始资源
├── lib/                      # Native 库 (.so)
│   ├── arm64-v8a/            # 64-bit ARM
│   ├── armeabi-v7a/          # 32-bit ARM
│   ├── x86_64/               # 64-bit x86 (模拟器)
│   └── x86/                  # 32-bit x86
├── assets/                   # ★ 原始资源 (不编译，原样打包)
│   ├── index.android.bundle  # React Native JS Bundle
│   ├── flutter_assets/       # Flutter 资源
│   └── ...                   # 任意文件
├── META-INF/                 # ★ 签名信息
│   ├── MANIFEST.MF           # 所有文件 SHA-256 清单
│   ├── CERT.SF               # MANIFEST.MF 的签名
│   └── CERT.RSA / CERT.EC    # 签名证书 (RSA 或 ECDSA)
├── kotlin/                   # Kotlin 元数据 (如果使用 Kotlin)
└── okhttp3/                  # OkHttp 混淆规则 (如果使用)
```

### 1.1 APK 签名方案

| 方案 | 存储位置 | Android 版本 | 特点 |
|---|---|---|---|
| **v1 (JAR Signing)** | `META-INF/*.SF`, `META-INF/*.RSA` | 全部 | 兼容最广，逐文件签名 |
| **v2 (APK Signature Scheme)** | APK Signing Block (ZIP 之前) | Android 7+ | 整包签名，速度快 |
| **v3** | APK Signing Block | Android 9+ | 支持密钥轮换 |
| **v4** | 独立 `.idsig` 文件 | Android 11+ | 流式安装验证 |

```bash
# 验证签名
apksigner verify --verbose app.apk

# v1/v2/v3 签名检测
# 如果只有 v1 → 传统签名，可修改 META-INF 内容重新打包
# 如果使用 v2/v3 → 修改任何内容都会破坏签名
```

## 二、AndroidManifest.xml 深度解析

### 2.1 二进制 XML 格式

APK 中的 Manifest 是**二进制 XML** (Binary XML / AXML)，不能直接查看。需用工具解析：

```bash
# aapt — Android SDK 自带
aapt dump xmltree app.apk AndroidManifest.xml

# apktool — 反编译为可读 XML
apktool d app.apk -o output/
cat output/AndroidManifest.xml

# androguard (Python)
androguard axml app.apk
```

### 2.2 取证关键节点

```xml
<manifest package="com.example.app" 
          android:versionCode="23041500" 
          android:versionName="8.0.23">
    
    <!-- ★ 权限清单 -->
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    
    <!-- ★ 取证关键属性 -->
    <application android:allowBackup="true"      ← ADB备份是否可用
                 android:debuggable="false"       ← 是否可以debug
                 android:networkSecurityConfig="@xml/nsc"  ← 证书锁定配置
                 android:usesCleartextTraffic="true" ← 允许HTTP明文
                 android:extractNativeLibs="true" ← SO库是否压缩
                 android:hasCode="true">          ← 是否有DEX代码
```

### 2.3 四大组件

```xml
<!-- ★ Activity — 用户界面入口 -->
<activity android:name="com.example.LoginActivity"
          android:exported="true">       ← 可被外部调用! (安全风险)
    <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
    </intent-filter>
</activity>

<!-- ★ Service — 后台服务 -->
<service android:name="com.example.SyncService"
         android:exported="false"
         android:process=":remote" />    ← 独立进程!

<!-- ★ Receiver — 广播接收器 (开机自启) -->
<receiver android:name="com.example.BootReceiver"
          android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.BOOT_COMPLETED" />
    </intent-filter>
</receiver>

<!-- ★ Provider — 内容提供者 (数据暴露) -->
<provider android:name="com.example.FileProvider"
          android:exported="true"        ← 可被外部读取! (重大安全风险)
          android:authorities="com.example.provider" />
```

### 2.4 可疑权限组合取证

```
权限组合 → 推断功能:
RECEIVE_SMS + SEND_SMS + INTERNET              = 短信拦截/转发
READ_CONTACTS + INTERNET + ACCESS_FINE_LOCATION = 联系人+位置窃取
RECORD_AUDIO + CAMERA + INTERNET                = 间谍软件
PROCESS_OUTGOING_CALLS + READ_PHONE_STATE      = 通话监控
INSTALL_PACKAGES + INTERNET                     = 下载/安装其他恶意App
REQUEST_INSTALL_PACKAGES + INTERNET            = (Android 8+) 同上
SYSTEM_ALERT_WINDOW + ACCESSIBILITY            = 覆盖攻击 + 无障碍滥用
BIND_ACCESSIBILITY_SERVICE                      = 无障碍服务（可读取屏幕内容）
```

## 三、DEX 文件深度解析

### 3.1 DEX 文件整体结构

```
classes.dex 布局:
┌─────────────────────┐
│  Header (0x70 字节)  │  ← Magic, 校验和, 段偏移/大小
├─────────────────────┤
│  string_ids[]       │  ← 字符串索引表
├─────────────────────┤
│  type_ids[]         │  ← 类型描述符索引
├─────────────────────┤
│  proto_ids[]        │  ← 方法原型索引
├─────────────────────┤
│  field_ids[]        │  ← 字段定义索引
├─────────────────────┤
│  method_ids[]       │  ← 方法定义索引
├─────────────────────┤
│  class_defs[]       │  ← 类定义
├─────────────────────┤
│  call_site_ids[]    │  ← invokedynamic 调用点
├─────────────────────┤
│  method_handles[]   │  ← MethodHandle 常量
├─────────────────────┤
│  data               │  ← 实际数据 (字符串/代码/注解)
└─────────────────────┘
```

### 3.2 DEX Header (0x70 字节)

| 偏移 | 大小 | 字段 | 取证意义 |
|---|---|---|---|
| `0x00` | 8 | `magic` | 版本识别: `dex\n035\0`~`dex\n040\0` |
| `0x08` | 4 | `checksum` | Adler-32 — 完整性校验 |
| `0x0C` | 20 | `signature` | SHA-1 — 防篡改签名 |
| `0x20` | 4 | `file_size` | 文件总大小 |
| `0x28` | 4 | `endian_tag` | `0x12345678` = 有效 LE |
| `0x34` | 4 | `map_off` | MapList 偏移 — 验证所有段 |
| `0x38-0x6C` | 4×7 对 | `*_size/*_off` | 各段大小和偏移 |

### 3.3 DEX Magic 版本演变

| Magic | Android | 关键变化 |
|---|---|---|
| `dex\n035\0` | ≤6.x | 原始格式 |
| `dex\n037\0` | 7.0+ | 默认方法支持 |
| `dex\n038\0` | 8.0+ | invoke-polymorphic/custom |
| `dex\n039\0` | 9.0+ | 隐藏 API 标记 |
| `dex\n040\0` | 10.0+ | 扩展字符集 |
| `dex\n041\0` | 16+ (实验) | 容器格式 — 多逻辑DEX共享数据 |

### 3.4 DEX 取证异常检测

| 异常类型 | 指标 | 取证意义 |
|---|---|---|
| **Magic 篡改** | magic 变为 `crk\n038\0` 等 | 试图破坏 jadx 等分析工具 |
| **索引越界** | `string_ids[i] > file_size` | 恶意构造的 DEX |
| **伪加密** | 头字段有效但 data 段加密 | packer 加壳证据 |
| **动态加载** | 代码中有 `DexClassLoader` 引用 | 运行时加载加密/远程 DEX |
| **隐藏API滥用** | V039+ 含隐藏 API 标记 | 访问 Android 内部 API |
| **debug 信息残留** | `debugInfoOff ≠ 0` | 发布版含调试信息 → 简化逆向 |

### 3.5 多 DEX 与 MultiDex

```bash
# 检查方法数
dexdump -f classes.dex | grep method_ids_size
# method_ids_size: 65535  ← 接近64K上限 → 可能有多DEX

# 列出所有 DEX
find app_extracted/ -name "classes*.dex"

# APK 中超过 64K 方法时的分包
# 主 DEX: classes.dex (Application + 关键启动类)
# 次 DEX: classes2.dex, classes3.dex, ...
# 加载: MultiDex.install() 在 Application.attachBaseContext() 中
```

## 四、SO 文件 (ELF) 深度解析

### 4.1 SO 加载与执行顺序

```
Android 动态链接器 (linker) 加载 .so 时的执行顺序:
.preinit_array → .init (DT_INIT) → .init_array → JNI_OnLoad

关键取证点:
├── .init_array → 加壳器常在此解密 .text 段
├── JNI_OnLoad → 动态注册 Native 方法，隐藏 JNI 映射
└── DT_NEEDED → 依赖的其他 .so 库列表
```

### 4.2 取证分析命令

```bash
# 1. 基本 ELF 信息
readelf -h libnative.so          # ELF Header (架构/入口)
readelf -S libnative.so          # Section Headers
readelf -l libnative.so          # Program Headers
readelf -d libnative.so          # Dynamic Section → DT_INIT/DT_INIT_ARRAY
readelf -s libnative.so          # Symbol Table → JNI_OnLoad / Java_* 导出

# 2. 查找 JNI 相关
readelf -sW libnative.so | grep -E "Java_|JNI_OnLoad"

# 3. 查找 .init_array 地址
readelf -d libnative.so | grep -E "INIT_ARRAY|INIT"
# 0x00000019 (INIT_ARRAY)  0x12345678
# → .init_array 在文件偏移 0x12345678

# 4. 字符串提取
strings -n 8 libnative.so | grep -iE "http|url|key|encrypt|decrypt|api|secret|token|password"

# 5. 依赖分析
readelf -d libnative.so | grep NEEDED
# 0x00000001 (NEEDED)  Shared library: [liblog.so]
# 0x00000001 (NEEDED)  Shared library: [libc.so]
```

### 4.3 JNI 注册方式

```
静态注册 (可通过 readelf/objdump 直接分析):
├── 函数名遵循命名规范: Java_<包名>_<类名>_<方法名>
├── 示例: Java_com_example_App_decryptData
└── 导出表可直接看到所有 JNI 映射

动态注册 (隐藏在代码中):
├── 在 JNI_OnLoad 中调用 RegisterNatives()
├── 函数名与 Java 方法名无关联
├── 需要逆向 JNI_OnLoad 反推映射关系
└── 检测: 搜索 fmids 数组中的 JNINativeMethod 结构
    struct JNINativeMethod {
        const char* name;       // Java 方法名
        const char* signature;  // 方法签名
        void*       fnPtr;      // Native 函数指针
    };
```

### 4.4 加壳 SO 的特征

```
常见加壳特征:
├── .init_array 包含大量函数 → 解密 + 反调试
├── .text 段异常小 → 实际代码加密，运行时解密
├── ELF Header 异常 → 段表/节表被故意破坏
├── UPX 加壳特征 → PT_INTERP 指向非标准解释器
├── 写入-执行-重加密模式:
│   .init_array → mprotect + 解密 → JNI_OnLoad 执行
│   → JNI_OnLoad 返回前 → re-encrypt
└── x86 架构弱保护 → 32-bit x86 版本有时无加固 (模拟器分析入口)
```

## 五、resources.arsc 深度解析

### 5.1 文件作用

`resources.arsc` 是编译后的资源索引表，以 Chunk 结构组织：

```
resources.arsc 布局:
┌──────────────────────────────────┐
│  ResTable_header  (type=0x0002)  │  ← 包数量
├──────────────────────────────────┤
│  Global String Pool (0x0001)     │  ← 全局字符串
├──────────────────────────────────┤
│  ResTable_package (0x0200)       │  ← 每个包
│     ├── Type String Pool          │  "string", "drawable"...
│     ├── Key String Pool           │  "app_name", "icon"...
│     ├── ResTable_typeSpec (0x0202)│
│     └── ResTable_type (0x0201) ×N│  ← 不同配置
│            ├── Entry Offsets[]    │
│            └── ResTable_entry[]   │  ← 实际资源值
└──────────────────────────────────┘
```

### 5.2 资源 ID 格式

```bash
# 资源 ID 编码: 0xPPTTEEEE
# PP = Package ID (0x7F = App, 0x01 = android)
# TT = Type ID (0x01=attr, 0x02=string, 0x04=layout, 0x05=drawable...)
# EEEE = Entry ID

# 示例: 0x7F020001 → Package 0x7F, Type 0x02 (string), Entry 0x0001 ("app_name")
```

### 5.3 取证价值

```
resources.arsc 在取证中的价值:
├── 提取所有字符串 (即使代码混淆)
├── 枚举所有资源类型和名称
├── 识别多语言/多配置支持
├── 找硬编码的 API Key/URL (可能嵌入资源中)
└── 检测资源修改/注入 (对比原版 APK)
```

```bash
# 提取所有字符串 (arsc + res)
apktool d app.apk -o app_decoded/
grep -r '"' app_decoded/res/values*/strings.xml

# aapt 查看资源
aapt dump resources app.apk | grep -E "string|id="
```

## 六、META-INF 签名分析

```
MANIFEST.MF:
├── 列出 APK 中每个文件的 SHA-256 摘要
├── 用于验证文件完整性
└── 关键: 检查是否有不该存在的额外文件

CERT.SF:
├── 包含 MANIFEST.MF 的签名
└── SHA1-Digest-Manifest / SHA-256-Digest-Manifest

CERT.RSA / CERT.EC:
├── X.509 证书 + CERT.SF 的签名
├── keytool -printcert -jarfile app.apk
└── 包含: 证书持有者 / 签发者 / 有效期 / 指纹
```

```bash
# 提取证书信息
keytool -printcert -jarfile app.apk

# 输出示例:
# 所有者: CN=Tencent, OU=Wireless, O=Tencent, L=Shenzhen, ST=Guangdong, C=CN
# 发布者: CN=Tencent, OU=Wireless, O=Tencent, L=Shenzhen, ST=Guangdong, C=CN
# 序列号: 5a1b2c3d
# 有效期: Wed Nov 01 08:00:00 CST 2017 至 Sat Mar 28 08:00:00 CST 2122
# SHA1: A1:B2:C3:D4:E5:F6:...
# SHA256: 1A:2B:3C:4D:...
```

## 七、文件扩展名伪装检测

2025 年 IEEE SANER 研究扫描了 40万+ Google Play APK，发现了 15000+ 种不同文件扩展名和 1000+ 种文件类型。关键发现：**伪装文件扩展名**是隐藏恶意负载的常见技术。

```bash
# 检测伪装文件 (文件扩展名 ≠ 实际内容类型)
# 1. DEX 伪装成 .png
find app_extracted/ -name "*.png" -exec file {} \; | grep "Dalvik dex"

# 2. .so 伪装成 .dat
find app_extracted/ -name "*.dat" -exec file {} \; | grep "ELF"

# 3. ZIP 伪装成 .jar
find app_extracted/ -name "*.jar" -exec file {} \; | grep "Zip archive"

# 4. 检查未知扩展名的实际内容
find app_extracted/ -type f ! -name "*.dex" ! -name "*.so" ! -name "*.xml" \
    ! -name "*.png" ! -name "*.jpg" -exec file {} \;
```

## 相关页面

- [[03-技术体系/03.5-移动取证/安卓APK程序分析|安卓 APK 程序分析 (主页面)]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/基础环境搭建|基础环境搭建]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/APK应用类型与逆向策略|APK应用类型与逆向策略]]
- [[03-技术体系/03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]
- [[03-技术体系/03.6-数据库取证/SQLite加密解密|SQLite 加密解密]]
