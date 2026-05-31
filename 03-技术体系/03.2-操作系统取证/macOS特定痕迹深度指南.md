---
tags: [技术体系, 操作系统, macOS, 取证痕迹, FSEvents, TCC, Gatekeeper, Quarantine, Bundle, Plist, DMG, Keychain, 废纸篓, 内核扩展]
category: 操作系统取证
aliases: [macOS Artifacts, macOS痕迹, macOS Forensic Artifacts]
related: [macOS取证框架, macOS日志体系深度指南, macOS应用分析深度指南, APFS文件系统, macOS内存取证深度指南, macOS文件系统取证深度指南]
---

# macOS 特定痕迹深度指南

覆盖 macOS 独有的取证痕迹体系：FSEvents 文件系统事件、Quarantine 隔离体系、Gatekeeper/XProtect/MRT 安全机制、TCC 隐私控制、Spotlight 索引、knowledgeC 用户行为、SFL2 共享文件列表、BTM 持久化登记、扩展属性、**Bundle 文件分析、Plist 文件深度解析、DMG 磁盘映像取证、Keychain 钥匙串取证、废纸篓取证、内核扩展与 System Extensions 分析**。

---

## 一、FSEvents — 文件系统事件日志

### 1.1 原理

FSEvents 是 macOS 内核级文件系统事件追踪系统，每个 APFS/HFS+ 卷根目录下的 `/.fseventsd/` 存储文件变更日志。

| 特性 | 说明 |
|------|------|
| 记录事件 | 文件创建/修改/删除/重命名/硬链接 |
| 不记录 | 文件内容变更细节、逐事件精确时间戳（只有近似时间窗口） |
| 保留期限 | 由磁盘空间决定，通常保留数周到数月的历史 |
| 存储位置 | `/.fseventsd/`（隐藏目录，每个卷独立） |
| 日志格式 | 二进制 gzip 压缩流（`fseventsd-uuid` 文件） |

### 1.2 取证价值

- **重建文件系统活动时间线** — 虽然无逐事件精确时间戳，但结合 Unified Logging 可交叉关联
- **发现已删除文件** — FSEvents 记录了曾经创建又删除的文件名
- **追踪恶意软件行为** — 识别文件释放路径、加密勒索软件的文件遍历模式
- **反取证检测** — 攻击者可能清理 FSEvents 日志（删除 `/.fseventsd/`）

### 1.3 解析工具

```bash
# FSEventsParser (Python — 推荐)
git clone https://github.com/dlcowen/FSEventsParser
python FSEventsParser.py -d /.fseventsd/ -o fsevents_output.csv

# mac_apt FSEvents 插件
mac_apt --plugin FSEVENTS -i /path/to/image

# 手动读取（需要关闭 SIP 或从 Recovery 获取）
ls -la /.fseventsd/
# fseventsd-uuid — 当前日志文件，gzip 压缩流
```

### 1.4 关联分析

```
FSEvents 记录: "file_created: /tmp/malware.sh" 
    ↓ 交叉关联
Unified Logs:  "process=bash created file /tmp/malware.sh at 14:32:15"
    ↓ 补充
Quarantine:    "/tmp/malware.sh" 来源 URL = http://evil.com/payload.sh
```

---

## 二、Quarantine 隔离体系

### 2.1 QuarantineEventsV2 数据库

macOS 为每个从网络下载的文件创建隔离标记（Quarantine），记录在 SQLite 数据库中：

**路径**：`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`

```sql
-- 查询所有下载文件的来源 URL 和时间
SELECT 
    datetime(LSQuarantineTimeStamp + 978307200, 'unixepoch') as DownloadTime,
    LSQuarantineAgentName as SourceApp,
    LSQuarantineOriginURLString as SourceURL,
    LSQuarantineDataURLString as DataURL,
    LSQuarantineEventIdentifier as EventID
FROM LSQuarantineEvent
ORDER BY LSQuarantineTimeStamp DESC;
```

**关键字段**：

| 字段 | 含义 | 取证价值 |
|------|------|---------|
| LSQuarantineTimeStamp | 下载时间（Mac Absolute Time） | 文件首次到达系统的时间 |
| LSQuarantineAgentName | 下载工具（如 Safari/Chrome/Slack） | 文件下载渠道 |
| LSQuarantineOriginURLString | 来源 URL | 文件下载地址 |
| LSQuarantineDataURLString | 数据 URL（重定向前） | 追踪重定向链 |
| LSQuarantineEventIdentifier | 唯一标识符（UUID） | 文件去重和关联 |
| LSQuarantineType | "WebDownload" / "FileDownload" / "Email" | 下载类型 |

### 2.2 扩展属性中的 Quarantine 标记

每个下载文件在文件系统层面携带扩展属性：

```bash
xattr -l suspicious.pdf
# com.apple.quarantine: 0083;5a8b2c1d;Safari;UUID-xxxx-xxxx-xxxx
#   │                  │         │      │
#   │ flags            │ 时间戳  │ 来源  │ 事件 UUID
#   │ (0083=已打开过)  │         │      │
```

`com.apple.quarantine` flags 位掩码：

| Flag | 含义 |
|------|------|
| 0x0001 | 文件已隔离 |
| 0x0002 | 文件曾被隔离 |
| 0x0004 | 已执行/打开 |
| 0x0040 | 网络安装器 |
| 0x0080 | 文件已被用户确认打开 |

### 2.3 下载来源 URL（kMDItemWhereFroms）

```bash
# 提取下载来源（如果浏览器设置了此属性）
xattr -p com.apple.metadata:kMDItemWhereFroms file.dmg | xxd -r -p | plutil -p -
# 输出: ["http://example.com/download", "http://referrer.com"]
```

---

## 三、Gatekeeper / XProtect / MRT 安全体系

### 3.1 Gatekeeper

Gatekeeper 强制检查应用签名，阻止未授权代码执行：

```
签名检查层次:
1. 开发者 ID 签名 → 通过公证 → 可执行
2. 开发者 ID 签名 → 未公证 → 需用户右键打开
3. Mac App Store → 完全信任（受管证书）
4. 无签名 → 默认阻止
```

```bash
# 检查 Gatekeeper 状态
spctl --status

# 查看应用是否通过公证
spctl -a -vv /Applications/Suspicious.app

# Gatekeeper 日志
log show --predicate 'subsystem == "com.apple.quarantine" OR subsystem == "com.apple.security.syspolicy"' --last 24h
```

**Gatekeeper 关键数据库**：

| 数据库 | 位置 |
|--------|------|
| GK.db | `/var/db/SystemPolicyConfiguration/gk.db` |
| GK_bin.db | `/var/db/SystemPolicyConfiguration/gk_bin.db` |

### 3.2 XProtect

Apple 推送的基于 YARA 签名的反恶意软件系统：

```bash
# XProtect 版本和上次更新
system_profiler SPInstallHistoryDataType | grep XProtect

# XProtect 签名文件（需 root 读取）
ls /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/
# XProtect.plist — 签名主配置
# XProtect.yara — YARA 规则文件
# LegacyEntitlementRules.plist — 旧版权限规则
```

### 3.3 MRT（Malware Removal Tool）

```bash
# MRT 清除日志
log show --predicate 'process == "MRT"' --last 30d

# MRT 应用位置
ls /Library/Apple/System/Library/CoreServices/MRT.app
# 每次更新有独立版本编号的子目录 → 追踪清除历史
```

### 3.4 取证流程

```
发现恶意软件指标 → 
1. 查 QuarantineEventsV2 → 确认下载来源和时间
2. 查 XProtect 日志 → 是否被 Apple 检测到
3. 查 MRT 清除日志 → 是否有自动清除行为
4. 查 Gatekeeper GK.db → 文件是否被阻止执行
5. 查扩展属性 com.apple.quarantine → 文件是否已被用户打开
```

---

## 四、TCC（Transparency Consent & Control）

### 4.1 TCC.db 结构

TCC 控制所有隐私相关权限。两个数据库：

| 级别 | 路径 | 修改权限 |
|------|------|---------|
| 系统级 | `/Library/Application Support/com.apple.TCC/TCC.db` | 需 SIP 关闭 |
| 用户级 | `~/Library/Application Support/com.apple.TCC/TCC.db` | 用户可读 |

```sql
-- 查询所有隐私授权
SELECT 
    service,      -- 权限类型
    client,       -- 请求应用（Bundle ID 或路径）
    client_type,  -- 0=Bundle ID, 1=绝对路径
    auth_value,   -- 0=拒绝, 2=授权, 3=限制
    auth_reason,  -- 授权原因
    indirect_object_identifier_type,  -- 0=默认, 3=AD域, 4=UNIX路径
    indirect_object_identifier        -- 目标对象
FROM access
ORDER BY service, client;
```

### 4.2 权限类型 (service) 枚举

| service 值 | 权限 | 取证意义 |
|-----------|------|---------|
| kTCCServiceAccessibility | 辅助功能 | 键盘/鼠标控制 → 潜在的键盘记录器 |
| kTCCServiceAddressBook | 通讯录 | 信息窃取 |
| kTCCServiceCalendar | 日历 | 日程监控 |
| kTCCServiceCamera | 摄像头 | 间谍软件检测 |
| kTCCServiceMicrophone | 麦克风 | 窃听检测 |
| kTCCServiceScreenCapture | 屏幕录制 | 屏幕监控 |
| kTCCServiceSystemPolicyAllFiles | 全磁盘访问 | 可读取所有文件 → 最高风险 |
| kTCCServiceSystemPolicyDesktopFolder | 桌面文件夹 |
| kTCCServiceSystemPolicyDocumentsFolder | 文档文件夹 |
| kTCCServiceSystemPolicyDownloadsFolder | 下载文件夹 |
| kTCCServiceAppleEvents | Apple Event 自动化 | 应用间通信控制 |
| kTCCServiceLocation | 定位服务 | 位置追踪 |
| kTCCServicePostEvent | 发布按键事件 | CGEvent → 键盘注入 |
| kTCCServiceDeveloperTool | 开发者工具 | 调试权限（可被恶意利用） |

### 4.3 检测恶意 TCC 绕过

```bash
# 列出所有具有"全磁盘访问"权限的非标准应用
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT client FROM access WHERE service='kTCCServiceSystemPolicyAllFiles' AND auth_value=2" \
  | grep -v "com.apple"
```

---

## 五、Spotlight — mds 索引取证

### 5.1 Spotlight 架构

```
┌──────────┐    ┌──────────┐    ┌─────────────────┐
│ FSEvents │ →  │  mds     │ →  │ Spotlight Index  │
│ (事件源)  │    │ (守护进程) │    │ ~/.Spotlight-V100│
└──────────┘    └──────────┘    └─────────────────┘
```

### 5.2 mdfind 取证查询

```bash
# 按时间范围搜索所有被修改的文件
mdfind 'kMDItemFSContentChangeDate >= $time.today(-7)'

# 按文件类型搜索
mdfind 'kMDItemContentType == "public.shell-script"'

# 搜索包含特定关键词的所有文件
mdfind 'kMDItemTextContent == "password"'

# 搜索特定应用的文档
mdfind 'kMDItemContentType == "com.adobe.pdf"'

# 搜索下载文件夹中的可执行文件
mdfind 'kMDItemContentType == "public.unix-executable" && kMDItemFSSize < 1000000'

# ★ 恶意软件检测：搜索非应用目录中的可执行文件
mdfind 'kMDItemContentType == "public.unix-executable"'
  | grep -v "/Applications/" | grep -v "/System/" | grep -v "/usr/"
```

### 5.3 Spotlight 元数据提取

```bash
# 查看文件的所有 Spotlight 元数据
mdls /path/to/file

# 关键字段:
# kMDItemWhereFroms — 下载来源（被 Quarantine 交叉验证）
# kMDItemDownloadedDate — 下载日期
# kMDItemLastUsedDate — 最后使用日期（★ 真实用户交互时间）
# kMDItemUseCount — 使用次数
# kMDItemContentCreationDate — 内容创建日期
# kMDItemFSContentChangeDate — 内容修改日期
# kMDItemFSCreationDate — 文件创建日期
```

### 5.4 排查时间戳陷阱

```bash
# POSIX 时间戳 vs Apple 扩展元数据 vs Spotlight 时间戳
stat file.txt       # POSIX: Access/Modify/Change/Birth
mdls file.txt       # Spotlight: kMDItemLastUsedDate (真实使用)
xattr -l file.txt   # 扩展属性: com.apple.lastuseddate#PS
```

**取证教训**：POSIX `access_time` 可能在文件从未被打开的情况下被 Spotlight 索引触发更新。
真正的"用户使用时间"应在 `kMDItemLastUsedDate` 和 `com.apple.lastuseddate#PS` 扩展属性中查找。

---

## 六、knowledgeC — 用户行为数据库

### 6.1 数据库位置与内容

```
/private/var/db/CoreDuet/Knowledge/knowledgeC.db
```

记录用户活动的上下文流（stream）：

```sql
-- 列出所有数据流
SELECT DISTINCT ZSTREAMNAME FROM ZOBJECT;

-- 查询应用使用记录
SELECT 
    datetime(ZSTARTDATE + 978307200, 'unixepoch') as StartTime,
    datetime(ZENDDATE + 978307200, 'unixepoch') as EndTime,
    ZVALUESTRING as AppBundleID,
    ZSTREAMNAME as Stream
FROM ZOBJECT
WHERE ZSTREAMNAME == '/app/usage'
ORDER BY ZSTARTDATE DESC
LIMIT 50;
```

### 6.2 关键数据流

| Stream 名称 | 记录内容 | 取证用途 |
|------------|---------|---------|
| `/app/usage` | 应用使用（前台/后台） | 用户活动时间线 |
| `/app/install` | 应用安装事件 | 恶意软件安装时间 |
| `/device/isPluggedIn` | 充电事件 | 设备使用时间窗口 |
| `/device/isLocked` | 屏幕锁定/解锁 | 用户操作时间证明 |
| `/display/isBacklit` | 屏幕亮起/熄灭 | 设备活跃状态 |
| `/bluetooth/isConnected` | 蓝牙连接 | 外设连接历史 |
| `/wifi/connection` | WiFi 网络切换 | 用户移动轨迹 |
| `/media/nowPlaying` | 媒体播放 | 多媒体使用 |
| `/safari/profile` | Safari 使用统计 | 浏览器活动 |
| `/notification/usage` | 通知统计 | 应用通知频率 |

### 6.3 时间线重建

```bash
# mac_apt knowledgeC 插件
mac_apt --plugin KNOWLEDGEC -i /path/to/image --output knowledgeC.csv

# 手动查询
sqlite3 knowledgeC.db "SELECT 
    datetime(ZSTARTDATE+978307200,'unixepoch') as ts,
    ZVALUESTRING as value,
    ZSTREAMNAME as stream
FROM ZOBJECT
WHERE ZSTREAMNAME LIKE '/app/%'
ORDER BY ZSTARTDATE"
```

---

## 七、SFL2 — 共享文件列表

### 7.1 数据结构

SFL2（Shared File List v2）记录用户最近访问的应用、文档、服务器和主机：

```
~/Library/Application Support/com.apple.sharedfilelist/
├── com.apple.LSSharedFileList.ApplicationRecentDocuments/
├── com.apple.LSSharedFileList.FavoriteItems.sfl2
├── com.apple.LSSharedFileList.RecentApplications.sfl2
├── com.apple.LSSharedFileList.RecentDocuments.sfl2
├── com.apple.LSSharedFileList.RecentHosts.sfl2         ← 最近连接的服务器
├── com.apple.LSSharedFileList.RecentServers.sfl2       ← 最近挂载的共享
└── com.apple.LSSharedFileList.iCloudItems.sfl2
```

### 7.2 解析 SFL2

```bash
# 使用 plutil 查看（SFL2 本质是 binary plist）
plutil -p com.apple.LSSharedFileList.RecentDocuments.sfl2

# 提取文件路径
plutil -p com.apple.LSSharedFileList.RecentDocuments.sfl2 \
  | grep -E "(Name|URL)" | paste - -
```

### 7.3 取证价值

- **RecentApplications** — 用户/恶意软件曾经启动的应用
- **RecentHosts** — 连接的远程服务器（SMB/AFP/NFS 在内网移动的证据）
- **RecentServers** — 最近挂载的网络共享（数据泄露路径）
- **RecentDocuments** — 用户最近处理的文件
- **iCloudItems** — iCloud 同步的本地文件

---

## 八、BTM — 后台任务管理（macOS 13+）

### 8.1 BTM 原理

macOS Ventura+ 引入 BTM（Background Task Management）替代旧的 Login Items 系统。**所有持久化启动项需向 BTM 注册**，用户会收到"Login Items Added"通知。

```bash
# 导出 BTM 数据库
sfltool dumpbtm > btm_items.txt

# 过滤非 Apple 的持久化项
sfltool dumpbtm | grep -v "com.apple" | grep -v "com.google"

# BTM 数据库位置
~/Library/Application Support/com.apple.backgroundtaskmanagementagent/
└── backgrounditems.btm        ← BTM 数据库
```

### 8.2 BTM 覆盖范围

| BTM 覆盖 | BTM 不覆盖 |
|----------|-----------|
| ✅ LaunchAgents | ❌ Shell RC 文件 (.zshrc) |
| ✅ LaunchDaemons | ❌ Crontab |
| ✅ Login Items (新格式) | ❌ Dock 替换 |
| ✅ 旧 Login Items (迁移) | ❌ Emond (事件监控守护进程) |

### 8.3 BTM vs 旧 Login Items

```bash
# 旧 Login Items (macOS 12 及之前)
plutil -p ~/Library/Preferences/com.apple.loginitems.plist

# 新 BTM (macOS 13+)
sfltool dumpbtm

# 两者交叉验证 → 不同步 = BTM 被绕过 = 可疑
```

---

## 九、扩展属性 (Extended Attributes) 取证

### 9.1 关键 xattr 清单

```bash
# 列出所有扩展属性
xattr -l *

# 逐个查看
xattr -p com.apple.quarantine file                # 隔离信息
xattr -p com.apple.metadata:kMDItemWhereFroms file  # 下载来源
xattr -p com.apple.lastuseddate#PS file            # 最后使用时间
xattr -p com.apple.metadata:kMDItemDownloadedDate file  # 下载日期
xattr -p com.apple.metadata:kMDItemFinderComment file   # Finder 注释
xattr -p com.apple.metadata:com_apple_mail_dateReceived file  # 邮件接收日期
```

### 9.2 扩展属性中的下载来源

```bash
# kMDItemWhereFroms 是 binary plist，需解码
xattr -p com.apple.metadata:kMDItemWhereFroms suspicious.pdf \
  | xxd -r -p | plutil -p -
# [
#   "https://evil.com/payload.pdf",     ← 下载 URL
#   "https://www.google.com/search?q=..." ← 来源页（Referer）
# ]
```

---

## 十、Bundle 文件分析

### 10.1 .app Bundle 结构

macOS 应用以 Bundle 形式存在——本质是标准化的目录层次结构，封装了所有可执行代码和资源：

```
MyApp.app/
└── Contents/
    ├── Info.plist              ← 必需：应用元数据（名称、版本、ID、可执行文件）
    ├── MacOS/                  ← 主可执行文件
    │   └── MyApp               ← Mach-O 二进制或 shell 脚本
    ├── Resources/              ← 图片、nib、本地化资源
    ├── Frameworks/             ← 内嵌动态库
    ├── PlugIns/                ← 插件 Bundle
    ├── SharedSupport/          ← 额外支持文件
    ├── _CodeSignature/         ← 代码签名 blob
    │   └── CodeResources       ← 所有签名资源的哈希清单
    ├── PkgInfo                 ← 旧版包类型/签名标识
    └── version.plist           ← 构建版本信息
```

### 10.2 Info.plist 关键取证字段

| Key | 含义 | 取证价值 |
|------|------|------|
| `CFBundleExecutable` | 主可执行文件名 | **最重要** — 定义实际运行的二进制，排查首选 |
| `CFBundleIdentifier` | 反向 DNS ID | 交叉对比已知恶意软件 ID |
| `CFBundleName` / `CFBundleDisplayName` | 应用显示名 | 可能伪装成系统应用名称 |
| `CFBundleVersion` | 构建版本 | 识别存在漏洞的旧版本 |
| `CFBundleSignature` | 签名类型 | `'????'` → 未签名/开发者工具，恶意软件常见 |
| `LSUIElement` / `NSUIElement = true` | 隐藏运行 | **高风险** — 无 Dock 图标、无菜单栏；恶意软件/Agent 常用 |
| `NSAllowsArbitraryLoads = true` | ATS 禁用 | App Transport Security 关闭 → 可能用于 C2 通道 |
| `CFBundleURLTypes` | 自定义 URL Scheme | 用于 IPC 或持久化触发 |
| `NSSupportsAutomaticGraphicsSwitching` | 显卡切换 | 强制使用独立 GPU → 可能是挖矿恶意软件 |

```bash
# 解析 Info.plist
plutil -p MyApp.app/Contents/Info.plist

# 提取关键字段
plutil -p Info.plist | grep -E "CFBundleExecutable|CFBundleIdentifier|LSUIElement|NSAllowsArbitraryLoads"

# 批量扫描所有应用的隐藏运行标志
find /Applications -name "Info.plist" -exec sh -c '
  plutil -p "$1" 2>/dev/null | grep -q "LSUIElement.*true\|NSUIElement.*true" && echo "HIDDEN: $1"
' _ {} \;
```

### 10.3 代码签名验证

```bash
# 详细签名信息
codesign -dvvv --verbose=4 /Applications/Suspicious.app

# 深度递归验证 (含 Frameworks/PlugIns)
codesign --verify --deep --strict /Applications/Suspicious.app

# 提取 Entitlements
codesign -d --entitlements - /Applications/App.app/Contents/MacOS/App

# Gatekeeper 评估
spctl --assess --verbose /Applications/App.app
```

**签名红旗：**
- `CS_ADHOC` 标记 (临时签名，开发中常用但生产应用不应出现)
- `TeamIdentifier` 缺失 (无 Team ID = 无法公证)
- `get-task-allow` entitlement (允许调试，恶意软件可注入)
- `com.apple.security.cs.disable-executable-page-protection` (禁用代码签名页保护)
- `com.apple.security.cs.allow-unsigned-executable-memory` (允许未签名可执行内存)

### 10.4 其他 Bundle 类型

| Bundle 类型 | 扩展名 | 位置 | 取证关注点 |
|------|:--:|------|------|
| Application | `.app` | `/Applications`、`~/Applications` | 用户安装/恶意应用 |
| Framework | `.framework` | `/Library/Frameworks`、App 内嵌 | 库劫持、DYLD_INSERT |
| Kernel Extension | `.kext` | `/Library/Extensions` | Rootkit、内核 Rootkit |
| System Extension | `.systemextension` | `/Library/SystemExtensions` | 新版驱动框架 |
| Plug-in | `.bundle` / `.plugin` | 应用内 PlugIns/ | 浏览器扩展劫持 |
| Preference Pane | `.prefPane` | `/Library/PreferencePanes` | 系统设置持久化 |
| Quick Look | `.qlgenerator` | `/Library/QuickLook` | 预览劫持 |
| Spotlight | `.mdimporter` | `/Library/Spotlight` | 索引劫持 |

### 10.5 Mach-O 快速排查

```bash
# 识别文件类型
file MyApp.app/Contents/MacOS/MyApp

# 架构信息
lipo -info MyApp.app/Contents/MacOS/MyApp

# 动态库依赖 (检测过时/可疑库)
otool -L MyApp.app/Contents/MacOS/MyApp

# 加载命令中的签名信息
otool -l MyApp.app/Contents/MacOS/MyApp | grep -A5 CODE_SIGNATURE

# Mach-O 字符串提取 (过滤 ObjC/Swift 噪音)
strings MyApp.app/Contents/MacOS/MyApp | grep -iE "http|https|cmd|shell|exec|launch|plist"
```

---

## 十一、Plist 文件深度分析

### 11.1 Plist 格式与识别

Plist 是 macOS 的核心配置存储格式，相当于 Windows Registry：

| 格式 | 魔数/特征 | 出现场景 |
|------|------|------|
| **Binary (bplist)** | 头部 `bplist00` | macOS 10.4+ 默认格式，所有系统 plist |
| **XML** | `<?xml version="1.0"` + `<!DOCTYPE plist` | 较老的系统/手动创建的 plist |
| **JSON** | `{` 开头 | 少数现代应用、网络 API 配置 |
| **ASCII** (旧式) | NextSTEP 风格 | macOS 10.0 前，现已绝迹 |

```bash
# 检查 plist 格式
file /path/to/file.plist
xxd /path/to/file.plist | head -1   # bplist00 = binary

# 格式转换
plutil -convert xml1 file.plist -o file.xml     # binary → XML
plutil -convert binary1 file.xml -o file.plist  # XML → binary
plutil -convert json file.plist -o file.json    # → JSON
plutil -p file.plist                            # 直接人类可读输出 (推荐)
```

### 11.2 常见 Plist 取证位置

#### 用户活动与最近项

```bash
# 最近打开的应用/文件/服务器
plutil -p ~/Library/Preferences/com.apple.recentitems.plist

# 最近挂载的卷
plutil -p ~/Library/Preferences/com.apple.finder.plist | grep -i volume

# 最近 Safari 搜索
plutil -p ~/Library/Preferences/com.apple.Safari.plist | grep -i search

# 最近打开的文本文档
plutil -p ~/Library/Preferences/com.apple.TextEdit.LSSharedFileList.plist
```

#### 系统与网络配置

```bash
# WiFi 网络历史 (SSID + BSSID + 最后连接时间)
plutil -p /Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist

# 蓝牙配对设备
plutil -p ~/Library/Preferences/com.apple.Bluetooth.plist

# 计算机名、主机名
plutil -p /Library/Preferences/SystemConfiguration/preferences.plist

# 安装历史 (应用+版本+时间戳)
plutil -p /Library/Receipts/InstallHistory.plist

# 时区/区域设置
plutil -p ~/Library/Preferences/.GlobalPreferences.plist
```

#### 用户账户和安全

```bash
# 最后登录用户
plutil -p /Library/Preferences/com.apple.loginwindow.plist

# 用户账户信息 (UID, 创建时间, ShadowHash)
plutil -p /private/var/db/dslocal/nodes/Default/users/<user>.plist

# Gatekeeper 配置
plutil -p /var/db/SystemPolicyConfiguration/gk.db 2>/dev/null || \
  plutil -p /var/db/gkopaque.bundle/Contents/Resources/gk.db 2>/dev/null
```

#### Safari 浏览器

```bash
# Safari 书签
plutil -p ~/Library/Safari/Bookmarks.plist

# Safari 下载历史
plutil -p ~/Library/Safari/Downloads.plist

# 上次会话的标签页
plutil -p ~/Library/Safari/LastSession.plist

# 最近搜索
plutil -p ~/Library/Preferences/com.apple.Safari.plist | grep Recent
```

#### 持久化

```bash
# LaunchAgents
ls ~/Library/LaunchAgents/
plutil -p ~/Library/LaunchAgents/*.plist

# LaunchDaemons
ls /Library/LaunchDaemons/
plutil -p /Library/LaunchDaemons/*.plist

# Login Items
plutil -p ~/Library/Preferences/com.apple.loginitems.plist
```

### 11.3 跨平台解析 plist

```bash
# macOS/Linux: plutil (Built-in)
plutil -p file.plist

# Linux: libplist-utils
apt install libplist-utils
plistutil -i file.plist -o output.xml

# Python: biplist 库
pip install biplist
python3 -c "import biplist; print(biplist.readPlist('file.plist'))"

# 从磁盘镜像/内存提取 plist (按魔数 carving)
# 搜索 bplist00 头部:
xxd disk.dd | grep "6270 6c69 7374 3030"  # bplist00 的 hex
foremost -t plist -i disk.dd -o output/    # foremost carving
```

### 11.4 Plist 与时间线构建

```
常见 Plist 中的时间戳字段 (Mac Absolute Time = seconds since 2001-01-01):

plutil -p file.plist | grep -E "Date|Time|date|time"

# Mac Absolute Time → 人类可读:
python3 -c "from datetime import datetime; \
  print(datetime(2001,1,1).fromtimestamp(978307200 + MAC_ABSOLUTE_TIME))"
```

---

## 十二、DMG 磁盘映像取证

### 12.1 DMG 挂载历史

macOS 记录所有 DMG 挂载行为，可在多处取证：

```bash
# 1. Recent Items — 最近打开的 DMG
plutil -p ~/Library/Preferences/com.apple.recentitems.plist | grep -i dmg

# 2. DiskImages 偏好 — DMG 挂载历史 + 校验和缓存
plutil -p ~/Library/Preferences/com.apple.diskimages.plist

# 3. 最近 DMG 验证/检查记录
ls ~/Library/Preferences/com.apple.DiskUtility*
plutil -p ~/Library/Preferences/com.apple.DiskUtility.plist

# 4. 已挂载卷快照
plutil -p ~/Library/Preferences/com.apple.finder.plist | grep -i "FXConnect"

# 5. Unified Logs — DMG 挂载事件
log show --predicate 'eventMessage contains "hdiutil" AND eventMessage contains "mount"' --last 30d

# 6. knowledgeC 中的 DMG 挂载事件
# ZSTREAMNAME 包含 /diskImage/
```

### 12.2 DMG 取证关键信息

```bash
# DMG 元信息
hdiutil imageinfo suspicious.dmg

# 提取信息:
# - 格式 (UDIF/UDZO/UDBZ/ULFO/SPARSE)
# - 加密状态 (AES-128/AES-256)
# - 压缩方式 (zlib/bzip2/LZFSE)
# - 分区方案 (GPT/APM)
# - 校验和 (CRC32/MD5/SHA-256)
# - 创建时间

# 验证 DMG 签名
codesign -dvvv suspicious.dmg

# 提取 DMG 内容 (不挂载)
hdiutil attach -noverify -nomount suspicious.dmg
diskutil list  # 查看 /dev/disk4s1 等分区
```

### 12.3 DMG Shadow 文件

Shadow 文件记录对只读 DMG 的写入缓存，含用户修改痕迹：

```
原始 DMG (只读)
    + Shadow File (~/Library/Application Support/ShadowFile)
        = 用户看到的内容 (DMG + Shadow 叠加)

取证: 只读 DMG + Shadow → 恢复用户修改的文件
```

```bash
# 查找残留 Shadow 文件
find ~/Library -name "*.shadow" 2>/dev/null
find ~/Library -name "*.shadowfile" 2>/dev/null

# 挂载 DMG + Shadow (恢复用户视图)
hdiutil attach original.dmg -shadow shadow_file.shadow
```

### 12.4 Sparse Bundle / Sparse Image 取证

```bash
# Sparse Bundle (macOS 10.5+) — APFS 卷的 band 方式存储
# 位于 *.sparsebundle/bands/ 目录
ls ~/Library/Application\ Support/*.sparsebundle/

# Plist 信息
plutil -p *.sparsebundle/Info.plist
plutil -p *.sparsebundle/token

# Sparse Image (*.sparseimage) — 单个文件
hdiutil imageinfo file.sparseimage
```

### 12.5 加密 DMG 检测

```bash
# 快速检测 DMG 是否加密
xxd suspicious.dmg | head -5
# 加密 DMG: 无可见分区表、随机数据
# 未加密 DMG: 可见 "HFS+" 或 GPT 头

# 检测 DMG 加密算法
hdiutil imageinfo suspicious.dmg | grep -A5 Encryption
# CEncryptedEncoding → AES-128
# UDIF-encrypted → AES-256

# 暴力破解 (hashcat mode 6200: DMG AES-256)
# 先用 dmg2john 提取哈希
dmg2john encrypted.dmg > hash.txt
hashcat -m 6200 hash.txt wordlist.txt
```

---

## 十三、Keychain 钥匙串取证

### 13.1 三种钥匙串类型

| 类型 | 位置 | 内容 | 解密密钥 |
|------|------|------|------|
| **Login Keychain** | `~/Library/Keychains/login.keychain-db` | 用户密码、证书、安全备注 | 用户登录密码 |
| **Local Items (iCloud)** | `~/Library/Keychains/<UUID>/` | iCloud 同步的密码/证书/备注 | iCloud 安全码 (PBKDF2, ~2s/attempt) |
| **System Keychain** | `/Library/Keychains/System.keychain` | WiFi 密码、系统证书 | 系统密钥 |

### 13.2 Keychain 文件结构

```
~/Library/Keychains/
├── login.keychain-db           ← Login Keychain (SQLite 格式)
├── <UUID>/                     ← Local Items (iCloud Keychain)
│   ├── keychain-2.db           ← 加密记录 (SQLite)
│   └── user.kb                 ← 密钥包 (keybag)
├── metadata.keychain-db        ← Keychain 元数据
└── login_renamed_*.keychain-db ← 重命名的旧 Keychain (已废弃/被替换)
```

### 13.3 Keychain 取证提取

```bash
# 方法1: security dump (系统内置)
security dump-keychain -d ~/Library/Keychains/login.keychain-db

# 提取所有密码 (交互式，需输入密码)
security dump-keychain ~/Library/Keychains/login.keychain-db

# 查找证书
security find-certificate -a -p ~/Library/Keychains/login.keychain-db > certs.pem

# 导出特定服务的密码
security find-internet-password -s "example.com" -w ~/Library/Keychains/login.keychain-db
```

```bash
# 方法2: 内存攻击 → 从 securityd 进程提取 master key
# (macOS 15.3 前适用的 CVE; 15.3+ 已修复 gcore 权限)
# 获取 securityd PID → gcore dump → 提取 key
```

```bash
# 方法3: mac_apt keychain 插件
mac_apt --plugin KEYCHAIN -i /path/to/image
```

### 13.4 安全备注 (Secure Notes)

安全备注是 Keychain Access 中用户手动保存的敏感文本——取证金矿：

```bash
# 提取所有安全备注 (需先解锁 keychain)
security dump-keychain -d ~/Library/Keychains/login.keychain-db | \
  grep -A20 "class: \"genp\"" | grep -E "svce|data|acct"
```

**常见安全备注内容：**
- 恢复密钥 / 种子短语
- 加密密码提示
- 银行账户/信用卡信息
- 应用序列号/注册码
- API 密钥

### 13.5 iCloud Keychain 解密

```
解密顺序:
1. 从最薄弱设备入手 (pre-T2 Mac / 旧 iPhone / iTunes 备份)
2. 解密 Local Items keychain → 获得 decrypted-keychain.plist
3. 使用 decrypted-keychain.plist 解锁关联设备 APFS 卷
   (即使对方是 T2/M-chip Mac!)
4. 交叉解锁: 一个 iCloud 账户 = 所有关联设备的钥匙串互相可解锁

密码破解性能:
- login.keychain → hashcat mode 23100, GPU ~1.2M H/s
- user.kb (Local Items) → PBKDF2, <10 H/s (不可 GPU 加速)
```

### 13.6 检测恶意 Keychain 访问

```bash
# Elastic 检测规则: security dump-keychain 进程执行
# ProcessName == "security" AND ProcessArguments contains "dump-keychain -d"

# Unified Logs 取证
log show --predicate 'process == "security" AND eventMessage contains "keychain"' --last 30d

# 检查异常 keychain 访问时间
ls -la ~/Library/Keychains/*.keychain-db
stat ~/Library/Keychains/login.keychain-db  # 注意访问/修改时间是否异常
```

---

## 十四、废纸篓取证

### 14.1 废纸篓目录结构

```
每用户废纸篓:
~/.Trash/                  ← 当前用户的废纸篓文件
~/.Trash/.DS_Store         ← ★ 记录已删除文件的原始路径和文件名

外部/网络卷废纸篓:
/Volumes/<name>/.Trashes/  ← 每个外部卷独立的废纸篓
/Volumes/<name>/.Trashes/<UID>/  ← 按 UID 隔离

系统 API 废纸篓:
~/.Trash/  (通过 NSFileManager/FinderKit API 操作)
```

### 14.2 .DS_Store 中的废纸篓元数据 — 取证金矿

`.DS_Store` 文件中的 `ptbN` 和 `ptbL` 记录是 macOS 能够"放回原处"的关键：

```
字段含义:
ptbN  →  Put Back Name   (原始文件名)
ptbL  →  Put Back Location (原始完整路径)

即使废纸篓已清空，.DS_Store 中仍可能保留历史条目 (直到系统重启)
```

```bash
# 方法1: 十六进制直接查看
xxd ~/.Trash/.DS_Store | grep -B2 -A2 "ptb"

# 方法2: strings 提取 (需 GNU strings 以支持 16-bit 字符)
brew install binutils  # 安装 GNU strings
gstrings -a -eb ~/.Trash/.DS_Store  # -eb = big-endian 16-bit decode

# 方法3: DSStoreParser (Python)
git clone https://github.com/nicoleibrahim/DSStoreParser
python DSStoreParser.py -i ~/.Trash/.DS_Store -o trash_metadata.csv

# 方法4: mac_apt DSStore 插件
mac_apt --plugin DS_STORE -i /path/to/image
```

### 14.3 废纸篓中的文件信息

```bash
# 列出废纸篓所有文件及其属性
ls -laR ~/.Trash/

# 提取文件的扩展属性 (可能含 Quarantine/下载来源)
xattr -lr ~/.Trash/*

# 查看文件的 Spotlight 元数据
mdls ~/.Trash/suspicious_file.pdf

# 检查文件创建时间 vs 放入废纸篓时间
stat ~/.Trash/suspicious_file.pdf
```

### 14.4 废纸篓取证注意事项

```
□ 1. 通过 rm 命令删除的文件 → 不经过废纸篓, 无 .DS_Store 记录
□ 2. 通过 Finder 删除的文件 → 生成 .DS_Store 的 ptbN/ptbL 条目
□ 3. 系统重启会清空历史 ptb 条目 (仅保留当前废纸篓内的文件)
□ 4. 外部卷的废纸篓在 /.Trashes/<UID>/ 下, 独立于系统卷
□ 5. APFS 快照可能保留废纸篓清空前的状态
□ 6. 废纸篓清空后: .DS_Store 的 ptb 条目不立即消失 (缓存行为)
□ 7. 用户可能手动删除 .DS_Store → 丢失废纸篓元数据
```

```bash
# 遍历全部外部卷废纸篓
find /Volumes -name ".Trashes" -type d 2>/dev/null
find /Volumes -name ".DS_Store" -path "*Trash*" 2>/dev/null

# 用 APFS 快照恢复已清空的废纸篓
tmutil listlocalsnapshots /  # 列出本地快照
# 挂载快照 → 浏览当时的 ~/.Trash/
```

---

## 十五、内核扩展与 System Extensions 分析

### 15.1 Kext vs System Extension

| 维度 | Kernel Extension (kext) | System Extension (sysex) |
|------|------|------|
| **引入** | macOS 10.0 | macOS 10.15+ (Catalina) |
| **运行层** | 内核空间 (Ring 0) | 用户空间 (Ring 3) |
| **安全性** | 可访问全部内核内存 | 沙盒化、受 Entitlements 限制 |
| **路径** | `/Library/Extensions/` | `/Library/SystemExtensions/` |
| **加载工具** | `kextload` / `kextutil` | `systemextensionsctl` |
| **状态 (2025)** | **已弃用** — Apple Silicon 需降低安全策略 | 标准推荐 |
| **风险等级** | ★★★★★ Rootkit 级 | ★★★ 高权限进程 |

### 15.2 Kext 取证命令

```bash
# 查看已加载的第三方 kext
kextstat | grep -v com.apple
# Index Refs Address    Size       Wired      Name (Version) UUID <Linked Against>
#   45    0 0xffffff... 0xc000     0xc000     com.example.kext (1.0) UUID...

# 内核扩展集合信息
kmutil showloaded                   # 显示所有加载的内核扩展 (11+)
kmutil inspect                      # 检查 kext collection 结构
kmutil dumpstate                    # 导出 kernelmanagerd 调试状态
kmutil log                          # 内核管理子系统日志
kmutil check                        # 验证 kext collection 一致性

# 查找非标准路径的 kext
find / -name "*.kext" -not -path "/System/*" -not -path "/Library/Extensions/*" 2>/dev/null

# 查看 kext 签名
codesign -dvvv /Library/Extensions/suspicious.kext

# 查看 kext 的 Info.plist
plutil -p /Library/Extensions/suspicious.kext/Contents/Info.plist
```

### 15.3 System Extensions 取证

```bash
# 列出所有 System Extensions
systemextensionsctl list

# 输出格式:
# --- com.apple.system_extension.endpoint_security
# enabled active  teamID  bundleID         version  name  category
# *       *       XXXX    com.app.agent    1.0      App   endpointSecurity

# 详细 System Extension 信息
systemextensionsctl list -d

# 查看安装/卸载日志
log show --predicate 'subsystem == "com.apple.sysextd" OR process == "systemextensionsctl"' --last 7d
```

### 15.4 恶意内核扩展检测

```bash
# 1. 可疑 kext 指标:
# - kextstat 中出现非 Apple、非知名开发商的 bundle ID
# - Refs=0 (无关联硬件, 可能是独立 Rootkit)
# - kext 文件修改时间早于 OS 版本 → 过期/未更新 → 可能含已知漏洞
# - kext 位于 /tmp 或用户可写目录
# - 签名状态: unsigned / ad-hoc / 无效签名

# 2. 检查 kextload 执行历史
log show --predicate 'process == "kextload" OR process == "kextutil"' --last 30d

# 3. 检查被拒绝的 kext 加载
log show --predicate 'eventMessage contains "kernel extension blocked"' --last 30d
# 大量拒绝 → 可能持续尝试加载恶意 kext

# 4. Unified Logs 中的 kext 事件
log show --predicate 'subsystem == "com.apple.kernel" AND eventMessage contains "kext"' --last 7d
```

### 15.5 Apple Silicon 内核扩展特殊限制

```
Apple Silicon (M1/M2/M3/M4) 加载第三方 kext 要求:
1. 启动安全性实用工具 → 降低安全策略 → "允许内核扩展"
2. 需要重启并授权 (类似于 SIP 降低)
3. 每次内核扩展更新/新增都需重新授权

取证: 如果处于 "降低安全策略" 状态 → 可能是恶意软件已安装 kext
检测: system_profiler SPSoftwareDataType | grep "Kernel Extensions"
```

### 15.6 内存取证中的内核扩展

```bash
# Volatility 3 macOS 插件
vol3 -f memory.raw mac.lsmod       # 已加载内核模块 (含 kext)
vol3 -f memory.raw mac.kextstat    # kext 详情 (地址/大小/引用计数)

# 关注点:
# - 非标准 bundle ID 的 kext
# - 基地址在非标准内核内存区域
# - Reference count = 0 (实际不可卸载 = 隐藏功能)
```

### 15.7 持久化检测中的内核扩展

```bash
# 一键 Kext/SystemExtension 检测
echo "=== Kernel Extensions ==="
kextstat | grep -v com.apple
echo "=== System Extensions ==="
systemextensionsctl list
echo "=== Kext Collections ==="
kmutil inspect 2>/dev/null | grep -v "com.apple"

# SIP 状态 (SIP 关闭 = kext 可加载)
csrutil status

# Apple Silicon 安全策略
# 在 Recovery 中: csrutil authenticated-root status
```

---

## 十六、恶意软件持久化检测清单

```
[ ] LaunchAgents ~/Library/LaunchAgents/
[ ] LaunchDaemons /Library/LaunchDaemons/
[ ] BTM sfltool dumpbtm
[ ] Login Items com.apple.loginitems.plist
[ ] Shell RC ~/.zshrc, ~/.bashrc, ~/.zprofile, ~/.bash_profile
[ ] Cron /usr/lib/cron/tabs/
[ ] Emond /etc/emond.d/
[ ] Periodic Scripts /etc/periodic/
[ ] Dock 异常项 ~/Library/Application Support/Dock/
[ ] 浏览器扩展 com.apple.Safari.Extensions/
[ ] 内核扩展 /Library/Extensions/ + kextstat
[ ] System Extensions systemextensionsctl list
[ ] Profiles (MDM) /var/db/ConfigurationProfiles/
[ ] Bundle 隐藏应用 LSUIElement=true (Info.plist 扫描)
[ ] 定时任务 (Timed) /etc/periodic/
[ ] Emond 规则 /etc/emond.d/rules/
[ ] Manifests (ManagedClient) /Library/Managed Preferences/
```

```bash
# 一键持久化检测脚本 (增强版)
echo "=== LaunchAgents ==="; ls -la ~/Library/LaunchAgents/ 2>/dev/null
echo "=== LaunchDaemons ==="; ls -la /Library/LaunchDaemons/ 2>/dev/null
echo "=== BTM ==="; sfltool dumpbtm 2>/dev/null | grep -v "com.apple"
echo "=== Login Items ==="; plutil -p ~/Library/Preferences/com.apple.loginitems.plist 2>/dev/null
echo "=== Shell RC ==="; ls -la ~/.*shrc ~/.*profile 2>/dev/null
echo "=== Crontabs ==="; ls -la /usr/lib/cron/tabs/ 2>/dev/null
echo "=== KEXT ==="; kextstat 2>/dev/null | grep -v com.apple
echo "=== System Extensions ==="; systemextensionsctl list 2>/dev/null
echo "=== SIP Status ==="; csrutil status 2>/dev/null
echo "=== Hidden Apps (LSUIElement) ==="; find /Applications ~/Applications -name "Info.plist" -exec sh -c 'plutil -p "$1" 2>/dev/null | grep -q "LSUIElement.*true" && echo "  HIDDEN: $1"' _ {} \; 2>/dev/null
```

---

## 相关页面

- [[macOS取证框架|macOS 取证框架]] — 安全模型/采集方法/文件系统布局
- [[macOS应用分析深度指南|macOS 应用分析深度指南]] — Safari/Chrome/Mail/Messages/Notes 应用痕迹
- [[macOS日志体系深度指南|macOS 日志体系深度指南]] — Unified Logging / sysdiagnose / 崩溃日志
- [[macOS内存取证深度指南|macOS 内存取证深度指南]]
- [[macOS文件系统取证深度指南|macOS 文件系统取证深度指南]]
- [[03-技术体系/03.1-存储介质与文件系统/APFS文件系统|APFS 文件系统]]
