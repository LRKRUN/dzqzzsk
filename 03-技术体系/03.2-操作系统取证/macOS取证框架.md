---
tags: [技术体系, 操作系统, macOS, 取证框架]
category: 操作系统取证
aliases: [macOS Forensics, Mac取证, macOS取证基础]
related: [APFS文件系统, macOS文件系统取证深度指南, macOS内存取证深度指南, macOS特定痕迹深度指南, macOS应用分析深度指南, macOS日志体系深度指南, 全盘加密对抗]
---

# macOS 取证框架

本页是 macOS 取证的知识入口与基础框架。涵盖了安全模型、文件系统布局、Apple Silicon 采集方法、取证数据源全景、取证实务流程和工具生态。各子主题的深度内容分流到对应专题页面。

---

## 一、macOS 安全模型（取证前置知识）

macOS 构建了一套硬件到软件的纵深安全体系，直接影响取证可行性和数据获取范围。

### 1.1 层次架构

```
┌──────────────────────────────────────────┐
│  Gatekeeper / XProtect / MRT             │  ← 应用安全层
├──────────────────────────────────────────┤
│  SIP (System Integrity Protection)       │  ← OS 完整性层
├──────────────────────────────────────────┤
│  TCC (Transparency Consent & Control)    │  ← 隐私控制层
├──────────────────────────────────────────┤
│  FileVault 2 (AES-XTS-256)              │  ← 数据加密层
├──────────────────────────────────────────┤
│  Secure Enclave / T2 / Apple Silicon     │  ← 硬件安全层
└──────────────────────────────────────────┘
```

### 1.2 SIP（系统完整性保护）

- 限制 root 用户修改受保护的系统位置（`/System/`, `/usr/`（部分）, `/bin/`, `/sbin/`）
- macOS 11+ 系统卷（SSV）被加密签名并挂载为只读 → 启动时验证完整性 → 任何篡改阻止系统启动
- 通过 `csrutil status` 查看 SIP 状态
- **取证影响**：即使获得 root 权限，也无法直接修改系统文件来植入持久化或隐藏痕迹（除非关闭 SIP → 需物理访问+重启到 Recovery）

### 1.3 T2 / Apple Silicon / Secure Enclave

| 特性 | Intel + T2 芯片 | Apple Silicon (M1-M4) |
|------|:---:|:---:|
| 存储控制器 | T2 桥接 SSD | 内置于 SoC |
| 硬件加密 | SSD 控制器内置 AES | 存储控制器内置 AES |
| 密钥管理 | T2 Secure Enclave | Secure Enclave (SoC 内) |
| 硬件 UID | 每设备唯一，熔断写入 | 每设备唯一，熔断写入 |
| 无密码采集 | ❌ 不可行 | ❌ 不可行 |
| Target Disk Mode | ✅ 支持 | ❌ 已移除（Share Disk Mode 替代） |
| 物理拆盘读取 | ❌ 加密绑定硬件 | ❌ 加密绑定 SoC |

**核心原则**：无论 FileVault 是否启用，T2/Apple Silicon Mac 内部存储始终由硬件 UID 加密。没有管理员密码或恢复密钥，数据实质不可读取。

### 1.4 Gatekeeper / XProtect / MRT

| 机制 | 功能 | 取证数据源 |
|------|------|-----------|
| **Gatekeeper** | 验证应用签名+公证状态，阻止未签名/恶意应用启动 | `/var/db/SystemPolicyConfiguration/` |
| **XProtect** | Apple 推送的 YARA 规则，检测已知恶意软件 | `/Library/Apple/System/Library/CoreServices/XProtect.bundle/` |
| **MRT** (Malware Removal Tool) | 自动移除已知恶意软件，留下清除日志 | `/Library/Apple/System/Library/CoreServices/MRT.app/` |
| **Remediator** (macOS 12.3+) | 新一代恶意软件扫描引擎 | `/var/db/remediator/` |

---

## 二、macOS 文件系统布局

### 2.1 系统卷与数据卷分离（macOS 11+）

```
APFS Container
├── Macintosh HD          ← SSV (Signed System Volume) — 加密签名，只读
│   ├── /System/
│   ├── /Applications (系统应用)
│   └── /usr/
└── Macintosh HD - Data   ← Data Volume — 用户数据，可写
    ├── /Users/
    ├── /Applications (用户安装应用)
    ├── /Library/
    ├── /private/
    └── /usr/local/
```

从用户视角，两个卷通过 **firmlink** 透明合并为统一的文件系统视图。

### 2.2 取证关键目录

```bash
# 用户数据核心
/Users/<username>/
├── Library/                    # 用户库（默认隐藏，Finder → 按住 Option 键进入）
│   ├── Application Support/    # 应用数据（SQLite/plist/缓存）
│   ├── Preferences/            # 应用偏好配置（plist）
│   ├── Caches/                 # 应用缓存
│   ├── Safari/                 # Safari 浏览器数据
│   ├── Mail/                   # 邮件数据
│   ├── Messages/               # 信息 (chat.db)
│   ├── Containers/             # 沙盒应用容器
│   ├── Group Containers/       # App Group 共享容器
│   ├── LaunchAgents/           # 用户级持久化
│   ├── Keychains/              # 用户钥匙串
│   ├── Accounts/               # 在线账户配置
│   └── Logs/                   # 应用日志
├── .bash_history / .zsh_history   # Shell 历史
├── .ssh/                       # SSH 密钥
├── Desktop/                    # 桌面文件
├── Documents/                  # 文档
└── Downloads/                  # 下载文件

# 系统级数据
/Library/
├── LaunchDaemons/              # 系统级持久化
├── LaunchAgents/               # 全局用户级持久化
├── Logs/                       # 系统级日志
│   └── DiagnosticReports/      # 崩溃报告 (.crash/.diag)
├── Apple/                      # XProtect/MRT
└── Extensions/                 # 内核扩展（已废弃但残留）

/private/
├── var/
│   ├── db/                     # 系统数据库
│   │   ├── diagnostics/        # Unified Logging (oslog tracev3)
│   │   ├── CoreDuet/Knowledge/ # knowledgeC.db
│   │   └── spindump/           # spindump 进程采样
│   └── vm/                     # swap + sleepimage
│       ├── sleepimage          # 睡眠映像（可能含解密数据）
│       └── swapfile*           # 内存交换文件
└── tmp/
```

### 2.3 文件系统事件记录

- **FSEvents** (`/.fseventsd/`) — 每个卷根目录下，记录文件系统变更事件日志（创建/修改/删除/重命名）
- **APFS 快照** — macOS 更新前自动创建 + Time Machine 本地快照，保留文件系统历史状态
- 详见 [[macOS特定痕迹深度指南#FSEvents|FSEvents 深度分析]]

---

## 三、系统基本信息获取

| 调查问题 | 查看位置 / 方法 |
|----------|---------------|
| macOS 版本 | `/System/Library/CoreServices/SystemVersion.plist` 或 `sw_vers` |
| 系统安装日期 | 根目录 `/` 的 creation_time (APFS) 或 `ls -la /var/db/.AppleSetupDone` |
| 主机名 | `scutil --get ComputerName` / `scutil --get LocalHostName` |
| 时区 | `/etc/localtime` → 符号链接到 `/usr/share/zoneinfo/...` |
| 最后启动时间 | `last reboot`（读取 `/var/log/wtmp`）/ `uptime` |
| 已安装应用 | `/Applications/`, `/System/Applications/`, `~/Applications/` + Spotlight 索引 |
| 用户列表 | `dscl . list /Users` / `/var/db/dslocal/nodes/Default/users/` |
| 网络配置 | `networksetup -listallhardwareports` / `/Library/Preferences/SystemConfiguration/preferences.plist` |
| 系统完整性 | `csrutil status` (SIP) / `fdesetup status` (FileVault) |

---

## 四、关键数据文件格式

### 4.1 Plist 文件

macOS 大量使用 Property List 文件（.plist）存储配置和状态。XML 或 Binary 格式。

```bash
# 转换 binary plist 为可读格式
plutil -p file.plist
plutil -convert xml1 file.plist -o output.plist
```

**高频取证 Plist**：

| Plist | 取证价值 |
|-------|---------|
| `com.apple.LaunchServices.QuarantineEventsV2` | 所有下载文件的来源 URL、时间、打开状态 |
| `com.apple.finder.plist` | FXRecentFolders, 挂载点历史 |
| `com.apple.recentitems.plist` | 最近文件/应用/服务器 |
| `com.apple.airport.preferences.plist` | WiFi SSID 连接历史及密码 |
| `com.apple.sidebarlists.plist` | Finder 侧边栏共享设备 |
| `com.apple.Bluetooth.plist` | 配对蓝牙设备列表 |
| `com.apple.universalaccessAuthWarning.plist` | 辅助功能权限授权的应用 |

### 4.2 SQLite 数据库

macOS 用 SQLite 存储大量结构化数据：

| 数据库 | 位置 | 内容 |
|--------|------|------|
| knowledgeC | `/private/var/db/CoreDuet/Knowledge/knowledgeC.db` | 用户活动聚合（应用使用/设备连接/充电等） |
| TCC | `/Library/Application Support/com.apple.TCC/TCC.db` | 隐私权限授权记录 |
| 邮件索引 | `~/Library/Mail/V*/MailData/Envelope Index` | 邮件元数据 |
| iMessage | `~/Library/Messages/chat.db` | iMessage 消息历史 |
| Safari 历史 | `~/Library/Safari/History.db` | 浏览历史 |
| Notes | `~/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite` | 备忘录 |
| 通知 | `$(getconf DARWIN_USER_DIR)/com.apple.notificationcenter/` | 通知历史 |
| Spotlight | `~/.Spotlight-V100/Store-V*/` | 文件内容索引与元数据 |
| 账户信息 | `~/Library/Accounts/Accounts4.sqlite` | iCloud/Google/Exchange 在线账户 |

### 4.3 扩展属性 (Extended Attributes)

macOS 通过扩展属性存储超出标准 POSIX 属性的额外元数据：

```bash
# 查看所有扩展属性
xattr -l /path/to/file

# 关键扩展属性:
# com.apple.quarantine — 文件隔离标记（下载时间/来源应用/UUID）
# com.apple.metadata:kMDItemWhereFroms — 下载源 URL（binary plist）
# com.apple.lastuseddate#PS — 文件真正最后使用时间（Finder 跟踪）
# com.apple.metadata:kMDItemDownloadedDate — 文件下载日期
```

---

## 五、Apple Silicon / T2 取证采集

### 5.1 采集方法对比

| 方法 | 适用芯片 | 要求 | 获取范围 | 缺陷 |
|------|---------|------|---------|------|
| **MacQuisition** (Cellebrite) | T2/M1-M3 | 管理员密码或恢复密钥 | 完整 APFS 镜像 (AFF4) | 商业闭源 |
| **RECON ITR** (SUMURI) | T2/M1-M4 | 管理员密码或恢复密钥 | 容器/卷级逻辑镜像 (DMG) | 商业闭源 |
| **Digital Collector** (Cellebrite) | Intel/T2/M1-M3 | 凭证/端点推送 | 逻辑采集+实时监控 | SaaS |
| **Target Disk Mode** | Intel Mac (T2 可行) | 物理连接 | 完整磁盘（文件级） | 不支持 Apple Silicon |
| **Share Disk Mode** | Apple Silicon | 物理连接 (USB-C) | SMB 共享文件级 | 仅文件级，非块级 |
| **macOS Recovery** | 全部 | 物理访问 | 命令行工具（diskutil/csrutil） | 需手动操作 |

### 5.2 RECON ITR v26 (2025) 核心特性

- 2025 年完全重写为 Apple Silicon 原生架构
- 无需进入 Recovery 模式修改安全策略即可启动取证环境
- 支持 Container Disk 和 Data Volume 逻辑镜像采集
- 自动 FileVault 解密（需密码/恢复密钥）
- 镜像格式推荐 **DMG**（保留 Apple 扩展元数据），E01/Ex01 因逆解析 APFS 不完整已不推荐

### 5.3 取证实务流程

```
1. 现场获取密码/恢复密钥（最关键一步 — 无凭证=无法采集）
   ├── 管理员密码 → FileVault 自动解锁
   ├── FileVault 恢复密钥 → Recovery 模式下解锁
   └── iCloud 凭证 → 可能包含恢复密钥

2. 选择采集策略
   ├── 逻辑镜像 (Logical) — 推荐：取 Data Volume，保留扩展属性
   ├── 容器镜像 (Container) — 含所有卷和快照
   └── 实时采集 (Live) — 系统运行时获取（保留内存数据）

3. 镜像制作
   ├── RECON ITR → 制作 DMG 镜像
   ├── diskutil → APFS 只读挂载源盘 → rsync/ASR 复制
   └── dd/hdiutil → 块级克隆（仅 Intel Mac 全盘）

4. 哈希校验 → SHA256 + 证据链记录

5. 只读挂载分析
   └── hdiutil attach -readonly image.dmg
```

---

## 六、用户活动痕迹速查

| 痕迹 | 位置 / 命令 |
|------|-----------|
| Zsh/Bash 历史 | `~/.zsh_history`, `~/.bash_history` |
| 最近文件 | `~/Library/Preferences/com.apple.recentitems.plist` |
| SFL2 最近项目 | `~/Library/Application Support/com.apple.sharedfilelist/` |
| 下载文件来源 | `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` |
| 挂载的卷 | `/Volumes/`, `~/Library/Preferences/com.apple.finder.plist` (FXDesktopVolumePositions) |
| iOS 备份记录 | `~/Library/Application Support/MobileSync/Backup/` |
| 屏幕截图 | `~/Desktop/` 或 `~/Pictures/` PNG 文件（命名含时间戳） |
| Spotlight 搜索 | `mdfind "search query"` |
| WiFi 连接 | `com.apple.airport.preferences.plist` + `networksetup -listpreferredwirelessnetworks en0` |
| 蓝牙连接 | `com.apple.Bluetooth.plist` (PairedDevices) |
| USB 设备 | `system_profiler SPUSBDataType` |
| 应用崩溃 | `~/Library/Logs/DiagnosticReports/` |

---

## 七、持久化机制

### 7.1 Launchd 体系（已替代 cron/at）

```
优先级（高→低）:
1. ~/Library/LaunchAgents/          ← 用户级（恶意软件最爱）
2. /Library/LaunchDaemons/          ← 系统级守护进程
3. /Library/LaunchAgents/           ← 全局用户代理
4. /System/Library/LaunchAgents/    ← SIP 保护的系统内置（不可篡改）
5. /System/Library/LaunchDaemons/   ← SIP 保护的系统守护进程（不可篡改）
```

```bash
# 枚举所有生效的 Launchd 服务
launchctl list

# 检查可疑 LaunchAgent plist
plutil -p ~/Library/LaunchAgents/*.plist
```

### 7.2 launchd plist 关键字段

```xml
<key>Label</key><string>com.example.agent</string>
<key>ProgramArguments</key><array><string>/path/to/binary</string></array>
<key>RunAtLoad</key><true/>              <!-- 加载时立即运行 -->
<key>KeepAlive</key><true/>              <!-- 持续运行（崩溃后自动重启） -->
<key>WatchPaths</key>                    <!-- ★ 文件变更触发 -->
<key>StartInterval</key><integer>3600</integer> <!-- 定时触发（秒） -->
```

### 7.3 其他持久化机制

| 机制 | 位置 | BTM 覆盖 |
|------|------|:---:|
| Login Items | `backgrounditems.btm` (macOS 13+) | ✅ |
| 旧 Login Items | `com.apple.loginitems.plist` | ❌ |
| Shell RC 文件 | `~/.zshrc`, `~/.bashrc`, `~/.zprofile` | ❌ |
| Crontab | `/usr/lib/cron/tabs/` | ❌ |
| Dock 替换攻击 | `~/Library/Application Support/Dock/` | 部分 |
| 周期性脚本 | `/etc/periodic/` (daily/weekly/monthly) | ❌ |
| Emond | `/etc/emond.d/` (事件监控守护进程) | ❌ |

```bash
# BTM 枚举（macOS 13+）
sfltool dumpbtm

# 检测新 BTM 中的异常持久化
sfltool dumpbtm | grep -v "com.apple"
```

---

## 八、取证实务工具矩阵

### 8.1 开源工具

| 工具 | 用途 | 维护状态 |
|------|------|---------|
| **mac_apt** | macOS/iOS 取证 artifact 自动解析（40+ 插件） | ✅ 2025.1 更新 |
| **APOLLO** | 跨平台 Pattern of Life 关联分析 | ✅ 2025.6 更新 |
| **KnockKnock** | 持久化软件检测（LaunchAgent/Daemon/Login Item/Ke ext/浏览器扩展） | ✅ Objective-See 维护 |
| **Sloth** | 进程详尽信息查看（网络连接/加载的库/文件句柄） | ✅ |
| **Santa** | 二进制文件白名单/黑名单执行控制 | ✅ |
| **Oversight** | 摄像头/麦克风访问监控 | ✅ |
| **ReiKey** | 键盘事件拦截检测（潜在的键盘记录器） | ✅ |
| **RansomWhere** | 勒索软件行为检测 | ✅ |
| **KextViewr** | KEXT 查看（已过时但历史分析有用） | ✅ |
| **HackBrowserData** | 20+ 浏览器数据解密（密码/Cookie/历史） | ✅ 活跃 |
| **Mac-Triage** | 自动化 macOS 应急响应数据采集 | ✅ |
| **go-apfs** | 跨平台 APFS 开源解析器（2025 新工具） | ✅ 活跃 |
| **FSEventsParser** | FSEvents 日志解析 | ✅ |

### 8.2 商业工具

| 工具 | 适用场景 | 关键能力 |
|------|---------|---------|
| **SUMURI RECON** (ITR+LAB) | macOS/iOS 全量取证 | 2025 重构/Apple Silicon 原生/100+ artifact 脚本 |
| **BlackLight** | macOS/iOS 取证 | Cellebrite 收购后更新不确定 |
| **Magnet AXIOM** | 跨平台统一案件 | AI 分析/AXIOM Cyber Collector |
| **Cellebrite Endpoint Inspector** | 企业大规模远程采集 | SaaS/10 万终端 |
| **Passware Kit** | 加密破解 | T2 芯片解密支持 |

### 8.3 选型原则

- **"用 Mac 取证 Mac"** — 只有 macOS 原生工具通过 Apple 自有框架才能完整解析 APFS 卷、保留扩展属性
- 开源组合：mac_apt (artifact 解析) + APOLLO (Pattern of Life) + KnockKnock (持久化) + FSEventsParser (文件变化)
- 商业标配：SUMURI RECON (采集+分析) 或 Magnet AXIOM (跨平台统一)
- 对于 FileVault 加密：Passware Kit 或直接使用 Recovery 密钥

---

## 相关页面

- [[macOS内存取证深度指南|macOS 内存取证深度指南]]
- [[macOS文件系统取证深度指南|macOS 文件系统取证深度指南]]
- [[macOS特定痕迹深度指南|macOS 特定痕迹深度指南]]
- [[macOS应用分析深度指南|macOS 应用分析深度指南]]
- [[macOS日志体系深度指南|macOS 日志体系深度指南]]
- [[03-技术体系/03.1-存储介质与文件系统/APFS文件系统|APFS 文件系统]]
- [[03-技术体系/03.9-密码与加密对抗/全盘加密对抗|FileVault 全盘加密]]
- [[03-技术体系/03.5-移动取证/iOS取证框架|iOS 取证（共享技术栈）]]
