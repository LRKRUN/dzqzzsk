---
tags: [技术体系, 移动取证, iOS]
category: 移动取证
aliases: [iOS Fundamentals, iOS 基础]
related: [iOS取证框架, iOS日志分析, iOS数据提取总览, 手机操作系统]
---

# iOS 取证基础

## 一、iOS 文件系统组成

### 1.1 分区布局

```
iOS 设备存储 (NAND Flash)
├── / (root, APFS 系统卷)
│   ├── /Applications/          # 系统应用（只读，签名保护）
│   ├── /System/                # 系统框架和库
│   ├── /Library/               # 系统级配置和数据
│   ├── /usr/                   # Unix 工具和库
│   ├── /bin/                   # 基本命令（实际上是指向 /usr/bin 的链接）
│   ├── /sbin/                  # 系统管理命令
│   ├── /tmp/                   # 临时文件
│   └── /private/               # 私有系统数据
│       ├── /etc/               # 配置文件
│       ├── /var/               # 可变数据
│       │   ├── /mobile/        # ★ 用户数据根目录（取证核心）
│       │   ├── /root/          # root 用户 home
│       │   ├── /log/           # 系统日志
│       │   ├── /run/           # 运行时数据
│       │   ├── /tmp/           # 临时文件
│       │   └── /db/            # 系统数据库
│       └── /preboot/           # 预启动卷
├── /Developer/                 # 开发者挂载点（iOS 17+ 已变化）
└── /System/Volumes/Data/       # APFS Data Volume (iOS 10.3+)
    └── ...                     # 与 /private/var 合并呈现
```

### 1.2 APFS Data Volume 分离 (iOS 10.3+)

```
iOS 10.3+ 使用 APFS 卷方案：
├── System Volume (只读, 签名验证)
│   └── /System, /Applications, /usr ...
└── Data Volume (读写)
    └── /private/var (包含所有用户数据)

实际上用户看到的是两个卷的合并视图
不可变的系统文件 + 可变的用户数据各自独立
```

取证意义：系统分区是只读的并经过签名验证，用户无法修改 → 系统文件的时间戳和签名可以用于完整性验证。

### 1.3 用户数据目录结构 (`/private/var/mobile/`)

```
/private/var/mobile/                               # 移动用户 Home (UID 501)
├── Documents/                                     # iCloud Drive 文档
├── Desktop/                                       # (实际使用很少)
├── Library/                                       # ★ 用户和App数据（取证核心）
│   ├── AddressBook/                               # 通讯录 (AddressBook.sqlitedb)
│   ├── Accounts/                                  # 账户 (iCloud, Exchange等)
│   ├── AppleAccount/                              # Apple ID 相关信息
│   ├── Application Support/                       # App 支持文件
│   ├── AppStore/                                  # App Store 下载历史
│   ├── Backup/                                    # iCloud 备份相关
│   ├── BatteryLife/                               # 电池健康数据
│   ├── BiometricKit/                              # 指纹/面部生物识别
│   ├── Caches/                                    # 系统缓存
│   │   └── com.apple.mobile.installation.plist   # ★ 已安装应用清单
│   ├── Calendar/                                  # 日历 (Calendar.sqlitedb)
│   ├── CallHistoryDB/                             # 通话记录 (CallHistory.storedata)
│   ├── com.apple.iTunesStored/                    # iTunes 购买/下载记录
│   ├── CommunicationsFilter/                      # 通讯过滤
│   ├── ConfigurationProfiles/                     # MDM 配置描述文件
│   ├── Contacts/                                  # 联系人
│   ├── Containers/                                # (旧结构，新系统已整合)
│   ├── Cookies/                                    # ★ Cookies (Cookies.binarycookies)
│   ├── CoreEmoji/                                 # Emoji 使用频率
│   ├── CoreFollowUp/                              # 系统跟进提醒
│   ├── DataAccess/                                # Exchange 邮件同步
│   ├── DeviceRegistry/                            # 设备注册信息
│   ├── FrontBoard/                                # 前台应用管理
│   ├── Health/                                    # (旧) 健康数据
│   ├── HealthDomains/                             # 健康数据 (Domain-based)
│   ├── HomeKit/                                   # 智能家居
│   ├── IdentityServices/                          # FaceTime/iMessage 身份
│   ├── InternetPlugins/                           # (已废弃)
│   ├── Keyboard/                                  # 键盘预测文本/用户词典
│   │   └── dynamic-text.dat                      # 用户输入学习
│   ├── Keychains/                                 # (越狱后可见) 钥匙串数据库
│   ├── Location/                                  # (旧) 位置缓存
│   ├── Logs/                                      # 崩溃日志和诊断
│   ├── Mail/                                      # ★ 邮件 (Envelope Index 等)
│   ├── Maps/                                      # 地图搜索历史
│   ├── Media/                                     # (部分媒体相关路径)
│   ├── Mobile Documents/                          # iCloud Drive 本地缓存
│   ├── MobileInstallation/                        # App 安装管理
│   ├── MobilePhone/                               # 通话相关
│   ├── Music/                                     # 音乐库
│   ├── Network/                                   # 网络诊断
│   ├── Notes/                                     # ★ 备忘录 (notes.sqlite)
│   ├── Notifications/                             # 通知记录
│   ├── Passes/                                    # Wallet 卡券
│   ├── Pasteboard/                                # 剪贴板
│   ├── PersonalHotspot/                           # 热点
│   ├── PhotoData/                                 # 照片数据库
│   ├── Podcasts/                                  # 播客
│   ├── Preferences/                               # ★ 系统偏好设置 (*.plist 核心目录)
│   ├── ProtectedApps/                             # (FaceID/TouchID 相关)
│   ├── Reminders/                                 # 提醒事项
│   ├── Safari/                                    # ★ Safari 数据
│   ├── Saved Games/                               # Game Center
│   ├── ScreenRecording/                           # 屏幕录制
│   ├── Shortcuts/                                 # 快捷指令
│   ├── SMS/                                        # ★ 短信/iMessage (sms.db)
│   ├── SoftwareUpdate/                            # OTA 更新
│   ├── SplashBoard/                               # 启动画面
│   ├── Stocks/                                    # 股票
│   ├── SystemLibraryExclusions/                   # 系统库排除列表
│   ├── TCC/                                       # ★ 权限管理 (TCC.db)
│   ├── Voicemail/                                 # 语音邮箱
│   ├── Weather/                                   # 天气
│   └── WebClips/                                  # 网页快捷方式
├── Media/                                         # ★ 媒体文件
│   ├── DCIM/                                      # 照片/视频 (相机拍摄)
│   ├── Downloads/                                 # Safari 下载
│   ├── PhotoData/                                 # Photos.app 数据库
│   ├── PhotoStreamsData/                          # iCloud 照片流
│   ├── Podcasts/                                  # 播客媒体
│   ├── Recordings/                                # 语音备忘录
│   └── Books/                                     # Apple Books
└── Containers/
    ├── Data/Application/<UUID>/                   # ★ App 沙盒容器
    │   ├── Documents/                             # App 文档
    │   ├── Library/
    │   │   ├── Caches/                            # App 缓存
    │   │   ├── Cookies/                           # App 内 WebView Cookies
    │   │   ├── Preferences/                      # App 的 plist 配置
    │   │   ├── Application Support/              # App 持久化数据
    │   │   └── SplashBoard/                       # App 启动画面缓存
    │   ├── tmp/                                   # 临时文件
    │   └── .com.apple.mobile_container_manager.metadata.plist  # 容器元数据
    ├── Shared/AppGroup/<UUID>/                    # ★ App Group 共享容器
    │   └── ...                                    # 多个 App 间的共享数据
    └── Temp/                                      # 临时容器
```

### 1.4 关键取证数据库文件

| 文件 | 路径 (相对 /private/var/mobile/) | 内容 |
|---|---|---|
| `sms.db` | `Library/SMS/sms.db` | 短信 / iMessage (含附件路径) |
| `CallHistory.storedata` | `Library/CallHistoryDB/` | 通话记录 |
| `AddressBook.sqlitedb` | `Library/AddressBook/` | 通讯录 |
| `notes.sqlite` | `Library/Notes/notes.sqlite` | 备忘录 |
| `Calendar.sqlitedb` | `Library/Calendar/` | 日历和事件 |
| `History.db` | `Library/Safari/History.db` | Safari 浏览历史 |
| `Cookies.binarycookies` | `Library/Cookies/` | Safari Cookies |
| `TCC.db` | `Library/TCC/TCC.db` | 应用权限 (相机/位置/麦克风等) |
| `com.apple.mobile.installation.plist` | `Library/Caches/` | 已安装应用清单 |
| `Envelope Index` | `Library/Mail/V9/MailData/` | 邮件索引 |
| `Photos.sqlite` | `Media/PhotoData/Photos.sqlite` | 照片元数据 |
| `knowledgeC.db` | `Library/CoreDuet/People/` | Siri 学习/用户行为 |
| `DataUsage.sqlite` | `Library/DataUsage/` | 蜂窝数据使用 |

## 二、iOS 安全机制

### 2.1 安全层次全景

```
┌────────────────────────────────────────────────────┐
│                 iOS 安全架构                         │
├────────────────────────────────────────────────────┤
│ Layer 1: 安全启动链 (Secure Boot Chain)              │
│   Boot ROM → LLB → iBoot → Kernel                 │
│   (每一级验证下一级的签名后才加载)                      │
├────────────────────────────────────────────────────┤
│ Layer 2: Secure Enclave (安全隔区)                   │
│   · 独立的 ARM 协处理器                              │
│   · 加密引擎 (AES-256)                              │
│   · 密钥管理 (Key Wrapping / 密钥派生)                │
│   · 生物识别处理 (Face ID / Touch ID)                │
│   · 私钥永不离开 SE                                  │
├────────────────────────────────────────────────────┤
│ Layer 3: Data Protection (数据保护)                  │
│   · 每文件独立加密密钥                               │
│   · 密钥由文件保护等级和用户密码共同派生               │
│   · 四个保护等级 (见 2.4)                            │
├────────────────────────────────────────────────────┤
│ Layer 4: 应用沙盒                                    │
│   · 每个App独立容器，无法访问其他App的数据            │
│   · 无公开文件系统 API                              │
│   · App Group 允许合法的跨App共享                    │
├────────────────────────────────────────────────────┤
│ Layer 5: 代码签名                                    │
│   · 所有可执行文件必须经过签名                        │
│   · Apple 签发的证书链验证                            │
│   · 运行时签名完整性检查                              │
├────────────────────────────────────────────────────┤
│ Layer 6: 权限控制                                    │
│   · 运行时权限弹窗                                   │
│   · TCC (Transparency, Consent, Control) 数据库     │
│   · 企业 MDM 配置描述文件管理                         │
└────────────────────────────────────────────────────┘
```

### 2.2 Secure Enclave (SE)

```
Secure Enclave 特点：
├── 独立硬件（ARM Secure Core）
├── 加密内存 (EPM — Enclave Protected Memory)
├── 与主处理器隔离的总线
├── UID (唯一设备密钥) — 芯片在制造时融丝存储
│   └── 无法读取，即使是苹果自己
├── GID (组密钥) — 同型号设备共享
└── 能力：
    ├── 文件加密密钥派生
    ├── Keychain 密钥管理
    ├── Face ID / Touch ID 匹配
    ├── Apple Pay 令牌管理
    └── iCloud 钥匙串同步
```

### 2.3 加密密钥层次

```
UID (硬件, 芯片唯一, 不可读)
  │
  └→ 与用户密码 / Touch ID / Face ID 结合
       │
       ├→ Keybag (钥匙包)
       │    ├── System Keybag (系统密钥)
       │    ├── Backup Keybag (备份密钥)
       │    ├── iCloud Keybag (iCloud密钥)
       │    └── User Keybag (用户密钥)
       │
       └→ 文件加密密钥 (Per-file Key)
            └── 由文件保护等级决定密钥可用性
```

### 2.4 数据保护等级 (Data Protection Classes)

| 等级 | 密钥可用时机 | 典型文件 | 取证影响 |
|---|---|---|---|
| **NSFileProtectionNone** | 始终可访问（密钥存储在文件元数据中） | 无敏感数据的App文件 | 物理镜像中始终可解密 |
| **NSFileProtectionComplete** | 设备解锁后 | 大多数第三方App的数据 | **锁屏状态下无法访问** |
| **CompleteUnlessOpen** | 解锁后 + 保持文件打开 | 下载的大文件（断点续传） | 需要保持文件打开状态 |
| **CompleteUntilFirstUserAuthentication** | 设备首次解锁后（重启后需先解锁一次） | 后台同步的数据、推送通知数据 | 重启后需先解锁一次 |

```
默认数据保护等级（App 开发者可选更高的等级）:
- App 沙盒文件: CompleteUntilFirstUserAuthentication (默认)
- Keychain 项: Complete (最严格)
- 系统数据库: 各不相同
```

### 2.5 安全启动链 (Secure Boot)

```
Boot ROM (芯片固化代码，不可更改)
  │ 验证
  ├→ Low-Level Bootloader (LLB)
  │    │ 验证
  │    ├→ iBoot (第二级引导)
  │    │    │ 验证
  │    │    ├→ Kernel (内核)
  │    │    │    │ 验证
  │    │    │    ├→ Kernel Extensions
  │    │    │    └→ System Apps
  │    │    └→ Recovery Mode (如触发)
  │    └→ (如验证失败 → DFU Mode)
  └→ (如验证失败 → 设备无法启动)
```

取证关键：
- **DFU 模式** — Device Firmware Upgrade，可用于刷机或利用 BootROM 漏洞
- **Recovery 模式** — 允许恢复/更新系统，需要授权
- **checkm8** (A5-A11) — BootROM 级别的不可修补漏洞 → 允许在启动时注入代码 → 获得全文件系统访问

## 三、iTunes 备份详解

### 3.1 备份类型对比

| 维度 | 非加密备份 | 加密备份 | iCloud 备份 |
|---|---|---|---|
| **触发方式** | USB + iTunes/Finder | USB + iTunes/Finder + 密码 | WiFi + 充电 + 锁屏 |
| **包含 Keychain** | ❌ 不包含 | ✅ 包含 | ✅ 包含 |
| **包含健康数据** | ❌ 不包含 | ✅ 包含 | ✅ 包含 |
| **包含 WiFi 密码** | ❌ 不包含 | ✅ 包含 | ✅ 包含 |
| **包含 HomeKit 数据** | ❌ 不包含 | ✅ 包含 | ✅ 包含 |
| **备份密码** | 无 | 用户设置 | Apple ID 密码 |
| **速度** | 快 (USB) | 快 (USB) | 慢 (网络) |
| **取证价值** | 中 | 高 | 高 |
| **恢复可用性** | 任何同版本设备 | 任何同版本设备 + 密码 | 需要 Apple ID + 2FA |

### 3.2 iTunes 备份位置

```bash
# Windows
%APPDATA%\Apple Computer\MobileSync\Backup\<UDID>\
%APPDATA%\Roaming\Apple Computer\MobileSync\Backup\<UDID>\  # 旧版

# macOS
~/Library/Application Support/MobileSync/Backup/<UDID>/

# UDID 格式: 40位十六进制字符，如:
# 00008020-0012345678901234 (现代设备)
# a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0 (旧设备, 无连字符)
```

### 3.3 备份文件结构

```
<BackupDir>/<UDID>/
├── Manifest.db                    # ★ 备份清单数据库
│   ├── Files 表                   # 文件ID → 原始路径 的映射
│   └── Properties 表              # 备份属性 (设备信息、备份时间、加密状态)
├── Manifest.plist                 # 备份元数据 (设备型号、iOS版本、备份时间)
├── Status.plist                   # 备份状态 (是否完成、进度)
├── Info.plist                     # 设备信息 (IMEI/ICCID/序列号等)
│
├── <SHA1_hash_1>                  # 文件内容 (以 domain-relativePath 的 SHA1 命名)
├── <SHA1_hash_2>                  # 无扩展名，每个文件独立存放
├── <SHA1_hash_3>
│   ...
└── <SHA1_hash_N>
```

### 3.4 备份文件命名规则

```python
# 文件名的生成
import hashlib

# 规则: SHA1(homeDomain + "-" + relativePath)
# 例如:
homeDomain = "AppDomain-com.tencent.xin"     # 微信的 Domain
relativePath = "Documents/MMappedKV/message.sync"  # 文件路径
filename = hashlib.sha1(f"{homeDomain}-{relativePath}".encode()).hexdigest()

# 输出: a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0
```

### 3.5 Manifest.db 查询

```sql
-- 列出所有备份文件及其原始路径
SELECT f.fileID, f.domain, f.relativePath, f.file 
FROM Files f 
ORDER BY f.domain, f.relativePath;

-- 查找特定 App 的文件
SELECT fileID, relativePath 
FROM Files 
WHERE domain = 'AppDomain-com.tencent.xin';

-- 查找关键系统文件
SELECT fileID, domain, relativePath 
FROM Files 
WHERE relativePath LIKE '%sms.db%' 
   OR relativePath LIKE '%.db%';

-- 查看备份信息
SELECT * FROM Properties;
```

### 3.6 加密备份密码破解

```bash
# Hashcat 破解 iTunes 备份密码 (先提取 hash)
# 工具: itunes_backup2hashcat
itunes_backup2hashcat Manifest.plist > backup.hash
hashcat -m 14700 backup.hash wordlist.txt

# John the Ripper
itunes2john Manifest.plist > backup.john
john --wordlist=wordlist.txt backup.john
```

### 3.7 备份分析工具

| 工具 | 平台 | 特点 |
|---|---|---|
| **iMazing** | Win/Mac | 商业，最全面的备份浏览器 |
| **iBackupBot** | Win/Mac | 浏览/导出，可查看 plist/sqlite |
| **ALEAPP** | 跨平台 | 开源，自动化解析备份 |
| **iOS Backup Extractor** | Win/Mac | 提取特定文件类型 |
| **iLEAPP** | 跨平台 | 开源，解析 iOS 日志和 Protobuf |
| **Elcomsoft Phone Breaker** | Win | 商业，密码破解 + 备份分析 |
| **Dr.Fone (Wondershare)** | Win/Mac | 消费级数据恢复 |

## 四、iOS 越狱

### 4.1 越狱类型

| 类型 | 说明 | 持久性 | 示例 |
|---|---|---|---|
| **Tethered** | 每次启动需要电脑引导 | 最低（每次重启丢失） | redsn0w (旧) |
| **Semi-Tethered** | 重启后失去越狱，需电脑重新激活 | 低 | — |
| **Semi-Untethered** | 重启后失去越狱，但可在设备上重新激活 | 中 | unc0ver, Taurine |
| **Untethered** | 重启后越狱依然有效 | 最高（罕见） | 极少现代版本 |

### 4.2 主要越狱工具

| 工具 | 支持版本 | 方法 | 说明 |
|---|---|---|---|
| **checkra1n** | iOS 12-14.x (A5-A11) | **checkm8 BootROM 漏洞** | 无法修补，但仅限旧设备 |
| **palera1n** | iOS 15-18.x (A5-A11) | checkm8 漏洞 (基于 checkra1n) | **取证越狱首选** |
| **unc0ver** | iOS 11-14.8 | 内核漏洞 | Semi-Untethered |
| **Taurine** | iOS 14-14.3 | 内核漏洞 | Semi-Untethered |
| **Dopamine** | iOS 15-15.4.1 | 内核漏洞 | Semi-Untethered |
| **XinaA15** | iOS 15-15.4.1 | 内核漏洞 | A12+ 设备 |
| **Cellebrite UFED** | 多种版本 | 商业漏洞 | 全设备支持 (付费) |
| **GrayKey** | 多种版本 | 商业漏洞 | 执法专用 (付费) |

### 4.4 iOS 18/19 提取现状 (2025-2026更新)

#### Elcomsoft iOS Forensic Toolkit 10.0

2026年4月发布的重大更新，将 agent-based 提取能力从之前硬上限的 iOS 16.6.1 推进了多个大版本：

| iOS 分支 | 支持版本 | 设备兼容 |
|---|---|---|
| iOS 16 | 16.7 ~ 16.7.15 | A11–A18 SoC (iPhone 8 ~ iPhone 16) |
| iOS 17 | 全分支 (17.0–17.7.8) | A11–A18 SoC |
| iOS 18 | 18.0 ~ 18.7.1 | A11–A18 SoC（A18/iPhone 16 不稳定） |
| iOS 26 | 26.0 / 26.0.1 | 大多数兼容设备（排除 iPhone 17 & M5 iPad） |

#### checkm8 BootROM 漏洞最新状态

checkm8 支持已扩展到最新固件：

| 系统版本 | 设备 |
|---|---|
| iOS/iPadOS 15.8.7 | iPhone 6s/7/SE, iPod Touch 7, iPad Mini 4, iPad Air 2 |
| iOS 16.8.8 | iPhone 8/8 Plus/X（**A11 SEP 密码限制**） |
| iPadOS 16.7.15 | iPad 5th gen, iPad Pro 1st gen |
| iPadOS 18.7.5 | iPad 7th gen |
| tvOS 26.3/26.4 | Apple TV HD & Apple TV 4K (1st gen) |
| audioOS 26.3/26.4 | HomePod (1st gen) |

#### 关键新挑战

| 挑战 | 说明 |
|---|---|
| **A11 SEP 密码限制** | iPhone 8/8 Plus/X 在曾设置过密码的情况下，checkm8 提取会失败。即使移除密码也不可逆——Apple 对 SEP 的永久性补丁 |
| **A18/iPhone 16 不稳定** | Agent-based 提取在 A18 设备上容易触发重启，可能需要多次尝试 |
| **iPhone 17 & M5 豁免** | iOS 26 的 agent-based 提取明确排除 iPhone 17 和 M5 iPad——Apple 新硬件包含新的缓解措施 |
| **离线证书方法被修补** | 2021年6月6日后创建的开发者账号首次启动需要互联网连接（Apple PPQ 证书验证），推荐使用硬件防火墙方案（如树莓派防火墙） |
| **失窃设备保护 (iOS 17.3+)** | 启用后需要生物识别认证才能建立信任，增加提取难度 |
| **iOS 18 扩展端到端加密** | 增强锁定模式、应用级加密、硬件安全密钥，传统提取方法越来越受限 |

#### 当代提取方法总览

| 方法 | 适用设备 | iOS 覆盖 | 限制 |
|---|---|---|---|
| **checkm8 Bootloader** | A5–A11, 无密码 (A11) | 最高 iPadOS 18.7.5 | A11 SEP 补丁、密码限制 |
| **Agent-Based** | A11–A18 | iOS 16.7–18.7.1, iOS 26 | M系列封顶、A18 不稳定、需要防火墙 |
| **Extended Logical** | 任何有密码的设备 | iOS 26+ | 仅共享文件，无完整文件系统 |
| **Perfect Acquisition** | checkm8 兼容设备 | 视情况 | 部分 APFS 镜像无法在 Windows 挂载 |

### 4.5 iCloud 高级数据保护 (ADP) 的取证影响

Apple 高级数据保护 (Advanced Data Protection, 2022年末推出) 将**端到端加密**扩展到大多数 iCloud 数据——包括设备备份、照片、备忘录——密钥仅存储在用户受信设备上，Apple 无法解密。

```
ADP 对取证的核心冲击:
├── 之前: iCloud 备份虽加密，但 Apple 持有密钥
│   └── 有合法搜查令时 Apple 可提供解密数据（Apple 遵守了约90%的美国执法请求）
├── 之后: 扣押的 iCloud 备份只是"加密数据块"
│   └── 没有对应的解锁设备 → 功能上不可访问
└── 目前 ADP 采用率仅个位数百分比，但若变为默认，将根本改变取证格局
```

**2025-2026 重大事件:**
- **英国 TCN 命令 (2025年1月)**: 英国政府根据《调查权法》要求 Apple 为 iCloud 端到端加密数据创建后门，适用范围为全球
- **Apple 暂停英国 ADP (2025年2月)**: Apple 选择在英国暂停 ADP 而非创建后门
- **Apple 起诉英国政府 (2026年4月)**: 首个此类案件，挑战 TCN 命令的合法性

### 4.6 越狱后取证优势

```
越狱后获得的能力：
├── 完整文件系统访问 (SSH/AFC2)
├── Keychain 解密和导出
├── 绕过沙盒限制 → 访问所有App数据
├── 提取系统日志 (sysdiagnose, oslog)
├── 解锁 Data Protection Complete 文件
├── 内存转储 (需要工具)
├── 安装取证代理 (AFC2, OpenSSH)
└── 绕过代码签名限制 → 运行自定义取证工具
```

### 4.5 越狱法律与操作考虑

- 越狱在司法鉴定中的法律地位因管辖区的不同而不同
- 应优先尝试 **checkm8/palera1n** (不修改系统，通过恢复模式注入)
- 所有操作记录在案
- 越狱后应立即提取数据，然后可撤销越狱 (恢复出厂设置)

## 相关页面

- [[03-技术体系/03.5-移动取证/iOS取证框架|iOS 取证框架 (旧)]]
- [[03-技术体系/03.5-移动取证/iOS/应用分析/应用分析总览|iOS 应用分析]]
- [[03-技术体系/03.5-移动取证/iOS/日志分析/iOS日志分析|iOS 日志分析]]
- [[03-技术体系/03.5-移动取证/iOS/数据提取/数据提取总览|iOS 数据提取]]
- [[03-技术体系/03.5-移动取证/手机取证基础/手机操作系统|手机操作系统]]
