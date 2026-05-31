---
tags: [技术体系, 移动取证, Windows Phone, 微软]
category: 移动取证
aliases: [Windows Phone Forensics, WP 取证, Windows 10 Mobile]
related: [Windows取证框架, 手机取证基础, 云手机取证]
---

# Windows Phone 取证

## 一、Windows Phone 版本历史

| 版本 | 内核 | 文件系统 | 生命周期 | 市场份额(巅峰) |
|---|---|---|---|---|
| **Windows Phone 7** | Windows CE | exFAT / FAT32 | 2010-2012 | ~2% |
| **Windows Phone 8** | Windows NT 6.2 | NTFS | 2012-2014 | ~3% |
| **Windows Phone 8.1** | Windows NT 6.3 | NTFS | 2014-2015 | ~3% |
| **Windows 10 Mobile** | Windows NT 10.0 | NTFS | 2015-2020 | ~1% |

> 微软于 2019 年停止 Windows 10 Mobile 的安全更新，2020 年正式终止支持。

## 二、设备与 OEM

```
Windows Phone 主要设备:
├── Nokia Lumia 系列 (Lumia 520/630/920/1020/1520 等)
├── Microsoft Lumia (Lumia 550/650/950/950XL)
├── HTC (8X/8S/One M8 for Windows)
├── Samsung (ATIV S/ATIV SE)
├── HP Elite x3 (商务机)
└── Alcatel / BLU (低端机)

OEM 解锁工具:
- Nokia Lumia: WPInternals (Bootloader 解锁)
- HTC: HTC Dev Unlock (部分)
- Samsung: 无公开工具
- HP Elite x3: 企业设备管理
```

## 三、文件系统与关键路径

### 3.1 分区结构

```
Windows Phone 8 / 10 Mobile 分区 (GPT + NTFS):
├── EFI System Partition
├── MainOS (系统分区, C:)
│   └── \Windows\                    # 系统文件
│       ├── \System32\config\       # 注册表 Hive 文件
│       └── \System32\LogFiles\     # 系统日志
├── Data (用户数据分区, D: 或 U:)
│   └── \Users\                      # 用户目录
├── MMOS (OEM 预装)
└── CrashDump
```

### 3.2 用户数据关键路径

```
\Users\Public\
├── Phone\                           # ★ 多媒体和用户文件
│   ├── Documents\
│   ├── Downloads\
│   ├── Music\
│   ├── Pictures\                   # 照片
│   │   └── Camera Roll\
│   ├── Videos\
│   └── Ringtones\
├── AppData\                         # (部分 App 数据)
└── AppRepository\                   # 应用仓库

\Users\<UserGUID>\
├── AppData\Local\Packages\<AppGUID>\  # ★ App 沙盒
│   ├── LocalState\                  # App 主数据 (SQLite/文件)
│   ├── RoamingState\                # 漫游数据 (关联Microsoft账号)
│   ├── TempState\                   # 临时数据
│   └── Settings\                    # App 设置
├── AppData\Roaming\Microsoft\
│   ├── People\                      # 联系人
│   ├── Messaging\                   # 短信
│   └── Email\                       # 邮件
└── AppData\Local\Microsoft\
    ├── Phone\                       # 电话记录
    └── Internet Explorer\            # IE 浏览器数据
```

### 3.3 关键取证数据库

| 数据 | 路径 | 格式 |
|---|---|---|
| **短信** | `\Users\<GUID>\AppData\Local\Microsoft\Phone\SMS\` | .dat (二进制) / SQLite (W10M) |
| **联系人** | `\Users\<GUID>\AppData\Roaming\Microsoft\People\` | EDB / SQLite |
| **通话记录** | `\Users\<GUID>\AppData\Local\Microsoft\Phone\CallHistory\` | SQLite (W10M) |
| **邮件** | `\Users\<GUID>\AppData\Local\Microsoft\Email\` | EDB / SQLite |
| **IE 历史** | `\Users\<GUID>\AppData\Local\Microsoft\Internet Explorer\` | EDB |
| **Edge 历史** | `AppData\Local\Packages\Microsoft.MicrosoftEdge_*\AC\` | SQLite / EDB |
| **照片** | `\Users\Public\Phone\Pictures\Camera Roll\` | .jpg / metadata |
| **注册表** | `\Windows\System32\config\` | HIVE (SOFTWARE/SYSTEM/SAM) |
| **WiFi** | 注册表 `HKLM\SOFTWARE\Microsoft\WlanSvc\` | Registry |
| **Skype** | `AppData\Local\Packages\Microsoft.SkypeApp_*\` | SQLite (W10M) |
| **OneDrive** | `AppData\Local\Microsoft\OneDrive\` | 缓存+链接 |
| **Cortana** | `AppData\Local\Packages\Microsoft.Cortana_*\` | SQLite |

## 四、数据提取方法

### 4.1 逻辑提取

```bash
# 1. MTP (Media Transfer Protocol) — 最基础
#    仅能访问 \Users\Public\Phone\ (照片/文档/音乐)
#    不需要解锁

# 2. Windows Phone SDK / Windows Device Portal (W10M)
#    设置 → 更新与安全 → 面向开发人员 → Device Portal
#    https://<device_ip>:50443
#    需要解锁 + 配对码
#    可访问: App 数据、系统信息、进程、文件浏览器

# 3. Windows Phone Power Tools
#    官方工具: Windows Phone 8/8.1 应用部署和调试
#    可访问 Isolated Storage (App 沙盒)
```

### 4.2 Bootloader 解锁 + 物理提取

```bash
# WPInternals — Nokia Lumia Bootloader 解锁工具
# 支持: 大部分 Lumia 型号 (Lumia 520 ~ 950XL)
# https://github.com/ReneLergner/WPinternals

# 步骤:
# 1. 将 Lumia 进入 Flash Mode
#    - 按住 电源 + 音量上 → 震动 → 松开电源,保持音量上

# 2. WPInternals 解锁 Bootloader
WPinternals.exe /unlock

# 3. 启用 Mass Storage Mode (全 eMMC 访问!)
WPinternals.exe /enableMassStorage

# 4. 设备变成 U 盘 → 用写保护器制作物理镜像
dd if=/dev/sdb of=lumia_physical.img bs=4096 conv=noerror

# 5. 加载镜像到 FTK Imager / EnCase / X-Ways 分析

# 6. 恢复 Bootloader (保持设备原始状态)
WPinternals.exe /relock
```

### 4.3 JTAG / Chip-Off

```
当 Bootloader 无法解锁时:
├── Lumia 设备: eMMC 芯片焊接在主板上
├── JTAG: 找到 PCB 上的 JTAG 触点 (需要数据手册)
│   └── RIFF Box / Easy JTAG
└── Chip-Off: 取芯片 → 芯片读取器 → 物理镜像
```

### 4.4 OneDrive 云提取

```
Windows Phone 默认同步到 OneDrive:
├── 照片 (Camera Roll → OneDrive Photos)
├── 文档 (Office Mobile → OneDrive)
├── 联系人/日历 (Outlook.com 同步)
├── 短信 (可选备份到 OneDrive)
└── App 数据 (通过 Microsoft 账号同步)

提取方法:
1. 获取 Microsoft 账号凭据
2. 登录 OneDrive → 查看/下载全部
3. 或通过 Microsoft 执法请求 (同 Office 365)
```

## 五、注册表分析 (NT 内核共性)

```bash
# 注册表 HIVE 文件
\Windows\System32\config\
├── SOFTWARE           # 已安装软件/设备信息
├── SYSTEM             # 系统配置/驱动/WiFi
├── SAM                # 安全账户
├── SECURITY           # 安全策略
├── DEFAULT            # 默认用户
└── BCD                # 启动配置

# 用户注册表 HIVE
\Users\<GUID>\NTUSER.DAT

# 取证关键注册表项
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\DeviceInfo
  → OEM Name, Model, Firmware Version, IMEI

HKLM\SOFTWARE\Microsoft\WlanSvc\Interfaces\
  → WiFi 连接历史 (SSID/MAC/密码)

HKLM\SOFTWARE\Microsoft\Phone\SMS\
  → 短信设置和统计

HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation
  → 时区设置

HKCU\Software\Microsoft\Internet Explorer\TypedURLs
  → 手动输入的URL (IE)
```

## 六、EDB (Extensible Storage Engine) 解析

Windows Phone 大量使用 EDB (同 Exchange/Active Directory 同款引擎) 而非 SQLite：

```bash
# EDB 数据库 — 使用 EseDbTool 或 ESEDatabaseView
# EDB 文件识别:
file MailStore.edb
# MailStore.edb: Extensible Storage Engine Database

# 解析工具:
# - ESEDatabaseView (NirSoft) — 免费
# - Kernel EDB Viewer — 商业
# - libesedb (开源, C 库):
esedbinfo MailStore.edb
esedbexport -t all MailStore.edb

# EDB 常见用途:
# - 联系人 (People/Contacts) 
# - 邮件 (Email/MailStore)
# - 日历
# - IE 浏览器数据
# - Cortana 数据
```

## 七、第三方 App 数据

```
UWP (Universal Windows Platform) App 沙盒:
\Users\<GUID>\AppData\Local\Packages\<AppGUID>\
├── Settings\settings.dat          # 注册表格式的App设置
├── LocalState\                    # 本地数据
│   ├── *.sqlite / *.db
│   └── *.dat
├── AC\                            # App 缓存 (Application Cache)
│   ├── MicrosoftEdge\            # Edge 浏览器数据
│   └── INetCache\                # 网络缓存
└── TempState\                     # 临时状态

WhatsApp (Windows Phone):
\Packages\WhatsAppInc.WhatsApp_*\
├── LocalState\databases\msgstore.db       # 消息
├── LocalState\shared\prefs\               # 配置
└── LocalState\media\                       # 媒体文件

微信 (Windows Phone, WeChat for WP):
\Packages\Tencent.WeChat_*\
├── LocalState\databases\EnMicroMsg.db     # (被弃用的WP版本)
└── LocalState\config\
```

## 八、取证工具

| 工具 | 用途 | 支持 |
|---|---|---|
| **WPInternals** | Bootloader 解锁 / Mass Storage | Lumia 全系列 |
| **FTK Imager** | 镜像加载和分析 | NTFS 镜像 |
| **X-Ways Forensics** | 镜像分析 / EDB 解析 | NTFS + EDB |
| **UFED Physical Analyzer** | Windows Phone 数据解析 | WP 8/10 |
| **Magnet AXIOM** | 部分 WP 支持 | WP 8/10 |
| **ESEDatabaseView** | EDB 文件查看 | 所有 EDB |
| **libesedb** | EDB 导出 (CLI) | 所有 EDB |
| **Zimmerman Tools (Registry Explorer)** | 注册表 HIVE 分析 | NT 注册表 |
| **Oxygen Forensic** | 部分 WP 支持 | WP 8/10 |
| **Elcomsoft** | OneDrive 云提取 | Microsoft 账号 |

## 九、Windows Phone 取证挑战

```
主要困难:
├── 生态系统已死亡 → 工具链老化
├── 设备驱动程序难找 (WinUSB 签名问题)
├── WPInternals 不适用于所有型号
├── EDB 格式复杂，不如 SQLite 通用
├── 设备数量少，取证机会罕见
├── UWP App 数据格式碎片化
└── Microsoft 账号 2FA 保护云数据

优势:
├── NT 内核 → 注册表取证方法通用
├── NTFS → 文件系统标准
├── WPInternals 提供强大的 Mass Storage 模式
└── OneDrive 云数据可用标准 Microsoft 取证方法
```

## 相关页面

- [[03-技术体系/03.5-移动取证/手机取证基础/手机取证基础|手机取证基础]]
- [[03-技术体系/03.2-操作系统取证/Windows取证框架|Windows 取证框架]]
- [[03-技术体系/03.5-移动取证/其他平台/鸿蒙取证|鸿蒙取证]]
- [[03-技术体系/03.7-云取证/手机云取证总览|手机云取证总览]]
