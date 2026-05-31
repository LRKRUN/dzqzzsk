---
tags: [技术体系, 移动取证, BlackBerry, RIM]
category: 移动取证
aliases: [BlackBerry Forensics, 黑莓取证, RIM Forensics]
related: [手机取证基础, Symbian取证, Windows Phone取证]
---

# BlackBerry 取证

## 一、BlackBerry 版本体系

| 版本 | 内核 | 文件系统 | 代表机型 | 活跃年份 |
|---|---|---|---|---|
| **BlackBerry OS 4-5** | Java-based (RIM) | 专有 | Bold 9000, Curve 8520 | 2006-2010 |
| **BlackBerry OS 6** | Java-based (RIM) | 专有 | Torch 9800 | 2010-2011 |
| **BlackBerry OS 7-7.1** | Java-based (RIM) | 专有 | Bold 9900, Curve 9360 | 2011-2013 |
| **BlackBerry 10** | QNX | ext2/ext4 (QNX) | Z10/Q10/Passport/Classic | 2013-2018 |
| **BlackBerry Android** | Linux (AOSP) | ext4 | Priv/DTEK50/KEYone/KEY2 | 2015-2022 |

> 关键分水岭: BB OS 7.1 及以下为 RIM 专有系统；BB10 为 QNX 内核；BB Android 为常规 Android + BlackBerry 安全增强。

## 二、BlackBerry OS 4-7 (传统系统)

### 2.1 系统架构

```
BlackBerry OS 4-7 专有特性:
├── Java Micro Edition (J2ME) 应用环境
├── Content Protection (内容保护) — 自动加密
├── Content Compression (内容压缩) — 自动压缩
├── BIS (BlackBerry Internet Service) — 个人网络服务
├── BES (BlackBerry Enterprise Server) — 企业服务
├── 手机内存 (Device Memory) — 小容量, 仅系统和内置App
├── 媒体卡 (Media Card / MicroSD) — 用户文件和应用数据
└── IT 策略 (IT Policy) — BES 推送的安全策略
```

### 2.2 数据存储

```
BlackBerry OS 4-7 数据库体系:

设备内存:
├── Address Book              # ★ 联系人 (PIM同步)
├── Messages                  # ★ 短信/邮件/BBM/推送 — 统一的"消息"数据库
├── Calendar                  # 日历
├── Memos                     # 备忘录
├── Tasks                     # 任务
├── SMS Messages              # (如果从Messages分离)
├── Phone Call Logs           # ★ 通话记录
├── Browser Bookmarks/History # 浏览器书签/历史
├── BlackBerry Messenger (BBM)# ★ BBM 聊天记录
├── PIN Messages              # PIN-to-PIN 消息
└── Service Books             # 服务预订 (网络配置)

媒体卡 (MicroSD):
├── BlackBerry\
│   ├── documents\            # 文档
│   ├── music\                # 音乐
│   ├── pictures\             # ★ 照片
│   ├── videos\               # 视频
│   └── voicenotes\           # 录音
└── downloads\                # 下载文件
```

### 2.3 IPD 备份文件

```bash
# BlackBerry Desktop Manager / Desktop Software 备份
# 文件格式: .ipd (Inter@ctive Pager Backup) — RIM 专有格式
# 旧版: .bbb (BlackBerry Backup)

# 备份位置 (Windows):
# Windows XP: C:\Documents and Settings\<USER>\My Documents\BlackBerry\Backup\
# Windows 7+: C:\Users\<USER>\Documents\BlackBerry\Backup\

# .ipd 备份内容包括完整的设备数据库副本:
├── Address Book (全部联系人)
├── Messages (邮件/SMS/BBM/PIN/推送 — 统一消息数据库)
├── Calendar (全部事件)
├── Memos / Tasks
├── Phone Call Logs
├── SMS Messages
├── BBM Contacts & Chats
├── Browser Bookmarks / History
├── Password Keeper (密码管理器)
├── Service Books
├── Profiles (铃声/振动设置)
├── Theme Settings
└── Third-party App Data (部分)
```

### 2.4 IPD 解析

```bash
# 工具: MagicBerry / ABC Amber BlackBerry Converter / IPD Parser

# IPD 文件结构 (二进制):
# Header (包含数据库数量和元数据)
# ├── Database 1
# │   ├── Database Header (名称/记录数/类型)
# │   ├── Record 0
# │   ├── Record 1
# │   └── Record N
# ├── Database 2
# └── Database N

# 开源提取:
# bbbm-parse (Python)
# ipdparse (C)

python ipdparser.py backup.ipd -o extracted/

# 从 IPD 提取:
# - 联系人 → .vcf
# - 消息 → .csv / .txt
# - 日历 → .ical
# - BBM → .csv (含时间戳和内容)
```

### 2.5 Content Protection (内容保护)

```
BlackBerry 的内容保护机制:
├── 类似全盘加密
├── 使用设备密码 + ECC 密钥
├── 启用后: 所有用户数据自动加密存储
├── 强度: 非常好 (AES-256)

如果启用了内容保护:
├── .ipd 备份包含加密的数据
├── 解密需要设备密码
├── 从设备直接提取: 需要解锁设备 (输入密码或暴力破解)
│   → 暴力破解: 10次错误自动擦除设备 (默认)
│   → 风险极高
└── 密码破解工具: Elcomsoft Phone Breaker (支持 BB 密码)
```

## 三、BlackBerry 10 (QNX)

### 3.1 系统架构

```
BlackBerry 10 采用 QNX 微内核 + Cascades UI:

QNX 微内核架构:
├── 微内核 (Microkernel) — 极小内核, 仅IPC/调度/中断
├── 系统服务作为独立进程运行
│   ├── 文件系统服务 (io-pkt, devb)
│   ├── 网络服务 (io-pkt, npm-tcpip)
│   └── 显示服务 (screen)
├── PPS (Persistent Publish/Subscribe) — 系统通信
└── BlackBerry 安全层 (BID/Platform Root of Trust)
```

### 3.2 文件系统

```
BlackBerry 10 使用 QNX Power-Safe 文件系统 (qnx6)
或 ext2 (早期版本)

分区结构:
├── /dev/disk/                   # QNX 磁盘设备
├── /accounts/1000/              # ★ 用户数据
│   ├── appdata/                 # App 数据
│   │   └── <app_pkg>/          # 应用沙盒
│   │       ├── data/           # App 数据 (SQLite/文件)
│   │       └── shared/         # 共享数据
│   ├── shared/                  # 用户共享数据
│   │   ├── misc/               # 杂项
│   │   ├── messages/           # ★ 短信/MMS
│   │   ├── addressbook/        # ★ 联系人
│   │   ├── calendar/           # 日历
│   │   ├── memo/               # 备忘录
│   │   ├── phone/              # 通话记录
│   │   ├── browser/            # ★ 浏览器
│   │   ├── camera/             # 照片
│   │   ├── BBM/                # ★ BBM 聊天
│   │   └── sms/                # 短信
│   └── sysdata/                 # 系统数据
├── /pps/                        # PPS 对象 (运行时日志)
└── /base/                       # 基础系统
```

### 3.3 BlackBerry 10 数据提取

```bash
# 1. BlackBerry Link 备份 (类似 iTunes 备份)
#    Windows: C:\Users\<USER>\Documents\BlackBerry\Backup\
#    macOS: ~/Library/Application Support/BlackBerry/Backup/
#    文件格式: .bbb (BlackBerry 10 备份, 加密可选)

# 2. BlackBerry 10 开发者模式
#    设置 → 安全与隐私 → 开发模式 → 开启
#    通过 SSH 或 USB IP 连接
#    需要设备密码
ssh devuser@169.254.0.1

# 3. 提取文件系统
#    使用 WinSCP / FileZilla 通过 SFTP 连接
#    或使用 BlackBerry 10 的 SMB 共享功能

# 4. 备份解析工具
#    BlackBerry Backup Extractor
#    Elcomsoft Phone Breaker (支持 BB10 .bbb)
#    Oxygen Forensic Suite

# 5. Chip-Off (QNX 设备)
#    eMMC 芯片取片读取
#    文件系统: qnx6 或 ext2 → 可在 Linux 下挂载
```

### 3.4 Android Runtime (BB10 的特殊功能)

```
BlackBerry 10.2.1+ 支持运行 Android APK (Android 4.3 兼容):
├── Android Runtime (类似容器)
├── APK 转换为 .bar (BlackBerry Archive)
└── Android App 数据存储路径:
    /accounts/1000/appdata/<pkg>/data/
    (与标准 Android /data/data/ 结构类似)

对于 Android App 的数据:
→ 使用 Android 取证方法 + BlackBerry 提取工具
```

## 四、BlackBerry Android (PRIV/KEYone/KEY2)

```
BlackBerry Android 设备:
├── 标准 Android OS + BlackBerry 安全增强
├── DTEK 应用: 安全监控和报告
├── BlackBerry Hub: 统一通知中心
├── BBM / BBM Enterprise: 即时通讯
├── 硬件 Root of Trust (类似 Secure Enclave)
├── Integrity Detection (检测Root/Jailbreak)

取证方法: 同 Android 取证 (参见 Android 模块)
安全注意:
├── BlackBerry 设备通常有更强的安全策略
├── Bootloader 通常锁定 (不可解锁)
├── Full Disk Encryption 默认开启
└── DTEK 可能检测并记录取证操作
```

## 五、BES (BlackBerry Enterprise Server) 取证

```
BES 是企业级 BlackBerry 管理服务:
├── 管理企业配发的 BlackBerry 设备
├── 推送 IT 策略 (安全策略/应用白名单/密码要求)
├── 企业邮件/日历/联系人同步
├── 远程擦除能力
└── BBM Enterprise 管理

企业取证:
如果目标设备受 BES 管理:
1. 联系企业 IT 管理员
2. 从 BES 服务器导出:
   ├── IT 策略日志 (何时推送了哪些策略)
   ├── 设备激活/擦除记录
   ├── 邮件同步日志
   └── BBM Enterprise 通讯记录 (如启用审计)
3. BES 日志是设备活动的重要补充
```

## 六、BlackBerry 取证工具总结

| 工具 | 支持 | 类型 |
|---|---|---|
| **Cellebrite UFED** | BB OS 4-7 / BB10 / BB Android | 商业 |
| **Magnet AXIOM** | BB OS 4-7 (IPD) / BB10 (.bbb) | 商业 |
| **Oxygen Forensic Suite** | BB OS 4-7 / BB10 | 商业 |
| **Elcomsoft Phone Breaker** | IPD/.bbb 密码破解 + 备份提取 | 商业 |
| **MagicBerry** | IPD 文件读取和导出 | 免费軟件 |
| **ABC Amber BlackBerry Converter** | IPD → 多种格式 | 免费軟件 |
| **IPD Parser** | 开源IPD文件解析 | 开源 |
| **BlackBerry Backup Extractor** | .bbb 文件提取 | 商业 |

## 七、BlackBerry 取证的独特证据

```
与 Android/iOS 不同的有价值证据:
1. BBM 和 BBM Enterprise 聊天记录
   - BBM 使用 PIN 而非手机号识别用户
   - PIN 唯一且与设备绑定
   - 聊天记录通常包含在企业级加密中

2. 统一的 Messages 数据库 (BB OS 4-7)
   - 邮件+SMS+BBM+PIN+推送通知在同一个数据库中
   - 可以一次性获取所有通讯

3. Password Keeper
   - BlackBerry 自带的密码管理器
   - 存储用户的所有密码
   - 受主密码/指纹保护

4. Service Books
   - 网络配置和运营商服务信息
   - 包含接入点名称(APN)历史和网络注册

5. IT Policy
   - 揭示设备的安全配置状态
   - 是否有 MDM 管理
   - 是否被远程擦除过

6. PIN Messages (BB OS 4-7)
   - BlackBerry 特有的PIN-to-PIN消息
   - 不经过运营商短信通道
   - 不易被拦截和追踪
```

## 相关页面

- [[03-技术体系/03.5-移动取证/手机取证基础/手机取证基础|手机取证基础]]
- [[03-技术体系/03.5-移动取证/其他平台/Symbian取证|Symbian 取证]]
- [[03-技术体系/03.5-移动取证/其他平台/Windows Phone取证|Windows Phone 取证]]
- [[03-技术体系/03.5-移动取证/Android/安卓取证基础|安卓取证基础]]
