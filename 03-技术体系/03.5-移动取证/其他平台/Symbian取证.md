---
tags: [技术体系, 移动取证, Symbian, 诺基亚]
category: 移动取证
aliases: [Symbian Forensics, 塞班取证, Nokia Forensics]
related: [手机取证基础, BlackBerry取证, 存储介质基础]
---

# Symbian 取证

## 一、Symbian 系统概览

### 1.1 版本体系

| 版本 | 内核 | UI平台 | 代表机型 | 活跃年份 |
|---|---|---|---|---|
| **S60 v1-v2** | EKA1 | Series 60 | Nokia 6600/7610/N70 | 2003-2006 |
| **S60 v3** | EKA2 | Series 60 | Nokia N95/E71/N82 | 2006-2009 |
| **S60 v5** | EKA2 | Series 60 Touch | Nokia 5800/N97 | 2009-2011 |
| **S80** | EKA1/EKA2 | Series 80 (QWERTY) | Nokia 9300/9500 | 2004-2007 |
| **S90** | EKA2 | Series 90 | Nokia 7710 | 2004-2005 |
| **UIQ 2-3** | EKA2 | UIQ (触屏) | Sony Ericsson P990/M600 | 2003-2008 |
| **Symbian^3/Anna/Belle** | EKA2 | Symbian^3 | Nokia N8/808 PureView | 2010-2013 |

> Symbian 在 2013 年停止开发，但至今可能仍有存量设备（老人机/收藏/特定行业）。

### 1.2 文件系统

```
Symbian 使用 FAT16/FAT32 文件系统：

驱动器映射:
C: — 手机内部存储 (Flash ROM, 只读系统)
    └── \System\Apps\            # 系统应用
    └── \System\Data\            # 系统数据
    └── \Resource\               # 资源文件

D: — 临时 RAM 盘 (RAM, 失性)
    └── 运行时数据 / 临时文件

E: — 存储卡 (MMC/SD卡, FAT16/FAT32)
    └── 主要用户数据位置
    └── \System\Apps\            # 安装在卡上的App
    └── \Data\                   # 用户数据

Z: — ROM 只读 (固件, 不可写)
    └── 出厂预装系统
```

## 二、关键取证数据位置

### 2.1 手机内部 (C: 盘)

```
C:\System\Data\
├── contacts.cdb                  # ★ 联系人数据库
├── calendar                      # 日历 (Symbian DBMS)
├── logdbu.dat                    # ★ 通话记录
├── sms.dat                       # (旧版) 短信
├── messaes.db / 1000484b         # ★ 短信/彩信 (数据库格式)
├── bookmarks.db                  # 浏览器书签
├── applications.dat              # 已安装应用注册表
├── Notepad.dat                   # 备忘录
├── profiles.ini                  # 情景模式
├── wapbookmarks.xml              # WAP书签
├── vcb.dat                       # 语音信箱
├── vibra.ini                     # 振动设置
├── wlandata.ini                  # WiFi 设置
└── btp.dat                       # 蓝牙配对

C:\System\Mail\                   # ★ 邮件 (按信箱组织)
├── <MailboxID>\
│   ├── index                     # 索引
│   ├── 00000001                  # 邮件 #1
│   ├── 00000002                  # 邮件 #2
│   └── ...

C:\System\Shareddata\             
├── Reserved\MMS\                 # 彩信附件 (图片/音频)
└── locations*.dat                # 基站位置缓存

C:\Data\
├── <AppUID>\                     # App数据 (按 App UID 组织)
│   ├── WhatsApp\                 # WhatsApp (Symbian版)
│   ├── Tencent\QQ\               # QQ (Symbian版)
│   └── ...
```

### 2.2 存储卡 (E: 盘)

```
E:\
├── DCIM\                         # 相机照片
│   └── 100NOKIA\
├── Images\ / Photos\             # 照片/图片
├── Videos\                       # 视频
├── Sounds\ / Music\              # 音频/音乐
├── Others\                       # ★ 各类数据
│   ├── Contacts\                 # 联系人备份
│   ├── <AppName>\                # 第三方App数据
│   │   ├── Fetion\              # 飞信
│   │   ├── QQ\                  # QQ 数据
│   │   └── UC Browser\          # UC浏览器
│   └── ...
├── Cities\                       # Nokia Maps 离线地图
├── Private\<AppUID>\             # App私有数据
├── System\
│   ├── Apps\                     # 安装在存储卡的应用
│   └── Data\                     # 应用数据
└── Backups\                      # 备份文件
```

## 三、数据提取方法

### 3.1 Nokia PC Suite 备份

```bash
# Nokia PC Suite (最后一版: 7.1.180.94)
# 支持备份类型:
# ├── 完整备份 (.nbu)
# ├── 选择性备份 (.nbu)
# └── 联系人导出 (.vcf)

# .nbu 备份文件包含:
# - 联系人
# - 短信
# - 通话记录
# - 日历
# - 书签
# - 设置
# - 部分App数据

# 解析 .nbu 文件:
# 工具: NBU Parser / Oxygen Forensic Suite
# .nbu 是一种 Nokia 专有二进制格式
```

### 3.2 存储卡直接读取

```bash
# Symbian 设备的存储卡通常是 FAT16/FAT32
# 可以取下存储卡，用标准读卡器读
# 不重要: 写保护器 + 制作镜像
dd if=/dev/sdcard of=symbian_sdcard.img bs=4096

# 存储卡是取证数据最丰富的来源:
# - 照片/视频/音频 (含 EXIF)
# - 第三方App的大部分数据在存储卡上
# - 已删除文件的恢复 (FAT文件雕刻)
# - 联系人备份文件
```

### 3.3 手机内部存储提取

```bash
# 方法1: Nokia PC Suite 数据线连接
#   需要: 兼容的数据线 (CA-53/CA-101等 MicroUSB)
#   部分旧设备使用 Pop-Port 接口 (需专用线)

# 方法2: OBEX (蓝牙/红外)
#   通过蓝牙 OBEX 协议提取:
#   obexftp -b <BT_ADDR> -l        # 列出文件
#   obexftp -b <BT_ADDR> -c C: -l  # 浏览C盘
#   obexftp -b <BT_ADDR> -g file   # 下载文件

# 方法3: AT 命令 (通过串口/FBUS)
#   特定 Nokia 型号支持 AT 命令访问文件系统

# 方法4: 芯片级提取
#   Symbian 设备使用 NOR/NAND Flash
#   芯片焊接在PCB上 → Chip-Off → 芯片读取器
#   文件系统: Symbian 专用格式或 FAT
```

### 3.4 平台安全与提取障碍

```
Symbian 平台安全机制 (Symbian Signed):
├── 能力模型 (Capability Model): 每个应用需要特定的"能力"签名
│   ├── ReadDeviceData / WriteDeviceData
│   ├── ReadUserData / WriteUserData
│   ├── NetworkServices
│   ├── LocalServices
│   └── AllFiles (最高权限)
├── 数据锁定: 某些系统文件受保护
│   → 但: 可以通过 "HelloOX" 等工具破解 (获取AllFiles权限)
└── 设备锁: 锁屏密码
    → 破解: Master Code 计算器 (基于IMEI)
```

## 四、Symbian 数据库格式

### 4.1 Symbian DBMS

```
Symbian 使用自有的 DBMS (Database Management System):
├── 不是 SQLite
├── 不是关系型数据库
├── 基于 B-tree 的键值存储
└── 文件扩展名: .db / .dat (内部格式)

常用数据库文件:
├── contacts.cdb    # 联系人 (Contacts Database)
├── calendar        # 日历 (Agenda Database)
├── logdbu.dat      # 通话记录 (Log Database)
└── bookmark.db     # 书签 (Bookmark Database)
```

### 4.2 联系人 (contacts.cdb)

```
contacts.cdb 结构:
├── 联系人条目: 姓名/电话/邮箱/地址/备注
├── 分组: 联系人分组
├── 属性: 自定义标签
└── 头像: 嵌入的联系人头像

解析工具:
- Symbian SDK 中的 contacts 查看器
- Oxygen Forensic (商业)
- MobiDB / Symbian DB Viewer
```

### 4.3 短信格式 (多种演变)

```
S60 v1-v2: 短信存储在 C:\System\Mail\ 下的邮件格式
           以文件存储 (类似邮件, 每条消息一个文件)

S60 v3+: 短信存储在 C:\System\Data\messages.db
         Symbian DBMS 格式

索引文件 (C:\System\Data\):
├── 1000484b       # SMS 索引
├── 1000484c       # MMS 索引
└── 00100004       # 通用消息索引 (多个消息类型)
```

## 五、Nokia PC Suite 备份解析

### 5.1 .nbu 备份文件

```bash
# .nbu 文件结构
# 格式: Nokia 专有的二进制备份格式

# 解析工具:
# 1. NBU Parser (开源)
python nbu_parser.py backup.nbu -o extracted/

# 2. Oxygen Forensic Suite (商业)
#   支持全面的 .nbu 解析

# 3. Nokia PC Suite 自身恢复
#   在同一台/另一台 Nokia 手机上恢复备份

# .nbu 包含的数据:
# - 联系人 (.vcf 格式, 独立节)
# - 短信 (分组/会话格式)
# - 通话记录 (按号码和时间)
# - 日历事件
# - 浏览器书签
# - 情景模式设置
# - 部分应用数据
```

### 5.2 .vcf 联系人导出

```bash
# 从 .nbu 提取或直接导出的 .vcf 文件:
BEGIN:VCARD
VERSION:3.0
FN:张三
TEL;TYPE=CELL:+8613800001234
EMAIL:zhangsan@example.com
ORG:某某公司
TITLE:工程师
END:VCARD

# 标准 vCard 格式 → 易于解析
grep "^FN:\|^TEL:" contacts.vcf
```

## 六、第三方 App 数据

### 6.1 微信 Symbian 版 (已停止)

```
Symbian 版微信 (2013年最后更新):
E:\Private\<UID>\
├── databases\message.db          # 消息数据库
├── avatar\                       # 头像缓存
└── image\                        # 图片缓存

# Symbian微信消息格式与Android/iOS版不同
# 数据库是Symbian DBMS格式，不是SQLite
```

### 6.2 QQ Symbian 版

```
QQ Symbian 版 (2015年停止):
E:\Data\Tencent\QQ\
├── <QQ号>\                       # 每个登录过的QQ号一个目录
│   ├── msg.db                   # 聊天记录 (Symbian DBMS)
│   ├── buddy.db                 # 好友列表
│   └── image\                   # 图片缓存
└── config\                       # 配置
```

### 6.3 通用浏览器

```
UC Browser (Symbian 版):
E:\Data\UCBrowser\
├── UserData\Cache\              # 浏览缓存
├── bookmark.dat                 # 书签
└── history.dat                  # 浏览历史

Opera Mini:
E:\Data\Opera Mini\
├── opera6.adr                   # 书签
└── cache\                       # 缓存

Nokia Browser:
C:\System\Data\bookmarks.db      # 书签
```

## 七、时间戳格式

```
Symbian 时间戳: TInt64 (微秒级)
基准: 0001-01-01 00:00:00 (公历纪元)

转换公式:
Unix Timestamp = (Symbian_Time / 1000000) - 62135596800

Python 转换:
import datetime
def symbian_to_datetime(ts):
    # ts: Symbian 微秒时间戳
    return datetime.datetime(1, 1, 1) + datetime.timedelta(microseconds=ts)
```

## 八、取证工具总结

| 工具 | 支持 | 类型 |
|---|---|---|
| **Oxygen Forensic Suite** | .nbu / Symbian FS / DBMS | 商业 |
| **Cellebrite UFED** | Symbian 逻辑/物理提取 | 商业 |
| **XRY** | Symbian 逻辑提取 | 商业 |
| **MobiDB / Symbian DB Viewer** | Symbian 数据库查看 | 免费 |
| **Nokia PC Suite** | 备份/恢复/文件浏览 | 免费 (诺基亚官方) |
| **NBU Parser** | .nbu 文件解析 | 开源 |
| **obexftp** | OBEX提取 | 开源 |
| **Hex Workshop / WinHex** | 存储卡 FAT 文件雕刻 | 通用 |

## 相关页面

- [[03-技术体系/03.5-移动取证/手机取证基础/手机取证基础|手机取证基础]]
- [[03-技术体系/03.5-移动取证/其他平台/BlackBerry取证|BlackBerry 取证]]
- [[03-技术体系/03.1-存储介质与文件系统/FAT文件系统|FAT 文件系统]]
- [[03-技术体系/03.1-存储介质与文件系统/文件雕刻-Carving|文件雕刻]]
