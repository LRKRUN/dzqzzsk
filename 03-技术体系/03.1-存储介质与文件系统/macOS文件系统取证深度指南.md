---
tags: [技术体系, 文件系统, macOS, APFS, HFS+, DMG, 取证]
category: 存储介质与文件系统
aliases: [macOS File System Forensics, APFS Deep Dive, HFS+ Forensics]
related: [APFS文件系统, macOS取证框架, 全盘加密对抗, 数据恢复与反删除]
---

# macOS 文件系统取证深度指南

本页深入 APFS 加密体系（Keybag/密钥层次）、HFS+ 取证（遗留但仍有价值）、DMG 镜像分析、Fusion Drive 结构与文件恢复策略。与已有 [[03-技术体系/03.1-存储介质与文件系统/APFS文件系统|APFS 文件系统基础]] 互补。

---

## 一、APFS 加密体系深度

### 1.1 加密密钥层次

```
┌─────────────────────────────────────┐
│  用户密码 (User Password)           │  ← 用户输入/记忆/FileVault 恢复密钥
│  ┌─────────────────────────────┐    │
│  │ 密钥派生函数 (PBKDF2-SHA512) │    │  ← 慢哈希 → 防暴力猜解
│  └──────────┬──────────────────┘    │
│             ↓                        │
│  ┌─────────────────────────────┐    │
│  │  卷加密密钥 (VEK)            │    │  ← AES-XTS-256 加密文件内容
│  │  被 KEK 加密存储              │    │
│  └──────────┬──────────────────┘    │
│             ↓                        │
│  ┌─────────────────────────────┐    │
│  │  密钥加密密钥 (KEK)          │    │  ← 存储在 Keybag 中
│  │  被用户密码加密               │    │
│  └──────────┬──────────────────┘    │
│             ↓                        │
│  ┌─────────────────────────────┐    │
│  │  AppleKeyStore (Keybag)     │    │  ← /var/db/AppleKeyStore/
│  │  存储在 APFS 容器或 SEP      │    │     EFI 分区中的加密密钥存储
│  └─────────────────────────────┘    │
└─────────────────────────────────────┘
  ┌─────────────────────────────────────┐
  │  Secure Enclave (Apple Silicon)     │
  │  → 硬件 UID (唯一/不可提取)          │
  │  → 卷加密密钥可被 SEP 加密           │
  │  → 解密的先决条件: SEP + 密码/恢复密钥│
  └─────────────────────────────────────┘
```

### 1.2 Keybag（AppleKeyStore）

Keybag 是加密密钥的存储结构：

```bash
# Keybag 位置
/private/var/db/AppleKeyStore/
├── KeyStore.sqlite3            # 密钥存储数据库
└── KeyStore.plist              # 密钥元数据

# 提取 Keybag 信息
# go-apfs (2025 新工具 — 跨平台 APFS 解析)
go-apfs keybag --volume /dev/disk0s1
# 输出: Keybag UUID、KEK 盐值、迭代次数、Wrapping Key 信息
```

### 1.3 FileVault 2 的 APFS 实现

```
未启用 FileVault (T2/M1+):
  数据在存储控制器硬件加密 (AES-XTS)
  但密钥在启动时自动从 Secure Enclave 释放 → 透明解密
  效果: 物理拆盘不可读，但开机状态下可访问

启用 FileVault 2:
  硬件加密之上叠加软件加密
  启动时需要用户输入密码 → 派生 KEK → 解密 VEK → 挂载卷
  即使开机状态，未解锁卷无法访问数据
```

```bash
# FileVault 状态检查
fdesetup status
diskutil apfs list /dev/disk0s1 | grep -E "FileVault|Encryption"

# 检查是否存在恢复密钥 (Recovery Key)
sudo fdesetup validaterecovery
# → true/false
```

### 1.4 FileVault 解密的取证方案

| 场景 | 方法 |
|------|------|
| 有用户密码 | RECON ITR / MacQuisition 自动解密 + 制作解密镜像 |
| 有恢复密钥 | Recovery 模式 → `diskutil apfs unlockVolume` + 恢复密钥 |
| 有 iCloud 恢复密钥 | 从 iCloud 获取恢复密钥 (仅用户可操作) |
| 无任何凭证 | ❌ 暴力破解不可行 (PBKDF2-SHA512 + 10 万次迭代) |
| 已解锁的活跃系统 | 制作 Live 采集镜像 (数据已解密) |

### 1.5 Volume Encryption Key VEK 内存提取

```bash
# 如果系统已解锁 (FileVault 卷已挂载)
# 从睡眠映像 (sleepimage) 或 live RAM 可能提取 VEK

# sleepimage 分析
strings /private/var/vm/sleepimage | xxd | grep -i "key"

# Volatility 3 (如果有内存 dump)
vol3 -f memory.dump mac.proc_dump --pid $(pgrep securityd)
strings securityd.dmp | grep -A 10 "KeyStore"
```

---

## 二、APFS 时间戳陷阱

### 2.1 APFS 五种时间戳

| 时间戳 | POSIX 对应 | 说明 |
|--------|:---:|------|
| **creation_time** | `st_birthtime` | 文件在 APFS 卷上的出生时间 |
| **modification_time** | `st_mtime` | 内容最后修改 |
| **change_time** | `st_ctime` | 元数据最后修改 |
| **access_time** | `st_atime` | 最后访问（macOS 默认可能不更新） |
| **added_time** | (Apple 专有) | 文件添加到该卷的时间 |
| **last_used_date** | (xattr 专有) | ★ Finder 跟踪的真实最后使用时间 |

### 2.2 取证教训

```bash
# POSIX 时间戳会造假！
stat suspicious.pdf
# Access: 2026-05-25 10:00:00  ← POSIX atime (可由 Spotlight 触发更新)

# 真正的最后使用时间:
xattr -p com.apple.lastuseddate#PS suspicious.pdf
# 从未被打开过 → 没有此属性 → 用户从未真正使用此文件

# Spotlight 时间戳:
mdls suspicious.pdf | grep kMDItemLastUsedDate
# kMDItemLastUsedDate = 2025-01-15  (真正的用户交互时间)
```

**教训案例**：某案例中，POSIX `atime` 显示员工在 "6 月 15 日" 访问了机密文件，但 `lastuseddate#PS` 扩展属性证明该文件从未被 Finder/用户打开过，实际是 Spotlight 索引触发了 `atime` 更新。

---

## 三、HFS+ 遗留取证

### 3.1 HFS+ 仍是有效取证对象

尽管 Apple 从 macOS 10.13 开始转向 APFS，HFS+ 仍在以下场景中：

| 场景 | HFS+ 残留 |
|------|---------|
| macOS 10.12 及之前的系统 | 完整 HFS+ 文件系统 |
| 外置硬盘 | 很多仍是 HFS+ 格式 |
| Time Machine 备份盘 (旧格式) | HFS+ (非 APFS 的 Time Machine) |
| DMG 镜像 | 很多 dmg 内部格式是 HFS+ |
| Boot Camp 分区相关 | HFS+ 辅助卷 |

### 3.2 HFS+ 卷结构

```
HFS+ 卷:
├── Volume Header (卷头) — 偏移 1024 字节
│   ├── 签名 "H+" (0x482B) 或 "HX" (HFSX)
│   ├── 块大小 (通常 4096 字节)
│   ├── 文件数量 / 文件夹数量
│   └── Catalog File / Extents Overflow File / Attributes File 的位置
├── Catalog File (B-tree) — ★ 所有文件和目录的元数据
│   └── 记录类型: Folder Record / File Record / Thread Record
├── Extents Overflow File (B-tree) — 超过 8 个 extent 的文件
├── Attributes File (B-tree) — 扩展属性 (fork 数据)
├── Allocation File (位图) — 空闲/已分配块
└── Journal — ★ 文件系统变更日志 (高取证价值)
```

### 3.3 HFS+ Journal 取证

HFS+ Journal 记录文件系统元数据变更，类似 NTFS `$LogFile`。可恢复：

- 文件创建/删除记录
- 重命名操作
- 权限变更
- 目录结构调整

```bash
# 解析 HFS+ Journal
# 工具: Sleuth Kit (FSK)
fsstat -t hfs image.dmg                   # HFS+ 卷信息
fls -t hfs -m "/" -r image.dmg           # 列出所有文件 (含已删除)
icat -t hfs image.dmg <inode> > recovered # 恢复指定 inode

# 或使用 mac_apt HFS+ 插件
mac_apt --plugin HFS -i /path/to/image
```

### 3.4 HFS+ → APFS 迁移痕迹

系统从 HFS+ 升级到 APFS 时，可能在以下位置留下迁移痕迹：

```
/Library/Receipts/                     # 安装收据 (含时间戳)
/private/var/db/.AppleSetupDone        # 设置完成标记
/private/var/db/dslocal/nodes/Default/users/  # 用户创建时间 (= 迁移时间)
```

---

## 四、DMG 镜像取证

### 4.1 DMG 类型

| 类型 | 特点 | 取证要点 |
|------|------|---------|
| **UDIF (Raw)** | 无压缩/无加密 | 直接读取，`hdiutil attach` 或 FSK |
| **UDZO (zlib)** | 压缩 | `hdiutil attach -readonly` |
| **UDBZ (bzip2)** | BZ2 压缩 | `hdiutil attach -readonly` |
| **UDCO (ADC)** | ADC 压缩 (Apple 专有) | `hdiutil attach -readonly` |
| **UDxE (加密)** | AES-128/AES-256 | 需密码/恢复密钥 |
| **Sparse Bundle** | 分块存储 | 可在不同备份版本间切换 |

### 4.2 DMG 解密与挂载

```bash
# 查看 DMG 信息
hdiutil imageinfo suspicious.dmg
# 输出: 格式/加密类型/分区方案/文件系统

# 挂载未加密 DMG
hdiutil attach -readonly suspicious.dmg

# 挂载加密 DMG (需密码)
hdiutil attach -readonly encrypted.dmg -stdinpass <<< "password"

# 恢复密钥挂载 (FileVault 加密的 DMG)
diskutil apfs unlockVolume /dev/disk2s1 -recoverykeychain /path/to/recovery.key
```

### 4.3 DMG 取证工具

```bash
# Sleuth Kit 直接解析 (无需挂载)
mmls suspicious.dmg                       # 分区布局
fsstat -t hfs -o 0 suspicious.dmg         # 文件系统信息
fls -t hfs -o 0 -r suspicious.dmg         # 递归列出文件

# 7-Zip (Windows 环境下解压 DMG)
7z x suspicious.dmg -ooutput/

# go-apfs → 解析 DMG 内的 APFS 容器
```

---

## 五、Fusion Drive 取证

### 5.1 Fusion Drive 架构

Fusion Drive 将 SSD + HDD 合并为一个逻辑卷：

```
CoreStorage LVG (Logical Volume Group)
├── LV (Logical Volume) — 用户可见的卷
│   ├── SSD Tier (高速缓存/热数据)
│   └── HDD Tier (大容量/冷数据)
└── CoreStorage 头 → 记录 tier 映射和加密信息
```

### 5.2 Fusion Drive 数据位置

```bash
# 查看 CoreStorage 配置
diskutil cs list

# Fusion Drive 的数据分布策略:
# - 频繁访问的文件 → SSD 层
# - 一次写入/很少读取 → HDD 层
# - 单一文件可能分片在 SSD 和 HDD 上

# 取证影响:
# 仅获取一个物理盘 = 丢失另一个盘上的数据分片
# 必须同时获取 SSD + HDD + CoreStorage 元数据
```

---

## 六、文件删除与恢复

### 6.1 APFS 删除恢复

APFS 的 Copy-on-Write 机制使得已删除文件的数据块**更容易被立即回收**：

| 恢复方法 | 可行性 | 说明 |
|---------|:---:|------|
| APFS 快照恢复 | ✅ 高 | 最主要恢复途径 |
| File Carving | ⚠️ 低 | TRIM 主动清除 + CoW 覆盖 |
| FSEvents 日志 | ✅ 中 | 间接确认文件曾存在+文件名 |
| Spotlight 索引 | ⚠️ 低 | 可能保留已删除文件的元数据 |
| WAL 恢复 | ✅ 中 | SQLite .wal 文件恢复已删除数据库行 |
| Unified Logs 日志 | ✅ 中 | 可能记录了文件操作事件 |

### 6.2 APFS 快照恢复实操

```bash
# 列出 APFS 快照
tmutil listlocalsnapshots /         # Time Machine 本地快照
diskutil apfs listSnapshots /       # 直接用 APFS 命令

# 手动挂载快照
mkdir /tmp/snapshot_mount
mount -t apfs -o ro -s <snapshot_name> /dev/diskXsY /tmp/snapshot_mount

# 恢复文件
cp /tmp/snapshot_mount/Users/victim/Documents/deleted_file.txt ~/recovered/

# ★ 取证价值: Time Machine 本地快照 (即使不连接备份磁盘)
# macOS 每 1 小时自动创建本地快照 (保留 ~24h)
```

### 6.3 SQLite WAL 恢复

```bash
# macOS 大量使用 SQLite + WAL 模式
# WAL 文件中可能包含已删除数据库行

# 恢复 chat.db WAL 中删除的 iMessage
sqlite3 chat.db "PRAGMA wal_checkpoint;"
# → 将 WAL 中的数据合并到主数据库

# 或使用 undark/SQLite-Deleted-Records-Parser
python sqlparse.py chat.db --recover-deleted
```

---

## 七、go-apfs — 新一代开源 APFS 解析器

```bash
# go-apfs (2025 年活跃开发的跨平台 APFS 工具)
# https://github.com/deploymenttheory/go-apfs

# 安装
go install github.com/deploymenttheory/go-apfs/cmd/apfs@latest

# 解析 APFS 快照
apfs snapshot list /dev/disk0s1

# 检查 Keybag
apfs keybag inspect /dev/disk0s1

# 已删除文件恢复
apfs recovery scan /dev/disk0s1 --output recovered/

# 完整性验证
apfs verify /dev/disk0s1
```

---

## 八、跨文件系统时间线构建

### 8.1 APFS 时间戳转换

```python
import datetime

def apfs_ns_to_datetime(nanoseconds):
    """APFS 纳秒时间戳 → datetime"""
    return datetime.datetime.fromtimestamp(nanoseconds / 1e9)

# APFS 时间戳示例
# creation_time = 718364591234567890 ns
# → apfs_ns_to_datetime(718364591234567890) = datetime(2023, 10, 15, 08:30:12)
```

### 8.2 工具链整合

```bash
# 1. 从 APFS 快照提取所有文件时间戳
mac_apt --plugin APFS_FILES -i image.dmg --output apfs_csv/

# 2. 从 FSEvents 提取文件操作事件
mac_apt --plugin FSEVENTS -i image.dmg --output fsevents_csv/

# 3. 从 Unified Logs 提取文件相关事件
log show --archive logarchive/ --predicate 'category == "file"' --style json > file_events.json

# 4. 合并时间线
log2timeline.py --storage timeline.plaso apfs_csv/ fsevents_csv/ file_events.json
psort.py -o l2tcsv timeline.plaso -w unified_timeline.csv
```

---

## 相关页面

- [[03-技术体系/03.1-存储介质与文件系统/APFS文件系统|APFS 文件系统]] — 基础知识/容器/卷/快照/时间戳
- [[macOS取证框架|macOS 取证框架]] — 安全模型/采集方法/工具矩阵
- [[03-技术体系/03.9-密码与加密对抗/全盘加密对抗|全盘加密对抗]] — FileVault 2 破解/hashcat
- [[03-技术体系/03.1-存储介质与文件系统/数据恢复与反删除|数据恢复与反删除]]
- [[03-技术体系/03.1-存储介质与文件系统/文件雕刻-Carving|文件雕刻 Carving]]
