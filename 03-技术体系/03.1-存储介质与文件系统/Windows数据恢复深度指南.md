---
tags: [技术体系, 存储介质, 数据恢复, Windows, MBR, GPT, NTFS, FAT, exFAT, VSS, 动态磁盘, 回收站]
category: 存储介质与文件系统
aliases: [Windows Data Recovery, Windows数据恢复, 分区恢复, 删除恢复, VSS Forensics, 回收站取证]
related: [分区表-MBR-GPT, FAT文件系统, NTFS文件系统, 数据恢复与反删除, 文件雕刻-Carving, RAID重组, Windows取证框架]
---

# Windows 数据恢复深度指南

本页是 Windows 数据恢复的**全链路实战指南**，覆盖分区表修复→文件系统删除恢复→动态磁盘→VSS 卷影拷贝→回收站取证→文件雕刻。分区表结构和文件系统基础理论参见已有专题页（[[03-技术体系/03.1-存储介质与文件系统/分区表-MBR-GPT|分区表 MBR/GPT]]、[[03-技术体系/03.1-存储介质与文件系统/NTFS文件系统|NTFS 文件系统]]、[[03-技术体系/03.1-存储介质与文件系统/FAT文件系统|FAT 文件系统]]）。本页聚焦**实战恢复流程**和 KB 完全缺失的主题（exFAT 深度、动态磁盘、VSS、回收站）。

---

## 一、分区表恢复实战

### 1.1 MBR 损坏修复

```
MBR 512 字节结构:
┌──────────────┬──────────────────┬────────────┐
│ 0-445: 引导代码 (446B)          │ 必须存在     │
│ 446-461: 分区表条目1 (16B)      │ ★ 恢复目标   │
│ 462-477: 分区表条目2 (16B)      │             │
│ 478-493: 分区表条目3 (16B)      │             │
│ 494-509: 分区表条目4 (16B)      │             │
│ 510-511: 0x55AA 签名           │ 必须存在     │
└──────────────┴──────────────────┴────────────┘
```

**场景 1：引导代码损坏（磁盘仍可识别分区）**

```bash
# Windows 启动修复
bootrec /fixmbr      # 重建 MBR 引导代码(不碰分区表)
bootrec /fixboot     # 修复引导扇区
bootrec /rebuildbcd  # 重建 BCD

# Linux 下重写 MBR 引导代码(保留分区表)
dd if=/dev/zero of=/dev/sda bs=446 count=1  # 清零引导代码
# 然后恢复引导代码(保留原有分区表)
```

**场景 2：分区表损坏（磁盘显示"未初始化"）**

```bash
# 手工定位分区表条目
hexdump -C -s 446 -n 64 /dev/sda  # 查看 4 个分区条目
# 每个条目 16 字节:
# 字节 0:   引导标志 (0x00=非活动, 0x80=活动)
# 字节 1-3: CHS 起始地址
# 字节 4:   分区类型 (0x07=NTFS, 0x0B=FAT32, 0x42=动态磁盘, 0xEE=GPT保护)
# 字节 5-7: CHS 结束地址
# 字节 8-11: LBA 起始扇区 (小端序)
# 字节 12-15: 扇区总数 (小端序)

# 常见分区类型:
# 0x07 = NTFS / HPFS
# 0x0B = FAT32 (CHS)
# 0x0C = FAT32 (LBA)
# 0x83 = Linux
# 0x82 = Linux Swap
# 0xEE = GPT Protective MBR
# 0x42 = Windows Dynamic Disk
```

**场景 3：TestDisk 自动恢复（最常用）**

```bash
# TestDisk 扫描丢失的分区
testdisk /dev/sda
# 交互流程:
# 1. Create log
# 2. 选择磁盘 → [Proceed]
# 3. 选择分区表类型 (Intel/EFI GPT)
# 4. [Analyse] → [Quick Search]
# 5. 若找到丢失分区 → [Write] 写入分区表
# 若 Quick Search 无结果 → [Deeper Search] (扫描每个柱面)

# TestDisk 命令行模式
testdisk /list             # 列出所有磁盘
testdisk /analyze /dev/sda # 非交互分析
```

### 1.2 GPT 损坏修复

GPT 有天然容错能力 — 主 GPT Header 位于 LBA 1，备份位于磁盘最后一个 LBA：

```
GPT 磁盘布局:
┌──────────────────┐
│ LBA 0: Protective MBR  │ ← 可重建(单条目 0xEE)
│ LBA 1: GPT Header      │ ← ★ 主头(可损坏)
│ LBA 2-33: 分区条目     │ ← 128条×128字节
│ LBA 34-...: 数据分区   │
│ LBA -34:-2: 备份分区条目│ ← ★ 备份(最后一招)
│ LBA -1: 备份 GPT Header│ ← ★ 恢复主头的来源
└──────────────────┘
```

```bash
# gdisk 恢复 GPT
gdisk /dev/sda
# r → recovery menu
# b → use backup GPT header (从磁盘末尾恢复主GPT头)
# c → use backup partition table (从备份恢复分区表)
# w → write changes

# Protective MBR 损坏重建
# GPT 磁盘的 Protective MBR 只有一个 0xEE 类型条目
# 覆盖 LBA 0 的整个磁盘范围
printf '\x00\x00\x02\x00\xEE\xFF\xFF\xFF\x01\x00\x00\x00\xFF\xFF\xFF\xFF' | \
  dd of=/dev/sda bs=1 seek=446 count=16 conv=notrunc
```

### 1.3 分区表 Carving（当恢复工具失败时）

手动扫描已知文件系统签名来定位分区起始位置：

```bash
# NTFS 签名: "NTFS    " (偏移 3)
# FAT32 签名: "MSDOS5.0" (偏移 3)
# ext4 签名: 0xEF53 (偏移 0x38)
# HFS+ 签名: "H+" (偏移 1024)

# 扫描磁盘上的 NTFS 卷起始
xxd /dev/sda | grep "4e 54 46 53 20 20 20 20"  # "NTFS    "

# 或使用 Sleuth Kit
mmls /dev/sda          # 读取现有分区表
fsstat -t ntfs /dev/sda1  # 验证文件系统完整性

# 使用 parted 救援模式
parted /dev/sda rescue START END
# 自动在指定扇区范围内搜索文件系统签名
```

### 1.4 实战案例

| 场景 | 症状 | 恢复方案 |
|------|------|---------|
| 误删分区 (diskpart clean) | 磁盘显示"未分配" | TestDisk Quick Search → 几乎100%成功 |
| Ghost 误覆盖 | 分区变小/错误分区 | TestDisk Deeper Search → 找到旧分区边界 |
| 磁盘初始化 | 提示"初始化磁盘" | **不要初始化!** TestDisk 扫描 |
| EBR 链断裂 | 扩展分区中部分逻辑分区丢失 | 手工追踪 EBR 链表，每个EBR指向下一个EBR的LBA |

---

## 二、FAT32 数据恢复

### 2.1 删除恢复原理

```
FAT32 文件删除时发生:
┌─────────────────────────────────┐
│ 1. 目录项首字节 → 0xE5         │ ← 标记"未使用"
│ 2. FAT 链中所有簇 → 0x00000000 │ ← 释放簇链
│ 3. 数据簇内容 → 不变!          │ ← ★ 恢复关键
│ 4. LFN 长文件名条目 → 不变      │ ← 保留原始文件名
└─────────────────────────────────┘
```

```bash
# TSK 恢复已删除 FAT32 文件
fsstat image.dd -o <offset>        # 查看卷信息
fls -r -d image.dd -o <offset>     # ★ 列出已删除文件(-d参数)
# 输出示例:
# r/r * 4567: deleted_document.docx  ← *号表示已删除
# 其中 4567 是 inode(簇号)

icat image.dd -o <offset> 4567 > recovered.docx  # 恢复文件内容

# 批量恢复所有已删除文件
tsk_recover -d image.dd -o <offset> recovered_dir/
```

### 2.2 FAT32 碎片化问题

```
非碎片化文件 (可恢复):
FAT链: [100]→[101]→[102]→[103]→EOF
→ icat 可完整恢复

碎片化文件 (不可恢复):
FAT链已清零 → 仅知道起始簇(目录项中) → 无法确定后续簇
→ 只能 carving 恢复(按文件签名提取)
→ Foremost/PhotoRec 扫描该区域
```

### 2.3 CHKDSK 残留分析

```bash
# Windows 运行 chkdsk 后的残留
dir C:\FOUND.000\
# 包含 .CHK 文件 — chkdsk 恢复的"孤儿"数据

# 取证分析 .CHK 文件
file FILE0001.CHK       # 识别真实文件类型
binwalk FILE0001.CHK    # 检测嵌入文件
```

### 2.4 FAT32 快速格式化恢复

```
快速格式化变化:
├── FAT 表 → 全部清零 ✓ (分配信息丢失)
├── 根目录 → 清零 ✓ (根目录文件列表丢失)
├── 数据簇 → 不变 ✗ (数据完好!)
└── 子目录 → 不变 ✗ (子目录内容完好!)

→ TestDisk: 从子目录残留数据重建目录结构
→ Photorec: 按签名从数据簇中恢复文件
```

---

## 三、exFAT 文件系统深度

exFAT 为闪存介质优化设计，与 FAT32 有根本性差异。这是 KB 完全缺失的主题。

### 3.1 与 FAT32 的关键差异

| 特性 | FAT32 | exFAT |
|------|-------|-------|
| 最大文件 | 4GB | 16EB |
| 分配方式 | FAT 链 (链表) | **Bitmap** (位图) |
| 目录条目 | 32字节固定 | **83字节条目集**(1-N个条目组成一个记录) |
| 时间戳 | 2秒精度 | 10毫秒精度(UTC) |
| 校验和 | 无 | 目录条目集校验和 |
| 事务安全 | 无 | **TFAT** (事务性FAT, 可选) |
| Upcase Table | 无 | 卷级大小写转换表 |

### 3.2 exFAT 卷结构

```
exFAT 卷布局:
┌──────────────────────────────┐
│ LBA 0-11: 引导区域           │
│ ├── Main Boot Sector         │ ★ 含卷参数(簇大小/扇区数/FAT偏移)
│ ├── Extended Boot Sectors    │
│ └── OEM Parameters           │
│ LBA 12: FAT (极简,通常仅1簇) │ 仅记录坏簇,正常分配全为0
│ LBA 13: Bitmap               │ ★ 位图 (1bit=1簇, 0=空闲/1=已分配)
│ LBA 14: Upcase Table         │ Unicode 大小写转换表
│ LBA 15+: 数据区              │ ── 目录条目 + 文件数据 ──
│   目录条目: 83字节×N组成1记录 │
│   ├── 条目1: "文件名"类型     │ ★ 包含分配簇信息
│   ├── 条目2: "流扩展"类型    │ ★ 有效数据长度/起始簇/文件名长度
│   └── 条目3: "文件名"类型    │ 实际文件名字符串(Unicode)
└──────────────────────────────┘
```

### 3.3 exFAT 删除恢复

```
exFAT 文件删除时发生:
┌────────────────────────────────────┐
│ 1. 目录条目首字节 → 0x05         │ ← 标记"未使用"(vs FAT32 0xE5)
│ 2. Bitmap 对应位 → 0 (空闲)      │ ← 释放簇
│ 3. 校验和 → 重新计算             │ ← 移除该条目后的新校验和
│ 4. 数据簇 → 不变!                │ ← ★ 恢复关键
│ 5. 文件名条目 → 不变              │ ← 可恢复文件名
└────────────────────────────────────┘
```

```bash
# 识别 exFAT
fsstat image.dd -o <offset>
# File System Type: exFAT
# Cluster Size: 131072 (128KB — 通常比FAT32大)
# Volume Size (Bytes): ...

# 列出所有文件(含已删除)
fls -r image.dd -o <offset>
fls -r -d image.dd -o <offset>  # 仅已删除文件

# 恢复文件
icat image.dd -o <offset> <inode> > recovered.file
```

### 3.4 exFAT 格式化恢复

```
exFAT 快速格式化:
├── 重建 Bitmap(全0,所有簇标记为空闲)
├── 重建 Upcase Table
├── 重建根目录(空)
├── 数据簇 → 不变!
└── 校验和 → 重新计算

→ 恢复方法: 扫描数据区中残留的目录条目集
→ 工具: TestDisk (支持exFAT), R-Studio, UFS Explorer
```

---

## 四、NTFS 数据恢复深度

### 4.1 五层恢复体系

```
┌─────────────────────────────────────────────────────┐
│  恢复优先级 (高→低, 对应数据持久性 高→低)            │
│                                                     │
│  L1: VSS 卷影副本 (完整文件快照)                    │  ← 最可靠
│  L2: $MFT 未分配记录 (IN_USE=0但记录完整)          │  ← 最常用
│  L3: $I30 INDX Slack (父目录B-tree残留)            │  ← 最后防线
│  L4: $UsnJrnl (变更日志)/$LogFile (事务日志)       │  ← 辅助佐证
│  L5: Raw Data Carving (签名扫描未分配空间)          │  ← 最不可靠
└─────────────────────────────────────────────────────┘
```

### 4.2 L2: $MFT 未分配记录恢复

```bash
# 标准 TSK 恢复流程
mmls image.dd                              # 找分区布局
fsstat image.dd -o 2048                    # 卷信息
fls -r image.dd -o 2048                    # ★ 所有文件(含活跃)
fls -r -d image.dd -o 2048                 # ★ 仅已删除文件
# 输出: r/r * 456-128-3: secret.xlsx      ← *号表示已删除
#       r/r * 789-128-3: malware.exe

# 恢复文件
icat image.dd -o 2048 456-128-3 > recovered.xlsx

# 查看 MFT 记录详情
istat image.dd -o 2048 456
# 输出: MFT Entry Header, 各属性数据, 删除时间, Data Runs

# MFT2SQL (2025) — 将 MFT 导出为 SQLite 查询
git clone https://github.com/MFT2SQL/MFT2SQL
MFT2SQL.exe --image image.dd --output mft.db
# 然后 SQL 查询已删除文件:
# SELECT * FROM mft_entries WHERE in_use = 0;
# 按路径/时间/扩展名过滤
```

### 4.3 L3: $I30 INDX Slack — 最后防线

当 MFT 记录已被覆盖时，父目录的 INDX B-tree 中可能还残留旧的 `$FILE_NAME` 条目：

```
正常目录 B-tree 节点(4KB):
┌──────────────────────────────┐
│ INDX Header                  │
├──────────────────────────────┤
│ FileA $FN entry (活跃)       │ ← 正常
│ FileB $FN entry (活跃)       │ ← 正常
│ ─── Slack 空间 ────────────  │
│ FileC $FN entry (已删除残留) │ ← ★ 取证金矿!
│ FileD $FN entry (已删除残留) │ ← ★ MFT已被覆盖但此处还在
└──────────────────────────────┘
```

```bash
# INDXRipper — 专门解析 $I30 slack
INDXRipper.exe //./C: --deleted-dirs output.csv
# 输出 CSV 列: 文件名 | MFT引用号 | 文件大小 | MACB时间戳 | 目录路径

# 或从镜像中手动提取
fls -r image.dd -o <offset> | grep -E "\*/"  # 找目录
istat image.dd -o <offset> <DIR_INODE>         # 查看INDX属性
```

### 4.4 时间戳篡改检测

```bash
# NTFS 文件有多达 8 个时间戳(2组 × 4个):
# $STANDARD_INFORMATION ($SI): Creation/Modification/MFT Change/Access
# $FILE_NAME ($FN):          Creation/Modification/MFT Change/Access

# 检查 $SI vs $FN 不一致
# 使用 MFTECmd (Zimmerman)
MFTECmd.exe -f image.dd --csv output/
# 输出包含 $SI 和 $FN 两组时间 — 对比 Creation/Modification 差异

# 纳秒精度检测
# 真实时间戳: 131683876627452045 (随机低位)
# 伪造时间戳: 131683876620000000 (zero-filled低位 → 暴露!)
# 任何末尾 N 位全为零的 NTFS 时间戳高度可疑
```

### 4.5 $UsnJrnl / $LogFile 恢复

```bash
# $UsnJrnl — 文件系统变更日志 (高价值)
UsnJrnl2Csv.exe /USN C:\$Extend\$UsnJrnl:$J /output=usn.csv
# 包含: 文件名/时间戳/操作类型(创建/删除/重命名/修改)/MFT引用号
# 可恢复已删除文件的文件名+删除时间

# $LogFile — NTFS 事务日志
LogFileParser.exe C:\$LogFile /output=logfile.csv
# 可恢复: 最近几分钟到几小时的文件元数据操作

# fls 命令中可查看与 usnjrnl 相关的元数据
fls -m "/" -r image.dd -o <offset> > bodyfile.txt
# 配合 mactime 构建时间线:
mactime -b bodyfile.txt -d > timeline.csv
```

### 4.6 MFT Slack 空间恢复

```bash
# 提取 MFT 的未分配部分 (已删除记录仍残留在 MFT 内)
blkls image.dd -o <offset> > unallocated.bin

# 搜索 MFT 记录签名 "FILE" (0x46494C45)
# MFT 记录以 "FILE" 开头, "BAAD" 表示损坏
strings -t d unallocated.bin | grep -E "FILE|BAAD"

# 手动提取残留 MFT 记录的 $DATA 属性
# 使用 xxd 定位, 然后 dd 截取
```

### 4.7 Data Runs 手工解析

```bash
# NTFS istat 输出示例:
# Type: $DATA (128-3)   Name: $Data
# Resident: No
# Size: 5242880 bytes (5MB)
# Runs:
#   31 01 2A 3B  → 起始簇 59, 长度 42 簇
#   31 04 4C 2B 01  → 起始簇 60, 长度 300 簇

# 第一个 Run: 31 01 2A 3B
#   0x31: 长度1字节+偏移3字节
#   0x01: 长度=1簇
#   0x2A: 偏移=42簇 ← 相对于起始簇0
#   解析: 起始簇 59 (由前一个Run的起始簇+偏移), 长度 1 簇

# 提取 Data Runs 对应的原始数据
blkcat image.dd -o <offset> <start_cluster> <num_clusters> > recovered.bin
```

---

## 五、动态磁盘 (LDM) 深度

这是 KB 完全缺失的主题。Windows 动态磁盘使用 Logical Disk Manager (LDM) 替代传统分区表。

### 5.1 动态磁盘 vs 基本磁盘

| 特性 | 基本磁盘 | 动态磁盘 |
|------|---------|---------|
| 分区信息 | MBR/GPT 分区表 | **LDM 数据库**(磁盘末尾 1MB) |
| 卷类型 | 主分区/逻辑分区 | Simple/Spanned/Striped/Mirrored/RAID-5 |
| 多盘支持 | 每盘独立 | 卷可跨多个物理盘 |
| GPT 标识 | 正常 GPT | GPT + `5808C8AA-...` GUID 分区 |
| MBR 标识 | Type 0x07/0x0B 等 | **Type 0x42** |

### 5.2 LDM 磁盘布局

```
动态磁盘布局:
┌──────────────────────────────┐
│ MBR (type 0x42 覆盖全盘)    │ ← 或 GPT + LDM 元数据分区
├──────────────────────────────┤
│ LDM 数据区(卷数据)           │ ← 用户数据存储在这里
├──────────────────────────────┤
│ ─ 磁盘末尾 1MB Private Region ─│ ← ★ LDM 数据库
│  ├── PRIVHEAD (512B)         │ ← 私有头 "PRIVHEAD" 签名
│  ├── TOC (目录表)           │ ← 指向各数据库组件
│  ├── VMDB (卷管理数据库)     │ ← ★ 卷配置(盘序/类型/大小/偏移)
│  ├── KLOG (日志)            │ ← LDM 事务日志
│  └── 备份 PRIVHEAD           │ ← 容错
└──────────────────────────────┘
```

### 5.3 动态磁盘检测与解析

```powershell
# Windows 检测
diskpart
list disk
# 动态磁盘在 "Dyn" 列显示 "*" 号

Get-Disk | Select-Object Number, FriendlyName, PartitionStyle, IsReadOnly
# IsDynamic = True

# LDM 卷信息
diskpart
select disk 1
detail disk
# 显示卷类型(Simple/Spanned/Striped/Mirrored/RAID-5)

# Windows 管理
diskmgmt.msc  # 图形界面查看动态卷状态(Foreign/Online/Missing)
```

```bash
# Linux 检测动态磁盘
fdisk -l /dev/sda
# /dev/sda1 类型为 "Microsoft Windows LDM data" (type 42)

# TSK ldminfo 解析 LDM 数据库
ldminfo /dev/sda
# 输出: 卷名称、类型、大小、盘序(多盘场景)
```

### 5.4 LDM 卷类型

| 卷类型 | 英文 | 最少磁盘 | 冗余 | 特点 |
|--------|------|:---:|:---:|------|
| 简单 | Simple | 1 | ❌ | 同基本分区 |
| 跨区 | Spanned | 2 | ❌ | 多个磁盘串联为一个大卷，容量=盘A+盘B |
| 带区 | Striped | 2 | ❌ | RAID-0，数据条带分布，性能好 |
| 镜像 | Mirrored | 2 | ✅ | RAID-1，数据完整复制到第二块盘 |
| RAID-5 | RAID-5 | 3 | ✅(1盘容错) | 带奇偶校验的条带 |

### 5.5 动态磁盘恢复工具

```bash
# R-Studio — 自动识别 LDM 并重组卷
# UFS Explorer — 支持复杂 LDM 重建
# DMDE — 免费版可解析 LDM 结构

# TSK ldminfo + mmls 验证
ldminfo /dev/sda        # 查看 LDM 数据库
mmls /dev/sda           # 验证分区布局

# 摘盘重建流程:
# 1. 同时镜像所有动态磁盘成员
# 2. ldminfo 分析每个盘的 LDM 数据库
# 3. 确定卷类型+盘序
# 4. R-Studio/UFS 自动组装或手动指定参数
```

### 5.6 Foreign Disk 导入

```powershell
# 多盘取证场景: 将动态磁盘从嫌疑机器迁移到分析环境
# 磁盘管理器显示 "Foreign" → 需要导入
diskpart
select disk 2
import foreign
# 或
diskpart
select disk 2
online disk
```

---

## 六、卷影拷贝 (VSS) 取证

这是 KB 完全缺失的主题，也是 Windows 数据恢复的**最强大武器**。

### 6.1 VSS 架构

```
VSS 四组件:
┌──────────────┐    ┌──────────────┐
│  VSS Writer  │    │ VSS Provider │
│  (应用级)     │    │ (存储级)      │
│  SQL/Exchange │    │ MS Software  │
│  /NTDS/Hyper-V│    │ Shadow Copy  │
└──────┬───────┘    └──────┬───────┘
       │                   │
       └─────────┬─────────┘
                 ↓
         ┌──────────────┐
         │VSS Coordinator│ ← VSS 服务调度
         └──────┬───────┘
                ↓
         ┌──────────────┐
         │VSS Requestor  │ ← 触发快照(系统保护/备份软件)
         │(System/Backup)│
         └──────────────┘

快照存储位置:
┌──────────────────────────────────────┐
│ C:\System Volume Information\       │
│   (隐藏目录,即便管理员也需特殊权限)  │
│ 含 differencing area 差异数据        │
│ NTFS: Shadow Copy 存储在卷内的隐藏文件│
└──────────────────────────────────────┘
```

### 6.2 VSS 管理命令

```cmd
:: 列出所有卷影副本
vssadmin list shadows
:: 输出: Shadow Copy Set ID, Shadow Copy ID, 创建时间, 源卷

:: 列出快照存储空间使用
vssadmin list shadowstorage
:: 输出: 每个卷的分配空间/已用空间/最大空间

:: 列出 VSS Writer (应用集成)
vssadmin list writers
:: 检查是否有 writer 故障(可能导致快照不完整)

:: 手动创建快照
vssadmin create shadow /for=C:

:: 删除快照 (攻击者常用!)
vssadmin delete shadows /for=C: /oldest
vssadmin delete shadows /all          :: ★ 攻击者清除手段

:: diskshadow (更强大的交互式工具)
diskshadow
set context persistent
set verbose on
add volume C:
create
```

### 6.3 挂载 VSS 快照实战

```cmd
:: 方法1: mklink 符号链接
vssadmin list shadows
:: 获取 Shadow Copy Volume 路径, 例如:
:: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1
mklink /d C:\vss_mount \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\
:: 浏览 C:\vss_mount\ 即可访问快照内容

:: 方法2: VSCMount (一键挂载所有快照)
VSCMount.exe
:: 将所有卷的 VSS 快照挂载到 C:\vsc\ 下的子目录

:: 方法3: ShadowCopyView (Nirsoft GUI)
:: 图形界面 → 选择卷 → 列出所有快照 → 双击挂载 → 浏览文件

:: 方法4: 挂载为独立盘符(使用 Symbolic Link)
subst X: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\
```

### 6.4 VSS 取证工具

| 工具 | 功能 | 特点 |
|------|------|------|
| **VSCMount** | 一键挂载所有VSS快照 | 自动枚举所有卷的所有快照 |
| **ShadowCopyView** | GUI浏览快照内容 | 可导出文件/查看属性 |
| **Shadow Explorer** | GUI浏览+提取 | 类文件管理器界面 |
| **VhdTool** | 转换VSS快照为VHD | 可挂载到虚拟机或磁盘管理 |

### 6.5 VSS 取证价值

**场景 1：恢复勒索软件加密前的文件**

```
勒索软件加密 Desktop\*.docx → 删除原始文件
  → 挂载加密前 1 小时的 VSS 快照
  → 快照中文件完好 → 直接从快照恢复
  → 无需支付赎金!
```

**场景 2：恢复已删除/修改文件的多个历史版本**

```
文件 secret.docx 在 5/20 被修改后覆盖保存
  → VSS 可能保存了 5/15、5/18、5/19 的快照
  → 挂载不同时间点的快照 → 对比内容差异
  → 重建文件修改历史
```

**场景 3：追溯用户活动**

```
分析不同时间点的快照 → 文件增减/修改时间线
  → 结合 $UsnJrnl → 精确重建用户操作序列
```

### 6.6 反取证对抗 — VSS 删除检测

攻击者常删除 VSS 快照来销毁证据：

```cmd
:: 攻击者的命令
vssadmin delete shadows /all
wmic shadowcopy delete
diskshadow → delete shadows all
```

**检测 VSS 删除：**
```bash
# 1. Windows Event Log
# Event ID 22 (Security) — Volume Shadow Copy Service 错误
# Event ID 8233 (VSS) — shadow copy deleted

# 2. $UsnJrnl 记录
# VSS 快照文件位于 \System Volume Information\
# 该目录下大量文件删除事件 = VSS 被清除

# 3. 注册表残留
# HKLM\SYSTEM\CurrentControlSet\Services\VSS\Diag

# 4. 残留 VSS 文件（即使 vssadmin 删除后磁盘上可能残留）
```

### 6.7 服务器场景 VSS

| 服务器角色 | VSS Writer | 快照内容 |
|-----------|-----------|---------|
| **Active Directory** | NTDS Writer | `ntds.dit` (AD 数据库) |
| **Exchange** | Exchange Writer | 邮箱数据库 (.edb) |
| **SQL Server** | SQL Writer | 数据库文件 (.mdf/.ldf) |
| **Hyper-V** | Hyper-V Writer | 虚拟机 VHD/VHDX |
| **SharePoint** | SharePoint Writer | 内容数据库 |
| **Windows Server Backup** | Backup Writer | 全卷快照 |

---

## 七、回收站取证

### 7.1 Win10/11 回收站结构（$I/$R 体系）

```
C:\$Recycle.Bin\
├── S-1-5-21-<SID-User1>\        ← 每个用户独立的 SID 目录
│   ├── $I<6CHAR>.docx           ← 元数据文件 (删除时间/原始路径)
│   ├── $R<6CHAR>.docx           ← 文件内容 (与 $I 共享 6 位随机字符)
│   ├── $I<6CHAR>.pdf
│   └── $R<6CHAR>.pdf
├── S-1-5-21-<SID-User2>\
│   └── ...
└── Desktop.ini                   ← 系统文件
```

### 7.2 $I 文件格式

```
$I 元数据文件结构 (Win10/11 新版, 长度可变):
Offset  Size  Field
0x00    8     头部 (Version + FileSize)
0x08    4     原文件大小 (字节)
0x0C    8     删除时间 (FILETIME, 64-bit, UTC)
0x14    N     Unicode 原始路径 (以\0结尾)

# 旧版 INFO2 格式 (WinXP/Vista, 固定800字节):
Offset  Size  Field
0x00    8     签名 (0x04/0x05)
0x0C    280   Unicode 原始路径
0x128   8     文件大小
0x130   8     删除时间 (FILETIME)
```

### 7.3 回收站解析工具

```bash
# Rifiuti2 — 跨平台 INFO2/$I 解析
rifiuti2 --legacy C:\$Recycle.Bin\INFO2  # INFO2格式
rifiuti2 C:\$Recycle.Bin\S-1-5-21-*\    # $I格式
# 输出 CSV: 文件名/原始路径/删除时间/文件大小/用户SID

# RBCmd (Zimmerman) — $I 文件解析
RBCmd.exe -d C:\$Recycle.Bin\ --csv output/

# PowerShell 快速查看
Get-ChildItem -Path C:\$Recycle.Bin\ -Recurse -Force -File
```

### 7.4 取证要点

- **跨用户分析**: 每个 SID 子目录对应一个用户 → 可以确定哪个用户删除了哪个文件
- **删除时间**($I): 区分用户手动删除 vs 脚本/恶意软件批量删除(秒级时间窗口内大量文件)
- **原始路径**($I): 追踪文件删除时的真实位置(即使文件多次移动)
- **$R 文件**: 可以直接读取/复制出来 → 无需特殊工具
- **回收站绕过**: Shift+Del 删除的文件**不会进入回收站** → 需 VSS/MFT 恢复
- **USB 驱动器删除**: 默认不进回收站 → 除非特殊配置(驱动器创建回收站目录)

---

## 八、实战恢复工具矩阵（2025）

| 工具 | 类型 | 许可证 | 最佳场景 |
|------|------|------|---------|
| **TestDisk** | 分区恢复 | 开源 | 分区表修复/丢失分区恢复/MBR重写 |
| **gdisk** | 分区管理 | 开源 | GPT修复(备份恢复主头) |
| **R-Studio** | 综合恢复 | 商业 | 分区+文件+RAID+动态磁盘+LDM |
| **DMDE** | 分区+文件 | 免费/商业 | 快速扫描+目录结构重建 |
| **UFS Explorer** | 综合恢复 | 商业 | 复杂RAID/多文件系统/LDM/Storage Spaces |
| **Recuva** | 文件恢复 | 免费 | 快速文件级恢复(简单删除) |
| **MFT2SQL** | NTFS解析 | 开源(2025) | MFT→SQLite查询+文件carve |
| **INDXRipper** | $I30分析 | 开源 | $I30 slack 已删除文件恢复 |
| **exhume_ntfs** | NTFS解析 | 开源(2025) | 全面NTFS解析+MFT重用检测+E01支持 |
| **MFTool** | NTFS读取 | 开源(2025) | 绕过文件锁读取锁定/删除文件 |
| **VSCMount** | VSS挂载 | 免费 | 一键挂载所有VSS快照 |
| **ShadowCopyView** | VSS浏览 | 免费 | GUI浏览VSS快照内容+文件导出 |
| **Shadow Explorer** | VSS浏览 | 免费 | 类资源管理器界面浏览快照 |
| **Rifiuti2** | 回收站 | 开源 | 回收站$I/INFO2解析(Windows+Linux+Mac) |
| **RBCmd** | 回收站 | 免费 | Zimmerman $I解析器(CSV输出) |
| **Photorec** | 文件雕刻 | 开源 | 签名识别恢复(300+文件类型) |
| **foremost** | 文件雕刻 | 开源 | 基于foremost.conf的签名恢复 |
| **scalpel** | 文件雕刻 | 开源 | 高性能数据库内雕刻+多线程 |

---

## 九、实战恢复决策树

```
发现数据丢失
  │
  ├── 磁盘级别 (分区消失/磁盘变"未初始化"/文件系统无法挂载)
  │   ├── 磁盘显示"未初始化" → 不要初始化! → TestDisk 扫描
  │   ├── 分区消失/误删 → TestDisk Quick Search → Write 恢复
  │   ├── 分区存在但无法挂载 → fsstat 检查 → 引导扇区损坏?
  │   ├── GPT 磁盘 → 尝试 gdisk 从末尾恢复备份 GPT Header
  │   └── 全部失败 → Hexdump 扫描文件系统签名 → 手工分区
  │
  ├── 卷级别 (分区可挂载但数据丢失)
  │   ├── 快速格式化 → TestDisk(重建FS元数据) / MFT2SQL(NTFS扫描MFT)
  │   ├── 误Ghost覆盖 → TestDisk Deeper Search
  │   └── 动态磁盘卷失败 → ldminfo LDM解析 → R-Studio/UFS重建
  │
  ├── 文件级别 (单个/批量文件丢失)
  │   ├── 回收站还存在 → $I/$R 分析(Rifiuti2/RBCmd) → 直接恢复
  │   ├── 简单删除(Delete键) → VSS快照检查 → fls -d → icat
  │   ├── Shift+Del 永久删除 → VSS(第一优先!) → $MFT unallocated → INDXRipper($I30 slack)
  │   ├── 文件夹整体删除 → INDXRipper(从父目录$I30恢复条目) → MFT2SQL → VSS
  │   └── 勒索软件加密 → VSS恢复(★ 最高优先级!) → $UsnJrnl分析时间线
  │
  ├── 文件内容级别 (文件已损坏/部分覆盖)
  │   └── 文件雕刻 → foremost/photorec → 按文件类型签名恢复
  │
  └── 特殊场景
      ├── 加密卷 → BitLocker解密优先 → 再进行恢复
      ├── 多盘动态磁盘 → 同时镜像所有盘 → LDM重组
      ├── SSD → TRIM使删除数据无法恢复 → VSS/未覆盖区域为唯一希望
      └── 虚拟磁盘(VHD/VHDX) → 挂载为虚拟盘后同上述流程
```

### 核心原则

1. **停止写入** — 数据丢失后立即停止对目标磁盘的任何写入操作
2. **镜像优先** — 制作完整的磁盘镜像(DD/E01) → 在镜像上操作
3. **从上到下** — 先尝试简单的恢复方法 → 逐渐深入到复杂方法
4. **交叉验证** — 组合使用 MFT/SI30/UsnJrnl/LogFile/VSS 多源佐证
5. **Document Everything** — 记录每一步操作的时间/工具/参数

---

## 相关页面

- [[03-技术体系/03.1-存储介质与文件系统/分区表-MBR-GPT|分区表 MBR/GPT]] — MBR/GPT 结构详解
- [[03-技术体系/03.1-存储介质与文件系统/FAT文件系统|FAT 文件系统]] — FAT12/16/32 结构
- [[03-技术体系/03.1-存储介质与文件系统/NTFS文件系统|NTFS 文件系统]] — $MFT/属性/MACB 时间戳结构
- [[03-技术体系/03.1-存储介质与文件系统/数据恢复与反删除|数据恢复与反删除]] — 删除恢复方法论/各文件系统对比
- [[03-技术体系/03.1-存储介质与文件系统/文件雕刻-Carving|文件雕刻 Carving]] — 签名识别/foremost/photorec
- [[03-技术体系/03.1-存储介质与文件系统/RAID重组|RAID 重组]] — RAID 恢复方法论
- [[03-技术体系/03.2-操作系统取证/Windows取证框架|Windows 取证框架]] — Windows 磁盘 artifact 总览
- [[03-技术体系/03.9-密码与加密对抗/全盘加密对抗|全盘加密对抗]] — BitLocker 解密(恢复前提)
