---
tags: [技术体系, 存储, 文件系统, Windows]
category: 存储介质与文件系统
aliases: [NTFS, NT文件系统, New Technology File System]
related: [FAT文件系统, ext4文件系统, 数据恢复与反删除]
---

# NTFS 文件系统

## 概述

NTFS 是 Windows 的标准文件系统，也是计算机取证中最重要的文件系统。其丰富的元数据结构使得取证信息极为丰富。

## 核心概念

| 概念 | 说明 |
|---|---|
| MFT（Master File Table） | 一切的中心，每个文件和目录都有一条 MFT 记录 |
| MFT Record | 每个文件/目录的描述记录，通常 1024 字节 |
| $MFT | MFT 自身文件的记录（通常是 MFT Entry 0） |
| Cluster（簇） | 分配单元，通常 4KB |
| Attribute（属性） | 文件的一切信息（数据/时间戳/名称/安全描述符）都是一个属性 |
| Resident / Non-resident | 属性值 < 约 700 字节时直接存储在 MFT 记录中（常驻），否则存到数据区（非常驻） |
| Journal（$LogFile） | 文件系统操作日志，记录元数据变更 |

## NTFS 布局

```
| Boot Sector | MFT Zone | Data Area | MFT Mirror (first 4 records) |
```

## $MFT 结构

### MFT 记录头（前 56 字节）

| 偏移 | 大小 | 含义 |
|---|---|---|
| 0x00 | 4 字节 | 签名 "FILE" |
| 0x04 | 2 字节 | 更新序列偏移 |
| 0x06 | 2 字节 | 更新序列大小 |
| 0x08 | 8 字节 | $LogFile 序列号（LSN） |
| 0x10 | 2 字节 | 序列号（Sequence Number，用于判断文件是否被删除重建） |
| 0x12 | 2 字节 | 硬链接计数 |
| 0x14 | 2 字节 | 第一个属性偏移 |
| 0x16 | 2 字节 | 标志（0x0001=使用中, 0x0002=目录） |
| 0x18 | 4 字节 | 记录实际使用大小 |
| 0x1C | 4 字节 | 记录分配大小 |
| 0x20 | 8 字节 | 基 MFT 记录引用（多记录文件时） |

## 关键系统文件（元数据文件）

| MFT Entry | 文件名 | 作用 | 取证价值 |
|---|---|---|---|
| 0 | $MFT | MFT 自身 | 文件列表的起点 |
| 1 | $MFTMirr | MFT 前 4 条记录备份 | 校验 MFT 完整性 |
| 2 | $LogFile | 文件系统日志 | **极高**：记录元数据操作历史 |
| 3 | $Volume | 卷信息 | 卷标、版本、脏标志 |
| 4 | $AttrDef | 属性定义表 | 定义各属性类型 |
| 5 | . | 根目录 | 目录树的起点 |
| 6 | $Bitmap | 簇分配位图 | 哪些簇已分配/空闲 |
| 7 | $Boot | 引导扇区 | 包含 BPB |
| 8 | $BadClus | 坏簇列表 | 文件系统的坏簇记录 |
| 9 | $Secure | 安全描述符 | 文件的 ACL 和权限 |
| 10 | $UpCase | 大写字母表 | Unicode 大小写转换 |
| 11 | $Extend | 扩展元数据目录 | $UsnJrnl, $ObjId, $Quota 等子文件 |

## 关键属性类型

| 类型ID | 名称 | 说明 |
|---|---|---|
| 0x10 | $STANDARD_INFORMATION | **MACB 时间戳**（4 个 8 字节时间戳） |
| 0x30 | $FILE_NAME | 文件名、父目录 MFT 引用、**另 4 个 MACB 时间戳** |
| 0x40 | $OBJECT_ID | 对象 ID（GUID），用于追踪文件跨卷移动 |
| 0x80 | $DATA | 文件的实际数据，或非常驻 Data Runs |
| 0x90 | $INDEX_ROOT | 目录索引的根节点（B 树根） |
| 0xA0 | $INDEX_ALLOCATION | 目录索引的分配数据（B 树子节点） |
| 0xB0 | $BITMAP | 属性位图 |

## MACB 时间戳（双份）

NTFS 有两组 MACB 时间戳：

| 时间戳 | $STANDARD_INFORMATION (0x10) | $FILE_NAME (0x30) |
|---|---|---|
| M - Modified | ✅ | ✅ |
| A - Accessed | ✅ | ✅ |
| C - MFT Modified | ✅ | ✅ |
| B - Born/Created | ✅ | ✅ |

**取证关键**：0x30 的时间戳是目录项的一部分，普通用户权限即可修改 0x10 时间戳（timestomp），但修改 0x30 需要更高权限。两组对比可以发现时间戳篡改。

## Data Runs（数据运行列表）

非常驻 $DATA 属性通过 Data Runs 描述数据在磁盘上的位置：

```
长度字节 | 偏移字节 | 长度值 | 偏移值 ...
```

例如 `31 01 2A 3B` 表示：以 1 字节表示长度（0x2A 簇），以 1 字节表示偏移（相对偏移 0x3B 簇，实际是 +0x3B）。

## $LogFile 取证价值

- 记录文件系统元数据的所有操作（创建、删除、重命名、属性修改）
- 循环日志，可以回溯一定时间内的文件系统操作
- 文件被彻底清除后，$LogFile 仍保留其曾经存在的证据
- 结合 $MFT 时间戳交叉验证时间线

## $UsnJrnl (Update Sequence Number Journal)

- 位于 `$Extend\$UsnJrnl`
- 更上层应用友好的变更日志
- 记录了文件名变更、ADS 变更等
- 取证工具：UsnJrnl2Csv（Zimmerman）

## 重要 NTFS 特性

### Alternate Data Streams (ADS)
- 文件可以有多个 $DATA 属性（命名数据流）
- 格式：`filename:streamname`
- 攻击者常用 ADS 隐藏恶意代码
- `dir /r` 可列出 ADS

### 硬链接与符号链接
- 硬链接：多个路径指向同一 MFT 记录
- 符号链接/Junction：指向路径的链接
- 取证时不可忽视多路径指向同一内容的情况

### 稀疏文件与压缩
- 稀疏文件：零填充区域不分配实际空间
- 压缩文件：NTFS 在写入时自动压缩
- EFS 加密文件：文件内容经 EFS 加密，$LOGGED_UTILITY_STREAM 存储密钥信息

## 相关页面

- [[03-技术体系/03.1-存储介质与文件系统/文件雕刻-Carving|文件雕刻]]
- [[03-技术体系/03.1-存储介质与文件系统/数据恢复与反删除|数据恢复与反删除]]
- [[03-技术体系/03.10-反取证技术/时间戳篡改|时间戳篡改]]
- [[05-工具平台/05.2-开源取证工具/Autopsy-TSK|Autopsy/TSK]]
