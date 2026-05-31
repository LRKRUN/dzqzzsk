---
tags: [技术体系, 存储, 文件系统]
category: 存储介质与文件系统
aliases: [MBR, GPT, 分区表]
related: [存储介质基础, NTFS文件系统]
---

# 分区表 MBR / GPT

## MBR（Master Boot Record）

位于磁盘的第一个扇区（LBA 0），是传统 BIOS 系统使用的分区方案。

### 结构

| 偏移 | 大小 | 内容 |
|---|---|---|
| 0x000 | 446 字节 | 引导代码（Bootstrap Code） |
| 0x1BE | 16 字节 | 分区表项 1 |
| 0x1CE | 16 字节 | 分区表项 2 |
| 0x1DE | 16 字节 | 分区表项 3 |
| 0x1EE | 16 字节 | 分区表项 4 |
| 0x1FE | 2 字节 | 签名 0x55AA |

### 每个分区表项（16 字节）

| 偏移 | 大小 | 含义 |
|---|---|---|
| 0x00 | 1 字节 | 启动标志（0x80 = 活动分区） |
| 0x01-0x03 | 3 字节 | CHS 起始地址 |
| 0x04 | 1 字节 | 分区类型（0x07=NTFS, 0x83=Linux, 0x82=Swap） |
| 0x05-0x07 | 3 字节 | CHS 结束地址 |
| 0x08 | 4 字节 | LBA 起始扇区 |
| 0x0C | 4 字节 | 分区总扇区数 |

### 取证关注点
- 只有 4 个主分区（或 3 主 + 1 扩展分区）
- 最大支持 2TB 磁盘（32位 LBA）
- 没有备份，损坏后难以恢复分区布局
- 分区类型字节可能被人为修改以隐藏分区

## GPT（GUID Partition Table）

UEFI 系统标准，是 MBR 的替代方案。

### 结构

| 位置 | 内容 |
|---|---|
| LBA 0 | Protective MBR（保护性 MBR，防止旧工具误操作） |
| LBA 1 | GPT Header（主表头） |
| LBA 2-33 | 分区表项（通常每个 128 字节，共 128 项） |
| LBA 34 ~ -34 | 实际分区数据 |
| LBA -33 ~ -2 | 分区表项备份 |
| LBA -1 | GPT Header 备份 |

### GPT Header 关键字段

- **Signature**："EFI PART"
- **GUID**：磁盘唯一标识符
- **FirstUsableLBA / LastUsableLBA**：可用空间范围
- **PartitionEntryLBA**：分区表位置
- **NumberOfPartitionEntries / SizeOfPartitionEntry**

### 取证关注点
- Header 和分区表在磁盘末尾有备份，可相互校验和恢复
- 支持 128 个分区（无需扩展分区概念）
- 最大支持 9.4ZB（2^64 × 512 字节）
- 每个分区有唯一的 GUID 和名称（可通过名称推断用途）
- MBR 中的 Protective MBR 的存在本身可指示 GPT 使用

## MBR vs GPT 取证对比

| 维度 | MBR | GPT |
|---|---|---|
| 恢复能力 | 弱（无备份） | 强（冗余备份） |
| 隐藏分区检测 | 看分区类型 | 检查分区表完整性 |
| 互操作 | 旧标准，兼容性好 | 需 UEFI 支持 |
| 取证工具 | Autopsy, FTK | 同样支持，GPT 更易恢复 |

## 检测分区方案的实用命令

```bash
# Linux
fdisk -l /dev/sda       # 查看 MBR 或 GPT
gdisk -l /dev/sda       # 专门查看 GPT
mmls image.dd           # Sleuth Kit 查看分区布局

# Windows (PowerShell)
Get-Disk | Select-Object Number, PartitionStyle
```

## 相关页面

- [[03-技术体系/03.1-存储介质与文件系统/存储介质基础|存储介质基础]]
- [[03-技术体系/03.1-存储介质与文件系统/NTFS文件系统|NTFS 文件系统]]
- [[03-技术体系/03.1-存储介质与文件系统/数据恢复与反删除|数据恢复]]
