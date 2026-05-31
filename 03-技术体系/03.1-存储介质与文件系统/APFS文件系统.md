---
tags: [技术体系, 存储, 文件系统, macOS]
category: 存储介质与文件系统
aliases: [APFS, Apple File System]
related: [NTFS文件系统, ext4文件系统, macOS取证框架]
---

# APFS 文件系统

## 概述

APFS（Apple File System）是 Apple 2017 年推出的现代文件系统，替代 HFS+，用于 macOS、iOS、watchOS、tvOS。APFS 的设计理念与 NTFS/ext4 有显著差异，取证方法也不同。

## 核心特性

| 特性 | 说明 | 取证影响 |
|---|---|---|
| Copy-on-Write (CoW) | 修改时不覆盖原数据，而是写新位置 | 文件的旧版本可能被保留（类似快照机制） |
| 快照（Snapshot） | 某个时间点文件系统状态的只读副本 | **极高取证价值**——可能包含已删除文件的历史版本 |
| 空间共享 | 同一容器内所有卷共享可用空间 | 卷没有固定大小，传统分区概念被弱化 |
| 加密原生支持 | 每个卷可独立加密 | FileVault 使用 APFS 加密 |
| 64 位 inode | 海量 inode 空间 | 不会出现 inode 耗尽 |
| 克隆（Clone） | 瞬间的文件复制，共享存储直到被修改 | 文件可能有多个路径但共享同一物理存储 |

## APFS 架构层次

```
Disk → Container → Volume → File/Directory
```

- 一个物理磁盘可以有一个或多个 Container
- 一个 Container 内可以有多个 Volume，共享 Container 总空间
- Volume 是用户可见的挂载点

## 关键数据结构

### Container Superblock

位于 Container 起始处，包含：
- Container UUID
- 块大小（通常 4096 字节）
- Volume 数量
- Checkpoint 信息

### Object Map

APFS 的核心寻址结构，记录每个逻辑对象 ID 到物理块地址的映射。B 树实现，支持 CoW。

### B-Tree（Fusion Tree）

APFS 广泛使用 B 树：
- **Volume Object Map**：文件系统对象定位
- **Extent Ref Tree**：文件的物理区段位置
- **Snapshot Metadata Tree**：快照元数据

### inode（Private Data Record）

- 包含文件元数据：类型、权限、时间戳、大小
- 文件内容的物理位置存储于 Extent Ref Tree
- inode 通过 Object Map 定位

## 时间戳

APFS 时间戳精度为纳秒（64 位，从 Unix Epoch 起算的纳秒数）：

| 时间戳 | 含义 |
|---|---|
| access_time | 最后访问（iOS/macOS 默认可能不更新） |
| modification_time | 内容修改 |
| change_time | 元数据修改 |
| creation_time | 文件创建时间 |
| **added_time** | **APFS 特有——文件被添加到该卷的时间** |

## APFS 快照的取证价值

快照（Snapshot）是 APFS 最强大的取证特性之一：

- **macOS 系统更新**前自动创建快照
- **Time Machine** 在 APFS 卷上使用快照
- 快照是只读的，保留了创建时刻的完整文件系统状态
- **已删除的文件可能在快照中完好存在**
- 挂载快照：`mount -t apfs -o ro -s <snapshot_name> /dev/diskXsY /mnt`

## 文件删除与恢复

- CoW 机制下，删除后的数据恢复可能性**低于 NTFS 和 ext4**
- 快照是恢复已删除文件的最佳机会
- TRIM 在 macOS SSD 上默认开启，删除后数据可能被主动清除
- 文件系统的 Checkpoint 机制使得旧元数据可能残留

## APFS 取证工具

```bash
# 查看 APFS Container 信息
fsstat -t apfs image.dd

# 列出 Volume
fsstat -t apfs -o <offset> image.dd

# 列出快照
aplist image.dd
```

**注意**：APFS 取证的工具支持远不如 NTFS 成熟。商业工具（X-Ways、Magnet AXIOM、BlackLight）对 APFS 支持较好。

## 相关页面

- [[03-技术体系/03.2-操作系统取证/macOS取证框架|macOS 取证框架]]
- [[03-技术体系/03.9-密码与加密对抗/全盘加密对抗|全盘加密对抗]]
- [[03-技术体系/03.1-存储介质与文件系统/数据恢复与反删除|数据恢复]]
