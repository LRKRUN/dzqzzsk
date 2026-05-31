---
tags: [技术体系, 存储, 文件系统, Linux]
category: 存储介质与文件系统
aliases: [ext4, ext3, ext文件系统]
related: [NTFS文件系统, APFS文件系统, Linux文件系统取证]
---

# ext4 文件系统

## 概述

ext4 是 Linux 最广泛使用的文件系统，是 ext3 的演进。取证调查中频繁遇到 ext4，尤其在服务器和 Android 设备中。

## 核心概念

| 概念 | 说明 |
|---|---|
| Superblock | 文件系统元数据汇总，记录块大小、inode 数、挂载计数等 |
| Block Group | 将文件系统划分为多个块组，减少碎片 |
| inode | 每个文件/目录的元数据结构（无文件名，文件名存在目录中） |
| Block | 分配单元，通常 4KB |
| Journal | 文件系统日志，保证一致性 |
| Extent | ext4 引入的范围树，替代 ext3 的间接块列表 |

## 关键数据结构

### Superblock

位于偏移 1024 字节（Block 0 的偏移 0x400），关键字段：

| 字段 | 含义 |
|---|---|
| s_inodes_count | inode 总数 |
| s_blocks_count | 块总数 |
| s_log_block_size | 块大小的对数值（0=1KB, 2=4KB） |
| s_magic | 0xEF53（ext 系列魔数） |
| s_last_mounted | 最后挂载目录 |
| s_mtime / s_wtime | 文件系统最后挂载/写入时间 |
| s_lastcheck | 最后一次 fsck 时间 |
| s_journal_uuid | Journal 的 UUID |

### inode 结构

每个 inode 128/256 字节（取决于创建时的选项），关键字段：

| 字段 | 大小 | 含义 |
|---|---|---|
| i_mode | 2 字节 | 文件类型和权限 |
| i_uid / i_gid | 各 2 字节 | 所有者和组 |
| i_size | 4/8 字节 | 文件大小 |
| i_atime / i_ctime / i_mtime / i_dtime | 各 8 字节 | 时间戳（无出生时间） |
| **i_dtime** | 8 字节 | **删除时间**（极重要取证信息！） |
| i_links_count | 2 字节 | 硬链接数 |
| i_flags | 4 字节 | ext4 标志（不可变、仅追加等） |
| i_block[] | 60 字节 | Extent 树或直接/间接块指针 |

### ext4 时间戳

与 NTFS 的 MACB 相比，ext4 缺少 Birth Time（ext4 实际支持但依赖 `statx` 系统调用，传统工具读不到）：

| 时间戳 | 含义 |
|---|---|
| mtime | 文件内容修改时间 |
| atime | 文件访问时间（可被 `noatime` 挂载禁用） |
| ctime | inode 元数据修改时间 |
| **dtime** | **文件删除时间**（被删除文件的 inode 中残留） |

### Extent Tree

ext4 用 Extent（范围）代替 ext3 的间接块引用。一个 Extent 描述"从逻辑块 X 开始，连续 Y 个块，对应物理块 Z"。Extent 树结构使得数据恢复比 ext3 更依赖元数据完整性。

## Journal

ext4 Journal 有三种模式：

| 模式 | 记录内容 | 取证价值 |
|---|---|---|
| writeback | 仅元数据 | 中 |
| ordered | 元数据 + 数据先于元数据落盘 | 中（默认） |
| data | 元数据 + 全部数据 | 高（数据完整但有性能成本） |

Journal 是**循环**的，旧的日志条目会被覆盖。

## 文件删除与恢复

### 删除时发生的变化
1. 目录项中 inode 号被清零（或目录项被压缩）
2. inode 中 i_links_count 减为 0，i_dtime 记录删除时间
3. inode 的块指针（Extent 树）被清零
4. Block Bitmap 中对应块标记为未使用
5. **数据块内容不会被主动擦除**

### 恢复方法
- **非碎片化文件**：如果 inode 未被重用且 Journal 中有块分配记录，可恢复
- **碎片化文件**：Extent 树丢失后极难恢复，需文件雕刻
- **Journal 回放**：从 Journal 中提取删除前的元数据变更历史

## ext4 取证命令

```bash
# 查看 superblock 信息
fsstat -f ext4 image.dd
dumpe2fs image.dd

# 列出文件（含已删除）
fls -f ext4 image.dd
fls -f ext4 -r image.dd          # 递归
fls -f ext4 -d image.dd          # 仅已删除

# 提取文件
icat -f ext4 image.dd <inode>

# 查看 inode 详情
istat -f ext4 image.dd <inode>

# Journal 分析
jls -f ext4 image.dd              # 列出 Journal 事务
jcat -f ext4 image.dd <inode>     # 从 Journal 提取数据
```

## 相关页面

- [[03-技术体系/03.1-存储介质与文件系统/数据恢复与反删除|数据恢复与反删除]]
- [[03-技术体系/03.1-存储介质与文件系统/文件雕刻-Carving|文件雕刻]]
- [[03-技术体系/03.13-Linux取证/Linux文件系统取证|Linux 文件系统取证]]
