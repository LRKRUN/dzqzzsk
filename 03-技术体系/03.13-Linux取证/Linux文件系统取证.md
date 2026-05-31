---
tags: [技术体系, Linux]
category: Linux取证
aliases: []
related: [ext4文件系统, Linux取证框架, 文件雕刻-Carving]
---

# Linux 文件系统取证

## 常见 Linux 文件系统

| 文件系统 | 特点 | 取证工具 |
|---|---|---|
| ext4 | 最通用，带 journal | TSK(e2fslibs)、ext4magic |
| XFS | 高性能，RHEL 默认 | TSK(有限支持)、xfsprogs |
| Btrfs | CoW + 快照 + 子卷 | TSK(有限)、btrfs-progs |
| ZFS | 高级特性，Ubuntu 可选 | 专用工具 |
| F2FS | 闪存优化，Android 使用 | TSK(有限) |
| LVM | 逻辑卷管理 | LVM 工具集 |

## ext4 取证要点

参见 [[03-技术体系/03.1-存储介质与文件系统/ext4文件系统|ext4 文件系统]]

### 重点操作
```bash
# 查看超级块（含 last mount time / write time / last fsck）
fsstat -f ext4 image.dd
dumpe2fs image.dd | grep -E "Mount|Last|checked|write"

# 列出已删除文件（d 参数）
fls -f ext4 -d -r -m / image.dd > bodyfile

# 提取文件
icat -f ext4 image.dd <inode_num> > recovered_file

# 查看 inode 详情（含 dtime）
istat -f ext4 image.dd <inode_num>
```

## LVM（Logical Volume Manager）

LVM 将多个物理卷组合成卷组，再划分逻辑卷。取证时需先激活 LVM：

```bash
# 扫描物理卷
pvscan
vgscan
lvscan

# 激活卷组
vgchange -ay

# 或在只读模式下用 losetup 挂载
losetup -r /dev/loop0 image.dd
kpartx -a /dev/loop0
```

LVM 元数据备份位于 `/etc/lvm/backup/` 和 `/etc/lvm/archive/`，可以用于恢复卷组配置。

## XFS 取证

XFS 是 RHEL/CentOS 7+ 的默认文件系统：
- 使用 B+ 树管理所有元数据
- Journal 位于内部，不可单独提取
- 删除恢复极度依赖 Journal 回放
- `xfs_repair -n` 可以检查文件系统而不修复

```bash
# 查看 XFS 信息
xfs_db -r -c "sb 0" -c "p" image.dd
xfs_info /mnt/point
```

## Btrfs 取证

Btrfs 的 CoW 和快照特性在取证中极有价值：
- 子卷快照可能保留已删除文件的历史版本
- `btrfs subvolume list` 列出所有子卷
- `btrfs restore` 可以恢复已删除文件

## Linux 磁盘加密

| 方案 | 检测方法 |
|---|---|
| LUKS | LBA 0 存在 LUKS header（魔数：4C 55 4B 53 BA BE） |
| LUKS2 | 同 LUKS header，JSON 格式元数据 |
| Plain dm-crypt | 无 header，高熵数据分布（最难检测） |
| eCryptfs | 每文件加密，文件名含 `ECRYPTFS_FNEK_ENCRYPTED` |
| fscrypt | ext4 原生加密，inode flags 中设置 |

## 相关页面

- [[03-技术体系/03.1-存储介质与文件系统/ext4文件系统|ext4]]
- [[03-技术体系/03.1-存储介质与文件系统/文件雕刻-Carving|文件雕刻]]
- [[03-技术体系/03.9-密码与加密对抗/全盘加密对抗|全盘加密对抗]]
- [[03-技术体系/03.2-操作系统取证/Linux取证框架|Linux 取证框架]]
