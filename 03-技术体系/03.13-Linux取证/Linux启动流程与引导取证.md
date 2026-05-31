---
tags: [技术体系, Linux]
category: Linux取证
aliases: [Boot Process, GRUB, systemd-boot]
related: [Linux取证框架, Linux持久化机制检测]
---

# Linux 启动流程与引导取证

## 启动流程概览

```
UEFI/BIOS → Bootloader → Kernel → initramfs → init (systemd) → Services → Login
```

每阶段都是攻击者可能植入持久化后门的位置。

## 一、Bootloader 取证

### GRUB2（最常用）

| 文件 | 路径 | 说明 |
|---|---|---|
| 主配置文件 | `/boot/grub2/grub.cfg` 或 `/boot/grub/grub.cfg` | 自动生成，不要手动编辑 |
| 用户自定义 | `/etc/default/grub` | 用户修改的引导参数 |
| 自定义脚本 | `/etc/grub.d/` | 用户自定义引导脚本 |
| 环境块 | `/boot/grub2/grubenv` | 引导环境变量 |
| MBR 中的 GRUB | LBA 0 后的扇区 | BIOS 系统 GRUB Stage 1/1.5 |

### 取证关注点
- 检查 `GRUB_CMDLINE_LINUX` 是否有可疑内核参数（如 `init=/bin/sh`）
- GRUB 密码保护是否启用（`set superusers`, `password_pbkdf2`）
- MBR 的引导代码是否被替换（与已知干净的 GRUB 镜像对比）

## 二、内核与 initramfs

### 内核文件
| 路径 | 说明 |
|---|---|
| `/boot/vmlinuz-*` | 压缩的内核镜像 |
| `/boot/System.map-*` | 内核符号表 |
| `/boot/config-*` | 内核编译配置 |

### initramfs
| 路径 | 说明 |
|---|---|
| `/boot/initrd.img-*` | initramfs 镜像（Debian/Ubuntu） |
| `/boot/initramfs-*.img` | initramfs 镜像（RHEL/CentOS） |

initramfs 是攻击者的主要目标之一。取证方法：
```bash
# 解压 initramfs 查看内容
mkdir /tmp/initrd
cd /tmp/initrd
zcat /boot/initrd.img-* | cpio -idmv
# 检查 init 脚本、/etc/ 下的配置文件、嵌入式二进制
```

## 三、systemd 引导分析

```bash
# 分析引导耗时
systemd-analyze
systemd-analyze blame          # 每个服务的启动耗时
systemd-analyze critical-chain  # 关键路径

# 查看失败的单元
systemctl --failed
# 日志中的启动过程
journalctl -b                  # 当前引导的日志
journalctl --list-boots        # 列出所有引导记录
```

## 四、引导相关日志

| 日志 | 来源 | 说明 |
|---|---|---|
| `journalctl -b` | journald | 本次引导的系统日志 |
| `journalctl -b -1` | journald | 上次引导的系统日志 |
| `/var/log/boot.log` | syslog | 启动日志（发行版依赖） |
| `/var/log/dmesg` | 内核 | 内核环缓冲区日志 |
| `dmesg` | 内核 | 当前运行中的内核环缓冲区 |

## 五、引导时篡改的常见形式

| 篡改位置 | 检测方法 |
|---|---|
| 内核命令行中的 `init=` | 检查 `/proc/cmdline` 和 `/etc/default/grub` |
| initramfs 中的恶意脚本 | 解压 initramfs 并与已知干净版本对比 |
| 内核模块劫持 | 检查 `/etc/modules-load.d/` 中加载的模块 |
| systemd 服务依赖注入 | `systemctl list-dependencies` 分析异常依赖链 |
| LD_PRELOAD 环境变量 | 检查 `/etc/environment`, `/etc/ld.so.preload` |

## 相关页面

- [[03-技术体系/03.13-Linux取证/Linux持久化机制检测|持久化机制检测]]
- [[03-技术体系/03.2-操作系统取证/Linux取证框架|Linux 取证框架]]
- [[03-技术体系/03.10-反取证技术/加密与隐匿技术|加密与隐匿技术]]
