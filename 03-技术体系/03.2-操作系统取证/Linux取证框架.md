---
tags: [技术体系, 操作系统, Linux]
category: 操作系统取证
aliases: [Linux Forensics, Linux取证]
related: [Windows取证框架, macOS取证框架, Linux日志体系]
---

# Linux 取证框架

## Linux 取证的关键证据源

```
文件系统 → 系统日志 → 用户活动 → 进程与内存 → 包管理器 → 网络配置
```

## 一、系统信息收集

| 调查问题 | 查看位置 |
|---|---|
| 系统版本 | `/etc/os-release`, `/etc/*release` |
| 内核版本 | `uname -a`, `/proc/version` |
| 主机名 | `/etc/hostname` |
| 时区 | `/etc/timezone`, `/etc/localtime` |
| 安装的软件包 | `/var/log/dpkg.log` (Debian), `/var/log/yum.log` (RHEL) |
| 系统启动时间 | `uptime`, `/proc/uptime`, `last reboot` |
| 硬件信息 | `dmesg`, `/var/log/dmesg`, `lshw`, `dmidecode` |

## 二、用户与认证

| 调查问题 | 文件/命令 | 说明 |
|---|---|---|
| 用户列表 | `/etc/passwd` | 本地用户账户 |
| 用户密码哈希 | `/etc/shadow` | 加密的密码哈希 |
| 组信息 | `/etc/group` | 组成员关系 |
| sudo 权限 | `/etc/sudoers`, `/etc/sudoers.d/` | 谁有 root 权限 |
| 登录记录 | `/var/log/auth.log`, `/var/log/secure` | 认证成功/失败 |
| 最后登录 | `last`, `lastb`（读取 `/var/log/wtmp`） | 用户登录历史 |
| 登录失败 | `/var/log/btmp` | 失败登录尝试 |
| 当前登录 | `who`, `w`（读取 `/var/run/utmp`） | 当前在线用户 |

### auth.log 关键模式
```
# 成功登录
sshd[xxx]: Accepted publickey for root from 192.168.1.100 port 22

# 失败登录
sshd[xxx]: Failed password for root from 192.168.1.100 port 22

# sudo 使用
sudo:    user : TTY=pts/0 ; PWD=/home/user ; USER=root ; COMMAND=/bin/bash
```

## 三、Shell 与命令历史

| 文件 | 说明 |
|---|---|
| `~/.bash_history` | Bash 命令历史 |
| `~/.zsh_history` | Zsh 命令历史 |
| `~/.mysql_history` | MySQL 客户端命令历史 |
| `~/.python_history` | Python REPL 历史 |
| `~/.viminfo` | Vim 使用记录（文件编辑历史） |
| `~/.lesshst` | less 命令搜索历史 |

**取证注意**：攻击者清理了 `.bash_history` 后，可能在内存中仍有残留。环境变量 `HISTFILE` 可能指向非标准位置。

## 四、持久化机制

| 机制 | 位置 |
|---|---|
| Cron 任务 | `/var/spool/cron/crontabs/`, `/etc/crontab`, `/etc/cron.*/` |
| Systemd 服务 | `/etc/systemd/system/`, `~/.config/systemd/user/` |
| rc.local | `/etc/rc.local` |
| 内核模块 | `/etc/modules`, `/etc/modules-load.d/` |
| .bashrc / .profile | `~/.bashrc`, `~/.profile`, `/etc/profile` |
| SSH authorized_keys | `~/.ssh/authorized_keys`（后门常用） |

## 五、网络配置与连接

| 调查问题 | 文件/命令 |
|---|---|
| 网络接口配置 | `/etc/network/interfaces`, `/etc/sysconfig/network-scripts/` |
| DNS 配置 | `/etc/resolv.conf` |
| hosts 文件 | `/etc/hosts` |
| SSH 配置 | `/etc/ssh/sshd_config`, `~/.ssh/config` |
| ARP 表 | `/proc/net/arp` |
| 监听端口 | `/proc/net/tcp`, `/proc/net/udp` |
| 防火墙 | `iptables -L -v -n` 的日志输出 |

## 六、日志体系总览

| 日志系统 | 日志位置 | 说明 |
|---|---|---|
| syslog（传统） | `/var/log/syslog`, `/var/log/messages` | 通用系统日志 |
| journald | `journalctl` 查询 | systemd 系统标配 |
| auditd | `/var/log/audit/audit.log` | 内核级审计，极其详细 |
| 应用日志 | `/var/log/nginx/`, `/var/log/apache2/`, `/var/log/mysql/` | 各应用自己的日志 |

## 七、关键取证命令速查

```bash
# 时间线：文件系统时间戳
find / -printf '%T@ %TY-%Tm-%Td %TT %p\n' | sort -n

# 最近修改的文件（24小时内）
find / -type f -mtime -1 -ls 2>/dev/null

# 所有 SUID 文件（权限提升关注）
find / -perm -4000 -ls 2>/dev/null

# 当前网络连接（内存取证用）
cat /proc/net/tcp && cat /proc/net/udp

# 已加载内核模块
cat /proc/modules
```

## 相关页面

- [[03-技术体系/03.13-Linux取证/Linux日志体系|Linux 日志体系]]
- [[03-技术体系/03.13-Linux取证/Linux持久化机制检测|持久化机制检测]]
- [[03-技术体系/03.13-Linux取证/Linux文件系统取证|Linux 文件系统取证]]
- [[03-技术体系/03.3-内存取证/内存取证基础|内存取证]]
