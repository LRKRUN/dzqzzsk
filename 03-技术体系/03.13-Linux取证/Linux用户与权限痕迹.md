---
tags: [技术体系, Linux]
category: Linux取证
aliases: []
related: [Linux取证框架, Linux持久化机制检测]
---

# Linux 用户与权限痕迹

## 核心文件

| 文件 | 格式 | 取证信息 |
|---|---|---|
| `/etc/passwd` | `user:x:uid:gid:comment:home:shell` | 所有本地用户账户 |
| `/etc/shadow` | `user:$hash$salt$...:lastchg:min:max:warn:...` | 密码哈希和策略 |
| `/etc/group` | `group:x:gid:members` | 组信息 |
| `/etc/sudoers` | sudo 规则 | 谁可以执行什么 |
| `/etc/sudoers.d/` | 附加 sudo 规则 | 常用后门位置 |

## 用户创建/删除痕迹

### auth.log / secure 日志
```
# 用户创建
useradd[1234]: new user: name=backdoor, UID=0, GID=0

# 用户删除
userdel[5678]: delete user 'backdoor'

# 密码修改
passwd[9012]: password for user changed by root
```

### 时间线交叉验证
- `/etc/passwd` 的 mtime（文件修改时间）
- `/etc/shadow` 的 mtime
- `/home/<user>/` 目录的 creation time
- `~/.bash_history` 中是否有 `useradd`, `adduser`, `passwd` 命令

## 权限提升痕迹

### SUID/SGID 文件
```bash
# 查找所有 SUID 文件（权限提升关键）
find / -perm -4000 -ls 2>/dev/null

# 查找最近修改的 SUID 文件
find / -perm -4000 -mtime -7 -ls 2>/dev/null

# 与已知干净列表对比（生成基线）
find / -perm -4000 -ls > /tmp/suid_baseline.txt
# 在调查时对比差异
diff suid_baseline.txt suid_investigation.txt
```

常见的滥用 SUID：攻击者制作 SUID bash/python 副本实现权限提升。

### Sudo 使用记录

```bash
# auth.log 中的 sudo 记录
grep "sudo:" /var/log/auth.log

# 当前用户的 sudo 缓存
sudo -l       # 当前可执行的命令列表
```

### Linux Capabilities

现代 Linux 使用 Capabilities（能力）替代全或无的 root 权限：
```bash
# 查看所有设置了 capabilities 的文件
getcap -r / 2>/dev/null

# 可疑的 capability：cap_setuid, cap_sys_admin, cap_sys_ptrace
# 例如：getcap /usr/bin/python3
# /usr/bin/python3 = cap_setuid+ep  ← 极其可疑！
```

## SSH 痕迹

| 痕迹 | 位置/命令 | 说明 |
|---|---|---|
| 合法 authorized_keys | `~/.ssh/authorized_keys` | 允许的 SSH 公钥 — 攻击者常添加自己的密钥 |
| 全局 authorized_keys | `/etc/ssh/authorized_keys` | 少见但可能存在 |
| SSH 配置 | `/etc/ssh/sshd_config` | PermitRootLogin、Port 等 |
| 已知主机 | `~/.ssh/known_hosts` | 用户连接过的服务器 |
| SSH 私钥 | `~/.ssh/id_*` | 用户的私钥 |
| SSH 横幅 | `/etc/issue.net`, `/etc/motd` | 连接前的横幅信息 |

## 异常账户检测

| 检测项 | 方法 |
|---|---|
| UID 0 的非 root 账户 | `awk -F: '($3 == 0) {print $1}' /etc/passwd` |
| 无密码账户 | `awk -F: '($2 == "" || $2 == "!") {print $1}' /etc/shadow` — 注意 `!` vs `!!` 区别 |
| 最近创建的账户 | 检查 `/home/` 下目录的创建时间 |
| 不在预期列表中的组 | 对比 `admin`/`sudo`/`wheel` 组成员 |
| 空 shell 但有密码的账户 | 与 `/etc/passwd` 中 shell 为 `/usr/sbin/nologin` 的账户交叉检查 |

## 相关页面

- [[03-技术体系/03.13-Linux取证/Linux持久化机制检测|持久化机制检测]]
- [[03-技术体系/03.2-操作系统取证/Linux取证框架|Linux 取证框架]]
- [[03-技术体系/03.10-反取证技术/日志清理与混淆|日志清理]]
