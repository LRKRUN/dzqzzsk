---
tags: [技术体系, Linux, 日志]
category: Linux取证
aliases: [Linux Logging]
related: [Linux取证框架, 取证数据分析]
---

# Linux 日志体系

## Linux 日志架构

```
内核 → printk(/dev/kmsg) → journald → rsyslog/syslog-ng → 文本日志文件
                               ↓
                         journal 文件 (/var/log/journal/)
```

日志是 Linux 取证中最重要的证据来源之一，不同发行版的日志配置差异很大。

## 一、systemd journal

现代 Linux 标配，日志以二进制格式存储在 `/var/log/journal/`。

```bash
# 查看当前引导的所有日志
journalctl -b

# 查看上次引导的日志（关键！可能发现攻击者操作）
journalctl -b -1

# 列出所有引导记录
journalctl --list-boots

# 时间范围过滤
journalctl --since "2024-01-15 10:00:00" --until "2024-01-15 12:00:00"

# 按服务/单元过滤
journalctl -u sshd.service
journalctl -u nginx.service

# 按优先级过滤
journalctl -p 3      # 仅错误及以上

# 查看 journal 的持久化配置
cat /etc/systemd/journald.conf | grep Storage

# 当前用户所有 journal
journalctl --user
```

### Journal 取证要点
- 持久化 journal（`Storage=persistent`）在 `/var/log/journal/`，关机后保留
- 易失 journal（`Storage=volatile`）在 `/run/log/journal/`，关机后丢失
- 攻击者常用 `journalctl --vacuum-time=1s` 清除 journal
- journal 文件有转发安全（FSS）签名机制，但极少使用

## 二、传统 syslog

### 核心日志文件

| 文件 | 内容 |
|---|---|
| `/var/log/syslog` | 通用系统日志（Debian） |
| `/var/log/messages` | 通用系统日志（RHEL） |
| `/var/log/auth.log` | 认证日志（Debian） |
| `/var/log/secure` | 认证日志（RHEL） |
| `/var/log/kern.log` | 内核日志 |
| `/var/log/cron.log` | Cron 调度日志 |
| `/var/log/dpkg.log` | 软件包安装历史（Debian） |
| `/var/log/yum.log` | 软件包安装历史（RHEL） |

### syslog 轮转

`/etc/logrotate.conf` 和 `/etc/logrotate.d/` 定义了轮转策略。轮转的旧日志以 `.1.gz`, `.2.gz` 等结尾，可能包含攻击者操作痕迹。

```bash
# 解压查看历史日志
zcat /var/log/auth.log.1.gz
zcat /var/log/syslog.*.gz | grep "sshd"
```

## 三、auditd 审计

Linux 内核级审计（auditd）是最详细的活动日志，也是攻击者最难清理的。

### 配置
- `/etc/audit/auditd.conf` — auditd 守护进程配置
- `/etc/audit/rules.d/` — 审计规则

### 查询 audit 日志
```bash
# 查看所有的 EXECVE 事件（命令执行）
ausearch -m EXECVE

# 按时间范围查询
ausearch -ts 01/15/2024 10:00:00 -te 01/15/2024 12:00:00

# 按用户查询
ausearch -ua root

# 按路径查询（谁访问了这个文件）
ausearch -f /etc/shadow

# 按系统调用查询
ausearch -sc open -f /etc/passwd

# 查看失败事件
ausearch --success no

# 生成统计
aureport --summary
aureport -x --summary     # 可执行文件统计
```

### auditd 关键事件类型
| 事件 | 说明 |
|---|---|
| SYSCALL | 系统调用 |
| EXECVE | 程序执行（含参数） |
| PATH | 被访问的文件路径 |
| CWD | 当前工作目录 |
| USER_AUTH | 认证尝试 |
| USER_LOGIN | 用户登录 |
| ADD_USER | 添加用户 |
| DEL_USER | 删除用户 |

## 四、日志篡改检测

| 检测方法 | 说明 |
|---|---|
| 日志时间跳跃 | 日志中出现明显的时间倒退或跳跃 |
| 缺失时间段 | 某段时间完全没有日志 |
| mtime 异常 | 日志文件的修改时间晚于日志内容时间 |
| auditd 异常停止 | 检查是否有 `service auditd stop` 的记录 |
| 日志文件被删除 | deleted 但文件描述符仍被进程打开 |

## 五、日志分析实战技巧

```bash
# 提取所有 IP 地址并按频次排序
grep -oE '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' /var/log/auth.log | sort | uniq -c | sort -rn

# 统计每个小时的登录尝试
grep "Failed password" /var/log/auth.log | awk '{print $1,$2,$3}' | cut -d: -f1 | uniq -c

# 查找 SUID 文件被创建的证据
ausearch -m SYSCALL -sc chmod,fchmod | grep "setuid\|4777\|4755"

# 将 journal 导出为 syslog 格式
journalctl --output=short-full
```

## 相关页面

- [[03-技术体系/03.2-操作系统取证/Linux取证框架|Linux 取证框架]]
- [[03-技术体系/03.14-取证数据分析/日志关联分析|日志关联分析]]
- [[03-技术体系/03.10-反取证技术/日志清理与混淆|日志清理与混淆]]
