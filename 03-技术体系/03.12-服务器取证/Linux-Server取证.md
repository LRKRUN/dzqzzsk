---
tags: [技术体系, 服务器, Linux]
category: 服务器取证
aliases: [Linux Server Forensics]
related: [Windows-Server取证, Web服务取证, Linux取证框架]
---

# Linux Server 取证

## 服务器取证的特殊性

与单机桌面取证不同，服务器取证面临的挑战：
- **多用户并发** — 难以精确定位单个用户行为
- **持续运行** — 日志量大，取证窗口窄
- **服务多样性** — Web、数据库、邮件、DNS 各不同
- **远程访问** — SSH/RDP/VNC 多入口

## 一、入侵检测第一步

```bash
# 当前登录用户
who && w

# 最近登录历史
last -20
lastb -20                          # 失败登录

# 当前进程（服务视角）
ps auxf --sort=-%mem | head -30

# 当前网络监听和连接
ss -tunlap | grep LISTEN           # 谁在监听
ss -tunap | grep ESTAB             # 活跃连接数异常？

# 异常账户
awk -F: '($3 == 0) {print $1}' /etc/passwd   # UID 0 的非 root
find / -perm -4000 -ls 2>/dev/null | grep -v "/usr/bin\|/usr/sbin"  # 异常 SUID
```

## 二、Web 服务器取证

### Apache
```bash
# 访问日志
cat /var/log/apache2/access.log
# 错误日志
cat /var/log/apache2/error.log

# 查找特定 IP 的请求
grep "192.168.1.100" /var/log/apache2/access.log

# 查找 POST 请求（可能有文件上传/注入）
grep "POST" /var/log/apache2/access.log

# 按状态码统计
awk '{print $9}' access.log | sort | uniq -c | sort -rn
# 关注 200+大量数据外传, 404 暴增（扫描）, 500（注入尝试）
```

### Nginx
```bash
cat /var/log/nginx/access.log
cat /var/log/nginx/error.log

# 查找 User-Agent 异常的请求
grep -E "(sqlmap|nikto|nmap|python-requests|gobuster)" access.log
```

### 常见 Webshell 检测
```bash
# 查找最近修改的 PHP 文件
find /var/www -name "*.php" -mtime -7 -ls

# 查找包含可疑函数的文件
grep -r "eval(" /var/www/
grep -r "base64_decode" /var/www/
grep -r "system(" /var/www/
grep -r "shell_exec" /var/www/
grep -r "preg_replace.*\/e" /var/www/   # PHP 已废弃的危险模式
```

## 三、SSH 取证

```bash
# 查看 sshd 配置
cat /etc/ssh/sshd_config | grep -E "Port|PermitRootLogin|PasswordAuthentication"

# 成功的 SSH 登录
grep "Accepted" /var/log/auth.log

# 失败的 SSH 登录（爆破检测）
grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn

# 统计暴力破解 IP
grep "Failed password" /var/log/auth.log | grep -oE '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | sort | uniq -c | sort -rn
```

## 四、数据库服务器取证

### MySQL/MariaDB
```bash
# 查询日志（如果开启）
cat /var/log/mysql/mysql.log
# 慢查询日志
cat /var/log/mysql/mysql-slow.log

# 从数据库内部调查
mysql -e "SELECT user, host FROM mysql.user"
mysql -e "SELECT * FROM mysql.general_log ORDER BY event_time DESC LIMIT 100"
```

### PostgreSQL
```bash
cat /var/log/postgresql/postgresql-*.log | grep -E "ERROR|FATAL|connection"
```

## 五、定时任务与持久化

参见 [[03-技术体系/03.13-Linux取证/Linux持久化机制检测|Linux 持久化机制检测]]。

```bash
# 快速检查
crontab -l
ls -la /etc/cron* /var/spool/cron/
systemctl list-units --type=service --state=running | grep -v "^●"
```

## 六、快速收集脚本

```bash
#!/bin/bash
# 服务器快速取证收集
OUTDIR="/tmp/forensics_$(date +%Y%m%d_%H%M%S)"
mkdir -p $OUTDIR

date > $OUTDIR/collector.log
who > $OUTDIR/who.txt && w > $OUTDIR/w.txt
last > $OUTDIR/last.txt && lastb > $OUTDIR/lastb.txt
ps auxf > $OUTDIR/ps.txt
ss -tunlap > $OUTDIR/ss.txt
find / -perm -4000 -ls > $OUTDIR/suid.txt 2>/dev/null
crontab -l > $OUTDIR/crontab.txt 2>/dev/null
cp /var/log/auth.log $OUTDIR/ 2>/dev/null
cp /var/log/syslog $OUTDIR/ 2>/dev/null

echo "Collected to $OUTDIR"
```

## 相关页面

- [[03-技术体系/03.12-服务器取证/Web服务取证-IIS-Apache-Nginx|Web 服务取证]]
- [[03-技术体系/03.12-服务器取证/数据库服务器取证|数据库服务器取证]]
- [[03-技术体系/03.13-Linux取证/Linux日志体系|Linux 日志体系]]
