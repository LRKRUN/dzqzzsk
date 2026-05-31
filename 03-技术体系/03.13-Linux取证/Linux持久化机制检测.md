---
tags: [技术体系, Linux, 持久化]
category: Linux取证
aliases: [Linux Persistence]
related: [Linux启动流程与引导取证, Linux用户与权限痕迹]
---

# Linux 持久化机制检测

## 持久化机制全景

```
系统级: systemd → rc.local → cron → 内核模块 → initramfs
用户级: .bashrc → .profile → ssh authorized_keys → 用户级 systemd
```

## 一、systemd 持久化

### 服务文件位置

| 路径 | 用途 |
|---|---|
| `/etc/systemd/system/` | 系统管理员创建的服务（优先级最高） |
| `/usr/lib/systemd/system/` | 软件包安装的服务 |
| `~/.config/systemd/user/` | 用户级 systemd 服务 |

### 检测异常服务
```bash
# 列出所有 enabled 的服务
systemctl list-unit-files --state=enabled

# 检查最近修改的服务文件
find /etc/systemd/system/ -type f -mtime -30 -ls

# 查看每个服务的 ExecStart
grep -r "ExecStart" /etc/systemd/system/

# 检测服务依赖注入（Wants/Requires）
systemctl list-dependencies <suspicious-service>
```

### 恶意服务特征
- 服务文件在非标准位置
- Type=simple 配合 Restart=always（持续重启恶意进程）
- ExecStart 指向 `/tmp/`, `/dev/shm/`, `/var/tmp/`
- 服务伪装系统服务名（如 `sshd.service` 少一个字母）

## 二、Cron 持久化

| 位置 | 说明 |
|---|---|
| `/var/spool/cron/crontabs/` | 用户 crontab 文件 |
| `/etc/crontab` | 系统 crontab |
| `/etc/cron.d/` | 软件包安装的 cron 作业 |
| `/etc/cron.hourly/`, `/etc/cron.daily/` 等 | 周期性执行脚本 |
| `/etc/cron.allow`, `/etc/cron.deny` | 访问控制 |

### 检测
```bash
# 查看所有用户的 crontab
for user in $(cut -f1 -d: /etc/passwd); do
    echo "=== $user ==="
    crontab -u $user -l 2>/dev/null
done

# 检查最近修改的 cron 文件
find /var/spool/cron/ /etc/cron* -type f -mtime -30 -ls
```

### 恶意 Cron 特征
- 频繁执行的作业（`*/1 * * * *` 每分钟执行）
- 执行编码/混淆后的命令
- 从远程 URL 下载脚本并执行（`curl | bash`）

## 三、Shell 配置文件持久化

| 文件 | 加载时机 |
|---|---|
| `/etc/profile` | 全局，登录 shell |
| `/etc/bash.bashrc` | 全局，交互 shell |
| `~/.bashrc` | 用户，交互 shell |
| `~/.bash_profile` | 用户，登录 shell |
| `~/.profile` | 用户，登录 shell（fallback） |
| `~/.bash_logout` | 用户，退出 shell 时 |
| `/etc/environment` | 全局环境变量 |

```bash
# 检查非标准内容
grep -E "(curl|wget|nc |/dev/tcp|base64.*-d)" ~/.bashrc /etc/profile
```

## 四、SSH 后门

| 方法 | 检测 |
|---|---|
| authorized_keys | 检查所有用户的 `~/.ssh/authorized_keys` |
| sshd_config | 检查 Port、PermitRootLogin |
| SSH 隧道 | `lsof -i :22` 检查 SSH 转发 |
| pam_ssh 模块 | `/etc/pam.d/sshd` 中异常模块 |

## 五、内核级持久化

### 内核模块
```bash
lsmod                         # 已加载的模块
cat /proc/modules             # 更详细的模块信息
# 自动加载位置
/etc/modules                  # Debian/Ubuntu
/etc/modules-load.d/          # systemd 系统
```

### Rootkit
- 检查 `sys_call_table` 中是否有被劫持的调用
- 对比磁盘上的 `.ko` 文件与内存中的模块哈希

## 六、检测清单速查

```bash
# 一键收集所有持久化线索
echo "=== systemd ===" && systemctl list-unit-files --state=enabled
echo "=== cron ===" && ls -la /etc/cron* /var/spool/cron/crontabs/
echo "=== shell ===" && grep -l "bash" /home/*/.bashrc /root/.bashrc 2>/dev/null
echo "=== SSH ===" && find / -name authorized_keys -exec ls -la {} \; 2>/dev/null
echo "=== SUID ===" && find / -perm -4000 -ls 2>/dev/null
```

## 相关页面

- [[03-技术体系/03.13-Linux取证/Linux启动流程与引导取证|启动流程]]
- [[03-技术体系/03.10-反取证技术/加密与隐匿技术|加密与隐匿]]
- [[03-技术体系/03.13-Linux取证/Linux用户与权限痕迹|用户与权限]]
