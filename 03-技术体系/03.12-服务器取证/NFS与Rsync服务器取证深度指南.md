# NFS 与 Rsync 服务器取证深度指南

> 服务器取证·存储与备份篇——覆盖 NFS 网络文件系统与 Rsync 备份服务的取证方法论，从配置审计、访问痕迹到横向移动与数据外传检测。

---

## 一、NFS 服务器取证

### 1.1 NFS 证据源全景

```
┌──────────────────────────────────────────────────────────┐
│                    NFS 证据层级模型                        │
├──────────────────────────────────────────────────────────┤
│ L5: 网络层  ← tcpdump (port 111/2049), rpcinfo           │
│ L4: 服务层  ← rpc.mountd/rpc.nfsd/rpc.statd/lockd 日志   │
│ L3: 配置层  ← /etc/exports, /etc/default/nfs-kernel-server│
│ L2: 状态层  ← /var/lib/nfs/etab, rmtab, xtab, state      │
│ L1: 文件层  ← 导出目录文件时间戳, .nfs* 临时文件           │
└──────────────────────────────────────────────────────────┘
```

### 1.2 服务端核心证据文件

| 文件 | 内容 | 取证问题 |
|------|------|----------|
| `/etc/exports` | 静态导出配置 | 哪些目录被导出？导出给谁？什么权限？ |
| `/var/lib/nfs/etab` | 内核级当前导出表 | 与 exports 是否一致？（不一致=配置未生效或被绕过） |
| `/var/lib/nfs/rmtab` | 远程挂载表（哪些客户端已挂载） | 是否有未授权客户端？ |
| `/proc/fs/nfsd/exports` | 内核导出表（运行时） | 当前实际生效的导出 |
| `/proc/fs/nfsd/pool_stats` | NFS 线程池统计 | 异常请求量/IO |
| `/etc/default/nfs-kernel-server` | 服务启动参数 | RPCNFSDCOUNT, 需要的服务 |
| `/etc/default/nfs-common` | NFS客户端通用配置 | NEED_IDMAPD, NEED_STATD, NEED_GSSD |
| `/etc/idmapd.conf` | UID/GID映射配置 | 用户映射规则（可能隐藏跨系统身份） |
| `/etc/sysconfig/nfs` (RHEL) | NFS服务参数 | 端口锁定、协议版本 |
| `/var/log/syslog` / `messages` | NFS守护进程日志 | mountd/nfsd/statd异常、flush失败、认证错误 |

### 1.3 NFS 快速取证采集脚本

```bash
#!/bin/bash
# nfs_forensic_collection.sh — NFS服务端+客户端一键取证采集

OUTDIR="/tmp/nfs_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] NFS 取证采集开始..."

# ===== 服务端证据 =====
echo "[1/8] 导出配置"
cp /etc/exports "$OUTDIR/exports.txt" 2>/dev/null
cp /var/lib/nfs/etab "$OUTDIR/etab.txt" 2>/dev/null
cp /var/lib/nfs/rmtab "$OUTDIR/rmtab.txt" 2>/dev/null
exportfs -v > "$OUTDIR/exportfs_v.txt" 2>/dev/null

# ===== 客户端挂载证据 =====
echo "[2/8] 当前导出与挂载"
showmount -e localhost > "$OUTDIR/showmount_e.txt" 2>/dev/null
showmount -a > "$OUTDIR/showmount_a.txt" 2>/dev/null
showmount -d > "$OUTDIR/showmount_d.txt" 2>/dev/null

# ===== RPC服务信息 =====
echo "[3/8] RPC服务注册"
rpcinfo -p > "$OUTDIR/rpcinfo.txt" 2>/dev/null
rpcinfo -s > "$OUTDIR/rpcinfo_s.txt" 2>/dev/null

# ===== NFS内核状态 =====
echo "[4/8] 内核级NFS状态"
cat /proc/fs/nfsd/exports > "$OUTDIR/proc_nfsd_exports.txt" 2>/dev/null
cat /proc/fs/nfsd/pool_stats > "$OUTDIR/proc_nfsd_pool_stats.txt" 2>/dev/null
cat /proc/fs/nfsd/threads > "$OUTDIR/proc_nfsd_threads.txt" 2>/dev/null
nfsstat -s > "$OUTDIR/nfsstat_server.txt" 2>/dev/null

# ===== NFS服务配置 =====
echo "[5/8] 服务配置"
cp /etc/default/nfs-kernel-server "$OUTDIR/default_nfs_kernel_server.txt" 2>/dev/null
cp /etc/default/nfs-common "$OUTDIR/default_nfs_common.txt" 2>/dev/null
cp /etc/idmapd.conf "$OUTDIR/idmapd_conf.txt" 2>/dev/null
cp /etc/sysconfig/nfs "$OUTDIR/sysconfig_nfs.txt" 2>/dev/null

# ===== 导出目录文件列表 =====
echo "[6/8] 导出目录文件时间轴"
while IFS= read -r line; do
    dir=$(echo "$line" | awk '{print $1}')
    if [ -d "$dir" ]; then
        echo "=== $dir ===" >> "$OUTDIR/exports_files_timeline.txt"
        find "$dir" -type f -printf '%T@ %Tc %p\n' 2>/dev/null | \
          sort -rn | head -50 >> "$OUTDIR/exports_files_timeline.txt"
    fi
done < <(grep -v '^#' /etc/exports 2>/dev/null | grep -v '^$')

# ===== NFS日志 =====
echo "[7/8] NFS相关系统日志"
grep -iE "nfs|rpc\.mountd|rpc\.statd|rpc\.nfsd|rpc\.idmapd" /var/log/syslog 2>/dev/null > "$OUTDIR/nfs_syslog.txt"
grep -iE "nfs|rpc\.mountd|rpc\.statd" /var/log/messages 2>/dev/null > "$OUTDIR/nfs_messages.txt"
dmesg | grep -iE "nfs|rpc" > "$OUTDIR/nfs_dmesg.txt" 2>/dev/null

# ===== 网络连接 =====
echo "[8/8] 网络连接与端口"
netstat -tlnp | grep -E "111|2049|20048" > "$OUTDIR/nfs_ports.txt" 2>/dev/null
ss -tlnp | grep -E "111|2049|20048" >> "$OUTDIR/nfs_ports.txt" 2>/dev/null
iptables -L -n -v 2>/dev/null | grep -E "111|2049|nfs" > "$OUTDIR/nfs_firewall.txt"
firewall-cmd --list-all 2>/dev/null | grep -E "nfs|rpc-bind|mountd" >> "$OUTDIR/nfs_firewall.txt"

echo ""
echo "[√] 采集完成: $OUTDIR"
echo ""
echo "=== 取证关键发现摘要 ==="
echo "导出目录:"
grep -v '^#' "$OUTDIR/exports.txt" 2>/dev/null | grep -v '^$' || echo "  (无/etc/exports或为空)"
echo ""
echo "活跃客户端挂载:"
cat "$OUTDIR/showmount_a.txt" 2>/dev/null || echo "  (showmount -a 失败)"
echo ""
echo "etab vs exports 一致性检查:"
diff <(grep -v '^#' "$OUTDIR/exports.txt" 2>/dev/null | sort) \
     <(cat "$OUTDIR/etab.txt" 2>/dev/null | sort) && \
     echo "  一致" || echo "  不一致——请检查！"
```

### 1.4 /etc/exports 安全选项取证

```
/etc/exports 每行格式: <导出路径> <客户端>(<选项>) [<客户端>(<选项>)...]

关键取证选项矩阵:
┌──────────────────┬────────────────────────────────────────────────┐
│ 选项              │ 取证含义                                        │
├──────────────────┼────────────────────────────────────────────────┤
│ rw               │ 读写——攻击者可修改/删除/上传文件                    │
│ ro               │ 只读——攻击者只能读取（但数据仍可被外传）            │
│ no_root_squash   │ ★高危★ 客户端root=服务端root → 完全提权路径        │
│ root_squash      │ 安全: root→nobody(65534)                         │
│ all_squash       │ 所有用户→anonuid/anongid（取证追溯困难）           │
│ no_all_squash    │ 默认: 保留原始UID/GID → 可追溯操作者身份            │
│ anonuid=0        │ ★高危★ 匿名用户映射为root                         │
│ insecure         │ 允许>1024端口连接 → 非特权用户可发起攻击            │
│ secure           │ 仅允许<1024端口（需root发起）                      │
│ no_subtree_check │ 仅检查导出根而非子目录权限 → 可能绕过子目录ACL      │
│ sync/async       │ async=更快但可能丢失写入事件（证据窗口不完整）       │
│ nohide           │ 暴露被挂载点隐藏的子文件系统                        │
│ crossmnt         │ 跨文件系统边界导出 → 暴露非预期子挂载               │
│ *.example.com    │ 通配符域名 → 任一该域主机可访问                     │
│ *(rw,...)         │ ★高危★ 全局通配符——互联网任意主机可访问            │
│ @netgroup        │ netgroup成员 → 需检查/etc/netgroup完整性          │
└──────────────────┴────────────────────────────────────────────────┘
```

**高危配置检测脚本：**
```bash
#!/bin/bash
# nfs_config_risk_audit.sh

EXPORTS="/etc/exports"

echo "===== NFS 安全配置审计 ====="

# 全局通配符检测
echo "[高危] 全局可访问导出:"
grep -E '^\s*[^#].*\(.*\*.*\)' "$EXPORTS" && echo "  ⚠ 发现全局通配符导出!" || echo "  未发现"

# no_root_squash 检测
echo ""
echo "[高危] root权限保持:"
grep -E 'no_root_squash' "$EXPORTS" && echo "  ⚠ 客户端root保留服务端root权限!" || echo "  未发现"

# anonuid=0 检测
echo ""
echo "[高危] 匿名用户映射为root:"
grep -E 'anonuid\s*=\s*0' "$EXPORTS" && echo "  ⚠ 匿名用户获得root UID!" || echo "  未发现"

# insecure 检测
echo ""
echo "[中危] 非特权端口允许:"
grep -E '\binsecure\b' "$EXPORTS" && echo "  ⚠ 允许非特权端口连接!" || echo "  未发现"

# rw 检测
echo ""
echo "[信息] 读写导出:"
grep -E '^\s*[^#].*\brw\b' "$EXPORTS" | awk '{print "  " $1 " → " $2}' || echo "  无读写导出"

# 根目录导出检测
echo ""
echo "[严重] 根文件系统导出:"
grep -E '^\s*/\s+' "$EXPORTS" && echo "  ⚠ 根目录 / 被导出!" || echo "  未发现"

# nohide/crossmnt 检测
echo ""
echo "[中危] 隐藏文件系统暴露:"
grep -E '\b(nohide|crossmnt)\b' "$EXPORTS" && echo "  ⚠ 隐藏子文件系统被暴露!" || echo "  未发现"

# 用户导出检测（带auth配置）
echo ""
echo "[信息] 需要认证的导出:"
grep -E '\bsec=' "$EXPORTS" && echo "  (使用Kerberos安全模式)" || echo "  未发现Kerberos配置(默认AUTH_SYS)"
```

### 1.5 NFS 客户端取证

```bash
#!/bin/bash
# nfs_client_forensic.sh — 从客户端视角收集NFS证据

OUTDIR="/tmp/nfs_client_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] NFS 客户端取证..."

# 当前NFS挂载
echo "[1] 当前挂载"
mount -t nfs,nfs4 > "$OUTDIR/current_mounts.txt" 2>/dev/null
cat /proc/mounts | grep nfs > "$OUTDIR/proc_mounts.txt" 2>/dev/null

# 持久化挂载配置
echo "[2] fstab持久化挂载"
grep -E 'nfs|nfs4' /etc/fstab > "$OUTDIR/fstab_nfs.txt" 2>/dev/null
grep -E 'nfs|nfs4' /etc/auto.master /etc/auto.* 2>/dev/null > "$OUTDIR/automount.txt"
systemctl list-units --type=mount | grep -E '\.mount' > "$OUTDIR/systemd_mounts.txt" 2>/dev/null

# NFS统计信息
echo "[3] NFS客户端统计"
nfsstat -c > "$OUTDIR/nfsstat_c.txt" 2>/dev/null
nfsstat -m > "$OUTDIR/nfsstat_m.txt" 2>/dev/null  # 每个挂载点的详细统计
nfsiostat 2>/dev/null > "$OUTDIR/nfsiostat.txt"     # NFS IO统计

# RPC信息
echo "[4] RPC客户端"
rpcinfo -p > "$OUTDIR/rpcinfo.txt" 2>/dev/null

# Lockd/Statd状态
echo "[5] 文件锁状态"
cat /proc/fs/lockd/* 2>/dev/null > "$OUTDIR/lockd_state.txt"
cat /proc/fs/nfsfs/servers 2>/dev/null > "$OUTDIR/nfs_servers.txt"
cat /proc/fs/nfsfs/volumes 2>/dev/null > "$OUTDIR/nfs_volumes.txt"

# NFS ID映射
echo "[6] ID映射"
nfsidmap -l > "$OUTDIR/nfs_idmap.txt" 2>/dev/null
cat /etc/idmapd.conf > "$OUTDIR/idmapd_conf.txt" 2>/dev/null

# 最近文件访问（在NFS挂载点上）
echo "[7] NFS挂载点上最近修改的文件"
df -t nfs,nfs4 2>/dev/null | tail -n +2 | awk '{print $NF}' | while read mountpoint; do
    echo "=== $mountpoint ===" >> "$OUTDIR/recent_files.txt"
    find "$mountpoint" -type f -mtime -7 -ls 2>/dev/null | head -30 >> "$OUTDIR/recent_files.txt"
done

# 客户端侧日志
echo "[8] 客户端NFS日志"
grep -iE "nfs|rpc" /var/log/syslog 2>/dev/null > "$OUTDIR/nfs_client_syslog.txt"
dmesg | grep -iE "nfs|rpc" > "$OUTDIR/nfs_client_dmesg.txt" 2>/dev/null

echo "[√] 客户端取证完成: $OUTDIR"
```

### 1.6 NFS 攻击检测与横向移动分析

```bash
#!/bin/bash
# nfs_attack_detection.sh — NFS攻击检测

echo "===== NFS 攻击检测 ====="

# 1. 未授权挂载检测
echo "[1] 未授权挂载检测"
KNOWN_CLIENTS="10.0.0.0/8 172.16.0.0/12"  # 根据环境修改
showmount -a --no-headers 2>/dev/null | awk '{print $1}' | sort -u | while read ip; do
    authorized=0
    for net in $KNOWN_CLIENTS; do
        if echo "$ip" | grep -qP "^\d+\.\d+\.\d+\.\d+$" 2>/dev/null; then
            # 简化IP范围检查
            authorized=1
        fi
    done
    if [ $authorized -eq 0 ]; then
        echo "  ⚠ 未授权挂载: $ip"
    fi
done

# 2. rmtab残留死挂载（攻击者已断开但记录残留）
echo ""
echo "[2] rmtab vs 当前挂载差异（断开后残留）"
if [ -f /var/lib/nfs/rmtab ]; then
    current_mounts=$(showmount -a --no-headers 2>/dev/null | awk '{print $1":"$2}' | sort)
    rmtab_entries=$(cat /var/lib/nfs/rmtab | sort)
    diff <(echo "$current_mounts") <(echo "$rmtab_entries") | grep '^>' | \
      sed 's/^> /  残留记录: /'
fi

# 3. 异常时间窗口的挂载操作
echo ""
echo "[3] 异常时间段的NFS活动"
grep -E "nfs|mount|export" /var/log/syslog /var/log/messages 2>/dev/null | \
  grep -E "(0[0-5]|2[2-3]):[0-9]{2}:[0-9]{2}" | tail -20

# 4. NFS数据外传检测——异常大流量
echo ""
echo "[4] NFS IO异常统计"
nfsstat -s 2>/dev/null | grep -A5 "Server nfs v4"

# 5. 攻击载荷检测——.nfs临时文件（NFS silly rename机制）
echo ""
echo "[5] NFS临时文件（被删除但仍在使用的文件）"
find / -name ".nfs*" -type f 2>/dev/null | while read nfsfile; do
    echo "  $nfsfile ($(stat -c '%y' "$nfsfile" 2>/dev/null))"
done | head -20
```

---

## 二、Rsync 服务器取证

### 2.1 Rsync 证据全景

```
Rsync 运行模式:
┌─────────────────────────────────────────────────────────┐
│ 1. Daemon模式 (rsyncd)  ← rsync --daemon / systemctl     │
│    证据: /etc/rsyncd.conf, /var/log/rsyncd.log           │
│    端口: TCP 873                                         │
│                                                         │
│ 2. SSH隧道模式 ← rsync -e ssh                            │
│    证据: ~/.ssh/authorized_keys (forced command),        │
│          /var/log/auth.log, SSH会话日志                   │
│                                                         │
│ 3. 直接模式 ← rsync src dst (本地)                       │
│    证据: shell history, cron日志                         │
└─────────────────────────────────────────────────────────┘
```

### 2.2 服务端核心证据文件

| 文件 | 内容 | 取证问题 |
|------|------|----------|
| `/etc/rsyncd.conf` | Rsync守护进程配置 | 哪些模块被开放？谁可以访问？读写权限？ |
| `/etc/rsyncd.secrets` | 认证账号密码文件 | 哪些用户有权限？密码是否泄露？ |
| `/etc/rsyncd.motd` | 连接横幅消息 | 可能暴露服务器信息 |
| `/var/log/rsyncd.log` | Rsync守护进程日志 | 谁在何时传输了什么文件？ |
| `/var/log/syslog` | 系统日志中的rsync记录 | rsync服务启动/停止/错误 |
| `crontab -l` / `/etc/cron.d/*` | Rsync定时备份任务 | 备份周期、源/目标路径、时间线锚点 |
| `/root/.bash_history` | Root用户的rsync命令 | 手动执行的备份/同步操作 |
| `~/.ssh/authorized_keys` | SSH密钥中的rsync forced command | `command="rsync --server ..."` |
| `/etc/rsync-xinetd.conf` 或 `/etc/xinetd.d/rsync` | Xinetd管理模式 | rsync是否通过xinetd管理 |
| `/etc/default/rsync` | Rsync服务启动参数 | RSYNC_ENABLE, RSYNC_OPTS, RSYNC_NICE |

### 2.3 Rsync 快速取证采集

```bash
#!/bin/bash
# rsync_forensic_collection.sh — Rsync服务端取证采集

OUTDIR="/tmp/rsync_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Rsync取证采集开始..."

# 配置文件
echo "[1/8] Rsync配置"
cp /etc/rsyncd.conf "$OUTDIR/rsyncd_conf.txt" 2>/dev/null
cp /etc/rsyncd.secrets "$OUTDIR/rsyncd_secrets.txt" 2>/dev/null
cp /etc/rsyncd.motd "$OUTDIR/rsyncd_motd.txt" 2>/dev/null
cp /etc/default/rsync "$OUTDIR/rsync_default.txt" 2>/dev/null
cp /etc/xinetd.d/rsync "$OUTDIR/rsync_xinetd.txt" 2>/dev/null

# 进程与端口
echo "[2/8] Rsync进程与端口"
ps aux | grep rsync > "$OUTDIR/rsync_processes.txt" 2>/dev/null
netstat -tlnp | grep 873 > "$OUTDIR/rsync_port.txt" 2>/dev/null
ss -tlnp | grep 873 >> "$OUTDIR/rsync_port.txt" 2>/dev/null
lsof -i :873 > "$OUTDIR/lsof_873.txt" 2>/dev/null

# 日志文件
echo "[3/8] Rsync日志"
cp /var/log/rsyncd.log* "$OUTDIR/" 2>/dev/null
grep -i rsync /var/log/syslog 2>/dev/null > "$OUTDIR/rsync_syslog.txt"
grep -i rsync /var/log/messages 2>/dev/null > "$OUTDIR/rsync_messages.txt"
journalctl -u rsync --no-pager > "$OUTDIR/rsync_journalctl.txt" 2>/dev/null
journalctl -u rsyncd --no-pager > "$OUTDIR/rsyncd_journalctl.txt" 2>/dev/null

# 定时备份任务
echo "[4/8] Rsync定时任务"
crontab -l 2>/dev/null | grep -i rsync > "$OUTDIR/root_crontab_rsync.txt"
for user in $(ls /home/ 2>/dev/null); do
    crontab -u "$user" -l 2>/dev/null | grep -i rsync > "$OUTDIR/${user}_crontab_rsync.txt"
done
grep -ri rsync /etc/cron.d/ /etc/cron.daily/ /etc/cron.hourly/ /etc/cron.weekly/ /etc/cron.monthly/ 2>/dev/null > "$OUTDIR/system_cron_rsync.txt"

# SSH密钥中的rsync配置（SSH隧道模式）
echo "[5/8] SSH Rsync forced commands"
for keyfile in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    if [ -f "$keyfile" ]; then
        grep -E "command=.*rsync|rsync.*--server" "$keyfile" > "$OUTDIR/ssh_rsync_keys_$(basename $(dirname $(dirname $keyfile))).txt" 2>/dev/null
    fi
done

# rsync模块列表
echo "[6/8] Rsync模块枚举"
rsync rsync://localhost/ 2>/dev/null > "$OUTDIR/rsync_modules_list.txt"
# 详细列出每个模块的内容
for module in $(rsync rsync://localhost/ 2>/dev/null | awk '{print $NF}' | grep -v '^$'); do
    echo "=== Module: $module ===" >> "$OUTDIR/rsync_module_contents.txt"
    rsync rsync://localhost/$module/ 2>/dev/null | head -30 >> "$OUTDIR/rsync_module_contents.txt"
done

# 模块目录文件时间轴
echo "[7/8] 模块目录最近文件变更"
grep -E '^\s*\[.*\]' /etc/rsyncd.conf 2>/dev/null | tr -d '[]' | while read module; do
    path=$(grep -A10 "\[$module\]" /etc/rsyncd.conf 2>/dev/null | grep "path\s*=" | awk -F'=' '{print $2}' | tr -d ' ')
    if [ -d "$path" ]; then
        echo "=== Module [$module] path=$path ===" >> "$OUTDIR/rsync_module_recent_files.txt"
        find "$path" -type f -mtime -7 -printf '%T@ %Tc %p\n' 2>/dev/null | sort -rn | head -20 >> "$OUTDIR/rsync_module_recent_files.txt"
    fi
done

# 网络连接与防火墙
echo "[8/8] 网络环境"
iptables -L -n -v 2>/dev/null | grep 873 > "$OUTDIR/firewall_873.txt"
ss -tan | grep ':873 ' > "$OUTDIR/connections_873.txt" 2>/dev/null

echo ""
echo "[√] Rsync取证采集完成: $OUTDIR"
```

### 2.4 rsyncd.conf 取证分析

```
典型 rsyncd.conf 结构:
┌─────────────────────────────────────────────────────────┐
│ # 全局配置                                              │
│ uid = nobody       ← 以什么用户身份运行? root=高危       │
│ gid = nogroup                                             │
│ use chroot = yes   ← 是否chroot限制? no=可遍历文件系统   │
│ max connections = 10                                       │
│ pid file = /var/run/rsyncd.pid                             │
│ log file = /var/log/rsyncd.log  ← 日志位置（取证关键）     │
│ hosts allow = 10.0.0.0/8  ← 限制来源IP                   │
│ hosts deny = *                                             │
│ read only = yes    ← 全局默认只读                         │
│                                                         │
│ # 模块定义                                              │
│ [backup]                                                  │
│     path = /data/backup   ← 模块实际路径                 │
│     comment = Backup files                                │
│     read only = no        ← ★高危★ 允许上传              │
│     auth users = backup_user                              │
│     secrets file = /etc/rsyncd.secrets                     │
│     hosts allow = 10.0.7.0/24                             │
│     exclude = *.tmp *.log                                 │
└─────────────────────────────────────────────────────────┘
```

**rsyncd.conf 取证关注点：**

| 配置项 | 安全值 | 高危值 | 取证含义 |
|--------|--------|--------|----------|
| `uid` | `nobody` | `root`, `0` | root运行→文件操作具有完全权限→可被用于写入webshell/修改系统文件 |
| `gid` | `nogroup` | `root`, `0` | 同上 |
| `use chroot` | `yes` | `no` | no→攻击者可遍历整个文件系统 |
| `read only` | `yes` | `no` | no→攻击者可上传文件（后门/webshell/覆盖关键文件） |
| `hosts allow` | 特定子网 | `*`, 公网段 | 通配符→任何人可连接 |
| `auth users` | 指定用户 | 无/空 | 无认证→匿名访问（最常见未授权漏洞） |
| `secrets file` | chmod 600 | chmod 644 | 全局可读→密码泄露 |
| `list` | `no` | `yes`（默认） | yes→模块名可被枚举（信息泄露） |
| `log file` | 指定路径 | 无配置 | 无日志→无审计追踪 |
| `transfer logging` | `yes` | 未配置(默认no) | 无→文件传输不被记录 |
| `exclude` | 过滤敏感文件 | 无 | 无→所有文件可见 |
| `refuse options` | `delete` | 未配置 | 未配置→攻击者可使用--delete删除文件 |

### 2.5 Rsync 日志分析与攻击检测

```bash
#!/bin/bash
# rsync_attack_detection.sh — Rsync攻击检测

RSYNC_LOG="${1:-/var/log/rsyncd.log}"
SYSLOG="${2:-/var/log/syslog}"

echo "===== Rsync 攻击检测 ====="

# 1. 未授权访问检测
echo "[1] 未授权IP访问检测"
if [ -f "$RSYNC_LOG" ]; then
    echo "  Rsync日志中出现的IP:"
    grep -oP '\d+\.\d+\.\d+\.\d+' "$RSYNC_LOG" | sort -u | while read ip; do
        count=$(grep -c "$ip" "$RSYNC_LOG")
        echo "    $ip ($count 次)"
    done
fi

echo ""
grep -E "rsync.*refused|rsync.*denied|rsync.*unauthorized" "$SYSLOG" 2>/dev/null | tail -20

# 2. 连接尝试检测
echo ""
echo "[2] Rsync连接事件"
grep -E "rsyncd.*connect|connect.*rsync|rsync.*873" "$SYSLOG" 2>/dev/null | tail -20

# 3. 模块枚举检测（攻击侦察阶段）
echo ""
echo "[3] 模块列表枚举检测"
grep -iE "rsync.*873.*list|module.*listing|rsync.*modules" "$SYSLOG" 2>/dev/null | tail -10

# 4. 大规模数据传输检测
echo ""
echo "[4] 异常大文件传输"
if [ -f "$RSYNC_LOG" ]; then
    grep -E "send|recv" "$RSYNC_LOG" | \
      awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+$/) print $i}' | \
      sort -rn | head -10
fi

# 5. 非工作时间操作
echo ""
echo "[5] 异常时间操作（22:00-06:00）"
grep -E "(2[2-3]|0[0-5]):[0-9]{2}:[0-9]{2}" "$RSYNC_LOG" 2>/dev/null | tail -20 || \
  grep -E "(2[2-3]|0[0-5]):[0-9]{2}:[0-9]{2}" "$SYSLOG" 2>/dev/null | grep -i rsync | tail -20

# 6. 后门写入检测（通过rsync上传脚本文件）
echo ""
echo "[6] 可疑文件上传检测"
grep -iE "\.(php|jsp|asp|aspx|sh|py|pl|cgi|war)\b" "$RSYNC_LOG" 2>/dev/null | head -20

# 7. Rsync作为后门——检测rsync进程异常
echo ""
echo "[7] 异常rsync进程"
ps aux | grep rsync | grep -v grep | while read proc; do
    echo "  $proc"
done
echo "  (检查是否有非预期的rsync --daemon或rsync --server进程)"

# 8. Rsync端口开放检测
echo ""
echo "[8] Rsync端口873公网暴露（来自外部探测）"
# 注意：此检查在内部服务器运行，通过查看外部连接判断
ss -tan | grep ':873' | grep -v '127.0.0.1' | grep -v '::1' | grep -v '10\.' | grep -v '172\.1[6-9]\.' | grep -v '172\.2[0-9]\.' | grep -v '172\.3[0-1]\.' | grep -v '192\.168\.'
if [ $? -eq 0 ]; then
    echo "  ⚠ Rsync端口存在外部非内网连接！"
else
    echo "  端口873仅限内网访问或无外部连接"
fi
```

### 2.6 Rsync 常见攻击模式

| 攻击模式 | 描述 | 检测方法 |
|----------|------|----------|
| **匿名未授权访问** | 无auth users/无secrets file的模块被公网访问 | `rsync rsync://target/` 可列出模块；检查rsyncd.conf配置 |
| **数据外传** | 攻击者用rsync批量下载敏感数据 | 检查rsyncd.log中大recv量；按时间段统计传输大小 |
| **Webshell上传** | 通过可写rsync模块上传后门脚本到Web目录 | 检查模块path是否指向Web目录；检查近期.php/.jsp文件创建 |
| **覆盖系统文件** | uid=root+read only=no → 可覆盖/etc/passwd, /etc/shadow | 检查rsyncd.conf中的uid和read only配置 |
| **凭证窃取** | 下载rsyncd.secrets文件（权限644时） | `ls -la /etc/rsyncd.secrets` 检查文件权限 |
| **Rsync劫持(SSH)** | 通过authorized_keys中的rsync forced command逃逸 | 检查forced command语法是否有绕过漏洞 |
| **备份投毒** | 修改备份文件注入恶意代码，等待恢复时执行 | 检查备份文件哈希+备份时间线的完整性 |
| **Cron定时后门** | 在cron任务中注入rsync命令定期外传数据 | `grep -r rsync /etc/cron* /var/spool/cron/` |

### 2.7 Rsync 备份完整性验证

```bash
#!/bin/bash
# rsync_backup_integrity_check.sh — 备份完整性验证

BACKUP_DIR="$1"
CHECKSUM_FILE="$2"

if [ -z "$BACKUP_DIR" ]; then
    echo "Usage: $0 <backup_dir> [existing_checksum_file]"
    exit 1
fi

echo "===== Rsync备份完整性验证 ====="

if [ -n "$CHECKSUM_FILE" ] && [ -f "$CHECKSUM_FILE" ]; then
    echo "[*] 对照已有校验和文件验证: $CHECKSUM_FILE"
    # 验证md5sum/sha256sum格式的校验文件
    cd "$BACKUP_DIR"
    md5sum -c "$CHECKSUM_FILE" --quiet 2>/dev/null
    if [ $? -eq 0 ]; then
        echo "  [√] MD5校验通过"
    else
        echo "  [×] MD5校验失败——存在被修改/损坏文件!"
        md5sum -c "$CHECKSUM_FILE" 2>/dev/null | grep -v "OK$"
    fi
else
    echo "[*] 生成新的校验和基准（用于后续比对）"
    CHECKSUM_FILE="backup_checksums_$(date +%Y%m%d_%H%M%S).sha256"
    find "$BACKUP_DIR" -type f -exec sha256sum {} \; > "$CHECKSUM_FILE"
    echo "  已生成: $CHECKSUM_FILE"
fi

# 检查备份目录中是否有不应该出现的文件类型
echo ""
echo "[*] 异常文件类型检测"
find "$BACKUP_DIR" -type f \( -name "*.php" -o -name "*.jsp" -o -name "*.sh" \
  -o -name "*.py" -o -name "*.pl" -o -name "*.exe" -o -name "*.elf" \) 2>/dev/null | \
  while read suspicious; do
    echo "  ⚠ $suspicious ($(stat -c '%y' "$suspicious" 2>/dev/null))"
done

# 检查备份时间线
echo ""
echo "[*] 备份时间线异常"
find "$BACKUP_DIR" -type f -newer "$BACKUP_DIR" -mtime -1 -printf '%T@ %Tc %p\n' 2>/dev/null | \
  sort -rn | head -20

# 检查符号链接（攻击者可能用符号链接逃逸备份目录）
echo ""
echo "[*] 可疑符号链接"
find "$BACKUP_DIR" -type l -ls 2>/dev/null | while read symlink; do
    target=$(readlink -f "$(echo $symlink | awk '{print $NF}')")
    if [[ ! "$target" =~ ^"$BACKUP_DIR" ]]; then
        echo "  ⚠ 备份外符号链接: $symlink → $target"
    fi
done

# .rsync-filter 文件检测（可能被用于隐藏恶意文件）
echo ""
echo "[*] rsync过滤规则"
find "$BACKUP_DIR" -name ".rsync-filter" -exec cat {} \; 2>/dev/null
```

---

## 三、NFS与Rsync联动取证场景

### 3.1 典型攻击链：NFS发现 → Rsync外传

```
攻击链: [初始访问Web服务器] 
  → [发现NFS挂载点] (showmount -e / cat /etc/fstab / mount)
  → [通过NFS横向移动到存储服务器] (挂载NFS导出目录)  
  → [在NFS共享中发现Rsync模块路径/备份文件]
  → [通过Rsync批量外传数据] (rsync -avz rsync://target/module)
  → [清理痕迹] (删除rsync日志 / 清空cron / 卸载NFS)
```

### 3.2 联动检测脚本

```bash
#!/bin/bash
# nfs_rsync_correlation.sh — NFS与Rsync联动取证

echo "===== NFS ↔ Rsync 联动分析 ====="

# 1. NFS导出路径是否与Rsync模块路径重叠？
echo "[1] NFS导出路径与Rsync模块路径重叠检测"
NFS_PATHS=$(grep -v '^#' /etc/exports 2>/dev/null | awk '{print $1}' | sort -u)
RSYNC_PATHS=$(grep -E '^\s*path\s*=' /etc/rsyncd.conf 2>/dev/null | awk -F'=' '{print $2}' | tr -d ' ' | sort -u)

echo "  NFS导出路径: ${NFS_PATHS:-无}"
echo "  Rsync模块路径: ${RSYNC_PATHS:-无}"

for nfs_path in $NFS_PATHS; do
    for rsync_path in $RSYNC_PATHS; do
        if [[ "$rsync_path" == "$nfs_path"* ]] || [[ "$nfs_path" == "$rsync_path"* ]]; then
            echo "  ⚠ 重叠: NFS[$nfs_path] ↔ Rsync[$rsync_path] → NFS写入=Rsync可传输"
        fi
    done
done

# 2. 同一IP对NFS和Rsync的同时访问
echo ""
echo "[2] NFS和Rsync共同客户端IP"
NFS_CLIENTS=$(showmount -a --no-headers 2>/dev/null | awk -F':' '{print $1}' | sort -u)
RSYNC_IPS=$(grep -oP '\d+\.\d+\.\d+\.\d+' /var/log/rsyncd.log 2>/dev/null | sort -u)

for nfs_ip in $NFS_CLIENTS; do
    for rsync_ip in $RSYNC_IPS; do
        if [ "$nfs_ip" = "$rsync_ip" ]; then
            echo "  ⚠ $nfs_ip 同时出现在NFS和Rsync日志中（可能为横向移动+数据外传）"
        fi
    done
done

# 3. NFS写入时间与Rsync传输时间关联
echo ""
echo "[3] 时间相关性分析"
echo "  NFS最近修改时间:"
find $(grep -v '^#' /etc/exports 2>/dev/null | awk '{print $1}') -type f -mmin -60 2>/dev/null | \
  while read f; do echo "    $(stat -c '%y' "$f")  $f"; done | head -10

echo "  Rsync最近传输记录:"
grep -E "$(date +%Y/%m/%d|%b %d)" /var/log/rsyncd.log 2>/dev/null | tail -10
```

---

## 四、取证检查清单

**NFS 服务端：**
- [ ] 备份 `/etc/exports` — 静态配置基线
- [ ] 备份 `/var/lib/nfs/etab` — 内核级当前导出
- [ ] 备份 `/var/lib/nfs/rmtab` — 客户端挂载历史
- [ ] 执行 `showmount -e` / `showmount -a` — 运行时导出和客户端
- [ ] 检查 `no_root_squash`, `anonuid=0`, 通配符 `*` 导出 — 安全配置审计
- [ ] 检查 `/proc/fs/nfsd/` — 内核级运行时状态
- [ ] 收集 `nfsstat -s` / `rpcinfo -p` — 服务统计和RPC注册
- [ ] 导出目录文件时间轴 — 最近修改文件检测
- [ ] 检查 NFS 日志 (/var/log/syslog, /var/log/messages) — 异常活动

**NFS 客户端：**
- [ ] 记录 `mount -t nfs` / `/proc/mounts` — 当前挂载
- [ ] 检查 `/etc/fstab` — 持久化挂载配置（可能暴露被隐藏的NFS关系）
- [ ] 检查 `nfsstat -c` / `nfsstat -m` — 客户端统计和每挂载点详情
- [ ] 检查客户端路径下的 `.nfs*` 临时文件 — 被删除但仍在使用的文件

**Rsync 服务端：**
- [ ] 备份 `/etc/rsyncd.conf` — 检查模块配置、权限、访问控制
- [ ] 备份 `/etc/rsyncd.secrets` — 检查文件权限（应为600）
- [ ] 收集 rsyncd 日志 (`/var/log/rsyncd.log`, syslog) — 访问记录
- [ ] 检查 `read only`, `uid`, `use chroot`, `hosts allow` — 安全配置
- [ ] 检查 SSH `authorized_keys` — 是否有 rsync forced command
- [ ] 检查 crontab — 定时备份任务（时间线锚点）
- [ ] 网络连接检查 — 873端口是否有外部连接
- [ ] 模块目录文件完整性验证 — 异常文件类型/符号链接

**联动与通用：**
- [ ] NFS导出路径与Rsync模块路径是否重叠？
- [ ] Rsync模块路径是否指向Web目录？（Webshell上传风险）
- [ ] 同一IP是否同时出现在NFS和Rsync日志中？（横向移动+外传）
- [ ] 备份时间线是否连续？是否有时间窗口缺失？
- [ ] 检查NFS和Rsync日志是否被清理/截断（反取证迹象）
