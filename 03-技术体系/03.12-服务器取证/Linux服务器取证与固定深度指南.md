# Linux服务器取证与固定深度指南

## 1. Linux服务器证据全景

### 1.1 核心证据源地图

```
Linux服务器取证矩阵:

文件系统层:
├── ext4 Journal → 文件系统操作历史
├── XFS Log → 元数据变更日志
├── inode时间戳 (mtime/atime/ctime/crtime) → MACB时间线
├── /etc/ → 系统配置(用户/密码/网络/服务)
├── /var/log/ → 所有日志
├── /home/ + /root/ → 用户文件/Shell历史/SSH密钥
├── /tmp/ /var/tmp/ → 临时文件(恶意软件常用)
├── /opt/ /srv/ → 第三方/Web服务数据
└── 未分配空间 → extundelete/ext4magic恢复

进程/内存层:
├── /proc/<PID>/ → 每个进程的实时状态
│   ├── cmdline → 启动命令
│   ├── environ → 环境变量 (可能含密码)
│   ├── cwd → 工作目录
│   ├── fd/ → 打开的文件/socket
│   ├── exe → 二进制文件路径
│   └── maps → 内存映射
├── /proc/net/tcp /proc/net/udp → 网络连接
├── /proc/vmstat /proc/meminfo → 内存状态
└── 完整RAM dump → Volatility分析

日志层:
├── /var/log/auth.log → 认证日志 (SSH/sudo/login)
├── /var/log/syslog → 系统日志
├── /var/log/messages → 通用系统消息
├── /var/log/kern.log → 内核日志
├── /var/log/dmesg → 启动日志/内核消息
├── /var/log/audit/audit.log → 审计守护进程日志
├── /var/log/apache2/ /var/log/nginx/ → Web服务日志
├── /var/log/mysql/ /var/log/postgresql/ → 数据库日志
├── /var/log/btmp → 失败登录 (lastb读取)
├── /var/log/wtmp → 登录历史 (last读取)
├── /var/log/lastlog → 最后登录时间
├── journald: journalctl → systemd统一日志
└── cron: /var/log/cron → 定时任务执行日志

用户活动层:
├── ~/.bash_history → Bash历史
├── ~/.zsh_history → Zsh历史
├── ~/.ssh/authorized_keys → SSH后门公钥
├── ~/.ssh/known_hosts → 连接过的主机
├── ~/.viminfo → Vim文件编辑历史
├── ~/.lesshst → Less查看历史
├── ~/.mysql_history → MySQL交互历史
├── ~/.psql_history → PostgreSQL交互历史
└── ~/.python_history → Python交互历史

服务/应用层:
├── Web: Apache/Nginx/Tomcat → 日志 + 站点文件 + 配置
├── DB: MySQL/PostgreSQL/MongoDB/Redis → 数据/日志/配置
├── DNS: BIND/dnsmasq → 查询日志/配置
├── Mail: Postfix/Dovecot → 邮件日志
├── FTP: vsftpd/ProFTPD → 传输日志
├── VPN: OpenVPN/WireGuard → 连接记录
└── 自制服务: /etc/systemd/system/ → 自启动定义
```

## 2. Linux服务器磁盘固定

### 2.1 离线固定 (物理服务器)

```bash
#!/bin/bash
# linux_disk_acquisition.sh — Linux服务器磁盘固定

EVIDENCE_DISK="/mnt/evidence"  # 证据存储 (写保护挂载)
CASE_ID="CASE-2025-001"
SERVER_NAME=$(hostname)

mkdir -p "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME"

# === 1. 系统信息采集 ===
echo "[1/8] 采集系统信息..."
cat /etc/os-release > "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/os_info.txt"
uname -a >> "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/os_info.txt"
date -u > "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/acquisition_time.txt"
timedatectl >> "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/acquisition_time.txt"

# === 2. 磁盘识别 ===
echo "[2/8] 识别磁盘..."
lsblk -o NAME,SIZE,TYPE,MOUNTPOINT,LABEL,UUID,FSTYPE,ROTA,SCHED \
    > "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/disk_layout.txt"
fdisk -l >> "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/disk_layout.txt"
blkid >> "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/disk_layout.txt"

# === 3. LVM信息 (若有) ===
echo "[3/8] 采集LVM布局..."
if command -v pvdisplay &>/dev/null; then
    pvdisplay > "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/lvm_pv.txt"
    vgdisplay > "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/lvm_vg.txt"
    lvdisplay > "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/lvm_lv.txt"
fi

# === 4. 磁盘镜像 (dd + gzip 流式压缩) ===
echo "[4/8] 磁盘镜像 (dd | zstd)..."
DISKS=$(lsblk -nd -o NAME | grep -E '^(sd|nvme|vd|hd|md)')
for DISK in $DISKS; do
    echo "  镜像: /dev/$DISK → $CASE_ID-$DISK.dd.zst"
    dd if=/dev/$DISK bs=4M status=progress | \
        zstd -T0 -o "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/${CASE_ID}_${DISK}.dd.zst"
    sha256sum "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/${CASE_ID}_${DISK}.dd.zst" \
        >> "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/hashes.sha256"
done

# === 5. 法证采集版本 (dcfldd) ===
# dcfldd分裂输出: 镜像+Hash同时计算
echo "[5/8] dcfldd验证镜像..."
dcfldd if=/dev/sda hash=sha256 hashlog="$EVIDENCE_DISK/../hash_sda.txt" \
    hashconv=after bs=4M | zstd -T0 -o "$EVIDENCE_DISK/../sda_verify.dd.zst"

# === 6. Guymager (图形化, 企业级E01格式) ===
# Guymager支持:
# - E01/DD/AFF格式
# - 在线Hash计算+签名
# - 多盘并行采集
# - 自动生成法证信息文件
# 启动: guymager (GUI) 或 guymerger -c (CLI)

# === 7. 分区取证采集 ===
echo "[7/8] 分区镜像..."
PARTITIONS=$(lsblk -ln -o NAME,TYPE | awk '$2=="part"{print $1}')
for PART in $PARTITIONS; do
    FS_TYPE=$(blkid -s TYPE -o value /dev/$PART)
    echo "  分区: /dev/$PART ($FS_TYPE)"
    dd if=/dev/$PART bs=4M status=progress | \
        zstd -T0 -o "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/${CASE_ID}_${PART}.dd.zst"
done

# === 8. 完整性验证 ===
echo "[8/8] 完整性验证..."
sha256sum "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/"*.zst \
    > "$EVIDENCE_DISK/$CASE_ID/$SERVER_NAME/all_hashes.sha256"
echo "完成: $(date -u)"
```

### 2.2 在线采集 (不能关机时)

```bash
#!/bin/bash
# linux_live_response.sh — Linux服务器在线应急采集

OUTPUT="/mnt/evidence/$(hostname)_live_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTPUT"

section() { echo "=== $(date '+%H:%M:%S') $1 ===" >> "$OUTPUT/_timeline.txt"; }

# === 1. 易失数据 ===
section "1_MEMORY"
# LiME 内存采集 (需要插入内核模块)
# insmod lime.ko "path=$OUTPUT/memory.lime format=lime"
# AVML (Microsoft, 免安装, 静态编译)
avml "$OUTPUT/memory.aff4"         # AFF4格式
avml --compress "$OUTPUT/memory.lime.gz"  # 压缩

section "2_PROCESSES"
ps auxf > "$OUTPUT/ps_auxf.txt"
ps -eo pid,ppid,user,start,time,%cpu,%mem,args > "$OUTPUT/ps_detailed.txt"
ls -la /proc/*/exe 2>/dev/null | grep -v '(deleted)' > "$OUTPUT/proc_exe.txt"

section "3_NETWORK"
ss -tunap > "$OUTPUT/ss_tunap.txt"
ss -tunap | grep ESTAB > "$OUTPUT/ss_established.txt"
netstat -anp > "$OUTPUT/netstat_anp.txt"
ip addr show > "$OUTPUT/ip_addr.txt"
ip route show table all > "$OUTPUT/ip_route.txt"
arp -a > "$OUTPUT/arp.txt"
iptables -L -n -v > "$OUTPUT/iptables.txt"
nft list ruleset > "$OUTPUT/nftables.txt" 2>/dev/null

section "4_USERS"
who > "$OUTPUT/who.txt"
w > "$OUTPUT/w.txt"
last -20 > "$OUTPUT/last.txt"
lastb -20 > "$OUTPUT/lastb.txt"
cat /etc/passwd > "$OUTPUT/passwd.txt"
cat /etc/shadow > "$OUTPUT/shadow.txt" 2>/dev/null

section "5_SERVICES"
systemctl list-units --type=service --state=running > "$OUTPUT/systemctl_running.txt"
systemctl list-units --type=service --state=failed > "$OUTPUT/systemctl_failed.txt"
ss -tlnp > "$OUTPUT/listener.txt"

section "6_FILESYSTEM"
df -h > "$OUTPUT/df.txt"
mount > "$OUTPUT/mount.txt"
cat /etc/fstab > "$OUTPUT/fstab.txt"
find / -xdev -type f -mmin -1440 -ls 2>/dev/null > "$OUTPUT/recent_files_24h.txt"

section "7_LOGS"
cp -r /var/log "$OUTPUT/logs/"
journalctl --no-pager > "$OUTPUT/journal_full.txt" 2>/dev/null
journalctl -u sshd --no-pager > "$OUTPUT/journal_sshd.txt" 2>/dev/null

section "8_SSH"
cp -r /etc/ssh "$OUTPUT/ssh_config/"
find /home -name "authorized_keys" -exec cp {} "$OUTPUT/ssh_authorized_keys/" \;
find /home -name "known_hosts" -exec cp {} "$OUTPUT/ssh_known_hosts/" \;

section "9_CRON"
cp -r /etc/cron* /var/spool/cron "$OUTPUT/cron_jobs/" 2>/dev/null
for user_dir in /var/spool/cron/crontabs/*; do
    cp "$user_dir" "$OUTPUT/cron_jobs/"
done

section "10_SHELL_HISTORY"
for user_home in /home/* /root; do
    username=$(basename "$user_home")
    for hist in .bash_history .zsh_history .mysql_history .psql_history .python_history .viminfo; do
        [ -f "$user_home/$hist" ] && cp "$user_home/$hist" "$OUTPUT/shell_history/${username}_${hist}"
    done
done

section "11_WEB"
[ -d /etc/apache2 ] && cp -r /etc/apache2 "$OUTPUT/web_config/apache2/"
[ -d /etc/nginx ] && cp -r /etc/nginx "$OUTPUT/web_config/nginx/"
[ -d /var/log/apache2 ] && cp -r /var/log/apache2 "$OUTPUT/web_logs/apache2/"
[ -d /var/log/nginx ] && cp -r /var/log/nginx "$OUTPUT/web_logs/nginx/"

section "12_DATABASE"
[ -f /etc/mysql/my.cnf ] && cp /etc/mysql/my.cnf "$OUTPUT/db_config/"
[ -f /etc/postgresql/*/main/postgresql.conf ] && \
    cp /etc/postgresql/*/main/postgresql.conf "$OUTPUT/db_config/"

section "COMPLETE"
sha256sum "$OUTPUT"/*/* > "$OUTPUT/hashes.sha256"
echo "在线采集完成: $OUTPUT"
```

## 3. LVM与加密处理

### 3.1 LVM卷组采集

```bash
#!/bin/bash
# LVM卷组取证 — 保持VG/LV关系采集

# === 1. 记录LVM布局 (重建必需) ===
pvdisplay -m > lvm_layout_pv.txt
vgdisplay -v > lvm_layout_vg.txt
lvdisplay -m > lvm_layout_lv.txt
dmsetup table > lvm_dm_table.txt

# === 2. 采集所有PV (物理卷) ===
pvs --noheadings -o pv_name | while read pv; do
    dd if="$pv" bs=4M | zstd -T0 -o "pv_$(basename $pv).dd.zst"
done

# === 3. 采集LV (逻辑卷) → 推荐: 直接镜像LV ===
lvs --noheadings -o lv_path | while read lv; do
    dd if="$lv" bs=4M | zstd -T0 -o "lv_$(basename $lv).dd.zst"
done

# === 4. 重建 (分析环境) ===
# 从PV镜像重建VG:
losetup -f pv_sda2.dd.zst          # 解压后挂载loop
# 或 zstdcat pv.dd.zst | dd of=/dev/loop0 bs=4M
pvscan
vgscan && vgchange -ay vg_name
mount -o ro /dev/vg_name/lv_name /mnt/analysis/

# 关键: LVM元数据本身在PV头中, 即使没有lvm_layout文件,
# 只要完整采集PV, 就能自动扫描重建
```

### 3.2 LUKS加密处理

```bash
# === LUKS加密检测 ===
lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINT | grep crypto
blkid | grep crypto_LUKS
cryptsetup luksDump /dev/sda2

# === 在线采集 (已解锁状态) ===
# 方法1: 直接读取mapper设备 (透明解密)
dd if=/dev/mapper/cryptroot bs=4M status=progress | zstd -o cryptroot.dd.zst

# 方法2: 内存dump提取主密钥 (最后手段)
# 使用LiME dump内存 → volatility/crypto插件提取LUKS master key
# Volatility 3: linux.luks.Luks

# 方法3: 获取LUKS头 + 密码/密钥文件
dd if=/dev/sda2 of=luks_header.bin bs=1M count=16
# LUKS头包含: 加密算法/迭代次数/密钥槽(最多8个)
# 每个密钥槽: 加密的Master Key (由密码派生密钥解密)
cryptsetup luksHeaderBackup /dev/sda2 --header-backup-file luks_header_backup.bin

# === 离线分析 ===
# 有密码:
cryptsetup luksOpen --readonly /dev/sda2 evidence_crypt
# 无密码: hashcat暴力破解 LUKS头
# hashcat -m 14600 luks_header.bin wordlist.txt

# === LUKS2最新特性 (2025) ===
# - 默认: Argon2 KDF (比PBKDF2抗GPU暴力破解)
# - 支持: 密钥文件 + TPM + PKCS#11令牌
# - TPM自动解锁: 需要TPM芯片状态+PCR寄存器匹配
```

## 4. SSH取证

```bash
# SSH证据 — 远程访问"指纹"

# === SSH连接来源分析 ===
# auth.log 或 journalctl
grep "Accepted" /var/log/auth.log | awk '{print $1,$2,$3,$9,$11}' | \
    column -t -N "Date,Time,User,From_IP"

# 按来源IP统计SSH登录
grep "Accepted" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn

# 失败登录分析 (暴力破解检测)
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn | head -20

# SSH会话时间分析
grep "session opened" /var/log/auth.log | awk '{print $1,$2,$3,$11,$12,$13,$14}'

# === SSH authorized_keys后门检测 ===
find /home /root -name "authorized_keys" -exec ls -la {} \;
find /home /root -name "authorized_keys" -exec cat {} \; | grep -v '^#' | \
    while read key_type key_data comment; do
        echo "类型: $key_type | 注释: $comment | 指纹: $(echo $key_data | base64 -d | sha256sum | cut -c1-16)"
    done

# 检测: 未知注释/异常密钥长度/不匹配的密钥算法

# === SSH config可疑隧道/端口转发 ===
cat /etc/ssh/sshd_config | grep -E 'GatewayPorts|PermitTunnel|AllowTcpForwarding'
# GatewayPorts yes → 远程端口转发允许外网访问 (高度可疑!)
```

## 5. systemd日志取证

```bash
# systemd journal — 统一日志鉴识

# === 完整导出 ===
journalctl --no-pager --output=export > journal_full_export.txt
journalctl --no-pager --output=json-pretty > journal_full.json

# === 按服务过滤 ===
journalctl -u sshd --no-pager --since "2025-05-01" --until "2025-06-01"
journalctl -u nginx --no-pager -b   # 本次启动以来

# === 按优先级过滤 ===
journalctl -p err --no-pager    # 仅错误及以上
journalctl -p crit --no-pager   # 严重错误

# === Boot跟踪 (检测服务启动异常) ===
journalctl --list-boots          # 所有历史启动
journalctl -b -1 --no-pager      # 上一次启动的日志 (非常有用!)

# === 内核消息 ===
journalctl -k --no-pager         # 等价于dmesg

# === SSH暴力破解时间线 ===
journalctl -u sshd --no-pager --output=json \
    | jq -r 'select(.__MONOTONIC_TIMESTAMP) | [.__REALTIME_TIMESTAMP, .MESSAGE] | @tsv' \
    | grep "Failed password" > sshd_bruteforce_timeline.tsv
```

## 6. auditd高级审计

```bash
# auditd — Linux内核级审计框架

# === 审计规则查询 ===
ausearch -ts 2025-05-01 -te 2025-05-31 --format text

# === 关键事件搜索 ===
# 所有execve调用 (进程启动)
ausearch -m SYSCALL -sc execve --format csv > execve_events.csv

# 所有文件删除
ausearch -m SYSCALL -sc unlink,rmdir --format text

# 所有sudo/提权
ausearch -m USER_CMD,CRED_ACQ --format text

# 所有网络connect
ausearch -m SYSCALL -sc connect --format text

# 按用户过滤
ausearch -ui 1000 --format text    # UID 1000的所有活动

# === aureport 汇总报告 ===
aureport -au    # 认证事件报告
aureport -l     # 登录报告
aureport -f     # 文件访问报告
aureport -x     # 进程执行报告
aureport -m     # 异常事件报告
aureport -ts 2025-05-01 -te 2025-05-31 | less
```

## 7. 实战工具速查

| 类别 | 工具 | 用途 |
|------|------|------|
| **磁盘镜像** | dd/dcfldd/dd_rescue, Guymager, FTK Imager | 全盘/分区镜像 |
| **在线采集** | UAC, LiME, AVML | Linux内存+系统状态采集 |
| **远程采集** | Velociraptor, KAPE (WSL/linux), Oxygen | 远程Linux取证 |
| **日志分析** | journalctl, lnav, Logdissect | 日志解析与时间线 |
| **审计分析** | ausearch, aureport | auditd审计日志 |
| **加密处理** | cryptsetup, hashcat (-m 14600) | LUKS解密 |
| **LVM** | pvscan/vgscan/lvchange | LVM重建 |
| **文件恢复** | extundelete, ext4magic, testdisk | 已删除文件恢复 |
| **内存分析** | Volatility 3 (linux plugins) | 内存-进程/网络/文件 |
| **时间线** | Plaso/log2timeline, mactime (The Sleuth Kit) | 文件系统时间线 |

---

**参考:**
- Linux Forensics (Halan & SANS): https://github.com/AboutRSS/ALL-about-RSS/blob/master/the-undercover/linux-forensics.md
- AVML: https://github.com/microsoft/avml
- LiME: https://github.com/504ensicsLabs/LiME
- Velociraptor Linux Forensics: https://docs.velociraptor.app/
