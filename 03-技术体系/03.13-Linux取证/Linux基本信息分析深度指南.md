---
tags: [技术体系, Linux, 基本信息, 系统分析]
category: Linux取证
aliases: [Linux基本信息取证, Linux Basic Information Analysis, Linux系统指纹识别]
related: [Linux取证框架, Linux日志体系, Linux用户与权限痕迹]
---

# Linux 基本信息分析深度指南

## 概述

Linux 基本信息分析是取证调查的起手步骤——在深入文件系统、日志、内存之前，必须准确回答：这是什么系统？装了什么？谁在用？什么桌面？什么时区？什么语言环境？这些基本信息的准确性直接影响后续所有证据的时间线解读、用户行为归因和攻击路径重建。

本指南覆盖七大维度：发行版识别 → 包管理系统 → 桌面环境 → 系统配置 → 用户配置 → 时间分析 → 位置分析。

---

## 一、发行版识别

### 1.1 核心发行版全景

Linux 发行版可分为四大系谱：

| 系谱 | 代表发行版 | 包管理 | 默认init | 默认文件系统 | 2025现状 |
|------|-----------|--------|----------|-------------|---------|
| **Debian系** | Debian, Ubuntu, Kali, Mint, Pop!_OS | apt/dpkg | systemd | ext4 (Ubuntu可ZFS) | Ubuntu 24.04 LTS主流 |
| **RHEL系** | RHEL, CentOS Stream, Rocky, Alma, Fedora, Oracle | dnf/rpm | systemd | XFS (RHEL), ext4/btrfs (Fedora) | RHEL 10 beta, CentOS Stream 10 |
| **SUSE系** | openSUSE Leap/Tumbleweed, SLES | zypper/rpm | systemd | Btrfs (默认) + XFS | SLES 16, openSUSE Leap 16 |
| **Arch系** | Arch, Manjaro, EndeavourOS, SteamOS 3 | pacman | systemd | ext4/btrfs (用户自选) | Arch滚动更新, SteamOS 3.6+ |
| **独立系** | Alpine, Gentoo, Void, NixOS, Solus | apk/portage/xbps/nix/eopkg | openrc/openrc/runit/systemd/systemd | ext4/自选 | Alpine 3.21, NixOS 24.11 |

### 1.2 发行版指纹识别文件

```
证据优先级链（从最可靠到最不可靠）:

/etc/os-release        ← systemd标准，所有现代发行版必有，最权威
/etc/lsb-release       ← LSB标准，Debian系优先
/etc/<distro>-release  ← 发行版专属（如 /etc/redhat-release, /etc/debian_version）
/etc/issue             ← 登录横幅，可能被管理员修改
/proc/version          ← 内核编译信息，含发行版GCC版本线索
```

#### 逐一详解

**`/etc/os-release` — systemd标准（最可靠）**

```bash
cat /etc/os-release
# 示例输出 (Ubuntu 24.04):
# NAME="Ubuntu"
# VERSION="24.04 LTS (Noble Numbat)"
# ID=ubuntu
# ID_LIKE=debian
# PRETTY_NAME="Ubuntu 24.04 LTS"
# VERSION_ID="24.04"
# VERSION_CODENAME=noble
# UBUNTU_CODENAME=noble

# 示例输出 (RHEL 9):
# NAME="Red Hat Enterprise Linux"
# VERSION="9.4 (Plow)"
# ID=rhel
# ID_LIKE=fedora
# VERSION_ID="9.4"
# PLATFORM_ID="platform:el9"
# REDHAT_SUPPORT_PRODUCT="Red Hat Enterprise Linux"
```

取证关键字段：
- `ID` 和 `ID_LIKE`：确定系谱，影响后续包管理工具选择
- `VERSION_ID`：精确版本，影响已知漏洞匹配
- `VERSION_CODENAME`：Ubuntu/Debian 代号，对应软件包源配置
- `BUILD_ID`：滚动发行版特有，标识具体构建

**`/etc/lsb-release` — LSB标准（Debian系为主）**

```bash
cat /etc/lsb-release
# DISTRIB_ID=Ubuntu
# DISTRIB_RELEASE=24.04
# DISTRIB_CODENAME=noble
# DISTRIB_DESCRIPTION="Ubuntu 24.04 LTS"
```

**`/etc/*-release` — 发行版专属（互补验证）**

```bash
# Debian系
cat /etc/debian_version    # 如 "12.5"
# RHEL系
cat /etc/redhat-release    # 如 "Red Hat Enterprise Linux release 9.4"
cat /etc/centos-release    # 如 "CentOS Stream release 10"
cat /etc/fedora-release    # 如 "Fedora release 41"
# SUSE系
cat /etc/SuSE-release      # 遗留，新版用 /etc/os-release
cat /etc/sles-release      # SLES 专用
# Arch系 — 没有专属release文件，靠 /etc/os-release + /etc/arch-release (空文件)
# Gentoo
cat /etc/gentoo-release
# Alpine
cat /etc/alpine-release
```

**`/proc/version` — 内核编译指纹**

```bash
cat /proc/version
# Linux version 6.8.0-40-generic (buildd@lcy02-amd64-101) 
# (x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42)
#                      ↑ GCC版本可反推发行版版本
```

**`/etc/issue` — 登录横幅（可被修改）**

```bash
cat /etc/issue
# Ubuntu 24.04 LTS \n \l
# ⚠ 此文件可被管理员修改，不可单独依赖
```

### 1.3 发行版检测的补充证据

**系统目录布局差异：**

| 特征 | Debian系 | RHEL系 | Arch系 |
|------|---------|--------|--------|
| apt源 | `/etc/apt/sources.list` + `sources.list.d/` | 无 | 无（除非手动装） |
| yum/dnf源 | 无 | `/etc/yum.repos.d/` | 无 |
| pacman配置 | 无 | 无 | `/etc/pacman.conf`, `/etc/pacman.d/` |
| SELinux | 默认AppArmor | 默认SELinux (enforcing) | 无默认安装 |
| httpd包名 | `apache2` | `httpd` | `apache` |
| SSH服务器包 | `openssh-server` | `openssh-server` | `openssh` |

**内核版本与发行版映射（2025-2026参考）：**

| 发行版 | 典型内核版本（2025中） |
|--------|---------------------|
| Ubuntu 24.04 LTS | 6.8.x |
| RHEL 9.4+ | 5.14.x (长期backport) |
| Fedora 41 | 6.11.x |
| Debian 13 (Trixie) | 6.12.x |
| Arch (滚动) | 6.12.x |
| Alpine 3.21 | 6.6.x LTS |
| openSUSE Tumbleweed | 6.12.x |

### 1.4 容器与虚拟化环境检测

容器内发行版识别有额外挑战——`/etc/os-release` 可能来自镜像层：

```bash
# 检测是否在容器内
systemd-detect-virt --container   # 返回容器类型或none
cat /proc/1/cgroup | grep -v '/$' | grep -E 'docker|lxc|kubepods'
# 容器内 /proc/1/cgroup 含 /docker/ 或 /kubepods/ 路径

# 宿主发行版（从容器内推断）
# - Docker: mount info中可见宿主内核版本
# - K8s: node label包含OS信息
# - /proc/version 始终反映宿主内核（容器共享内核）
```

---

## 二、包管理系统取证分析

包管理系统记录是Linux取证中最被低估的证据金矿——每次安装、升级、删除都有时间戳，可直接构建系统变更的精确时间线。

### 2.1 dpkg / APT 体系（Debian系）

#### 证据文件全景

```
/var/lib/dpkg/status          ← 所有已安装包的状态数据库（纯文本）
/var/lib/dpkg/status-old      ← status的上一个版本
/var/lib/dpkg/available       ← 可用但未安装的包
/var/lib/dpkg/info/           ← 每个包的安装脚本(.postinst/.prerm/.postrm)
/var/log/dpkg.log             ← dpkg操作日志（精确时间戳）
/var/log/dpkg.log.*.gz        ← 轮转历史日志
/var/log/apt/history.log      ← APT高级事务日志（用户意图）
/var/log/apt/term.log         ← APT终端输出
/var/log/apt/eipp.log.xz      ← APT安装计划日志（2.5+新特性）
/var/log/unattended-upgrades/ ← 自动安全更新日志
/var/cache/apt/archives/      ← 已下载的.deb缓存
/etc/apt/sources.list         ← 软件源配置（主文件）
/etc/apt/sources.list.d/      ← 第三方源（后门常见位置!）
/etc/apt/preferences.d/       ← 版本pin策略（可能被投毒）
/var/lib/apt/lists/           ← 软件源索引（包列表快照）
```

#### dpkg 活动时间线分析

```bash
# === 提取所有安装事件的时间线 ===
zgrep " install " /var/log/dpkg.log* | awk '{print $1, $2, $4, $5}' > dpkg_install_timeline.txt
# 输出: 2024-12-15 14:23:11 install openssh-server:amd64 <none> 1:9.6p1-3ubuntu13

# === 提取所有删除事件 ===
zgrep " remove \| purge " /var/log/dpkg.log* | awk '{print $1, $2, $4, $5}'

# === 提取所有升级事件 ===
zgrep " upgrade " /var/log/dpkg.log* | awk '{print $1, $2, $4, $5}'

# === 特定包的完整生命周期 ===
zgrep -E " (install |upgrade |remove |purge )" /var/log/dpkg.log* | grep "openssh-server"

# === 攻击者常用：查找最近30天安装的包 ===
find /var/lib/dpkg/info/ -name "*.list" -newermt "30 days ago" | sed 's|.*/||; s|\.list$||'
```

#### APT 事务日志分析

APT history.log 提供更高级的用户意图视图：

```bash
cat /var/log/apt/history.log
# Start-Date: 2024-12-15  14:23:11
# Commandline: apt-get install nginx
# Requested-By: root (1000)
# Install: nginx:amd64 (1.24.0-2ubuntu1), nginx-common:amd64 (1.24.0-2ubuntu1, automatic)
# End-Date: 2024-12-15  14:23:45

# 提取所有事务摘要
grep -E "^(Start-Date|Commandline|Install|Remove|Upgrade|Error)" /var/log/apt/history.log
```

**APT 2.5+ 新特性（Ubuntu 24.04+, Debian 13+）：** `/var/log/apt/eipp.log.xz` 记录安装计划（EIPP = External Installation Plan Protocol），可重现当时apt解决问题的决策过程。

#### 未授权仓库检测

```bash
# 检查所有APT源配置（重点是第三方 + PPA）
cat /etc/apt/sources.list
grep -r "^deb" /etc/apt/sources.list.d/

# 危险信号检测
# 1. 未加密HTTP源
grep "deb http://" /etc/apt/sources.list /etc/apt/sources.list.d/*.list
# 2. 非官方域名
grep -v "ubuntu.com\|debian.org\|kali.org" /etc/apt/sources.list.d/*.list
# 3. PPA后缀（个人包存档，安全审计薄弱）
grep -oP 'ppa\.launchpadcontent\.net[^/]*/[^/]*' /etc/apt/sources.list.d/*.list
# 4. 自签名仓库（无 signed-by）
grep "deb " /etc/apt/sources.list.d/*.list | grep -v "signed-by"
```

#### dpkg 完整性验证

```bash
# 验证所有已安装包的文件完整性（黄金基线对比）
dpkg -V 2>&1 | grep -v "^??"   # 过滤掉无配置文件的包
# 输出格式: ??5?????? c /etc/ssh/sshd_config
# 第3位=MD5异常 → 文件被修改过
# 第1位 c=配置文件(正常)  非c+MD5异常=高度可疑

# 快速查找被篡改的二进制文件
dpkg -V | grep -v "^..5" | grep -v " c " | grep -v "^??"
# 过滤出非配置文件且校验和异常的文件 → 极可能是后门或Rootkit
```

### 2.2 RPM / DNF / YUM 体系（RHEL系）

#### 证据文件全景

```
/var/lib/rpm/                 ← RPM数据库（Berkeley DB → SQLite过渡中）
/var/lib/rpm/Packages         ← 主数据库 (RHEL 8-: BDB; RHEL 9+: SQLite)
/var/lib/rpm/rpmdb.sqlite     ← RHEL 9+/Fedora 34+ SQLite格式
/var/lib/dnf/history.sqlite   ← DNF事务历史数据库（SQLite，可离线查询）
/var/log/dnf.log              ← DNF操作日志
/var/log/dnf.log.*.gz         ← 轮转日志
/var/log/dnf.rpm.log          ← DNF调用的底层rpm操作
/var/log/yum.log              ← YUM操作日志（RHEL 7及更早）
/var/log/yum.log.*.gz         ← 轮转日志
/var/lib/dnf/yumdb/           ← 遗留YUM元数据
/var/cache/dnf/               ← DNF缓存（包+元数据）
/etc/yum.repos.d/             ← 软件源配置（.repo文件）
/etc/dnf/dnf.conf             ← DNF全局配置
```

#### RPM 数据库查询

```bash
# === 所有已安装包（含安装日期） ===
rpm -qa --last
# 输出: openssh-server-9.3p2-11.el9.x86_64          Mon 02 Dec 2024 03:15:42 PM CST

# === 特定字段提取 ===
rpm -qa --qf '%{INSTALLTIME:date} | %{NAME}-%{VERSION}-%{RELEASE} | %{SIZE}\n' | sort

# === 包内文件清单 ===
rpm -ql openssh-server

# === 文件完整性验证（RPM版dpkg -V） ===
rpm -Va 2>&1 | grep -v "^........."
# 输出: S.5....T.  c /etc/ssh/sshd_config
# S=大小变化 5=MD5变化 T=mtime变化 c=配置文件
# 关注非c文件的完整性变化

# === 最近安装的包 ===
rpm -qa --last | head -20

# === 离线分析（从镜像直接读取RPM DB） ===
# 方法1: 使用rpm --dbpath指向镜像中的数据库
rpm --dbpath /mnt/evidence/var/lib/rpm -qa --last
# 方法2: RHEL 9+ SQLite直接查询
sqlite3 /mnt/evidence/var/lib/rpm/rpmdb.sqlite "SELECT name,version,release FROM Packages;"
```

#### DNF/YUM 事务历史深度分析

DNF的 `history.sqlite` 是取证利器——每个事务都有完整的开始/结束时间、执行的命令、涉及的所有包、用户身份：

```bash
# === DNF历史数据库结构 ===
sqlite3 /var/lib/dnf/history.sqlite ".tables"
# trans             ← 事务主表
# trans_cmdline     ← 完整命令行
# trans_data_pkgs   ← 事务涉及的包
# trans_with        ← 事务依赖关系

# === 按时间列出所有事务 ===
sqlite3 /var/lib/dnf/history.sqlite "
  SELECT t.id, t.dt_begin, t.dt_end, tc.cmdline 
  FROM trans t 
  JOIN trans_cmdline tc ON t.id = tc.tid 
  ORDER BY t.dt_begin DESC;
"
# dt_begin/dt_end 是Unix时间戳

# === 查找特定包的事务历史 ===
sqlite3 /var/lib/dnf/history.sqlite "
  SELECT t.id, datetime(t.dt_begin,'unixepoch'), tc.cmdline 
  FROM trans t 
  JOIN trans_cmdline tc ON t.id = tc.tid 
  JOIN trans_data_pkgs tdp ON t.id = tdp.tid 
  WHERE tdp.name LIKE '%nginx%';
"

# === 查找用户指定的事务（按用户过滤） ===
sqlite3 /var/lib/dnf/history.sqlite "
  SELECT t.id, t.dt_begin, t.rpmdb_version, tc.cmdline 
  FROM trans t 
  JOIN trans_cmdline tc ON t.id = tc.tid 
  WHERE t.cmdline_by_id != 0;
"
```

#### YUM 遗留日志分析（RHEL 7/CentOS 7）

```bash
grep -E "Installed:|Updated:|Erased:" /var/log/yum.log | awk '{print $1, $2, $5, $NF}'
# 月 日 时间: 操作 包名
```

#### DNF 配置文件与仓库审计

```bash
# 枚举所有启用的仓库
dnf repolist --all 2>/dev/null
grep -r "enabled=1" /etc/yum.repos.d/*.repo

# 离线分析仓库配置
grep -E "^\[|baseurl|metalink|gpgcheck|enabled" /mnt/etc/yum.repos.d/*.repo

# 检测未签名的仓库
grep "gpgcheck=0" /etc/yum.repos.d/*.repo /etc/dnf/dnf.conf
```

### 2.3 pacman 体系（Arch系）

```bash
# /var/lib/pacman/local/ — 每个包一个目录，含desc(元数据)/files(文件列表)/mtree(校验和树)
# /var/log/pacman.log — 操作日志

# 安装日期分析
grep "\[ALPM\] installed" /var/log/pacman.log | awk '{print $1, $3, $4}'
# [2024-12-15T14:23:11+0800] [ALPM] installed openssh (9.6p1-1)

# 升级历史
grep "\[ALPM\] upgraded" /var/log/pacman.log

# 删除历史
grep "\[ALPM\] removed" /var/log/pacman.log

# 离线分析（从镜像读取本地DB）
ls /mnt/var/lib/pacman/local/ | head -20  # 每个目录名即 包名-版本
cat /mnt/var/lib/pacman/local/openssh-9.6p1-1/desc  # 包元数据
```

### 2.4 通用包管理（跨发行版）

#### Snap (Canonical, Ubuntu主导)

```bash
# 证据位置
/var/lib/snapd/snaps/          ← 已安装的snap包(*.snap文件)
/var/lib/snapd/state.json      ← snapd完整状态
/var/lib/snapd/changes/        ← 每个操作的变更记录
/var/log/syslog | grep snapd   ← snapd守护进程日志
/snap/                         ← snap挂载点

# 查询所有已安装snap
snap list
snap changes                   # 操作历史
snap change <id>               # 单个变更详情

# 取证关注：snap自动更新可能导致证据变化，changes日志可还原版本变迁
```

#### Flatpak (跨发行版，Fedora力推)

```bash
# 证据位置
~/.local/share/flatpak/        ← 用户级安装
/var/lib/flatpak/              ← 系统级安装
~/.var/app/                    ← 沙箱化的应用数据目录

# 取证命令
flatpak list --all --columns=all
flatpak history                # 安装/更新/删除历史
```

#### AppImage

```bash
# AppImage无集中包管理，证据分散：
# - 单独的.AppImage文件（通常在 ~/Applications/ 或 ~/.local/bin/）
# - ~/.local/share/applications/*.desktop 中的启动器
# - 无统一操作日志 — 需通过文件系统时间戳推断使用时间
# - 取证关键：.AppImage文件的mtime/atime/btime + ELF头分析
```

### 2.5 包管理器取证实战：变更时间线聚合脚本

```bash
#!/bin/bash
# PackageChangeTimeline.sh — 跨发行版包变更聚合
EVIDENCE_MNT="$1"

echo "=== DPKG Install Timeline ==="
zgrep " install " "$EVIDENCE_MNT/var/log/dpkg.log"* 2>/dev/null | awk '{print $1, $2, $4, $5}'

echo "=== APT Transaction History ==="
for f in "$EVIDENCE_MNT/var/log/apt/history.log"*; do
    [ -f "$f" ] && grep -E "^(Start-Date|Commandline|Install|Remove|Purge)" "$f"
done

echo "=== RPM Install Timeline ==="
if [ -d "$EVIDENCE_MNT/var/lib/rpm" ]; then
    rpm --dbpath "$EVIDENCE_MNT/var/lib/rpm" -qa --last 2>/dev/null
fi

echo "=== DNF Transaction History ==="
for db in "$EVIDENCE_MNT/var/lib/dnf/history.sqlite"*; do
    [ -f "$db" ] && sqlite3 "$db" "SELECT datetime(t.dt_begin,'unixepoch'), tc.cmdline FROM trans t JOIN trans_cmdline tc ON t.id = tc.tid ORDER BY t.dt_begin;"
done

echo "=== Pacman Activity ==="
grep "\[ALPM\]" "$EVIDENCE_MNT/var/log/pacman.log" 2>/dev/null | grep -E "installed|upgraded|removed"

echo "=== Package Integrity Check ==="
dpkg -V 2>/dev/null | grep -v "^??" | grep -v " c "
rpm -Va 2>/dev/null | grep -v "^........."
```

---

## 三、桌面环境分析

桌面环境决定用户交互模式、文件打开方式、和用户活动的证据位置。不同桌面的配置文件完全不同，取证收集策略必须适配。

### 3.1 桌面环境识别

```bash
# 方法1: XDG_CURRENT_DESKTOP（最直接）
echo $XDG_CURRENT_DESKTOP          # 如 "ubuntu:GNOME", "KDE", "XFCE"
cat /proc/$(pgrep -x gnome-shell)/environ 2>/dev/null | tr '\0' '\n' | grep XDG

# 方法2: 检查会话进程（离线从进程快照或日志）
# GNOME: gnome-shell
# KDE Plasma: plasmashell
# XFCE: xfce4-session, xfdesktop, xfwm4
# MATE: mate-session, mate-panel, marco
# Cinnamon: cinnamon-session, cinnamon, muffin
# LXQt: lxqt-session
# Budgie: budgie-wm
# Deepin: dde-desktop
# Sway (Wayland): sway
# Hyprland (Wayland): Hyprland

# 方法3: 检查已安装的桌面包
dpkg -l 2>/dev/null | grep -E "gnome-shell|plasmashell|xfce4-session|mate-desktop|cinnamon-desktop"
rpm -qa 2>/dev/null | grep -E "gnome-shell|plasma-workspace|xfce4-session|mate-desktop|cinnamon-desktop"

# 方法4: 检查GDM/SDDM/LightDM显示管理器
systemctl status display-manager 2>/dev/null
cat /etc/X11/default-display-manager 2>/dev/null
```

### 3.2 GNOME 证据矩阵

GNOME 是 Linux 桌面最大市场份额持有者（Ubuntu/Fedora/Debian默认），其证据深度远超其他桌面。

```
用户核心证据目录树:
~/.config/dconf/user                       ← dconf数据库（二进制GVDB格式）★最重要★
~/.local/share/gnome-shell/                ← GNOME Shell扩展+通知记录
~/.local/share/recently-used.xbel          ← 最近打开文件（XBEL XML）
~/.cache/thumbnails/                       ← 缩略图（间接证明文件被浏览过）
~/.local/share/gvfs-metadata/              ← GVFS文件元数据缓存
~/.local/share/gnome-settings-daemon/      ← 输入设备、显示器配置
~/.local/share/applications/               ← 用户自定义.desktop启动器
~/.config/gtk-3.0/                         ← GTK3 主题/字体/行为配置
~/.config/gtk-4.0/                         ← GTK4 配置
~/.config/nautilus/                        ← 文件管理器偏好
~/.config/evolution/                       ← 邮件/日历/联系人
~/.config/goa-1.0/                         ← GNOME在线账户(OAuth tokens)
~/.local/share/tracker3/                   ← Tracker 3 全文搜索索引
~/.cache/gnome-software/                   ← GNOME Software应用商店数据
~/.local/share/gnome-software/            ← 已安装Flatpak应用记录
```

#### dconf 数据库深度分析

dconf 是 GNOME 的配置中枢，以 GVDB 二进制格式存储，`dconf` 和 `gsettings` 两条命令行通读：

```bash
# === 完整dump（递归读取所有键值） ===
dconf dump / > user_dconf_full.txt

# === 关键取证键值 ===
# 壁纸路径（可能含图片来源URL或远程路径）
dconf read /org/gnome/desktop/background/picture-uri
gsettings get org.gnome.desktop.background picture-uri

# WiFi历史（所有连接过的SSID）
dconf read /org/gnome/nm-applet/connections
dconf dump /org/gnome/settings-daemon/plugins/color/

# 蓝牙设备历史
dconf list /org/gnome/settings-daemon/plugins/power/
dconf dump /org/gnome/bluetooth/

# 打印机配置
dconf dump /org/gnome/settings-daemon/plugins/print-notifications/

# 显示设置（多显示器配置 → 推断工作环境）
dconf read /org/gnome/desktop/interface/scaling-factor
dconf dump /org/gnome/mutter/

# 在线账户（Google/Microsoft/Nextcloud等OAuth）
dconf dump /org/gnome/online-accounts/     # GOA配置
# 可揭示关联的云账户、邮箱地址

# 电源管理（锁定屏幕时间 → 推断用户是否离开过机器）
dconf dump /org/gnome/settings-daemon/plugins/power/

# 远程桌面 (RDP/VNC)
dconf dump /org/gnome/desktop/remote-desktop/
gsettings list-recursively org.gnome.desktop.remote-desktop

# 搜索历史
dconf dump /org/gnome/shell/  | grep -i search

# 离线读取dconf（从镜像）
# dconf DB路径: ~/.config/dconf/user
# 可以用 strings 提取可读文本
strings /mnt/home/<user>/.config/dconf/user | grep -E "http|ssh|@|file://"
```

#### GNOME 最近文件分析

```bash
# recently-used.xbel — XML格式，记录最近打开的文件
cat ~/.local/share/recently-used.xbel
# <bookmark href="file:///home/user/secret.docx" added="2024-12-15T14:23:11Z" 
#          modified="2024-12-15T14:20:00Z" visited="2024-12-15T14:23:11Z">
#   <info>
#     <metadata owner="http://freedesktop.org">
#       <mime:mime-type type="application/vnd.openxmlformats-officedocument.wordprocessingml.document"/>
#       <bookmark:applications>
#         <bookmark:application name="libreoffice-writer" exec="libreoffice %u"/>
#       </bookmark:applications>
#     </metadata>
#   </info>
# </bookmark>

# 取证要点:
# - added:   文件首次被记录的时间
# - modified:文件的最后修改时间
# - visited: 文件的最后访问时间
# - 关联的应用名可推断用户使用习惯
# - XBEL文件可能有多个版本: recently-used.xbel, recently-used.xbel.bak
```

#### GNOME Nautilus 文件管理器痕迹

```bash
# 书签（用户收藏的目录）
cat ~/.config/gtk-3.0/bookmarks
# file:///home/user/Documents
# sftp://192.168.1.100/home/user  ← 远程连接目标!

# 目录查看历史（每个目录的缩放级别/视图模式/排序方式）
ls ~/.local/share/gvfs-metadata/
# 这些文件的存在证明了用户浏览过哪些目录
# 文件名 = UUID(UUID基于目录路径的SHA1)
```

#### GNOME 缩略图分析

```bash
ls ~/.cache/thumbnails/normal/     # 正常大小缩略图
ls ~/.cache/thumbnails/large/      # 大缩略图

# 缩略图文件名 = MD5(file://URI的完整路径)
# 可反向证明图像文件曾被系统预览过（即使原文件已删除）
# PNG格式，EXIF可能残留部分元数据
```

#### GNOME Tracker 全文索引

```bash
# Tracker 3 (GNOME 40+) — 取证潜力巨大
tracker3 search "keyword"          # 全文搜索
tracker3 sparql -q "SELECT ?f WHERE { ?f a nfo:FileDataObject . }"  # 所有索引文件

# 数据库位置
~/.local/share/tracker3/meta.db    # SQLite数据库
sqlite3 ~/.local/share/tracker3/meta.db ".tables"
# 含文件路径、内容摘要、修改时间等的完整索引
```

### 3.3 KDE Plasma 证据矩阵

KDE Plasma 是第二大桌面，配置文件比GNOME更分散但都是纯文本，取证更友好。

```
用户核心证据目录树:
~/.config/plasmarc                       ← Plasma Shell配置
~/.config/plasma-org.kde.plasma.desktop-appletsrc ← 桌面小部件布局
~/.config/kdeglobals                     ← KDE全局设置（所有KDE应用共享）
~/.config/kwinrc                         ← KWin窗口管理器
~/.config/ksmserverrc                    ← KDE会话管理
~/.config/plasmashellrc                  ← Plasma Shell行为
~/.config/dolphinrc                      ← Dolphin文件管理器
~/.config/gwenviewrc                     ← 图像查看器
~/.config/okularrc                       ← 文档查看器（PDF等）
~/.config/konversrc                      ← IRC客户端
~/.config/kmail2rc                       ← 邮件客户端
~/.config/kdeconnect/                    ← KDE Connect（手机配对!）
~/.local/share/RecentDocuments/          ← 最近文档（.desktop文件）
~/.local/share/kactivitymanagerd/        ← 活动管理（多桌面活动数据）
~/.local/share/baloo/                    ← Baloo全文搜索索引
~/.local/share/applications/             ← 用户启动器
~/.local/share/klipper/                  ← 剪贴板历史! ★
~/.cache/kioexec/                        ← KIO远程文件缓存
~/.cache/plasmashell/                    ← Plasma Shell缓存
~/.cache/thumbnails/                     ← 缩略图（同GNOME）
```

#### KDE 关键取证文件解析

```bash
# === 最近文档列表 ===
ls ~/.local/share/RecentDocuments/
# 每个文件是一个 .desktop 格式，含完整的 file:// URL 和时间戳

for f in ~/.local/share/RecentDocuments/*.desktop; do
    grep -E "^URL|^X-KDE- Modified|^X-KDE- Accessed" "$f"
done

# === Dolphin 文件管理器历史 ===
cat ~/.config/dolphinrc | grep -E "Location|History|Places"
# 含浏览过的目录路径、侧边栏位置、远程位置（sftp/ftp/smb）

# === Klipper 剪贴板历史（取证金矿） ===
ls ~/.local/share/klipper/
# 含历史复制内容 — 密码、URL、私钥片段都可能在其中

# === Baloo 全文搜索引擎 ===
baloosearch "keyword"              # 搜索
balooctl status                    # 索引状态
# 数据库: ~/.local/share/baloo/index
sqlite3 ~/.local/share/baloo/index "SELECT url, filename FROM fileInfo;"

# === KDE Connect（手机配对痕迹） ===
cat ~/.config/kdeconnect/*/config
# 含配对设备ID、设备名称、通知同步配置
# 可揭示手机型号和配对时间

# === KWin 窗口管理（推断用户使用了哪些应用） ===
cat ~/.config/kwinrc | grep -E "Rules|Windows"
# 窗口规则可能含特定应用窗口的标题

# === KSysGuard 系统监视器 ===
cat ~/.config/ksysguardrc
# 可能含用户监控的特定进程/主机
```

#### KDE 全局设置取证

```bash
# kdeglobals — 全局配置文件
cat ~/.config/kdeglobals

# 关键section:
# [General]: 默认应用、语言
# [Locale]: 语言/数字/时间格式设置
# [KFileDialog Settings]: 文件对话框历史
# [RecentlyUsed] 或 [Recent Applications]: 最近使用的应用列表
# [Global Shortcuts]: 自定义快捷键 — 可能揭示攻击者绑定的恶意快捷方式
```

### 3.4 XFCE / MATE / Cinnamon 证据位置速查

#### XFCE

```
~/.config/xfce4/                  ← 核心配置目录
~/.config/xfce4/panel/            ← 面板配置
~/.config/xfce4/xfconf/xfce-perchannel-xml/thunar.xml ← Thunar文件管理器
~/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-session.xml
~/.config/xfce4/desktop/          ← 桌面图标布局
~/.local/share/xfce4/             ← 会话数据
~/.local/share/recently-used.xbel ← 最近文件（同GNOME）
~/.config/Thunar/                 ← Thunar书签和历史
~/.cache/sessions/               ← 保存的会话
```

#### MATE

```
~/.config/mate/                   ← 核心配置
~/.config/caja/                   ← Caja文件管理器
~/.local/share/recently-used.xbel
~/.config/mate/panel2.d/          ← 面板布局
~/.config/pluma/                  ← Pluma文本编辑器（打开过的文件）
```

#### Cinnamon (Linux Mint)

```
~/.cinnamon/                      ← Cinnamon特有配置
~/.config/nemo/                   ← Nemo文件管理器
~/.local/share/nemo/             ← Nemo数据
~/.local/share/recently-used.xbel
~/.config/gtk-3.0/bookmarks      ← 书签
```

### 3.5 桌面环境证据的跨桌面通用项

```bash
# === .desktop启动器文件（跨桌面标准） ===
~/.local/share/applications/*.desktop    ← 用户自定义应用启动器
~/.config/autostart/*.desktop            ← 自启动项（持久化检测★）
/etc/xdg/autostart/*.desktop             ← 系统级自启动

# .desktop文件取证:
cat ~/.config/autostart/*.desktop | grep -E "^Name=|^Exec=|^Hidden=|^X-GNOME-Autostart-enabled"
# Exec= 指向的可执行文件、Hidden= 隐藏的自启动项

# === 通知历史 ===
# GNOME 40+: ~/.local/share/gnome-shell/notifications
# KDE: ~/.local/share/plasmashell/notifications
# XFCE: ~/.cache/xfce4/notifyd/

# === USB设备历史 ===
# 跨桌面通用：
dconf dump /org/gnome/desktop/thumbnailers/ 2>/dev/null
cat ~/.local/share/gvfs-metadata/* | strings | grep "mtp\|gphoto2"
# KDE: ~/.local/share/solid/ 设备列表
```

---

## 四、系统配置分析

### 4.1 主机名与网络标识

```bash
# === 静态主机名 ===
cat /etc/hostname                    ← systemd 223+使用此文件
cat /etc/hosts                       ← 静态IP-主机名映射（关注异常项）
cat /etc/HOSTNAME                    ← 遗留文件

# === 动态主机名来源 ===
hostnamectl status                   ← systemd-hostnamed 完整信息
# 输出含: Static hostname / Pretty hostname / Icon name / Chassis / Machine ID / Boot ID

# === Hosts文件取证 ===
# 攻击者可能在/etc/hosts中添加恶意映射（DNS劫持本地版）
grep -v "^#" /etc/hosts | grep -v "^$" | grep -v "localhost"
# 关注: 将知名域名映射到恶意IP的条目

# === DNS配置 ===
cat /etc/resolv.conf                 ← 当前DNS（可能被systemd-resolved动态管理）
cat /etc/resolvconf/                 ← resolvconf 配置
systemd-resolve --status 2>/dev/null ← systemd-resolved 状态
cat /etc/nsswitch.conf               ← 名称服务顺序（关注hosts行：files→dns→?）
```

### 4.2 内核与引导参数

```bash
# === 内核 ===
uname -a                             ← 内核版本+架构+编译日期
cat /proc/version                    ← 更详细的编译信息
cat /proc/cmdline                    ← 当前引导命令行参数
cat /proc/sys/kernel/ostype
cat /proc/sys/kernel/osrelease
cat /proc/sys/kernel/version

# === 引导参数取证 ===
# 危险参数检测:
cat /proc/cmdline | grep -oE "init=[^ ]*"        ← init= 劫持
cat /proc/cmdline | grep -o "single\|emergency\|1" ← 单用户模式
cat /proc/cmdline | grep -o "selinux=0\|enforcing=0\|apparmor=0" ← 安全模块禁用
cat /proc/cmdline | grep -o "quiet\|loglevel"    ← 日志静默（反取证）

# 从文件获取:
cat /etc/default/grub | grep GRUB_CMDLINE_LINUX
cat /boot/grub/grub.cfg | grep "linux " | head -5

# === 内核模块 ===
lsmod                                ← 当前加载的模块
cat /proc/modules
cat /etc/modules                     ← Debian系开机自动加载
ls /etc/modules-load.d/              ← systemd模块自动加载
# 取证关注: 非发行版自带模块 → 可能是Rootkit
find /lib/modules/$(uname -r)/ -name "*.ko" -newermt "30 days ago"
```

### 4.3 网络配置

```bash
# === 接口配置 ===
# Netplan (Ubuntu 18.04+): /etc/netplan/*.yaml
# NetworkManager: /etc/NetworkManager/system-connections/* (含WiFi密码!)
# ifupdown (遗留): /etc/network/interfaces
# systemd-networkd: /etc/systemd/network/
# RHEL系传统: /etc/sysconfig/network-scripts/ifcfg-*

# === 网络配置文件中的凭证 ===
grep -r "psk=\|password=\|wpa-passphrase" /etc/NetworkManager/system-connections/ 2>/dev/null
grep -r "password" /etc/netplan/*.yaml 2>/dev/null

# === SSH配置 ===
cat /etc/ssh/sshd_config | grep -v "^#" | grep -v "^$"
# 关注: Port, PermitRootLogin, PasswordAuthentication, AllowUsers, AuthorizedKeysCommand

# 非标准SSH端口检测
grep "^Port" /etc/ssh/sshd_config | grep -v "^Port 22"

# === 防火墙 ===
iptables -L -v -n --line-numbers 2>/dev/null
nft list ruleset 2>/dev/null
```

### 4.4 服务与启动项

```bash
# === systemd 服务状态 ===
systemctl list-units --type=service --state=running
systemctl list-unit-files --state=enabled
systemctl list-timers --all           ← 定时器（cron替代品）

# === 失败的服务（可能被攻击者故意破坏） ===
systemctl --failed

# === 分析引导耗时 ===
systemd-analyze
systemd-analyze blame | head -20

# === /etc目录整体审计 ===
# 最近30天修改的配置文件
find /etc -type f -mtime -30 -ls | awk '{print $NF, strftime("%Y-%m-%d %H:%M", $10)}' | sort -k2

# 检测非包管理器的文件（异常配置文件）
find /etc -type f -name "*.pacnew" -o -name "*.rpmsave" -o -name "*.dpkg-dist"
# .pacnew/.rpmsave/.dpkg-dist 存在说明包配置被修改后，包管理器保留了新版本
```

### 4.5 FHS文件系统布局取证

不同发行版对FHS的遵从程度有微妙差异，了解发行版特定布局：

| 路径 | Debian系 | RHEL系 | Arch系 | 取证关注 |
|------|---------|--------|--------|---------|
| `/etc/` | 配置文件 | 同 | 同 | 全局配置 |
| `/usr/bin/` | 用户命令 | 同 | 同 (无/usr/sbin分离) | Arch已合并/bin→/usr/bin |
| `/var/log/` | 日志 | 同 | 同 | 取证核心 |
| `/var/cache/` | apt | dnf | pacman | 包缓存 |
| `/opt/` | 第三方软件 | 同 | 同 | 独立的商业/闭源软件 |
| `/srv/` | 服务数据 | 同 | 同 (空) | Web/FTP等数据目录 |
| `/run/` | tmpfs (运行时) | 同 | 同 | 关机后丢失 |
| `~/.local/` | XDG用户数据 | 同 | 同 | 应用数据 |

---

## 五、用户配置分析

### 5.1 用户账户全景

```bash
# === 用户列表 ===
cat /etc/passwd
awk -F: '{print $1, $3, $6, $7}' /etc/passwd
# 格式: 用户名 UID 家目录 Shell

# === 用户密码状态 ===
cat /etc/shadow
awk -F: '{print $1, $2, $3, $5}' /etc/shadow
# 格式: 用户名 $hash 最后修改天数 最大有效期

# 密码策略: $1$=MD5(极弱) $5$=SHA256(弱) $6$=SHA512(中) $y$=yescrypt(现代)
# 取证关注:
# - 最后修改日期远早于攻击日期 → 可能密码已被破解
# - 空密码字段: 第二列为空或!: 表示账户锁定
# - !! : 账户被管理员锁定（root锁定自身常用此）

# === 组关系 ===
cat /etc/group
grep "sudo\|wheel\|admin\|docker" /etc/group
# 关注谁有sudo/docker权限 —— 容器权限可导致root提权

# === /etc/sudoers 和 /etc/sudoers.d/ ===
cat /etc/sudoers | grep -v "^#" | grep -v "^$"
grep -r "NOPASSWD\|ALL=" /etc/sudoers.d/ 2>/dev/null
# NOPASSWD → 关键风险：无需密码即可执行sudo
# ALL=(ALL) ALL → 完整root权限
```

### 5.2 Shell历史

```bash
# === Bash ===
~/.bash_history                       ← 默认历史文件（注意HISTFILE可能被重定向）
~/.bashrc / ~/.bash_profile / ~/.profile / /etc/bash.bashrc
# 取证关注环境变量:
# HISTFILE=   — 历史文件位置（攻击者可能改为/dev/null）
# HISTSIZE=   — 内存中历史条数
# HISTFILESIZE= — 文件中历史条数
# HISTCONTROL=ignorespace — 以空格开头的命令不记录（反取证）
# HISTIGNORE= — 忽略的匹配命令
# HISTTIMEFORMAT= — 如果设置了时间戳，每条命令会有时间

# 攻击者覆盖历史的线索：
# 1. .bash_history 为空但文件存在 → 可能是被 :> ~/.bash_history 清除
# 2. .bash_history 的mtime异常新
# 3. HISTFILE 指向 /dev/null → 永久不记录
# 4. ln -s /dev/null ~/.bash_history → 软链接陷阱
# 5. unset HISTFILE → 当前会话不记录

# === Zsh ===
~/.zsh_history                        ← 含时间戳（epoch格式）
~/.zshrc / ~/.zprofile / ~/.zlogin / ~/.zlogout
# Zsh历史格式: : 1734276191:0;ls -la
# 每题格式: : epoch:elapsed;command

# === Fish ===
~/.local/share/fish/fish_history      ← YAML格式，含时间戳和路径
# - cmd: ls -la
#   when: 1734276191
#   paths:
#   - /home/user/

# === Dash/ash (Alpine等) ===
# Dash不默认记录历史，需显式配置
# ash: ~/.ash_history (如果配置了HISTFILE)

# === 从内存恢复Shell历史 ===
# Volatility 3:
# vol3 -f mem.lime linux.bash ← 恢复Bash历史
# 即使文件被删除，内存中可能残留：
strings /proc/<PID>/mem | grep -E "^[a-z]+ .*$" | head -1000
```

### 5.3 XDG 基础目录

XDG Base Directory Specification 是现代化Linux桌面应用的基础——理解它就能找到几乎所有应用的用户配置和数据：

```
标准定义:
$XDG_CONFIG_HOME   ≙ ~/.config/        ← 用户配置文件
$XDG_DATA_HOME     ≙ ~/.local/share/   ← 用户数据文件
$XDG_STATE_HOME    ≙ ~/.local/state/   ← 用户状态数据 (XDG 0.8+, 2022)
$XDG_CACHE_HOME    ≙ ~/.cache/         ← 非必要的缓存
$XDG_RUNTIME_DIR   ≙ /run/user/$UID/   ← 运行时临时文件

取证策略:
~/.config/*         → 哪些应用被配置使用过（甚至仅配置过但从未打开也会有痕迹）
~/.local/share/*    → 应用的实际数据（数据库、邮件、日历、游戏存档等）
~/.cache/*          → 可以揭示应用被使用过（如缩略图证明图片被预览）
~/.local/state/*    → 持久化状态（如窗口位置、最近操作）
```

#### XDG 用户目录定义

```bash
cat ~/.config/user-dirs.dirs
# XDG_DESKTOP_DIR="$HOME/Desktop"
# XDG_DOWNLOAD_DIR="$HOME/Downloads"
# XDG_TEMPLATES_DIR="$HOME/Templates"
# XDG_PUBLICSHARE_DIR="$HOME/Public"
# XDG_DOCUMENTS_DIR="$HOME/Documents"
# XDG_MUSIC_DIR="$HOME/Music"
# XDG_PICTURES_DIR="$HOME/Pictures"
# XDG_VIDEOS_DIR="$HOME/Videos"

# 取证关注：攻击者可能重写这些路径指向异常位置
# 检查文件是否被篡改：
cat ~/.config/user-dirs.dirs
cat ~/.config/user-dirs.locale   ← 目录名语言设置
```

### 5.4 Shell配置文件中的持久化后门检测

```bash
# === 全用户Shell配置审计 ===
# 检查所有可写的profile/bashrc位置
grep -rn "(curl|wget|nc |bash -i|python -c|perl -e|/dev/tcp|base64.*-d|eval)" \
  /etc/profile /etc/profile.d/ /etc/bash.bashrc /etc/environment \
  /home/*/.bashrc /home/*/.bash_profile /home/*/.profile /root/.bashrc 2>/dev/null

# 检查异常的重定向（如 &>/dev/null 隐藏输出）
grep -rn "&>/dev/null\|>/dev/null 2>&1" /home/*/.bashrc /root/.bashrc 2>/dev/null

# 检查 LD_PRELOAD（最高危——劫持所有动态链接程序）
cat /etc/ld.so.preload 2>/dev/null
grep -r "LD_PRELOAD" /etc/environment /home/*/.*rc /root/.*rc 2>/dev/null
```

### 5.5 Vim/编辑器使用痕迹

```bash
~/.viminfo       ← Vim使用痕迹（编辑过的文件列表、搜索历史、寄存器内容）
~/.vimrc         ← Vim配置（可能含攻击者的宏/自动命令）
~/.nanorc        ← Nano配置
~/.config/Code/  ← VS Code用户数据
~/.config/JetBrains/ ← JetBrains IDE
~/.config/sublime-text/ ← Sublime Text

# viminfo取证价值：
cat ~/.viminfo | grep "^>" | sort -u  # 编辑过的所有文件（含绝对路径）
cat ~/.viminfo | grep "^?"            # 搜索历史
cat ~/.viminfo | grep "^\""           # 寄存器内容（可能含粘贴的敏感信息）
```

### 5.6 用户最近登录与活动

```bash
last -20                    ← 读取 /var/log/wtmp
lastb -20                   ← 读取 /var/log/btmp (失败登录)
lastlog                     ← 读取 /var/log/lastlog (每个用户最后登录时间)

# 从 who 和 w 获取当前状态
who -a
w

# 统计用户登录频率
last | awk '{print $1}' | sort | uniq -c | sort -rn

# 按IP统计登录来源
last -i | awk '{print $3}' | sort | uniq -c | sort -rn | head -20
```

---

## 六、时间分析

时间是取证调查的骨架——所有证据必须放置在准确的时间线上才有意义。Linux时间系统有多个层面需要理解。

### 6.1 时区识别

```bash
# === 当前时区 ===
timedatectl                          ← systemd-timedated (最完整)
cat /etc/timezone                    ← Debian系
cat /etc/localtime                   ← 符号链接 → /usr/share/zoneinfo/...
ls -la /etc/localtime               ← 查看链接目标
# /etc/localtime -> /usr/share/zoneinfo/Asia/Shanghai

# === 从文件系统推断时区 ===
readlink -f /etc/localtime
# /usr/share/zoneinfo/Asia/Shanghai → UTC+8

# === RTC（硬件时钟）状态 ===
timedatectl | grep "RTC in local TZ"
# RTC in local TZ: no → RTC存储UTC，系统通过时区偏移显示本地时间
# RTC in local TZ: yes → RTC存储本地时间（Windows双启动常见）

cat /etc/adjtime                      ← RTC漂移调整文件
# 第三行: LOCAL 或 UTC — 指示RTC存储的是本地时间还是UTC
```

### 6.2 时区证据的多步交叉验证

时区配置是取证中最容易被忽视但影响巨大的因素。**时区错误 = 整条时间线偏移数小时 = 所有不在场证明和攻击时间窗口判断全部偏斜**。

```bash
# === 步骤1: 确定系统时区 ===
TZ_SYSTEM=$(readlink -f /etc/localtime | sed 's|.*/zoneinfo/||')
echo "System TZ: $TZ_SYSTEM"

# === 步骤2: 确定硬件时钟模式 ===
RTC_MODE=$(cat /etc/adjtime 2>/dev/null | tail -1)
echo "RTC mode: $RTC_MODE"  # UTC 或 LOCAL

# === 步骤3: 检查用户级时区覆盖 ===
cat ~/.profile | grep TZ
cat ~/.bashrc | grep TZ

# === 步骤4: 检查服务/应用级时区 ===
# PHP: grep "date.timezone" /etc/php/*/cli/php.ini
# MySQL: mysql_tzinfo_to_sql
# PostgreSQL: grep "timezone" /etc/postgresql/*/main/postgresql.conf
# Docker: 容器时区可能不同于宿主
cat /var/lib/docker/containers/*/config.v2.json | grep -oP '"TZ=[^"]*"'

# === 步骤5: NTP配置 ===
systemctl status chronyd 2>/dev/null || systemctl status systemd-timesyncd 2>/dev/null
cat /etc/ntp.conf 2>/dev/null         ← NTPd配置
cat /etc/chrony.conf 2>/dev/null      ← Chrony配置
timedatectl show-timesync --all       ← systemd-timesyncd状态
```

### 6.3 NTP与时间同步取证

```bash
# === Chrony（RHEL/Fedora/CentOS默认） ===
cat /etc/chrony.conf
chronyc tracking                     ← 时间同步状态
chronyc sources                      ← NTP服务器列表
chronyc sourcestats                  ← 每个源的统计（延迟/偏差）
chronyc activity                     ← 在线/离线源数量
# 日志: /var/log/chrony/ (含时间校正记录)

# === systemd-timesyncd（Ubuntu/Debian默认） ===
timedatectl show-timesync
cat /etc/systemd/timesyncd.conf
# 日志: journalctl -u systemd-timesyncd

# === NTPd（遗留系统） ===
cat /etc/ntp.conf | grep "^server\|^pool"
cat /var/log/ntp.log 2>/dev/null
ntpq -p 2>/dev/null                  ← 当前NTP对等体

# === NTP取证要点 ===
# 1. 时间源是否为内部恶意NTP服务器？
# 2. 时间校正间隔是否异常大？（人工篡改时间后的补偿）
# 3. chronyc tracking 中 "Last offset" 显示最后一次校正的偏差
```

### 6.4 时间戳解读

```bash
# === stat命令 — 三时间戳体系 ===
stat /etc/passwd
# Access: 2024-12-15 14:23:11  ← atime (读取时间)
# Modify: 2024-12-15 14:20:00  ← mtime (内容修改时间)
# Change: 2024-12-15 14:20:00  ← ctime (元数据/内容修改时间)
#  Birth: 2024-06-01 10:00:00  ← btime/crtime (创建时间 — ext4/XFS/Btrfs支持)

# 取证解读:
# - mtime < ctime and mtime=ctime → 文件被修改（正常）
# - mtime < ctime (两者不同) → 元数据变更但未改内容（chmod/chown/chattr）
# - atime不可靠: 现代Linux默认 relatime/noatime 挂载
# - ctime无法伪造: 只有内核可以修改ctime（即使root也无法用touch -c修改）
# - btime: ext4/XFS/Btrfs上真实可靠，创造时间的最强证据

# === 获取btime ===
# ext4:
debugfs -R "stat <inode>" /dev/sda2 2>/dev/null | grep "crtime"
# XFS:
xfs_db -r -c "inode <inode>" -c "p" /dev/sda2 | grep "v3.crtime"
# 通用(Linux 4.11+):
stat -c "%w" /path/to/file
```

### 6.5 时间篡改检测

```bash
# === 日志中的时间跳跃 ===
# 检测日志条目时间倒退（后面条目时间早于前面）
grep -E "^[A-Z][a-z]{2} [0-9 ]{2} [0-9]{2}:" /var/log/syslog | \
  awk '{print $1, $2, $3}' | unix -c | sort -rn | head -10

# === systemd journal的时间连续性 ===
journalctl --list-boots
# 异常的boot记录 → 时间跳跃

# === 文件系统时间戳异常 ===
# 查找ctime晚于当前系统时间的文件（不可能）
find / -ctime -0 -ls 2>/dev/null      # ctime在未来
# 查找mtime先于ctime很久的文件
find / -type f -printf "%T@ %C@ %p\n" 2>/dev/null | awk '{if ($1 < $2 - 86400) print}' 

# === debugfs 检查超级块写时间 ===
dumpe2fs /dev/sda2 2>/dev/null | grep -E "Last mount time|Last write time|Mount count"
# 相互矛盾的时间表示时间被篡改

# === /etc/adjtime 异常 ===
cat /etc/adjtime
# 巨大的漂移值（System clock was wrong by > xxx seconds）→ 时间曾被大幅度手动调整
```

### 6.6 时间线构建最佳实践

```bash
# === 生成完整文件系统时间线 ===
# 方法1: Sleuth Kit (从镜像)
fls -f ext4 -r -m / evidence.dd > bodyfile
mactime -b bodyfile -d > timeline.csv

# 方法2: find from live/mounted
find /mnt/evidence -printf '%T@|%TY-%Tm-%Td %TT|%p|mtime\n' > timeline_mtime.txt
find /mnt/evidence -printf '%C@|%CY-%Cm-%Cd %CT|%p|ctime\n' > timeline_ctime.txt
find /mnt/evidence -printf '%A@|%AY-%Am-%Ad %AT|%p|atime\n' > timeline_atime.txt

# 方法3: Plaso/log2timeline (多源时间线)
log2timeline.py --storage-file timeline.plaso evidence.dd
psort.py -o l2tcsv timeline.plaso > super_timeline.csv

# === 时区标准化 ===
# 构建时间线前必须确定基准时区（建议统一为UTC），然后在最终报告中转换
export TZ=UTC
```

---

## 七、位置与语言分析

### 7.1 Locale语言环境

```bash
# === 系统级 ===
cat /etc/default/locale              ← Debian系
cat /etc/locale.conf                 ← RHEL/Arch系
cat /etc/sysconfig/i18n              ← 遗留RHEL
cat /etc/environment                 ← 全局环境
localectl status                     ← systemd-localed (最完整)
locale                               ← 当前locale

# === 关键环境变量 ===
echo $LANG                            # 如 zh_CN.UTF-8, en_US.UTF-8, ja_JP.UTF-8
echo $LC_ALL
echo $LC_TIME                         # 时间格式语言
echo $LC_MESSAGES                     # 提示信息语言
echo $LC_MONETARY                     # 货币格式
echo $LC_NUMERIC                      # 数字格式（小数点/千分位符号 → 推断用户所在地区）
echo $LC_PAPER                        # 纸张大小 (A4 vs Letter → 区域线索)
echo $LC_MEASUREMENT                  # 度量制 (公制/英制)

# === 取证解读 ===
# LANG=zh_CN.UTF-8 → 中文(简体)，中国大陆 → UTC+8时区
# LANG=zh_TW.UTF-8 → 中文(繁体)，台湾 → UTC+8时区
# LANG=ja_JP.UTF-8 → 日语，日本 → UTC+9
# LANG=en_US.UTF-8 → 英文，美国 → 不代表用户在美国
# LC_PAPER=A4 → 非美国区域（美国用Letter）
# LC_MEASUREMENT=metric → 使用公制（非美国）
# LC_MONETARY 货币符号 → 极为精准的地理位置线索
```

### 7.2 键盘布局（物理位置线索）

```bash
# === X11键盘布局 ===
setxkbmap -query                     ← 当前X11键盘
cat /etc/default/keyboard            ← Debian系系统默认
cat /etc/X11/xorg.conf.d/*.conf | grep -i "xkb"
cat /etc/vconsole.conf               ← 虚拟终端键盘 (Arch)
localectl | grep "X11 Layout"        ← systemd方式

# 常见布局推断:
# us → 美国 (也可能是国际通用选择)
# de → 德国 (QWERTZ)  
# fr → 法国 (AZERTY)
# gb → 英国
# jp → 日本 (JIS)
# cn → 中国 (不太常见，用户一般选us)
# ru → 俄罗斯 (ЙЦУКЕН)

# === IBus/fcitx输入法（东亚语言关键证据） ===
# fcitx5: ~/.local/share/fcitx5/
# ibus: ~/.config/ibus/
# 输入法配置 → 用户母语/日常输入语言 → 国籍推断

# === 多键盘布局的取证意义 ===
# 如果系统配置了多种键盘布局(如 us,ru,cn)
# → 用户可能在不同语言间切换
# → 结合浏览器历史/聊天记录可确定用户地理位置
```

### 7.3 地理位置与区域相关证据

```bash
# === 系统安装时选择的镜像/源 ===
# Ubuntu/Debian APT源包含国家代码
cat /etc/apt/sources.list | grep -oP 'http://\w{2}\.archive\.ubuntu\.com'
# us.archive.ubuntu.com → 美国
# cn.archive.ubuntu.com → 中国
# gb.archive.ubuntu.com → 英国

# === NTP服务器地理位置 ===
cat /etc/chrony.conf | grep "^pool\|^server" | grep -oP '\w{2}\.pool\.ntp\.org'
# 如: cn.pool.ntp.org, us.pool.ntp.org, jp.pool.ntp.org

# === 无线网络区域 ===
dmesg | grep "regulatory"            ← WiFi监管域
iw reg get                           ← 当前监管域
# 监管域符合ISO 3166-1 alpha2 → 国家码:
# CN=中国, US=美国, DE=德国, JP=日本

# === 用户级地域证据 ===
# 1. Firefox/Chrome 配置中的 accept-language
grep "intl.accept_languages" ~/.mozilla/firefox/*.default/prefs.js
# ~/.config/google-chrome/Default/Preferences → JSON中的 "accept_languages"

# 2. 缩略图中的地理标签 (EXIF GPS)
find ~/.cache/thumbnails -name "*.png" -exec exiftool {} \; | grep GPS

# 3. 邮件客户端的时区设置
grep -r "timezone\|tz" ~/.config/evolution/ 2>/dev/null
grep -r "timezone\|tz" ~/.thunderbird/ 2>/dev/null

# 4. LibreOffice的用户数据
cat ~/.config/libreoffice/*/user/registrymodifications.xcu | grep -i "country\|locale\|language"
```

### 7.4 用户所在环境的综合推断矩阵

| 证据层 | 证据源 | 推断结论 | 可信度 |
|--------|--------|---------|--------|
| 系统级 | locale LANG | 用户首选语言/国家 | 高（用户主动选择） |
| 系统级 | 键盘布局 | 物理键盘类型 | 高 |
| 系统级 | WiFi监管域 | 设备所在国家 | 高（由固件自动检测） |
| 系统级 | 软件源镜像 | 安装时选择的地理区域 | 中（可被VPN绕过） |
| 网络级 | NTP服务器 | NTP池的地理倾向 | 中 |
| 用户级 | 浏览器accept-language | 用户习惯语言 | 高 |
| 用户级 | 输入法配置 | 用户母语 | 极高（东亚语言有区分度） |
| 用户级 | LC_PAPER (A4/Letter) | 用户所在区域 | 中 |
| 用户级 | 邮件/日历 | 用户的业务区域 | 高 |
| 物理级 | WiFi网络列表 | 设备曾出现的地理位置 | 极高（BSSID→WiGLE查询） |

---

## 八、一键取证收集脚本

```bash
#!/bin/bash
# LinuxBasicInfoCollector.sh — Linux基本信息一键取证
OUTDIR="/tmp/linux_basic_info_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

{
    echo "========== [1] 发行版信息 =========="
    cat /etc/os-release 2>/dev/null
    cat /etc/lsb-release 2>/dev/null
    ls /etc/*-release 2>/dev/null
    cat /etc/debian_version /etc/redhat-release 2>/dev/null
    cat /proc/version
    uname -a

    echo "========== [2] 包管理系统 =========="
    echo "--- DPKG ---"
    zgrep -E " install | upgrade | remove | purge " /var/log/dpkg.log* 2>/dev/null | tail -100
    echo "--- APT History ---"
    grep -E "^(Start-Date|Commandline|Install|Remove)" /var/log/apt/history.log 2>/dev/null
    echo "--- RPM ---"
    rpm -qa --last 2>/dev/null | head -50
    echo "--- DNF ---"
    sqlite3 /var/lib/dnf/history.sqlite "SELECT datetime(t.dt_begin,'unixepoch'),tc.cmdline FROM trans t JOIN trans_cmdline tc ON t.id=tc.tid ORDER BY t.dt_begin DESC LIMIT 20;" 2>/dev/null
    echo "--- Pacman ---"
    grep "\[ALPM\] installed" /var/log/pacman.log 2>/dev/null | tail -50
    echo "--- Snap ---"
    snap list 2>/dev/null
    echo "--- Flatpak ---"
    flatpak list --all 2>/dev/null

    echo "========== [3] 桌面环境 =========="
    echo "XDG_CURRENT_DESKTOP=$XDG_CURRENT_DESKTOP"
    echo "--- dconf dump ---"
    dconf dump / 2>/dev/null
    echo "--- KDE ---"
    find ~/.config -maxdepth 1 -name "plasma*" -o -name "kde*" -o -name "dolphinrc" -o -name "kwinrc" 2>/dev/null
    echo "--- Recent Files ---"
    cat ~/.local/share/recently-used.xbel 2>/dev/null
    ls ~/.local/share/RecentDocuments/*.desktop 2>/dev/null

    echo "========== [4] 系统配置 =========="
    hostnamectl status 2>/dev/null
    cat /etc/hostname
    cat /etc/hosts | grep -v "^#" | grep -v "^$"
    timedatectl 2>/dev/null
    echo "--- Kernel ---"
    cat /proc/cmdline
    lsmod | head -30
    echo "--- Network ---"
    cat /etc/netplan/*.yaml 2>/dev/null
    ls /etc/NetworkManager/system-connections/ 2>/dev/null

    echo "========== [5] 用户配置 =========="
    awk -F: '{print $1, $3, $6, $7}' /etc/passwd
    awk -F: '($2 != "" && $2 != "!" && $2 != "!!" && $2 != "*") {print $1, $2}' /etc/shadow | head -20
    grep "sudo\|wheel\|admin\|docker" /etc/group
    echo "--- Sudoers ---"
    grep -r "NOPASSWD\|ALL=" /etc/sudoers /etc/sudoers.d/ 2>/dev/null
    echo "--- Shell History ---"
    ls -la /home/*/.bash_history /root/.bash_history 2>/dev/null
    echo "--- Last Login ---"
    last -30

    echo "========== [6] 时间分析 =========="
    readlink -f /etc/localtime
    cat /etc/adjtime 2>/dev/null
    cat /etc/chrony.conf 2>/dev/null
    cat /etc/systemd/timesyncd.conf 2>/dev/null

    echo "========== [7] 位置与语言 =========="
    locale
    cat /etc/default/locale /etc/locale.conf 2>/dev/null
    localectl status 2>/dev/null
    setxkbmap -query 2>/dev/null
    cat /etc/default/keyboard 2>/dev/null
    iw reg get 2>/dev/null

} > "$OUTDIR/basic_info_report.txt" 2>&1

echo "Report saved to: $OUTDIR/basic_info_report.txt"
```

---

## 九、2025-2026 前沿趋势

### 9.1 不可变发行版的取证挑战

Fedora Silverblue/Kinoite、openSUSE MicroOS、Ubuntu Core 等不可变系统改变了传统取证模型：
- `/usr` 只读挂载，系统文件取证基线更易建立
- 所有变更在 `/etc/` 和 `/var/` 中更集中
- rpm-ostree 分层系统产生额外的包管理日志
- `/var/lib/rpm-ostree/` — 部署历史和回滚信息

### 9.2 Wayland 全面替代 X11

Ubuntu 24.04、Fedora 41、RHEL 10 默认 Wayland：
- `xdotool`、`xwininfo` 等 X11 取证工具无法使用
- GNOME 密钥记录 (`/org/gnome/mutter/`) 替代 xorg.conf
- 屏幕录制/截图的取证方法需要适配 PipeWire

### 9.3 systemd-homed 便携家目录

systemd 248+ 引入 `systemd-homed`：
- 用户家目录为加密的 LUKS2 容器镜像 (`~/.identity`)
- JSON 用户记录替代部分 `/etc/passwd` 功能
- `userctl` 命令行管理用户
- 取证影响：传统 passwd/shadow 分析不完整

### 9.4 Linux 6.7+ bcachefs 文件系统

Linux 6.7 合并了 bcachefs — CoW、校验和、多设备、快照、压缩一体：
- 取证工具链尚未完全支持
- 快照层的取证价值类似 Btrfs/ZFS
- 需要关注 tools/bcachefs 的用户空间工具发展

### 9.5 容器化桌面

Fedora Atomic Workstation (基于 rpm-ostree)、Vanilla OS 的 APX 子系统、Distrobox 的普及：
- 桌面运行在容器环境中
- `~/.local/share/containers/` 是新的证据源
- 容器与宿主之间的边界取证更复杂

---

## 相关页面

- [[03-技术体系/03.2-操作系统取证/Linux取证框架|Linux 取证框架]]
- [[03-技术体系/03.13-Linux取证/Linux文件系统取证|Linux 文件系统取证]]
- [[03-技术体系/03.13-Linux取证/Linux日志体系|Linux 日志体系]]
- [[03-技术体系/03.13-Linux取证/Linux用户与权限痕迹|Linux 用户与权限痕迹]]
- [[03-技术体系/03.13-Linux取证/Linux启动流程与引导取证|Linux 启动流程与引导取证]]
- [[03-技术体系/03.13-Linux取证/Linux持久化机制检测|Linux 持久化机制检测]]
- [[03-技术体系/03.13-Linux取证/Linux进程与内存取证|Linux 进程与内存取证]]
- [[03-技术体系/03.13-Linux取证/Linux容器取证|Linux 容器取证]]
- [[03-技术体系/03.12-服务器取证/Linux服务器取证与固定深度指南|Linux 服务器取证与固定]]
- [[03-技术体系/03.12-服务器取证/服务器日志深度分析指南|服务器日志深度分析]]
- [[03-技术体系/03.12-服务器取证/服务器系统痕迹深度分析指南|服务器系统痕迹深度分析]]
