---
tags: [技术体系, 操作系统, macOS, 日志, Unified Logging, sysdiagnose, 取证]
category: 操作系统取证
aliases: [macOS Log Analysis, macOS日志, Unified Logging, sysdiagnose]
related: [macOS取证框架, macOS特定痕迹深度指南, iOS日志分析, macOS文件系统取证深度指南]
---

# macOS 日志体系深度指南

覆盖 macOS 日志体系全链路：Unified Logging（oslog）深度、sysdiagnose 综合诊断、崩溃与挂起报告（spindump/stackshot）、内核日志、遗留日志系统、跨日志时间线构建。

> macOS 与 iOS 共享 Unified Logging 技术栈，本页聚焦 macOS 特有部分。通用 Unified Logging 基础知识参见 [[03-技术体系/03.5-移动取证/iOS/日志分析/iOS日志分析|iOS 日志分析]]。

---

## 一、Unified Logging（统一日志系统）深度

### 1.1 日志数据源

macOS 10.12+ 使用 Unified Logging 替代传统 `/var/log/` 文本日志：

```
/private/var/db/diagnostics/
├── Persist/                 # 持久化日志 (重启不丢失)
│   └── tracev3             # 二进制 trace 文件
├── Special/                 # 特殊诊断数据
│   └── sysdiagnose         # sysdiagnose 触发快照
├── logdata/                 # 日志元数据
│   └── .logdata.LSAccounting/
│       └── timesync.log    # 时间同步日志
└── tmp/                     # 临时日志缓冲区

/private/var/db/uuidtext/
├── dsc/                     # dyld 共享缓存文本 (符号化用)
└── ...
```

### 1.2 日志保留期限

| 日志类型 | 默认保留 | 说明 |
|---------|---------|------|
| Persist (持久化) | 通常 7-14 天 | 取决于磁盘空间和日志量 |
| 内存缓冲区 | 实时 | 最多 ~50MB，重启清空 |
| Special | 仅 sysdiagnose 触发时 | 系统快照 |

### 1.3 macOS 取证关键子系统

```bash
# 安全事件
log show --predicate 'subsystem == "com.apple.securityd"' --last 7d

# TCC 隐私权限变更
log show --predicate 'subsystem == "com.apple.TCC"' --last 30d

# launchd 服务启动/持久化
log show --predicate 'subsystem == "com.apple.launchd"' --last 7d

# Gatekeeper / Quarantine / 代码签名
log show --predicate 'subsystem == "com.apple.quarantine" OR subsystem == "com.apple.security.syspolicy"' --last 7d

# 文件隔离事件
log show --predicate 'process == "quarantine" OR eventMessage CONTAINS "Quarantine"' --last 24h

# 网络连接 (CFNetwork)
log show --predicate 'subsystem == "com.apple.CFNetwork"' --last 6h

# 磁盘加密/解密
log show --predicate 'subsystem == "com.apple.security.crypto" OR process == "fdesetup"' --last 30d

# 进程执行 (★ 恶意软件检测关键)
log show --predicate 'eventMessage CONTAINS "exec"' --last 24h

# 用户登录/切换
log show --predicate 'process == "loginwindow" OR process == "logind"' --last 7d
```

### 1.4 log 命令实战

```bash
# 按时间范围提取
log show --start "2026-05-20 08:00:00" --end "2026-05-20 18:00:00"

# 按进程过滤（多个进程）
log show --predicate 'process IN {"Safari", "Chrome", "Firefox"}' --last 24h

# 按消息内容搜索
log show --predicate 'eventMessage CONTAINS[c] "error"' --last 1h

# 按日志级别过滤
log show --predicate 'messageType >= 4' --last 1h  # 4=Error, 5=Fault

# 输出 JSON 格式（便于自动化分析）
log show --style json --predicate 'subsystem == "com.apple.TCC"' --last 1d

# 收集完整日志归档
log collect --output mac_logs.logarchive --last 7d

# 查看收集的日志归档
log show --archive mac_logs.logarchive --predicate 'eventMessage CONTAINS "malicious"'

# 实时流式日志
log stream --predicate 'process == "suspicious_process"'

# 按类型过滤
log show --predicate 'messageType == error OR messageType == fault' --last 7d
```

### 1.5 日志谓词（Predicate）速查

```bash
# 基础语法
process == "safari"                     # 进程名等于
eventMessage CONTAINS "search"          # 消息包含
eventMessage BEGINSWITH "error:"        # 消息以...开头
subsystem == "com.apple.securityd"      # 子系统等于
category == "auth"                      # 类别等于
processImagePath CONTAINS "/bin/bash"   # 进程路径包含
sender == "kernel"                      # 内核消息

# 组合逻辑
process == "Safari" && eventMessage CONTAINS[c] "password"  # [c]=不区分大小写
subsystem IN {"com.apple.TCC", "com.apple.securityd"}       # 集合匹配
NOT process == "kernel" && eventMessage CONTAINS "exec"     # 排除内核

# 时间谓词
--start "2026-05-20" --end "2026-05-25"
--last 1h / --last 24h / --last 7d / --last 30d
```

---

## 二、sysdiagnose — 综合系统诊断

### 2.1 触发方式

macOS 上触发 sysdiagnose 的两种方式：

```bash
# 方式 1: 键盘快捷键（一键）
Shift + Control + Option + Command + .  (句号键)
# 屏幕短暂闪烁 → 完成后 Finder 弹出归档文件

# 方式 2: 命令行
sudo sysdiagnose -f ~/Desktop/

# 指定输出目录和文件名
sudo sysdiagnose -b -f /path/to/output/
# -b: 跳过 Finder 弹出，直接存文件
# -f: 指定输出目录
```

### 2.2 sysdiagnose 归档内容

生成的 `sysdiagnose_YYYY.MM.DD_HH-MM-SS.tar.gz`（通常 ~200-400MB）包含：

```
sysdiagnose_2026.05.25_14-30-15/
├── system_logs.logarchive/       # Unified Logs 完整归档
├── SystemVersion.plist           # macOS 版本
├── bootstamps.txt                # 启动时间戳
├── kextstat.txt                  # 已加载内核扩展
├── kext- loadedlist.txt          # 内核扩展加载列表
├── launchctl- list.txt           # ★ 所有 Launchd 服务列表
├── launchctl- print-*.txt        # ★ Launchd 服务详细配置
├── top.txt                       # 系统负载 (top 快照)
├── ps.txt                        # 进程列表 (ps aux)
├── lsof.txt                      # 打开的文件列表
├── netstat.txt                   # 网络连接
├── powermetrics*.txt             # 电源事件详情
├── diskutil_list.txt             # 磁盘列表
├── mount.txt                     # 挂载点
├── csrutil_status.txt            # SIP 状态
├── fdesetup_status.txt           # FileVault 状态
├── spindump*.txt                 # 进程采样 (spindump)
├── spindump_symbolicated.txt     # 符号化进程采样
├── watchdog*.txt                 # Watchdog 超时信息
├── thermal.txt                   # 温控事件
├── IOReport*.txt                 # I/O 报告
├── networksetup*.txt             # 网络配置
├── smcDiagnose.txt               # SMC 诊断
├── tcc_util_dump.txt             # ★ TCC 权限列表
├── tccutil_dump.csv              # TCC 权限 (CSV)
├── crash_reporter_logs/          # 崩溃报告日志
├── system_profile.txt            # ★ 完整系统信息 (同 system_profiler)
├── SystemConfiguration/          # 网络配置 plist
│   └── preferences.plist
└── extensions/                   # 第三方扩展
```

### 2.3 sysdiagnose 取证价值

| 归档文件 | 取证用途 |
|---------|---------|
| `launchctl-*.txt` | 枚举所有持久化 Launchd 服务 |
| `tccutil_dump.csv` | 所有隐私权限授权（全量） |
| `system_profile.txt` | 完整系统快照（硬件/软件/网络） |
| `ps.txt` + `lsof.txt` | 实时进程+打开的文件（恶意软件行为快照） |
| `netstat.txt` | 网络连接（C2 通信） |
| `spindump_symbolicated.txt` | 进程堆栈采样（恶意进程分析） |
| `system_logs.logarchive/` | 最近 7-14 天完整日志 |
| `fdesetup_status.txt` | FileVault 加密状态 |
| `csrutil_status.txt` | SIP 状态 |
| `kextstat.txt` | 已加载内核扩展（rootkit 检测） |

---

## 三、崩溃报告与诊断日志

### 3.1 崩溃报告 (.crash / .diag)

```
~/Library/Logs/DiagnosticReports/
├── ApplicationName_YYYY-MM-DD-HHMMSS_ComputerName.crash   # 应用崩溃
├── ApplicationName_YYYY-MM_DD-HHMMSS_ComputerName.diag   # 诊断报告
├── .crash -> 保存于本目录和 /Library/Logs/DiagnosticReports/
└── Retired/                                                # 旧报告归档
```

```bash
# 列出最近的崩溃
ls -lt ~/Library/Logs/DiagnosticReports/ | head -20

# 解析崩溃报告关键字段
grep -E "(Process:|Path:|Exception Type:|Crashed Thread:|Termination Reason:)" *.crash
```

### 3.2 macOS 内核 Panic Log

```
/Library/Logs/DiagnosticReports/
├── Kernel_YYYY-MM-DD-HHMMSS_ComputerName.panic   # 内核恐慌
└── .panic -> 内核级崩溃，系统完全挂起
```

### 3.3 崩溃报告取证用途

- **漏洞利用后残余** — 攻击可能造成目标应用崩溃，崩溃报告记录了异常类型和调用栈
- **恶意软件行为识别** — 异常 SIGABRT/SIGSEGV 的规律模式表明注入或内存破坏
- **时间窗口确定** — 崩溃时间戳标记攻击活动时间范围
- **进程关联** — launchd 自动重启崩溃的服务 → 持久化检测线索

---

## 四、spindump / stackshot — 进程采样

### 4.1 spindump

当应用无响应（beachballing）时，系统自动触发 spindump 采样进程堆栈：

```
/var/db/spindump/
├── ApplicationName_*.spin          # 堆栈采样文件
└── ApplicationName_*.spin.txt      # 文本版堆栈采样
```

```bash
# 查看最近的无响应进程采样
ls -lt /var/db/spindump/

# 分析 spindump 文件
grep -A 5 "Call graph:" *.spin.txt | head -50

# 手动触发 spindump (对指定 PID)
sudo spindump 1234 -o ~/Desktop/process_sample.txt
```

**取证价值**：即使进程已退出，spindump 保留了当时的内存调用栈快照 → 功能重建。

### 4.2 stackshot

更全面的系统级快照，包含所有进程和内核线程的堆栈：

```bash
# 手动触发 stackshot
sudo stackshot -i -o ~/Desktop/stackshot.log

# sysdiagnose 中自动包含
# /var/log/stackshot*.log
```

### 4.3 符号化

```bash
# macOS 自带 symbolicate 工具
sudo symbolicate -c input.crash -o symbolized.crash

# 或使用 MacSymbolicator (第三方 GUI)
# https://github.com/inket/MacSymbolicator
```

---

## 五、其他 macOS 日志源

### 5.1 ASL（Apple System Logger — 遗留）

macOS 10.12 之前的传统日志系统，仍有一些遗留数据：

```bash
# 查看遗留 ASL 日志（如果存在）
syslog -k Time ge -1h

# ASL 数据文件
/private/var/log/asl/
├── *.asl         # ASL 二进制日志
└── StoreData     # 索引存储
```

### 5.2 fs_usage / sc_usage

实时文件系统和系统调用监控：

```bash
# 实时监控文件系统事件
sudo fs_usage

# 监控特定进程
sudo fs_usage -p 1234

# 监控特定文件
sudo fs_usage -f filesys /path/to/watch

# 系统调用监控
sudo sc_usage -e -p 1234
```

### 5.3 其他系统日志文件

```bash
# 系统日志 (传统)
/var/log/system.log
/var/log/install.log              # 软件安装日志
/var/log/wifi.log                  # WiFi 连接日志
/var/log/fsck_hfs.log              # 文件系统检查日志
/var/log/daily.out                 # 周期性维护脚本输出
/var/log/weekly.out
/var/log/monthly.out

# 应用特定日志
~/Library/Logs/
├── Adobe/                         # Adobe 应用
├── Microsoft/                     # Office 应用
├── Zoom/                          # Zoom 通话
└── com.apple.mail/               # Mail.app 日志
```

---

## 六、pdump / powermetrics 电源事件

### 6.1 电源状态

```bash
# 查看电源历史
pmset -g log
# 输出: Wake/Wake Requests/Sleep/DarkWake/User Is Active 等事件

# 查看电源设置
pmset -g
```

### 6.2 取证价值

- **Wake Reason** — 什么事件唤醒了 Mac（网络访问/USB 插入/定时器/键盘）
- **睡眠/唤醒时间线** — 结合 knowledgeC，重建用户/设备活跃时间窗
- **DarkWake** — 周期性后台唤醒（可能被恶意软件用来"心跳"连接 C2）

---

## 七、跨日志时间线构建

### 7.1 多源统一时间线

```
Unified Logs (精确时间)  ────┐
FSEvents (近似时间)  ────────┤
knowledgeC (活动上下文) ──────┼──→ 统一时间线
QuarantineEvents (下载)  ─────┤          ↓
Spindump (问题时刻)  ─────────┤    事件关联分析
Crash Reports (崩溃)  ────────┤
Power Logs (睡眠/唤醒) ───────┘
```

### 7.2 时间戳转换参考

```python
# macOS 多种时间戳类型的转换
import datetime

# Mac Absolute Time (2001-01-01 epoch)
def mac_to_unix(mac_timestamp):
    return datetime.datetime(2001, 1, 1) + datetime.timedelta(seconds=mac_timestamp)

# Unix Epoch (1970-01-01)
def unix_to_readable(unix_ts):
    return datetime.datetime.fromtimestamp(unix_ts)

# Cocoa Core Data timestamp (2001-01-01, stored as float)
def cocoa_to_unix(cocoa_timestamp):
    return datetime.datetime(2001, 1, 1) + datetime.timedelta(seconds=cocoa_timestamp)

# WebKit/Chrome timestamp (1601-01-01 epoch, microseconds)
def webkit_to_unix(webkit_timestamp):
    return datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=webkit_timestamp)

# APFS 纳秒时间戳 (Unix epoch-based)
def apfs_time_to_readable(nanoseconds):
    return datetime.datetime.fromtimestamp(nanoseconds / 1e9)
```

### 7.3 时间线构建工具

| 工具 | 说明 |
|------|------|
| **mac_apt** | 自动解析 40+ 数据源，输出 CSV → Plaso/Timeline 格式 |
| **APOLLO** | 跨平台 Pattern of Life 分析，输出结构化时间线 |
| **plaso/log2timeline** | 通用时间线引擎，支持 macOS 数据源（Unified Logs/SQLite/Plist） |
| **Timesketch** | 协作式时间线分析 Web UI（配合 plaso 输出） |

```bash
# mac_apt 全量 artifact 解析 → CSV
mac_apt -i /path/to/image -o output_dir

# plaso 统一时间线创建
log2timeline.py --storage timeline.plaso /path/to/mac_apt/csv/
psort.py -o l2tcsv timeline.plaso -w timeline.csv
```

---

## 八、快速参考卡

```bash
# === Unified Logging ===
log show --last 24h --predicate 'process == "TargetProcess"'
log collect --output archive.logarchive --last 7d
log show --archive archive.logarchive --predicate 'subsystem == "com.apple.TCC"'

# === sysdiagnose ===
sudo sysdiagnose -f ~/Desktop/

# === 崩溃日志 ===
ls -lt ~/Library/Logs/DiagnosticReports/

# === spindump ===
sudo spindump <PID> -o sample.txt

# === 电源 ===
pmset -g log | grep -E "(Wake|Sleep)"

# === 文件系统监控 ===
sudo fs_usage -f filesys /Users/
```

---

## 相关页面

- [[macOS取证框架|macOS 取证框架]] — 安全模型/采集方法
- [[macOS特定痕迹深度指南|macOS 特定痕迹深度指南]] — FSEvents/Quarantine/TCC/knowledgeC
- [[macOS应用分析深度指南|macOS 应用分析深度指南]]
- [[macOS内存取证深度指南|macOS 内存取证深度指南]]
- [[03-技术体系/03.5-移动取证/iOS/日志分析/iOS日志分析|iOS 日志分析]] — Unified Logging 通用基础
