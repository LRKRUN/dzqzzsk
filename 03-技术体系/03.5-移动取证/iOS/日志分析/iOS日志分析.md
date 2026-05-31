---
tags: [技术体系, 移动取证, iOS, 日志分析]
category: 移动取证
aliases: [iOS Log Analysis, iOS 日志]
related: [iOS取证基础, 安卓日志分析]
---

# iOS 日志分析

iOS 的日志体系与 Android 完全不同，分为系统级日志 (oslog / unified logging)、崩溃日志、诊断日志和 App 日志。

## 一、iOS 日志体系全景

```
┌─────────────────────────────────────────────┐
│             iOS 日志体系                      │
├─────────────────────────────────────────────┤
│ oslog (统一日志系统, iOS 10+)                 │
│   ├── 系统事件 (persist)                     │
│   ├── App 事件                               │
│   └── 内核事件                               │
├─────────────────────────────────────────────┤
│ 传统日志 (iOS < 10 / 兼容)                    │
│   ├── /var/log/ 下的文本日志                  │
│   └── ASL (Apple System Logger, 已废弃)      │
├─────────────────────────────────────────────┤
│ 崩溃与诊断                                    │
│   ├── .ips 文件 (iOS 崩溃报告)               │
│   ├── .panic 文件 (内核 Panic)               │
│   ├── .synced 文件 (系统诊断)                │
│   └── sysdiagnose (综合诊断归档)              │
├─────────────────────────────────────────────┤
│ App 自写日志                                 │
│   └── App 沙盒内的自建日志文件                │
├─────────────────────────────────────────────┤
│ 系统数据库日志                                │
│   ├── knowledgeC.db (用户行为)                │
│   ├── DataUsage.sqlite (蜂窝数据)            │
│   ├── interactionC.db (交互记录)              │
│   └── powerlog (电源事件)                    │
└─────────────────────────────────────────────┘
```

## 二、oslog — 统一日志系统 (iOS 10+)

### 2.1 日志数据源

```
/private/var/db/diagnostics/
├── Persist/                 # 持久化日志 (重启不丢失)
│   ├── tracev3             # 日志 trace 文件
│   └── ...
├── Special/                 # 特殊诊断数据
└── logdata/                 # 日志数据

/private/var/db/uuidtext/
├── dsc/                     # dyld 共享缓存文本 (符号化用)
└── ...
```

### 2.2 使用 `log` 命令提取 (macOS / 越狱设备)

```bash
# macOS: 连接 iOS 设备后实时查看日志
# iOS: 在越狱设备上直接使用

# 查看最近 1 小时的系统日志
log show --last 1h

# 查看特定时间范围的日志
log show --start "2024-01-15 08:00:00" --end "2024-01-15 09:00:00"

# 按进程过滤
log show --predicate 'process == "mobileSMS"' --last 1h

# 按子系统过滤
log show --predicate 'subsystem == "com.apple.cfnetwork"' --last 30m

# 按消息内容过滤
log show --predicate 'eventMessage CONTAINS "error"' --last 1h

# 导出为 JSON (macOS 12+)
log show --style json --last 1h > oslog_output.json
```

### 2.3 关键子系统和进程

| 子系统 / 进程 | 取证价值 |
|---|---|
| `com.apple.cfnetwork` | 网络请求（HTTP/HTTPS连接） |
| `com.apple.networking` | 网络状态变化、WiFi连接 |
| `com.apple.locationd` | 位置服务事件 |
| `com.apple.springboard` | 屏幕解锁、App切换 |
| `com.apple.Telephony` | 通话事件 |
| `com.apple.identityservices` | iMessage/FaceTime 认证 |
| `com.apple.accounts` | iCloud/账号活动 |
| `com.apple.security` | 安全事件、Keychain 访问 |
| `com.apple.DataAccess` | 邮件/日历同步 |
| `process == "mobileSMS"` | 短信/iMessage 进程 |
| `process == "MobileMail"` | 邮件进程 |
| `process == "MobileSafari"` | Safari 进程 |
| `process == "locationd"` | 位置守护进程 |

### 2.4 取证查询示例

```bash
# 网络连接记录
log show --predicate 'subsystem == "com.apple.cfnetwork"' \
         --last 24h | grep -E "connect|request|response"

# 用户解锁设备记录
log show --predicate 'process == "SpringBoard" AND eventMessage CONTAINS "lock"' \
         --last 24h

# iMessage 收发记录
log show --predicate 'process == "identityservicesd" OR process == "mobileSMS"' \
         --last 24h

# App 启动记录
log show --predicate 'eventMessage CONTAINS "didFinishLaunching"' \
         --last 24h

# WiFi 连接记录
log show --predicate 'subsystem == "com.apple.wifi"' --last 24h
```

## 三、崩溃与诊断日志

### 3.1 .ips 文件 (iOS 崩溃报告, iOS 10+)

```
位置 (iTunes 备份):
/private/var/mobile/Library/Logs/CrashReporter/

文件命名格式:
<ProcessName>-<YYYY-MM-DD-HHMMSS>.ips
例如: mobileSMS-2024-01-15-083000.ips
```

```bash
# .ips 是 JSON 格式
python3 -c "
import json
with open('crash.ips', 'r') as f:
    crash = json.load(f)
    print('进程:', crash.get('procName'))
    print('时间:', crash.get('timestamp'))
    print('原因:', crash.get('termination', {}).get('reason'))
    print('堆栈:', crash.get('threads', [])[0])
"
```

### 3.2 .panic 文件 (内核 Panic)

```
位置: /private/var/mobile/Library/Logs/CrashReporter/
格式: <DeviceModel>-<YYYY-MM-DD>-<HHMMSS>.panic
```

内核 Panic 表示系统级崩溃，通常不常见。取证关注：
- Panic 发生时间
- 触发 Panic 的进程
- 可能的恶意内核扩展

### 3.3 sysdiagnose

iOS 的综合性诊断归档，类似 Android 的 bugreport：

```bash
# 在设备上触发 (需要用户操作)
# 设置 → 隐私 → 分析与改进 → 分析数据 → sysdiagnose_<date>
# 或: 同时按住 音量+ 和 电源键 + 音量- (触发 sysdiagnose)

# sysdiagnose 包含:
# ├── system_logs/           # oslog 导出
# ├── crash_reports/         # 崩溃报告
# ├── processes/             # 进程列表和详细信息
# ├── network/               # 网络状态
# ├── power/                 # 电源/电池
# ├── location/              # 位置数据
# ├── ioreg/                 # IO Registry
# └── ios_diagnostics/       # 其他诊断
```

### 3.4 从 iTunes 备份中提取崩溃日志

```bash
# Manifest.db 中查找崩溃相关文件
sqlite3 Manifest.db \
"SELECT fileID, domain, relativePath FROM Files
 WHERE domain = 'SysSharedContainerDomain-systemgroup.com.apple.logging'
    OR relativePath LIKE '%CrashReporter%'
    OR relativePath LIKE '%.ips'"
```

## 四、关键系统数据库

### 4.1 knowledgeC.db — 用户行为记录

```
位置: /private/var/mobile/Library/CoreDuet/
      /private/var/mobile/Library/CoreDuet/People/knowledgeC.db

数据来源: Siri、Spotlight、App活动
```

```sql
-- 查询用户行为事件
SELECT Z_PK, ZSTARTDATE, ZENDDATE, ZSTREAMNAME, ZVALUESTRING
FROM ZOBJECT
ORDER BY ZSTARTDATE DESC
LIMIT 100;

-- 常见的 ZSTREAMNAME 值:
-- "/app/usage"          → App 使用记录
-- "/display/isBacklit"  → 屏幕点亮记录
-- "/media/nowPlaying"   → 媒体播放记录
-- "/notification/usage" → 通知接收记录
-- "/wifi/connection"    → WiFi 连接记录
```

### 4.2 DataUsage.sqlite — 蜂窝数据使用

```
位置: /private/var/mobile/Library/DataUsage/
表: ZPROCESS (进程/App), ZLIVEUSAGE (实时使用)
```

```sql
-- App 的数据使用量（按时间窗口）
SELECT ZPROCESS.ZPROCNAME, 
       ZLIVEUSAGE.ZWIFIIN, ZLIVEUSAGE.ZWIFIOUT,
       ZLIVEUSAGE.ZWWANIN, ZLIVEUSAGE.ZWWANOUT,
       ZLIVEUSAGE.ZTIMESTAMP
FROM ZLIVEUSAGE
JOIN ZPROCESS ON ZLIVEUSAGE.ZPROCESS = ZPROCESS.Z_PK
ORDER BY ZLIVEUSAGE.ZTIMESTAMP DESC;
```

### 4.3 interactionC.db — 用户交互日志

```
位置: /private/var/mobile/Library/CoreDuet/interactionC.db
```

记录用户与设备、App、联系人的交互行为，用于 Siri 智能化建议。

### 4.4 TCC.db — 权限访问日志

```
位置: /private/var/mobile/Library/TCC/TCC.db
```

```sql
-- 查看哪些 App 申请/获取了哪些权限
SELECT service, client, auth_value, last_modified
FROM access
ORDER BY last_modified DESC;

-- service: kTCCServiceMicrophone, kTCCServiceCamera, kTCCServiceLocation...
-- auth_value: 0=Denied, 2=Allowed, 3=Limited
```

## 五、App 自写日志

### 5.1 常见 App 日志位置

```bash
# 微信
Container/Library/Caches/WeChatLog/
Container/Documents/MMappedKV/*.log

# QQ
Container/Library/Caches/com.tencent.mqq/
Container/Documents/log/

# 在 iTunes 备份中搜索日志文件
sqlite3 Manifest.db \
"SELECT f.fileID, f.domain, f.relativePath
 FROM Files f
 WHERE f.relativePath LIKE '%.log'
    OR f.relativePath LIKE '%/Logs/%'
    OR f.relativePath LIKE '%/logs/%'
 ORDER BY f.domain, f.relativePath"
```

### 5.2 WebView 日志

```
App 内的 WebView 可能留下日志:
Container/Library/WebKit/WebsiteData/
├── LocalStorage/          # localStorage 数据
├── IndexedDB/             # IndexedDB
├── ResourceLoadStatistics/ # 资源加载统计 (隐私报告数据)
└── NetworkCache/          # 网络缓存
```

## 六、iOS 日志时间线构建

```bash
# 综合时间线构建步骤
# 1. 提取 oslog 中所有有时间戳的事件
# 2. 提取 knowledgeC.db 中的用户行为
# 3. 提取 DataUsage.sqlite 中的网络使用
# 4. 提取 TCC.db 中的权限变更
# 5. 提取 .ips 崩溃报告的时间
# 6. 按时间排序合并

# 伪代码
cat oslog_events.txt \
    knowledgeC_events.txt \
    datausage_events.txt \
    tcc_events.txt \
    crash_events.txt \
| sort -t'|' -k1 > combined_timeline.tsv
```

## 相关页面

- [[03-技术体系/03.5-移动取证/iOS/iOS取证基础|iOS 取证基础]]
- [[03-技术体系/03.5-移动取证/iOS/应用分析/应用分析总览|iOS 应用分析]]
- [[03-技术体系/03.5-移动取证/Android/安卓日志分析/安卓日志分析|Android 日志分析]]
- [[03-技术体系/03.14-取证数据分析/时间线构建与分析|时间线构建与分析]]
