---
tags: [技术体系, 数据库]
category: 数据库取证
aliases: [SQLite Forensics]
related: [Android取证框架, iOS取证框架, 数据库日志分析]
---

# SQLite 取证

## 为什么 SQLite 是取证核心

SQLite 是世界上最广泛部署的数据库引擎，几乎所有移动应用、浏览器、桌面应用都在使用：
- Android/iOS 应用数据存储
- Chrome/Firefox/Safari 浏览器历史
- macOS 系统数据（KnowledgeC、邮件、短信）
- 即时通讯工具（微信、QQ、Telegram）

## SQLite 文件结构

```
SQLite Database File
├── Header (100 bytes)           # 魔数 "SQLite format 3\000"
├── Page 1                       # sqlite_master 表
├── B-tree Pages                 # 数据和索引
├── Freelist Pages               # 空闲页（可能含已删除数据！）
├── WAL File (-wal)              # 预写日志
└── SHM File (-shm)              # 共享内存索引
```

## 一、获取数据库信息

```bash
sqlite3 database.db ".tables"           # 列出所有表
sqlite3 database.db ".schema"           # 所有表的结构
sqlite3 database.db ".dump"             # 完整导出
sqlite3 database.db "PRAGMA page_count" # 页数
sqlite3 database.db "PRAGMA freelist_count"  # 空闲页数（可能有已删除数据）
```

## 二、恢复已删除记录

### 从空闲页恢复
当记录被删除时，SQLite 将页标记为空闲但通常不覆盖数据。

```bash
# 导出所有页的原始内容
sqlite3 database.db "SELECT * FROM sqlite_master"
# 使用 hexdump 查看空闲页
sqlite3 database.db ".dbinfo"
```

### 从 WAL 恢复
WAL 文件保留最近的数据库变更：

```bash
# 查看 WAL 中的记录
sqlite3 database.db ".wal"
# 导出 WAL 帧
sqlite3 database.db "PRAGMA wal_checkpoint"

# 使用工具提取 WAL 内容
# undoark/waldd 等专用工具
```

### 专用恢复工具
- **undark** — SQLite 已删除记录恢复
- **sqlite-recovery** — 从损坏数据库中恢复
- **waldd** — WAL 文件数据雕刻
- **Forensic Toolkit (FTK)** — 内置 SQLite 恢复
- **Magnet AXIOM** — 自动恢复已删除记录

## 三、取证常用查询

### 浏览器历史
```sql
-- Chrome/Edge 浏览历史
SELECT datetime(last_visit_time/1000000-11644473600, 'unixepoch'), 
       url, title, visit_count 
FROM urls 
ORDER BY last_visit_time DESC;
```

### 通话记录 (Android)
```sql
SELECT date, duration, type, number 
FROM calls 
ORDER BY date DESC;
```

### 短信 (Android)
```sql
SELECT date, address, body, type 
FROM sms 
ORDER BY date DESC;
```

## 四、SQLite 时间戳格式

不同应用使用不同的时间戳格式：

| 格式 | 示例 | 应用 |
|---|---|---|
| Unix Epoch (秒) | 1700000000 | 部分 Android App |
| Unix Epoch (毫秒) | 1700000000000 | 常见 Android App |
| Chrome Time | 13300000000000000 | Chrome/Edge（1601-01-01 起点，微秒） |
| Mac Absolute Time | 700000000 | macOS（2001-01-01 起点，秒） |
| ISO 8601 | 2024-01-15T10:30:00 | 部分现代 App |

## 五、加密 SQLite（SQLCipher）

微信等应用使用 SQLCipher 加密：
- 文件头不再是 "SQLite format 3"，全是随机字节
- 解密需要密钥（由设备信息+UIN派生）

## 相关页面

- [[03-技术体系/03.5-移动取证/Android取证框架|Android 取证]]
- [[03-技术体系/03.5-移动取证/iOS取证框架|iOS 取证]]
- [[03-技术体系/03.1-存储介质与文件系统/文件雕刻-Carving|文件雕刻]]
