---
tags: [基础, SQL, SQLite, 数据库, 取证]
category: 二进制逆向
aliases: [SQL Forensics, SQLite 编程, 数据库取证编程]
related: [SQLite取证, SQLite存储机制, SQLite加密解密]
---

# SQL 数据库取证编程

90% 的移动取证和浏览器取证场景涉及 SQLite。本页聚焦取证查询和 Python 操作，底层存储机制见 [[03-技术体系/03.6-数据库取证/SQLite存储机制|SQLite 存储机制]]。

---

## 一、SQLite 取证基础

### 1.1 文件识别

```python
import struct

def is_sqlite(filepath):
    """检测文件是否为 SQLite 数据库"""
    with open(filepath, 'rb') as f:
        header = f.read(16)
    return header == b'SQLite format 3\x00'

# 常见取证相关 SQLite 文件
FORENSIC_DB_PATTERNS = {
    'Chrome History': 'History',
    'Chrome Cookies': 'Cookies',
    'Firefox Places': 'places.sqlite',
    'SMS/MMS': 'mmssms.db',
    'Contacts': 'contacts2.db',
    'Call Log': 'callog.db',
    '微信 EnMicroMsg': 'EnMicroMsg.db',
    '微信 AppBrand': 'appbrand.db',
    'QQ': 'QQ_*.db',
    'WhatsApp': 'ChatStorage.sqlite',
}
```

### 1.2 文件头结构（取证快速参考）

```
SQLite Header (前 100 字节):
Offset  Size  Field
0       16    "SQLite format 3\000"   ← 魔数
16      2     Page Size               ← 通常 4096
18      1     File Format Version     ← 1=legacy, 2=WAL
19      1     File Format Read Version
20      1     Reserved Space
21      1     Max Embedded Payload Fraction
22      1     Min Embedded Payload Fraction
24      4     File Change Counter     ← 每次修改递增
28      4     Database Size (pages)   ← 取证: 判断是否被清空
32      4     First Freelist Trunk Page
36      4     Total Freelist Pages    ← 取证: 可恢复的删除数据
40      4     Schema Cookie
44      4     Schema Format Number
48      4     Default Cache Size
56      4     WAL checkpoint sequence
```

---

## 二、Python sqlite3 取证操作

### 2.1 基本查询模板

```python
import sqlite3
import json
from datetime import datetime

def connect_db(db_path):
    """连接 SQLite 数据库（只读模式）"""
    # file: 只读 + 不可变，防止意外修改证据
    conn = sqlite3.connect(f'file:{db_path}?mode=ro&immutable=1', uri=True)
    conn.row_factory = sqlite3.Row  # 字典式访问
    return conn

def dump_table(conn, table_name):
    """导出整张表"""
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM {table_name}")
    rows = cursor.fetchall()
    return [dict(row) for row in rows]
```

### 2.2 时间戳转换（取证 3 大时间格式）

```python
def convert_timestamp(ts, ts_type='auto'):
    """取证中常见的三种时间戳格式 → 可读日期"""
    if ts is None or ts == 0:
        return None
    
    try:
        ts = int(ts)
    except (ValueError, TypeError):
        return str(ts)
    
    # 自动检测
    if ts_type == 'auto':
        if ts > 1e12:      ts_type = 'unix_ms'
        elif ts > 1e9:     ts_type = 'unix'
        elif ts > 1e7:     ts_type = 'chrome'
        elif ts > 1e6:     ts_type = 'mac_absolute'
        else:               ts_type = 'unknown'
    
    converters = {
        'unix':       lambda t: datetime.utcfromtimestamp(t),
        'unix_ms':    lambda t: datetime.utcfromtimestamp(t / 1000.0),
        'chrome':     lambda t: datetime(1601,1,1) + timedelta(microseconds=t),
        'mac_absolute': lambda t: datetime(2001,1,1) + timedelta(seconds=t),
        'mac':        lambda t: datetime(2001,1,1) + timedelta(seconds=t),
        'nsdate':     lambda t: datetime(2001,1,1) + timedelta(seconds=t),
    }
    
    if ts_type in converters:
        return converters[ts_type](ts).strftime('%Y-%m-%d %H:%M:%S')
    return str(ts)

# 使用示例
# SELECT timestamp, convert_timestamp(timestamp) FROM chat;
```

### 2.3 SQLCipher 加密数据库

```python
# 微信、Signal 等使用 SQLCipher 加密
# Python 方式: 安装带 SQLCipher 的 sqlite3 或使用 pysqlcipher3

# 方案 1: 使用 sqlcipher3 CLI
# sqlcipher EnMicroMsg.db "PRAGMA key='x'; PRAGMA cipher_compatibility=3;"

# 方案 2: Frida Hook 获取密钥（见移动取证 Hook 页面）
# 方案 3: 已知密钥时的 Python 连接
try:
    import pysqlcipher3
    conn = pysqlcipher3.connect('EnMicroMsg.db')
    conn.execute("PRAGMA key = 'derived_key_here'")
    conn.execute("PRAGMA cipher_compatibility = 3")
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
except ImportError:
    pass  # pysqlcipher3 非标库，需手动安装
```

---

## 三、取证查询模式

### 3.1 表结构探查

```python
def explore_schema(conn):
    """列出所有表和字段"""
    cursor = conn.cursor()
    
    # 所有表
    cursor.execute("SELECT name, type FROM sqlite_master WHERE type='table' ORDER BY name")
    tables = cursor.fetchall()
    
    for table in tables:
        tbl_name = table['name']
        # 跳过系统表
        if tbl_name.startswith('sqlite_'):
            continue
        
        # 行数
        cursor.execute(f"SELECT COUNT(*) as cnt FROM `{tbl_name}`")
        row_count = cursor.fetchone()['cnt']
        
        # 字段信息
        cursor.execute(f"PRAGMA table_info(`{tbl_name}`)")
        columns = cursor.fetchall()
        col_names = [c['name'] for c in columns]
        
        print(f"\n{tbl_name} ({row_count} rows)")
        print(f"  Columns: {', '.join(col_names)}")
```

### 3.2 时间线构建

```python
def build_timeline(conn, tables_config):
    """
    从多张表中提取时间戳 → 构建统一时间线
    tables_config = [
        ('chat', 'timestamp', 'unix_ms', 'message'),
        ('browser_history', 'last_visit_time', 'chrome', 'url'),
    ]
    """
    events = []
    cursor = conn.cursor()
    
    for table, ts_col, ts_type, data_col in tables_config:
        try:
            cursor.execute(f'SELECT *, "{ts_col}" as _ts FROM {table} '
                          f'WHERE "{ts_col}" IS NOT NULL AND "{ts_col}" != 0')
            for row in cursor.fetchall():
                dt = convert_timestamp(row['_ts'], ts_type)
                events.append({
                    'time': dt,
                    'table': table,
                    'data': dict(row)
                })
        except Exception as e:
            print(f"Error reading {table}.{ts_col}: {e}")
    
    # 按时间排序
    events.sort(key=lambda e: e['time'] if e['time'] else '')
    return events

# 输出时间线
# timeline = build_timeline(conn, [
#     ('messages', 'date', 'unix_ms', 'text'),
#     ('calls', 'date', 'unix_ms', 'duration'),
# ])
# for e in timeline:
#     print(f"{e['time']} | {e['table']} | {e['data']}")
```

### 3.3 关联分析（JOIN）

```python
# 常见取证 JOIN 模式

# 1. 聊天记录 + 联系人
JOIN_CHAT_CONTACT = """
SELECT 
    m.rowid AS msg_id,
    datetime(m.date/1000, 'unixepoch') AS time,
    c.display_name,
    c.phone_number,
    m.text
FROM messages m
LEFT JOIN contacts c ON m.contact_id = c._id
ORDER BY m.date DESC
"""

# 2. 浏览器历史 + 访问次数
JOIN_HISTORY_VISIT = """
SELECT 
    h.url,
    h.title,
    h.visit_count,
    datetime(v.visit_time/1000000-11644473600, 'unixepoch') AS last_visit
FROM urls h
LEFT JOIN visits v ON h.id = v.url
GROUP BY h.id
ORDER BY last_visit DESC
"""

# 3. 通话记录 + 联系人
JOIN_CALLS_CONTACTS = """
SELECT 
    datetime(c.date/1000, 'unixepoch') AS call_time,
    c.duration,
    CASE c.type
        WHEN 1 THEN 'Incoming'
        WHEN 2 THEN 'Outgoing'
        WHEN 3 THEN 'Missed'
    END AS call_type,
    co.display_name,
    co.phone_number
FROM calls c
LEFT JOIN contacts co ON c.phone_number = co.phone_number
ORDER BY c.date DESC
"""
```

---

## 四、WAL 恢复与删除记录恢复

```python
def check_wal(db_path):
    """检查 WAL 文件，可能包含未合并的最近数据"""
    import os
    
    wal_path = db_path + '-wal'
    shm_path = db_path + '-shm'
    
    findings = {}
    
    if os.path.exists(wal_path):
        findings['wal_exists'] = True
        findings['wal_size'] = os.path.getsize(wal_path)
    
    if os.path.exists(shm_path):
        findings['shm_size'] = os.path.getsize(shm_path)
    
    return findings

def recover_deleted_from_freelist(conn):
    """
    从 freelist 页恢复已删除数据
    原理: SQLite 删除记录后页进入 freelist，数据可能尚未被覆盖
    需要直接读取数据库文件，跳过 SQLite API
    """
    # 注：完整实现需要直接解析页结构
    # 见 [[03-技术体系/03.6-数据库取证/SQLite删除恢复]]
    pass
```

---

## 五、SQL 取证工具速查

| 工具 | 场景 | 特点 |
|---|---|---|
| **sqlite3 CLI** | 命令行快速查询 | `.schema` / `.dump` / `.tables` |
| **DB Browser for SQLite** | GUI 浏览 | 可视化表结构、SQL 执行、十六进制视图 |
| **SQLiteStudio** | 高级分析 | 多标签、SQL 格式化、导入导出 |
| **SQLiteVisualizer** (Elusive Data) | 专业取证 | 可视化 Schema 映射、WAL/Freelist 恢复、内置解码器（Protobuf/Base64/GZIP） |
| **Exponent SQLite Explorer** | X-Ways 插件 | 可视化查询构建器、Chrome/Unix 时间戳转换 |
| **undark** | 删除恢复 | Freelist/Freeblock 提取、Record Carving |

---

## 六、MySQL/PostgreSQL 取证差异

```python
# MySQL 取证（服务器场景）
# 日志分析路径:
#   - 错误日志: /var/log/mysql/error.log
#   - 慢查询日志: /var/log/mysql/slow.log
#   - 审计日志: /var/log/mysql/audit.log
#   - 二进制日志: /var/log/mysql/mysql-bin.*

# 关键查询:
# SELECT * FROM mysql.general_log ORDER BY event_time DESC;  # 通用查询日志
# SHOW VARIABLES LIKE 'general_log%';                         # 是否启用
# SELECT user, host, COUNT(*) FROM mysql.user GROUP BY user;  # 用户审计

# PostgreSQL 取证（服务器场景）
# 日志路径: /var/log/postgresql/
# 关键查询:
# SELECT * FROM pg_stat_activity;                   # 当前活动连接
# SELECT * FROM pg_stat_user_tables;                # 表访问统计
```

---

## 相关页面

- [[03-技术体系/03.6-数据库取证/SQLite取证|SQLite 取证总览]]
- [[03-技术体系/03.6-数据库取证/SQLite存储机制|SQLite 存储机制]]
- [[03-技术体系/03.6-数据库取证/SQLite删除恢复|SQLite 删除恢复]]
- [[03-技术体系/03.6-数据库取证/SQLite加密解密|SQLite 加密解密]]
- [[03-技术体系/03.6-数据库取证/MySQL-PostgreSQL取证|MySQL/PostgreSQL 取证]]
