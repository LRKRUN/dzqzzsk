---
tags: [技术体系, 数据库取证, SQLite]
category: 数据库取证
aliases: [SQLite Storage, SQLite 存储, SQLite 文件格式]
related: [SQLite删除恢复, SQLite加密解密, SQLite应用数据结构]
---

# SQLite 存储机制

## 一、文件总体结构

```
SQLite Database File
├── Header (100 bytes)                    # 魔数、页大小、版本等
├── Page 1                               # sqlite_master (Schema 定义)
├── Page 2 ~ N                           # B-tree 页 (数据和索引)
│   ├── Table B-tree (内部页/叶子页)
│   └── Index B-tree (内部页/叶子页)
├── Freelist Trunk Pages                 # 空闲页链表头
├── Freelist Leaf Pages                  # 空闲页链表体
├── Pointer Map Pages                    # 页类型快速查找
├── Lock-Byte Page (仅部分文件)          # 文件锁(位于特定偏移)
└── WAL/Journal 独立文件中               # 预写日志
```

## 二、文件头 (100 bytes)

```
Offset  Size  Description
0       16    Magic: "SQLite format 3\000"
16      2     Page size (通常 4096, 即 0x1000)
18      1     Write format (1=legacy, 2=WAL)
19      1     Read format
20      1     Reserved bytes per page (通常 0)
21      1     Max embedded payload fraction (通常 64)
22      1     Min embedded payload fraction (通常 32)
24      4     File change counter
28      4     Database page count
32      4     First freelist trunk page
36      4     Total freelist pages
40      4     Schema cookie (schema 版本)
44      4     Schema format number
48      4     Default page cache size
52      4     Largest root B-tree page (auto-vacuum)
56      4     Database text encoding (1=UTF-8, 2=UTF-16LE, 3=UTF-16BE)
60      4     User version (PRAGMA user_version)
64      4     Incremental vacuum mode flag
68      4     Application ID
72      20    Reserved for expansion
92      4     Version-valid-for number
96      4     SQLITE_VERSION_NUMBER
```

### 取证检查点

```bash
# 查看文件头
xxd app.db | head -7

# 关键判断:
# Bytes 0-15: "SQLite format 3" → 明文的 SQLite 数据库
#              随机/Gibberish → 加密 (SQLCipher等) 或损坏
# Bytes 16-17: Page size
# Bytes 28-31: 总页数 → 总大小 = page_size × page_count
# Bytes 32-35: 第一个 freelist trunk page → 0 表示无空闲页
# Bytes 36-39: 总空闲页数 → 非零表示存在可恢复数据

# 查询头信息
sqlite3 app.db "PRAGMA page_size; PRAGMA page_count; PRAGMA freelist_count;"
sqlite3 app.db "PRAGMA application_id; PRAGMA user_version;"
```

## 三、页结构

### 3.1 页类型一览

| 类型值 | 类型 | 说明 |
|---|---|---|
| `0x02` | Index Interior | B-tree 索引内部节点 |
| `0x05` | Table Interior | B-tree 表内部节点 |
| `0x0A` | Index Leaf | B-tree 索引叶子节点 |
| `0x0D` | Table Leaf | B-tree 表叶子节点 (实际数据记录) |
| `0x00` | Freelist Trunk | 空闲页链表头 (含多个空闲页指针) |
| `0x00` | Freelist Leaf | 空闲页链表体 |
| `0x0F` | Pointer Map | 页类型快速查找表 |

### 3.2 通用页头 (Page Header)

每个 B-tree 页有通用页头：

```
B-tree Page Header:
Offset  Size  Field
0       1     Page type flag (0x02/0x05/0x0A/0x0D)
1       2     First freeblock offset (0 = no freeblock)
3       2     Number of cells on this page
5       2     Start of cell content area
7       1     Number of fragmented free bytes
8       4     Right-most child pointer (interior pages, 0 on leaf)
```

### 3.3 页内布局

```
B-tree Page Layout:
┌────────────────────────────┐
│ Page Header (8-12 bytes)   │  ← 页头
├────────────────────────────┤
│ Cell Pointer Array          │  ← 从页头后开始，向页尾增长
│ [ptr0][ptr1][ptr2]...      │    每个指针 2 bytes
├────────────────────────────┤
│                            │
│        FREE SPACE           │  ← 碎片/空闲空间
│                            │
├────────────────────────────┤
│ Cell Content Area           │  ← 从页尾开始，向页头增长
│ [cell2_content]            │
│ [cell1_content]            │
│ [cell0_content]            │
└────────────────────────────┘

Cell Pointer: 偏移量指向 Cell Content 在页内的位置
Cell Content 从页尾向头部方向写入
两个区域相向增长，相遇时页满
```

### 3.4 Cell (单元格) — 记录载体

**Table Leaf Cell:**
```
Offset  Size  Field
0       Varint  Payload size (记录总长度)
Varint  Varint  RowID (整数主键)
Varint  Varint  Payload (溢出前)
...    ...     First overflow page number (0 = 无溢出)
```

**Table Interior Cell:**
```
Left-child page pointer (4 bytes) + RowID (varint)
指向子页
```

## 四、记录格式 (Record Format / Payload)

SQLite 记录使用 **Serial Type** 编码，每个值都有一个 Varint 表示其类型和长度：

### 4.1 Serial Type 编码表

| Serial Type | 含义 | 字节数 |
|---|---|---|
| `0x00` | NULL | 0 |
| `0x01` | 8-bit 有符号整数 | 1 |
| `0x02` | 16-bit 有符号整数 | 2 |
| `0x03` | 24-bit 有符号整数 | 3 |
| `0x04` | 32-bit 有符号整数 | 4 |
| `0x05` | 48-bit 有符号整数 | 6 |
| `0x06` | 64-bit 有符号整数 | 8 |
| `0x07` | IEEE 754 浮点数 (64-bit) | 8 |
| `0x08` | 整数 0 | 0 |
| `0x09` | 整数 1 | 0 |
| `0x0A-0x0B` | (保留) | — |
| `>= 0x0C 且为偶数` | BLOB | (N-12)/2 字节 |
| `>= 0x0D 且为奇数` | TEXT | (N-13)/2 字节 |

### 4.2 Varint 编码

SQLite 广泛使用 **Varint** (可变长度整数) 编码来节省空间：

```
Varint 规则:
- 每个字节的最高位 (bit 7) 标志是否还有后续字节
- bit 7 = 1 → 还有后续字节
- bit 7 = 0 → 这是最后一个字节
- 低 7 位是实际数据

示例:
0x00        → 0
0x7F        → 127
0x81 0x00   → 128  (1*128 + 0)
0x81 0x01   → 129
0xFF 0x7F   → 16383 (127*128 + 127)
```

### 4.3 记录结构

```
Record (Part of Payload):
┌──────────────────────────────────┐
│ Record Header Size (Varint)      │  ← 记录头自身占用多少字节
├──────────────────────────────────┤
│ Serial Type 1 (Varint)           │  ← 第1列的类型和长度
│ Serial Type 2 (Varint)           │  ← 第2列的类型和长度
│ ...                              │
├──────────────────────────────────┤
│ Value 1 (根据 Serial Type 1)     │  ← 第1列的实际数据
│ Value 2 (根据 Serial Type 2)     │  ← 第2列的实际数据
│ ...                              │
└──────────────────────────────────┘
```

### 4.4 手工解析记录

```python
import struct

def read_varint(data, offset):
    """读取 Varint 并返回 (value, new_offset)"""
    value = 0
    while True:
        byte = data[offset]
        offset += 1
        value = (value << 7) | (byte & 0x7F)
        if byte < 0x80:
            return value, offset

def parse_record(record_bytes):
    """解析 SQLite 记录"""
    offset = 0
    
    # 记录头大小
    header_size, offset = read_varint(record_bytes, offset)
    
    # 读取 Serial Types
    serial_types = []
    header_end = offset + header_size - 1  # header_size 包含自身
    while offset < header_end:
        st, offset = read_varint(record_bytes, offset)
        serial_types.append(st)
    
    # 读取值
    values = []
    for st in serial_types:
        if st == 0:
            values.append(None)  # NULL
        elif st == 1:
            values.append(record_bytes[offset]); offset += 1
        elif st == 2:
            values.append(struct.unpack('>h', record_bytes[offset:offset+2])[0]); offset += 2
        elif st == 4:
            values.append(struct.unpack('>i', record_bytes[offset:offset+4])[0]); offset += 4
        elif st == 6:
            values.append(struct.unpack('>q', record_bytes[offset:offset+8])[0]); offset += 8
        elif st >= 12 and st % 2 == 0:  # BLOB
            length = (st - 12) // 2
            values.append(record_bytes[offset:offset+length].hex())
            offset += length
        elif st >= 13 and st % 2 == 1:  # TEXT
            length = (st - 13) // 2
            values.append(record_bytes[offset:offset+length].decode('utf-8', errors='replace'))
            offset += length
    
    return values
```

## 五、B-tree 结构

### 5.1 表 B-tree

每个表对应一棵 B-tree：`sqlite_master` 表 → Page 1 是其根页

```
Table B-tree (按 RowID / INTEGER PRIMARY KEY 排序):
           ┌─────┐
           │Root │ (Interior)
           └──┬──┘
      ┌───────┴────────┐
   ┌──┴──┐         ┌───┴───┐
   │Child│         │Child  │ (Interior or Leaf)
   └──┬──┘         └───┬───┘
  ┌───┴────┐    ┌──────┴──────┐
┌─┴─┐  ┌───┴─┐ ┌─┴──┐  ┌─────┴──┐
│Lf │  │ Lf  │ │ Lf │  │  Lf    │ (Leaf pages)
│   │  │     │ │    │  │        │
│R1 │  │ R2  │ │ R3 │  │  R4~Rn │ (Records)
└───┘  └─────┘ └────┘  └────────┘
```

### 5.2 Index B-tree

索引 B-tree 按索引键值排序，叶子页存储索引键 + RowID 指针。

## 六、WAL (Write-Ahead Log)

### 6.1 WAL 机制

```
WAL 模式下的写入流程:
1. 新数据写入 WAL 文件 (.db-wal) 的末尾 — 追加操作
2. 更新 WAL 索引 (.db-shm) 
3. 读取时先查 WAL 索引，再查主数据库
4. Checkpoint: 将 WAL 中的数据合并回主数据库

WAL 文件结构:
┌──────────────────────────────────────────┐
│ WAL Header (32 bytes)                     │
├──────────────────────────────────────────┤
│ WAL Frame 0                              │
│ ┌──────────────────────────────────────┐ │
│ │ Frame Header (24 bytes)              │ │
│ │ ├ Page Number (4 bytes)              │ │
│ │ ├ Page Count in DB (4 bytes)         │ │
│ │ ├ Salt-1 (4 bytes)                   │ │
│ │ ├ Salt-2 (4 bytes)                   │ │
│ │ └ Checksum (8 bytes)                 │ │
│ ├──────────────────────────────────────┤ │
│ │ Page Data (page_size bytes)           │ │
│ └──────────────────────────────────────┘ │
│ WAL Frame 1                              │
│ ...                                      │
└──────────────────────────────────────────┘
```

### 6.2 WAL 取证价值

```
WAL 文件中包含:
1. 最新未 checkpoint 的 INSERT/UPDATE/DELETE 的记录
2. 已被删除但仍在 WAL 中的原始页面 (旧版 / 未覆盖的帧)
3. 按时间顺序的修改序列 — 可还原操作的先后顺序
4. 可能在主数据库中被删除但 WAL 中仍存在的记录

提取:
sqlite3 app.db "PRAGMA wal_checkpoint(TRUNCATE)"  # WAL → DB
# 或直接查看 WAL 内容
hexdump -C app.db-wal | less
```

### 6.3 检查点 (Checkpoint)

```sql
-- 查看 WAL 状态
PRAGMA journal_mode;
-- delete | truncate | persist | memory | wal | off

PRAGMA wal_checkpoint;
-- 0 = 成功, 1 = 忙, 2 = 无 WAL

-- Passive checkpoint: 不阻塞读写
PRAGMA wal_checkpoint(PASSIVE);

-- TRUNCATE checkpoint: 合并后清空 WAL
PRAGMA wal_checkpoint(TRUNCATE);
```

## 七、Freelist (空闲页链表)

```
删除记录 → 页出现空闲空间 → 空间被标记为 Freeblock
大量删除 → 整页变空 → 页被加入 Freelist

Freelist 结构:
┌──────────────────────┐
│ Freelist Trunk Page   │  ← 第一个 trunk 页的地址在文件头
│ ├ Next Trunk Page     │  ← 指向下一个 trunk
│ ├ Num Leaf Pointers   │  ← 本 trunk 包含几个叶子指针
│ ├ Leaf Page 0         │  ← 4 bytes 每个
│ ├ Leaf Page 1         │
│ └ Leaf Page N         │
└──────────────────────┘
         ↓
Freelist Leaf Pages (实际空闲页)
├ 页头仍是旧的类型标记
└ 内容尚未被新数据覆盖 → 可能包含旧记录！
```

## 八、溢出页 (Overflow Pages)

当一条记录超过页内可用空间时，部分 Payload 被存储到溢出页链表中：

```
主 Page 的 Cell 中:
├ Payload 前缀 (存入本页，保证至少能放下记录头)
└ 溢出页指针 → 溢出页链表的第一页
```

## 九、取证实践

```bash
# 查看所有表的根页
sqlite3 app.db "SELECT name, rootpage FROM sqlite_master WHERE type='table'"

# 导出指定页的原始内容（用于手工解析）
sqlite3 app.db ".dbinfo"                # 查看页信息
sqlite3 app.db "SELECT * FROM dbstat"   # 每页的统计信息

# 使用 hexdump 查看特定页
# SQLite 页从文件偏移 page_size * (page_number - 1) 开始
dd if=app.db bs=4096 skip=0 count=1 | xxd  # Page 1 (sqlite_master)
dd if=app.db bs=4096 skip=3 count=1 | xxd  # Page 4
```

## 相关页面

- [[03-技术体系/03.6-数据库取证/SQLite删除恢复|SQLite 删除恢复]]
- [[03-技术体系/03.6-数据库取证/SQLite加密解密|SQLite 加密解密]]
- [[03-技术体系/03.6-数据库取证/SQLite应用数据结构|SQLite 应用数据结构]]
- [[03-技术体系/03.5-移动取证/Android/应用分析/程序数据|Android 程序数据]]
- [[03-技术体系/03.5-移动取证/iOS/应用分析/苹果应用数据结构|iOS 应用数据结构]]
