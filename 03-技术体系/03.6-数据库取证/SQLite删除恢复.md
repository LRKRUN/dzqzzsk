---
tags: [技术体系, 数据库取证, SQLite, 数据恢复]
category: 数据库取证
aliases: [SQLite Recovery, SQLite 删除恢复, SQLite Deleted Records]
related: [SQLite存储机制, SQLite加密解密, 文件雕刻-Carving]
---

# SQLite 删除恢复

## 一、SQLite 删除行为的本质

### 1.1 DELETE 操作不会真正清除数据

```
执行 DELETE FROM table WHERE id = 12345 后:

1. B-tree 页中的对应 Cell 被移除
2. Cell Pointer Array 调整 (缩小)
3. 页内出现 "Freeblock" (碎片空闲空间)
4. 如果有大量空闲，整页可能被加入 Freelist
5. 被删除的记录数据仍然存在于页的未使用区域
   → 直到被新的 INSERT/UPDATE 覆盖
```

### 1.2 删除后各区域的状态

| 区域 | DELETE 后 | TRUNCATE 后 | DROP TABLE 后 | VACUUM 后 |
|---|---|---|---|---|
| **页内 Cell 区域** | 旧数据残留 | 旧数据残留 | 整个页释放 | 完全清除 |
| **Cell Pointer Array** | 缩小 | 清空 | 清空 | 重建 |
| **Freelist** | 可能新增页 | 所有页加入 | 所有页加入 | 清空 |
| **WAL** | 记录变更 | 记录变更 | 记录变更 | 记录变更 |
| **sqlite_master** | 不变 | 不变 | 删除表定义 | 重建 |
| **恢复可能性** | ★★★★ | ★★★★ | ★★★ | ☆ |

## 二、从 Freelist 恢复

### 2.1 理解 Freelist

```
Freelist 包含:
├── Freelist Trunk Pages (链表头)
│   ├── 指向下一个 Trunk Page
│   └── 指向多个 Leaf Pages
└── Freelist Leaf Pages (完全空闲的页)
    └── 页数据未被覆盖 → 旧记录仍可提取
```

### 2.2 识别可恢复的空闲页

```bash
# 查看空闲页数量
sqlite3 app.db "PRAGMA freelist_count"
# 返回 > 0 → 存在空闲页，可能含已删除数据

# 查看空闲页详细信息
sqlite3 app.db "PRAGMA freelist_count; PRAGMA page_count;"

# 使用 dbinfo 获取空闲页列表
sqlite3 app.db ".dbinfo"
```

### 2.3 手工提取 Freeblock 中的残留数据

```python
# 从页的未分配区域中搜索字符串
import struct

def extract_freelist_data(db_path):
    """从空闲页中提取所有可读字符串"""
    with open(db_path, 'rb') as f:
        # 读取文件头获取 page_size
        header = f.read(100)
        page_size = struct.unpack('>H', header[16:18])[0]
        page_count = struct.unpack('>I', header[28:32])[0]
        first_freelist = struct.unpack('>I', header[32:36])[0]
        freelist_count = struct.unpack('>I', header[36:40])[0]
        
        print(f"Page size: {page_size}")
        print(f"Total pages: {page_count}")
        print(f"First freelist page: {first_freelist}")
        print(f"Total freelist pages: {freelist_count}")
        
        # 从每个空闲页中提取字符串
        if first_freelist > 0:
            f.seek((first_freelist - 1) * page_size)
            trunk_data = f.read(page_size)
            
            # Trunk page 结构: [next_trunk(4)] [n_leaves(4)] [leaf_page_0(4)] ...
            next_trunk = struct.unpack('>I', trunk_data[0:4])[0]
            n_leaves = struct.unpack('>I', trunk_data[4:8])[0]
            
            for i in range(n_leaves):
                leaf_page = struct.unpack('>I', trunk_data[8+i*4:12+i*4])[0]
                f.seek((leaf_page - 1) * page_size)
                page_data = f.read(page_size)
                # 搜索可读文本
                import re
                strings_re = re.findall(b'[\x20-\x7E]{8,}', page_data)
                for s in strings_re:
                    print(f"[Page {leaf_page}] {s.decode('ascii', errors='replace')}")
```

### 2.4 专用恢复工具

```bash
# undark — SQLite 删除记录提取
# https://github.com/mac4n6/undark
python undark.py -i app.db -o recovered/

# sqlite-recovery — 从损坏数据库中尽可能多地提取记录
# https://github.com/pawlas/sqlite-recovery

# 商业工具
# - Magnet AXIOM: 自动恢复已删除的 SQLite 记录
# - Cellebrite Physical Analyzer: SQLite 恢复内置
# - Belkasoft Evidence Center: SQLite 深度解析
```

## 三、从 WAL 恢复

### 3.1 WAL 中的删除痕迹

```
WAL 帧序列记录了数据库的变更历史:

Frame 1: INSERT INTO messages VALUES (...)
Frame 2: INSERT INTO messages VALUES (...)
Frame 3: DELETE FROM messages WHERE id = 1    ← 删除记录
Frame 4: INSERT INTO messages VALUES (...)
Frame 5: Checkpoint (Frame 1-3 合并到主DB)

恢复策略:
- 在 Checkpoint 之前: WAL 中的 Frame 1 仍包含被删除的记录
- 在 Checkpoint 之后: 主数据库中 Frame 1 对应的页面可能已进入 Freelist
```

### 3.2 WAL 手工解析

```python
import struct

def parse_wal_frame(wal_data, offset, page_size):
    """解析单个 WAL 帧"""
    frame_header = wal_data[offset:offset+24]
    page_number = struct.unpack('>I', frame_header[0:4])[0]
    db_page_count = struct.unpack('>I', frame_header[4:8])[0]
    salt1 = struct.unpack('>I', frame_header[8:12])[0]
    salt2 = struct.unpack('>I', frame_header[12:16])[0]
    checksum = struct.unpack('>II', frame_header[16:24])
    
    page_data = wal_data[offset+24:offset+24+page_size]
    
    return {
        'page_number': page_number,
        'db_page_count': db_page_count,
        'page_data': page_data
    }

def extract_wal_frames(wal_path, page_size):
    """提取指定 WAL 文件的所有帧"""
    with open(wal_path, 'rb') as f:
        # WAL header is 32 bytes
        wal_header = f.read(32)
        magic = struct.unpack('>I', wal_header[0:4])[0]
        file_format = struct.unpack('>I', wal_header[4:8])[0]
        
        frames = []
        offset = 32
        while True:
            try:
                frame = parse_wal_frame(f.read(24 + page_size), 0, page_size)
                if not frame:
                    break
                frames.append(frame)
                offset += 24 + page_size
            except:
                break
    return frames
```

### 3.3 WAL 恢复策略

```bash
# 1. 使用 sqlite3 的 .recover 命令
sqlite3 app.db ".recover" > recovered.sql

# 2. 查看 WAL 内容
sqlite3 app.db ".wal"

# 3. 强制 checkpoint (将 WAL 合并到主库)
sqlite3 app.db "PRAGMA wal_checkpoint(TRUNCATE)"

# 4. 提前备份 WAL 文件 (checkpoint 后会清空)
cp app.db-wal wal_backup_$(date +%Y%m%d_%H%M%S).wal

# 5. 使用 waldd 提取 WAL 中的记录
# https://github.com/mdegrazia/waldd
python waldd.py -w app.db-wal -d app.db -o recovered/
```

## 四、从页内 Freeblock 恢复

### 4.1 Freeblock 机制

```
B-tree 页内的 Freeblock:
- 当记录被删除时，Cell Pointer Array 缩小
- 被删除的 Cell 内容区域成为 Freeblock
- 页头中的 "First freeblock offset" 指向第一个 Freeblock
- Freeblock 以链表形式组织

Freeblock 结构 (在页内):
[offset_of_next_freeblock (2 bytes)] [size_of_this_freeblock (2 bytes)] [data...]
     0 = 最后一个 freeblock              不含前 4 bytes
```

### 4.2 提取 Freeblock 数据

```python
def parse_freeblocks(page_data):
    """从 B-tree 页中提取所有 Freeblock 的数据"""
    # 页头
    page_type = page_data[0]
    first_freeblock = struct.unpack('>H', page_data[1:3])[0]
    num_cells = struct.unpack('>H', page_data[3:5])[0]
    cell_content_start = struct.unpack('>H', page_data[5:7])[0]
    
    results = []
    offset = first_freeblock
    
    while offset > 0 and offset < len(page_data) - 4:
        next_offset = struct.unpack('>H', page_data[offset:offset+2])[0]
        freeblock_size = struct.unpack('>H', page_data[offset+2:offset+4])[0]
        
        # 提取 freeblock 中的数据
        data_start = offset + 4
        data_end = data_start + freeblock_size
        data = page_data[data_start:data_end]
        
        results.append({
            'offset': offset,
            'size': freeblock_size,
            'data': data,
            'readable': data.decode('ascii', errors='replace') if len(data) > 4 else ''
        })
        
        offset = next_offset
        if offset == 0:
            break
    
    return results
```

## 五、从 Unallocated Space 数据雕刻

类似于文件雕刻 (File Carving)，可以在整个 SQLite 文件中搜索记录的特征：

### 5.1 搜索已知字符串模式

```bash
# 在所有页中搜索特定模式
strings -n 10 app.db | grep -E "chat|message|@|http"

# 使用 hexdump 搜索
hexdump -C app.db | grep -B2 -A2 "keyword"

# 搜索 SQLite 记录特征 (Serial Types 序列)
# 在原始字节中寻找合法的 Serial Type 序列
```

### 5.2 记录级雕刻

```python
def carve_sqlite_records(db_data, table_schema):
    """
    在原始数据库字节中搜索匹配已知 Schema 的记录
    table_schema: [(column_name, expected_type), ...]
    """
    records = []
    i = 0
    while i < len(db_data) - 4:
        try:
            # 尝试从位置 i 解析一个合法的记录
            # 检查 serial types 是否匹配已知 schema
            offset = i
            header_size, offset = read_varint(db_data, offset)
            
            serial_types = []
            header_end = i + header_size
            while offset < header_end:
                st, offset = read_varint(db_data, offset)
                serial_types.append(st)
            
            # 检查 serial types 数量是否匹配
            if len(serial_types) == len(table_schema):
                values = read_values(db_data, offset, serial_types)
                records.append({
                    'offset': i,
                    'serial_types': serial_types,
                    'values': values
                })
            i += 1
        except:
            i += 1
            continue
    
    return records
```

## 六、恢复策略综合决策

```
数据库到手
├── WAL 文件存在?
│   ├── 是 → 先备份 WAL → 从 WAL 提取未 checkpoint 的记录
│   │        → 检查 WAL 中是否有已删除记录的历史版本
│   └── 否 → 继续
├── freelist_count > 0?
│   ├── 是 → 提取 Freelist 页 + 遍历所有空闲页
│   │        → Freeblock 残留数据提取
│   └── 否 → 继续
├── 使用 undark 自动恢复
├── 使用 sqlite3 .recover 命令
├── Record Carving 在未分配空间中搜索
└── 所有方法用尽 → 报告恢复结果
```

## 七、恢复的局限性

| 限制 | 说明 |
|---|---|
| **数据覆盖** | 新 INSERT 可能覆盖已删除的数据 |
| **VACUUM** | 彻底重建数据库，清除所有空闲页 |
| **Auto-Vacuum** | 自动回收空闲页，删除后立即清除 |
| **加密** | SQLCipher 等加密后，无法直接读取未分配空间 |
| **完整性** | 部分恢复的记录可能缺少列或为乱码 |
| **时间戳** | 无法恢复记录的删除时间 |

## 八、2025-2026 新一代恢复工具

### 8.1 chat4n6-sqlite-forensics (2026年3月)

开源 Rust 实现的零拷贝取证库，提供 **6 层恢复**，每层标记证据来源：

| 层 | 来源 | 恢复内容 | 标签 |
|---|---|---|---|
| 1 | 活跃 B-tree 页 | 当前记录 | `[LIVE]` |
| 2 | WAL 待处理帧 | 未提交的变更 | `[WAL-PENDING]` |
| 3 | WAL 历史帧 | 已 checkpoint 的修改/删除痕迹 | `[WAL-HISTORIC]` |
| 4 | Freelist 页 | 已删除记录（空间未重用） | `[FREELIST]` |
| 5 | FTS 影子表 | 全文搜索索引删除后的消息残留 | `[FTS-ONLY]` |
| 6 | 未分配空间雕刻 | 被覆盖页面的记录（置信度评分） | `[CARVED-UNALLOC]` / `[CARVED-DB]` |

```
chat4n6 的独特价值:
├── WAL-HISTORIC 层 — 发现被修改或删除前的记录版本（多数传统工具完全遗漏）
├── FTS-ONLY 层 — 从全文搜索影子表中恢复被删除的消息（此前未被充分利用）
├── CARVED-UNALLOC — 从被覆盖页雕刻记录并标注置信度
├── 每一条记录标注证据来源 → 法庭可审查
└── 生成分页 HTML 报告
```

### 8.2 ED SQLite Visualizer (Elusive Data, 2025)

可视化交互式 SQLite 取证工具：

| 功能 | 说明 |
|---|---|
| **WAL 时间线查看器** | 逐帧追踪数据库历史——何时写入、修改、删除 |
| **智能画布导航** | 100+ 表数据库的交互式 Schema 图 |
| **一键恢复** | WAL + Freelist + 未分配空间一站式恢复 |
| **SHA1 验证** | 内置哈希校验 |

### 8.3 HstEx v5.8 → v6.0 (Digital Detective)

- **v5.8**: 高级 SQLite 记录雕刻；新增 24 个浏览器版本支持
- **v6.0**: 改进的非结构化数据中 SQLite 记录检测算法（已删除/损坏/碎片化数据库）；私有浏览数据恢复；增强 Chromium 自动填充验证

### 8.4 RabbitHole v3 (CCL Solutions, 2026年5月)

直接在查看器内从 SQLite 数据库恢复已删除数据——无需脚本或外部工具，降低了分析门槛。

### 8.5 2025 年学术综述

发表于 ScienceDirect 的 2025 年综述将 SQLite 恢复技术系统分类为三种：

| 类型 | 方法 | 代表工具 |
|---|---|---|
| **元数据驱动** | 利用 SQLite 内部元数据结构（Freelist/页头） | undark |
| **雕刻驱动** | 在原始字节中搜索记录签名 | HstEx |
| **WAL 驱动** | 分析 WAL 帧中的未提交/历史变更 | WAL Parser |

核心结论：恢复率高度依赖场景，单一工具无法在所有删除上下文中最优。**组合使用元数据+雕刻+WAL 三种方法**获得最佳效果。

## 相关页面

- [[03-技术体系/03.6-数据库取证/SQLite存储机制|SQLite 存储机制]]
- [[03-技术体系/03.6-数据库取证/SQLite加密解密|SQLite 加密解密]]
- [[03-技术体系/03.6-数据库取证/SQLite应用数据结构|SQLite 应用数据结构]]
- [[03-技术体系/03.1-存储介质与文件系统/文件雕刻-Carving|文件雕刻]]
- [[03-技术体系/03.5-移动取证/Android/应用分析/程序数据|Android 程序数据]]
