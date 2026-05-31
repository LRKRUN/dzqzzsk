---
title: iOS取证常见错误与陷阱
type: 竞赛实战
domain: mobile-forensics
competition: 美亚杯2025资格赛
created: 2026-05-29
tags:
  - iOS
  - 美亚杯
  - 错误分析
  - 复盘
  - CTF
---

# iOS取证常见错误与陷阱

> 来源：2025美亚杯资格赛 Q1-Q76 实际做题复盘，核对官方答案钥匙后总结

---

## 一、时区陷阱（最高频错误，涉及 Q27/Q44/Q76）

### 问题本质

iOS 内部存储的时间戳全部是 **UTC 标准时间**，但比赛题目经常要求以 **GMT+8** 作答。

### 三种时间戳格式

| 来源 | 基准点 | 转 Unix Epoch | 示例 |
|------|--------|---------------|------|
| Cocoa/CoreData (`ZDATECREATED`等) | 2001-01-01 00:00:00 UTC | `+ 978307200` | `766545003` |
| Unix 毫秒 (文件名中) | 1970-01-01 00:00:00 UTC | `/ 1000` | `1744790959352` |
| Unix 微秒 (POE creationTime) | 1970-01-01 00:00:00 UTC | `/ 1000000` | `1744782606792741` |

### 时区转换规则

```
# Cocoa → Unix → UTC → GMT+8
cocoa_ts = 766545003
unix_ts = cocoa_ts + 978307200
utc_dt = datetime.datetime.utcfromtimestamp(unix_ts)  # 2025-04-17 01:10:03 UTC
gmt8_dt = utc_dt + datetime.timedelta(hours=8)          # 2025-04-17 09:10:03 GMT+8
```

### Python plistlib 陷阱

`plistlib.load()` 读取 NSDate 时使用 `datetime.datetime(2001,1,1) + timedelta(seconds=v)`，返回**无时区信息的 naive datetime**，语义上等于 UTC。**不要用 `.fromtimestamp()` 因为它会加本地时区。**

```python
# 正确做法：手动指定为 UTC
dt = datetime.datetime(2001, 1, 1) + datetime.timedelta(seconds=cocoa_ts)
# dt 此时是 UTC naive datetime，要转 GMT+8 就 +8h
```

### 实际踩坑案例

| 题目 | 数据原始值 | 错误答案 | 正确答案 |
|------|-----------|----------|----------|
| Q27 | JoinedByUserAt 11:29:23 (plist) | 11:29:23 | **19:29:23** |
| Q76 | ds-app-install-date 03:50:47 (plist str) | 03:50:47 | **11:50:47** |

教训：**任何涉及时间的题目，先确认时间戳的原始时区，再根据题目要求的时区做转换。**

---

## 二、题目图片张冠李戴（涉及 Q63/Q65/Q66）

### 问题本质

一个手机里有多张照片，题目针对的是特定文件名，不是"随便一张照片"。

### 实际案例

LEUNG_YL 题目中：
- Q63 问 **IMG_0021.HEIC** 的相机型号
- Q64 问 **IMG_0005.JPG** 的 GPS
- Q65 问 **IMG_0022.JPG** 的拍摄方向
- Q66 问 **IMG_0022.JPG** 的创建时间

错误做法：提取了第一张照片 IMG_0005.JPG 的属性后，把后续问题也套在同一张照片上。

### 正确做法

```sql
-- 每次查询都指定具体的文件名，不要假设
SELECT a.ZORIENTATION, a.ZDATECREATED
FROM ZASSET a
WHERE a.ZFILENAME = 'IMG_0022.JPG';  -- 每道题替换文件名
```

---

## 三、EXIF 方向 vs 视觉方向（涉及 Q65）

### 问题

IMG_0022.JPG 的 `ZORIENTATION = 6`（顺时针旋转90度），但答案钥匙选"不旋转"。

### 原因

iOS 照片的方向元数据描述的是摄像头传感器的物理方向。iPhone 拍照时，系统会自动纠正显示方向。所以：
- 数据库 `ZORIENTATION = 6` → 指传感器数据需顺时针90度才能正确显示
- 在 iOS Photos 中查看时已经自动纠正，视觉上是"正常"的
- 取证工具 FireEye 可能展示的是纠正后的视图

### 教训

当数据库值与答案钥匙冲突时：
1. 不要急于认定答案钥匙有错
2. 检查是否有"显示方向 vs 元数据方向"的差异
3. 题目如果是选择题，优先看选项是否匹配其中一种解读

---

## 四、答非所问 — 审题错误（涉及 Q48/Q55/Q69）

### 案例 1：Q48 — WeChat 昵称 vs 视频号

- 题目问：该 WeChat ID 关注了多少个**「视频号」**
- 我答了：WeChat 昵称是 Duncan Fung
- 原因：从 group.plist 提取了昵称后，以为 Q48 问名称，没仔细看"视频号"三个字

### 案例 2：Q55 — 邀请链接 vs 图标哈希

- 题目问：社群**群组图案的哈希值（SHA256格式）**
- 我答了：`https://chat.whatsapp.com/KmdkHXBn0fN1hHeEdyanz7`（邀请链接）
- 原因：在消息里找到了 WhatsApp 邀请链接，以为就是这个

### 案例 3：Q69 — PDF 文件名 vs PDF 内容

- 题目问：PDF 的**内容**是什么
- 我答了：`mission_money.pdf`（文件名）
- 答案：`0xe36D4bCf0132B8Dc7317C2Fb9bfa1845629F6638`（钱包地址，PDF打开是白的，Ctrl+A全选才能看到）

### 教训

**必须逐字阅读题目中的关键词**，特别关注：
- "名称" vs "内容" vs "哈希值"
- "视频号" vs "昵称" vs "ID"
- "文件" vs "文件内容"
- "群组图案" vs "群组链接"

---

## 五、Bundle ID 与 App 名称映射（涉及 Q35）

### 问题

`ZIMPORTEDBYBUNDLEIDENTIFIER = com.uazoo.ssc` → 这个 Bundle ID 对应的 App 名称是 **Discreet**，不是 Safari。

### 怎么查 Bundle ID → App 名称

1. **Manifest.db_DEC** 的 `ZMANIFEST` 表（如果有数据）
2. **应用目录名**：`com.uazoo.ssc` 文件夹下的 `Documents/` 里有 `DiscreetCameraApp_xxx.png`
3. **info.plist**：应用目录下的 `Info.plist` 或 `iTunesMetadata.plist` 有 `CFBundleDisplayName`

```python
# 方法：从文件名反推应用名
app_path = 'FUNG_CC/var/mobile/Applications/com.uazoo.ssc/Documents/'
files = os.listdir(app_path)
# -> ['DiscreetCameraApp_1744790959352.png', ...]
# 文件名前缀 "DiscreetCameraApp" → App 名称 = Discreet ✓
```

### 教训

不要凭 Bundle ID 猜测应用名。必须交叉验证：目录名 + Documents 内容 + plist。

---

## 六、数据提取半途而废（涉及 Q34/Q36-Q37/Q43-Q46）

### 典型模式

```
第一步：定位到数据库路径 ✓
第二步：确定表和列名 ✓
第三步：写 "Need specific query content" ← 停在这里！
第四步：实际执行查询 ✗ ← 没做
```

### 实际案例

| 题目 | 停在哪里 | 应该做什么 |
|------|---------|-----------|
| Q34 | "check Manifest.db for matching filenames" | 列出 Files 目录 → 比对 Photos.sqlite ZASSET |
| Q36-Q37 | 只查到 Bundle ID | 进入 App Documents 目录找原文件 |
| Q43-Q46 | "Database: apollo_db.sqlite" | 执行 SQL 查询 records 表 |

### 教训

**标记完成前，确认每个答案都有具体的值（文字/数字/时间），不能是"待查"或"需要进一步分析"。**

---

## 七、WhatsApp 消息类型统计陷阱（涉及 Q57/Q72）

### Q57：投票总数

错误：统计了 ZWAMESSAGE 中所有 `ZMESSAGETYPE IN (38, 46, 55, 59, 63)` → 62条
正确：只有 type=46 的才是投票消息 → 15条

WhatsApp 的 poll 相关 type：
- 38/55/59/63：可能是投票结果、选项更新等辅助消息
- **46**：才是投票创建消息

### Q72：通话记录数

错误：`SELECT COUNT(*) FROM ZWAMESSAGE WHERE ZMESSAGETYPE IN (10,11,14,15)` → 57条
正确（FireEye显示）：7条

WhatsApp 每条通话会产生多条 ZWAMESSAGE 记录（发起、接听、挂断、持续时长等），FireEye 按"通话会话"去重。

```python
# 通话记录更准确的计数方式可能是
# 按 ZMESSAGEDATE 聚类去重，或检查 ZWACALLINTERACTION 表
```

### 教训

WhatsApp message type 分类需要精确理解。不确定时，用 FireEye/ALEAPP 等工具交叉验证。

---

## 八、AirDrop 数据查询（涉及 Q32-Q33）

### 正确 SQL

```sql
-- AirDrop 共享的照片（接收方）
SELECT Z_PK, ZFILENAME, ZLASTSHAREDDATE
FROM ZASSET
WHERE ZLASTSHAREDDATE IS NOT NULL;

-- AirDrop 详细信息在 CoreDuet People 数据库
-- /var/mobile/Library/CoreDuet/People/interactionC.db
SELECT Z_PK, ZBUNDLEID, ZTARGETBUNDLEID
FROM ZINTERACTIONS
WHERE ZTARGETBUNDLEID IS NOT NULL;
```

### ZIMPORTEDBYBUNDLEIDENTIFIER 的含义

| Bundle ID | 含义 |
|-----------|------|
| `com.apple.sharingd` | AirDrop 接收 |
| `com.apple.mobilesafari` | Safari 下载 |
| `com.infltr.app` | Infltr 拍摄 |
| `com.uazoo.ssc` | Discreet 拍摄 |
| `com.apple.DocumentsApp` | 文件 App 保存 |

---

## 九、WeChat 取证关键路径（涉及 Q47-Q48）

### WeChat ID 和昵称

```
group.plist:
  wechat_group_se_username → wxid_c9xyspglub7512
  wechat_group_se_nickname → Duncan Fung
```

### 视频号数据

```
路径: Documents/{md5}/finder/db/finder_main.db
表: finderContactTable3
关键字段: followState (1=已关注, 0=未关注)
统计: SELECT COUNT(*) FROM finderContactTable3 WHERE followState=1
```

### 教训

WeChat 的数据分布在多个文件和表中：
- `group.plist` → 账户信息
- `finder_main.db` → 视频号
- `sns.db` → 朋友圈
- `message_*.db` → 聊天记录（加密）

---

## 十、POE AI 应用取证（涉及 Q43-Q46）

### 数据库位置

```
com.quora.app.Experts/Documents/apollo_db.sqlite
```

### 表结构

```sql
-- records 表：key-value JSON 存储
SELECT key, record FROM records
WHERE record LIKE '%chat_input%';     -- 查询历史
WHERE key LIKE 'Bot:%';               -- 机器人信息
WHERE key LIKE 'PoeUser:%';           -- 用户信息
WHERE record LIKE '%"text"%';         -- 消息内容
```

### 时间戳格式

POE 使用 **微秒级 Unix 时间戳**：
```python
creationTime = 1744782606792741  # 微秒
unix_seconds = creationTime / 1_000_000
# -> 1744782606.79 → 2025-04-16 05:50:06 UTC → 13:50:06 GMT+8
```

---

## 总结：CTF 做题流程检查清单

```
□ 1. 读题：圈出题目关键词（问什么、什么文件/对象、什么格式）
□ 2. 定位：找到正确的数据库/plist/文件路径
□ 3. 查询：执行 SQL/解析 plist，获取原始值
□ 4. 转换：时区转换、数据格式转换（Cocoa→GMT+8等）
□ 5. 验证：得到具体的文字/数字/时间，不是"Need query"
□ 6. 交叉：有疑问时用其他数据源交叉验证
□ 7. 审题复核：答案是否直接回应了题目关键词
```

---

**相关文件：**
- [[美亚杯2025解题方法论借鉴]] — 从答案钥匙作者学到的工具策略和解题套路
- [[取证竞赛索引]] — 美亚杯整体介绍和准备策略
- [[iOS取证基础]] — iOS 文件系统和关键数据库详解
- [[苹果应用数据结构]] — plist/CoreData/NSKeyedArchiver 解析
