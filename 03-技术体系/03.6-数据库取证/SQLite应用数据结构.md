---
tags: [技术体系, 数据库取证, SQLite, 应用分析]
category: 数据库取证
aliases: [SQLite App Data Structures, 数据库表结构]
related: [SQLite存储机制, SQLite删除恢复, SQLite加密解密, SQLite取证]
---

# SQLite 应用数据结构

以即时通讯、浏览器、系统应用为例，分析不同 App 的 SQLite 数据库表结构和取证方法。

## 一、即时通讯类

### 1.1 微信 (EnMicroMsg.db)

解密后的微信数据库核心表：

```sql
-- 消息表 (最重要的表)
CREATE TABLE message (
    msgId INTEGER PRIMARY KEY,       -- 消息ID (自增)
    msgSvrId INTEGER,                -- 服务端消息ID
    type INTEGER,                    -- 消息类型 (1=文本, 3=图片, 34=语音, 43=视频, 47=表情, 49=小程序...)
    status INTEGER,                  -- 消息状态 (2=已发送, 3=已接收, 4=已读)
    isSend INTEGER,                  -- 方向 (0=接收, 1=发送)
    isShowTimer INTEGER,
    createTime INTEGER,              -- 时间戳 (Unix 秒)
    talker TEXT,                     -- 对话者 (wxid_xxx 或 群聊@chatroom)
    content TEXT,                    -- ★ 消息内容 (文本、XML、JSON)
    imgPath TEXT,                    -- 图片本地路径
    reserved TEXT,                   -- 保留字段
    lvbuffer BLOB,                   -- 语音数据
    transContent TEXT,               -- 翻译内容
    transBrandWording TEXT,
    talkerId INTEGER,                -- 对话者ID
    bizChatId INTEGER,               -- 企业微信chat ID
    bizChatUserId INTEGER,
    msgSeq INTEGER,
    flag INTEGER
);

-- 联系人表
CREATE TABLE rcontact (
    username TEXT PRIMARY KEY,       -- 微信号/联系人ID
    alias TEXT,                      -- 备注名
    conRemark TEXT,                  -- 备注
    nickname TEXT,                   -- ★ 微信昵称
    pyInitial TEXT,                  -- 拼音首字母
    quanPin TEXT,                    -- 全拼
    type INTEGER,                    -- 联系人类型
    imgFlag INTEGER,
    lvbuffer BLOB,
    showHead INTEGER,
    domainList TEXT,
    chatroomFlag INTEGER,            -- 群聊标记
    deleteFlag INTEGER,              -- 删除标记 (1=已删除)
    contactType INTEGER
);

-- 群聊表
CREATE TABLE chatroom (
    chatroomname TEXT PRIMARY KEY,   -- 群聊ID (xxx@chatroom)
    addtime TEXT,                    -- 加入时间
    memberlist TEXT,                 -- 成员列表
    displayname TEXT,                -- 群名
    chatroomnick TEXT,               -- 群昵称
    roomflag INTEGER,
    chatroomowner TEXT,              -- 群主
    chatroomdata TEXT,
    isShowname INTEGER,
    chatroomdataflag INTEGER,
    modifytime TEXT,                 -- 最近修改时间
    chatroomnotice TEXT,             -- 群公告
    chatroomVersion INTEGER,
    chatroomnoticeEditor TEXT,
    chatroomnoticePublishTime TEXT,
    chatroomLocalVersion TEXT
);

-- 消息类型编码 (type 字段取值)
--  1: 文本消息
--  3: 图片
-- 34: 语音 (lvbuffer)
-- 42: 名片
-- 43: 视频
-- 47: 动画表情
-- 48: 位置
-- 49: 小程序/链接/文件/红包/转账 (content 为 XML)
-- 50: 音视频通话
-- 51: 系统提示 (状态通知)
-- 10000: 系统消息
-- 10002: 群系统消息

-- 关键取证查询
-- 最近50条消息
SELECT datetime(createTime, 'unixepoch'), 
       CASE isSend WHEN 1 THEN '发送' ELSE '接收' END as direction,
       type, talker, content 
FROM message 
ORDER BY createTime DESC LIMIT 50;

-- 与特定联系人的对话
SELECT datetime(createTime, 'unixepoch'), content 
FROM message 
WHERE talker = 'wxid_xxxxx' 
ORDER BY createTime;

-- 所有联系人
SELECT username, nickname, conRemark, alias, type, deleteFlag 
FROM rcontact 
WHERE deleteFlag = 0;

-- 群聊信息
SELECT chatroomname, displayname, memberlist, chatroomowner 
FROM chatroom 
ORDER BY modifytime DESC;
```

### 1.2 QQ

QQ 的数据库结构因版本差异较大：

```sql
-- QQ 典型表结构 (Android)
-- 消息表
CREATE TABLE TroopMemberInfo (
    troopUin TEXT,            -- 群号
    memberUin TEXT,           -- 成员QQ
    nick TEXT,                -- 群昵称
    card TEXT,                -- 群名片
    joinTime INTEGER,
    lastSpeakTime INTEGER,
    ...
);

-- 好友表
CREATE TABLE Friends (
    uin TEXT,                 -- QQ号
    name TEXT,                -- 备注
    nick TEXT,                -- 昵称
    ...
);

-- 最近会话
CREATE TABLE Recent (
    uin TEXT,                 -- 联系人/群号
    displayName TEXT,         -- 显示名
    lastMsgTime INTEGER,      -- 最后消息时间
    lastMsg TEXT,             -- 最后一条消息预览
    unreadCount INTEGER,      -- 未读数
    type INTEGER,             -- 0=好友, 1=群, 2=讨论组
    ...
);
```

### 1.3 WhatsApp (msgstore.db / ChatStorage.sqlite)

```sql
-- iOS WhatsApp
CREATE TABLE ZWAMESSAGE (
    Z_PK INTEGER PRIMARY KEY,
    ZCHATSESSION INTEGER,          -- 外键 → ZWACHATSESSION
    ZCHILDMESSAGES TEXT,           -- 引用消息
    ZFROMJID TEXT,                 -- ★ 发送者
    ZTOJID TEXT,                   -- ★ 接收者
    ZTEXT TEXT,                    -- 消息文本 (可能为空，富媒体另有字段)
    ZMESSAGEDATE INTEGER,          -- ★ 时间戳 (Cocoa Time, 2001-01-01)
    ZMESSAGESTATUS INTEGER,        -- 0=发送中, 1=已送达, 2=已发送, 3=已读, 5=草稿
    ZMEDIAITEM INTEGER,            -- 外键 → 媒体文件
    ZISFROMME INTEGER,             -- 0=接收, 1=发送
    ZMESSAGETYPE INTEGER           -- 消息类型
);

CREATE TABLE ZWACHATSESSION (
    Z_PK INTEGER PRIMARY KEY,
    ZCONTACTJID TEXT,              -- 对话者 JID
    ZPARTNERNAME TEXT,             -- 对方名字
    ZLASTMESSAGEDATE INTEGER,
    ZLASTMESSAGETEXT TEXT,         -- 最后一条消息预览
    ZSESSIONTYPE INTEGER,          -- 0=单聊, 1=群聊
    ZUNREADCOUNT INTEGER
);

-- Android WhatsApp (msgstore.db)
CREATE TABLE messages (
    _id INTEGER PRIMARY KEY,
    key_remote_jid TEXT,            -- 对话者 JID
    key_from_me INTEGER,            -- 0=接收, 1=发送
    data TEXT,                      -- 消息文本
    timestamp INTEGER,              -- Unix 毫秒
    media_url TEXT,
    media_mime_type TEXT,
    media_name TEXT,                -- 文件名
    media_size INTEGER,
    status INTEGER,                 -- 0=收到, 4=待发送, 5=已发送, 6=服务器已收, 13=已读
    received_timestamp INTEGER,
    ...
);
```

## 二、浏览器类

### 2.1 Chrome / Edge History

```sql
-- 浏览历史
CREATE TABLE urls (
    id INTEGER PRIMARY KEY,
    url TEXT,                       -- ★ URL
    title TEXT,                     -- ★ 页面标题
    visit_count INTEGER,            -- 访问次数
    typed_count INTEGER,            -- 手动输入次数
    last_visit_time INTEGER,        -- ★ 最后访问时间 (Chrome Time)
    hidden INTEGER
);

-- 每次访问的详细信息
CREATE TABLE visits (
    id INTEGER PRIMARY KEY,
    url INTEGER,                    -- 外键 → urls.id
    visit_time INTEGER,             -- ★ 访问时间
    from_visit INTEGER,             -- 来源页面
    transition INTEGER,             -- 转换类型 (链接/输入/书签/刷新...)
    segment_id INTEGER,
    visit_duration INTEGER          -- 停留时长 (微秒)
);

-- Downloads
CREATE TABLE downloads (
    id INTEGER PRIMARY KEY,
    current_path TEXT,              -- ★ 本地文件路径
    target_path TEXT,               -- 原始下载URL
    start_time INTEGER,             -- 开始时间
    end_time INTEGER,               -- 结束时间
    total_bytes INTEGER,
    mime_type TEXT,
    original_mime_type TEXT,
    site_url TEXT,                  -- 来源页面
    tab_url TEXT,
    tab_referrer_url TEXT,
    ...
);

-- 关键查询
-- 最近100条浏览记录
SELECT datetime(last_visit_time/1000000-11644473600, 'unixepoch') as visit_time,
       url, title, visit_count 
FROM urls 
ORDER BY last_visit_time DESC 
LIMIT 100;

-- 特定站点的访问历史
SELECT datetime(v.visit_time/1000000-11644473600, 'unixepoch'),
       u.url, u.title
FROM visits v 
JOIN urls u ON v.url = u.id
WHERE u.url LIKE '%example.com%'
ORDER BY v.visit_time DESC;

-- 下载记录
SELECT datetime(start_time/1000000-11644473600, 'unixepoch') as download_time,
       current_path, target_path, total_bytes, site_url
FROM downloads
ORDER BY start_time DESC;

-- Chrome Time ↔ Unix Time
-- Chrome Time = (Unix Time + 11644473600) × 1,000,000
-- Unix Time = (Chrome Time / 1,000,000) - 11644473600
```

### 2.2 Safari History (iOS/macOS)

```sql
-- Safari 浏览历史
CREATE TABLE history_items (
    id INTEGER PRIMARY KEY,
    url TEXT,
    domain_expansion TEXT,
    visit_count INTEGER,
    daily_visit_counts BLOB,        -- ★ NSKeyedArchiver 编码
    weekly_visit_counts BLOB,
    autocomplete_triggers BLOB,
    should_recompute_derived_visit_counts INTEGER,
    visit_count_score INTEGER
);

CREATE TABLE history_visits (
    id INTEGER PRIMARY KEY,
    history_item INTEGER,           -- 外键 → history_items.id
    visit_time REAL,                -- ★ Mac Absolute Time (2001-01-01, 秒.小数)
    title TEXT,
    load_successful INTEGER,
    originator INTEGER,
    redirect_source INTEGER,
    ...
);

-- 查询
SELECT datetime(hv.visit_time + 978307200, 'unixepoch') as visit_time,
       hi.url, hv.title
FROM history_visits hv
JOIN history_items hi ON hv.history_item = hi.id
ORDER BY hv.visit_time DESC
LIMIT 100;
```

### 2.3 Firefox Places (places.sqlite)

```sql
CREATE TABLE moz_places (
    id INTEGER PRIMARY KEY,
    url TEXT,
    title TEXT,
    visit_count INTEGER,
    last_visit_date INTEGER,        -- PRTime (Unix 微秒)
    ...
);

CREATE TABLE moz_historyvisits (
    id INTEGER PRIMARY KEY,
    place_id INTEGER,               -- → moz_places.id
    visit_date INTEGER,             -- PRTime (Unix 微秒)
    visit_type INTEGER,             -- 1=TRANSITION_LINK, 2=TRANSITION_TYPED...
    ...
);

-- 查询
SELECT datetime(visit_date/1000000, 'unixepoch'), url, title
FROM moz_historyvisits v
JOIN moz_places p ON v.place_id = p.id
ORDER BY visit_date DESC
LIMIT 100;
```

## 三、系统应用类

### 3.1 iOS 短信 (sms.db)

```sql
CREATE TABLE message (
    ROWID INTEGER PRIMARY KEY,
    guid TEXT UNIQUE,               -- 消息GUID
    text TEXT,                      -- ★ 消息内容 (也可能为空，附件类型)
    handle_id INTEGER,              -- → handle.ROWID (联系号码)
    subject TEXT,                   -- 主题
    country TEXT,                   -- 国家代码
    date INTEGER,                   -- ★ 时间戳 (Cocoa Time, 2001-01-01)
    date_read INTEGER,
    date_delivered INTEGER,
    is_from_me INTEGER,             -- 0=接收, 1=发送
    is_read INTEGER,
    cache_has_attachments INTEGER,
    service TEXT,                   -- iMessage / SMS
    message_summary_info TEXT,      -- 消息摘要
    associated_message_guid TEXT,   -- 关联消息 (回复/转发)
    ...
);

CREATE TABLE handle (
    ROWID INTEGER PRIMARY KEY,
    id TEXT,                        -- ★ 电话号码或 email
    country TEXT,
    service TEXT,
    ...
);

CREATE TABLE attachment (
    ROWID INTEGER PRIMARY KEY,
    guid TEXT,
    mime_type TEXT,                 -- 文件类型
    transfer_name TEXT,             -- ★ 文件名
    total_bytes INTEGER,            -- 文件大小
    ...
);

-- 关键查询
-- 指定对话的完整历史
SELECT datetime(m.date + 978307200, 'unixepoch') as msg_time,
       CASE m.is_from_me WHEN 1 THEN '→' ELSE '←' END as dir,
       m.text, a.transfer_name
FROM message m
LEFT JOIN handle h ON m.handle_id = h.ROWID
LEFT JOIN message_attachment_join maj ON m.ROWID = maj.message_id
LEFT JOIN attachment a ON maj.attachment_id = a.ROWID
WHERE h.id = '+8613800001234'
ORDER BY m.date DESC
LIMIT 50;
```

### 3.2 Android 短信/彩信 (mmssms.db)

```sql
-- 短信
CREATE TABLE sms (
    _id INTEGER PRIMARY KEY,
    thread_id INTEGER,              -- 会话ID
    address TEXT,                   -- ★ 号码
    person INTEGER,                 -- 联系人ID
    date INTEGER,                   -- ★ 时间戳 (Unix 毫秒)
    date_sent INTEGER,
    protocol INTEGER,
    read INTEGER,
    status INTEGER,                 -- -1=接收, 32=草稿, 64=发送中
    type INTEGER,                   -- 1=收件箱, 2=发件箱, 3=草稿
    body TEXT,                      -- ★ 短信内容
    service_center TEXT,
    ...
);

-- 彩信
CREATE TABLE pdu (
    _id INTEGER PRIMARY KEY,
    thread_id INTEGER,
    date INTEGER,                   -- Unix 秒
    msg_box INTEGER,                -- 1=收件, 2=发件
    m_size INTEGER,
    text TEXT,                      -- 文字部分
    ...
);

-- 彩信附件
CREATE TABLE part (
    _id INTEGER PRIMARY KEY,
    mid INTEGER,                    -- → pdu._id
    ct TEXT,                        -- Content-Type
    _data TEXT,                     -- 文件路径
    text TEXT,
    ...
);
```

### 3.3 iOS 通话记录 (CallHistory.storedata / CallHistoryDB)

```sql
-- iOS
CREATE TABLE ZCALLRECORD (
    Z_PK INTEGER PRIMARY KEY,
    ZADDRESS TEXT,                  -- ★ 号码
    ZDATE INTEGER,                  -- ★ 时间 (Cocoa Time)
    ZDURATION REAL,                 -- ★ 通话时长 (秒)
    ZORIGINATED INTEGER,            -- 0=来电, 1=去电
    ZANSWERED INTEGER,              -- 是否接听
    ZCALL_CATEGORY INTEGER,         -- 类型 (FaceTime Audio/视频/普通)
    ZSERVICE_PROVIDER TEXT,
    ZFACE_TIME_DATA INTEGER,
    ...
);

-- Android 通话记录 (contacts2.db / calllog.db)
CREATE TABLE calls (
    _id INTEGER PRIMARY KEY,
    number TEXT,                    -- ★ 号码
    date INTEGER,                   -- ★ 时间 (Unix 毫秒)
    duration INTEGER,               -- ★ 通话时长 (秒)
    type INTEGER,                   -- 1=来电, 2=去电, 3=未接
    new INTEGER,                    -- 0=已读, 1=新
    name TEXT,                      -- 联系人名
    numbertype INTEGER,
    numberlabel TEXT,
    countryiso TEXT,
    geocoded_location TEXT,
    ...
);
```

## 四、App 数据结构逆向方法

### 4.1 从未知 App 的数据库中探索 Schema

```sql
-- 1. 列出所有表
SELECT name, type FROM sqlite_master WHERE type='table' ORDER BY name;

-- 2. 查看每个表的结构
SELECT sql FROM sqlite_master WHERE name='target_table';

-- 3. 查看表的完整列信息
PRAGMA table_info(target_table);

-- 4. 查看索引 (可以发现隐式排序规则)
SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name='target_table';

-- 5. 查看外键关系
PRAGMA foreign_key_list(target_table);

-- 6. 采样查看数据
SELECT * FROM target_table LIMIT 5;

-- 7. 统计每列的不同值 (找出枚举类字段)
SELECT DISTINCT status_column, COUNT(*) FROM target_table GROUP BY status_column;
```

### 4.2 从 APK/IPA 确定 Schema

```bash
# Android: 反编译 APK
jadx app.apk -d source
grep -r "CREATE TABLE\|SQLiteOpenHelper\|getWritableDatabase\|execSQL" source/

# iOS: 反编译 IPA (越狱/Mac)
# 从 .app 内的可执行文件中搜索 SQL 字符串
strings Payload/App.app/App | grep -i "CREATE TABLE\|INSERT INTO\|SELECT"
```

## 五、常用取证查询模板

```sql
-- 通用时间范围查询
SELECT * FROM <table> 
WHERE <timestamp_col> BETWEEN <start_ts> AND <end_ts>
ORDER BY <timestamp_col> DESC;

-- 全文搜索 (如果启用了 FTS)
SELECT * FROM <fts_table> 
WHERE <fts_table> MATCH '<keyword>';

-- 统计每日记录数 (发现异常高峰)
SELECT date(<timestamp_col>/1000, 'unixepoch') as day, COUNT(*) as count
FROM <table>
GROUP BY day
ORDER BY day;

-- 查找已删除标记的记录
SELECT * FROM <table> WHERE <delete_flag_col> = 1;
```

## 相关页面

- [[03-技术体系/03.6-数据库取证/SQLite存储机制|SQLite 存储机制]]
- [[03-技术体系/03.6-数据库取证/SQLite删除恢复|SQLite 删除恢复]]
- [[03-技术体系/03.6-数据库取证/SQLite加密解密|SQLite 加密解密]]
- [[03-技术体系/03.5-移动取证/Android/应用分析/手机应用数据结构|Android 应用数据结构]]
- [[03-技术体系/03.5-移动取证/iOS/应用分析/苹果应用数据结构|iOS 应用数据结构]]
- [[03-技术体系/03.6-数据库取证/数据库日志分析|数据库日志分析]]
