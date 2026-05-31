---
tags: [技术体系, 操作系统, macOS, 应用取证, Safari, Chrome, Mail, Messages]
category: 操作系统取证
aliases: [macOS App Forensics, macOS应用, 浏览器取证, 邮件取证]
related: [macOS取证框架, macOS特定痕迹深度指南, macOS日志体系深度指南]
---

# macOS 应用分析深度指南

覆盖 macOS 核心应用取证：Safari 浏览器、Chrome/Chromium 浏览器、Mail.app、Messages (iMessage)、Notes、FaceTime、Terminal、Preview/QuickLook、Finder、应用沙盒容器、屏幕录制痕迹。

---

## 一、Safari 浏览器取证

### 1.1 核心数据库路径

```
~/Library/Safari/
├── History.db                  # ★ 浏览历史 (SQLite)
├── History.db-wal              # WAL 文件（可能含已删除记录）
├── Bookmarks.plist             # ★ 书签
├── Downloads.plist             # ★ 下载历史
├── LastSession.plist           # ★ 上次会话打开的标签页
├── TopSites.plist              # 常用网站
├── UserNotificationPermissions.plist  # 通知权限
├── CloudTabs.db                # iCloud 同步的标签页
├── LocalStorage/               # 本地存储
│   └── file__0.localstorage    # HTML5 本地存储数据
├── Databases/                  # IndexedDB 数据库
└── Extensions/                 # Safari 扩展
```

### 1.2 History.db 分析

```sql
-- 浏览历史（含访问次数和时间）
SELECT 
    datetime(hv.visit_time + 978307200, 'unixepoch') as VisitTime,
    hi.url as URL,
    hv.title as Title,
    hv.visit_count as VisitCount
FROM history_visits hv
JOIN history_items hi ON hv.history_item = hi.id
ORDER BY hv.visit_time DESC;

-- 最近访问
SELECT 
    datetime(visit_time + 978307200, 'unixepoch') as LastVisit,
    url, title, visit_count
FROM history_items hi
JOIN history_visits hv ON hi.id = hv.history_item
ORDER BY visit_time DESC LIMIT 100;
```

### 1.3 Downloads.plist

```bash
plutil -p ~/Library/Safari/Downloads.plist
# DownloadEntryURL — 下载 URL
# DownloadEntryPath — 保存路径
# DownloadEntryProgressTotalToLoad — 文件大小
# DownloadEntryDateAddedKey — 添加日期
```

### 1.4 LastSession.plist（会话恢复）

```bash
# 查看上次会话中打开的标签页列表
plutil -p ~/Library/Safari/LastSession.plist | grep -i "url\|title"

# SessionState → TabURLs → 每个标签页的 URL 和标题
```

### 1.5 Cookies

```bash
# Safari cookies 格式: binary cookies (不是 SQLite)
# 路径: ~/Library/Containers/com.apple.Safari/Data/Library/Cookies/
# 解析工具:
python -c "
import BinaryCookieReader
cookies = BinaryCookieReader.parse('Cookies.binarycookies')
for c in cookies:
    print(f'{c.domain}: {c.name}={c.value}')
"
```

### 1.6 AutoFill / 密码

```
~/Library/Safari/
├── Form Values          # 表单自动填充
├── LastUserAction.plist # 最后用户操作时间
└── UserActivity.db      # 用户活动（Safari 11+）
```

---

## 二、Chrome / Chromium / Edge 浏览器取证

### 2.1 数据路径

| 浏览器 | Profile 路径 |
|--------|------------|
| Chrome | `~/Library/Application Support/Google/Chrome/Default/` |
| Edge | `~/Library/Application Support/Microsoft Edge/Default/` |
| Brave | `~/Library/Application Support/BraveSoftware/Brave-Browser/Default/` |
| Opera | `~/Library/Application Support/com.operasoftware.Opera/` |
| Vivaldi | `~/Library/Application Support/Vivaldi/Default/` |

### 2.2 核心 SQLite 数据库

```bash
# 浏览历史
History                   # visits 表 + urls 表
History-wal               # ★ WAL 中可能含已删除记录

# Cookie (加密存储)
Cookies                   # 通过 macOS Keychain 加密
# 提取: HackBrowserData -b chrome -m cookies

# 登录凭证
Login Data                # 通过 Keychain 加密
# 提取: HackBrowserData -b chrome -m passwords

# 其他
Web Data                  # 自动填充、信用卡
Preferences               # 设置 (JSON, 非 SQLite)
Bookmarks                 # 书签 (JSON)
Extensions/               # 扩展
Local Storage/            # HTML5 本地存储
IndexedDB/                # IndexedDB
```

### 2.3 History 时间转换

```sql
-- Chrome 使用 WebKit 时间戳 (1601-01-01 epoch, microseconds)
SELECT 
    datetime(last_visit_time / 1000000 - 11644473600, 'unixepoch') as Time,
    url, title, visit_count
FROM urls
ORDER BY last_visit_time DESC;
```

### 2.4 HackBrowserData — 多浏览器解密

```bash
# 解密密码、Cookie、书签、历史
# https://github.com/moond4rk/HackBrowserData
./hack-browser-data -b all -m all -d ~/browser_dump/
# 支持: Chrome/Edge/Brave/Opera/Vivaldi/Arc/Chromium/... + Firefox + Safari
```

---

## 三、Mail.app 邮件取证

### 3.1 核心数据路径

```
~/Library/Mail/
├── V*/                           # 版本号子目录 (V8/V9/V10)
│   └── MailData/
│       ├── Envelope Index        # ★ 邮件索引 (SQLite — 最高取证价值)
│       ├── Envelope Index-wal    # WAL (可能含已删除邮件)
│       ├── Envelope Index-shm    # 共享内存
│       ├── Accounts.plist        # 邮件账户配置
│       ├── Signatures/           # 邮件签名
│       └── RulesActiveState.plist # 邮件规则
└── Mailboxes/                    # 邮件存储
    ├── Inbox.mbox/
    ├── Sent Messages.mbox/
    └── ...
```

### 3.2 Envelope Index 分析

```sql
-- 查询所有邮件（含已读状态、发送者、接收者）
SELECT 
    datetime(date_received + 978307200, 'unixepoch') as ReceiveDate,
    datetime(date_sent + 978307200, 'unixepoch') as SentDate,
    sender as Sender,
    subject as Subject,
    summary as Preview,
    read as IsRead,
    flagged as IsFlagged,
    mailbox_name as Mailbox
FROM messages
ORDER BY date_received DESC
LIMIT 50;

-- 按发件人聚合
SELECT sender, COUNT(*) as Count 
FROM messages 
GROUP BY sender ORDER BY Count DESC;
```

### 3.3 .emlx 邮件格式

Mail.app 使用 `.emlx`（EmlxPart）格式存储邮件内容：

```
~/Library/Mail/V*/Mailboxes/
├── INBOX.mbox/
│   └── 0001.1.emlx          # 邮件体 (RFC 2822 格式 + 头部)
│   └── Attachments/         # 附件存储
└── Sent Messages.mbox/
```

```bash
# 搜索邮件内容（grep .emlx 文件）
grep -r "keyword" ~/Library/Mail/V*/Mailboxes/

# 提取附件
find ~/Library/Mail/V*/Mailboxes/ -name "Attachments" -exec ls -la {} \;
```

---

## 四、Messages (iMessage) 取证

### 4.1 数据库结构

```
~/Library/Messages/
├── chat.db                    # ★ 消息数据库 (SQLite)
├── chat.db-wal                # WAL (可能含已删除消息)
├── chat.db-shm                # 共享内存
├── Attachments/               # 附件存储（按 GUID 文件名的子目录）
└── Archived/                  # 归档旧消息
```

### 4.2 chat.db 表结构

```sql
-- 表: message — 消息主体
-- 表: chat — 会话
-- 表: chat_message_join — 消息-会话关联
-- 表: handle — 联系人的电话号码/Apple ID
-- 表: attachment — 附件元数据

-- 查询最近消息
SELECT 
    datetime(m.date/1000000000 + 978307200, 'unixepoch') as Time,
    h.id as Contact,
    m.text as Message,
    m.is_from_me as Sent,
    m.is_read as Read,
    m.associated_message_type as ReplyType
FROM message m
JOIN chat_message_join cmj ON m.ROWID = cmj.message_id
JOIN chat c ON cmj.chat_id = c.ROWID
LEFT JOIN handle h ON m.handle_id = h.ROWID
ORDER BY m.date DESC
LIMIT 50;
```

时间戳说明：iMessage 使用 Cocoa 时间戳（秒）+ 纳秒部分拼接在 `date` 字段的毫秒/微秒位中。转换时直接除以 1e9。

### 4.3 附件提取

```sql
-- 查询附件列表
SELECT 
    datetime(created_date + 978307200, 'unixepoch') as CreatedDate,
    filename as Filename,
    mime_type as MIMEType,
    total_bytes as Size,
    transfer_name as OriginalName
FROM attachment
ORDER BY created_date DESC;

-- 附件路径规则:
-- ~/Library/Messages/Attachments/<first_two_hex>/<GUID>/<filename>
```

### 4.4 已删除消息恢复

```bash
# chat.db-wal 中可能含已删除消息 → 使用 WAL 工具恢复
# 或通过 mac_apt 自动处理
mac_apt --plugin IMESSAGE -i /path/to/image
```

---

## 五、Notes 备忘录取证

### 5.1 数据库结构

```
~/Library/Group Containers/group.com.apple.notes/
├── NoteStore.sqlite            # ★ 笔记数据库
├── NoteStore.sqlite-wal        # WAL
└── Media/                      # 嵌入的媒体文件
```

### 5.2 NoteStore 查询

```sql
-- 查询所有笔记
SELECT 
    datetime(ZCREATIONDATE + 978307200, 'unixepoch') as Created,
    datetime(ZMODIFICATIONDATE + 978307200, 'unixepoch') as Modified,
    ZTITLE1 as Title,
    ZSNIPPET as Preview,
    ZFOLDER as Folder,
    ZISPINNED as Pinned,
    ZISLOCKED as Locked
FROM ZICCLOUDSYNCINGOBJECT
WHERE ZTITLE1 IS NOT NULL
ORDER BY ZMODIFICATIONDATE DESC;

-- 笔记内容在 ZICNOTEDATA.ZDATA 字段中 (二进制或 Gzip 压缩)
```

### 5.3 CloudKit 同步残留

Notes 使用 CloudKit 同步，删除笔记可能在本地或 iCloud 端残留：

```
~/Library/Mobile Documents/  (iCloud Drive 同步根)
└── com~apple~Notes/
```

---

## 六、FaceTime / Phone 通话

### 6.1 通话历史

```
~/Library/Application Support/com.apple.TelephonyUtilities/
├── CallHistoryDB                          # ★ FaceTime 通话历史 (SQLite)
└── CallHistory.storedata                  # 旧版格式
```

```sql
-- 查询通话记录
SELECT 
    datetime(ZDATE + 978307200, 'unixepoch') as Time,
    ZADDRESS as Contact,
    ZDURATION as Duration_Seconds,
    ZCALLTYPE as CallType,      -- 1=呼出, 2=呼入, 3=未接
    ZSERVICE_PROVIDER as Service -- com.apple.FaceTime
FROM ZCALLRECORD
ORDER BY ZDATE DESC;
```

---

## 七、Terminal 与 Shell 取证

### 7.1 Shell 历史

```bash
# macOS 默认 shell 从 bash 变更为 zsh (macOS Catalina+)
~/.zsh_history               # ★ Zsh 历史
~/.bash_history              # Bash 历史 (用户之前使用)
~/.zsh_sessions/             # Zsh 会话恢复
~/.bash_sessions/            # Bash 会话恢复
```

**取证注意**：
- `zsh_history` 包含命令执行的 Unix 时间戳（`: 1717300000:0;command` 格式）
- macOS Terminal.app 还保留 `.zsh_sessions/` 中的会话快照

```bash
# 解析 Zsh 历史 (含时间戳)
cat ~/.zsh_history | while IFS= read -r line; do
    if [[ $line == :* ]]; then
        ts=$(echo "$line" | cut -d: -f2)
        cmd=$(echo "$line" | cut -d';' -f2-)
        echo "$(date -r $ts): $cmd"
    fi
done
```

### 7.2 Terminal.app 状态

```
~/Library/Preferences/com.apple.Terminal.plist    # 终端设置
~/Library/Saved Application State/com.apple.Terminal.savedState/  # 窗口/标签页恢复状态
```

### 7.3 SSH 痕迹

```
~/.ssh/
├── known_hosts               # 连接过的服务器
├── authorized_keys           # 已授权的公钥
├── id_rsa / id_ed25519       # 用户私钥（加密存储在磁盘）
└── config                    # SSH 配置（自定义主机名/端口/用户名）
```

---

## 八、Preview / QuickLook / Finder

### 8.1 Preview 最近文档

```bash
# Preview 的最近文档列表
plutil -p ~/Library/Preferences/com.apple.Preview.plist | grep -i "recent\|file"
```

### 8.2 QuickLook 缓存

```
~/Library/Caches/com.apple.quicklookd sandbox/
└── thumbnails/               # QuickLook 缩略图缓存（含已删除文件的缩略图）
```

### 8.3 Finder 痕迹

| 痕迹 | 位置 |
|------|------|
| FXRecentFolders | `com.apple.finder.plist` → FXRecentFolders 数组 |
| 侧边栏收藏 | `com.apple.sidebarlists.plist` |
| 桌面位置 | `com.apple.finder.plist` → FXDesktopVolumePositions |
| 最近标签 | `com.apple.finder.plist` → FXRecentTags |
| Finder 搜索 | `com.apple.finder.plist` → FXSearchCriteria |

---

## 九、应用沙盒容器

### 9.1 沙盒目录结构

```
~/Library/Containers/<BundleID>/       # 每个沙盒应用的私人容器
├── Data/
│   ├── Library/
│   │   ├── Application Support/
│   │   ├── Caches/
│   │   ├── Preferences/              # 应用自己的偏好
│   │   └── Saved Application State/
│   └── Documents/                    # 应用文档
└── .com.apple.containermanagement/
    └── metadata.plist                # 容器元数据

~/Library/Group Containers/<GroupID>/  # App Group 共享容器 (多应用共享)
```

### 9.2 列出所有沙盒应用

```bash
ls ~/Library/Containers/
# Microsoft Word → com.microsoft.Word
# Slack → com.tinyspeck.slackmacgap
# Zoom → us.zoom.xos
# WhatsApp → net.whatsapp.WhatsApp
# Adobe Reader → com.adobe.Reader
# Steam → com.valvesoftware.steam
# Docker → com.docker.docker
```

### 9.3 沙盒内取证要点

```bash
# 第三方聊天应用的 SQLite 数据库
~/Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack/

# Zoom 通话和聊天记录
~/Library/Containers/us.zoom.xos/Data/Library/Application Support/zoom.us/

# Microsoft Office 最近文件
~/Library/Containers/com.microsoft.Word/Data/Library/Preferences/
~/Library/Containers/com.microsoft.Excel/Data/Library/Preferences/
```

---

## 十、屏幕录制与截图

### 10.1 QuickTime 屏幕录制

```
~/Movies/                                 # 屏幕录制默认保存目录
~/Library/Containers/com.apple.QuickTimePlayerX/Data/  # QuickTime 存储
```

### 10.2 系统截图

```bash
# 截图元数据在扩展属性中
xattr -l ~/Desktop/Screenshot*.png

# 截图关联的 TCC 权限
# ScreenCaptureKit = kTCCServiceScreenCapture
# TCC.db 中查看具有屏幕录制权限的应用
```

---

## 十一、快速参考表

| 应用 | 核心数据库 | 关键 SQL/命令 |
|------|-----------|-------------|
| Safari | `History.db` | `SELECT * FROM history_visits` |
| Chrome | `History` | `SELECT * FROM urls` |
| Mail | `Envelope Index` | `SELECT * FROM messages` |
| Messages | `chat.db` | `SELECT * FROM message` |
| Notes | `NoteStore.sqlite` | `SELECT * FROM ZICCLOUDSYNCINGOBJECT` |
| FaceTime | `CallHistoryDB` | `SELECT * FROM ZCALLRECORD` |
| Terminal | `.zsh_history` | `cat ~/.zsh_history` |

---

## 相关页面

- [[macOS取证框架|macOS 取证框架]] — 文件系统布局/采集方法
- [[macOS特定痕迹深度指南|macOS 特定痕迹深度指南]] — Quarantine/TCC/SFL2/扩展属性
- [[macOS日志体系深度指南|macOS 日志体系深度指南]] — Unified Logging / sysdiagnose
- [[macOS内存取证深度指南|macOS 内存取证深度指南]]
- [[03-技术体系/03.6-数据库取证/SQLite取证|SQLite 取证]] — 所有 macOS 应用都基于 SQLite
