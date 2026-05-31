---
tags: [技术体系, 移动取证, Android]
category: 移动取证
aliases: [Android Forensics]
related: [iOS取证框架, 安卓APK程序分析, SQLite取证]
---

# Android 取证框架

## Android 取证层次

```
逻辑提取 (ADB Backup) → 文件系统提取 (Root/JTAG) → 物理提取 (Chip-Off/ISP)
```

## 一、关键证据位置

| 证据类型 | 位置 | 格式 |
|---|---|---|
| 通话记录 | `/data/data/com.android.providers.contacts/databases/contacts2.db` | SQLite |
| 短信/MMS | `/data/data/com.android.providers.telephony/databases/mmssms.db` | SQLite |
| 通讯录 | contacts2.db 的 contacts 表 | SQLite |
| 微信数据 | `/data/data/com.tencent.mm/MicroMsg/<hash>/EnMicroMsg.db` | 加密 SQLite |
| QQ 数据 | `/data/data/com.tencent.mobileqq/databases/` | SQLite |
| Chrome 浏览器 | `/data/data/com.android.chrome/app_chrome/Default/History` | SQLite |
| GPS 位置 | `/data/data/com.google.android.gms/databases/` | SQLite |
| Wi-Fi 连接历史 | `/data/misc/wifi/WifiConfigStore.xml` | XML |
| 账户信息 | `/data/system/accounts.db` | SQLite |
| 剪切板 | `/data/clipboard/` | 文本 |

## 二、ADB 逻辑提取

```bash
# ADB Backup（不需要 root）
adb backup -apk -shared -all -system -f backup.ab

# 解压 backup
dd if=backup.ab bs=24 skip=1 | openssl zlib -d > backup.tar
tar xvf backup.tar

# 从设备拉取文件（需要相应权限）
adb pull /data/data/com.android.providers.contacts/databases/contacts2.db
```

## 三、Android 分区结构

| 分区 | 说明 | 取证价值 |
|---|---|---|
| boot | 内核和 ramdisk | 中 |
| system | Android 系统 | 低（通常为已知干净文件） |
| userdata | 用户数据 `/data` | **极高** |
| cache | 临时文件和 OTA | 中 |
| recovery | 恢复模式 | 低 |

## 四、SQLite 数据库分析

Android 大量使用 SQLite，数据库文件是取证核心。

```bash
# 查看数据库
sqlite3 contacts2.db ".tables"
sqlite3 contacts2.db "SELECT * FROM calls ORDER BY date DESC LIMIT 20"

# WAL 日志中可能含有已删除记录
sqlite3 mmssms.db ".dump" | grep -i "delete"
```

### 关键：WAL (Write-Ahead Log)
SQLite 的 WAL 文件（`-wal`）和 SHM 文件（`-shm`）可能包含：
- 最近写入但尚未合并到主数据库的记录
- 已被删除但仍在 WAL 中的记录
- 数据库操作的顺序和时间线

## 五、加密数据库

微信等应用使用 SQLCipher 加密数据库，解密需要密钥（通常由 IMEI + UIN 通过特定算法生成）。

## 六、自动化工具

| 工具 | 说明 |
|---|---|
| **ALEAPP** | Android Logs Events And Protobuf Parser — 自动解析 Android 痕迹 |
| **Andriller** | 自动提取和分析 |
| **Magnet AXIOM** | 商业综合平台 |
| **Cellebrite UFED** | 商业移动取证标准工具 |

## 相关页面

- [[03-技术体系/03.5-移动取证/iOS取证框架|iOS 取证框架]]
- [[03-技术体系/03.5-移动取证/安卓APK程序分析|APK 程序分析]]
- [[03-技术体系/03.6-数据库取证/SQLite取证|SQLite 取证]]
