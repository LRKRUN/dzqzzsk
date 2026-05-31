---
tags: [技术体系, 移动取证, iOS]
category: 移动取证
aliases: [iOS Forensics]
related: [Android取证框架, 苹果IPA程序分析, APFS文件系统]
---

# iOS 取证框架

## iOS 安全模型与取证挑战

| 安全机制 | 影响 |
|---|---|
| Secure Enclave | 硬件级加密，密钥不出 SE |
| 全盘加密 | 所有用户数据默认加密 |
| 沙盒 (Sandbox) | 每个 App 数据隔离 |
| 代码签名 | 只能运行签名过的应用 |
| 安全启动链 | 每阶段验证下一阶段签名 |

## 一、iOS 备份取证

### iTunes 备份（非加密）
```bash
# 备份位置 (Windows)
%APPDATA%\Apple Computer\MobileSync\Backup\<UDID>\
# macOS
~/Library/Application Support/MobileSync/Backup/<UDID>/

# 备份文件为 SHA1(域名+路径) 命名的无扩展名文件
# Manifest.db 包含文件映射
sqlite3 Manifest.db "SELECT fileID, relativePath FROM Files"
```

### 加密备份
设置了密码的备份包含更多数据（Keychain、健康数据、Wi-Fi 密码等）。

### 备份解析工具
- **iBackupBot** — 浏览和导出 iTunes 备份
- **iMazing** — 商业备份分析工具
- **iOS Backup Extractor** — 提取特定数据
- **ALEAPP** — 社区免费工具

## 二、关键证据源

| 数据库 | 路径 (iTunes备份中) | 内容 |
|---|---|---|
| 短信/iMessage | `3d0d7e5fb2ce288813306e4d4636395e047a3d28` (sms.db) | 所有消息 |
| 通话记录 | `2b2b0084a1bc3a5ac8c27afdf14afb42c61a19ca` | 通话历史 |
| 通讯录 | `31bb7ba8914766d4ba40d6dfb6113c8b614be442` (AddressBook.sqlitedb) | 联系人 |
| Safari 历史 | `e7413f1854f24e5ab31a78f2fb7b27aaad26d9a3` (History.db) | 浏览历史 |
| 照片 | `12b144c0bd44f2b3dffd9186d3f9c05b917ce825` (Photos.sqlite) | 照片元数据 |
| 备忘录 | `ca3bc0566b6a1bb673177c5b0f0ad100653cc2d0` (notes.sqlite) | 备忘录内容 |
| 地理位置 | `7f3f0b880e8a3af60afc3847e5c588fd1e6e3b05` (Cache.sqlite) | GPS 历史位置 |

## 三、iOS 文件系统 (APFS)

iOS 使用 APFS，每个 App 有自己的容器。取证需要考虑：
- **快照** — iOS 更新前创建的系统快照可能保留旧数据
- **加密** — 每文件加密密钥不同（Per-file Key Encryption）
- **Data Protection** — 文件有不同的保护等级（Complete/CompleteUnlessOpen/CompleteUntilFirstUserAuthentication/No Protection）

## 四、逻辑获取 vs 物理获取

| 方法 | 说明 | 限制 |
|---|---|---|
| iTunes 备份 | 最常用 | 非加密备份缺少 Keychain |
| AFC (Apple File Conduit) | 文件系统访问 | 仅限 `/var/mobile/Media/` |
| 越狱后 SSH | 全文件系统 | 需要越狱 |
| Checkm8 漏洞 | Bootrom 级别利用 (A5-A11) | 仅旧设备，需物理接触 |
| GrayKey / Cellebrite | 商业工具 | 昂贵，执法专用 |

## 五、iOS 取证工具

| 工具 | 类型 | 说明 |
|---|---|---|
| **ALEAPP** | 开源 | 自动解析 iOS 痕迹 |
| **iLEAPP** | 开源 | iOS 日志事件和 Protobuf 解析 |
| **Cellebrite UFED** | 商业 | 移动取证标准 |
| **Magnet AXIOM** | 商业 | 综合取证平台 |
| **Belkasoft Evidence Center** | 商业 | 支持 iOS 分析 |

## 相关页面

- [[03-技术体系/03.5-移动取证/Android取证框架|Android 取证]]
- [[03-技术体系/03.5-移动取证/苹果IPA程序分析|IPA 程序分析]]
- [[03-技术体系/03.1-存储介质与文件系统/APFS文件系统|APFS]]
- [[03-技术体系/03.9-密码与加密对抗/全盘加密对抗|FileVault 加密]]
