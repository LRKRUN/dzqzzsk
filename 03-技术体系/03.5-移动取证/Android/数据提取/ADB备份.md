---
tags: [技术体系, 移动取证, Android, 数据提取, ADB]
category: 移动取证
aliases: [ADB Backup, adb backup, Android Backup]
related: [数据提取总览, ADB提取, APK降级]
---

# ADB 备份

`adb backup` 是 Android 内置的备份机制，在取证中是非 Root 提取的重要手段。

## 一、工作原理

```
adb backup → system_server (BackupManagerService)
    → 向目标App发送备份请求
    → App的onBackup()方法返回数据
    → 打包为 .ab (Android Backup) 格式
    → 输出到电脑
```

**限制**：
- `AndroidManifest.xml` 中 `android:allowBackup="true"` 的 App 才响应（Android 6+ 默认为 true，很多 App 主动设为 false）
- App 可以通过 `BackupAgent` 控制哪些数据参与备份
- Android 12+ 不推荐使用 adb backup，但仍可用

## 二、基本用法

```bash
# 备份单个App（含APK、数据、共享存储）
adb backup -apk -shared com.example.app -f app.ab

# 备份所有App（数据量很大，可能需要几小时）
adb backup -apk -shared -all -f full_backup.ab

# 只备份数据，不含 APK
adb backup -noapk com.example.app -f app_data.ab

# 加密备份
adb backup -apk -shared -password mypassword com.example.app -f app_enc.ab
```

### 参数表

| 参数 | 说明 |
|---|---|
| `-apk` | 包含 APK 安装包 |
| `-noapk` | 不含 APK |
| `-shared` | 包含 `/sdcard` 共享存储 |
| `-nosystem` | 不含系统应用（-all 时有效） |
| `-all` | 备份所有应用 |
| `-f <file>` | 输出文件路径 |
| `-password <pw>` | 设密码加密备份 |

## 三、.ab 文件格式与提取

### 3.1 使用 abe (Android Backup Extractor)

```bash
# 下载 abe.jar
# https://github.com/nelenkov/android-backup-extractor

# 解包未加密的备份
java -jar abe.jar unpack app.ab app.tar

# 解包加密的备份（需要密码）
java -jar abe.jar unpack app.ab app.tar password

# 生成格式信息
java -jar abe.jar info app.ab
```

### 3.2 手动解包

.ab 文件的头部结构：
```
前24字节: ANDROID BACKUP\n (标记)
  4字节: version (整数)
  4字节: flags (整数)
  4字节: compression (整数)
  ...
然后是可选的 AES 加密头
然后是 deflate 压缩的数据块
```

```bash
# 查看备份头
xxd app.ab | head -10

# 若未加密，跳过头部直接解压
dd if=app.ab of=app.tar bs=1 skip=24
# 如果是压缩的（大多数情况），需先 gunzip
```

## 四、哪些 App 响应 ADB 备份

### 检查 allowBackup 状态

```bash
# 从 APK 中检查
aapt dump badging app.apk | grep allowBackup

# 从已安装 App 检查
adb shell dumpsys package com.example.app | grep allowBackup
```

### 常见 App 的 allowBackup 状态

| App | allowBackup | 备注 |
|---|---|---|
| 微信 | `false` (现代版本) | 旧版本可能为 true |
| QQ | `false` | — |
| WhatsApp | `true` | 可用 adb backup |
| Telegram | `true` | 但设置了 BackupAgent |
| 支付宝 | `false` | — |
| 抖音 | `true` | 部分数据可备份 |
| Chrome | `true` | — |
| 大多数国外应用 | `true` | — |
| 大多数国内应用 | `false` | 出于"安全"考虑 |

## 五、备份提取实战

```bash
# 1. 确认设备连接
adb devices

# 2. 列出所有 allowBackup=true 的 App
for pkg in $(adb shell pm list packages -3 | cut -d: -f2); do
    result=$(adb shell dumpsys package "$pkg" | grep "allowBackup=true")
    if [ -n "$result" ]; then
        echo "$pkg: ALLOWED"
    fi
done

# 3. 批量备份允许的App
while IFS= read -r pkg; do
    echo "Backing up $pkg..."
    adb backup -apk -f "${pkg}.ab" "$pkg"
done < allowed_packages.txt
```

## 六、备份的限制与特殊策略

### BackupAgent 过滤

App 可以实现自定义 `BackupAgent` 来排除敏感数据：
```java
// 某些App只备份 SharedPreferences，不备份数据库
public class MyBackupAgent extends BackupAgentHelper {
    public void onCreate() {
        SharedPreferencesBackupHelper helper = 
            new SharedPreferencesBackupHelper(this, "my_prefs");
        addHelper("prefs", helper);
        // 数据库不参与备份！
    }
}
```

### 遇到 allowBackup=false 的应对

1. **APK 降级** → [[03-技术体系/03.5-移动取证/Android/数据提取/APK降级|APK 降级]]
2. **PC 助手备份** → [[03-技术体系/03.5-移动取证/Android/数据提取/备份提取|备份提取]]
3. **Root 后提取** → [[03-技术体系/03.5-移动取证/Android/数据提取/提权提取|提权提取]]

## 七、ADB 备份的取证局限

| 局限 | 说明 |
|---|---|
| **不包含临时文件** | cache/ 目录通常不参与备份 |
| **不包含 WAL** | 数据库的 -wal/-shm 文件可能不被备份 |
| **不完全的数据库** | BackupAgent 可能只备份部分表 |
| **应用可以选择性排除** | 开发者完全控制哪些数据参与备份 |
| **不包含进程状态** | 无法获取运行时的内存数据 |
| **KeyStore 不参与备份** | 硬件密钥存储不会进入备份 |

## 相关页面

- [[03-技术体系/03.5-移动取证/Android/数据提取/数据提取总览|数据提取总览]]
- [[03-技术体系/03.5-移动取证/Android/数据提取/ADB提取|ADB 提取]]
- [[03-技术体系/03.5-移动取证/Android/数据提取/APK降级|APK 降级]]
- [[03-技术体系/03.5-移动取证/Android/数据提取/提权提取|提权提取]]
- [[03-技术体系/03.5-移动取证/Android/应用分析/应用数据加密与解密|应用数据加密与解密]]
