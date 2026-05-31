---
tags: [技术体系, 移动取证, Android, 数据提取, ADB]
category: 移动取证
aliases: [ADB Pull, ADB Extraction]
related: [数据提取总览, ADB备份, 安卓取证基础]
---

# ADB 提取

ADB (Android Debug Bridge) 是最基础的 Android 数据提取通道，不需要 root 权限。

## 前置条件

- 设备已开启 **USB 调试** (Developer Options → USB Debugging)
- 电脑端安装 ADB 工具（Android SDK Platform Tools）
- 首次连接需要在设备上**授权** RSA 密钥

```bash
adb devices -l
# 期望输出：<serial>  device  product:xxx model:xxx transport_id:xx
```

### 如果 USB 调试未开启

```
已解锁设备 + 已知锁屏密码 → 手动开启开发者选项
已解锁设备 + 未知锁屏密码 → 尝试其他提取方法
未解锁设备 → 无法开启，除非通过恢复模式/厂商工具
```

## 一、基础 ADB 数据提取命令

### 1. 提取单个应用的全部可访问文件

```bash
# 提取指定包名的 App 私有目录
adb pull /data/data/com.example.app ./com.example.app/

# 注意：无 root 时只能访问：
# - 沙盒中权限为 "other + r" 的文件
# - shared_prefs/*.xml（通常可读）
# - cache/（通常可读）
# - databases/*.db-journal（某些情况可读）
# - databases/*.db（通常不可直接读，无 root）
```

### 2. 无 root 下实际可提取的数据

```bash
# SharedPreferences — 通常可读取
adb pull /data/data/com.example.app/shared_prefs/ ./sp/

# 公共存储 — 完全可访问
adb pull /sdcard/ ./sdcard/

# 外部 App 数据（Android 10+ 受限）
adb pull /sdcard/Android/data/com.example.app/ ./ext_data/

# 系统配置（部分可读）
adb pull /data/system/ ./system_config/

# 已安装 APK 列表
adb shell pm list packages -f > packages.txt

# 已安装 App 的 APK 文件
adb shell pm path com.example.app
# package:/data/app/~~xxxxxx==/com.example.app-yyyyyy==/base.apk
adb pull /data/app/~~xxxxxx==/com.example.app-yyyyyy==/base.apk ./
```

### 3. 提取系统信息

```bash
# 系统属性（含版本/型号/安全状态）
adb shell getprop > getprop.txt

# 已安装包列表（含版本号）
adb shell dumpsys package > dumpsys_package.txt

# 当前运行的进程
adb shell ps -A > ps.txt

# 当前网络连接
adb shell netstat -an > netstat.txt

# 电池信息
adb shell dumpsys battery > battery.txt

# Wi-Fi 信息
adb shell dumpsys wifi > wifi.txt

# 账户信息
adb shell dumpsys account > accounts.txt

# 完整的设备信息快照
adb shell dumpsys > dumpsys_full.txt
```

## 二、数据库直接提取（无 root）

大多数 App 的 SQLite 数据库文件权限为 `-rw-rw----` (owner + group only)，ADB shell 的 `shell` 用户不在其 group 中，所以 `adb pull databases/app.db` 通常会失败。

### 可行的绕过方法

```bash
# 1. 利用 run-as（仅限 debuggable=true 的App）
adb shell run-as com.example.app cat databases/app.db > app.db

# 2. 利用 content provider 导出（如果 App 有）
adb shell content read --uri content://com.example.app.provider/table

# 3. 提取 WAL 文件（有时权限更宽松）
adb pull /data/data/com.example.app/databases/app.db-wal ./
adb pull /data/data/com.example.app/databases/app.db-shm ./

# 4. 利用 /sdcard 作为中转（需要 App 自己有导出功能）
# 但无法直接操作
```

### run-as 的局限性

- 仅限 `android:debuggable="true"` 的 App（release 版本通常为 false）
- Android 10+ 限制了 run-as 的使用
- 即使可用，也只能执行单个命令，无法获取完整数据库文件

## 三、exec-out + tar 组合（需要 root）

```bash
# 有 root 时可以直接打包全部
adb exec-out "su -c 'tar czf - /data/data/com.example.app'" > app_data.tar.gz

# 无 root 的替代方案
adb exec-out "tar czf - /sdcard/Android/data/com.example.app" > ext_data.tar.gz
```

## 四、adb shell 批量收集脚本

```bash
# 一次性收集所有可访问的系统信息
adb shell "getprop; echo '=== PKGS ==='; pm list packages -3; echo '=== DISK ==='; df -h" > device_info.txt

# 收集所有 /sdcard 的文件列表（用于后续 select 式提取）
adb shell find /sdcard -type f > sdcard_filelist.txt
```

## 五、ADB WiFi 连接

```bash
# 如果 USB 口有障碍，先通过 USB 开启 TCP/IP 模式
adb tcpip 5555
adb connect 192.168.1.100:5555
adb devices
# 之后可以拔掉 USB 线，通过 WiFi 继续操作
```

## 六、常见问题与解决

| 问题 | 原因 | 解决 |
|---|---|---|
| `adb: unauthorized` | 未授权RSA密钥 | 在设备弹出的对话框中点击"允许" |
| `adb: offline` | ADB服务异常 | `adb kill-server; adb start-server` |
| `Permission denied` | 无root，Shell用户无权限 | 换用ADB备份或其他方法 |
| `error: device not found` | 驱动问题/连接问题 | Windows安装OEM USB驱动；换数据线 |
| `pull: ... remote permission denied` | 文件/目录权限不足 | 正常现象，尝试其他路径 |
| 设备已锁屏无法授权ADB | 首次连接需要解锁授权 | 尝试通过恢复模式或其他物理接口 |

## 相关页面

- [[03-技术体系/03.5-移动取证/Android/数据提取/数据提取总览|数据提取总览]]
- [[03-技术体系/03.5-移动取证/Android/数据提取/ADB备份|ADB 备份]]
- [[03-技术体系/03.5-移动取证/Android/数据提取/提权提取|提权提取]]
- [[03-技术体系/03.5-移动取证/Android/安卓取证基础|安卓取证基础]]
