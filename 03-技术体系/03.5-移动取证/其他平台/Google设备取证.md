---
tags: [技术体系, 移动取证, Google, Pixel, ChromeOS, Wear OS]
category: 移动取证
aliases: [Google Device Forensics, Pixel Forensics, Google 设备取证]
related: [安卓取证基础, 手机云取证总览, 手机取证基础]
---

# Google 设备取证

Google 生态涵盖了从手机 (Pixel) 到手表 (Wear OS) 到笔记本 (ChromeOS) 的全线设备，它们共享 Google 账号体系且在不同层面互通。

## 一、Google Pixel 系列

### 1.1 Pixel 设备家族

| 型号 | 年份 | SoC | 安全芯片 | 取证特点 |
|---|---|---|---|---|
| Pixel 1 / XL | 2016 | Snapdragon 821 | — | 解锁不会清除数据 (bug) |
| Pixel 2 / XL | 2017 | Snapdragon 835 | Pixel Visual Core | — |
| Pixel 3 / XL | 2018 | Snapdragon 845 | Titan M | Android 9+, FBE默认 |
| Pixel 4 / XL | 2019 | Snapdragon 855 | Titan M | Face Unlock + Soli雷达 |
| Pixel 5 | 2020 | Snapdragon 765G | Titan M | — |
| Pixel 6 / Pro | 2021 | Google Tensor | **Titan M2** | 自研SoC, AVF (pVM) |
| Pixel 7 / Pro | 2022 | Tensor G2 | Titan M2 | — |
| Pixel 8 / Pro | 2023 | Tensor G3 | Titan M2 | 7年安全更新 |
| Pixel 9 / Pro | 2024+ | Tensor G4 | Titan M2 | — |

### 1.2 Pixel 特有的取证优势

```
与普通 Android 设备相比, Pixel 的优势:
├── ✅ Bootloader 官方解锁支持
│   └── fastboot flashing unlock (不解锁可不清除数据? 仅Pixel 1)
├── ✅ Google 官方系统镜像
│   └── 开发/取证环境可完整复现
├── ✅ Project Mainline (模块化系统更新)
│   └── 可追踪系统模块版本历史
├── ✅ Titan M/M2 安全芯片日志
│   └── 固件版本和完整性状态
└── ✅ 纯AOSP → 标准路径、无OEM定制干扰
```

### 1.3 Titan M / M2 安全芯片

```
Titan M 功能:
├── 安全启动验证 (Verified Boot)
├── 锁屏密码保护 (防暴力破解)
│   └── 错误次数限制 → 指数级延迟
├── 密钥存储 (类似 Secure Enclave)
│   └── 私钥永不离开芯片
├── 固件完整性验证
└── Insider Attack Resistance (防止内部人员攻击)

Titan M2 新增:
├── Android Virtualization Framework (AVF)
│   └── 受保护的虚拟机 (pVM) → 隔离负载
├── Android StrongBox
│   └── Keymaster 5.0+ 硬件实现
└── 增强的反篡改设计

取证影响:
├── 密钥始终在 Titan 中 → 无法提取
├── 暴力破解锁屏 → 受硬件延迟控制
├── Verified Boot 日志 → 可检验系统完整性
└── 某些数据只能在设备解锁后才能访问 (FBE CE)
```

### 1.4 Pixel Root / 权限提取

```bash
# Pixel 是最容易 Root 的 Android 设备之一

# 1. 解锁 Bootloader (会清除数据!!)
adb reboot bootloader
fastboot flashing unlock
# 确认: 会清除所有用户数据
# ★ 取证决定: 仅在无数据提取希望且设备无重要数据时考虑

# 2. 修补 boot.img
# 下载对应版本的工厂镜像
# 提取 boot.img → Magisk 修补 → 刷入
fastboot flash boot magisk_patched.img

# 3. Root 后提取
adb shell su -c "tar czf - /data" > data_full.tar.gz

# 4. (可选) 恢复原 boot 并重新锁定
fastboot flash boot original_boot.img
fastboot flashing lock

# ★ 重要: Pixel 解锁后首次启动, FBE 密钥需要用户密码才能加载
#   必须先解锁设备 (输入锁屏密码), 否则提取的数据是加密的
```

### 1.5 Pixel 专属数据

```bash
# Google 独占功能产生的数据:

# 1. Recorder (录音转录)
/data/data/com.google.android.apps.recorder/
├── databases/recording.db          # 录音历史 (含AI转录文本!)
└── files/recordings/               # .m4a 录音文件

# 2. Live Translate (实时翻译历史)
#    翻译记录存储在 Google Translate / Google 应用数据中

# 3. Now Playing (环境音乐识别)
#    Pixel 3+ 在锁屏状态下自动识别周围音乐
#    历史记录:
/data/data/com.google.android.as/databases/now-playing.db

# 4. Pixel 相机特色功能
#    Magic Eraser, Best Take, 等编辑历史
#    Google Photos → 编辑元数据

# 5. Personal Safety (人身安全)
#    车祸检测、紧急联系人等
/data/data/com.google.android.apps.safetyhub/

# 6. Call Screen (通话筛选)
#    AI 代接电话的转录文本
#    在 Google Phone 应用数据中

# 7. Google One 备份
#    比 Android 原生备份更完整 (Pixel 专属增强)
#    存储位置: Google Drive → Backups → Pixel <model>
```

## 二、ChromeOS 设备取证

### 2.1 ChromeOS 设备类型

| 类型 | 代表机型 | 形态 | 取证方法 |
|---|---|---|---|
| **Chromebook** | Pixelbook, Acer Chromebook | 笔记本 | USB启动/开发者模式 |
| **Chromebox** | ASUS Chromebox | 桌面 | 同上 |
| **Chromebase** | Acer Chromebase | 一体机 | 同上 |
| **Chromebit** | ASUS Chromebit | 电视棒 | 焊接提取 |
| **ChromeOS Tablet** | Pixel Slate | 平板 | 开发者模式 |

### 2.2 ChromeOS 系统架构

```
ChromeOS 分层架构:
┌────────────────────────────┐
│    Chrome 浏览器 (UI层)      │
│    Web App / PWA / Android  │
├────────────────────────────┤
│    系统守护进程              │
│    (login_manager, cryptohome, etc.)    │
├────────────────────────────┤
│    ChromeOS 安全层          │
│    (Verified Boot, TPM, 加密)           │
├────────────────────────────┤
│    Linux 内核 + 驱动         │
│    (chromium-os)            │
└────────────────────────────┘
```

### 2.3 ChromeOS 关键数据位置

```bash
# ChromeOS 文件系统 (需要开发者模式才能访问)

# 用户数据加密存储
/home/.shadow/<user_hash>/mount/
├── user/
│   ├── Downloads/                 # 下载文件
│   ├── MyFiles/                   # 用户文件
│   ├── GoogleDrive/               # Google Drive (如启用离线)
│   └── Play Files/                # Play Store App 的共享文件
├── root/
│   └── .android/                  # Android 子系统数据
└── session_manager/
    └── policy                     # 管理策略

# Chrome 浏览器数据 (核心数据源)
├── History                        # 浏览历史 (SQLite)
├── Cookies                        # Cookie (SQLite)
├── Login Data                     # 密码 (SQLite)
├── Web Data                       # 自动填充/信用卡
├── Bookmarks                      # 书签
├── Favicons                       # 网站图标
├── Extensions/                    # Chrome 扩展
├── Local Storage/                 # Web 本地存储
└── Sync Data/                     # 书签/密码/etc. 同步状态

# Android 子系统 (ARC++)
/opt/google/containers/android/
├── rootfs/                        # Android 根文件系统 (容器化)
└── data/                          # Android App 数据
    ├── data/com.example.app/      # ★ Android App 沙盒 (同 phone)
    └── media/                      # Android 共享存储
```

### 2.4 ChromeOS 数据提取

```bash
# 方法1: Google Takeout (不接触设备)
#   同步到 Google 账号的 Chrome 数据可一键导出

# 方法2: 登录 ChromeOS 设备 (已知密码)
#   正常登录 → 浏览文件 → 导出数据
#   或启用开发者模式 (可能需要 Powerwash/擦除)

# 方法3: ChromeOS 开发者模式
#   1. Esc + Refresh + Power → 进入恢复模式
#   2. Ctrl+D → 进入开发者模式
#   ⚠️ 开发者模式默认 Powerwash (擦除用户数据!)
#   某些企业策略下可以免擦除

# 方法4: ChromeOS Recovery 镜像分析
#   下载对应型号的恢复镜像
#   binwalk -Me chromeos_recovery.bin
#   分析系统分区 (只读, 但含系统配置)

# 方法5: 芯片级提取
#   Chromebook 使用 eMMC/SSD
#   取芯片 → 读取器 → 制作镜像
#   注意: 数据是加密的 (cryptohome)
```

### 2.5 ChromeOS 加密

```
ChromeOS 加密体系 (cryptohome):
├── 用户数据使用用户密码 + TPM 加密
├── 加密算法: AES-256-XTS
├── 密钥派生: scrypt (高强度密钥派生)
├── 系统分区: dm-verity 完整性验证
└── TPM (Trusted Platform Module):
    ├── 防暴力破解 (错误后延迟)
    ├── 密钥封装 (Key Wrapping)
    └── 平台完整性 (Measured Boot)

解密用户数据:
├── 已知密码 → 直接登录解密
├── 未知密码 → 极难 (scrypt + TPM)
│   → 暴力破解: 受TPM硬件速率限制
└── Google 账号恢复密码
```

## 三、Wear OS 取证

### 3.1 Wear OS 概览

```
Wear OS (原 Android Wear):
├── 内核: Android (AOSP) 精简版
├── 配对: 蓝牙 + WiFi (通过手机)
├── 存储: 4-32GB eMMC
├── 连接: 磁吸充电触点 (可兼作数据触点)
└── 设备: Pixel Watch, Samsung Galaxy Watch, Fossil, TicWatch 等
```

### 3.2 Wear OS 关键数据

```bash
# Wear OS 可以 ADB 连接提取:

# 1. ADB over Bluetooth
adb forward tcp:4444 localabstract:/adb-hub
adb connect 127.0.0.1:4444
adb devices

# 2. 传感器数据
/data/data/com.google.android.wearable.health/
├── databases/health.db            # ★ 心率、步数、睡眠、运动
└── shared_prefs/

# 3. 通知历史
/data/data/com.google.android.wearable.app/
├── databases/notification.db      # 通知历史 (手机推送过来的)
└── shared_prefs/

# 4. 配对历史
/data/misc/bluedroid/bt_config.conf  # 蓝牙配对记录
# 含配对过的所有手机

# 5. GPS 位置 (如果支持独立GPS或通过手机获取)
/data/data/com.google.android.gms/
├── databases/

# 6. 语音命令历史
/data/data/com.google.android.googlequicksearchbox/
# Google Assistant 的语音请求历史
```

### 3.3 Wear OS 取证价值

```
手表与手机协同产生的独特证据:
├── 配对历史 → 证明手表与特定手机的关联
├── 心率/运动数据 → 用户活动时间线
│   → 时间(精确到秒) + 心率 + 步数
│   → 可用于验证/反驳不在场证明
├── 睡眠数据 → 用户何时睡觉/清醒
├── 通知历史 → 手机的通知被推送到手表
│   → 即使手机已删除某些消息，手表可能还保留通知内容
├── GPS 轨迹 → 独立于手机的移动轨迹
└── NFC 支付 → Google Pay/钱包的交易记录
```

## 四、Google TV / Android TV 取证

```
Google TV / Chromecast:
├── 设备: Chromecast, Google TV Streamer, NVIDIA Shield, etc.
├── 数据: YouTube 观看历史, 搜索历史, App 使用
├── ADB: 通常可通过 ADB (网络或USB) 连接
└── 数据提取:
    adb connect <device_ip>
    adb pull /data/data/com.google.android.apps.mediashell/
```

## 五、Google 账号关联分析

```
Google 设备生态的关联:
┌──────────────────────────────────┐
│         Google 账号               │
├──────────────────────────────────┤
│ Pixel phone ←→ Wear OS watch     │
│      ↕              ↕             │
│ Chromebook ←→ Google TV          │
│      ↕                           │
│ Google Home / Nest               │
└──────────────────────────────────┘

所有设备共享:
├── Chrome 浏览历史 (跨设备)
├── Google Photos (跨设备)
├── Google Drive
├── Google Contacts / Calendar
├── Google Pay 交易
├── Google Maps 位置历史 (所有登录了同一Google账号的设备)
└── Google 账号安全日志 (记录所有设备的登录IP/时间/地点)
```

## 相关页面

- [[03-技术体系/03.5-移动取证/Android/安卓取证基础|安卓取证基础]]
- [[03-技术体系/03.7-云取证/手机云取证总览|手机云取证总览]]
- [[03-技术体系/03.7-云取证/手机云数据提取|Google 账号数据提取]]
- [[03-技术体系/03.5-移动取证/手机取证基础/手机操作系统|手机操作系统]]
- [[03-技术体系/03.5-移动取证/其他平台/云手机取证|云手机取证]]
