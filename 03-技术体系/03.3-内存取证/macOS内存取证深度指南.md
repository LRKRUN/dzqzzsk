---
tags: [技术体系, 内存取证, macOS, Volatility, mac_apt, Apple Silicon]
category: 内存取证
aliases: [macOS Memory Forensics, Mac内存取证, macOS RAM Analysis]
related: [macOS取证框架, macOS日志体系深度指南, macOS特定痕迹深度指南, 内存取证基础]
---

# macOS 内存取证深度指南

覆盖 macOS 内存获取方法（Intel vs Apple Silicon）、Volatility 3 macOS 插件体系、mac_apt 内存分析、Swap/Sleepimage 分析、Apple Silicon 特有的内存加密挑战。

---

## 一、Apple Silicon vs Intel 内存获取

### 1.1 现状一览

| 平台 | 实时内存获取 | 工具 | 限制 |
|------|:---:|------|------|
| Intel Mac (Pre-T2) | ✅ 可行 | OSXPMem, ReKall, Mac Memory Reader | 需 SIP 关闭或 KEXT 加载 |
| Intel Mac + T2 | ⚠️ 有限 | Mac Memory Reader (商业) | T2 隔离内存页 |
| Apple Silicon (M1-M4) | ❌ 基本不可行 | 仅 Cellebrite Digital Collector (商业闭源) | 物理内存加密+虚拟化隔离 |

### 1.2 为何 Apple Silicon 内存获取困难

1. **物理内存加密**：M 芯片使用 AES-XTS 加密所有 DRAM 内容，密钥在 Secure Enclave 内
2. **虚拟化隔离**：KEXT 被完全禁止，无法安装内核级内存驱动
3. **Secure Enclave 隔离**：敏感数据（Keychain 解密密钥、生物识别数据）在 Secure Enclave 内的独立内存，永不可被主 CPU 读取
4. **IOMMU 保护**：所有 DMA 操作受 SMMU 保护，无法通过 PCIe/Thunderbolt 直接读取物理内存

### 1.3 实际可行的方案

```bash
# 1. 进程级别内存 dump (macOS 原生 gcore — 需要 SIP 关闭或特定权限)
sudo gcore <PID> -o process_dump.core
# 注意: CVE-2025-24204 (CVSS 9.8) 曾利用 gcore 的过度权限提取 Keychain 数据
# 已在 macOS Sequoia 15.4 修复

# 2. 使用 Activity Monitor → 采样进程
# GUI: Activity Monitor → 选进程 → 齿轮图标 → Sample Process

# 3. F-Response (商业) — 支持部分 Apple Silicon 功能
# 通过远程只读块设备方式获取 Intel Mac 内存

# 4. Cellebrite Digital Collector — 声明支持 M1-M3 实时采集
# 商业闭源，细节不公开
```

---

## 二、Volatility 3 macOS 插件体系

### 2.1 macOS 专属插件列表

Volatility 3 提供约 20 个 `mac.*` 命名空间的插件：

```bash
# 核心进程插件
vol3 -f memory.dump mac.pslist           # 进程列表
vol3 -f memory.dump mac.pstree           # 进程树 (父子关系)
vol3 -f memory.dump mac.psaux            # 进程详细信息 (PID/PPID/命令行/UID)

# 网络插件
vol3 -f memory.dump mac.netstat          # ★ 网络连接 (TCP/UDP/监听)
vol3 -f memory.dump mac.ifconfig         # 网络接口配置
vol3 -f memory.dump mac.arpa             # ARP 缓存表

# 文件系统插件
vol3 -f memory.dump mac.lsof             # ★ 打开的文件描述符 (包含网络 socket)
vol3 -f memory.dump mac.mount            # 挂载点信息
vol3 -f memory.dump mac.filescan         # 扫描文件对象

# 内核与驱动
vol3 -f memory.dump mac.kextstat         # ★ 已加载内核扩展 (rootkit 检测)
vol3 -f memory.dump mac.check_syscall    # ★ 系统调用表完整性检查 (Hook 检测)
vol3 -f memory.dump mac.check_trap       # 陷阱表检查
vol3 -f memory.dump mac.check_sysctl     # sysctl 检查 (隐藏进程检测)

# 用户与凭证
vol3 -f memory.dump mac.bash             # Bash 历史 (内存中)
vol3 -f memory.dump mac.malfind          # 检测注入/隐藏代码
vol3 -f memory.dump mac.proc_maps        # 进程内存映射

# 取证特有
vol3 -f memory.dump mac.trustedbsd       # TrustedBSD MAC (沙盒策略)
vol3 -f memory.dump mac.notesapp         # Notes.app 数据
vol3 -f memory.dump mac.tcc              # ★ TCC 权限 (内存中)
vol3 -f memory.dump mac.kauth_listeners  # KAuth 监听器
vol3 -f memory.dump mac.lsmod            # 已加载模块
vol3 -f memory.dump mac.proc_dump        # 进程 dump 到文件
vol3 -f memory.dump mac.proc_net         # 进程网络连接
```

### 2.2 实战流程

```bash
# 1. 确认镜像格式和 Profile
vol3 -f memory.dump windows.info         # 尝试识别
vol3 -f memory.dump mac.pslist           # 直接使用 mac 插件

# 2. 进程分析
vol3 -f memory.dump mac.pslist           # 列出所有进程
vol3 -f memory.dump mac.pstree           # 进程树 → 检查异常父子关系
vol3 -f memory.dump mac.psaux            # 进程+命令行参数

# 3. 网络连接分析
vol3 -f memory.dump mac.netstat          # 当前网络连接
vol3 -f memory.dump mac.lsof             # 打开 socket → 关联进程

# 4. 恶意代码检测
vol3 -f memory.dump mac.malfind          # 扫描注入代码
vol3 -f memory.dump mac.check_syscall    # 系统调用表 Hook 检查
vol3 -f memory.dump mac.kextstat         # 检查可疑内核扩展

# 5. 进程内存 dump
vol3 -f memory.dump mac.proc_dump --pid 1234 --dump-dir output/
# → 导出后可对单个进程进一步分析（YARA/strings/反编译）
```

### 2.3 Volatility 3 符号表

```bash
# macOS 分析需要 ISF (Intermediate Symbol Format) 文件
# Volatility 3 通常能自动识别 macOS 内核版本并生成 ISF
# 如果失败，手动指定:
vol3 -f memory.dump mac.pslist --symbols macos/15.3.1

# 生成 ISF 符号（从运行中的 macOS）:
vol3 isfinfo --create -s /System/Library/Kernels/kernel -o macos_15.isf
```

---

## 三、mac_apt 内存分析

### 3.1 与 Volatility 的定位差异

| 维度 | Volatility 3 | mac_apt |
|------|-------------|---------|
| 分析对象 | 内存镜像（RAM dump） | 磁盘镜像 + 实时系统 + 内存 |
| 侧重点 | 内核级分析/进程/网络 | 应用 artifact 解析 |
| 内存能力 | 原生内存分析（mac.* 插件） | 部分内存+完整磁盘 artifact |
| 输出格式 | 表格/JSON | CSV/SQLite/Plaso |

### 3.2 mac_apt 针对 macOS 的 40+ 插件

```bash
# 安装
pip install mac_apt

# 全量分析（磁盘镜像或实时系统）
mac_apt --plugin ALL -i /path/to/image.dmg -o output_dir/
mac_apt --plugin ALL -i /live                         # 分析当前系统

# 分类插件选择
mac_apt --plugin NETWORKING_INTERNET -i image.dmg     # 网络相关插件
mac_apt --plugin PERSISTENCE -i image.dmg             # 持久化相关插件
mac_apt --plugin BROWSER -i image.dmg                 # 浏览器插件
```

### 3.3 mac_apt 内存相关插件

```bash
# 内存 dump 分析 (如果有)
mac_apt --plugin VOLATILE -i memory.dump             # 内存 volatile 数据

# 进程和网络
mac_apt --plugin PROCESSES -i /path/to/image
mac_apt --plugin NETSTAT -i /path/to/image
mac_apt --plugin LSOF -i /path/to/image
```

---

## 四、Swap 与 Sleepimage 分析

### 4.1 位置与结构

```
/private/var/vm/
├── sleepimage              # ★ 睡眠映像 (休眠时 RAM → 磁盘)
├── swapfile0               # ★ 交换文件 (虚拟内存)
├── swapfile1
├── swapfile2
└── ...
```

### 4.2 Sleepimage

当 Mac 进入深度休眠（Safe Sleep / Hibernate Mode 3）时，RAM 全部写入 `sleepimage`：

```bash
# 查看休眠模式
pmset -g | grep hibernatemode
# hibernatemode 0 — 传统睡眠 (RAM 保持供电，无 sleepimage)
# hibernatemode 3 — 安全睡眠 (RAM → sleepimage，同时保持 RAM)
# hibernatemode 25 — 深度休眠 (RAM → sleepimage，完全断电)

# 查看 sleepimage
ls -lh /private/var/vm/sleepimage
file /private/var/vm/sleepimage

# sleepimage 分析
strings /private/var/vm/sleepimage | grep -E "(password|key|token)"
```

**取证价值**：
- Sleepimage 可能包含：解密密钥、Keychain 解密后的凭据、未加密的密钥材料
- 包含 FileVault 密钥 — 可从 sleepimage 获取以解密 APFS 卷

```bash
# mac_apt sleepimage 解析
mac_apt --plugin SLEEPIMAGE -i /private/var/vm/sleepimage

# 或用 binwalk/foremost 提取字符串和文件片段
binwalk -e /private/var/vm/sleepimage
foremost -o sleepimage_output/ /private/var/vm/sleepimage
```

### 4.3 Swapfile

```bash
# 查看交换文件使用
sysctl vm.swapusage
# vm.swapusage: total = 2048.00M  used = 512.00M  free = 1536.00M

# 分析交换文件
strings /private/var/vm/swapfile* | grep -E "(http|https|\.com|password)"
```

---

## 五、内存中的取证证据

### 5.1 内存常驻数据

| 证据类型 | 内存中可获取 | 磁盘上无法获取 |
|---------|:---:|:---:|
| 运行中进程信息 | ✅ 完整列表+命令行+环境变量 | ❌ 仅持久化残留 |
| 网络连接状态 | ✅ TCP/UDP 实时连接 | ❌ 仅历史日志 |
| 解密密钥 | ✅ FileVault/Keychain 活跃密钥 | ❌ 加密存储 |
| 注入代码/Shellcode | ✅ 内存中可见 | ❌ 仅文件残留 |
| 解密后的数据 | ✅ 应用内存中的明文 | ❌ 加密存储在磁盘 |
| 系统调用钩子 | ✅ 实时检测 | ❌ 仅静态文件无法检测 |

### 5.2 进程内存 dump 分析

```bash
# Volatility 导出单个进程内存
vol3 -f memory.dump mac.proc_dump --pid 5678 --dump-dir output/

# 分析导出的进程内存
strings output/pid.5678.dmp | grep -i "password\|token\|secret\|key"
strings output/pid.5678.dmp | grep -E "http[s]?://"

# YARA 扫描进程内存
yara -r yara_rules/ output/pid.5678.dmp
```

### 5.3 Keychain 解密凭据

```bash
# Keychain 解锁后凭据常驻在 securityd 进程内存中
# → dump securityd 进程内存 → strings 搜索

vol3 -f memory.dump mac.pslist | grep securityd
# securityd   123

vol3 -f memory.dump mac.proc_dump --pid 123 --dump-dir output/
strings output/pid.123.dmp | grep -A 5 "password\|acct\|svce"
```

---

## 六、检测 macOS 恶意软件的内存指标

### 6.1 Volatility 检测流程

```bash
# Step 1: 进程树异常
vol3 -f memory.dump mac.pstree
# → 异常: launchd → Safari → bash (浏览器不应 fork 出 shell)

# Step 2: 系统调用 Hook 检测
vol3 -f memory.dump mac.check_syscall
# → 告警: syscall #46 (NtCreateThread) 被重定向到 0xffffff8000999000

# Step 3: 可疑内核扩展
vol3 -f memory.dump mac.kextstat | grep -v com.apple
# → 任何非 Apple 签名的 KEXT = 高风险

# Step 4: 注入代码检测
vol3 -f memory.dump mac.malfind
# → 检测 PROT_EXEC + PROT_WRITE 的内存区域 (shellcode 特征)

# Step 5: 隐藏进程 (跨验证)
vol3 -f memory.dump mac.pslist > pslist.txt
vol3 -f memory.dump mac.proc_maps > proc_maps.txt
# 交叉验证: pslist 有但 proc_maps 无 = 可疑
```

### 6.2 内存 YARA 扫描

```yara
rule macOS_ReverseShell {
    strings:
        $s1 = "/dev/tcp/"
        $s2 = "/bin/sh" ascii
        $s3 = "exec(" ascii
        $s4 = "socket(AF_INET" ascii
        $s5 = { 48 31 C0 B0 02 48 31 FF }  // x64 socket() syscall stub
    condition:
        2 of them
}
```

---

## 七、实战：macOS 内存取证完整流程

```
内存镜像获取 (尽可能)
  │
  ├── Intel Mac: OSXPMem → memory.dump
  │   sudo osxpmem -o memory.dump
  │
  ├── Apple Silicon: gcore 进程级 dump (有限)
  │   sudo gcore <PID> -o process_dump.core
  │
  └── 补充: /private/var/vm/sleepimage + swapfile*
      dd if=/dev/disk0sX of=sleepimage.dd

分析阶段
  │
  ├── Volatility 3
  │   ├── mac.pslist     → 进程列表
  │   ├── mac.pstree     → 异常父子关系
  │   ├── mac.netstat    → C2 网络连接
  │   ├── mac.malfind    → 注入代码
  │   ├── mac.check_syscall → Rootkit
  │   └── mac.kextstat   → 可疑内核扩展
  │
  ├── mac_apt
  │   └── mac_apt --plugin ALL -i /live  → 实时系统全量解析
  │
  ├── sleepimage/swapfile 分析
  │   ├── strings → grep 搜索凭据/URL/IP
  │   └── binwalk → 提取文件片段
  │
  └── 关联分析
      └── 内存发现 (进程+网络) ↔ 磁盘证据 ↔ 日志证据
```

---

## 相关页面

- [[macOS取证框架|macOS 取证框架]] — 安全模型/采集方法/工具矩阵
- [[macOS日志体系深度指南|macOS 日志体系深度指南]]
- [[macOS特定痕迹深度指南|macOS 特定痕迹深度指南]]
- [[内存取证基础|内存取证基础]] — 通用内存取证方法论
- [[03-技术体系/03.5-移动取证/iOS取证框架|iOS 取证（共享 Secure Enclave 硬件）]]
