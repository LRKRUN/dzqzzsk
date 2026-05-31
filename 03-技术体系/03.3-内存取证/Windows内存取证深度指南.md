---
tags: [技术体系, 内存取证, Windows, Volatility, MemProcFS, 凭据提取]
category: 内存取证
aliases: [Windows Memory Forensics, Win内存取证, Windows RAM Analysis, Windows内存分析]
related: [内存取证基础, 进程枚举与分析, 网络连接与Socket分析, 恶意代码内存检测, 注册表内存分析, 内存中的凭据提取, macOS内存取证深度指南, 加密容器深度对抗]
---

# Windows 内存取证深度指南

本页是 Windows 内存取证的**总览级深度指南**，覆盖获取→分析→凭据提取→反Rootkit 全链路。各专题的快速命令速查参见已有专题页（[[03-技术体系/03.3-内存取证/进程枚举与分析|进程枚举与分析]] 等）。本页聚焦**获取策略、内部结构、完整实战工作流、现代 Windows 对抗、互补工具生态**。

---

## 一、内存获取深度

### 1.1 获取工具对比（2025）

| 工具 | 类型 | 接口 | 输出格式 | 内核态 | ARM64 | 最佳场景 |
|------|------|------|---------|:---:|:---:|---------|
| **WinPmem 4.0 RC2** | 开源 | CLI | `.raw` | ✅ | ❌ | 脚本化/自动化 DFIR |
| **DumpIt (Magnet)** | 免费 | CLI/一键 | `.dmp`+`.json` | ✅ | ✅ | 快速单文件+元数据 |
| **Magnet RAM Capture** | 免费 | GUI | `.raw` | ✅ | ❌ | 新手友好/可视化验证 |
| **FTK Imager Lite** | 免费 | GUI | `.mem`/`.raw` | ✅ | ❌ | 最广泛兼容性 |
| **Belkasoft RAM Capturer** | 免费 | GUI | `.mem` | ✅(驱动) | ❌ | 反反取证/绕过保护 |
| **Collect-MemoryDump** | 开源 | PowerShell | 多格式 | ✅ | ❌ | 2025 自动化编排 |

### 1.2 工具命令详解

```powershell
# WinPmem — 开源首选，支持输出格式选择和驱动加载
winpmem_mini_x64.exe -d D:\case001\memory.raw
winpmem_mini_x64.exe --format raw --output D:\case001\memory.raw
# 验证: 对比输出文件大小与物理内存大小

# DumpIt (Magnet) — 自动生成含主机名+时间戳的元数据 JSON
DumpIt.exe /TYPE DMP /OUTPUT D:\case001\ /N
# /N = 非交互模式 /TYPE DMP = Microsoft crash dump 格式 /TYPE RAW = 原始格式
# 同时生成 memory.dmp + memory.json (含SHA-256/KdDebuggerData/架构信息)

# Magnet RAM Capture — GUI 工具
# 启动 → 浏览输出路径 → Start → 完成后显示 MD5 校验值
# 支持分段输出（>32GB 内存的 FAT32 目标盘）

# FTK Imager Lite
# File → Capture Memory → 选择路径 → 支持 pagefile 同时采集
# 输出: memdump.mem + pagefile.sys (可选)

# Belkasoft RAM Capturer — 内核驱动绕过反取证
# 需要 msvcp110.dll + msvcr110.dll 同目录
RamCapture64.exe /output:D:\case001\memory.mem
# x86 系统: RamCapture.exe + RamCaptureDriver.sys
# x64 系统: RamCapture64.exe + RamCaptureDriver64.sys

# Collect-MemoryDump v1.1.0 (2025年3月) — 全自动编排
# 自动尝试 WinPmem → DumpIt → Magnet → Belkasoft 四种工具
# 同时采集 pagefile (Magnet Response) + BitLocker 恢复密钥
# 输出打包为加密 ZIP
Import-Module .\Collect-MemoryDump.ps1
Invoke-MemoryDumpCollection -OutputPath D:\case001\ -Tools All -CollectPageFile
```

### 1.3 活取（Live）vs 死取（Dead）策略

| 场景 | 最优方案 | 退而求其次 |
|------|---------|-----------|
| 目标已开机已登录 | **立即 Live RAM Dump**（优先级最高） | 无 — 这是唯一窗口 |
| 目标已开机已锁定 | Live Dump → 如果不行则休眠文件 | hiberfil.sys |
| 目标已关机 | 检查 pagefile.sys + MEMORY.DMP 残留 | NTFS 日志恢复 |
| 虚拟机运行中 | 暂停/快照 → .vmem 文件 | VMware: `vmss2core` |
| BitLocker 已解锁 | Live Dump **在关机前**完成 | 否则失去一切 |

**获取风险与痕迹：**
- **内存涂抹（Smearing）** — 获取过程中 RAM 内容可能被驱动覆盖 → 选择占用最小的工具（Belkasoft 驱动模式最优）
- **驱动加载痕迹** — WinPmem/Belkasoft 加载内核驱动 → 在 Event Log (事件 7045) 留下服务安装记录
- **Anti-Forensics 对抗** — 恶意软件可 Hook 内存读取 API → Belkasoft 驱动绕过部分 Hook
- **32位 vs 64位** — 32位系统最大 4GB，64位可达 TB 级 → 存储空间规划

### 1.4 替代内存来源

```powershell
# hiberfil.sys — 休眠文件 (Windows 休眠时全 RAM → 磁盘)
dir C:\hiberfil.sys /ah
# 文件大小 = 物理 RAM × 40-60%（压缩后）
# powercfg /h off → 关闭休眠（取证角度：应确保休眠开启!）

# pagefile.sys — 页面文件 (虚拟内存交换)
dir C:\pagefile.sys /ah
# 包含被换出的内存页 → 可能含凭据/密钥/解密数据

# swapfile.sys — Modern App 交换 (Windows 8+)
dir C:\swapfile.sys /ah

# MEMORY.DMP — 系统崩溃转储
dir C:\Windows\MEMORY.DMP
# 完整内核转储 (≈RAM大小) → 含所有内核态内存
# minidump: C:\Windows\Minidump\*.dmp → 仅含崩溃进程上下文

# VM 快照
# VMware: .vmem (暂停时) / .vmss (快照)
# VirtualBox: .sav
# Hyper-V: .bin (保存状态)
```

### 1.5 内存镜像完整性验证

```powershell
# 采集后立即计算哈希
Get-FileHash -Algorithm SHA256 memory.raw

# DumpIt 自动在 .json 中记录 SHA-256
Get-Content memory.json | ConvertFrom-Json | Select-Object SHA256

# 对比物理内存总量
(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB
# 与 dump 文件大小对比 — 差异应 < 5%（允许少量压缩差异）
```

---

## 二、Volatility 3 核心（2025 Parity Release）

### 2.1 重大架构变化

| 特性 | Volatility 2 | Volatility 3 |
|------|:---:|:---:|
| Profile 指定 | `--profile=Win10x64_19041` | **自动检测**（ISF 符号表） |
| 输出格式 | 固定文本 | json/csv/jsonl/pretty/quick (`-r`) |
| 列过滤 | `grep`/`awk` 管道 | 内置 `--filters` 正则 |
| Python 版本 | Python 2.7 | Python 3.8+ |
| 状态 | **2025年5月正式废弃** | 官方唯一推荐版本 |

### 2.2 安装与符号表

```bash
# pip 安装
pip install volatility3

# 源码安装
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3 && pip install -r requirements.txt

# 符号表自动获取（Vol3 自动从 Microsoft Symbol Server 下载）
# 也可手动指定 ISF 文件路径:
vol3 -f memory.raw -s /path/to/symbols/ windows.pslist

# 在 Windows 下运行 Vol3 (推荐 WSL2 或直接 pip)
# Windows Terminal:
python -m volatility3 -f D:\case001\memory.raw windows.pslist
```

### 2.3 核心语法

```bash
vol3 -f <memory_dump> <plugin_name> [options]

# -f: 内存镜像路径
# -r: 输出格式 (json/csv/jsonl/pretty/quick)
# --filters: 列过滤 (如 --filters "PID gt 1000")
# -v: 详细输出

# 输出格式示例
vol3 -f memory.raw windows.pslist -r csv > processes.csv
vol3 -f memory.raw windows.netscan -r json > network.json
vol3 -f memory.raw windows.pslist --filters "PID gt 1000" -r pretty
```

### 2.4 2025 新插件详解

| 新插件 | 功能 | 取证价值 |
|--------|------|---------|
| **windows.amcache** | 解析 AmCache.hve | 应用程序执行历史时间线 |
| **windows.cmdscan** | 扫描命令历史缓冲区 | 恢复 cmd.exe/PowerShell 历史命令 |
| **windows.consoles** | 控制台/终端进程信息 | 提取已关闭终端窗口的残留内容 |
| **windows.debugregisters** | CPU 调试寄存器状态 | 检测反调试/反 RE 保护 |
| **windows.orphan_kernel_threads** | 无父进程的内核线程 | Rootkit 注入检测（高价值） |
| **windows.scheduled_tasks** | 枚举计划任务 | 持久化机制检测 |
| **windows.unhooked_system_calls** | 检测未挂钩系统调用 | 内核级 Rootkit 对抗（2025 新增） |
| **windows.drivermodule** | 驱动跨视图分析 | 检测隐藏/卸载驱动 |
| **windows.pe_symbols** | PE 调试符号提取 | 辅助逆向分析 |

### 2.5 30+ 核心插件速查

```bash
# === 进程 ===
windows.pslist          # 进程列表 (EPROCESS 链表遍历)
windows.psscan          # 进程扫描 (池标记扫描,可发现隐藏进程)
windows.pstree          # ★ 进程树 (父子关系可视化)
windows.cmdline         # ★ 命令行参数
windows.getsids         # 进程 SID/权限
windows.privileges      # 进程特权 (SeDebugPrivilege等)
windows.handles         # 进程句柄表
windows.dlllist         # ★ 已加载 DLL 列表
windows.ldrmodules      # ★ 未链接 DLL 检测 (隐藏DLL)
windows.vadinfo         # ★ VAD 树 (虚拟地址空间描述符)
windows.envars          # 环境变量

# === 内存 ===
windows.memmap          # 进程内存映射
windows.vadyarascan     # ★ YARA 规则扫描进程内存
windows.malfind         # ★ 注入代码检测 (RWX 内存区域)

# === 网络 ===
windows.netscan         # ★ 网络连接 (TCP/UDP/监听,池标记扫描)
windows.netstat         # 网络连接 (链表遍历)
windows.dns_cache       # DNS 缓存 (进程→域名映射)

# === 文件系统 ===
windows.filescan        # 文件对象扫描
windows.dumpfiles       # 从内存提取文件
windows.mftscan         # MFT 条目扫描

# === 注册表 ===
windows.hivelist        # 注册表 Hive 列表
windows.printkey        # 打印注册表键/值
windows.hivescan        # 扫描 Hive (含已卸载)
windows.userassist      # 用户执行历史
windows.shellbags       # Shellbags (文件夹浏览历史)
windows.shimcache       # ShimCache (应用兼容性缓存)

# === 内核与驱动 ===
windows.modules         # 已加载内核模块 (链表)
windows.modscan         # 内核模块扫描 (池标记)
windows.drivermodule    # ★ 驱动跨视图对比 (2025新)
windows.ssdt            # 系统服务描述符表
windows.callbacks       # ★ 系统回调 (进程/线程/注册表/镜像)
windows.driverirp       # 驱动 IRP 函数表
windows.devicetree      # 设备对象树
windows.timers          # 内核定时器 (持久化检测)
windows.atomscan        # 全局 Atom 表 (代码注入)

# === 凭据 ===
windows.hashdump        # ★ 提取 NTLM/LM 哈希
windows.lsadump         # ★ LSA 凭据 (明文/缓存)
windows.cachedump       # 域缓存凭据
windows.kerberos_tickets # Kerberos 票据

# === 其他 ===
windows.symlinkscan     # 符号链接扫描
windows.poolscanner     # 通用池标记扫描
windows.skeleton_key_check # 域控 Skeleton Key 检测
windows.bigpools        # 大池分配扫描
```

---

## 三、Windows 内存内部结构

### 3.1 EPROCESS 结构

```
EPROCESS (Executive Process Block)
├── Pcb: KPROCESS                    # 内核进程控制块
│   ├── DirectoryTableBase           # ★ 页表基地址 (CR3)
│   ├── ImageFileName[15]            # 进程名 (最多15字符)
│   └── ThreadListHead               # 线程链表头
├── ActiveProcessLinks               # ★ 进程链表 (Flink/Blink)
│   → pslist 遍历此链表枚举进程
│   → Rootkit 可通过 Unlink 隐藏
├── VadRoot                          # ★ VAD 树根节点
│   → 描述进程虚拟地址空间
├── Token                            # ★ 访问令牌
│   ├── Token: TOKEN structure
│   ├── SID / Group SIDs
│   ├── Privileges (SeDebugPrivilege等)
│   └── Integrity Level (Low/Medium/High/System)
├── Peb (Process Environment Block)  # 用户态 PEB
│   ├── ImageBaseAddress
│   ├── Ldr (PEB_LDR_DATA → 已加载DLL链表)
│   └── ProcessParameters → 命令行
├── SectionObject                    # 映射的可执行映像
├── WorkingSetPage                   # 工作集
└── UniqueProcessId                  # PID
```

**取证要点：**
- `pslist` 遍历 `ActiveProcessLinks` → 被 Unlink 的进程不出现在此列表
- `psscan` 通过池标记 `Proc` 扫描 → 可发现 Unlink 隐藏进程
- `psxview` 交叉对比多种来源 → 最全面的隐藏进程检测

### 3.2 VAD Tree（虚拟地址描述符）

```
VAD 树 (平衡二叉树, 根 = EPROCESS.VadRoot)
├── 每个 VAD 节点描述一段虚拟地址范围
│   ├── StartingVpn / EndingVpn     # 起始/结束虚拟页码
│   ├── u.VadFlags.Protection       # ★ 内存保护 (PAGE_READWRITE/PAGE_EXECUTE_READWRITE)
│   ├── u.VadFlags.PrivateMemory    # 私有 vs 映射内存
│   ├── ControlArea                  # ★ 指向文件对象 (映射的文件)
│   │   └── FilePointer → FILE_OBJECT → FileName
│   └── FirstPrototypePte / LastPrototypePte

# VAD 取证查询
vol3 -f memory.raw windows.vadinfo --pid <PID>
# 重点关注:
# - Protection = PAGE_EXECUTE_READWRITE (RWX) → 注入代码标志
# - PrivateMemory = 1 但无关联文件 → 堆喷射/Shellcode
# - VAD 描述区域与 PEB 的 Ldr 链表矛盾 → DLL Unlink
```

### 3.3 Pool Tags（池标记扫描）

Windows 内核使用池标记标识内存分配类型。`psscan`/`modscan`/`filescan` 均依赖池标记：

| 池标记 | 对象类型 | 扫描插件 |
|--------|---------|---------|
| `Proc` | EPROCESS | `psscan` |
| `Thrd` | ETHREAD | `thrdscan` |
| `Driv` | DRIVER_OBJECT | `modscan` |
| `File` | FILE_OBJECT | `filescan` |
| `Muta` | MUTANT (互斥体) | `mutantscan` |
| `CM10` | 注册表 Hive (CMHIVE) | `hivescan` |
| `TcpE` | TCP 连接端点 | `netscan` |
| `Key ` | 注册表键对象 | `hivescan` |

```bash
# 通用池扫描
vol3 -f memory.raw windows.poolscanner
# 可用于发现 Rootkit 注入的内核对象
```

---

## 四、六步内存分析实战

### Step 1: 恶意进程识别

```bash
# 进程列表 + 树
vol3 -f memory.raw windows.pslist -r csv > pslist.csv
vol3 -f memory.raw windows.pstree -r pretty
vol3 -f memory.raw windows.psscan  # 扫描隐藏进程

# 异常检测:
# 1. 孤儿进程 (Parent PID = 已不存在的进程)
# 2. 异常父子关系 (svchost.exe → cmd.exe → powershell.exe)
# 3. 从非标准位置运行 (C:\Users\*\AppData\Local\Temp\*.exe)
# 4. 进程名伪装 (lsass.exe vs 1sass.exe / svch0st.exe)
vol3 -f memory.raw windows.cmdline --filters "Args contains '-enc'"  # PowerShell 编码命令
```

### Step 2: 进程对象分析

```bash
# DLL 列表 + 未链接 DLL 检测
vol3 -f memory.raw windows.dlllist --pid <PID>
vol3 -f memory.raw windows.ldrmodules --pid <PID>
# LDR 三链表 (LoadOrder/MemoryOrder/InitOrder) 不一致 = DLL Unlink

# Token 与特权
vol3 -f memory.raw windows.getsids --pid <PID>
vol3 -f memory.raw windows.privileges --pid <PID>
# 异常特权: SeDebugPrivilege (调试)/SeLoadDriverPrivilege (驱动加载)

# VAD 分析
vol3 -f memory.raw windows.vadinfo --pid <PID> -r csv > vad.csv
# 筛选 RWX 区域: grep "PAGE_EXECUTE_READWRITE"
# 筛选无文件映射的私有内存: PrivateMemory=1 + ControlArea=0
```

### Step 3: 网络连接分析

```bash
# 全量网络连接
vol3 -f memory.raw windows.netscan -r csv > netscan.csv

# C2 通信检测指标:
# - 非标准端口 (80/443 上的非 HTTP/HTTPS 流量)
# - 知名恶意 IP/域名 → 威胁情报交叉验证
# - 短周期 Beacon 模式 (固定间隔连接)
# - 从非浏览器进程到 80/443 的连接

# DNS 缓存 (最近解析的域名)
vol3 -f memory.raw windows.dns_cache
# 可显示: 哪个进程解析了哪个域名
```

### Step 4: 代码注入检测

```bash
# malfind — 检测可疑 RWX 内存区域
vol3 -f memory.raw windows.malfind --pid <PID>
# 判别标准: MZ头 + PE签名 → 注入的完整PE
#        非MZ + RWX → Shellcode
#        误报: JIT编译器 (如.NET/Java) 也使用RWX → 需人工判断

# Hook 检测 (Vol3 通过对比磁盘文件与内存中的代码)
vol3 -f memory.raw windows.modules  # 内存中的驱动
vol3 -f memory.raw windows.ssdt     # SSDT 表 → 指向非 ntoskrnl 的条目 = Hook
vol3 -f memory.raw windows.driverirp --pid <PID>
# 2025 新方法:
vol3 -f memory.raw windows.unhooked_system_calls  # 检测未被挂钩的syscall

# VAD YARA 扫描
vol3 -f memory.raw windows.vadyarascan --yara-file /path/to/malware_rules.yar
# 在进程的所有 VAD 区域中运行 YARA 规则
```

### Step 5: 驱动/Rootkit 审计

```bash
# 驱动列表对比
vol3 -f memory.raw windows.modules -r csv > modules_linked.csv
vol3 -f memory.raw windows.modscan -r csv > modules_scanned.csv
# 两者差异 = 隐藏驱动

# 2025 新: drivermodule 跨视图
vol3 -f memory.raw windows.drivermodule
# 自动对比三个视图: 链表/modscan/PE头部 → 输出差异

# 系统回调
vol3 -f memory.raw windows.callbacks
# 进程回调 (PsSetCreateProcessNotifyRoutine) → AV/EDR 注册项
# 注册表回调 (CmRegisterCallback) → 隐藏注册表项
# 非微软驱动注册的回调 = 可疑

# SSDT 完整性
vol3 -f memory.raw windows.ssdt
# 比较每个条目的模块归属 → 非 ntoskrnl 条目 = Hook

# 孤儿内核线程 (2025 新)
vol3 -f memory.raw windows.orphan_kernel_threads
# 无父进程/启动进程的内核线程 → 高度可疑 (Rootkit 注入)

# 内核定时器
vol3 -f memory.raw windows.timers
# DPC 定时器可被恶意软件用于定期执行代码 (持久化)
```

### Step 6: Dump 与提取

```bash
# 进程 Dump
vol3 -f memory.raw windows.pslist
vol3 -f memory.raw windows.procdump --pid <PID> --dump-dir output/
# 导出后可: strings/YARA/AntiVirus/IDA 进一步分析

# 文件提取
vol3 -f memory.raw windows.filescan | Select-String "suspicious"
vol3 -f memory.raw windows.dumpfiles --physaddr <ADDR> --dump-dir output/

# 凭据提取
vol3 -f memory.raw windows.hashdump  # SAM → NTLM 哈希
vol3 -f memory.raw windows.lsadump   # LSA → 明文/缓存凭据
# → 导出 hash → hashcat 离线破解
```

---

## 五、现代 Windows 对抗（2025）

### 5.1 Credential Guard / VSM

```
Virtual Secure Mode (VSM)
├── Normal World (VTL 0) — 常规 OS, 用户进程
│   └── LSASS.exe (受限) → 不含明文凭据
└── Secure World (VTL 1) — 隔离的安全内核
    └── LSAIso.exe → 真正的凭据存储
        ├── NTLM 哈希
        ├── Kerberos TGT
        └── DPAPI 主密钥

Credential Guard 启用时的取证影响:
├── hashdump → 仅返回空/伪造哈希
├── lsadump → 无法提取明文凭据
├── procdump LSASS → 导出的 dump 不含解密凭据
└── 唯一可能: 内存中存在未保护的凭据缓存 (WDigest恢复/SSP)
```

**Credential Guard 检测：**
```powershell
# 检查 Credential Guard 状态
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard

# 内存取证判断:
# 存在 LSAIso.exe 进程 (VTL 1 中不可见,但 VTL 0 中的代理可见)
vol3 -f memory.raw windows.pslist | Select-String "LSAIso"
# 如果 LSASS dump 内容为空/大量零 → Credential Guard 已启用
```

### 5.2 内存压缩（Windows 10/11）

Windows 10+ 使用内存压缩减少物理内存占用（Memory Compression Process → 压缩进程工作集）：

```bash
# 内存压缩进程
vol3 -f memory.raw windows.pslist | Select-String "Memory Compression"
# PID 通常为 4 (System) 的子进程
# 压缩内存中的数据不可直接读取 → 需要 Windows 解压 API
# 取证: 优先从非压缩区域（活跃进程工作集）提取数据
```

### 5.3 WSL2 内存取证

WSL2 运行在轻量级 Hyper-V VM 中，Linux 进程不在 Windows 内存镜像中：

```
WSL2 架构:
├── Windows 主机 → 内存 dump 中看不到 Linux 进程
├── WSL2 VM (.vhdx) → Linux 内核+进程在独立虚拟机中
└── 取证: 需要单独获取 WSL2 虚拟机内存 (Hyper-V snapshot)
```

---

## 六、内存中的凭据提取深度

### 6.1 LSASS Dump 完整工作流

```bash
# 1. 定位 LSASS 进程
vol3 -f memory.raw windows.pslist | Select-String "lsass"

# 2. Dump LSASS 进程内存
vol3 -f memory.raw windows.procdump --pid <LSASS_PID> --dump-dir output/

# 3a. pypykatz (开源, 跨平台) — 解析 LSASS dump
pypykatz lsa minidump output/lsass.dmp
# 输出: NT Hash / SHA1 Hash / DPAPI Master Key / Kerberos TGT/TGS /明文密码 (WDigest)

# 3b. mimikatz (Windows 原生, 功能最全)
# 在分析机器上 (隔离环境!)
mimikatz.exe
sekurlsa::minidump output/lsass.dmp
sekurlsa::logonPasswords full
sekurlsa::ekeys     # Kerberos 加密密钥
sekurlsa::dpapi     # DPAPI 主密钥

# 4. 提取 NTLM Hash → 离线破解
# 将输出 hash 保存为 hashcat 格式
hashcat -m 1000 ntlm_hashes.txt wordlist.txt
# -m 1000 = NTLM

# 5. Kerberos Ticket 分析
# Golden Ticket 检测: 
#   TGT 有效期 > 默认 10 小时 (域控 Kerberos 策略)
#   TGT 中的 PAC (Privilege Attribute Certificate) 异常
# Silver Ticket 检测:
#   TGS 没有对应的 TGT (服务票据无前置认证)
```

### 6.2 WDigest 回归

```bash
# Win11 24H2 部分版本 WDigest 仍可能默认启用
# 检测注册表:
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
# UseLogonCredential = 1 → WDigest 启用 → 明文密码在 LSASS 内存中

# 内存中检查
vol3 -f memory.raw windows.lsadump
# 如果有 WDigest 明文 → 直接显示
```

### 6.3 DPAPI 关联分析

```bash
# LSASS dump 中提取 DPAPI Master Key
# Master Key 可解密:
#  - Chrome/Edge 浏览器保存的密码 (Local State → Login Data)
#  - Windows Credential Manager (凭据管理器)
#  - 加密的 RDP 连接凭据
#  - WiFi 密码 (WLAN Profiles)

# 工具链: pypykatz → Master Key → dpapick/mimikatz dpapi::masterkey → 解密目标
```

### 6.4 第三方凭据

| 凭据类型 | 内存位置 | 提取方法 |
|---------|---------|---------|
| RDP 连接凭据 | mstsc.exe 进程内存 | strings + 正则搜索 |
| VNC 凭据 | vncviewer.exe / tightvnc | 搜索 "password=" |
| SSH 私钥 | ssh-agent / Pageant (PuTTY) | procdump + strings 搜索 `-----BEGIN` |
| VPN (OpenVPN) | openvpn.exe 进程 | auth-user-pass 凭据 |
| FileZilla | filezilla.exe | 明文站点管理器凭据 |
| WinSCP | winscp.exe | 注册表加密 + Master Key |

---

## 七、休眠/页面文件/崩溃转储

### 7.1 hiberfil.sys 分析

```bash
# 1. 检查休眠文件
dir C:\hiberfil.sys /ah
# 启用休眠: powercfg /h on
# 休眠模式: powercfg /h /type full (完整) vs reduced (快速启动)

# 2. 转换为内存 dump
vol3 -f hiberfil.sys windows.hibr2dmp --dump-file hiber_memory.dmp

# 3. 分析转换后的 dump
vol3 -f hiber_memory.dmp windows.pslist
vol3 -f hiber_memory.dmp windows.netscan
vol3 -f hiber_memory.dmp windows.hashdump

# 4. 直接搜索凭据
strings C:\hiberfil.sys | Select-String -Pattern "password|credential|token"
bulk_extractor -o hiber_output/ C:\hiberfil.sys
```

**取证价值：**
- 休眠 = 系统在睡眠前将全 RAM 写入磁盘
- 包含休眠瞬间的所有运行状态：解密密钥、未锁定凭据、网络连接状态
- 快速启动（Fast Startup）= 部分休眠 → 内核会话被保存但用户会话可能未保存

### 7.2 pagefile.sys 分析

```bash
# pagefile 包含被换出的内存页
# 无法用 Volatility 直接分析 (非结构化)
# 方法:
strings C:\pagefile.sys | Select-String -Pattern "password|http|\.exe" -Context 2,2
# Bulk Extractor
bulk_extractor -o pagefile_output/ C:\pagefile.sys
# YARA 扫描
yara -r rules/ C:\pagefile.sys
```

### 7.3 崩溃转储分析

```bash
# MEMORY.DMP = 完整内核转储 → 可用 Volatility 分析
vol3 -f C:\Windows\MEMORY.DMP windows.pslist

# minidump = 仅崩溃进程上下文 → 仅用 WinDbg
# WinDbg: File → Open Crash Dump
!analyze -v          # 自动分析崩溃原因
lm                   # 已加载模块列表
!process 0 0         # 进程列表
```

---

## 八、互补工具生态（2025）

| 工具 | 功能 | 特色 |
|------|------|------|
| **MemProcFS** | 内存挂载为文件系统 | 内置Elastic YARA规则/自动时间线CSV/浏览器式浏览进程/文件/注册表 |
| **Moneta** | 实时内存异常扫描 | 不依赖内存dump/直接分析live系统/VAD异常检测/IAT Hook扫描 |
| **Hollows_Hunter** | 进程挖空检测 | 扫描所有进程→检测Shellcode/Hook/Patched代码/PE植入 |
| **pe-sieve** | 进程扫描+Payload提取 | Hollows_Hunter的库版本/可编程集成/自动dump注入Payload |
| **Get-InjectedThreadEx** | 注入线程识别 | 检测StartAddress不在关联模块中的线程 |
| **pypykatz** | LSASS dump 解析 | 纯Python/跨平台/mimikatz功能子集的Python实现 |

```bash
# MemProcFS — 挂载内存为文件系统
MemProcFS.exe -device memory.raw -forensic 1
# 挂载后浏览器访问或直接浏览虚拟文件系统:
# M:\sys\proc\          # 按PID的进程目录 (每个进程含vad/binary/modules)
# M:\sys\net\           # 网络连接
# M:\sys\files\         # 文件对象
# M:\forensic\csv\      # 自动生成的取证时间线 CSV
# M:\misc\yara\         # 自动 YARA 扫描结果

# Moneta — 不需要完整 dump 的 live 扫描
Moneta.exe -p <PID> -o output_dir/
# 检测: PE异常/RWX内存区域/未签名DLL/IAT Hook/可疑线程

# pe-sieve — 进程空心化扫描
pe-sieve.exe /pid <PID> /dump
# 扫描模式: pe_detection/hooks_scan/data_scan
# 自动 dump 检测到的注入 payload
```

---

## 九、实战工作流总图

```
┌─────────────────────────────────────────────────────┐
│                    现场响应                          │
│                                                     │
│  系统已开机 ──→ Live RAM Dump [最高优先级!!!]         │
│  │  WinPmem / DumpIt / Collect-MemoryDump           │
│  │  + pagefile.sys 同步采集 (Collect-MemoryDump)     │
│  │                                                  │
│  系统已锁定 ──→ hiberfil.sys 提取                    │
│  │  hibr2dmp → Volatility 分析                       │
│  │                                                  │
│  系统已关机 ──→ pagefile.sys + MEMORY.DMP 残留      │
│  │  strings/bulk_extractor/YARA                     │
│  │                                                  │
│  虚拟机  ──→ .vmem/.sav 快照                        │
│     vmss2core 转换                                  │
└─────────────────────────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────┐
│              Volatility 3 分析阶段                    │
│                                                     │
│  S1. 进程树    → pstree + psscan + cmdline          │
│       ↓ 异常: 孤儿进程/非标准路径/伪装进程名            │
│  S2. 进程对象  → dlllist + ldrmodules + vadinfo      │
│       ↓ 异常: Unlink DLL/RWX区域/异常特权             │
│  S3. 网络连接  → netscan + dns_cache                 │
│       ↓ 异常: C2 Beacon/非标准端口/DNS隧道            │
│  S4. 注入检测  → malfind + vadyarascan + unhooked_   │
│       ↓         system_calls (2025新)                 │
│  S5. Rootkit   → modules/modscan/drivermodule +      │
│       ↓         ssdt/callbacks/orphan_kernel_threads │
│  S6. Dump提取  → procdump + dumpfiles +              │
│                  hashdump/lsadump + YARA + strings   │
└─────────────────────────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────┐
│              互补工具验证                             │
│                                                     │
│  MemProcFS   → 文件系统浏览 + 自动YARA + 时间线CSV    │
│  pe-sieve    → 进程扫描 + Payload dump               │
│  pypykatz    → LSASS dump 解析 (NT Hash/Kerberos)    │
│  hashcat     → 离线 NTLM 哈希破解                    │
└─────────────────────────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────┐
│              关联与报告                               │
│                                                     │
│  内存发现 ↔ 磁盘证据 (Prefetch/EventLog/Amcache)      │
│            ↔ 网络证据 (防火墙/DNS日志/代理日志)        │
│            ↔ 时间线 (Plaso/Timesketch)               │
└─────────────────────────────────────────────────────┘
```

---

## 相关页面

- [[03-技术体系/03.3-内存取证/内存取证基础|内存取证基础]] — 易失性顺序/获取工具概述/Vol 2vs3
- [[03-技术体系/03.3-内存取证/进程枚举与分析|进程枚举与分析]] — pslist/pstree/cmdline 命令速查
- [[03-技术体系/03.3-内存取证/网络连接与Socket分析|网络连接与Socket分析]] — netscan/netstat/C2检测
- [[03-技术体系/03.3-内存取证/恶意代码内存检测|恶意代码内存检测]] — malfind/SSDT/callbacks/hook检测
- [[03-技术体系/03.3-内存取证/注册表内存分析|注册表内存分析]] — hivelist/printkey/userassist/shellbags
- [[03-技术体系/03.3-内存取证/内存中的凭据提取|内存中的凭据提取]] — LSASS/mimikatz/hashdump/Kerberos
- [[03-技术体系/03.3-内存取证/macOS内存取证深度指南|macOS 内存取证深度指南]] — Apple Silicon/Vol macOS插件
- [[05-工具平台/05.2-开源取证工具/Volatility3|Volatility 3 工具指南]] — 安装/插件大全/命令速查
- [[03-技术体系/03.9-密码与加密对抗/加密容器深度对抗|加密容器深度对抗]] — BitLocker/内存密钥提取
