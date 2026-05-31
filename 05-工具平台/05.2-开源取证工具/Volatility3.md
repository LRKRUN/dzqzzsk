---
tags: [工具平台, 开源, 内存取证, Volatility]
category: 开源取证工具
aliases: [Volatility3, Volatility 3, vol3, 内存分析框架]
related: [Windows内存取证深度指南, 内存取证基础, 进程枚举与分析, macOS内存取证深度指南]
---

# Volatility 3 工具指南

Volatility 3 是内存取证的标准开源框架。2025 年 5 月，Volatility Foundation 发布 **Parity Release**，正式废弃 Volatility 2，Volatility 3 成为官方唯一推荐版本。

---

## 一、Volatility 3 vs 2

| 维度 | Volatility 2 | Volatility 3 |
|------|:---:|:---:|
| **Profile** | 手动指定 `--profile=Win10x64` | 自动识别（ISF 符号表） |
| **Python** | Python 2.7 | Python 3.8+ |
| **输出格式** | 固定文本 | json/csv/jsonl/pretty/quick (`-r`) |
| **列过滤** | `grep`/`awk` | 内置 `--filters` 正则+数值 |
| **插件命名** | `pslist` / `pstree` | `windows.pslist` / `windows.pstree` |
| **Dump API** | 不统一 | 所有 dump 类插件统一 `--dump` + `--dump-dir` |
| **状态 (2025)** | **已废弃（GitHub 归档）** | 官方唯一推荐 |
| **Symbols** | Profile zip 包 | ISF JSON + Microsoft Symbol Server |

---

## 二、安装

### 2.1 pip 安装（推荐）

```bash
pip install volatility3

# 验证
vol3 -h
python -m volatility3 -h
```

### 2.2 源码安装

```bash
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3
pip install -r requirements.txt

# 运行
python vol.py -f /path/to/memory.raw windows.pslist
```

### 2.3 Windows 下运行

```powershell
# PowerShell / CMD
python -m volatility3 -f D:\case001\memory.raw windows.pslist

# 或在 WSL2 中
vol3 -f /mnt/d/case001/memory.raw windows.pslist
```

### 2.4 符号表配置

```bash
# Vol3 自动从 Microsoft Symbol Server 下载符号
# 首次运行某个 Windows 版本的插件时，下载耗时 ~10-30 秒

# 手动指定符号路径:
vol3 -s /path/to/symbols/ -f memory.raw windows.pslist

# 离线环境: 预先下载 ISF 文件
# https://github.com/volatilityfoundation/volatility3-symbols
git clone https://github.com/volatilityfoundation/volatility3-symbols.git
vol3 -s volatility3-symbols/ -f memory.raw windows.pslist

# 生成当前系统 ISF:
vol3 isfinfo --create -f memory.raw -o custom.isf
```

---

## 三、核心架构

### 3.1 基本语法

```bash
vol3 -f <memory_dump> <plugin> [options]

# -f:      内存镜像路径 (支持 raw/dmp/vmem/虚拟机快照)
# -r:      输出格式 (json|csv|jsonl|pretty|quick)
# --filters: 列过滤 (正则+数值条件)
# -v:      详细输出 (verbose)
# -q:      静默模式 (quiet)
```

### 3.2 输出格式

```bash
vol3 -f memory.raw windows.pslist -r pretty     # 对齐表格 (默认)
vol3 -f memory.raw windows.pslist -r csv        # CSV
vol3 -f memory.raw windows.pslist -r json       # JSON
vol3 -f memory.raw windows.pslist -r jsonl      # JSON Lines
vol3 -f memory.raw windows.pslist -r quick      # 简化输出
```

### 3.3 列过滤（--filters）

```bash
# 数值过滤
vol3 -f memory.raw windows.pslist --filters "PID gt 1000"
vol3 -f memory.raw windows.netscan --filters "LocalPort eq 443"

# 字符串过滤
vol3 -f memory.raw windows.cmdline --filters "Args contains 'powershell'"

# 组合过滤
vol3 -f memory.raw windows.pslist --filters "PID gt 100 and PID lt 1000"

# 正则过滤 (python regex)
vol3 -f memory.raw windows.dlllist --filters "Name match '.*\\.dll$'"
```

---

## 四、插件速查表

### 4.1 进程类

| 插件 | 功能 | 数据来源 |
|------|------|---------|
| `windows.pslist` | 进程列表 | EPROCESS.ActiveProcessLinks 链表 |
| `windows.psscan` | 进程扫描（含隐藏/已退出） | 池标记 `Proc` 扫描 |
| `windows.pstree` | 进程树（父子关系） | pslist + PPID 关联 |
| `windows.cmdline` | 命令行参数 | PEB.ProcessParameters |
| `windows.getsids` | 进程安全标识符 | EPROCESS.Token |
| `windows.privileges` | 进程特权枚举 | Token.Privileges |
| `windows.envars` | 环境变量 | PEB.ProcessParameters |
| `windows.handles` | 进程句柄表 | Object Table |

### 4.2 DLL/模块类

| 插件 | 功能 | 数据来源 |
|------|------|---------|
| `windows.dlllist` | 已加载 DLL | PEB.Ldr (InLoadOrderModuleList) |
| `windows.ldrmodules` | 未链接 DLL 检测 | 三链表交叉验证 |
| `windows.modules` | 内核模块列表 | PsLoadedModuleList |
| `windows.modscan` | 内核模块扫描 | 池标记 `MmLd` |
| `windows.drivermodule` | 驱动跨视图对比（★2025新） | 多源交叉验证 |

### 4.3 内存/VAD类

| 插件 | 功能 | 数据来源 |
|------|------|---------|
| `windows.vadinfo` | VAD 树详细 | EPROCESS.VadRoot |
| `windows.vadwalk` | VAD 树遍历 | EPROCESS.VadRoot |
| `windows.vadyarascan` | VAD YARA 扫描 | 进程内存区域匹配 |
| `windows.malfind` | 注入代码检测 | RWX 内存区域 |
| `windows.memmap` | 内存映射 | 虚拟→物理地址转换 |
| `windows.procdump` | dump 进程内存 | 进程全部内存页 |
| `windows.dumpfiles` | 从内存提取文件 | 缓存的文件对象 |

### 4.4 网络类

| 插件 | 功能 | 数据来源 |
|------|------|---------|
| `windows.netscan` | 网络连接扫描 | 池标记 `TcpE`/`UdpA` |
| `windows.netstat` | 网络连接（链表） | TCP/UDP 端点链表 |
| `windows.dns_cache` | DNS 缓存 | 系统 DNS 解析器缓存 |

### 4.5 注册表类

| 插件 | 功能 | 数据来源 |
|------|------|---------|
| `windows.hivelist` | Hive 列表 | 注册表 Hive 结构 |
| `windows.hivescan` | 扫描所有 Hive | 池标记 `CM10` |
| `windows.printkey` | 打印键/值 | 指定 Hive 的键路径 |
| `windows.userassist` | 用户执行历史 | NTUSER.DAT\UserAssist |
| `windows.shellbags` | 文件夹浏览历史 | USRCLASS.DAT\ShellBags |
| `windows.shimcache` | 应用兼容性缓存 | AppCompatCache |
| `windows.amcache` | AmCache 解析（★2025新） | AmCache.hve |

### 4.6 凭据类

| 插件 | 功能 | 数据来源 |
|------|------|---------|
| `windows.hashdump` | NTLM/LM 哈希提取 | SAM 注册表 Hive |
| `windows.lsadump` | LSA 凭据提取 | LSA 机密/缓存 |
| `windows.cachedump` | 域缓存凭据 | MSCache v2 |
| `windows.kerberos_tickets` | Kerberos 票据 | LSA Kerberos 缓存 |

### 4.7 内核/驱动类

| 插件 | 功能 | 数据来源 |
|------|------|---------|
| `windows.ssdt` | SSDT 表内容 | KeServiceDescriptorTable |
| `windows.callbacks` | 系统回调 | Ps/Cm/Io 回调数组 |
| `windows.driverirp` | 驱动 IRP 函数表 | DRIVER_OBJECT.MajorFunction |
| `windows.devicetree` | 设备对象树 | \Driver\ 设备栈 |
| `windows.timers` | 内核定时器 | KiTimerTable |
| `windows.atomscan` | 全局 Atom 表 | 全局 Atom Table |
| `windows.symlinkscan` | 符号链接 | \??\ 对象管理器目录 |

### 4.8 文件系统类

| 插件 | 功能 | 数据来源 |
|------|------|---------|
| `windows.filescan` | 文件对象扫描 | 池标记 `File` |
| `windows.mftscan` | MFT 条目扫描 | 池标记 `MFT ` |
| `windows.dumpfiles` | 提取文件内容 | FILE_OBJECT 缓存 |

### 4.9 新增插件（2025 v2.11.0+）

| 插件 | 功能 | 取证价值 |
|------|------|---------|
| `windows.cmdscan` | 命令历史缓冲区扫描 | 恢复 cmd/PowerShell 命令 |
| `windows.consoles` | 控制台进程信息 | 残留终端内容 |
| `windows.debugregisters` | CPU 调试寄存器 | 反调试/DR寄存器篡改 |
| `windows.orphan_kernel_threads` | 孤儿内核线程（★高价值） | Rootkit 注入内核线程 |
| `windows.scheduled_tasks` | 计划任务枚举 | 持久化机制检测 |
| `windows.unhooked_system_calls` | 未挂钩系统调用（★高价值） | 内核 Rootkit 检测 |
| `windows.pe_symbols` | PE 调试符号提取 | 逆向辅助 |
| `windows.skeleton_key_check` | Skeleton Key 检测 | 域控后门检测 |
| `windows.poolscanner` | 通用池扫描 | 自定义取证扫描 |

---

## 五、常用命令（20个高频）

```bash
# 1. 系统概述
vol3 -f memory.raw windows.info              # OS 版本/内核版本/架构

# 2. 进程分析
vol3 -f memory.raw windows.pslist            # 进程列表
vol3 -f memory.raw windows.pstree            # 进程树
vol3 -f memory.raw windows.psscan            # 扫描隐藏进程
vol3 -f memory.raw windows.cmdline           # 所有命令行
vol3 -f memory.raw windows.cmdline --filters "PID eq <PID>"

# 3. DLL 分析
vol3 -f memory.raw windows.dlllist --pid <PID>
vol3 -f memory.raw windows.ldrmodules --pid <PID>

# 4. 网络
vol3 -f memory.raw windows.netscan           # 所有网络连接
vol3 -f memory.raw windows.netscan --filters "State contains 'ESTABLISHED'"

# 5. 注入检测
vol3 -f memory.raw windows.malfind           # 扫描所有进程
vol3 -f memory.raw windows.malfind --pid <PID>
vol3 -f memory.raw windows.vadyarascan --yara-file rules.yar --pid <PID>

# 6. 驱动/Rootkit
vol3 -f memory.raw windows.modules           # 内核模块列表
vol3 -f memory.raw windows.modscan           # 扫描隐藏驱动
vol3 -f memory.raw windows.callbacks         # 系统回调
vol3 -f memory.raw windows.ssdt              # SSDT 检查
vol3 -f memory.raw windows.orphan_kernel_threads  # 孤儿线程 (2025新)

# 7. 凭据
vol3 -f memory.raw windows.hashdump          # NTLM 哈希
vol3 -f memory.raw windows.lsadump           # LSA 凭据

# 8. 注册表
vol3 -f memory.raw windows.hivelist          # Hive 列表
vol3 -f memory.raw windows.userassist        # 执行历史

# 9. Dump
vol3 -f memory.raw windows.procdump --pid <PID> --dump-dir output/
vol3 -f memory.raw windows.dumpfiles --physaddr <ADDR> --dump-dir output/

# 10. 输出为 CSV 供 Excel/Timeline 分析
vol3 -f memory.raw windows.pslist -r csv > pslist.csv
vol3 -f memory.raw windows.netscan -r csv > netscan.csv
```

---

## 六、与其他工具联动

### 6.1 MemProcFS

```bash
# 先用 MemProcFS 快速浏览
MemProcFS.exe -device memory.raw -forensic 1
# M:\forensic\csv\ → 自动生成时间线
# M:\sys\proc\ → 按 PID 浏览进程
# 发现可疑后 → 回到 Volatility 深度分析特定 PID
vol3 -f memory.raw windows.malfind --pid <SUSPICIOUS_PID>
```

### 6.2 YARA

```bash
# VAD YARA 扫描 (仅扫描进程内存)
vol3 -f memory.raw windows.vadyarascan --yara-file /rules/malware_index.yar

# 提取后单独 YARA 扫描
vol3 -f memory.raw windows.procdump --pid <PID> --dump-dir dumps/
yara -r /rules/ dumps/
```

### 6.3 Hashcat

```bash
# hashdump → NT hash → hashcat
vol3 -f memory.raw windows.hashdump -r csv > hashes.csv
# 提取 NTLM 列:
cat hashes.csv | cut -d',' -f3,4 > ntlm_hashes.txt
hashcat -m 1000 ntlm_hashes.txt /usr/share/wordlists/rockyou.txt
```

### 6.4 pypykatz

```bash
vol3 -f memory.raw windows.procdump --pid $(vol3 -f memory.raw windows.pslist | grep lsass | awk '{print $1}') --dump-dir output/
pypykatz lsa minidump output/lsass.dmp
```

---

## 七、常见问题

### 7.1 符号表问题

```bash
# 症状: "No suitable symbol table found" / 挂起不动
# 解决:
# 1. 等待自动下载（首次 ~30s）
# 2. 手动下载符号包
git clone https://github.com/volatilityfoundation/volatility3-symbols.git
vol3 -s volatility3-symbols/ -f memory.raw windows.pslist
# 3. 离线环境: 在有网络的机器上先运行一次，缓存 ISF → 复制到离线环境
```

### 7.2 内存格式兼容性

```bash
# Vol3 支持: raw/dd, dmp (Microsoft crash dump), vmem (VMware), 
#            vmss (VMware 快照), lime (Linux), hiberfil (Windows 休眠)
# 不支持: EWF/E01 (需先用 ewf-tools 转换为 raw)
ewfexport image.E01 -t image.raw
vol3 -f image.raw windows.pslist
```

### 7.3 大镜像性能

```bash
# >100GB 内存镜像优化:
# 1. 使用 SSD 存储镜像文件
# 2. 使用 --filters 限制输出
# 3. 先 psscan 找目标 → 再按 PID 分析
vol3 -f large.raw windows.psscan -r csv > psscan.csv
# 定位可疑 PID → 针对性分析
vol3 -f large.raw windows.malfind --pid <PID>
# 4. 优先使用快速插件 (pslist > psscan, netscan > 全量 dump)
```

### 7.4 内存 dump 不完整

```bash
# 症状: "Invalid address" / "Unable to read"
# 原因: dump 工具未正确捕获所有内存页（尤其是锁定/设备内存）
# 解决:
# 1. 更换获取工具 (Belkasoft 内核驱动通常更完整)
# 2. 尝试不同工具交叉验证
# 3. 缺失的内核页可能是恶意软件专门锁定的 → 本身就是信号
```

---

## 八、学习资源

- **官方文档**: volatility3.readthedocs.io
- **GitHub**: github.com/volatilityfoundation/volatility3
- **符号表**: github.com/volatilityfoundation/volatility3-symbols
- **SANS FOR508**: 配套 Volatility 3 Cheat Sheet v3.0
- **DEF CON 33** (2025): "Effectively Detecting Modern Malware with Volatility 3"
- **The Art of Memory Forensics** (Ligh, Case, Levy, Walters) — 理论圣经

---

## 相关页面

- [[03-技术体系/03.3-内存取证/Windows内存取证深度指南|Windows 内存取证深度指南]]
- [[03-技术体系/03.3-内存取证/内存取证基础|内存取证基础]]
- [[03-技术体系/03.3-内存取证/进程枚举与分析|进程枚举与分析]]
- [[03-技术体系/03.3-内存取证/恶意代码内存检测|恶意代码内存检测]]
- [[03-技术体系/03.3-内存取证/macOS内存取证深度指南|macOS 内存取证深度指南]]
- [[05-工具平台/移动取证商业工具态势-2025-2026|商业取证工具态势]]
