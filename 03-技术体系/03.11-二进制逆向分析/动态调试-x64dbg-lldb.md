---
tags: [技术体系, 逆向]
category: 二进制逆向分析
created: 2024-06-15
---

# 动态调试：x64dbg 与 lldb

## 概述

动态调试在静态分析无法确定程序行为时介入，通过运行时观察寄存器、内存、栈和指令流来理解程序的实际执行路径。恶意软件取证分析中，动态调试可以绕过加壳/混淆层，捕获解密后的 shellcode 和 C2 通信数据。

## 断点类型

| 类型 | 实现 | 使用场景 |
|------|------|---------|
| **软件断点** (INT3, 0xCC) | 修改指令为 `INT 3` | API 调用拦截、关键分支标记 |
| **硬件断点** (DR0-DR3) | 利用 x86 调试寄存器 | 内存写/访问监控（反篡改检测) |
| **内存断点** | 修改页属性为 PAGE_GUARD / PAGE_NOACCESS | 监控特定内存区域访问 |

**技巧**: 软件断点数量不限但可被检测（代码完整性校验)，硬件断点仅4个但不可检测（不修改代码），内存断点在跨页场景表现不稳定。

## x64dbg (Windows PE 调试)

### 基本操作
```
加载文件: File -> Open (或拖拽 exe)
常用快捷键:
  F2      - 设置/取消软件断点 (INT3)
  F7      - 单步步入 (Step Into call 指令进入函数内部)
  F8      - 单步步过 (Step Over 执行当前行到下一行)
  F9      - 运行 / 恢复执行
  Ctrl+F2 - 重新加载并运行
  Ctrl+G  - 跳转到指定地址/表达式
  Alt+X   - 为表达式设置新的运行断点
  ;       - 添加注释 (类似 IDA)
  :       - 添加标签/标签名 (如 ":GetCipherKey")
```

### 核心面板
| 面板 | 功能 | 取证用途 |
|------|------|---------|
| **CPU Disassembly** | 当前 EIP/RIP 处反汇编 | 追踪程序执行流向 |
| **Registers** | EAX-EBP, ESP, EIP/RIP, EFLAGS | 观察返回值、参数传递 |
| **Stack** | ESP 指向内存区域 | 追踪函数调用链、参数，溢出检测 |
| **Dump** | 任意内存地址的 Hex 视图 | 观察解密缓冲区、网络包内容 |
| **Memory Map** | 全部已分配内存区域 | 查看 DLL 基址、堆/栈边界 |
| **Symbols** | 导入/导出/Debug 符号 | 快速定位关键 API |
| **References** | 字符串/API/标签的交叉引用 | 查找字符串或 API 使用位置 |

### x64dbg 高级技巧
```
# 条件断点 (只有 ecx == 5 时触发)
bp CreateFileW ? ecx == 5

# 日志断点 (不中断，仅记录参数)
bp kernelbase.CreateFileW LOG "{a:lpFileName}"

# 脚本 (x64dbg 内置脚本语言)
log "EIP: {eip}, EAX: {eax}"
$result = mod.base("kernel32.dll")
```

- **Run to User Code** (Alt+F9): 绕过系统库代码，直接回到用户模块
- **DLL 入口断点**: Options -> Preferences -> System Breakpoint -> DLL Entry
- **Trace Into/Over**: 自动记录每条指令的执行，用于回放分析
- **Scylla 插件**: dump 内存中的 PE 并重建 IAT (脱壳)

## lldb (macOS / Linux 调试)

### 基本命令
```bash
# 加载二进制
lldb ./suspicious_binary
# 或附加到运行进程
lldb -p <pid>

# lldb 常用命令
(lldb) breakpoint set -n main               # 在 main 函数设断点
(lldb) breakpoint set -n malloc_error_break  # 调试内存错误
(lldb) breakpoint set -a 0x100003f00        # 按地址设断点
(lldb) r                                     # run 运行程序
(lldb) s                                     # step in 步入
(lldb) n                                     # step over 步过
(lldb) c                                     # continue 继续
(lldb) bt                                    # backtrace 调用栈
(lldb) frame info                            # 当前栈帧
(lldb) register read -a                      # 读取所有寄存器
(lldb) register write rax 0x41414141         # 修改寄存器值
(lldb) memory read 0x1000 -c 64             # 读 64 字节内存
(lldb) memory write 0x1000 0x90 0x90 0x90   # 写内存 (NOP)
(lldb) disassemble -f                        # 反汇编当前函数
(lldb) image list                            # 列出加载的模块
(lldb) expression -- $eax                    # 查看 eax
(lldb) expression -- (char*)$rsi             # 强制类型转换查看字符串
(lldb) process save-core /tmp/dump.core      # dump 进程 core
```

### 针对守护进程/后台进程的调试
```
# 创建 launch.json (Xcode 工程)
# 或使用 debugserver + lldb 远程调试 iOS 设备

# macOS: 给 lldb 调试权限
# 系统完整性保护 (SIP) 默认阻止调试系统进程
# csrutil disable (恢复模式下操作, 取证环境可用)
```

## 反调试技术与绕过

| 反调试技术 | 检测原理 | 绕过方法 |
|-----------|---------|---------|
| **IsDebuggerPresent()** | 读取 PEB.BeingDebugged 标志 | 启动前设 EB+2=0 修改 |
| **NtGlobalFlag** | PEB.NtGlobalFlag 0x70 特征 | 将标志位清零 |
| **CheckRemoteDebuggerPresent** | 检查远程调试端口 | 修改返回值 |
| **NtQueryInformationProcess** | ProcessDebugPort 非零 | hook API 返回 0 |
| **OutputDebugString + GetLastError** | 调试器不设错误码 | 修改 GetLastError 返回值 |
| **CloseHandle 异常** | 调用 CloseHandle(0xDEADBEEF) 看是否抛出异常 | 在调试器中拦截异常 |
| **TLS Callback** | 线程局部存储回调在 EntryPoint 前执行 | x64dbg: Options -> System Breakpoint -> TLS Callback |
| **rdtsc 时间差** | 检测指令执行时间是否异常 | NOP 掉时间差比较 |
| **ptrace (PTRACE_TRACEME)** | Linux 防止被调试 | LD_PRELOAD 包装 ptrace 返回 0 |
| **sysctl (macOS)** | 检查 P_TRACED 标志 | 拦截 sysctl 调用结果 |

### x64dbg 反反调试插件
- **ScyllaHide**: 钩子反调试 API，隐藏调试器
- **TitanHide**: 内核级反反调试驱动 (更隐蔽)
- **HyperHide**: 基于 Hypervisor 的调试器隐藏

### lldb 反反调试
```python
# lldb Python 脚本绕过 ptrace
# breakpoint command add -s python
def ptrace_bypass(frame, bp_loc, dict):
    frame.registers[0].value = "0"  # 修改 ptrace 返回值为 0
    return False  # 不停止
```

## 取证分析中的调试应用

1. **分析加密通信** - 在 `send`/`WSASend` 设断点，dump 加密前的明文缓冲区（尤其是自定义加密协议）
2. **提取内存中的配置** - 在 `CryptDecrypt`/`RegQueryValueEx` 后断点，查看解密后的字符串
3. **捕获反射注入的 DLL** - 在 `CreateRemoteThread` 返回后 suspend 目标线程，dump 远程内存为 DLL 文件
4. **监控文件/注册表操作** - 在 `CreateFileW`/`RegSetValueEx` 设日志断点，输出操作目标和参数
5. **检测进程空洞 (Process Hollowing)** - 对比 PE 磁盘文件与内存中 .text 段哈希，识别代码覆盖

## 相关页面
- [[../03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|静态反汇编 (IDA/Ghidra)]]
- [[../03.11-二进制逆向分析/加壳与脱壳|加壳与脱壳]]
- [[../03.11-二进制逆向分析/反逆向与混淆对抗|反逆向与混淆对抗]]
- [[../03.11-二进制逆向分析/PE文件分析-Windows|PE 文件分析]]
- [[../03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]
