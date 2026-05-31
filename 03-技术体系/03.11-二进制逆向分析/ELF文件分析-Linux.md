---
tags: [技术体系, 逆向]
category: 二进制逆向分析
aliases: [ELF文件]
created: 2024-06-15
---

# ELF 文件分析 (Linux)

## 概述

ELF (Executable and Linkable Format) 是 Linux/Unix 系统的标准可执行文件格式，涵盖可执行文件、共享库 (`.so`)、目标文件 (`.o`) 和 core dump 文件。Linux 服务器取证和 IoT/嵌入式设备分析中，ELF 结构理解至关重要。

## ELF 文件结构

### 1. ELF Header (e_ident + ELF64_Ehdr)
```bash
readelf -h /bin/ls
```
关键字段：
- `e_ident[EI_CLASS]`: 1=32位, 2=64位 (ELFCLASS32/ELFCLASS64)
- `e_ident[EI_DATA]`: 1=小端, 2=大端（ARM/MIPS 取证注意大小端)
- `e_entry`: 程序入口点虚拟地址
- `e_phoff`: Program Header Table 的文件偏移
- `e_shoff`: Section Header Table 的文件偏移
- `e_type`: ET_EXEC（可执行）/ET_DYN（共享对象，PIE/共享库)/ET_CORE（核心转储)

### 2. Program Header Table (运行时视图)
描述运行时段（Segment）信息：
- `PT_LOAD`: 可加载段，指定加载到内存的基址和权限（R/W/E)
- `PT_DYNAMIC`: 动态链接信息（.dynamic 节)
- `PT_INTERP`: 解释器路径（如 `/lib64/ld-linux-x86-64.so.2`）—— 恶意修改解释器可实现劫持
- `PT_GNU_STACK` / `PT_GNU_RELRO` / `PT_NOTE`: 安全特性标记

取证实践：
```bash
# 查看所有程序头
readelf -l /bin/bash

# 检查 ELF 为 PIE 还是 NO-PIE（影响 ASLR 行为）
readelf -h binary | grep Type
```

### 3. Section Header Table (链接视图)

| 节区 | 作用 | 取证意义 |
|------|------|---------|
| `.text` | 可执行指令 | 代码完整性校验 |
| `.rodata` | 只读数据（字符串/跳转表） | 提取硬编码 URL/IP/路径 |
| `.data` | 已初始化全局变量 | 提取配置信息 |
| `.bss` | 未初始化全局变量（不占文件空间） | 无直接盘数据 |
| `.plt` | Procedure Linkage Table | 动态调用解析入口 |
| `.got` / `.got.plt` | Global Offset Table | 库函数实际地址缓存 |
| `.dynamic` | 动态链接元信息 | 依赖库清单、初始化函数 |
| `.init` / `.fini` | 初始化/终止代码 | 构造函数检查 |
| `.interp` | 解释器路径 | 动态链接器路径 |
| `.comment` | 编译器/链接器版本信息 | 取证溯源 |
| `.gnu.hash` | 符号哈希表（加速动态绑定） | 符号分析 |

### 4. GOT 与 PLT 机制（动态链接核心）

```
调用 printf() 的流程:
源代码 -> call printf@PLT
    PLT[0]: 调用动态链接器入口 (ld-linux.so)
    PLT[n]: jmp *GOT[n] --> 首次:跳回PLT解析 --> 之后:直接跳转真实printf地址
```

- **GOT 覆写攻击**: 如果攻击者能写 GOT 表，可将 `free()` 指向 `system()`，实现任意代码执行
- **PLT/GOT Hook**: rootkit 常用手法，通过修改 GOT 项来劫持函数调用

### 5. 动态段 (.dynamic)
```bash
readelf -d /bin/ls
```
关键标签：
- `NEEDED`: 依赖的共享库（取证时:缺失/多余库可疑)
- `SONAME`: 共享库自身的规范名称
- `INIT`/`FINI`: 初始化/终止函数地址
- `RUNPATH`/`RPATH`: 库搜索路径（恶意程序可能注入伪装库)

## 取证工具与命令

```bash
# 文件类型识别
file /bin/ls

# 查看 ELF 头
readelf -h mal.bin

# 列出所有符号（包含函数名、变量名）
readelf -s binary | grep FUNC

# 查看节区信息
readelf -S binary
objdump -h binary

# 反汇编所有节区
objdump -d binary > disasm.txt

# 提取 .rodata 中的字符串（取证常用）
strings -t x binary | head -200

# 查看依赖库
ldd binary          # 注意:不要对不信任二进制直接运行 ldd（可能触发代码执行）
objdump -p binary | grep NEEDED  # 更安全的替代
readelf -d binary | grep NEEDED

# ELF 段/节提取
objcopy -j .rodata binary rodata.bin
```

## ELF 分析在取证调查中的应用

1. **rootkit 检测** - 检查 LD_PRELOAD 注入、PLT/GOT Hook、修改后的系统库
2. **文件时间伪造** - 对比 ELF 内嵌编译时间与文件系统时间戳，识别 timestomp 攻击
3. **静态链接异常** - 恶意程序常静态编译（gcc -static）以避免库依赖和 ldd 追踪
4. **解释器篡改** - 修改 .interp 指向恶意 ld 实现劫持
5. **core dump 分析** - 崩溃进程 core 文件可通过 gdb 恢复运行时状态，获取当时寄存器/内存/调用栈信息

## 典型 CTF 分析流程

1. `file` -> 确认文件类型和位数
2. `checksec` (pwntools) -> 检查安全机制（NX, PIE, Canary, RELRO）
3. `strings` -> 提取线索字符串和函数名
4. `readelf -h -l -S -s -d` -> 全面解析结构
5. [[../03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|IDA/Ghidra]] 反汇编关键函数
6. [[../03.11-二进制逆向分析/动态调试-x64dbg-lldb|gdb/lldb]] 动态追踪执行流程

## 相关页面
- [[../03.11-二进制逆向分析/PE文件分析-Windows|PE 文件分析]]
- [[../03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|静态反汇编]]
- [[../03.11-二进制逆向分析/加壳与脱壳|加壳与脱壳]]
