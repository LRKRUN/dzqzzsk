---
tags: [技术体系, 逆向]
category: 二进制逆向分析
aliases: [PE文件, Portable Executable]
created: 2024-06-15
---

# PE 文件分析 (Windows)

## 概述

PE (Portable Executable) 是 Windows 操作系统的可执行文件格式，涵盖 `.exe`、`.dll`、`.sys`、`.ocx` 等文件类型。PE 格式源自 COFF (Common Object File Format)，是 Windows 取证和恶意软件分析中最常遇到的二进制格式。

## PE 文件结构

### 1. DOS Header (IMAGE_DOS_HEADER)
- 前 64 字节，以 `MZ` (4D 5A) 魔数开头
- `e_lfanew` 字段（偏移 0x3C）指向 PE 签名位置，是解析 PE 结构的入口
- DOS Stub 通常包含 "This program cannot be run in DOS mode" 字符串

### 2. PE Signature & COFF Header
- PE 签名：`PE\0\0` (50 45 00 00)，4 字节
- COFF Header (IMAGE_FILE_HEADER) 包含：
  - `Machine`: 目标 CPU 架构（0x014C = x86, 0x8664 = x64）
  - `NumberOfSections`: 节表数量
  - `TimeDateStamp`: 编译时间戳（可关联取证时间线)
  - `Characteristics`: 文件属性标志（DLL/EXE 等）

### 3. Optional Header (IMAGE_OPTIONAL_HEADER)
- `Magic`: 0x10B = PE32, 0x20B = PE32+
- `AddressOfEntryPoint`: 程序入口点 RVA（恶意软件常修改指向恶意代码段)
- `ImageBase`: 首选加载基址（64位: 0x140000000, 32位: 0x400000）
- `Subsystem`: 1=Native, 2=GUI, 3=Console（取证时判断程序是否有界面)
- `DataDirectory[16]`: 数据目录表，指向导出表/导入表/资源/重定位/TLS/调试信息等

### 4. Section Table (节表)
每个 IMAGE_SECTION_HEADER 描述一个节区：

| 节区名称 | 典型内容 | 取证关注点 |
|---------|---------|-----------|
| `.text` | 可执行代码 | 恶意代码注入检测、代码段哈希比对 |
| `.data` | 已初始化全局变量 | 硬编码配置、C2地址 |
| `.rdata` | 只读数据（含导入导出表） | API调用分析 |
| `.rsrc` | 资源（图标/位图/字符串/PE） | 内嵌恶意载荷、钓鱼资源 |
| `.reloc` | 基址重定位表 | ASLR相关分析 |

### 5. Import Table (IAT)
- 记录程序依赖的 DLL 和导入函数
- 取证分析中通过 IAT 判断程序功能：`CreateRemoteThread` + `VirtualAllocEx` 暗示进程注入，`RegSetValue` 暗示持久化，`URLDownloadToFile` 暗示下载器
- 导入函数稀疏或使用 `LoadLibrary`/`GetProcAddress` 动态解析，是加壳或混淆的迹象

### 6. Export Table (EAT)
- DLL 对外导出的函数/名称/序号
- `NumberOfNames` 和 `AddressOfFunctions` 数组
- 恶意 DLL 常通过 EAT 导出伪造的正常函数名来混淆分析

### 7. Resources (.rsrc 节)
- 三层目录结构：Type -> Name -> Language
- 可藏匿 PE 文件、shellcode、加密配置
- 使用 Resource Hacker 提取分析

## 取证分析工具

| 工具 | 用途 |
|------|------|
| PEview | 查看 PE 结构，解析所有头部和节表 |
| PE-bear | 现代化 PE 查看器，支持对比分析 |
| CFF Explorer | 编辑 PE 结构，修复/重建 PE |
| Detect It Easy (DIE) | 查壳、编译器识别、熵值分析 |
| pestudio | 恶意软件初步分类（导入评分、字符串分析、时间戳异常) |
| Resource Hacker | 查看/提取 PE 资源节 |

## PE 分析在取证中的应用

1. **编译时间戳验证** - 与文件系统 MACB 时间对比，识别时间篡改（timestomp)
2. **导入表行为预判** - 根据导入函数清单快速判定样本行为模式
3. **数字签名校验** - `sigcheck -i` 验证签名完整性与签名链
4. **区段熵值扫描** - 高熵值节区（>7.0）可能表示加密/压缩/加壳
5. **PE 资源提取** - 提取合法签名资源的白利用分析

## 常用 PowerShell 脚本

```powershell
# 获取 PE 编译时间
(Get-Item "malware.exe").VersionInfo | fl *

# 批量检查签名
Get-ChildItem -Recurse -Include *.exe,*.dll | Get-AuthenticodeSignature | Where-Object {$_.Status -ne "Valid"}
```

## 相关页面
- [[../03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]
- [[../03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|静态反汇编]]
- [[../03.11-二进制逆向分析/加壳与脱壳|加壳与脱壳]]
- [[../03.11-二进制逆向分析/动态调试-x64dbg-lldb|动态调试]]
