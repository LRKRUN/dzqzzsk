---
tags: [技术体系, 逆向]
category: 二进制逆向分析
created: 2024-06-15
---

# 静态反汇编：IDA Pro 与 Ghidra

## 反汇编 vs 反编译

- **反汇编 (Disassembly)**: 将机器码翻译为汇编语言，线性/递归式逐条翻译
- **反编译 (Decompilation)**: 将汇编进一步还原为类 C 伪代码，便于理解程序逻辑
- 两种分析互补：反汇编精确追踪寄存器/内存操作，反编译快速理解算法和控制流

## IDA Pro 工作流程

### 1. 加载文件
```
File -> Open -> 选择二进制
```
- **Binary File 加载器**: 自动识别 PE/ELF/Mach-O，加载到虚拟地址空间
- **Manual Load**: 指定基址、偏移加载 raw 二进制（固件/shellcode 等裸代码)

### 2. 自动分析 (Auto-Analysis)
- **识别函数入口**: 算法扫描 call 指令目标 + FLIRT 签名匹配已知库函数
- **FLIRT (Fast Library Identification and Recognition Technology)**: 匹配静态链接库的函数签名，自动重命名标准库函数
  - 自定义 FLIRT 签名: 使用 `pelf`/`pcf`/`sigmake` 工具链
  - 社区签名集: [Hex-Rays FLIRT GitHub](https://github.com/push0ebp/sig-database)
- **栈帧分析**: 计算函数局部变量偏移，如果 IDA 栈分析错误，按 `Alt+K` 修正栈指针
- **交叉引用 (Xrefs)**: 按 `X` 查看当前符号的所有引用位置，追踪数据/代码流

### 3. IDA 核心视图
| 视图 | 快捷键 | 用途 |
|------|-------|------|
| Disassembly | 主视图 | 汇编级指令分析 |
| Hex View | F2 | 查看/编辑原始十六进制 |
| Strings Window | Shift+F12 | 所有可打印字符串（URL/IP/注册表路径线索) |
| Imports/Exports | Shift+F11 | 导入/导出函数列表 |
| Functions Window | 左侧面板 | 所有已识别函数清单 |
| Graph View | Space | 函数控制流图（CFG) |
| Pseudocode (Hex-Rays) | F5 | 伪 C 代码（需授权 Decompiler) |

### 4. IDA 分析技巧
- **重命名变量**: 选中后按 `N`，便于阅读（把 `dword_401000` 改为 `c2_server_port`)
- **类型定义**: 按 `Y` 设置变量/参数类型（如 `SOCKET s` / `BYTE *buf` / `DWORD *out`)
- **结构体定义**: Shift+F9 打开 Structures 窗口，按 `Ins` 创建自定义结构体（如解析私有协议）
- **注释**: `;` 添加注释，`Shift+;` 添加可重复注释（所有引用位置可见)
- **Patch 程序**: 在 Hex View 中按 F2 编辑字节，File -> Produce file -> Create DIF file 导出补丁

### 5. IDA Python 脚本 (idapython)
```python
# 遍历所有函数并输出地址和名称
import idautils
for ea in idautils.Functions():
    name = idc.get_func_name(ea)
    print(f"0x{ea:X}: {name}")

# 获取指定地址的交叉引用
for xref in idautils.XrefsTo(0x401000):
    print(f"Referenced from: 0x{xref.frm:X} ({xref.type})")

# 搜索所有对 RegSetValueExW 的调用
for xref in idautils.CodeRefsTo(LocByName("RegSetValueExW"), 0):
    print(f"RegSetValueExW called at 0x{xref:X}")
```
插件生态: **IDAPython** (自动化), **Lighthouse** (代码覆盖分析), **findcrypt-yara** (密码学常数识别), **Diaphora** (二进制差异比对)

## Ghidra 工作流程

### 1. 创建项目与导入
```
File -> New Project (Non-Shared)
File -> Import File -> 选择二进制
```
- 支持 PE/ELF/Mach-O/ARM固件/Android DEX/.NET 等格式
- 不需要像 IDA 那样选择加载器，Ghidra 自动处理

### 2. 打开 CodeBrowser 并自动分析
```
双击文件 -> Analyze -> 选择分析选项 -> Analyze
```
核心分析选项:
- **Decompiler Parameter ID**: 跨函数类型传播，提高反编译准确性
- **Windows x86 PE x64 Analyzer / ELF Analyzer / Mach-O Analyzer**: 平台特定分析
- **Function Start Patterns**: 扫描函数序言（push ebp; mov ebp, esp）定位函数入口
- **DWARF / PDB 调试信息解析**: 导入符号信息大幅改善可读性

### 3. Ghidra 核心功能
| 功能 | 操作 | 说明 |
|------|------|------|
| Listing View | 主窗口 | 类似 IDA Disassembly 视图 |
| Decompiler | 右侧默认窗口 | 反编译伪 C 代码（免费) |
| Symbol Tree | 左侧树 | 分类显示 Imports/Exports/Functions/Labels/Classes |
| Xrefs | 右键 -> References | 查看引用，与 IDA Xrefs 一致 |
| Function Graph | Ctrl+Shift+G | 函数控制流图 |
| Search -> For Strings / Memory | Ctrl+F / Ctrl+Shift+E | 字符串和字节序列搜索 |
| Patch Instruction | Ctrl+Shift+G | 十六进制直接编辑 |
| Bookmarks | Ctrl+D | 添加书签便于定位 |

### 4. Ghidra 脚本 (Python / Java)
```python
# Ghidra Python 脚本示例: 列出所有函数
fm = currentProgram.getFunctionManager()
for func in fm.getFunctions(True):
    print("{} @ 0x{}".format(func.getName(), func.getEntryPoint()))

# 搜索特定字符串引用
listing = currentProgram.getListing()
mem = currentProgram.getMemory()
data = mem.getBytes(addr, length)
```

### 5. Ghidra Version Tracking（版本追踪）
```
Tools -> Version Tracking -> New Session
```
- 对比同一家族恶意软件的两个样本，定位修改的函数
- 用于补丁分析、0day 漏洞研究

## IDA Pro vs Ghidra 选型

| 场景 | 推荐工具 | 理由 |
|------|---------|------|
| Windows PE 恶意软件分析 | IDA Pro | FLIRT 库丰富，WinDBG 调试集成 |
| Linux ELF 分析 | Ghidra / IDA | 两者均优，Ghidra 免费 |
| ARM/MIPS 嵌入式固件 | Ghidra | 多架构支持原生，分析器全面 |
| .NET / Java 字节码 | dnSpy / JD-GUI (Ghidra 辅助) | 专用反编译器效果更好 |
| 大规模自动化批量分析 | Ghidra (无头模式) | 免费 API，可脚本批量处理 |
| 漏洞利用开发 | IDA Pro + Hex-Rays | Hex-Rays 反编译质量最高 |
| 预算有限/入门学习 | Ghidra | 完全免费开源，功能完整 |
| 团队协作 | Ghidra | Shared Project 支持多人协作 |

## 取证分析中的静态反汇编

1. **恶意样本能力评估** - 通过交叉引用网络流量 API (`WinHttpOpen`/`connect`/`send`) 确认 C2 通信代码
2. **持久化机制定位** - 搜索 `Run` / `RunOnce` / `Schedule Task` 注册表路径硬编码
3. **加密算法识别** - 搜索加密常数（AES S-Box: 0x63 0x7C, Base64 表, CRC32 表）
4. **Shellcode 提取与分析** - 将 `.rsrc` 或网络流量中的 shellcode dump 为 raw 二进制后加载分析
5. **IOC 提取** - 从 .rodata/.rdata 中提取硬编码的域名/IP/URL/User-Agent/加密密钥

## 相关页面
- [[../03.11-二进制逆向分析/PE文件分析-Windows|PE 文件分析]]
- [[../03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]
- [[../03.11-二进制逆向分析/动态调试-x64dbg-lldb|动态调试]]
- [[../03.11-二进制逆向分析/反逆向与混淆对抗|反逆向与混淆对抗]]
- [[../03.11-二进制逆向分析/加壳与脱壳|加壳与脱壳]]
