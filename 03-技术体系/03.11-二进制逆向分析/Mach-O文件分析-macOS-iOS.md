---
tags: [技术体系, 逆向]
category: 二进制逆向分析
aliases: [Mach-O, MachO]
created: 2024-06-15
---

# Mach-O 文件分析 (macOS / iOS)

## 概述

Mach-O 是 macOS、iOS、watchOS 和 tvOS 的标准可执行格式，用于 `.app` 主程序、`.dylib` 动态库、`.framework`、`.bundle` 及内核扩展 `.kext`。macOS/iOS 设备取证、越狱分析和跨平台恶意软件分析中理解 Mach-O 至关重要。

## Mach-O 文件结构

### 1. Mach Header (mach_header / mach_header_64)
```bash
otool -h /bin/ls
```
关键字段：
- `magic`: 0xFEEDFACE (32位), 0xFEEDFACF (64位), 0xCAFEBABE / 0xCAFED00D (Universal Binary)
- `cputype`: CPU_TYPE_X86_64 (0x01000007), CPU_TYPE_ARM64 (0x0100000C)
- `filetype`: MH_EXECUTE (2), MH_DYLIB (6), MH_BUNDLE (8), MH_KEXT_BUNDLE (0xB), MH_DSYM (0xA)
- `ncmds` / `sizeofcmds`: Load Commands 总个数和总大小

### 2. Load Commands (加载命令)
每个 Load Command 以 `cmd` + `cmdsize` 开头：

| LC 类型 | 值 | 作用 | 取证关注点 |
|--------|----|------|----------|
| `LC_SEGMENT_64` (0x19) | 段定义 | __TEXT/__DATA/__LINKEDIT | 内存布局、代码签名范围 |
| `LC_MAIN` (0x80000028) | 入口点 | 取代 LC_UNIXTHREAD | 程序入口偏移 |
| `LC_LOAD_DYLIB` (0xC) | 加载动态库 | 依赖 `.dylib` 列表 | 检测可疑库依赖、Dylib注入 |
| `LC_CODE_SIGNATURE` (0x1D) | 代码签名 | 签名数据链接 | 签名完整性验证 |
| `LC_DYLD_INFO_ONLY` (0x80000022) | 动态链接信息 | 符号绑定/重定位 | dyld 劫持分析 |
| `LC_FUNCTION_STARTS` (0x26) | 函数起始表 | 每个函数的地址 | 辅助反汇编和符号恢复 |
| `LC_UUID` (0x1B) | UUID | 唯一标识符 | dSYM 符号匹配 |
| `LC_RPATH` (0x8000001C) | 运行时路径 | @rpath 搜索路径 | 注入攻击检测 |
| `LC_VERSION_MIN_MACOSX` | 最低系统版本 | SDK 部署目标 | 编译器环境判定 |

### 3. 段与节 (Segments and Sections)

| 段 (Segment) | 典型节 (Section) | 内容 |
|-------------|-----------------|------|
| `__PAGEZERO` | (无, 填充 0) | 32位前4GB空页(64位为4TB)，防 NULL 解引用 |
| `__TEXT` | `__text` | 可执行代码 |
| `__TEXT` | `__objc_methname` | ObjC 方法名（iOS逆向信息富集) |
| `__TEXT` | `__cstring` | C 字符串常量（URL/路径/api_key) |
| `__TEXT` | `__const` | 只读常量 |
| `__TEXT` | `__stubs` | 符号桩（类似 ELF PLT) |
| `__DATA` | `__data` | 已初始化全局变量 |
| `__DATA` | `__bss` | 未初始化变量 |
| `__DATA` | `__la_symbol_ptr` | 懒绑符号指针 |
| `__DATA` | `__objc_classlist` | ObjC 类信息（运行时分析金矿) |
| `__DATA` | `__mod_init_func` | 初始化函数（可能被恶意代码滥用) |
| `__LINKEDIT` | (特殊段) | 符号表/字符串表/签名 |

### 4. Fat Binary (Universal Binary)
```bash
file ./suspicious_app
# 输出: Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64:Mach-O 64-bit executable arm64]

# 查看胖二进制架构列表
lipo -info binary

# 提取特定架构
lipo -thin x86_64 binary -output binary_x86_64
```
Universal Binary 允许单个文件包含 x86_64 + arm64 切片，macOS 和 Apple Silicon 过渡阶段需要关注两套架构的代码逻辑是否一致。

### 5. 代码签名 (LC_CODE_SIGNATURE)
```bash
# 查看签名信息
codesign -dvvv /Applications/Safari.app

# 验证签名完整性
codesign --verify --verbose /usr/bin/login

# 提取 entitlements
codesign -d --entitlements - /path/to/binary
```
- 代码签名机制：Code Directory（代码页哈希表）+ 签名 seal
- `CS_REQUIRE_LV`（Library Validation）标志限制 dylib 加载来源
- `amfid` (Apple Mobile File Integrity) 守护进程在内核层验证 iOS 签名

## 取证分析工具

```bash
# otool - 系统自带，查看 Mach-O 结构
otool -hvl binary          # 查看 Mach Header + Load Commands
otool -L binary            # 查看所有依赖库（检测 Dylib 注入)
otool -l binary | grep cryptid  # 检查文件是否加密 (iOS App加密: cryptid=1)

# jtool2 - 社区替代，功能更丰富
jtool2 -l binary           # 解析 Load Commands
jtool2 --sig binary        # 显示代码签名详情
jtool2 -S binary           # 反汇编符号表
jtool2 --ent binary        # 提取 entitlements

# MachOView (GUI) - 图形化浏览 Mach-O 结构

# dyldinfo - 动态链接信息
dyldinfo -exports binary   # 查看导出符号
dyldinfo -bind binary      # 查看绑定信息

# strings - 提取二进制内的线索文本
strings - binary | grep -E 'http|https|\.com' | sort -u
```

## Mach-O 取证应用

1. **Dylib 注入检测** - `otool -L` 列出所有依赖库，检查异常路径加载（如从 `/tmp/` 加载 `.dylib`)
2. **`__mod_init_func` 滥用** - 恶意代码常通过初始化函数（在 main 前运行）执行 payload
3. **加密段分析** - 检查 `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64`，cryptid 标志表示文件被 FairPlay 加密
4. **Entitlements 审查** - 检查 `.app` 的 `embedded.mobileprovision` 和 entitlements，识别提权操作
5. **dSYM 符号恢复** - 使用 `atos -o dSYM -l load_address address` 将 crash log 地址转为符号名
6. **`LC_RPATH` 劫持** - 如 rpath 设置为当前目录，存在 dylib 劫持的风险

## iOS 应用解密（FairPlay DRM）
```bash
# 通过越狱设备使用 Clutch
Clutch -i   # 列出已安装应用
Clutch -d <bundle_id>  # 解密并导出 IPA

# 或使用 frida-ios-dump
python3 dump.py <bundle_id>
```

## 相关页面
- [[../03.11-二进制逆向分析/PE文件分析-Windows|PE 文件分析]]
- [[../03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]
- [[../03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|静态反汇编]]
- [[../03.11-二进制逆向分析/反逆向与混淆对抗|反逆向与混淆对抗]]
