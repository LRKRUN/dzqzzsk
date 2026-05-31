---
tags: [工具, 逆向, Python, pyc, 反编译, PyInstaller, PyArmor]
category: 二进制逆向
aliases: [Python Reverse Engineering, pyc反编译, PyInstaller逆向]
related: [基础知识/Python取证编程基础, 二进制分析工具实战指南, 静态反汇编-IDA-Ghidra]
---

# Python 程序逆向深度指南

本页覆盖 Python 打包程序逆向全链路：.pyc 格式、PyInstaller/Nuitka/Cython/PyArmor/PyOxidizer 打包程序的反编译与逆向方法。配合 [[基础知识/Python取证编程基础|Python 取证编程基础]] 了解 Python 在取证中的其他用途。

---

## 一、.pyc 文件格式

### 1.1 文件结构

```
┌──────────────────────────────────┐
│  Magic Number (4 bytes)          │  ← Python 版本标识
│  e.g. 0xA7 0x0D 0x0D 0x0A       │     (3.10 的 magic)
├──────────────────────────────────┤
│  Bit Field (4 bytes)             │  ← PEP 552: 确定性哈希标志
│  0=传统时间戳 / 1=基于源哈希     │
├──────────────────────────────────┤
│  Timestamp or Hash (8 bytes)     │  ← 源码修改时间 / SHA-256前8字节
├──────────────────────────────────┤
│  File Size (4 bytes)             │  ← 原始 .py 文件大小
├──────────────────────────────────┤
│  Code Object (marshal 序列化)     │  ← ★ 核心：字节码 + 常量 + 符号表
│  - co_argcount                   │
│  - co_code (bytes)               │  ← 实际字节码指令序列
│  - co_consts (tuple)             │  ← 所有常量（含嵌套 code object）
│  - co_names (tuple)              │  ← 全局/属性名
│  - co_varnames (tuple)           │  ← 局部变量名
│  - co_filename                   │
│  ...                             │
└──────────────────────────────────┘
```

### 1.2 Magic Number 对照

| Python 版本 | Magic Number (hex) |
|------------|-------------------|
| 3.6 | `33 0D 0D 0A` |
| 3.7 | `42 0D 0D 0A` |
| 3.8 | `55 0D 0D 0A` |
| 3.9 | `61 0D 0D 0A` |
| 3.10 | `6F 0D 0D 0A` |
| 3.11 | `A7 0D 0D 0A` |
| 3.12 | `CB 0D 0D 0A` |

### 1.3 手动解析 pyc 头

```python
import struct

def parse_pyc_header(filepath):
    with open(filepath, 'rb') as f:
        magic = f.read(4)
        bitfield = struct.unpack('<I', f.read(4))[0]
        timestamp_or_hash = f.read(8)
        
        # PEP 552 判断
        if bitfield & 1:
            print(f"Hash-based .pyc, hash={timestamp_or_hash.hex()}")
        else:
            ts = struct.unpack('<I', timestamp_or_hash[:4])[0]
            print(f"Timestamp-based .pyc, ts={ts}")
        
        file_size = struct.unpack('<I', f.read(4))[0]
        print(f"Magic: {magic.hex()}, Source size: {file_size} bytes")
        
        # 剩余部分 → marshal.loads(code_object)
        import marshal
        code = marshal.load(f)
        return code
```

---

## 二、字节码指令集速查

### 2.1 核心 opcode

```python
import dis

# 查看任何函数的字节码:
def example(x):
    if x > 0:
        return x * 2
    return 0

dis.dis(example)
```

```
常见 opcode 识别表:
┌──────────────────────┬─────┬─────────────────────────┐
│ 指令                 │ 字节│ 含义                     │
├──────────────────────┼─────┼─────────────────────────┤
│ LOAD_GLOBAL          │ 116 │ 加载全局变量             │
│ LOAD_FAST            │ 124 │ 加载局部变量             │
│ LOAD_CONST           │ 100 │ 加载常量                 │
│ LOAD_ATTR            │ 106 │ obj.attr                 │
│ STORE_FAST           │ 125 │ 存储到局部变量           │
│ STORE_NAME           │ 90  │ 存储到全局变量           │
│ CALL_FUNCTION        │ 131 │ 函数调用                 │
│ CALL_METHOD          │ 161 │ 方法调用                 │
│ BINARY_ADD           │ 23  │ +                        │
│ BINARY_SUBSCR        │ 25  │ obj[key]                 │
│ COMPARE_OP           │ 107 │ <, >, ==, is ...         │
│ POP_JUMP_IF_FALSE    │ 114 │ if not: jump             │
│ POP_JUMP_IF_TRUE     │ 115 │ if: jump                 │
│ JUMP_ABSOLUTE        │ 113 │ 绝对跳转（循环）         │
│ JUMP_FORWARD         │ 110 │ 相对跳转                 │
│ RETURN_VALUE         │ 83  │ return                   │
│ BUILD_LIST           │ 103 │ [a, b, ...]              │
│ BUILD_MAP            │ 105 │ {k: v, ...}              │
│ IMPORT_NAME          │ 108 │ import module            │
│ RAISE_VARARGS        │ 130 │ raise                    │
│ YIELD_VALUE          │ 86  │ yield (生成器)           │
│ FOR_ITER             │ 93  │ for 循环开始             │
└──────────────────────┴─────┴─────────────────────────┘
```

### 2.2 dis 手动反汇编

```python
import dis, marshal, types

def disassemble_pyc(pyc_path):
    """手动解析 .pyc 并反汇编代码对象"""
    with open(pyc_path, 'rb') as f:
        f.read(16)  # 跳过头
        code = marshal.load(f)
    
    # 递归反汇编所有代码对象
    def recurse(code_obj, depth=0):
        indent = "  " * depth
        print(f"{indent}=== {code_obj.co_name} ===")
        dis.dis(code_obj)
        
        for const in code_obj.co_consts:
            if isinstance(const, types.CodeType):
                recurse(const, depth + 1)
    
    recurse(code)
```

---

## 三、反编译工具矩阵

| 工具 | 支持版本 | 状态 | 特点 |
|------|---------|------|------|
| **pycdc** | ≤ 3.12 | ✅ 活跃维护 | 最推荐，支持新版 Python |
| **pycdas** | ≤ 3.12 | ✅ 活跃维护 | pycdc 的字节码反汇编版 |
| **decompyle3** | 3.7-3.9 | ⚠️ 停更 | 旧版但反编译质量高 |
| **uncompyle6** | ≤ 3.8 | ❌ 2021 停更 | 经典工具，新版已不支持 |
| **pyREtic** | ≤ 3.7 | ❌ 停更 | 逆向工程师专用，可修改字节码 |

### 3.1 pycdc/pycdas 使用

```bash
# 安装
git clone https://github.com/zrax/pycdc.git
cd pycdc && cmake -B build && cmake --build build

# pycdas — 反汇编（类似 dis.dis）
./build/pycdas suspicious.pyc

# pycdc — 反编译（还原 .py 源码）
./build/pycdc suspicious.pyc > recovered.py

# 批量处理
for f in *.pyc; do
    ./build/pycdc "$f" > "${f%.pyc}.py" 2>/dev/null
done
```

### 3.2 decompyle3

```bash
pip install decompyle3
decompyle3 suspicious.pyc          # 输出到 stdout
decompyle3 -o output_dir/ *.pyc   # 批量还原
```

---

## 四、PyInstaller 打包程序逆向

### 4.1 PyInstaller 结构

PyInstaller 将 Python 程序打包为**单文件 .exe**：

```
PyInstaller .exe 结构:
┌────────────────────────────┐
│  Bootloader (C 编译)        │  ← 解压 + 初始化 Python 环境
├────────────────────────────┤
│  CArchive (zlib 压缩)       │  ← PYZ/PYD/DLL 资源
│  - struct 头部             │
│  - TOC (Table of Contents) │  ← ★ 文件索引表
│  - 文件数据块              │
├────────────────────────────┤
│  Overlay                    │  (可选: --onefile 时嵌入)
└────────────────────────────┘
```

### 4.2 pyinstxtractor 提取

```bash
# 下载
git clone https://github.com/extremecoders-re/pyinstxtractor

# 提取 PyInstaller 打包的 exe
python pyinstxtractor.py malware.exe
# 输出: malware.exe_extracted/
#   ├── PYZ-00.pyz_extracted/
#   ├── main.pyc              ← ★ 入口文件
#   ├── python3X.dll
#   └── other dependencies
```

### 4.3 pyc 修复与反编译

PyInstaller 提取的 .pyc 文件**缺少 magic number + 时间戳头部**：

```python
# fix_header.py — 修复从 PyInstaller 提取的 pyc 文件头
import sys, struct, os

def fix_pyc_header(pyc_body_path, output_path, python_version=(3,11)):
    """给裸 code object 添加完整的 pyc 头部"""
    
    # Magic numbers from Python/importlib/_bootstrap_external.py
    MAGIC = {
        (3,8):  b'\x55\x0d\x0d\x0a',
        (3,9):  b'\x61\x0d\x0d\x0a',
        (3,10): b'\x6f\x0d\x0d\x0a',
        (3,11): b'\xa7\x0d\x0d\x0a',
        (3,12): b'\xcb\x0d\x0d\x0a',
    }
    
    magic = MAGIC.get(python_version, b'\xa7\x0d\x0d\x0a')
    
    with open(pyc_body_path, 'rb') as f:
        body = f.read()
    
    with open(output_path, 'wb') as f:
        f.write(magic)                          # 4 bytes
        f.write(struct.pack('<I', 0))           # bitfield = 0 (timestamp based)
        f.write(struct.pack('<II', 0, 0))       # timestamp + file size (都会忽略)
        f.write(body)

# 用法
for pyc_file in os.listdir('extracted/'):
    if pyc_file.endswith('.pyc'):
        fix_pyc_header(
            f'extracted/{pyc_file}',
            f'fixed/{pyc_file}'
        )
```

**之后用 pycdc 反编译修复后的文件**：

```bash
./build/pycdc fixed/main.pyc > recovered_main.py
```

### 4.4 PYZ 归档提取

```bash
# PYZ 是 PyInstaller 专有格式（zlib 压缩的多个 .pyc）
# pyinstxtractor 会自动提取 PYZ → PYZ-00.pyz_extracted/

# 手动处理 PYZ:
python -c "
import py_compile, zlib, marshal

# PYZ 格式: magic(4) + toc_offset(4) + zlib_compressed_data
with open('PYZ-00.pyz', 'rb') as f:
    magic = f.read(4)
    toc_offset = int.from_bytes(f.read(4), 'little')
    data = f.read()

import zlib
decompressed = zlib.decompress(data)
# 手动解析 TOC 和提取 code objects...
"
```

### 4.5 新版 PyInstaller (5.x+) 变化

| 版本 | 关键变化 | 应对 |
|------|---------|------|
| 5.0+ | 改用 `pyinstaller-archive-viewer` 替代旧工具 | 使用 `pyinstxtractor-ng` |
| 5.10+ | PYZ 支持 zstd 压缩 | 安装 `zstandard` 库 |
| 6.0+ | 更好的加密支持 (`--key`) | 需破解 AES-256-CBC 或 dump 内存 |

```bash
# pyinstxtractor-ng (支持新版 PyInstaller)
git clone https://github.com/pyinstxtractor/pyinstxtractor-ng
```

---

## 五、Nuitka 编译程序逆向

Nuitka 将 Python 编译为 C 再编译为机器码，不能直接还原 .py。

### 5.1 Nuitka 识别

```
特征:
- PE 中含有字符串 "Nuitka" / "__nuitka_" / "compiled with Nuitka"
- 导入 nuitka 相关模块（importlib 动态加载）
- 大量 PyObject* 调用（CPython API 函数名未被剥离）
```

### 5.2 符号分析

```bash
# 搜索 Nuitka 符号
strings target.exe | grep -i nuitka
strings target.exe | grep "__compiled__"

# IDA 搜索 CPython API 签名:
# PyTuple_New, PyDict_SetItem, PyObject_Call, PyUnicode_FromString
# → 从 API 调用逆推 Python 层逻辑
```

### 5.3 字符串恢复

Nuitka 常将 Python 字符串常量编译进 .rdata 段：

```bash
strings target.exe | grep -E '(import|__name__|__file__|\.py$)' > strings.txt
# 从字符串集合推断模块结构
```

---

## 六、PyArmor 混淆对抗

### 6.1 PyArmor 工作原理

```
原始 .py → PyArmor 加密:
1. 代码对象 → Cipher (AES-256)
2. 生成 C 扩展 (.pyd/.so) 包含解密 key
3. 替换 __pycache__ 中的 .pyc 为加密版本
4. 导入钩子 (import hook) 拦截 import 并解密
```

### 6.2 PyArmor 检测

```bash
strings target.exe | grep -E "(pyarmor|__pyarmor__|pytransform)"

# PyArmor 特征文件:
# - pytransform.pyd / pytransform.so  (解密引擎)
# - pytransform.key  (加密密钥)
# - 加密的 .pyc 以固定 magic number 开头
```

### 6.3 内存 Dump 法（最可靠）

```python
# 1. 运行目标程序
# 2. 用 Process Hacker 或 x64dbg attach
# 3. 找到 Python 进程 → 搜索内存中的 code objects

# Frida 脚本: hook marshal.loads → 捕获所有反序列化的代码对象
import frida, sys

script = """
Interceptor.attach(Module.findExportByName(null, "PyMarshal_ReadObjectFromString"), {
    onEnter: function(args) { this.buf = args[0]; this.size = args[1].toInt32(); },
    onLeave: function(retval) {
        var data = Memory.readByteArray(this.buf, this.size);
        send({type: 'marshal', size: this.size, data: hexdump(data)});
    }
});
"""

# 或者用 Process Hacker 对 python.exe → Create Dump
# 然后用 pycdc 尝试反编译 dump 中的 code object 片段
```

### 6.4 自定义 Import Hook 绕过

```python
# 原理: 替换 PyArmor 的解密模块
# 在 sys.meta_path 中找到 pyarmor 的 import hook → 替换为空实现
import sys
for finder in sys.meta_path:
    if 'pyarmor' in str(type(finder)):
        print(f"[*] Found PyArmor hook: {finder}")
        sys.meta_path.remove(finder)
        break
# 然后 import 原始模块（如果未被加密删除）
```

---

## 七、Cython 编译程序逆向

### 7.1 识别 Cython 产物

```
Cython 编译结果:
- Windows: .pyd (实质是 DLL)
- Linux:   .so (实质是 ELF shared library)
- 包含 CPython 初始化代码 + C 化的 Python 函数

PE 特征:
- 导出 PyInit_<module_name> (模块初始化函数)
- 大量 Python C API 调用
```

### 7.2 分析策略

```bash
# 1. 用 Dependency Walker 或 PE-bear 查看导出表
#    出口 PyInit_xxx → 原始模块名

# 2. IDA/Ghidra 分析 .pyd
#    搜索 PyObject_Call → 找到函数调用点
#    搜索 PyUnicode_FromString → 找到字符串参数

# 3. 动态 hook — Frida 拦截 CPython API
```

### 7.3 Frida Hook CPython API

```javascript
// hook_cpython.js — 拦截 Python C API 调用
const PyUnicode_FromString = Module.findExportByName(null, "PyUnicode_FromString");
let PyObject_Call = Module.findExportByName(null, "PyObject_Call");

Interceptor.attach(PyUnicode_FromString, {
    onEnter: function(args) {
        console.log("[PyUnicode_FromString]: " + Memory.readUtf8String(args[0]));
    }
});

Interceptor.attach(PyObject_Call, {
    onEnter: function(args) {
        // args[0] = callable, args[1] = args tuple
        console.log("[PyObject_Call] called");
    }
});
```

---

## 八、PyOxidizer 单文件逆向

PyOxidizer 将 Python 嵌入 Rust 打包的单文件。特征：

```bash
# 识别 PyOxidizer
strings target.exe | grep -i "pyoxidizer\|oxidized"
# 或搜索特征字符串: "oxidized_importer", "Python.framework"

# 资源提取
# PyOxidizer 将 Python stdlib 和源码嵌入 PE 的资源段
# 使用 Resource Hacker 或 binwalk 提取
binwalk -e target.exe
```

---

## 九、实战：从 .exe 到 .py 完整流程

```
target.exe
    │
  [1] DIE/PEStudio 识别打包方式
    ├── PyInstaller → 步骤 2
    ├── Nuitka      → 步骤 5
    ├── Cython .pyd → 步骤 6
    └── PyArmor     → 步骤 7
    │
  [2] pyinstxtractor 解包
    │
  [3] 修复 .pyc 头 (fix_header.py)
    │
  [4] pycdc 反编译 → recovered.py  ✓ 成功
    │
  [5] Nuitka: strings + IDA API 分析 → 手动还原逻辑 (无法自动反编译)
    │
  [6] Cython: Frida Hook CPython API → 动态追踪逻辑
    │
  [7] PyArmor: 内存 Dump + marshal 提取 → 尝试 pycdc
```

### 快速判定脚本

```python
import os, struct

def identify_py_exe(filepath):
    """识别 Python 打包程序类型"""
    with open(filepath, 'rb') as f:
        data = f.read()
    
    if b'pyi-windows-manifest-filename' in data:
        return 'PyInstaller'
    elif b'Nuitka' in data or b'__nuitka_' in data:
        return 'Nuitka'
    elif b'pyarmor' in data.lower() or b'pytransform' in data:
        return 'PyArmor'
    elif b'oxidized' in data.lower() or b'pyoxidizer' in data:
        return 'PyOxidizer'
    elif b'PyInit_' in data:
        return 'Cython .pyd'
    else:
        return 'Unknown (try strings + DIE)'
```

---

## 相关页面

- [[基础知识/Python取证编程基础|Python 取证编程基础]] — pefile/capstone/YARA/IDA脚本
- [[静态反汇编-IDA-Ghidra|静态反汇编 IDA/Ghidra]]
- [[动态调试-x64dbg-lldb|动态调试 x64dbg/lldb]]
- [[二进制分析工具实战指南|二进制分析工具实战指南]] — DIE/PEStudio 打包识别
- [[反逆向与混淆对抗|反逆向与混淆对抗]] — 通用混淆对抗方法
