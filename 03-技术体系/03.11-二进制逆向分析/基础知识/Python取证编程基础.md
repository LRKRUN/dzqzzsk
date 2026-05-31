---
tags: [基础, Python, 取证, 逆向, 脚本]
category: 二进制逆向
aliases: [Python Forensics, Python 取证脚本]
related: [PE文件分析-Windows, 静态反汇编-IDA-Ghidra, Android-Hook技术深度指南]
---

# Python 取证编程基础

Python 是取证人最常用的自动化语言。本页只覆盖取证/逆向实战中真正用到的库和模式，不写通用 Python 教程。

---

## 一、核心库速查

```bash
pip install pefile capstone yara-python flare-floss flare-capa
pip install vivisect thefuzz python-magic lief
```

| 库 | 用途 | 取证场景 |
|---|---|---|
| `pefile` | PE 文件解析 | 提取 header/sections/imports/exports/hash |
| `capstone` | 轻量反汇编引擎 | 批量反汇编 shellcode、验证指令序列 |
| `yara-python` | 规则匹配 | 恶意软件家族分类、IOC 扫描 |
| `flare-floss` | 高级字符串提取 | 提取静态/栈上/解码后的字符串 |
| `flare-capa` | 能力检测 | 自动识别恶意功能（注入/加密/C2） |
| `lief` | 跨平台二进制解析 | PE/ELF/Mach-O 统一 API |
| `struct` | 二进制数据解析 | 手工解析文件格式魔数/字段 |
| `hashlib` | 哈希计算 | MD5/SHA1/SHA256 完整性校验 |

---

## 二、PE 文件解析（pefile）

```python
import pefile
import hashlib

# ===== 1. 加载 PE 文件 =====
pe = pefile.PE('sample.exe')

# ===== 2. 基本信息 =====
print(f"Machine: {hex(pe.FILE_HEADER.Machine)}")       # 0x8664 = x64, 0x14c = x86
print(f"Timestamp: {pe.FILE_HEADER.TimeDateStamp}")
print(f"Entry Point: {hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}")
print(f"Image Base: {hex(pe.OPTIONAL_HEADER.ImageBase)}")
print(f"Subsystem: {pe.OPTIONAL_HEADER.Subsystem}")    # 2=GUI, 3=Console

# ===== 3. 安全特征检测 =====
dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
print(f"ASLR: {bool(dll_chars & 0x40)}")               # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
print(f"DEP:  {bool(dll_chars & 0x100)}")              # IMAGE_DLLCHARACTERISTICS_NX_COMPAT
print(f"CFG:  {bool(dll_chars & 0x4000)}")             # IMAGE_DLLCHARACTERISTICS_GUARD_CF

# ===== 4. 节信息 =====
for section in pe.sections:
    name = section.Name.decode().rstrip('\x00')
    print(f"  {name:10s} VA={hex(section.VirtualAddress):10s} "
          f"Size={section.SizeOfRawData:8d} "
          f"Entropy={section.get_entropy():.2f}")      # 熵 > 7.0 → 可能加壳

# ===== 5. 导入表 (IAT) =====
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    print(f"\n{entry.dll.decode()}:")
    for imp in entry.imports:
        print(f"  {hex(imp.address)} {imp.name.decode() if imp.name else f'ord({imp.ordinal})'}")

# ===== 6. 导出表 =====
if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name:
            print(f"  {hex(pe.OPTIONAL_HEADER.ImageBase + exp.address)} {exp.name.decode()}")

# ===== 7. 可疑 IAT 检测 =====
suspicious = ['VirtualAlloc', 'WriteProcessMemory', 'CreateRemoteThread',
              'NtUnmapViewOfSection', 'QueueUserAPC', 'SetWindowsHookEx',
              'RegSetValueEx', 'WinExec', 'ShellExecute', 'URLDownloadToFile',
              'InternetOpen', 'WSASocket', 'connect', 'send', 'recv']
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in entry.imports:
        if imp.name and imp.name.decode() in suspicious:
            print(f"[!] Suspicious: {entry.dll.decode()}!{imp.name.decode()}")
```

---

## 三、批量文件哈希与分类

```python
import os
import hashlib
from collections import defaultdict

def compute_hashes(filepath):
    """计算文件三重哈希"""
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        while chunk := f.read(8192):
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
    return {
        'md5': h_md5.hexdigest(),
        'sha1': h_sha1.hexdigest(),
        'sha256': h_sha256.hexdigest(),
        'size': os.path.getsize(filepath)
    }

def scan_directory(path):
    """递归扫描目录，按扩展名分类"""
    results = defaultdict(list)
    for root, dirs, files in os.walk(path):
        for f in files:
            filepath = os.path.join(root, f)
            _, ext = os.path.splitext(f)
            try:
                hashes = compute_hashes(filepath)
                hashes['path'] = filepath
                results[ext.lower()].append(hashes)
            except Exception as e:
                print(f"Error: {filepath} - {e}")
    return results

# 使用
# results = scan_directory("C:/samples/")
# for ext, files in results.items():
#     print(f"{ext}: {len(files)} files")
#     for f in files[:3]:  # 每种前三
#         print(f"  {f['sha256']} {f['size']} {f['path']}")
```

---

## 四、二进制魔数检测

```python
import struct

# 常见文件格式魔数
MAGIC_SIGNATURES = {
    b'MZ': 'PE (Windows) / DOS',
    b'\x7fELF': 'ELF (Linux)',
    b'\xfe\xed\xfa\xce': 'Mach-O 32-bit',
    b'\xfe\xed\xfa\xcf': 'Mach-O 64-bit',
    b'\xca\xfe\xba\xbe': 'Mach-O Fat Binary',
    b'PK\x03\x04': 'ZIP / APK / IPA / DOCX',
    b'\x89PNG': 'PNG Image',
    b'\xff\xd8\xff': 'JPEG Image',
    b'dex\n': 'DEX (Android)',
    b'SQLite format 3\x00': 'SQLite Database',
}

def identify_file(filepath):
    """通过魔数识别文件类型"""
    with open(filepath, 'rb') as f:
        header = f.read(16)
    
    for magic, desc in MAGIC_SIGNATURES.items():
        if header.startswith(magic):
            return desc
    
    # 无法识别时显示十六进制
    return f"Unknown ({header[:8].hex()})"

# 使用
# print(identify_file('suspicious.dat'))  # 可能显示 PE (Windows) — 伪装检测
```

---

## 五、批量反汇编（capstone）

```python
from capstone import *

def disassemble_shellcode(data, base_addr=0x1000, arch='x64'):
    """反汇编 shellcode / 代码段"""
    if arch == 'x64':
        md = Cs(CS_ARCH_X86, CS_MODE_64)
    elif arch == 'x86':
        md = Cs(CS_ARCH_X86, CS_MODE_32)
    else:
        raise ValueError(f"Unsupported arch: {arch}")
    
    md.detail = True
    for insn in md.disasm(data, base_addr):
        # 标记可疑 API 调用
        comment = ""
        if insn.mnemonic == 'call':
            comment = "  ← API call"
        elif insn.mnemonic in ('syscall', 'int'):
            comment = "  ← Syscall"
        
        print(f"0x{insn.address:08x}  {insn.bytes.hex():20s}  "
              f"{insn.mnemonic:8s} {insn.op_str:20s}{comment}")

# 使用
# with open('shellcode.bin', 'rb') as f:
#     sc = f.read()
# disassemble_shellcode(sc)
```

---

## 六、YARA 规则扫描

```python
import yara

# 编译规则（也可从文件加载）
rules = yara.compile(source='''
rule Suspicious_PE_Indicators {
    strings:
        $s1 = "VirtualAlloc" nocase
        $s2 = "WriteProcessMemory" nocase
        $s3 = "CreateRemoteThread" nocase
        $s4 = "URLDownloadToFile" nocase
        $s5 = "WinExec" nocase
        $crypt1 = "CryptEncrypt" nocase
        $crypt2 = "AES" nocase
        $packer1 = "UPX" nocase
        $packer2 = { 60 E8 00 00 00 00 5D 81 ED }  // UPX pusha + call pop pattern
    condition:
        (2 of ($s*)) or any of ($packer*)
}
''')

# 扫描文件
def scan_with_yara(filepath):
    matches = rules.match(filepath)
    for match in matches:
        print(f"Rule: {match.rule}")
        for s in match.strings:
            print(f"  {hex(s[0])} {s[1]}: {s[2]}")
    return matches

# 使用
# scan_with_yara('sample.exe')
```

---

## 七、IDA Python 脚本速查

```python
# === IDA Python 常用模式 ===
import idautils, idc, idaapi, ida_name

# 1. 遍历所有函数
for func_ea in idautils.Functions():
    func_name = idc.get_func_name(func_ea)
    print(f"{hex(func_ea)}: {func_name}")

# 2. 查找所有交叉引用到某个地址
for xref in idautils.XrefsTo(target_ea):
    print(f"  Referenced by {hex(xref.frm)}")

# 3. 重命名函数
ida_name.set_name(target_ea, "suspicious_encrypt", ida_name.SN_CHECK)

# 4. 给所有字符串引用加注释
for s in idautils.Strings():
    if "http" in str(s):
        for xref in idautils.XrefsTo(s.ea):
            idc.set_cmt(xref.frm, f"String: {str(s)}", 0)

# 5. 搜索加密常量
for seg in idautils.Segments():
    for head in idautils.Heads(seg, idc.get_segm_end(seg)):
        if idc.get_operand_value(head, 0) in [0x9E3779B9,  # TEA
                                               0xC6EF3720,  # XTEA
                                               0x243F6A88,  # Blowfish
                                               0xB7E15163]: # RC5
            print(f"Crypto constant at {hex(head)}")

# 6. 导出所有函数列表
with open('exports.txt', 'w') as f:
    for func_ea in idautils.Functions():
        f.write(f"{hex(func_ea)} {idc.get_func_name(func_ea)}\n")
```

---

## 八、取证字符串搜索

```python
import re
import os

# 正则搜索模式（取证专用）
PATTERNS = {
    'url': r'https?://[^\s\"\'<>]+',
    'ip': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
    'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
    'filepath': r'[A-Z]:\\[^\s\"\'<>*?]+',  # Windows 路径
    'registry': r'HKEY_[A-Z_]+\\[^\s\"\']+',
    'base64': r'[A-Za-z0-9+/]{40,}={0,2}',  # 可能的 Base64
    'hex_key': r'[0-9A-Fa-f]{32,}',          # 可能的十六进制密钥
}

def search_patterns(text):
    """在文本中搜索取证模式"""
    findings = {}
    for name, pattern in PATTERNS.items():
        matches = re.findall(pattern, text)
        if matches:
            findings[name] = list(set(matches))
    return findings

# strings 命令的 Python 替代
def extract_strings(filepath, min_len=4):
    """从二进制文件中提取可读字符串"""
    with open(filepath, 'rb') as f:
        data = f.read()
    # 匹配 >= min_len 的可打印 ASCII 序列
    pattern = re.compile(b'[\x20-\x7e]{%d,}' % min_len)
    strings = pattern.findall(data)
    return [s.decode('ascii', errors='ignore') for s in strings]
```

---

## 相关页面

- [[03-技术体系/03.11-二进制逆向分析/PE文件分析-Windows|PE 文件分析]]
- [[03-技术体系/03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|IDA/Ghidra]]
- [[03-技术体系/03.11-二进制逆向分析/反逆向与混淆对抗|反逆向与混淆对抗]]
- [[03-技术体系/03.5-移动取证/Android/程序分析/Android-Hook技术深度指南|Frida Hook 脚本参考]]
