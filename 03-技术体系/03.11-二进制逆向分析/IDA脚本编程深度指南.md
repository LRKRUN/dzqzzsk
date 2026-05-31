---
tags: [工具, 逆向, IDA, IDAPython, Ghidra, 脚本, 自动化]
category: 二进制逆向
aliases: [IDA Scripting, IDAPython Guide, Ghidra Scripting]
related: [静态反汇编-IDA-Ghidra, C-C++逆向编程基础, 反逆向与混淆对抗, Python取证编程基础]
---

# IDA 脚本编程深度指南

本页聚焦 IDA 脚本开发：IDAPython 核心 API、Patch 程序、批处理自动化、Ghidra 脚本入门。配合 [[静态反汇编-IDA-Ghidra|IDA/Ghidra 基础操作]] 和 [[基础知识/Python取证编程基础|Python 取证编程基础]] 食用。

---

## 一、IDAPython vs IDC 选型

| 维度 | IDAPython | IDC |
|------|-----------|-----|
| 语言 | Python 3（ida 7.4+） | 自研 C-like 脚本语言 |
| 生态 | numpy/pefile/YARA/requests 可混用 | 无外部库 |
| 学习成本 | 低（Python 通用技能） | 低但语法陈旧无复用 |
| 调试 | `print()` / 日志输出 | `Message()` 宏 |
| 适用场景 | 复杂分析/自动化/插件开发 | 简单查询/一次性操作 |
| 执行 | File → Script file... (Alt+F7) | File → IDC Command... (Shift+F2) |

**结论**：2025 年新脚本一律用 IDAPython，IDC 只在命令行随手查东西时用。

---

## 二、IDAPython 三大模块速查

```python
import idaapi      # IDA 内核 API — 段操作/插件注册/数据库事件
import idautils    # 迭代器工具 — 遍历函数/指令/交叉引用
import idc         # IDC 兼容层 — GetDisasm/SetType/MakeCode/MakeFunction
```

### 2.1 idc — 最常用速查表

```python
import idc

# === 基本查询 ===
idc.get_name_ea_simple("main")          # 符号名 → 地址
idc.get_func_name(0x401000)             # 地址 → 函数名
idc.get_segm_name(0x401000)             # 地址 → 段名 (.text/.data)
idc.get_segm_attr(0x401000, idc.SEGATTR_START)  # 段属性

# === 反汇编 ===
idc.generate_disasm_line(ea, 0)         # 获取反汇编文本
idc.print_insn_mnem(ea)                 # 指令操作码 (mov/call/jmp)
idc.print_operand(ea, 0)                # 第 0 操作数文本
idc.get_operand_value(ea, 0)            # 第 0 操作数值
idc.get_operand_type(ea, 0)             # 操作数类型 (o_mem/o_reg/o_imm)

# === 类型系统 ===
idc.SetType(ea, "int __cdecl func(int a, char *b)")  # 设置函数原型
idc.apply_type(ea, tinfo)               # 应用类型信息
idc.set_name(ea, "new_name")            # 重命名符号

# === 代码操作 ===
idc.create_insn(ea)                     # 创建指令（将未定义字节转为代码）
idc.add_func(ea)                        # 创建函数
idc.del_func(ea)                        # 删除函数
idc.MakeCode(ea)                        # 强制标记为代码
idc.MakeDword(ea)                       # 创建 dword 数据
idc.MakeQword(ea)                       # 创建 qword 数据
idc.MakeStr(ea, ea + len)               # 创建字符串

# === Patch / 修改 ===
idc.patch_byte(ea, 0x90)                # 修改单字节
idc.patch_word(ea, 0x9090)              # 修改 2 字节
idc.patch_dword(ea, 0x90909090)         # 修改 4 字节
idc.patch_qword(ea, value)              # 修改 8 字节
idc.assemble(ea, "nop")                 # 汇编 → 机器码 (仅 x86/x64)

# === 注释与颜色 ===
idc.set_cmt(ea, "comment", 0)           # 普通注释 (;)
idc.set_cmt(ea, "repeatable", 1)        # 可重复注释 (Shift+;)
idc.set_color(ea, idc.CIC_ITEM, 0xFF0000)  # 着色
```

### 2.2 idautils — 迭代器

```python
import idautils

# 遍历所有函数
for func_ea in idautils.Functions():
    pass

# 遍历函数内所有指令
for head in idautils.FuncItems(0x401000):
    pass

# 交叉引用
for xref in idautils.XrefsTo(0x401000):
    print(f"0x{xref.frm:X} → {xref.type}")  # type: dr_R=数据引用, fl_CN=近调用

# 代码交叉引用
for xref in idautils.CodeRefsTo(0x401000, 1):  # 1=递归
    pass

# 搜索文本/数据
for ea in idautils.Strings():            # 所有字符串
    pass

# 命名符号
for ea, name in idautils.Names():
    pass

# 入口点
for ordinal, ea, name in idautils.Entries():
    pass
```

### 2.3 idaapi — 高级操作

```python
import idaapi

# 获取函数对象
func = idaapi.get_func(0x401000)
func.start_ea       # 函数起始地址
func.end_ea         # 函数结束地址
func.flags          # FUNC_LIB/FUNC_THUNK/FUNC_NORET

# 段遍历
for seg_ea in idautils.Segments():
    seg = idaapi.getseg(seg_ea)
    print(f"{idaapi.get_segm_name(seg)}: 0x{seg.start_ea:X} - 0x{seg.end_ea:X}")

# 编译/反编译 (需 Hex-Rays)
try:
    cfunc = idaapi.decompile(0x401000)    # 反编译函数
    print(str(cfunc))                     # 伪代码文本
except idaapi.DecompilationFailure:
    pass
```

---

## 三、核心遍历模式（直接抄用）

### 3.1 遍历所有函数并过滤

```python
import idautils, idc

def list_suspicious_functions():
    """列出所有非库函数、非 thunk 的小函数（可能是 stub）"""
    for ea in idautils.Functions():
        name = idc.get_func_name(ea)
        func = idaapi.get_func(ea)
        size = func.end_ea - func.start_ea
        
        # 过滤库函数
        if func.flags & idaapi.FUNC_LIB:
            continue
        # 过滤 thunk
        if func.flags & idaapi.FUNC_THUNK:
            continue
        # 关注小函数（可能是解密 stub / shellcode）
        if size < 0x50:
            print(f"[*] Small function: {name} @ 0x{ea:X} ({size} bytes)")
```

### 3.2 遍历函数内所有 call 指令

```python
def get_all_callees(func_ea):
    """提取函数内所有 call 目标，返回 [(call_ea, target_ea)]"""
    callees = []
    for head in idautils.FuncItems(func_ea):
        if idc.print_insn_mnem(head) == 'call':
            target = idc.get_operand_value(head, 0)
            callees.append((head, target))
    return callees
```

### 3.3 搜索特定 API 的交叉引用

```python
def find_api_xrefs(api_name):
    """返回所有调用 api_name 的地址"""
    api_ea = idc.get_name_ea_simple(api_name)
    if api_ea == idc.BADADDR:
        print(f"[-] {api_name} not found in IDB")
        return []
    return [(xref.frm, xref.type) for xref in idautils.XrefsTo(api_ea)]

# 用法
for call_ea, xref_type in find_api_xrefs("GetProcAddress"):
    func_name = idc.get_func_name(call_ea)
    print(f"GetProcAddress called at 0x{call_ea:X} inside {func_name}")
```

### 3.4 遍历字符串并关联引用

```python
def find_strings_with_xrefs(pattern=""):
    """搜索含 pattern 的字符串，并列出其交叉引用"""
    results = []
    for ea in idautils.Strings():
        s = str(idc.get_strlit_contents(ea), 'utf-8', errors='replace')
        if pattern.lower() in s.lower():
            refs = list(idautils.XrefsTo(ea))
            results.append((ea, s, refs))
    return results
```

### 3.5 条件断点批量设置

```python
def set_conditional_bp(api_name):
    """在所有对 api_name 的调用处设断点，条件为参数含特定值的行"""
    api_ea = idc.get_name_ea_simple(api_name)
    for xref in idautils.CodeRefsTo(api_ea, 0):
        idc.add_bpt(xref)
        # 例如：仅当 RCX 指向 "Run" 字符串时断下
        # idc.set_bpt_cond(xref, 'strstr(rcx, "Run") != 0')
    print(f"[+] Set {len(list(idautils.CodeRefsTo(api_ea, 0)))} breakpoints on {api_name}")
```

---

## 四、UI 交互脚本

### 4.1 弹出选择列表

```python
def choose_function():
    """弹出函数选择对话框，返回用户选择的函数地址"""
    functions = []
    for ea in idautils.Functions():
        name = idc.get_func_name(ea)
        functions.append((ea, name))
    
    # choose2 返回 -1=取消, >=0=选中索引
    idx = idaapi.choose2(
        idaapi.buttons.Button_ok_cancel,  # 按钮
        "Select Function",                # 标题
        [["Address", 10], ["Name", 30]],  # 列定义
        [("0x%X" % ea, name) for ea, name in functions]
    )
    if idx >= 0:
        return functions[idx][0]
    return None
```

### 4.2 简单输入框

```python
# 单行文本输入
name = idaapi.ask_str("new_name", 0, "Enter new function name")
if name:
    idc.set_name(idc.get_screen_ea(), name, idc.SN_NOWARN)

# 数值输入
value = idaapi.ask_long(0x100, "Enter base address (hex)")
```

---

## 五、Patch 程序脚本

### 5.1 NOP 掉反调试调用

```python
def nop_antidebug_calls():
    """找到所有 IsDebuggerPresent / CheckRemoteDebuggerPresent 调用并 NOP 掉"""
    targets = ["IsDebuggerPresent", "CheckRemoteDebuggerPresent"]
    
    for api in targets:
        api_ea = idc.get_name_ea_simple(api)
        if api_ea == idc.BADADDR:
            continue
        for xref in idautils.CodeRefsTo(api_ea, 0):
            # 获取 call 指令长度 (通常 5 或 6 字节)
            insn_len = idc.create_insn(xref)
            next_ea = xref + insn_len
            
            # 获取指令长度（重新解析）
            insn = idaapi.insn_t()
            length = idaapi.decode_insn(insn, xref)
            
            # NOP 填充
            for i in range(length):
                idc.patch_byte(xref + i, 0x90)
            
            print(f"[+] NOP'd {api} at 0x{xref:X}")
```

### 5.2 修改加密常量

```python
def replace_xor_key(old_bytes, new_bytes):
    """搜索常量字节序列并替换（如 XOR 密钥）"""
    assert len(old_bytes) == len(new_bytes)
    
    # 使用 IDA 的字节搜索
    ea = idc.get_inf_attr(idc.INF_MIN_EA)
    max_ea = idc.get_inf_attr(idc.INF_MAX_EA)
    
    pattern = ' '.join(f'{b:02X}' for b in old_bytes)
    addr = idc.find_binary(ea, idc.SEARCH_DOWN, pattern)
    
    count = 0
    while addr != idc.BADADDR:
        for i, byte in enumerate(new_bytes):
            idc.patch_byte(addr + i, byte)
        count += 1
        addr = idc.find_binary(addr + 1, idc.SEARCH_DOWN, pattern)
    
    print(f"[+] Replaced key at {count} locations")
```

### 5.3 导出修改为 DIF 文件

```python
# IDA 菜单: File → Produce file → Create DIF file
# 或脚本:
def export_patch():
    """导出所有 patch 到 .dif 文件"""
    import ida_diskio
    dif_path = ida_diskio.ask_file(1, "*.dif", "Save DIF file")
    if dif_path:
        idc.gen_file(idc.OFILE_DIF, dif_path, 0, idc.BADADDR, 0)
```

---

## 六、批处理模式（Headless）

无 GUI 运行 IDA，适合 CI/CD 或批量分析：

```bash
# 基本语法
ida64.exe -A -S"script.py arg1 arg2" target.exe

# 参数说明:
# -A  自动模式（回答所有对话框为"是"）
# -S  自动运行脚本
# -B  自动分析后关闭（不运行脚本）
# -L  日志文件

# 实战: 批量反编译并导出伪代码
ida64.exe -A -S"batch_decompile.py" malware.exe

# 获取脚本参数:
# import sys
# args = idc.ARGV  # 或 sys.argv
```

**batch_decompile.py 模板**：

```python
import idautils, idc, idaapi
import sys

def main():
    # 等待自动分析完成
    idaapi.auto_wait()
    
    output_path = "decompiled_output.txt"
    with open(output_path, "w", encoding='utf-8') as f:
        for ea in idautils.Functions():
            name = idc.get_func_name(ea)
            try:
                cfunc = idaapi.decompile(ea)
                f.write(f"\n{'='*60}\n")
                f.write(f"// {name} @ 0x{ea:X}\n")
                f.write(str(cfunc))
            except idaapi.DecompilationFailure:
                f.write(f"\n// {name} @ 0x{ea:X} [decompilation failed]\n")
    
    print(f"[+] Decompiled to {output_path}")
    idc.qexit(0)

if __name__ == "__main__":
    main()
```

---

## 七、Ghidra Python 脚本入门

### 7.1 环境与基础

Ghidra 内嵌 Jython (Python 2.7 语法)，也可通过 `ghidra_bridge` 使用 Python 3：

```python
# Ghidra 内置 Jython 脚本 — Window → Script Manager → New
# 或 headless 模式:
# analyzeHeadless <project> <folder> -import <file> -postScript <script.py>
```

### 7.2 核心 API 对照表

| 操作 | IDAPython | Ghidra Python |
|------|-----------|---------------|
| 当前程序 | `idaapi.get_input_file_path()` | `currentProgram` |
| 遍历函数 | `idautils.Functions()` | `fm.getFunctions(True)` |
| 函数名 | `idc.get_func_name(ea)` | `func.getName()` |
| 反汇编 | `idc.generate_disasm_line(ea, 0)` | `listing.getCodeUnitAt(addr)` |
| 反编译 | `idaapi.decompile(ea)` | `DecompInterface.decompileFunction(func, timeout, monitor)` |
| 交叉引用 | `idautils.XrefsTo(ea)` | `refManager.getReferencesTo(addr)` |
| 设置注释 | `idc.set_cmt(ea, cmt, 0)` | `listing.setComment(addr, CodeUnit.PLATE_COMMENT, cmt)` |
| 搜索字符串 | `idautils.Strings()` | `findStrings(addrSet, progress, monitor)` |
| Patch | `idc.patch_byte(ea, v)` | `setBytes(addr, bytes)` |
| 退出 | `idc.qexit(0)` | 无需（脚本结束即退出） |

### 7.3 Ghidra 实战脚本

```python
# === Ghidra Python (headless) — 列出所有可疑函数 ===
from ghidra.program.model.listing import FunctionIterator
from ghidra.app.decompiler import DecompInterface

fm = currentProgram.getFunctionManager()
decomp = DecompInterface()
decomp.openProgram(currentProgram)

for func in fm.getFunctions(True):
    # 过滤小函数（可能是加密 stub）
    body = func.getBody()
    if body.getNumAddresses() < 0x50:
        name = func.getName()
        entry = func.getEntryPoint()
        
        # 尝试反编译
        result = decomp.decompileFunction(func, 30, monitor)
        if result.decompileCompleted():
            code = result.getDecompiledFunction().getC()
            print(f"// {name} @ {entry}\n{code}\n")
```

### 7.4 ghidra_bridge（Python 3 远程控制）

```bash
# 在 Ghidra 中运行: Script Manager → Run ghidra_bridge_server.py
# 然后在外部 Python 3 环境:
pip install ghidra_bridge

python -c "
import ghidra_bridge
b = ghidra_bridge.GhidraBridge(namespace=globals())
fm = currentProgram.getFunctionManager()
for func in fm.getFunctions(True):
    print(func.getName())
"
```

---

## 八、实战脚本库

### 8.1 去混淆辅助脚本 — 批量 NOP 无用分支

```python
def clean_junk_branches():
    """检测并 NOP 掉无实际作用的跳转（如 jmp $+2 / jz+jnz 永不成立对）"""
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if not (seg.perm & idaapi.SEGPERM_EXEC):
            continue
        
        ea = seg.start_ea
        while ea < seg.end_ea:
            mnem = idc.print_insn_mnem(ea)
            
            # jmp $+2 → NOP (常见花指令)
            if mnem == 'jmp':
                target = idc.get_operand_value(ea, 0)
                if target == ea + 2:
                    for i in range(2):
                        idc.patch_byte(ea + i, 0x90)
            
            # call $+5; pop reg → 检测花指令模式
            if mnem == 'call' and idc.get_operand_value(ea, 0) == ea + 5:
                print(f"[!] Possible junk: call $+5 at 0x{ea:X}")
            
            insn = idaapi.insn_t()
            length = idaapi.decode_insn(insn, ea)
            ea += max(length, 1)
```

### 8.2 API 调用图导出

```python
# 导出函数调用关系为 Graphviz DOT 格式
def export_callgraph(output_path):
    import idautils, idc
    
    with open(output_path, 'w') as f:
        f.write("digraph CallGraph {\n")
        for ea in idautils.Functions():
            caller = idc.get_func_name(ea)
            for head in idautils.FuncItems(ea):
                if idc.print_insn_mnem(head) == 'call':
                    target = idc.get_operand_value(head, 0)
                    callee = idc.get_func_name(target)
                    if callee:
                        f.write(f'  "{caller}" -> "{callee}";\n')
        f.write("}\n")

# render: dot -Tpng callgraph.dot -o callgraph.png
```

### 8.3 字符串解密脚本

```python
def decrypt_xor_strings(key=0x5A):
    """扫描 .rdata/.data 段查找疑似 XOR 加密字符串并自动解密"""
    results = []
    
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if '.data' not in idc.get_segm_name(seg_ea):
            continue
        
        buf = idaapi.get_bytes(seg.start_ea, seg.end_ea - seg.start_ea)
        if not buf:
            continue
        
        # 寻找以 0 结尾的连续可打印 ASCII
        start = None
        for i, b in enumerate(buf):
            decrypted = b ^ key
            if 0x20 <= decrypted <= 0x7E:
                if start is None:
                    start = i
            else:
                if start is not None and (i - start) >= 4:
                    # 解密并标记
                    addr = seg.start_ea + start
                    length = i - start
                    plain = bytes(buf[j] ^ key for j in range(start, i)).decode()
                    idc.set_cmt(addr, f"DECRYPTED: \"{plain}\"", 0)
                    idc.MakeStr(addr, addr + length)
                    results.append((addr, plain))
                start = None
    
    print(f"[+] Decrypted {len(results)} strings")
    return results
```

### 8.4 函数重命名器 — 根据 API 调用推断函数名

```python
FUNC_HINTS = {
    "CreateFileW": "file_open",
    "RegOpenKeyExW": "registry_open",
    "VirtualAlloc": "memory_alloc",
    "CreateThread": "thread_create",
}

def rename_by_api_usage():
    for ea in idautils.Functions():
        callees = set()
        for head in idautils.FuncItems(ea):
            if idc.print_insn_mnem(head) == 'call':
                target = idc.get_operand_value(head, 0)
                name = idc.get_func_name(target)
                if name in FUNC_HINTS:
                    callees.add(name)
        
        if len(callees) == 1:
            api = list(callees)[0]
            new_name = f"{FUNC_HINTS[api]}_{ea:X}"
            idc.set_name(ea, new_name, idc.SN_NOWARN)
```

---

## 九、IDA 9.x 新特性（2024-2025）

| 特性 | 说明 |
|------|------|
| **Python 3.12** | IDA 9.0 升级至 Python 3.12 |
| **objc.py** | 改进 Objective-C 分析支持 |
| **Hex-Rays v9** | 改进 C++ 虚函数调用解析 |
| **Lumina** | 云端符号服务（替代 FLIRT 社区签名） |
| **Rust 分析** | 更好的 Rust demangling |
| **Golang 支持** | pclntab 自动解析 |

---

## 相关页面

- [[静态反汇编-IDA-Ghidra|IDA/Ghidra 基础操作]]
- [[基础知识/Python取证编程基础|Python 取证编程基础]]
- [[基础知识/C-C++逆向编程基础|C/C++ 逆向编程基础]]
- [[反逆向与混淆对抗|反逆向与混淆对抗]]
- [[动态调试-x64dbg-lldb|动态调试 x64dbg/lldb]]
- [[二进制分析工具实战指南|二进制分析工具实战指南]]
