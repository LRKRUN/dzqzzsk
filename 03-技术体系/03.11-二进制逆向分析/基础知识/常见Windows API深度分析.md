---
tags: [基础, Windows API, NTAPI, syscall, EDR, 恶意软件]
category: 二进制逆向
aliases: [Windows API Deep Dive, NTAPI, Syscall, EDR Bypass]
related: [C-C++逆向编程基础, x86-x64汇编基础, PE文件分析-Windows, 反逆向与混淆对抗]
---

# 常见 Windows API 深度分析

本页深入 Win32 API ↔ Native API 调用链、syscall 机制、EDR 绕过技术与对应的 IDA 识别方法。配合 [[C-C++逆向编程基础|C/C++ 逆向编程基础]] 第 4 节（基础 API 调用模式）和 [[x86-x64汇编基础|x86/x64 汇编基础]] 食用。

---

## 一、Win32 API → Native API → syscall 调用链

### 1.1 三层架构

```
┌──────────────────────────────────────────┐
│  应用层                                   │
│  CreateFile("C:\test.txt", ...)           │  ← Win32 API (kernel32.dll)
├──────────────────────────────────────────┤
│  Win32 子系统                             │
│  kernel32!CreateFileW                     │
│    ↓                                      │
│  kernel32!CreateFileInternal              │
│    ↓                                      │
│  ntdll!NtCreateFile                      │  ← Native API (ntdll.dll)
├──────────────────────────────────────────┤
│  内核过渡                                 │
│  ntdll!NtCreateFile:                      │
│    mov r10, rcx                           │
│    mov eax, 0x0055         ← SSN (系统服务号)│
│    syscall / int 0x2E       ← 进入内核    │
├──────────────────────────────────────────┤
│  内核层                                   │
│  ntoskrnl!NtCreateFile                   │  ← 真正的实现
│    → I/O Manager → 文件系统驱动 → 磁盘    │
└──────────────────────────────────────────┘
```

### 1.2 x86 vs x64 syscall 指令对比

```asm
; ===== x86 (32-bit) =====
; ntdll!NtCreateFile:
    mov eax, 0x0055    ; SSN → eax
    mov edx, 0x7FFE0300 ; → KiFastSystemCall 指针
    call edx            ; 调用 KiFastSystemCall
; KiFastSystemCall:
    mov edx, esp        ; 保存用户栈
    sysenter            ; 进入内核
    ret

; ===== x64 (64-bit) =====
; ntdll!NtCreateFile:
    mov r10, rcx        ; 保存第1参数 (syscall 会破坏 rcx)
    mov eax, 0x0055     ; ★ SSN → eax
    syscall             ; 直接进入内核
    ret
```

### 1.3 SSN (System Service Number) 对照表

| 函数 | Win10 x64 SSN | Win11 x64 SSN | 用途 |
|------|:---:|:---:|------|
| NtAllocateVirtualMemory | 0x18 | 0x19 | 分配内存 |
| NtProtectVirtualMemory | 0x50 | 0x51 | 修改内存保护 |
| NtWriteVirtualMemory | 0x3A | 0x3B | 写入进程内存 |
| NtCreateThreadEx | 0xC1 | 0xC9 | 创建远程线程 |
| NtQueueApcThread | 0x45 | 0x46 | APC 注入 |
| NtOpenProcess | 0x26 | 0x27 | 打开进程句柄 |
| NtReadVirtualMemory | 0x3F | 0x40 | 读取进程内存 |
| NtMapViewOfSection | 0x28 | 0x29 | 共享内存映射 |
| NtUnmapViewOfSection | 0x2A | 0x2B | Process Hollowing |
| NtSetContextThread | 0x20 | 0x21 | 修改线程上下文 |
| NtCreateProcessEx | 0xC6 | 0xC8 | 创建进程 |
| NtResumeThread | 0x4F | 0x50 | 恢复挂起线程 |

> **注意**：SSN 随 Windows 版本/更新变化，同一大版本内通常不变。

---

## 二、直接 syscall 技术

### 2.1 原理

绕过 ntdll.dll 中的 EDR 钩子（hook），直接执行 `syscall` 指令：

```
正常调用:    App → ntdll!NtCreateFile → [EDR Hook] → syscall → 内核
直接 syscall: App → mov eax, SSN; syscall ────────────────→ 内核
                                               ↑
                                    EDR hook 被完全绕过
```

### 2.2 汇编实现

```asm
; x64 直接 syscall — NtAllocateVirtualMemory
; 参数: RCX=ProcessHandle, RDX=&BaseAddress, 
;       R8=ZeroBits, R9=&RegionSize, [RSP+28]=AllocationType, [RSP+30]=Protect

mov r10, rcx           ; 保存 RCX (syscall 返回后 RCX = RIP)
mov eax, 0x18          ; SSN for NtAllocateVirtualMemory (Win10)
syscall
ret
```

### 2.3 动态 SSN 解析

直接硬编码 SSN 会随系统版本变化，成熟的恶意软件会**运行时从 ntdll.dll 中解析**：

```c
// 从 ntdll.dll 内存中读取 SSN（排序法）
// 原理: ntdll 中的 Zw*/Nt* 函数按 SSN 升序排列
DWORD GetSSN(const char* funcName) {
    HMODULE hNtdll = GetModuleHandle("ntdll.dll");
    BYTE* pFunc = (BYTE*)GetProcAddress(hNtdll, funcName);
    
    // Nt* 函数的前 4 字节: mov r10, rcx (4c 8b d1)
    // 接下来: mov eax, <DWORD SSN>  (b8 xx xx 00 00)
    if (pFunc[0] == 0x4C && pFunc[4] == 0xB8) {
        return *(DWORD*)(pFunc + 5);
    }
    return 0;
}
```

### 2.4 IDA 中识别直接 syscall

```python
# IDAPython: 搜索所有 syscall 指令并解析 SSN
def find_direct_syscalls():
    """定位代码段中所有 syscall 指令并尝试解析 SSN"""
    results = []
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if not (seg.perm & idaapi.SEGPERM_EXEC):
            continue
        
        ea = seg.start_ea
        while ea < seg.end_ea:
            # syscall = 0x0F 0x05 (2 bytes)
            if idc.get_wide_byte(ea) == 0x0F and idc.get_wide_byte(ea + 1) == 0x05:
                # 回溯找 SSN (mov eax, XXX = B8 XX XX XX XX)
                ssn = None
                for back_ea in range(ea - 10, ea):
                    if idc.get_wide_byte(back_ea) == 0xB8:  # mov eax, imm32
                        ssn = idc.get_wide_dword(back_ea + 1)
                        break
                
                caller = idc.get_func_name(ea)
                results.append({
                    'addr': ea, 'ssn': ssn, 'func': caller
                })
            
            insn = idaapi.insn_t()
            length = idaapi.decode_insn(insn, ea)
            ea += max(length, 1)
    
    # 按 SSN 分组，识别调用簇
    return results
```

---

## 三、间接 syscall 技术

### 3.1 原理

不直接在恶意代码中写 `syscall`，而是跳转到 ntdll.dll 中现成的 syscall gadget：

```asm
; 间接 syscall (trampoline via ntdll)
mov r10, rcx
mov eax, SSN               ; 在恶意代码中设置 SSN
jmp [ntdll_gadget]         ; 跳到 ntdll.dll 中的 syscall; ret

; ntdll_gadget (合法 ntdll 代码):
; syscall
; ret
```

**效果**：syscall 指令的地址仍在 ntdll.dll 内 → EDR 通过调用栈回溯更难检测。

### 3.2 Hell's Gate 技术

动态遍历 ntdll.dll 的导出表，找到每个 Nt* 函数的 syscall 指令地址 + SSN：

```c
// Hell's Gate 伪代码
typedef struct _VX_TABLE_ENTRY {
    DWORD ssn;       // System Service Number
    DWORD syscall_ea;// ntdll 中 syscall 指令的地址
} VX_TABLE_ENTRY;

VX_TABLE_ENTRY HellGate(const char* funcName) {
    HMODULE hNtdll = GetModuleHandle("ntdll.dll");
    DWORD funcRVA = GetProcAddress(hNtdll, funcName);
    
    // 遍历 funcName 到 funcName+0x20 寻找 syscall (0x0F 0x05)
    for (int i = 0; i < 0x20; i++) {
        if (*(WORD*)(funcRVA + i) == 0x050F) {
            return (VX_TABLE_ENTRY){
                .ssn = *(DWORD*)(funcRVA + 4),  // mov eax, [ssn]
                .syscall_ea = funcRVA + i
            };
        }
    }
    return (VX_TABLE_ENTRY){0};
}
```

### 3.3 HalosGate / TartarusGate

Hell's Gate 假设 ntdll.dll 未被修改。如果 EDR hook 了 ntdll 中的 syscall：

- **HalosGate**: 遍历相邻的 Nt* 函数，从相邻函数的 syscall 偏移推算目标函数
- **TartarusGate**: 降级检查 `C:\Windows\System32\ntdll.dll` (磁盘上的干净副本) → 读取-映射-动态解析

---

## 四、EDR 用户态 Hook 原理与绕过

### 4.1 EDR 如何 Hook

```
ntdll!NtAllocateVirtualMemory (正常):
  4C 8B D1        mov r10, rcx
  B8 18 00 00 00  mov eax, 0x18
  0F 05           syscall
  C3              ret

ntdll!NtAllocateVirtualMemory (被 EDR hook 后):
  E9 xx xx xx xx  jmp edr_instrumentation.dll!NtAllocateVirtualMemory_Hook
  ; EDR 的 hook 函数: 检查参数 → 记录遥测 → 调用原始 syscall
```

### 4.2 ETW (Event Tracing for Windows) Patch

EDR 大量依赖 ETW 获取遥测。恶意软件常 Patch `EtwEventWrite`：

```c
// 禁用 ETW — 使 EDR 失去遥测来源
BYTE patch[] = { 0xC3 };  // ret (return 0)
WriteProcessMemory(GetCurrentProcess(), 
    GetProcAddress(GetModuleHandle("ntdll.dll"), "EtwEventWrite"),
    patch, sizeof(patch), NULL);
```

### 4.3 恢复被 Hook 的 ntdll

```c
// 读磁盘上的干净 ntdll.dll → 覆盖内存中被 hook 的版本
HANDLE hFile = CreateFile("C:\\Windows\\System32\\ntdll.dll",
    GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
// 读取 .text 段 → VirtualProtect 修改内存权限 → memcpy 覆盖
```

### 4.4 IDA 识别反 Hook 代码

```python
# 搜索 EtwEventWrite / NtProtectVirtualMemory 的 Patch 代码
# 特征: 对 ntdll 中函数地址进行 VirtualProtect + 写入 ret (0xC3)

def find_anti_edr_patches():
    api_pair = ['VirtualProtect', 'WriteProcessMemory']
    vp_refs = find_api_xrefs('VirtualProtect')
    
    for call_ea, _ in vp_refs:
        func = idaapi.get_func(call_ea)
        # 在前后 20 条指令中检查是否操作了 ntdll 地址
        for head in idautils.FuncItems(func.start_ea):
            if 'ntdll' in idc.generate_disasm_line(head, 0).lower():
                print(f"[!] Potential EDR bypass at 0x{call_ea:X} in {idc.get_func_name(func.start_ea)}")
```

---

## 五、恶意软件高频 API 全表

### 5.1 内存操作

| API | 层级 | 恶意用途 |
|-----|------|---------|
| VirtualAlloc / NtAllocateVirtualMemory | Win32 / NT | 分配 shellcode 内存 |
| VirtualProtect / NtProtectVirtualMemory | Win32 / NT | 修改内存为可执行 |
| VirtualAllocEx | Win32 | 在远程进程分配（注入） |
| WriteProcessMemory / NtWriteVirtualMemory | Win32 / NT | 写入远程进程 |
| NtMapViewOfSection | NT | 共享内存映射注入 |
| HeapCreate(HEAP_CREATE_ENABLE_EXECUTE) | Win32 | 创建可执行堆 |

### 5.2 进程/线程操作

| API | 恶意用途 |
|-----|---------|
| CreateProcess(CREATE_SUSPENDED) | Process Hollowing 第一步 |
| CreateRemoteThread | 远程线程注入 |
| NtCreateThreadEx | 更隐蔽的远程线程创建 |
| OpenProcess(PROCESS_ALL_ACCESS) | 打开目标进程 |
| SetThreadContext | Hollowing 中修改入口点 |
| ResumeThread | 恢复挂起的注入线程 |
| QueueUserAPC / NtQueueApcThread | APC 注入 |

### 5.3 持久化相关

| API / 注册表路径 | 恶意用途 |
|-----|---------|
| RegCreateKeyEx / RegSetValueEx + `...\Run` | 注册表 Run 键持久化 |
| CreateService / StartService | 服务持久化 |
| schtasks.exe / ITaskScheduler | 计划任务持久化 |
| `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` | Winlogon Shell 劫持 |
| `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce` | 一次性启动 |
| CopyFile / MoveFile → Startup Folder | 启动文件夹持久化 |

### 5.4 反分析 / 反调试

| API | 用途 |
|-----|------|
| IsDebuggerPresent | 检查调试器 |
| CheckRemoteDebuggerPresent | 检查远程调试 |
| NtQueryInformationProcess(ProcessDebugPort) | 低层级调试检测 |
| NtSetInformationThread(ThreadHideFromDebugger) | 从调试器分离线程 |
| OutputDebugString + GetLastError | 反调试技巧 |
| GetTickCount / QueryPerformanceCounter | 时间检测（检测单步） |
| NtClose (无效句柄) | 触发异常检测调试器 |

### 5.5 信息收集

| API | 收集的信息 |
|-----|----------|
| GetComputerName / GetUserName | 主机/用户名 |
| GetSystemInfo | CPU 核数/架构 |
| GetVersionEx / RtlGetVersion | Windows 版本 |
| NetWkstaGetInfo / NetServerGetInfo | 网络环境 |
| LookupAccountSid | 用户 SID → 用户名 |
| GetAdaptersInfo | 网络适配器/MAC 地址 |

---

## 六、常用 Nt* 函数逆向速查

Nt/Zw 函数是内核系统调用的用户态入口，**恶意软件偏爱它们以绕过 Win32 API Hook**。

### 6.1 参数传递

```asm
; Nt* 函数的前 4 个参数: RCX, RDX, R8, R9 (与 Win32 API 相同)
; 第 5+ 参数在栈上 [RSP+28]（注意 Shadow Space）
; 返回值: RAX = NTSTATUS
```

### 6.2 NTSTATUS 常见值

| NTSTATUS | 值 | 含义 |
|----------|------|------|
| STATUS_SUCCESS | 0x00000000 | 成功 |
| STATUS_ACCESS_DENIED | 0xC0000022 | 拒绝访问 |
| STATUS_UNSUCCESSFUL | 0xC0000001 | 一般失败 |
| STATUS_INFO_LENGTH_MISMATCH | 0xC0000004 | 缓冲区大小错误 |
| STATUS_BUFFER_TOO_SMALL | 0xC0000023 | 缓冲区不足 |

```asm
; Nt* 调用后的典型错误检查:
call NtAllocateVirtualMemory
test eax, eax        ; 或 cmp eax, 0  /  test eax, 0xC0000000
js   error_handling  ; NTSTATUS 错误时最高位=1 → SF=1
```

### 6.3 IDA 辅助 Nt* 函数识别

```python
# 自动识别 Nt* 函数并添加注释
NTAPI_SIGNATURES = {
    0x18: "NtAllocateVirtualMemory (Win10)",
    0x3A: "NtWriteVirtualMemory (Win10)",
    0xC1: "NtCreateThreadEx (Win10)",
    0x26: "NtOpenProcess (Win10)",
    0x28: "NtMapViewOfSection (Win10)",
    0x2A: "NtUnmapViewOfSection (Win10)",
    0x20: "NtSetContextThread (Win10)",
}

def annotate_syscalls():
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if not (seg.perm & idaapi.SEGPERM_EXEC):
            continue
        ea = seg.start_ea
        while ea < seg.end_ea:
            if idc.get_wide_byte(ea) == 0x0F and idc.get_wide_byte(ea+1) == 0x05:
                # 回溯找 eax 赋值
                for back in range(ea-10, ea):
                    if idc.get_wide_byte(back) == 0xB8:
                        ssn = idc.get_wide_dword(back+1)
                        if ssn in NTAPI_SIGNATURES:
                            idc.set_cmt(ea, NTAPI_SIGNATURES[ssn], 0)
                        break
            insn = idaapi.insn_t()
            length = idaapi.decode_insn(insn, ea)
            ea += max(length, 1)
```

---

## 七、总结

```
  API 调用链思维模型:

  逆向分析时，看到以下模式 → 对应分类:

  [call kernel32!VirtualAllocEx] → Win32 注入 (易检测)
  [call ntdll!NtAllocateVirtualMemory] → NTAPI 注入 (跳过部分 Hook)
  [mov eax, 0x18; syscall] → 直接 syscall (绕过所有用户态 Hook)
  [mov eax, 0x18; jmp ntdll_gadget] → 间接 syscall (隐蔽)
  [Hell's Gate 动态解析] → 高级 C2 框架 (Cobalt Strike/Havoc/Nighthawk)
```

---

## 相关页面

- [[C-C++逆向编程基础|C/C++ 逆向编程基础]] — CRT函数/VTable/Windows基础API
- [[x86-x64汇编基础|x86/x64 汇编基础]] — 寄存器/调用约定/栈帧
- [[Windows网络编程基础|Windows 网络编程基础]] — Winsock2 C2通信
- [[PE文件分析-Windows|PE 文件分析]] — IAT/EAT分析
- [[反逆向与混淆对抗|反逆向与混淆对抗]] — 反调试/反虚拟化
- [[IDA脚本编程深度指南|IDA 脚本编程深度指南]] — 自动化API追踪
