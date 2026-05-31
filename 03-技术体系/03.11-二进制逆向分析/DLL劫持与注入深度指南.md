---
tags: [技术体系, 逆向, DLL, 注入, 劫持, 恶意软件, Windows]
category: 二进制逆向
aliases: [DLL Hijacking, DLL Injection, Process Injection, DLL Sideloading]
related: [PE文件分析-Windows, C-C++逆向编程基础, 动态调试-x64dbg-lldb, 加壳与脱壳]
---

# DLL 劫持与注入深度指南

覆盖 DLL 劫持全类型、10 种进程注入方法、检测技术、取证逆向视角。配合 [[PE文件分析-Windows|PE 文件分析]] 查看 IAT 结构，[[动态调试-x64dbg-lldb|动态调试]] 捕获注入行为。

---

## 一、DLL 加载搜索顺序

### 1.1 SafeDllSearchMode（默认开启，Win XP SP2+）

```
1. 应用程序所在目录          （最高优先级 — 劫持目标）
2. System32 目录             (C:\Windows\System32)
3. 16-bit System 目录        (C:\Windows\System)
4. Windows 目录              (C:\Windows)
5. 当前工作目录
6. PATH 环境变量中的目录
```

**关闭 SafeDllSearchMode 时**：当前工作目录提升到第 2 位（危险！）。

### 1.2 Known DLLs 机制

```
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs
```

此键中的 DLL（如 kernel32.dll/ntdll.dll/user32.dll）**总是从 System32 加载**，无法被劫持。要劫持非 Known DLL（如 version.dll/dbghelp.dll/winmm.dll）。

---

## 二、DLL 劫持五大类型

### 2.1 标准搜索顺序劫持

**原理**：将一个恶意 DLL 放在应用程序目录中，且该 DLL 名恰好是该应用要加载的 DLL。应用启动时优先加载本地恶意 DLL。

**攻击条件**：
- 目标 DLL 不在 Known DLLs 列表中
- 应用程序未使用绝对路径加载 DLL
- DLL 不是通过 manifest 强制指定版本

**classic 目标 DLL**：`version.dll`, `userenv.dll`, `dbghelp.dll`, `winmm.dll`, `IPHLPAPI.DLL`, `mpr.dll`

```python
# 检测脚本: 枚举所有可劫持目标
# 监控 procmon 日志中 NAME NOT FOUND 的 DLL 加载尝试
# 过滤: Path contains "NAME NOT FOUND" AND Operation is "CreateFile"
# → 找到应用程序搜索过但未找到的 DLL = 潜在劫持目标
```

### 2.2 相对路径 DLL 劫持

某些程序使用相对路径调用 `LoadLibrary("mydll.dll")`。如果应用程序从不可信目录启动（如下载文件夹），攻击者可放置同名 DLL。

### 2.3 幽灵 DLL 劫持（Phantom DLL Hijacking）

**原理**：应用程序在启动时尝试加载一个系统中不存在的 DLL。攻击者只需将恶意 DLL 放到搜索顺序中的任意目录。

```
ProcMon 过滤器定位法:
Operation = CreateFile
Result = NAME NOT FOUND
Path ends with .dll
→ 这三个条件同时满足的 DLL = 幽灵 DLL 劫持候选
```

### 2.4 DLL 清单劫持（.manifest）

应用程序可通过 `.manifest` 文件指定 DLL 的特定版本或路径。如果 manifest 允许，可重定向 DLL 加载到恶意副本。

```xml
<!-- 合法的 Activation Context -->
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <assemblyIdentity name="Microsoft.Windows.Common-Controls"
                      version="6.0.0.0" processorArchitecture="*"
                      publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependency>
</assembly>
```

### 2.5 DLL 代理劫持（DLL Proxying）

**原理**：重命名原始 DLL → 放置恶意 DLL 用原始名 → 恶意 DLL 的导出函数转发到原始 DLL。

```c
// 代理 DLL 源文件 (proxy.c)
// 目标: version.dll 的 GetFileVersionInfoSize 函数
// 编译: cl /LD proxy.c /link /DEF:version.def

#pragma comment(linker, "/EXPORT:GetFileVersionInfoSize=version_orig.GetFileVersionInfoSize,@1")
// 或使用 .def 文件:
// EXPORTS
// GetFileVersionInfoSize=version_orig.GetFileVersionInfoSize @1

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // 恶意代码在此执行
        MessageBox(NULL, "DLL Proxying works!", "Pwned", MB_OK);
    }
    return TRUE;
}
```

**工具链**：
- [DLL Proxy Generator](https://github.com/Flangvik/SharpDllProxy) — 自动生成代理 DLL 源码
- [Koppeling](https://github.com/monoxgas/Koppeling) — 自适应 DLL 代理

---

## 三、DLL Sideloading（侧加载）

**核心思路**：利用合法签名程序的 DLL 依赖，将恶意 DLL 放入程序目录。因为程序有有效数字签名，安全软件可能放过。

### 3.1 经典 Sideloading 流程

```
1. 寻找带有效签名的 exe → 分析其依赖的非系统 DLL
2. 将 exe + 恶意 DLL 打包
3. 运行 exe → Windows 加载器自动从 exe 目录加载恶意 DLL
4. 恶意 DLL 的 DllMain 执行 payload → 安全软件看到的是"合法的签名程序"
```

### 3.2 WinSxS 滥用

利用 Windows Side-by-Side Assembly 机制，通过伪造的 `.manifest` 或 `.local` 重定向 DLL 加载路径。

---

## 四、进程注入方法矩阵（10 种）

### 4.1 经典远程线程注入

```c
// 最经典的注入方式 — 三步法
HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, targetPID);

// 1. 在目标进程分配内存
LPVOID remoteAddr = VirtualAllocEx(hProcess, NULL, shellcodeSize,
                                    MEM_COMMIT, PAGE_EXECUTE_READWRITE);

// 2. 写入 shellcode/DLL路径
WriteProcessMemory(hProcess, remoteAddr, shellcode, shellcodeSize, NULL);

// 3. 创建远程线程执行
HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0,
                    (LPTHREAD_START_ROUTINE)remoteAddr, NULL, 0, NULL);
```

**x64dbg 检测**：对 `CreateRemoteThread` 下断 → 查看 `lpStartAddress` 参数（非模块地址 = 可疑）。

### 4.2 APC 注入

```c
// 向目标进程所有线程队列插入 APC（异步过程调用）
// 线程进入 alertable 状态时自动执行
QueueUserAPC((PAPCFUNC)shellcodeAddr, hThread, 0);
// 或: NtQueueApcThread(hThread, shellcodeAddr, 0, 0, 0);
```

**特征**：常配合 `ZwAlertThread` / `ZwTestAlert` 强制线程进入 alertable 状态。取证看 `QueueUserAPC` 调用参数。

### 4.3 SetWindowsHookEx 注入

```c
// 安装全局钩子 → 系统将 DLL 注入所有 GUI 线程
HMODULE hDll = LoadLibrary("malicious.dll");
HOOKPROC proc = (HOOKPROC)GetProcAddress(hDll, "HookProc");
HHOOK hook = SetWindowsHookEx(WH_KEYBOARD, proc, hDll, 0);
// 第 4 个参数=0 → 全局钩子（注入所有进程）
```

**特征**：DLL 必须导出钩子回调函数。取证中搜索 `SetWindowsHookEx` 调用 → 看第 4 个参数和 DLL 路径。

### 4.4 Process Hollowing（进程镂空）

```
1. CREATE_SUSPENDED 创建合法进程（如 svchost.exe）
2. NtUnmapViewOfSection 卸载原始映像
3. VirtualAllocEx 分配新内存 → WriteProcessMemory 写入恶意 PE
4. SetThreadContext 修改入口点 → ResumeThread 恢复执行
```

**关键 API 链**：`CreateProcess(CREATE_SUSPENDED)` → `NtUnmapViewOfSection` → `VirtualAllocEx` → `WriteProcessMemory` → `SetThreadContext` → `ResumeThread`

**取证重点**：`NtUnmapViewOfSection` 是 Process Hollowing 的强特征（正常程序几乎不调用）。

### 4.5 Reflective DLL Injection（反射式 DLL 注入）

DLL 自己作为加载器，不需要 `LoadLibrary`：

```
1. 将 DLL 文件写入目标进程内存
2. 将 ReflectiveLoader 引导代码附加到 DLL 头部
3. CreateRemoteThread → 引导代码执行
4. 引导代码: 解析 PEB → 找到 kernel32 → 手动解析 LoadLibrary/GetProcAddress
5. 手动加载 DLL → 重定位表/导入表 → 调用 DllMain
```

**优势**：不调用 `LoadLibrary` 因此不会在进程的 Loaded Modules 列表中出现。**检测**：通过 VAD (Virtual Address Descriptor) 检查未在 PEB 模块列表中的可执行内存。

### 4.6 Atom Bombing（原子弹注入）

利用 Windows 全局原子表（Atom Table）和剪贴板机制写入 shellcode。`GlobalAddAtom` 将数据编码为原子 → `NtQueueApcThread` + `GlobalGetAtomName` 在目标进程解码。

### 4.7 Early Bird APC 注入

在进程创建后、主线程开始执行前注入 APC：

```
CreateProcess(CREATE_SUSPENDED) → VirtualAllocEx → WriteProcessMemory → QueueUserAPC → ResumeThread
```

APC 在 `ResumeThread` 后、进程入口点执行前运行 → 反病毒软件还未初始化钩子。

### 4.8 MapInject / Manual Map

手动映射 PE：不使用 `LoadLibrary`，自己解析导入表和重定位，将 DLL 映射为 raw section。更隐蔽但代码复杂度高。

### 4.9 ALPC 注入（高级本地过程调用）

利用 ALPC（Advanced Local Procedure Call）端口向高权限进程发送消息，触发其执行特定操作。是 CSRSS/LSASS 通信的核心机制。

### 4.10 WNF 订阅注入

滥用 Windows Notification Facility 的持久订阅机制，状态变化时触发回调。Windows 10/11 的极新注入技术。

### 4.11 注入方法对比

| 方法 | 隐蔽性 | 检测难度 | 触发时机 | API 特征 |
|------|--------|---------|---------|---------|
| 远程线程 | ⭐ | 低 | 立即 | CreateRemoteThread |
| APC | ⭐⭐ | 中 | 线程 Alertable | QueueUserAPC |
| SetWindowsHookEx | ⭐ | 低 | 消息触发 | SetWindowsHookEx |
| Process Hollowing | ⭐⭐⭐ | 中 | ResumeThread | NtUnmapViewOfSection |
| Reflective DLL | ⭐⭐⭐⭐ | 高 | 手动触发 | 无 LoadLibrary |
| Atom Bombing | ⭐⭐⭐⭐⭐ | 很高 | APC | GlobalAddAtom |
| Early Bird | ⭐⭐⭐⭐ | 高 | 进程启动前 | QueueUserAPC + CREATE_SUSPENDED |
| MapInject | ⭐⭐⭐⭐⭐ | 很高 | 手动 | 无标准 API |
| ALPC | ⭐⭐⭐⭐⭐ | 很高 | IPC 消息 | NtAlpcSendWaitReceivePort |
| WNF | ⭐⭐⭐⭐⭐ | 最高 | 状态变化 | NtUpdateWnfStateData |

---

## 五、注入检测方法

### 5.1 IAT / 导入模块异常检测

```python
import pefile

def check_suspicious_iat(filepath):
    """检测 PE 是否存在 DLL 注入能力"""
    pe = pefile.PE(filepath)
    SUSPICIOUS_APIS = [
        'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread',
        'NtUnmapViewOfSection', 'QueueUserAPC', 'SetThreadContext',
        'SetWindowsHookEx', 'OpenProcess', 'AdjustTokenPrivileges',
        'NtCreateThreadEx', 'RtlCreateUserThread',
    ]
    
    found = []
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name and imp.name.decode() in SUSPICIOUS_APIS:
                    found.append(imp.name.decode())
    
    risk = 'HIGH' if len(found) >= 3 else ('MEDIUM' if found else 'LOW')
    return risk, found
```

### 5.2 VAD 树分析（Volatility）

```bash
# 列出所有不在 PEB 模块列表中的可执行内存区域
volatility3 -f memory.dump windows.vadinfo --pid <PID> | grep "PAGE_EXECUTE"

# 检测 Process Hollowing: 对比 VAD 起始地址与 PEB 映像基址
volatility3 -f memory.dump windows.malfind
```

### 5.3 内存扫描 YARA 规则

```yara
rule ReflectiveLoader {
    strings:
        $s1 = { 53 56 57 8B 54 24 14 8B 74 24 18 8B 7C 24 1C 55 }  // 常见引导代码
        $s2 = "ReflectiveLoader" ascii wide
        $s3 = { E8 00 00 00 00 5? 81 E? 00 00 FF FF }  // call $+5; pop; 计算偏移
    condition:
        2 of them
}
```

### 5.4 Sysmon Event ID 分析

| Event ID | 说明 | 取证线索 |
|----------|------|---------|
| **7** | DLL 加载 (Image loaded) | 非签名 DLL 加载到签名进程 → DLL 劫持 |
| **8** | CreateRemoteThread | 远程线程创建 → 注入行为 |
| **10** | ProcessAccess | `PROCESS_VM_WRITE` + `PROCESS_CREATE_THREAD` = 注入前兆 |
| **18** | PipeEvent (管道连接) | 注入后 C2 通信通道 |
| **25** | ProcessTampering | 进程篡改（Hollowing 特征） |

**Sysmon Event 7 实战解读**：

```
Event 7: Image loaded
  Image: C:\Windows\System32\notepad.exe       ← 合法签名进程
  ImageLoaded: C:\Users\victim\AppData\Local\Temp\version.dll  ← 无签名DLL
  Signature: (none)
  SigningStatus: Unavailable
  → 判定: DLL 劫持 (version.dll 从临时目录加载到 notepad)
```

---

## 六、IDA / x64dbg 检测注入

### 6.1 IDA 静态识别注入模式

```python
# IDAPython: 搜索连续调用的注入 API 链
INJECTION_CHAINS = [
    ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread'],    # 经典远程线程
    ['CreateProcess', 'NtUnmapViewOfSection', 'SetThreadContext'],     # Process Hollowing
    ['OpenProcess', 'VirtualAllocEx', 'QueueUserAPC'],                 # APC 注入
    ['OpenProcess', 'VirtualAllocEx', 'WriteProcessMemory', 'SetWindowsHookEx'],  # Hook 注入
]

def detect_injection_chain():
    for chain in INJECTION_CHAINS:
        prev_xref = None
        for api in chain:
            api_ea = idc.get_name_ea_simple(api)
            if api_ea == idc.BADADDR:
                break
            # 检查是否在同一函数内
            for xref in idautils.CodeRefsTo(api_ea, 0):
                func = idaapi.get_func(xref)
                if prev_xref and idaapi.get_func(prev_xref) == func:
                    print(f"[!!] Injection chain found in {idc.get_func_name(func.start_ea)}: {' → '.join(chain)}")
                prev_xref = xref
```

### 6.2 x64dbg 动态捕获

```
# 在关键注入 API 设置条件断点
# bp VirtualAllocEx → 检查 dwSize 参数 (rdx) 是否在正常范围内
# bp WriteProcessMemory → 检查 lpBuffer (r8) 指向的内容 (是否为 PE 头)
# bp CreateRemoteThread → 检查 lpStartAddress (rcx) 是否指向可疑区域

# 捕获 Process Hollowing:
bp NtUnmapViewOfSection  # 正常程序几乎不调用此函数
# 断下后检查栈: 回溯调用者 → 定位镂空代码
```

---

## 七、取证与逆向工作流

### 7.1 快速判定流程

```
1. PE-bear 打开样本 → IAT 检查
   - VirtualAllocEx + WriteProcessMemory + CreateRemoteThread? → 注入型恶意软件
   - NtUnmapViewOfSection? → Process Hollowing
   - SetWindowsHookEx? → 钩子注入

2. ProcMon 运行样本 → 过滤器:
   - Operation = "Load Image" AND Path contains ".dll" → 查看 DLL 来源路径
   - Operation = "Process Create" AND Parent != Expected → 父进程异常

3. x64dbg 动态断点验证:
   - bp CreateRemoteThread → 查看目标 PID / 远程代码地址
   - bp WriteProcessMemory → dump lpBuffer 内容, 检查是否为 PE

4. 内存取证验证 (Volatility):
   - malfind 插件 → 检测隐藏的注入代码
   - dlllist 对比 ldrmodules → 检测 DLL 卸载/隐藏
```

### 7.2 提取注入的 Payload

```bash
# x64dbg: 在 WriteProcessMemory 断下后
# 命令: savedata payload.bin, lpBuffer, nSize
savedata "C:\analysis\payload.bin", r8, r9

# 验证: 如果 dump 出来以 MZ 开头 → PE 文件 → 可单独分析
# 如果以 FC E8 等开头 → 裸 shellcode → scdbg / blobrunner 模拟执行
```

---

## 相关页面

- [[PE文件分析-Windows|PE 文件分析 (Windows)]]
- [[基础知识/C-C++逆向编程基础|C/C++ 逆向编程基础]]
- [[动态调试-x64dbg-lldb|动态调试 x64dbg/lldb]]
- [[加壳与脱壳|加壳与脱壳]] — 含进程注入型壳分析
- [[反逆向与混淆对抗|反逆向与混淆对抗]]
- [[基础知识/Windows网络编程基础|Windows 网络编程基础]]
- [[基础知识/Python取证编程基础|Python 取证编程基础]]
