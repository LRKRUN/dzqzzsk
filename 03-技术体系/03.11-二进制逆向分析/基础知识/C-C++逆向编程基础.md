---
tags: [基础, C语言, C++, 逆向, 编程]
category: 二进制逆向
aliases: [C/C++ for Reverse Engineering, C++逆向]
related: [x86-x64汇编基础, PE文件分析-Windows, ELF文件分析-Linux]
---

# C/C++ 逆向编程基础

本页聚焦 C/C++ 语言特性在反汇编中的表现。目标是看到反汇编代码能还原出原始 C/C++ 逻辑。配合 [[03-技术体系/03.11-二进制逆向分析/基础知识/x86-x64汇编基础|x86/x64 汇编基础]] 食用。

---

## 一、基本类型在内存中的大小

```c
// 32 位 vs 64 位
sizeof(char)      = 1   // 始终 1
sizeof(short)     = 2   // 始终 2
sizeof(int)       = 4   // 始终 4（Win/Linux 64位也4）
sizeof(long)      = 4   // Windows 始终 4
sizeof(long)      = 8   // Linux 64位 = 8
sizeof(long long) = 8   // 始终 8
sizeof(void*)     = 4   // x86
sizeof(void*)     = 8   // x64
sizeof(size_t)    = 4/8 // 32/64 位平台
```

**逆向技巧**：从指针宽度判断二进制是 32 位还是 64 位 — `mov rax, [rcx]` = 64位，`mov eax, [ecx]` = 32位。

---

## 二、关键 CRT 函数识别

### 2.1 内存操作

```c
// memcpy → __memmove_avx_unaligned_erms (现代 VS)
void *memcpy(void *dst, const void *src, size_t n);

// memset → __memset_rep (现代 VS)
void *memset(void *ptr, int value, size_t num);

// malloc → win32!HeapAlloc 或 ucrtbase!malloc
void *malloc(size_t size);

// free
void free(void *ptr);
```

**IDA 中识别**：
- `memcpy` 的参数顺序: `dst(rcx), src(rdx), size(r8)`
- `memset` 的参数: `ptr(rcx), value(rdx)=0, size(r8)`
- `malloc` 后通常跟 `test rax, rax; jz error` (检查返回 NULL)

### 2.2 字符串操作

```c
// strcmp → compare string (逐字节比较直到 \0 或不同)
int strcmp(const char *s1, const char *s2);
// 返回: 0=相等, <0=s1<s2, >0=s1>s2
// 反汇编特征: test eax,eax; jz (=相等)

// strlen → 搜索 '\0'
size_t strlen(const char *str);
// 反汇编特征: repne scasb (扫描) 或 逐字节循环

// strcpy / strcat → 危险函数，现代代码少用
char *strcpy(char *dst, const char *src);
```

### 2.3 控制台 I/O

```c
printf("Result: %d\n", value);   // 格式字符串 → __stdio_common_vfprintf
scanf("%d", &input);             // → __stdio_common_vfscanf
// 反汇编特征: 先出现格式字符串（"Result: %d\n"），再出现变量地址
```

---

## 三、C++ 特有逆向挑战

### 3.1 虚函数表（VTable）

```cpp
class Animal {
public:
    virtual void speak() { }  // ← 虚函数 → VTable
};

class Dog : public Animal {
public:
    virtual void speak() override { cout << "Woof"; }
};
```

**内存布局**：

```
Dog 对象 (x64):
+0  VTable ptr → Dog::VTable
                  +0  &Dog::speak()     ← 函数指针
                  +8  &Animal::~Animal() ← 析构函数
+8  (成员变量 ...)
```

**反汇编特征**：

```asm
; dog->speak()
mov  rax, [rbp-8]        ; rax = dog 对象指针
mov  rax, [rax]          ; rax = *dog = VTable 指针 (★ 关键步骤)
call qword [rax]         ; call VTable[0] = speak()
```

**逆向技巧**：看到 `mov reg, [ptr]; call [reg]` 模式 = 虚函数调用。从 VTable 的大小可以推断类的虚函数数量。

### 3.2 Name Mangling

C++ 编译器将函数名编码（mangle）以支持重载：

```cpp
// 源码
int add(int a, int b);
int add(float a, float b);

// MSVC mangled (简化):
// ?add@@YAHHH@Z     → int __cdecl add(int, int)
// ?add@@YAMMM@Z     → float __cdecl add(float, float)

// GCC/Clang mangled (Itanium ABI):
// _Z3addii          → add(int, int)
// _Z3addff          → add(float, float)
```

```bash
# MSVC demangle
undname ?add@@YAHHH@Z

# GCC/Clang demangle
c++filt _Z3addii
# → add(int, int)
```

**常见 MSVC mangled 模式**：

| 模式 | 含义 |
|---|---|
| `?name@@YA` | `__cdecl` 函数 |
| `?name@@YG` | `__stdcall` 函数 |
| `?name@@YI` | `__fastcall` 函数 |
| `?name@@QE` | x64 成员函数 |
| `?name@@UE` | x64 虚成员函数 |

### 3.3 构造函数与析构函数

```cpp
// 构造函数: ClassName::ClassName()
// 反汇编特征:
// 1. 将 VTable 指针写入对象开头 (如果是多态类)
// 2. 初始化成员变量为默认值
// 3. 调用基类构造函数

// 析构函数: ClassName::~ClassName()
// 反汇编特征:
// 1. 恢复 VTable 指针为基类 VTable (如果是多态类)
// 2. 调用 delete/free 释放资源
```

### 3.4 RTTI（运行时类型信息）

```asm
; dynamic_cast 的反汇编特征:
; 涉及 type_info 结构和 RTTI 表查找
; IDA 中搜索 .rdata 段中的 "??_R0" 字符串 (MSVC RTTI)
; 或者 "typeinfo for" (GCC RTTI)
```

---

## 四、Windows API 常见模式

### 4.1 进程操作（恶意软件高频）

```c
// 进程注入三连:
VirtualAllocEx(hProcess, NULL, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
WriteProcessMemory(hProcess, remoteAddr, shellcode, size, NULL);
CreateRemoteThread(hProcess, NULL, 0, startAddr, NULL, 0, NULL);
```

**反汇编特征**：连续调用这三个 API → 进程注入确认。

```c
// 创建进程:
CreateProcess(NULL, cmdline, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
// 取证重点: cmdline 参数 → 被执行的命令
```

### 4.2 文件操作

```c
CreateFile(L"C:\\path", GENERIC_READ|GENERIC_WRITE, 0, NULL,
           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
ReadFile(hFile, buffer, size, &bytesRead, NULL);
WriteFile(hFile, data, size, &bytesWritten, NULL);
CloseHandle(hFile);
```

**取证重点**：`CreateFile` 的文件路径参数。在 x64 中路径在 RCX 中（或在 x86 中通过栈传递）。

### 4.3 注册表操作（持久化检测）

```c
RegOpenKeyEx(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", ...);
RegSetValueEx(hKey, L"MalwareName", 0, REG_SZ, data, size);
// 或
RegCreateKeyEx(...);
```

```python
# IDA Python: 自动提取注册表持久化路径
# 搜索 RegSetValueEx 调用，回溯其参数
REG_PERSISTENCE_PATHS = [
    "Run", "RunOnce", "RunServices",
    "Winlogon\\Shell", "Winlogon\\Userinit",
    "Policies\\Explorer\\Run",
]
```

### 4.4 服务操作

```c
OpenSCManager(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
CreateService(scm, L"ServiceName", L"DisplayName",
              SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
              SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
              binaryPath, NULL, NULL, NULL, NULL, NULL);
StartService(svc, 0, NULL);
```

---

## 五、编译优化对逆向的影响

### 5.1 内联（Inlining）

```c
// 源码
int add(int a, int b) { return a + b; }
int calc() { return add(3, 4) + add(5, 6); }

// -O0: calc() 中有两个 call add
// -O2: calc() 中直接 mov eax, 18 ← 完全展开+常量折叠
```

### 5.2 循环展开（Loop Unrolling）

```c
for (int i = 0; i < 4; i++) arr[i] = 0;
// -O2 优化后 → 4 条 mov 指令，无循环
```

### 5.3 消除死代码

```c
int calc() {
    int x = 1 + 2;   // ← 编译期计算
    return 3;         // ← x 未被使用，消除
}
// -O2 后 → mov eax, 3; ret
```

### 5.4 冗余指令（Redundant Moves/Optimization）

```asm
; -O0 的冗余 mov
mov eax, [rbp-4]
mov [rbp-8], eax     ; 无用中间变量
mov eax, [rbp-8]

; -O2: 直接 mov eax, [rbp-4]; 省略中间变量
```

---

## 六、实战：从反汇编还原 C 代码

```asm
; === 给出的反汇编 ===
push rbp
mov rbp, rsp
mov dword [rbp-4], ecx     ; arg1 → 局部 var1
mov dword [rbp-8], edx     ; arg2 → 局部 var2
cmp dword [rbp-4], 0       ; var1 == 0 ?
jle failed
cmp dword [rbp-8], 0       ; var2 == 0 ?
jle failed
mov eax, [rbp-4]           ; eax = var1
cdq
idiv dword [rbp-8]         ; var1 / var2
jmp end
failed:
xor eax, eax               ; return 0
end:
pop rbp
ret
```

**还原**：

```c
// x64 ABI: ecx=arg1, edx=arg2
// 两个 cmp+jle = 参数校验 (<=0 → return 0)
// cdq + idiv = 有符号除法
int divide_if_positive(int a, int b) {
    if (a <= 0 || b <= 0) return 0;
    return a / b;
}
```

---

## 七、CrackMe 练习范式

```c
#include <stdio.h>
#include <string.h>

int main() {
    char input[64];
    printf("Enter password: ");
    scanf("%63s", input);
    
    // 简单的 XOR 密钥
    char key[] = {0x56, 0x34, 0x12, 0x78, 0x9A, 0};
    for (int i = 0; i < strlen(input); i++) {
        input[i] ^= key[i % 5];
    }
    
    if (strcmp(input, "SECRETPASSWORD") == 0) {
        printf("Correct!\n");
    } else {
        printf("Wrong!\n");
    }
    return 0;
}
```

**逆向这个 CrackMe**：
1. `strings` 找到 `"Enter password:"` → 定位主函数
2. 找到 `scanf` 调用 → 确定输入缓冲区位置
3. 找到 XOR 循环 → 识别密钥 `{0x56, 0x34, 0x12, 0x78, 0x9A}`
4. 找到 `strcmp` + `"SECRETPASSWORD"` → 已知比较结果
5. 逆推: `input XOR key = "SECRETPASSWORD"` → `input = "SECRETPASSWORD" XOR key`

**自测**：自己编译这个程序（关闭优化 `-O0`），用 x64dbg/Ghidra 逆向，看能不能还原出 XOR 密钥。

---

## 相关页面

- [[03-技术体系/03.11-二进制逆向分析/基础知识/x86-x64汇编基础|x86/x64 汇编基础]]
- [[03-技术体系/03.11-二进制逆向分析/PE文件分析-Windows|PE 文件分析]]
- [[03-技术体系/03.11-二进制逆向分析/ELF文件分析-Linux|ELF 文件分析]]
- [[03-技术体系/03.11-二进制逆向分析/静态反汇编-IDA-Ghidra|静态反汇编 IDA/Ghidra]]
- [[03-技术体系/03.11-二进制逆向分析/动态调试-x64dbg-lldb|动态调试 x64dbg/lldb]]
