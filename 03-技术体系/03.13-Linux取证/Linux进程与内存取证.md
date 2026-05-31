---
tags: [技术体系, Linux, 内存取证]
category: Linux取证
aliases: []
related: [内存取证基础, Linux取证框架]
---

# Linux 进程与内存取证

## 一、进程信息收集（Live System）

### /proc 文件系统

`/proc` 是 Linux 内存取证的黄金来源：

| 路径 | 信息 |
|---|---|
| `/proc/<PID>/cmdline` | 进程的完整命令行（用 `\0` 分隔） |
| `/proc/<PID>/exe` | 进程的可执行文件符号链接 |
| `/proc/<PID>/environ` | 进程的环境变量 |
| `/proc/<PID>/cwd` | 进程的当前工作目录 |
| `/proc/<PID>/fd/` | 进程打开的所有文件描述符 |
| `/proc/<PID>/maps` | 进程的内存映射（含加载的共享库） |
| `/proc/<PID>/status` | 进程状态（PID、PPID、UID、Name等） |
| `/proc/<PID>/task/` | 线程信息 |

### 关键命令
```bash
ps auxf                           # 树状显示进程
lsof -p <PID>                     # 进程打开的文件
strace -p <PID> -f -e trace=file  # 跟踪文件操作
ls -la /proc/<PID>/fd/            # 所有打开句柄
```

### 可疑进程指标
- 进程名看起来像系统进程但路径不在 `/usr/sbin/` 或 `/usr/bin/`
- PPID 不存在（孤儿进程，通常被 init 接管）
- 从 `/tmp/` 或 `/dev/shm/` 运行的进程
- 进程命令行中含有 base64 编码字符串
- 隐藏进程：ps 输出与 `/proc` 目录不一致

## 二、网络连接

```bash
# 所有监听端口和连接
ss -tunlap

# 从 /proc 获取（不依赖 netstat）
cat /proc/net/tcp
cat /proc/net/udp
cat /proc/net/unix

# 按 PID 查看网络连接
lsof -i -P -n
```

### 恶意连接指标
- 反向 shell 连接（不常见的外连端口）
- 绑定 shell（监听在高位端口上）
- `/dev/tcp` 反弹（Bash reverse shell）
- 加密隧道（常见于 443/8443/8080 外连）

## 三、Linux 内存镜像获取

### 获取方法

| 工具 | 命令 |
|---|---|
| LiME (Linux Memory Extractor) | `insmod lime.ko path=/tmp/mem.lime format=lime` |
| fmem | `dd if=/dev/fmem of=mem.dd` |
| /proc/kcore (有限) | `dd if=/proc/kcore of=mem.dd` — ELF 格式，需要转换 |
| vmss (VMware) | 快照/挂起 → `.vmss` 和 `.vmem` 文件 |

### LiME 输出格式
- **lime**：包含结构化元数据的完整格式，Volatility 支持
- **raw**：纯线性内存 dump
- **padded**：对物理内存间隙进行填充

## 四、Volatility 3 Linux 分析

```bash
# 镜像信息
vol3 -f mem.lime linux.info

# 进程列表
vol3 -f mem.lime linux.pslist
vol3 -f mem.lime linux.pstree

# 进程内存恢复
vol3 -f mem.lime linux.proc --pid <PID> --dump

# Bash 历史恢复
vol3 -f mem.lime linux.bash

# 网络连接
vol3 -f mem.lime linux.sockstat

# 内核模块
vol3 -f mem.lime linux.lsmod

# 内核日志缓冲区
vol3 -f mem.lime linux.dmesg

# 文件系统缓存中的已删除文件
vol3 -f mem.lime linux.files

# ELF 进程可执行文件提取
vol3 -f mem.lime linux.elfs
```

## 五、特殊关注

### Rootkit 检测
```bash
# 检查隐藏进程（/proc 与 syscall 差异）
vol3 -f mem.lime linux.pslist | wc -l
# 与 live 系统上的 ps aux | wc -l 对比

# 检查系统调用表劫持
vol3 -f mem.lime linux.check_syscall

# 检查被篡改的内核符号
vol3 -f mem.lime linux.check_modules
```

### 进程注入检测
- `/proc/<PID>/maps` 中异常的 `rwx` 权限段
- 进程的 VMA 中存在未映射到文件的匿名可执行区域
- LD_PRELOAD 注入：检查 `/proc/<PID>/environ` 中的 LD_PRELOAD

## 相关页面

- [[03-技术体系/03.3-内存取证/内存取证基础|内存取证基础]]
- [[05-工具平台/05.2-开源取证工具/Volatility3|Volatility 3]]
- [[03-技术体系/03.10-反取证技术/加密与隐匿技术|Rootkit]]
