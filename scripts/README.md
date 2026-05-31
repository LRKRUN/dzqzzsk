---
tags: [脚本]
---

# 取证实战脚本集

## 目录

| 目录 | 用途 |
|---|---|
| `memory/` | Volatility 辅助脚本、内存分析自动化 |
| `disk/` | 磁盘镜像分析、文件系统扫描 |
| `network/` | pcap 分析、流量特征提取 |
| `mobile/` | 移动取证（APK 解析、备份解析） |
| `binary/` | PE/ELF/Mach-O 解析辅助 |
| `server/` | 服务器日志聚合和分析 |
| `utils/` | 通用工具（哈希计算、时间戳转换、编码解码） |

## 脚本使用原则

1. **在工作副本上运行** — 所有脚本只应在取证副本上使用
2. **记录脚本和参数** — 鉴定报告中需要说明使用的脚本
3. **理解脚本做了什么** — 不要运行你不理解的脚本
4. **验证输出** — 脚本可能输出错误结果

## 通用工具脚本

### 批量哈希计算
```python
# utils/bulk_hash.py
# 递归计算目录下所有文件的 MD5/SHA256
import hashlib, os, sys

def hash_file(path, algo='sha256'):
    h = hashlib.new(algo)
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()

def bulk_hash(root_dir):
    for root, dirs, files in os.walk(root_dir):
        for f in files:
            full = os.path.join(root, f)
            try:
                print(f"{hash_file(full)}\t{full}")
            except:
                print(f"ERROR\t{full}")

if __name__ == '__main__':
    bulk_hash(sys.argv[1])
```

### 时间戳转换
```python
# utils/timestamp.py
# 常见取证时间戳格式互转
import datetime

def unix_ms_to_dt(ms):
    return datetime.datetime.fromtimestamp(ms / 1000)

def chrome_time_to_dt(ct):
    # Chrome 时间戳：1601-01-01 开始的微秒数
    return datetime.datetime(1601,1,1) + datetime.timedelta(microseconds=ct)

def mac_absolute_to_dt(seconds):
    return datetime.datetime(2001,1,1) + datetime.timedelta(seconds=seconds)

# 用法: python timestamp.py unix_ms 1700000000000
```

### 字符串提取与过滤
```bash
# utils/extract_patterns.sh
# 从文件/镜像中提取常见取证模式
strings $1 | grep -oE '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | sort -u > emails.txt
strings $1 | grep -oE 'https?://[^ ]+' | sort -u > urls.txt
strings $1 | grep -oE '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | sort -u > ips.txt
```

## 内存分析脚本

### Volatility 一键采集
```bash
# memory/quick_triage.sh
# 自动运行常用 Volatility 插件并输出报告
PROFILE=$1
DUMP=$2
OUTDIR=$3

vol3 -f $DUMP windows.info > $OUTDIR/info.txt
vol3 -f $DUMP windows.pslist > $OUTDIR/pslist.txt
vol3 -f $DUMP windows.pstree > $OUTDIR/pstree.txt
vol3 -f $DUMP windows.netscan > $OUTDIR/netscan.txt
vol3 -f $DUMP windows.cmdline > $OUTDIR/cmdline.txt
vol3 -f $DUMP windows.malfind > $OUTDIR/malfind.txt
vol3 -f $DUMP windows.dlllist > $OUTDIR/dlllist.txt
vol3 -f $DUMP windows.handles > $OUTDIR/handles.txt
```

## 网络分析脚本

### pcap 会话统计
```bash
# network/session_stats.sh
tshark -r capture.pcap -q -z conv,tcp > tcp_sessions.txt
tshark -r capture.pcap -q -z conv,udp > udp_sessions.txt
tshark -r capture.pcap -q -z io,stat,60 > traffic_stats.txt
```

## 相关页面

- [[00-总览/知识库导航|知识库导航]]
- [[05-工具平台/05.4-脚本与自动化/Python取证脚本基础|Python 取证脚本]]
