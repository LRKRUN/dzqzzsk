---
tags: [技术体系, 存储, 数据恢复]
category: 存储介质与文件系统
aliases: [File Carving, 数据雕刻, 文件恢复]
related: [数据恢复与反删除, 存储介质基础]
---

# 文件雕刻 Carving

## 定义

文件雕刻是从原始数据（如磁盘镜像、未分配空间、内存转储）中根据文件格式特征提取文件的技术，完全**不依赖文件系统元数据**。当文件系统记录被破坏或删除后，Carving 是最后的恢复手段。

## 文件雕刻的类型

### 1. 基于文件头/尾（Header/Footer Carving）

最常见的方法。每种文件格式有独特的魔数：

| 文件类型 | 文件头（Magic Bytes） | 文件尾 |
|---|---|---|
| JPEG | FF D8 FF E0/E1/E2 | FF D9 |
| PNG | 89 50 4E 47 0D 0A 1A 0A | 49 45 4E 44 AE 42 60 82 |
| GIF | 47 49 46 38 (GIF8) | 00 3B |
| PDF | 25 50 44 46 (%PDF) | 25 25 45 4F 46 (%%EOF) |
| ZIP | 50 4B 03 04 | — |
| Office (OLE2) | D0 CF 11 E0 A1 B1 1A E1 | — |
| RAR | 52 61 72 21 1A 07 (Rar!) | — |
| ELF | 7F 45 4C 46 (␡ELF) | — |
| PE (exe/dll) | 4D 5A (MZ) | — |
| SQLite | 53 51 4C 69 74 65 (SQLite) | — |

### 2. 基于文件结构（Structure Carving）

不仅依赖头尾，还验证文件的内部结构完整性。例如：
- JPEG 的每个段标记（FF xx）
- ZIP 的 Central Directory
- PDF 的交叉引用表（xref）
- 拒绝内部结构不完整的伪造结果

### 3. 基于内容语义（Semantic Carving）

最高级的雕刻方法，利用文件的语义特征：
- 文本文件：可打印字符密度、语言检测
- 结构化数据的特定模式（如信用卡号 Luhn 算法）

## 碎片化问题

文件雕刻的最大挑战是**碎片化**——文件在磁盘上不连续存储。

### 解决方案
| 方法 | 说明 |
|---|---|
| Bifragment Gap Carving | 尝试将两个候选片段拼接，验证拼接后文件的有效性 |
| Smart Carving | 分析文件碎片间的内部一致性（如 JPEG 的 MCU 连续性） |
| File Structure Graph | 对有复杂结构的文件（ZIP/DOCX）通过内部引用来验证 |

## 常用工具

| 工具 | 说明 | 命令示例 |
|---|---|---|
| **foremost** | 经典开源雕刻工具，快速 | `foremost -t all -i image.dd -o output/` |
| **scalpel** | foremost 的改进版，配置文件驱动 | `scalpel -c scalpel.conf image.dd -o output/` |
| **photorec** | TestDisk 的组件，交互式 | `photorec image.dd` |
| **Bulk Extractor** | 批量提取特征数据（邮箱/IP/信用卡号） | `bulk_extractor -o output image.dd` |
| **binwalk** | 固件分析利器，也用于雕刻 | `binwalk -Me firmware.bin` |
| **tcpxtract** | 从 pcap 中雕刻文件 | — |

## 实战流程

```bash
# 1. 先用 foremost 快速扫
foremost -t all -i image.dd -o foremost_out

# 2. 针对性用 photorec
photorec /log /d photorec_out image.dd

# 3. 对于固件/复合文件用 binwalk
binwalk -Me image.dd

# 4. 验证雕刻出的文件
file *.jpg           # 检查文件类型
identify -verbose *.jpg  # ImageMagick 验证图片完整性
hexdump -C file | head  # 手动看十六进制
```

## CTF 中的 Carving 技巧

1. **文件拼接**：直接把两个文件 hex 拼接在一起时，foremost 会把整个当做一个文件。手动分割或写脚本分割。
2. **文件藏在文件里**：binwalk -Me 递归提取，或用 dd 手动切。
3. **文件头被修改**：修复文件头——如 JPEG 缺少 FF D8，手动用 hex 编辑器补上。
4. **加密/压缩的后面明文**：gzip/zlib 压缩的数据可以用 `zlib-flate -uncompress` 解压。

## 相关页面

- [[03-技术体系/03.1-存储介质与文件系统/数据恢复与反删除|数据恢复与反删除]]
- [[03-技术体系/03.1-存储介质与文件系统/存储介质基础|存储介质基础]]
- [[05-工具平台/05.2-开源取证工具/Bulk-Extractor|Bulk Extractor]]
