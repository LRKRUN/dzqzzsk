---
name: forensics-lessons-2025meiya
description: Key lessons from 2025美亚杯资格赛 USB + 加密货币题目 (Q77-98) — what went wrong and what to improve
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 4b73bee2-91aa-4e24-b63a-30cba9550b28
---

# 2025美亚杯资格赛反思总结

## 错题分析

### Q81 — ZIP密码：54d#e(nm — 最大失误

**Why:** 密码直接写在一张USB图片上，我却花了大量时间尝试bkcrack已知明文攻击（JPEG/PNG头部匹配）、字典爆破、甚至尝试查区块链浏览器。bkcrack对于deflate压缩的ZipCrypto需要遍历大量压缩参数组合（~54万-115万种），非常慢且依赖准确的已知明文。

**How to apply:** 取证比赛中，密码几乎总是「藏」在证据的某处，而不是需要暴力破解的。遇到加密文件时：
1. 先用所有提取出的文本/图片内容（包括OCR）做字典
2. 检查所有图片文件（包括缩略图、wallpaper、图标），可能直接写了密码
3. 检查已删除文件——密码可能在已删除的图片中
4. 不要一上来就用bkcrack/hashcat，先穷尽证据中的线索

### Q84 — xcontainer加密算法：AES(Twofish)

**Why:** 我只写了AES，但VeraCrypt的正确算法标记是"AES(Twofish)"——级联加密的完整表示法。

**How to apply:** VeraCrypt支持多种加密算法及级联：AES、Twofish、Serpent、AES(Twofish)、AES(Twofish(Serpent))等。回答此类问题要给出VeraCrypt中显示的确切算法名称，不能简化。

### Q85 — xcontainer属性

**Why:** 没有仔细验证xcontainer的每个属性。正确答案B（只有ii FAT文件系统 + iv 128位块大小）。文件头有嵌入式备份头（所以iii错），大小不是4,943,872字节（所以i错）。

**How to apply:** VeraCrypt容器标准属性：默认FAT文件系统、128位加密块、有嵌入式备份头。容器大小不等于题目给的数字时需要验证。

### Q87 — WinPE指令限制

**Why:** 我以为hostname可以在WinPE执行，但它不能。正确答案C（i Powershell + ii Eventvwr + iii Hostname都不能执行）。只有Diskpart可以在WinPE预设环境运行。

**How to apply:** WinPE预设环境的关键限制：
- 不能运行：Powershell、Eventvwr、Hostname
- 可以运行：Diskpart、cmd、regedit、notepad
- WinPE是精简Windows内核，缺少很多组件

### Q95-Q96, Q98 — ZIP密码连锁失败

**Why:** Q81没解出导致Q95(发送方地址)、Q96(交易金额1000000000)、Q98(助记词文件MD5: 183B8E0C6365FEE834479269141A3F91)全部无法作答。

**How to apply:** 取证题的前后依赖很强，关键密码/解密步骤是瓶颈，必须优先突破。

### Q93 — 加密货币类型：BNB

**Why:** 我推测BSC，正确答案是BNB。BSC已改名为BNB Smart Chain，链的原生代币就是BNB。

## 技术知识点补充

### VeraCrypt取证
- 容器文件可通过R-Studio等工具恢复关联的密钥文件
- 挂载后可查看加密算法：右键→属性显示 "AES(Twofish)" 等
- 标准容器属性：FAT文件系统、128位块、有嵌入式备份头
- VeraCrypt支持无密钥文件或有密钥文件的加密方式

### WinPE取证
- 核心映像自动挂载到X:
- 预设环境不支持：Powershell、Eventvwr、Hostname
- 支持：Diskpart、cmd、regedit
- 需要WEPE64.wim（或boot.wim）+ bootmgr + EFI\Boot\bootx64.efi才能启动
- WinPE版本可从WIM文件信息获取（如Windows 10 PE Build 19043）

### ZipCrypto vs AES加密
- GP Flag 0x0001 = 传统ZipCrypto（弱加密）
- GP Flag 0x0001 + bit 6 = AES加密（强加密）
- ZipCrypto可被已知明文攻击（bkcrack），但对deflate压缩数据需要大量计算
- 取证场景下优先查找密码线索而非暴力破解

### 加密货币钱包取证
- BEP-20是BNB Smart Chain上的代币标准（类似ERC-20）
- 钱包地址格式：0x + 40 hex字符
- 可通过区块链浏览器查询交易记录（bscscan.com）
- 助记词（BIP39）：12-24个单词，用于恢复私钥
- MetaMask iOS数据存储在 mmkv.default 文件中
- WhatsApp聊天记录可能包含钱包地址和交易信息

### 移动取证
- iOS WhatsApp数据在 ChatStorage.sqlite 中
- ZWAMESSAGE表：ZTEXT(消息内容)、ZFROMJID(发送者)、ZMESSAGEDATE(时间戳)
- 群组JID格式：数字@g.us
- WhatsApp媒体文件在 Message/Media/{group_jid}/ 目录
- 文件名使用UUID格式，需与消息ID关联
