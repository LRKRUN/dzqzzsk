---
name: forensics-competition-methodology
description: 从2025美亚杯WP提炼的取证竞赛方法论 — U盘仿真、挂载验证、在线查询、逐项实测四大核心思路
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 4b73bee2-91aa-4e24-b63a-30cba9550b28
---

# 取证竞赛方法论 — 从2025美亚杯WP提炼

## 核心思路一：先仿真再分析（最重要）

**案例：Q81 zip密码发现**

静态分析USB镜像时，我遍历了所有提取出的文件、尝试了bkcrack已知明文攻击、字典爆破、区块链查询——都没找到密码"54d#e(nm"。

WP的做法：用Arsenal Image Mounter将E01挂载为可写物理盘 → VMware创建Win10 VM直接启动U盘 → WinPE桌面壁纸就是密码。

**Why:** 启动PE后，壁纸显示的内容静态分析根本看不到。WALLPAPER.JPG在静态分析时只是一张白色PNG图片（实际上是PE桌面的背景），但PE启动后会叠加文字/水印显示密码。

**How to apply:**
- 遇到引导式U盘/PE盘：优先仿真启动，而非静态分析
- Arsenal Image Mounter挂载为物理磁盘（可写模式，不勾选"作为USB"）
- VMware新建VM → 选物理磁盘 → BIOS固件 → SATA控制器 → Windows 10
- 仿真后可见：桌面壁纸、快捷方式、启动脚本的实际效果

## 核心思路二：挂载验证而非推测

**案例：Q84 xcontainer加密算法、Q85属性**

我根据VeraCrypt文档推测AES，但答案是"AES(Twofish)"——准确的级联加密标记。

WP的做法：
1. R-Studio恢复被删除的vera_key密钥文件
2. 用vera_key作为密钥文件挂载xcontainer（VeraCrypt右键挂载）
3. 挂载后右键→属性，直接查看加密算法和块大小

**How to apply:**
- VeraCrypt容器：先找密钥文件 → 挂载 → 查看属性
- 不要从文档/常识推测，直接看挂载后的文件系统属性
- 加密算法命名要完整（AES(Twofish)而非AES）
- 容器属性：FAT文件系统、128位块、有嵌入式备份头（默认）

## 核心思路三：在线查询代替本地破解

**案例：Q94-Q96 交易记录**

我尝试破解ZipCrypto加密的zip来获取交易截图——完全走错了方向。

WP的做法：
1. 解开xcontainer → 得到QR码 → 扫描得钱包地址0x548d...855E
2. Q94-Q96直接上BscScan查询该地址的交易记录
3. Q95的发送方地址、Q96的交易金额都在区块链浏览器上清晰可见

**How to apply:**
- 区块链交易信息 = 公开数据，不需要解密密文
- 拿到钱包地址后第一步：上对应链的区块浏览器查询
  - BSC: bscscan.com
  - Ethereum: etherscan.io
  - TRON: tronscan.org
- 对于比赛环境无法联网的情况，交易截图（zip内容）才需要破解

## 核心思路四：逐项实测

**案例：Q87 WinPE命令限制**

我根据理论推测hostname可以在PE运行，选错了。

WP的做法：仿真启动PE后，"一个个试过来"——powershell不行、eventvwr不行、hostname不行、diskpart可以。

**How to apply:**
- WinPE/系统环境类问题：仿真后直接运行测试
- 不依赖理论/文档/记忆
- 实测结果 > 理论知识

## 核心思路五：数据库链路追踪

**案例：WhatsApp数据查询（Q67等）**

WP展示的WhatsApp分析模式：
1. ZWAMESSAGE表：用时间戳定位Z_PK（消息主键）
2. ZWAMEDIAITEM表：用Z_PK写入ZMESSAGE字段，获取媒体坐标/文件
3. 群组过滤：用ZCHATSESSION或ZCONTACTJID定位群组

**How to apply:**
- iOS WhatsApp数据库标准路径：ChatStorage.sqlite
- 关键表：ZWAMESSAGE(消息)、ZWAMEDIAITEM(媒体)、ZWACHATSESSION(会话)
- 时间戳是苹果Cocoa时间（从2001-01-01起的秒数）
- 群组JID格式：数字@g.us，个人JID：数字@s.whatsapp.net

## 工具链总结

| 场景 | 推荐工具 | 用途 |
|------|---------|------|
| E01镜像挂载 | Arsenal Image Mounter / FTK Imager | 挂载磁盘镜像 |
| U盘仿真启动 | VMware + 物理磁盘 | 启动PE/系统查看实际环境 |
| 数据恢复 | R-Studio | 恢复删除的文件（如vera_key） |
| VeraCrypt | VeraCrypt Portable | 挂载加密容器 |
| 磁盘分析 | X-Ways / R-Studio | 查看分区、文件系统 |
| 区块链查询 | BscScan / Etherscan | 查询钱包交易 |
| iOS备份破解 | PasswareKit | 爆破Manifest.plist密码 |
| WhatsApp分析 | sqlite3 / DB Browser | 查询ChatStorage.sqlite |
| 文件搜索 | Everything / grep | 快速定位关键文件 |

## 与我之前做法的关键差异

1. **我没做仿真启动** → 错过了壁纸上的密码
2. **我尝试爆破zip** → WP直接用壁纸密码解压，或直接用BscScan在线查
3. **我没挂载xcontainer** → 只能推测VeraCrypt算法，无法验证属性
4. **我查证了区块链但被墙** → 比赛环境应该用代理/VPN或用截图替代
