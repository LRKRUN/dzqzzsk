---
tags: [技术体系, 操作系统, Windows]
category: 操作系统取证
aliases: [Windows Forensics, Windows取证]
related: [Linux取证框架, macOS取证框架, NTFS文件系统]
---

# Windows 取证框架

## Windows 取证全景图

Windows 取证覆盖以下核心领域，每个领域对应特定的痕迹来源：

```
注册表 → 文件系统 → 事件日志 → 应用痕迹 → 内存
```

## 一、注册表取证（Registry Forensics）

注册表是 Windows 配置数据库，是 Windows 取证最重要的证据来源之一。

### 核心 Hive 文件

| Hive 文件 | 路径 | 取证重点 |
|---|---|---|
| SYSTEM | `C:\Windows\System32\config\SYSTEM` | 系统配置、时区、计算机名、USB 历史（CurrentControlSet） |
| SAM | `C:\Windows\System32\config\SAM` | 本地用户账户、登录时间、密码哈希 |
| SECURITY | `C:\Windows\System32\config\SECURITY` | 安全策略、服务账户 |
| SOFTWARE | `C:\Windows\System32\config\SOFTWARE` | 已安装软件、版本、启动项 |
| NTUSER.DAT | `C:\Users\<user>\NTUSER.DAT` | 用户级配置（每个用户一个） |
| UsrClass.dat | `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat` | Shell 扩展、文件关联 |

### 注册表取证关键位置

| 调查问题 | 注册表位置 |
|---|---|
| 系统安装时间？ | `SYSTEM\Setup\SystemSetupInProgress` |
| 时区？ | `SYSTEM\CurrentControlSet\Control\TimeZoneInformation` |
| 计算机名？ | `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName` |
| 最后关机时间？ | `SYSTEM\CurrentControlSet\Control\Windows\ShutdownTime` |
| 网络接口？ | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards` |
| USB 设备插入？ | `SYSTEM\CurrentControlSet\Enum\USBSTOR` |
| 用户最近使用文件？ | `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs` |
| 开机启动程序？ | 多个 Run/RunOnce 位置 |
| 服务列表？ | `SYSTEM\CurrentControlSet\Services` |

### 注册表分析工具

- **Registry Explorer**（Zimmerman）— 首选工具
- **RegRipper** — 自动提取关键信息并生成报告
- **FTK Registry Viewer** — 图形化浏览

## 二、事件日志（Event Logs）

### 关键日志文件

| 日志 | 路径 | 取证重点 |
|---|---|---|
| Security.evtx | `C:\Windows\System32\winevt\Logs\Security.evtx` | 登录事件（4624/4625）、权限使用、账户管理 |
| System.evtx | `C:\Windows\System32\winevt\Logs\System.evtx` | 服务启停、驱动加载、系统错误 |
| Application.evtx | `C:\Windows\System32\winevt\Logs\Application.evtx` | 应用崩溃、软件安装 |
| PowerShell | 同上目录 | PowerShell 执行日志（脚本块、命令执行） |

### 关键 Event ID

| Event ID | 含义 |
|---|---|
| 4624 | 成功登录 |
| 4625 | 登录失败 |
| 4634 | 注销 |
| 4648 | 使用显式凭据登录（RunAs） |
| 4688 | 进程创建 |
| 4689 | 进程终止 |
| 4720 | 用户账户创建 |
| 7045 | 服务安装 |
| 1102 | 安全日志被清除！ |

## 三、典型 Windows 痕迹清单

| 痕迹 | 路径/位置 | 证明什么 |
|---|---|---|
| Prefetch | `C:\Windows\Prefetch\*.pf` | 应用程序执行时间和执行次数 |
| Shellbags | 注册表 | 文件夹浏览/访问历史 |
| LNK 文件 | 各目录下的 `.lnk` | 文件访问/快捷方式，含 MAC 时间和卷信息 |
| Jump Lists | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations` | 任务栏最近文件和操作 |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | 应用网络使用、CPU使用 |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` | 程序执行（含 SHA1 哈希） |
| Shimcache | 注册表 | 程序兼容性缓存（执行证据） |
| Thumbcache | `%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db` | 缩略图缓存 |
| Recycle Bin | `C:\$Recycle.Bin\` | 删除的文件路径和时间（$I 文件） |
| Browser History | 各浏览器目录 | 浏览历史、下载、书签 |

## 四、取证工具链

```bash
# 注册表
RegistryExplorer                    # 交互式分析
RegRipper -r SYSTEM -r SOFTWARE     # 自动提取

# 事件日志
EvtxECmd -f Security.evtx --csv out/ # 转换为 CSV（Zimmerman）
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624}

# 全方位收集
KAPE                               # 批量收集痕迹和镜像（Zimmerman）
```

## 相关页面

- [[03-技术体系/03.3-内存取证/内存取证基础|内存取证]]
- [[03-技术体系/03.10-反取证技术/时间戳篡改|时间戳篡改]]
- [[05-工具平台/05.2-开源取证工具/Zimmerman-Tools|Zimmerman Tools]]
