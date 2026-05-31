# Windows服务器取证与固定深度指南

## 1. Windows服务器证据全景

### 1.1 关键证据源地图

```
Windows Server取证证据矩阵:

磁盘层 (持久化):
├── NTFS $MFT → 全文件系统元数据 (创建/修改/访问/删除时间)
├── USN Journal ($UsnJrnl:$J) → 文件变更历史
├── $LogFile → NTFS事务日志
├── Volume Shadow Copies (VSS) → 历史版本快照
├── Pagefile.sys / Hiberfil.sys → 内存分页/休眠残留
├── 回收站 ($Recycle.Bin) → 已删除文件
└── 未分配空间 → 文件雕刻(Carving)

注册表层:
├── SAM → 本地用户密码Hash
├── SECURITY → LSA Secrets/服务账户凭据
├── SYSTEM → OS版本/安装时间/时区/CurrentControlSet
├── SOFTWARE → 安装软件/Windows版本
├── NTUSER.DAT → 每个用户的配置/RecentDocs/MRU
├── AmCache → 应用执行历史 (SHA1 + 路径)
└── ShellBags → 文件夹浏览/访问记录

事件日志层:
├── Security.evtx → 登录/注销/权限提升/审计策略变更
├── System.evtx → 服务启动/停止/驱动加载/硬件变更
├── Application.evtx → IIS/SQL/MSSQL/Exchange应用事件
├── 关键ID:
│   ├── 4624: 成功登录 (LogonType 2=本地 3=网络 10=RDP)
│   ├── 4625: 登录失败
│   ├── 4672: 特权分配 (管理员登录)
│   ├── 4688: 进程创建 (含命令行)
│   ├── 4697: 服务安装 (后门持久化)
│   ├── 7045: 服务安装 (System日志)
│   └── 1102: 安全日志清除 ← 反取证指标!
└── 其他:
    ├── Microsoft-Windows-TerminalServices-LocalSessionManager (%4) → RDP连接
    ├── Microsoft-Windows-PowerShell/Operational (4103,4104) → PS执行记录
    └── Microsoft-Windows-TaskScheduler/Operational (106,200,201) → 计划任务

服务/角色层:
├── IIS: W3SVC日志 → HTTP请求/响应
├── AD DS: NTDS.dit → 域用户密码Hash
├── DNS: DNS调试日志 → 查询/区域传送
├── DHCP: 租约日志 (设备存在证明)
├── Exchange: 邮件追踪日志
└── SQL Server: SQL Error Log + 代理作业日志
```

### 1.2 Windows Server版本特性

```
各版本差异速查:

Windows Server 2012 R2 (生命周期: 已结束)
├── 日志: EVTX v2.0
├── IIS: 8.5
├── ReFS: 1.2 (仅存储池)
├── VSS: 支持
└── PowerShell: v4.0 (可升级)

Windows Server 2016
├── IIS: 10.0
├── ReFS: 3.1
├── Containers: Windows Server Containers
├── Shielded VMs: 加密VM
└── PowerShell: v5.1

Windows Server 2019
├── IIS: 10.0
├── ReFS: 3.4
├── Windows Defender ATP: EDR集成
├── Shielded VMs: Linux支持
└── SDNv2: 软件定义网络

Windows Server 2022 / 2025
├── IIS: 10.0
├── ReFS: 3.10+ (Block Clone加速)
├── TPM 2.0: 默认启用
├── Secure Boot: 强制
├── Credential Guard: 基于虚拟化的安全
└── 2025: Windows Server Hotpatch (不停机补丁)
```

## 2. Windows服务器磁盘固定

### 2.1 离线固定 (物理/虚拟)

```powershell
# === 方法1: FTK Imager (推荐GUI方案) ===
# 步骤:
# 1. 插入取证存储 (写保护)
# 2. FTK Imager → File → Create Disk Image
# 3. 选择 Physical Drive → 选择服务器系统盘
# 4. 目标: E01 (EnCase格式, 含压缩+校验)
# 5. 选项: 
#    - Verify images after creation ✅
#    - Create directory listings ✅
#    - 压缩: 6 (平衡速度/大小)

# === 方法2: FTK Imager 命令行 ===
ftkimager \\.\PhysicalDrive0 C:\evidence\server_disk --e01 --verify --compress 6

# === 方法3: dd (适用于WinPE引导) ===
# 使用Windows ADK WinPE启动 → 写保护挂载证据盘
diskpart
list disk
select disk 0
detail disk               # 确认目标

# dd for Windows
dd.exe if=\\.\PhysicalDrive0 of=E:\server_image.dd bs=1M --progress --size --hash sha256

# === 方法4: 在线镜像 (不能关机时) ===
# 使用FTK Imager的VSS感知模式
# 配合GEOSWEEP (美国FBI在线采集工具)原理:
# 1. 挂载VSS快照 (提供一致视图)
# 2. 从快照读取 (避免文件锁定)
# 3. 实时Hash计算
```

### 2.2 在线采集 — KAPE

```powershell
# KAPE (Kroll Artifact Parser and Extractor) — 2025最佳实践

# 安装 (取证工作站)
# 下载: https://www.kroll.com/en/software/kape

# === 目标端: 部署采集模块 ===
# 方法A: 通过SMB共享推送 (域环境)
# 方法B: 通过WinRM/PSRemoting推送
# 方法C: USB设备直接运行

# === 采集命令 ===
kape.exe --tsource C: --tdest E:\evidence\Server01 --tflush 
         --target KapeTriage --module !SANS_Triage 
         --zvss VSCError --zmf MFTECmd --zpr Prefetch

# KapeTriage 采集内容:
# - $MFT (主文件表)
# - USN Journal
# - 所有Event Logs (.evtx)
# - 所有注册表Hives (SAM/SECURITY/SYSTEM/SOFTWARE/NTUSER.DAT)
# - Prefetch文件
# - AmCache
# - Shortcut (.lnk) 文件
# - 跳转列表 (Jump Lists)
# - ShellBags
# - SRUM (系统资源使用监视器)
# - PowerShell历史 (ConsoleHost_history.txt + PSReadline)
# - RDP Bitmap缓存
# - Thumbcache
# - WebCache (Edge/IE浏览器)
# - IIS日志
# - 回收站

# === 处理模块 (解析 → CSV) ===
kape.exe --msource E:\evidence\Server01 --mdest E:\parsed\Server01
         --module MFTECmd,EvtxECmd,RegistryExplorer,PECmd,LECmd
```

### 2.3 磁盘镜像后分析

```bash
# === $MFT分析 (MFTECmd) ===
MFTECmd.exe -f "$MFT" --csv ./output/ --de

# 输出CSV含: 文件名/路径/大小/MACB时间/是否已删除/EntryNumber

# === USN Journal分析 ===
MFTECmd.exe -f "$UsnJrnl:\$J" --csv ./output/

# 输出: 文件变更历史 (创建/修改/重命名/删除)

# === Event Log分析 (EvtxECmd) ===
EvtxECmd.exe -d "C:\evidence\Server01\Windows\System32\winevt\Logs" 
             --csv ./output/

# 关键查询:
# RDP连接: EventID=1149 (来源: TerminalServices-LocalSessionManager)
# PS执行: EventID=4104 (来源: PowerShell/Operational)
# 服务安装: EventID=7045 (来源: System)
# 安全日志清除: EventID=1102 (来源: Security)

# === 注册表分析 (Registry Explorer / RECmd) ===
# 挂载注册表HIVE
# SAM → 用户列表/最后密码修改时间
# SYSTEM → ComputerName/InstallDate/Timezone/CurrentControlSet/Services
# SOFTWARE → Windows版本/安装软件/卸载信息
# NTUSER.DAT → 每个用户的:
#   \Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs
#   \Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
#   \Software\Microsoft\Internet Explorer\TypedURLs
```

## 3. IIS服务器取证

### 3.1 IIS日志分析

```powershell
# IIS日志默认路径
# C:\inetpub\logs\LogFiles\W3SVC1\  (默认)
# C:\inetpub\logs\LogFiles\W3SVC2\  (第二个网站)

# W3C扩展日志格式:
# date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username 
# c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status 
# time-taken cs-bytes sc-bytes

# IIS日志取证查询
Get-Content "C:\inetpub\logs\LogFiles\W3SVC1\u_ex250601.log" | 
    Select-String -Pattern "POST.*login" | 
    Select-Object -First 50

# 提取所有非200状态码
Get-Content *.log | Where-Object { $_ -match ' (\d{3}) ' -and $matches[1] -ne '200' }

# 提取POST请求 (可能webshell上传/注入)
Select-String -Path *.log -Pattern '"POST ' | 
    Group-Object {($_ -split ' ')[5]} | 
    Sort-Object Count -Descending

# 提取特定IP的所有请求
Select-String -Path *.log -Pattern '192\.168\.1\.100'

# 查找webshell常见文件名
Select-String -Path *.log -Pattern '\.(asp|aspx|ashx|asmx|php|jsp|war)$' -CaseSensitive:$false

# IIS 日志中含有User-Agent → 可能识别攻击工具
# sqlmap / nmap / Acunetix / Nessus → 扫描器特征
```

### 3.2 IIS配置取证

```powershell
# IIS配置体系:
# applicationHost.config → 全局设置
# web.config → 站点/应用设置

# 关键配置路径:
# C:\Windows\System32\inetsrv\config\applicationHost.config
# C:\inetpub\wwwroot\web.config

# 取证关注:
# - 绑定信息 (域名/IP/端口/证书)
# - 身份验证设置 (匿名/Windows/基本)
# - 模块/处理程序 (可疑ISAPI/模块)
# - 应用程序池标识 (权限)
# - SSL证书绑定
# - HTTP重定向/URL重写规则
# - IP地址限制
# - 默认文档/目录浏览

# 日志设置变更:
(xmllint 或 Select-Xml): 
//system.applicationHost/sites/siteDefaults/log/
# 自定义日志路径 → 反取证指标 (隐藏活动)
```

## 4. Active Directory取证

```powershell
# AD DS取证 — 域控制器关键证据

# NTDS.dit (Active Directory数据库)
# 路径: C:\Windows\NTDS\ntds.dit
# 内容: 域内所有用户/计算机/组的属性+密码Hash

# 提取 (离线):
# 1. 使用VSS快照 (DC在线时)
vssadmin create shadow /for=C:
# 从快照路径复制NTDS.dit + SYSTEM注册表Hive

# 2. DSInternals提取Hash
Install-Module DSInternals -Force
$key = Get-BootKey -SystemHivePath .\SYSTEM
Get-ADDBAccount -All -DBPath .\ntds.dit -Bootkey $key | 
    Select SamAccountName, Enabled, LastLogonDate, PasswordLastSet |
    Export-Csv AD_users.csv

# AD审计关键EventID:
# 4720: 用户创建
# 4728: 用户加入安全组 (Domain Admins!)
# 4732: 用户加入安全组 (含Group Name)
# 5136: AD对象修改
# 5137: AD对象创建
# 5141: AD对象删除
# 4672: 特殊权限登录 (管理员→高度关注!)

# AD组策略 (GPO) 取证:
# 路径: \\<domain>\SYSVOL\<domain>\Policies\
# 可疑GPO:
# - 启动脚本 (Startup Scripts) → 恶意脚本持久化
# - 计划任务 (Scheduled Tasks) → 定时执行恶意代码
# - 软件安装 (Software Installation) → 远程部署恶意MSI
# - WMI过滤器设置 → 复杂条件触发恶意操作
```

## 5. BitLocker加密处理

```
Windows Server BitLocker处理策略:

加密检测:
├── manage-bde -status → 加密状态/加密方法/保护器类型
├── 云服务器: EBS/托管磁盘 → 默认加密 (KMS密钥)
└── 物理服务器: TPM+PIN / 密码 / 启动密钥

密钥获取:
├── TPM保护: 正常运行中可直接读取 (TPM自动解锁)
├── 恢复密钥: AD DS中存储 (msFVE-RecoveryInformation)
├── 恢复密钥: Azure AD / Microsoft账户
├── 恢复密钥文件: .BEK文件 / 打印输出 / USB
├── 云: AWS KMS Grants / Azure Key Vault
└── 无密钥: 内存dump → Volatility bitlocker插件提取

在线采集策略 (加密磁盘):
1. 系统正常运行时: 
   ├── FTK Imager直接读取 (BitLocker透明解密)
   ├── dd读取 \\.\PhysicalDrive0 (WinMagic透明解密)
   └── 注意: 休眠会清除内存密钥!
2. 系统已锁定/关机:
   ├── 通过AD/云/Azure AD获取恢复密钥
   ├── 或内存dump中有VMK完整密钥
   └── manage-bde -unlock E: -RecoveryPassword KEY

离线破解 (最后手段):
├── BitLocker密码爆破 (hashcat: -m 22100)
├── 已知TPM漏洞 (旧版本/工厂固件)
└── 实用: 绝大多数案件可通过AD/恢复密钥解决
```

## 6. 实战SOP

### 6.1 Windows服务器现场SOP

```
Phase 1: 准备 (到场前)
□ 确认服务器类型 (物理/VM/云)
□ 确认业务影响 (可否重启/关机)
□ 准备取证存储 (写保护器/USB3.0 SSD/NAS)
□ 准备便携取证工具包 (FTK Imager + KAPE)

Phase 2: 现场状态记录
□ 拍照: 前面板/背面/指示灯/连接线
□ 记录: 服务器型号/序列号/服务标签
□ 屏幕截图: 当前登录账户/运行程序/系统时间
□ 时间偏差: 取证设备时钟 vs 服务器时钟 (记录差值)

Phase 3: 易失数据采集 (不关机)
□ [优先] 内存dump → DumpIt / Magnet RAM Capture / winpmem
□ 进程列表: tasklist /v > processes.txt
□ 网络连接: netstat -anob > network.txt
□ 登录用户: query user > sessions.txt
□ ARP表: arp -a > arp.txt
□ 路由表: route print > route.txt
□ 注册表部分项: reg export (Run/服务项)

Phase 4: 磁盘固定
□ 若可关机: 关机→移除磁盘→写保护镜像
□ 若不可关机: FTK Imager在线镜像 / VSS卷影副本
□ VSS: vssadmin list shadows → 挂载历史快照

Phase 5: 日志+配置保全
□ KAPE 全量采集
□ 手动额外: IIS目录/数据库/网站源码/任务计划
□ Event Log: wevtutil epl Security/System/Application
□ 注册表: reg save (SAM/SECURITY/SYSTEM/SOFTWARE)

Phase 6: 验证
□ Hash: certutil -hashfile 或 sha256sum
□ 二次Hash: 不同工具交叉验证
□ 链式保管表: 填写完整
□ 证据封存: 防篡改袋+标签
```

---

## 工具速查

| 工具 | 用途 |
|------|------|
| FTK Imager | 磁盘镜像(E01/DD/VMDK/VHD) |
| KAPE | 批量在线采集+解析 |
| MFTECmd / EvtxECmd / PECmd | $MFT/EVTX/Prefetch解析 |
| Registry Explorer / RECmd | 注册表离线挂载和分析 |
| DSInternals | NTDS.dit密码Hash提取 |
| Volatility 3 | 内存分析 |
| Magnet Axiom Cyber | 远程采集+分析平台 |
| Velociraptor | 远程实时查询/采集 |
| Binalyze AIR | WinRE非启动系统采集 |

---

**参考:**
- KAPE Documentation: https://ericzimmerman.github.io/KapeDocs/
- DSInternals: https://github.com/MichaelGrafnetter/DSInternals
- Windows Event Log Reference: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/
