# IoT取证基础与固件分析深度指南

## 1. IoT取证全景

### 1.1 物联网设备分类学

```
IoT设备分类
├── 消费级IoT
│   ├── 智能穿戴 (手表/手环/眼镜/耳机)
│   ├── 智能家居 (音箱/门锁/摄像头/家电/灯具)
│   ├── 智能出行 (无人机/电动滑板车)
│   └── 娱乐设备 (游戏机/智能电视/投影)
├── 车联网 (IVI/Telematics/ECU/V2X)
├── 工业IoT (SCADA/PLC/传感器/执行器)
├── 医疗IoT (起搏器/胰岛素泵/监护仪)
├── 城市基础设施 (智能路灯/水表/电表/交通信号)
└── 军用/警用IoT (战术无人机/BodyCam/智能武器)
```

### 1.2 IoT取证三层模型

```
┌──────────────────────────────────────┐
│         Cloud / Platform Layer       │  厂商云API、第三方IFTTT
│         (最具证据价值的层)             │  用户账号、行为日志
├──────────────────────────────────────┤
│      Network / Communication Layer   │  WiFi/BLE/Zigbee/Z-Wave/LoRa
│      (关联时间线的桥梁层)              │  mDNS/UPnP/MQTT/CoAP
├──────────────────────────────────────┤
│         Device / Edge Layer          │  固件、Flash、RAM
│         (最难以获取的层)              │  UART/JTAG/SPI/I2C测试点
└──────────────────────────────────────┘
```

### 1.3 IoT取证核心挑战

| 挑战 | 具体表现 | 应对策略 |
|------|----------|----------|
| **存储受限** | 多数IoT设备无持久化存储或仅KB级Flash | 优先采集云数据+网络日志 |
| **专有格式** | 每家厂商私有OS/FS/协议 | 逆向工程+hex分析 |
| **加密泛化** | TLS 1.3全覆盖，固件签名+加密 | 硬件密钥提取+中间人 |
| **易失性** | 断电即丢失RAM数据 | 现场优先采集易失数据 |
| **分布式** | 证据分散在设备+App+云 | 多源同步采集策略 |
| **生命周期短** | 固件更新频繁，旧版工具失效 | 版本化工具链 |
| **无标准** | 无统一取证框架/接口 | 针对设备类型定制方案 |
| **法律障碍** | 云数据多在国外，管辖权问题 | 司法互助+用户授权双轨 |

## 2. 固件提取 — 硬件方法

### 2.1 调试接口识别

```
PCB测试点识别流程:
1. 拆解设备 → 拍摄PCB正反面高分辨率照片
2. 寻找3-6pin排针/焊盘 → UART候选
3. 寻找10-20pin标准间距 → JTAG/SWD候选
4. 寻找8pin SOP封装 → SPI Flash常见
5. 使用逻辑分析仪/万用表确认:
   - GND: 与屏蔽罩/螺丝孔导通
   - VCC: 3.3V或5V恒定
   - TX/RX: 示波器观察数据波形
```

### 2.2 UART串口提取

```python
"""
UART串口取证采集脚本
扫描常见波特率识别输出内容
"""
import serial
import time

def uart_scan(port, baudrates=[9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600]):
    """扫描UART波特率并采集输出"""
    results = {}
    for baud in baudrates:
        try:
            ser = serial.Serial(port, baud, timeout=2)
            time.sleep(1)
            data = b''
            start = time.time()
            while time.time() - start < 5:
                if ser.in_waiting:
                    data += ser.read(ser.in_waiting)
            ser.close()
            if data:
                try:
                    text = data.decode('utf-8', errors='replace')
                except:
                    text = data.hex()
                results[baud] = text[:500]
                # 判断是否有效的boot日志/Shell
                if any(kw in text.lower() for kw in ['boot', 'linux', 'busybox', 'login', '/ #', 'uboot']):
                    print(f"[!] {baud}: 发现Shell/Bootloader输出!")
        except Exception as e:
            continue
    return results

def uart_interactive_capture(port, baudrate, output_file):
    """交互式UART采集 — 持续捕获boot序列和Shell"""
    ser = serial.Serial(port, baudrate, timeout=1)
    with open(output_file, 'wb') as f:
        while True:
            data = ser.read(4096)
            if data:
                f.write(data)
                f.flush()
```

### 2.3 JTAG/SWD调试提取

```
JTAG引脚识别(TAP信号):
- TCK (Test Clock) — 持续时钟信号
- TMS (Test Mode Select) — 有规律的切换
- TDI (Test Data In) — 输入数据
- TDO (Test Data Out) — 输出数据
- TRST (Test Reset, 可选)

SWD引脚 (2线制):
- SWCLK — 时钟
- SWDIO — 双向数据

工具链:
├── JTAGulator — 自动识别JTAG/SWD引脚排列
├── OpenOCD — 开源JTAG调试器 → 读取Flash内容
├── SEGGER J-Link — 商业级JTAG/SWD调试器
├── Bus Pirate — 低成本多协议调试器
└── FT232H/FT2232H — 高速USB-JTAG适配器

OpenOCD读取SPI Flash示例:
> openocd -f interface/jlink.cfg -f target/stm32f4x.cfg
> telnet localhost 4444
> flash read_bank 0 flash_dump.bin 0 0x100000
```

### 2.4 SPI Flash直读

```
SPI Flash引脚 (8pin SOP):
1-CS#  2-SO(DO)  3-WP#  4-GND
5-DI(IO0)  6-SCK  7-HOLD#  8-VCC

提取方法:
├── 在线读取 (In-System): 使用SOIC-8测试夹 + flashrom
│   flashrom -p ch341a_spi -r firmware.bin
├── 离线读取 (Chip-off): 热风枪拆下 + 编程器
│   注意: 部分SPI Flash有OTP区域, 在线无法读取
└── ISP (In-System Programming): 通过MCU调试口间接读Flash

NOR Flash常见容量: 4MB-32MB (存放bootloader+kernel)
NAND Flash常见容量: 128MB-8GB (存放rootfs/用户数据)
eMMC: 8GB-128GB (高端IoT设备, 智能摄像头/车载)
```

### 2.5 eMMC读取

```
eMMC接口模式:
├── eMMC BGA-153/169引脚 → ISP飞线到DAT0/CLK/CMD
├── eMMC转SD适配器 → 通过SD读卡器读取
└── 专用eMMC编程器 (Easy-JTAG, Medusa, UFI Box)

关键信号:
- CLK: 时钟 (需断开主控连接, 避免总线冲突)
- CMD: 命令/响应
- DAT0-DAT7: 数据线 (最少需要DAT0即可读取)
- VCC/VCCQ: 3.3V/1.8V供电

读取步骤:
1. 识别eMMC型号和引脚
2. 断开CLK上拉到VCCQ (防止主控干扰)
3. 连接CLK/CMD/DAT0到SD读卡器
4. 上电后发送CMD0复位 → CMD1初始化 → 读取EXT_CSD
5. 全盘镜像: dd if=/dev/sdb of=emmc_image.bin bs=512
```

## 3. 固件分析 — 软件方法

### 3.1 固件获取途径

```
固件来源矩阵:
├── 在线获取
│   ├── 厂商官网下载 (固件更新页面)
│   ├── OTA抓包 (拦截更新URL)
│   └── 第三方固件库 (OpenWrt/DDU)
├── 设备提取
│   ├── Flash读取 (SPI/eMMC/NAND)
│   ├── 调试接口提取 (UART/ADB/SSH)
│   └── FOTA差分包拼接
└── 云/App提取
    ├── 手机App内置固件资源
    └── 云API获取固件下载链接
```

### 3.2 binwalk固件解包

```bash
# === 基础扫描 ===
binwalk firmware.bin                    # 扫描所有可识别内容
binwalk -Me firmware.bin                # 递归提取
binwalk -Me -d 5 firmware.bin          # 限制递归深度5层
binwalk -A firmware.bin                 # 扫描ARM可执行代码
binwalk -e -r -C ./extracted firmware.bin  # 提取到指定目录

# === 熵分析检测加密/压缩 ===
binwalk -E firmware.bin                 # 生成熵图 → 高熵区=加密/压缩
binwalk -J firmware.bin                 # 按熵值切割

# === 固件结构扫描 ===
binwalk -t firmware.bin                 # 使用全部签名扫描
binwalk -R 'filesystem' firmware.bin    # 正则搜索特定签名
binwalk -Y firmware.bin                 # 识别内核镜像

# === 高级解包 ===
# Squashfs偏移提取
dd if=firmware.bin bs=1 skip=$((0x1A0000)) of=rootfs.squashfs
unsquashfs -d rootfs/ rootfs.squashfs

# JFFS2提取
jefferson rootfs.jffs2 -d rootfs/

# UBIFS提取
ubireader_extract_images ubi.img -o ubi_out/

# YAFFS提取
unyaffs rootfs.yaffs2 ./yaffs_out/
```

### 3.3 EMBA自动化分析工厂

```bash
# EMBA安装
git clone https://github.com/e-m-b-a/emba.git
cd emba && sudo ./installer.sh

# 全量分析
sudo ./emba -l /var/log/emba -f firmware.bin -s -W

# 模块化分析:
# P模块 - 固件扫描与识别
# S模块 - 静态分析(已知漏洞)
# F模块 - 文件系统分析
# L模块 - Linux分析(配置缺陷)
# Q模块 - 仿真测试

# 指定模块组合
sudo ./emba -f firmware.bin -m S+L -W

# EMBA输出: HTML报告 + CSV/JSON + 漏洞清单
# 关键输出目录:
# emba_logs/
# ├── html-report/       # 交互式HTML报告
# ├── firmwalker/        # firmwalker输出
# ├── s09_*.txt          # 密码hash
# ├── s116_*.txt         # 镜像详细信息
# └── f20_*.txt          # 加密/证书/密钥文件清单
```

### 3.4 固件安全分析核心脚本

```bash
# === firmwalker — 固件敏感信息扫描 ===
git clone https://github.com/craigz28/firmwalker.git
./firmwalker.sh /path/to/extracted/firmware /path/to/output.txt

# firmwalker扫描项:
# - /etc/shadow, /etc/passwd
# - SSL证书 (.pem, .crt, .key)
# - SSH密钥
# - 配置文件 (.conf, .cfg, .ini)
# - 数据库文件 (.db, .sqlite)
# - 脚本 (.sh, .py, .pl)
# - 二进制含IP/URL的字符串
# - 硬编码凭据

# === unblob — 新一代固件提取工具 ===
pip install unblob
unblob firmware.bin
# 输出: 自动识别300+文件格式并递归解包
# 支持: Squashfs, JFFS2, UBIFS, YAFFS, CramFS, ROMFS, CPIO, tar, zip...

# === FACT_extractor — 德国FKIE固件分析 ===
# Docker部署
docker run -p 5000:5000 fkiecad/fact
# Web界面: http://localhost:5000
# 功能: 解包+静态分析+漏洞匹配+CVE映射+比较分析
```

### 3.5 文件系统分析

```bash
# === 提取后关键路径检查清单 ===
# 凭据/密钥
grep -r "password\|passwd\|secret\|api_key\|token" etc/ var/ 2>/dev/null
find . -name "*.pem" -o -name "*.key" -o -name "id_rsa"
cat etc/shadow etc/passwd

# 启动项/持久化
cat etc/init.d/* etc/rc.d/* etc/systemd/system/*
cat etc/crontab etc/cron.*/*

# 网络配置
cat etc/hosts etc/resolv.conf
grep -r "192.168\|10\.\|172\." etc/ var/

# Web服务配置
find . -name "nginx.conf" -o -name "lighttpd.conf" -o -name "httpd.conf"
find . -name "*.php" -o -name "*.cgi" -o -name "*.lua"

# 二进制分析
find . -type f -executable | while read bin; do
    file "$bin" | grep -q "ELF" && strings "$bin" | grep -i "http\|/bin/sh\|exec\|system"
done
```

### 3.6 固件差异分析

```bash
# 版本间差异分析 — 发现后门/漏洞修复/新增功能
diff -rq firmware_v1.0/rootfs/ firmware_v2.0/rootfs/ > diff_summary.txt

# 使用Kdiff3/WinMerge做可视化二进制对比
# 关注变更: 启动脚本 / 网络服务 / 新增二进制 / 用户账户

# 二进制同源性: Ghidra Bindiff / Diaphora
# 识别跨设备/跨厂商复用的代码片段和漏洞
```

## 4. 固件仿真

### 4.1 QEMU用户态仿真

```bash
# === 静态QEMU运行固件中的单个二进制 ===
# 获取目标架构的静态qemu
sudo apt install qemu-user-static qemu-system-arm

# ARM32仿真
qemu-arm-static -L ./rootfs ./rootfs/bin/busybox ls

# MIPS大端仿真
qemu-mips-static -L ./rootfs ./rootfs/usr/sbin/httpd

# MIPSel小端仿真
qemu-mipsel-static -L ./rootfs ./rootfs/bin/telnetd

# 调试模式
qemu-arm-static -g 1234 -L ./rootfs ./rootfs/usr/bin/target_bin
# 另一个终端: gdb-multiarch target_bin → target remote :1234

# chroot仿真 — 完整用户态环境
sudo cp qemu-arm-static rootfs/usr/bin/
sudo chroot rootfs /usr/bin/qemu-arm-static /bin/sh
```

### 4.2 Firmadyne系统级仿真

```bash
# Firmadyne — 自动化系统级固件仿真
git clone https://github.com/firmadyne/firmadyne.git

# 1. 提取固件
./sources/extractor/extractor.py -b brand -sql 127.0.0.1 \
    -np -nk "firmware.bin" images

# 2. 创建QEMU镜像
./scripts/getArch.sh ./images/1.tar.gz
./scripts/tar2db.py -i 1 -f ./images/1.tar.gz
./scripts/makeImage.sh 1

# 3. 启动仿真
./scripts/inferNetwork.sh 1
./scratch/1/run.sh

# 4. 访问仿真设备(默认192.168.1.1)
# nmap扫描所有服务
# 测试Web/SSH/Telnet/snmp等

# === FirmAE — Firmadyne改良版 ===
# 修复了大量Firmadyne的兼容性问题
git clone https://github.com/pr0v3rbs/FirmAE.git
./run.sh -c firmadyne -r MIPS firmware.bin
```

### 4.3 FAT-Attack动态漏洞挖掘

```bash
# FAT (Firmware Analysis Toolkit) = Firmadyne + Firmwalker + nmap全自动
git clone https://github.com/attify/firmware-analysis-toolkit.git
cd firmware-analysis-toolkit && ./setup.sh

# 全自动: 解包 → 提取文件系统 → QEMU仿真 → 端口扫描 → firmwalker分析
./fat.py firmware.bin

# 输出:
# - 仿真运行状态
# - 开放端口和服务清单
# - firmwalker敏感信息报告
# - Nmap NSE漏洞扫描结果
```

## 5. 取证数据分析

### 5.1 IoT日志分析

```python
"""
IoT多源日志解析器
处理: syslog / MQTT日志 / dmesg / boot日志 / cloud API日志
"""
import re
from datetime import datetime
from dataclasses import dataclass
from typing import List, Optional

@dataclass
class IoTEvent:
    timestamp: datetime
    device_id: str
    event_type: str  # 'boot', 'connect', 'disconnect', 'cmd', 'sensor', 'error'
    source: str       # 'syslog', 'mqtt', 'cloud', 'uart'
    raw_message: str
    parsed_data: dict

class IoTLogAnalyzer:
    SYSLOG_PATTERN = re.compile(
        r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
        r'(?P<host>\S+)\s+(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:?\s+'
        r'(?P<message>.+)'
    )
    
    MQTT_PATTERN = re.compile(
        r'(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})'
        r'.*?topic[=:]\s*"?([^",\s]+)"?'
        r'.*?payload[=:]\s*"?(?P<payload>[^"]+)"?'
    )
    
    BOOT_EVENTS = {
        'Linux version': 'kernel_boot',
        'Booting Linux': 'bootloader_start',
        'Calibrating delay loop': 'cpu_init',
        'Mounting': 'fs_mount',
        'Starting': 'service_start',
        'login:': 'login_prompt',
        'Freeing unused kernel memory': 'init_start',
    }
    
    def parse_uart_boot_log(self, log_text: str) -> List[IoTEvent]:
        """解析UART捕获的boot日志"""
        events = []
        for line in log_text.split('\n'):
            for pattern, event_type in self.BOOT_EVENTS.items():
                if pattern in line:
                    events.append(IoTEvent(
                        timestamp=datetime.now(),  # Boot日志通常无时间戳
                        device_id='DEVICE_UART',
                        event_type=event_type,
                        source='uart_boot',
                        raw_message=line.strip(),
                        parsed_data={'boot_stage': event_type}
                    ))
        return events
    
    def extract_network_indicators(self, syslog_text: str) -> dict:
        """从syslog提取网络证据"""
        indicators = {
            'ip_addresses': re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', syslog_text),
            'mac_addresses': re.findall(r'([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}', syslog_text),
            'wifi_ssids': re.findall(r'SSID[=:]\s*"?([^",\s]+)"?', syslog_text),
            'dns_queries': re.findall(r'query\[.*?\]\s+(\S+)', syslog_text),
            'dhcp_events': [],
            'connections': [],
        }
        # DHCP事件
        for match in re.finditer(r'DHCP.*?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', syslog_text):
            indicators['dhcp_events'].append(match.group(0))
        return indicators
```

### 5.2 IoT设备时间线构建

```python
"""
跨源IoT事件时间线关联
融合: 设备日志 + App日志 + 云数据 + 网络流
"""
import pandas as pd
from datetime import datetime, timedelta

class IoTTimelineBuilder:
    def __init__(self):
        self.events = []
    
    def add_device_events(self, events: List[dict], device_id: str):
        for e in events:
            e['source'] = 'device'
            e['device_id'] = device_id
            e['confidence'] = 'high'
            self.events.append(e)
    
    def add_cloud_events(self, events: List[dict], cloud_provider: str):
        for e in events:
            e['source'] = f'cloud_{cloud_provider}'
            e['confidence'] = 'medium'  # 云时间戳可能有延迟
            self.events.append(e)
    
    def add_app_events(self, events: List[dict], device_id: str):
        for e in events:
            e['source'] = 'companion_app'
            e['device_id'] = device_id
            self.events.append(e)
    
    def build_timeline(self) -> pd.DataFrame:
        """构建统一时间线"""
        df = pd.DataFrame(self.events)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df = df.sort_values('timestamp')
        # 去重: 5秒窗口内相同事件合并
        df['duplicate_group'] = (df['timestamp'].diff() > timedelta(seconds=5)).cumsum()
        return df
    
    def find_correlations(self, df: pd.DataFrame, time_window_sec=10) -> List[dict]:
        """发现跨源事件关联"""
        correlations = []
        for i, row in df.iterrows():
            window = df[(df['timestamp'] >= row['timestamp']) & 
                       (df['timestamp'] <= row['timestamp'] + timedelta(seconds=time_window_sec))]
            if len(window['source'].unique()) > 1:
                correlations.append({
                    'anchor_event': row.to_dict(),
                    'related_events': window[window.index != i].to_dict('records'),
                    'sources_involved': list(window['source'].unique())
                })
        return correlations
```

## 6. 2025-2026前沿趋势

### 6.1 多层融合取证 — CyberNest框架

2026年3月发表的CyberNest框架代表了IoT取证的前沿方向：
- **五层异常融合**: Application → Network → Firmware → AI Model → Physical Side-Channel
- **FAIA分析器**: 固件与应用完整性分析，检测隐藏行为、提权、后门
- **评估规模**: 428个IoT设备、52种设备类型
- **检测率**: 98.2%检测率, 1.3%误报率

### 6.2 物理层侧信道取证

```
新兴方向 — 从物理信号中提取证据:
├── 电磁辐射 (EM emanations) — 恢复设备操作序列
├── 功耗分析 (Power traces) — 识别执行代码路径
├── 声学指纹 (Acoustic) — 3D打印机、CNC设备操作识别
└── 时序侧信道 — 密码操作时间差异分析
```

### 6.3 边缘取证 (Edge Forensics)

- **理念**: 在设备端直接进行取证采集，而非依赖云端
- **优势**: 规避云管辖权问题、减少数据丢失窗口
- **实现**: 轻量级Agent嵌入固件、硬件级可信执行环境(TEE)日志
- **代表**: Arm PSA (Platform Security Architecture) 内置取证友好设计

### 6.4 AI原生IoT取证

- **自动化固件分析**: LLM辅助逆向工程（GPT-4/Gemini理解固件代码逻辑）
- **异常行为建模**: 联邦学习训练设备正常行为基线
- **智能关联**: Graph Neural Network跨设备事件关联
- **语音证据处理**: 智能音箱录音自动关键词语音检测与说话人识别

### 6.5 五眼联盟设备取证规范 (2025.02)

UK NCSC联合CISA/FBI/ASD/CCCS/NZ NCSC发布:
- **强制日志要求**: 认证事件/进程创建/固件更新/DNS查询/USB插入
- **采集规范**: 易失+非易失双重采集，TPM集成
- **安全传输**: ISO 8601 UTC时间戳、TLS加密日志传输、心跳+摘要机制
- **取证友好设计**: "Bring Your Own Key"加密、固件数字签名校验日志

## 7. 实战工作流

### 7.1 完整检查清单

```
□ 现场准备
  □ 拍照记录所有设备及连接
  □ 记录所有SSID/BT配对信息
  □ 隔离网络(禁用WAN, 保留LAN用于采集)
  □ 准备写保护器和取证存储介质

□ 易失数据采集 (按优先级)
  □ 路由器ARP表/DHCP租约/连接列表
  □ 设备运行状态 (LED/屏幕显示)
  □ UART输出采集 (boot日志/Running log)
  □ 网络抓包 (设备通信流量)

□ 非易失数据采集
  □ SPI Flash读取 / eMMC镜像
  □ 固件在线提取
  □ SD卡/MicroSD镜像
  □ 外接存储介质镜像

□ 伴随数据
  □ 配对手机App数据提取
  □ 云账号数据导出/司法协查
  □ 厂商API请求数据
  □ 购买记录/注册信息

□ 分析阶段
  □ binwalk/unblob固件解包
  □ EMBA/FACT自动化安全分析
  □ firmwalker敏感信息扫描
  □ 文件系统人工审计
  □ QEMU仿真验证
  □ 跨源时间线构建
```

### 7.2 工具矩阵速查

| 阶段 | 工具 | 用途 |
|------|------|------|
| 硬件提取 | JTAGulator, OpenOCD, flashrom | 调试口识别与Flash读取 |
| 固件解包 | binwalk, unblob, jefferson | 固件格式识别与提取 |
| 自动化分析 | EMBA, FACT, firmwalker | 漏洞/配置/凭据扫描 |
| 固件仿真 | QEMU, Firmadyne, FirmAE, FAT | 模拟运行 |
| 文件系统 | The Sleuth Kit, Autopsy | FS取证 |
| 二进制分析 | Ghidra, IDA Pro, Radare2 | ELF逆向 |
| 网络分析 | Wireshark, tcpdump, Zeek | 流量审计 |
| 云数据 | 厂商API, 司法请求 | 云端证据 |
| 时间线 | Plaso, log2timeline | 跨源时间线 |

---

**参考文献:**
- CyberNest: Multi-Layer Anomaly Fusion for IoT (Authorea, 2026.03)
- 五眼联盟: Digital Forensics for Network Devices (NCSC/CISA/FBI, 2025.02)
- EMBA: https://github.com/e-m-b-a/emba
- unblob: https://github.com/onekey-sec/unblob
- FirmAE: https://github.com/pr0v3rbs/FirmAE
- FACT: https://github.com/fkie-cad/FACT_core
