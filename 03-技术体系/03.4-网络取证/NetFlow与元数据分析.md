---
tags: [技术体系, 网络取证, NetFlow, IPFIX, 元数据, 流分析]
category: 网络取证
aliases: [NetFlow Analysis, 流分析, 元数据分析, sFlow, IPFIX]
related:
  - 网络流量分析深度指南
  - 入侵检测与流量异常
  - 流量捕获基础
  - 隐蔽信道检测
---

# NetFlow 与元数据分析深度指南

覆盖 NetFlow v5/v9/IPFIX 协议深挖、流采集合规架构、nfdump/siLK/ElastiFlow 工具链实战、流级异常检测与安全分析、元数据 vs 全包捕获取舍策略、2025-2026 流分析工具态势。

---

## 一、为什么需要 NetFlow/元数据分析

### 1.1 全包捕获 vs 流元数据

```
┌─────────────────────────────────────────────────────────────────┐
│                        数据量对比                                 │
├──────────────┬──────────────┬──────────────┬────────────────────┤
│ 场景          │ 全包捕获(PCAP)│ NetFlow/IPFIX │ 压缩比              │
├──────────────┼──────────────┼──────────────┼────────────────────┤
│ 1Gbps链路     │ ~300GB/小时   │ ~1-5GB/小时   │ 60-300x            │
│ 10Gbps链路    │ ~3TB/小时     │ ~15-50GB/小时 │ 60-200x            │
│ 100Gbps链路   │ ~30TB/小时    │ 不可行?       │ —                  │
│ 保留90天      │ 2PB+          │ 30-100TB      │ 20-60x             │
│ 保留1年       │ 10PB+         │ 150-500TB     │ 20-60x             │
├──────────────┴──────────────┴──────────────┴────────────────────┤
│ 结论: 全包捕获只在 SPAN/TAP 短时使用; 长时间追溯必须依赖流元数据     │
└─────────────────────────────────────────────────────────────────┘
```

### 1.2 流元数据的取证价值

```
全包捕获能回答:               流元数据能回答:
"攻击者发了什么payload?"      "谁和谁通信了? 何时? 多少数据?"
"文件内容是什么?"             "流量模式的异常? 新通信对?"
"具体SQL注入了什么?"          "数据渗出到了哪个外部IP?"

互补原则:
  全包捕获 = 微观证据 (payload级别)
  流元数据 = 宏观证据 (行为模式级别)
  两者结合 = 完整取证
```

---

## 二、NetFlow/IPFIX 协议深挖

### 2.1 版本演进

```
NetFlow v1 (1996) — Cisco 原始版本, 已废弃
NetFlow v5 (1998) — 最广泛部署的版本, 固定格式
NetFlow v7 (2000) — Cisco Catalyst 专用
NetFlow v8 (2001) — 路由器聚合导出
NetFlow v9 (2004) — 模板化, 灵活字段, RFC 3954
IPFIX v10   (2008) — IETF标准, RFC 5101/5102, 企业扩展
sFlow v5    (2004) — 采样方式, 非1:1流记录
```

### 2.2 NetFlow v5 固定格式

```
NetFlow v5 头 (24 bytes):
┌──────────────────────────────────────────────┐
│ version(2) │ count(2)    │ sys_uptime(4)      │
│ unix_secs(4)              │ unix_nsecs(4)     │
│ flow_sequence(4)          │ engine(2)         │
└──────────────────────────────────────────────┘

NetFlow v5 流记录 (48 bytes):
┌──────────────────────────────────────────────┐
│ srcaddr(4)    │ dstaddr(4)    │ nexthop(4)    │
│ input(2)      │ output(2)     │ dPkts(4)      │
│ dOctets(4)    │ First(4)      │ Last(4)       │
│ srcport(2)    │ dstport(2)    │ pad1(1)       │
│ tcp_flags(1)  │ prot(1)       │ tos(1)        │
│ src_as(2)     │ dst_as(2)     │ src_mask(1)   │
│ dst_mask(1)   │ pad2(2)                       │
└──────────────────────────────────────────────┘

关键字段:
  First/Last → 流的起止时间 (相对sys_uptime)
  dPkts/dOctets → 包数/字节数 (流量大小)
  tcp_flags → TCP标志OR组合 (SYN=0x02, RST=0x04等)
  prot → IP协议号 (6=TCP, 17=UDP, 1=ICMP)
  src_as/dst_as → 源/目标AS号 (路由域)
```

### 2.3 NetFlow v9 模板机制

```
NetFlow v9 核心创新: 模板驱动 → 灵活字段组合

模板流 (Template FlowSet):
   Template ID: 256-65535
   Field Count: N
   Fields: [type, length] × N
     type=8  → IPv4 SRC (4 bytes)
     type=12 → IPv4 DST
     type=7  → L4 SRC PORT (2 bytes)
     type=11 → L4 DST PORT
     type=4  → PROTOCOL (1 byte)
     type=1  → IN_BYTES (4 bytes, v9) / IN_BYTES (8 bytes, IPFIX)
     type=2  → IN_PKTS
     type=21 → LAST_SWITCHED
     type=22 → FIRST_SWITCHED
     type=6  → TCP_FLAGS
     type=61 → DIRECTION
     type=234→ INGRESS_VRFID
     ...共200+种定义字段类型

数据流 (Data FlowSet):
   携带匹配模板的实际流数据

优势:
  - 按需字段: 只导出需要的字段, 节省带宽
  - 厂商扩展: 企业号(Enterprise ID)可定义私有字段
  - 动态模板: 设备重启/配置变更可重新发送模板
```

### 2.4 IPFIX (IP Flow Information Export)

```
IPFIX = NetFlow v9 的 IETF 标准化版本 (RFC 5101)

与 NetFlow v9 关键差异:
┌──────────────┬─────────────────┬─────────────────────┐
│ 特性          │ NetFlow v9       │ IPFIX               │
├──────────────┼─────────────────┼─────────────────────┤
│ 标准          │ Cisco 私有→RFC 3954 │ IETF RFC 5101/5102 │
│ 传输层        │ UDP (强制)      │ SCTP/UDP/TCP         │
│ 安全性        │ 无              │ TLS/DTLS (RFC 5101)  │
│ 字段定义      │ Cisco + IANA    │ IANA (RFC 5102)      │
│ 企业扩展      │ 有              │ 有 (PEN)             │
│ 可变长度字段  │ 有限            │ 完全支持              │
│ 模板管理      │ 简单            │ Options Template     │
└──────────────┴─────────────────┴─────────────────────┘

IPFIX 独有字段 (取证高价值):
  - initialTCPFlags (type 192) → TCP初始标志
  - unionTCPFlags (type 193) → TCP连接全程标志OR
  - tcpOptions (type 209) → TCP选项字段
  - selectorId (type 302) → 选择器ID (多级采样)
  - observationDomainId (type 149) → 观测域ID
```

### 2.5 sFlow — 采样替代方案

```
sFlow 原理: 1:N 采样 (非1:1流记录)
  - 每N个包采样1个
  - 采样率: 1/512 ~ 1/65536
  - 统计推断整体流量

sFlow vs NetFlow:
┌──────────────┬──────────────────┬────────────────┐
│ 特性          │ NetFlow/IPFIX     │ sFlow           │
├──────────────┼──────────────────┼────────────────┤
│ 记录方式      │ 1:1 全部流记录    │ 1:N 采样        │
│ 准确性        │ 100% (每条流)     │ 统计推断        │
│ CPU占用       │ 高 (每包处理)     │ 低 (硬件采样)   │
│ 适用链路      │ <10Gbps          │ 10-400Gbps     │
│ 包头部信息    │ 有 (模板字段)     │ 完整 (前N字节)  │
│ 取证适合度    │ 高 (精确回溯)     │ 中 (统计回溯)   │
│ 数据量/秒     │ 中-高            │ 低-中           │
└──────────────┴──────────────────┴────────────────┘
```

---

## 三、流采集合规架构

### 3.1 典型部署拓扑

```
                    ┌─────────────────┐
                    │   Flow 收集器    │  ← nfcapd/sfcapd/ElastiFlow
                    │  (nfcapd:9995)  │
                    └────────┬────────┘
                             │ NetFlow/IPFIX (UDP 9995/2055/4739)
              ┌──────────────┼──────────────┐
              │              │              │
        ┌─────▼─────┐ ┌─────▼─────┐ ┌─────▼─────┐
        │ 路由器1    │ │ 交换机1    │ │ 防火墙1    │
        │ NetFlow v9 │ │ sFlow v5  │ │ IPFIX     │
        └───────────┘ └───────────┘ └───────────┘
              │              │              │
        ┌─────▼─────┐ ┌─────▼─────┐ ┌─────▼─────┐
        │ 内网段A    │ │ DMZ       │ │ 互联网出口  │
        └───────────┘ └───────────┘ └───────────┘
```

### 3.2 收集器配置

```bash
# === nfcapd — NetFlow 收集器 (nfdump 套件) ===

# 启动收集器 (监听 UDP 9995, 输出到 /data/netflow)
nfcapd -w -D -l /data/netflow -p 9995 -T all
# -w: 线程同步
# -D: 守护进程
# -l: 数据存储目录
# -p: 监听端口
# -T: 允许的扩展 (all = 所有)

# 多收集器 (不同路由器用不同端口)
nfcapd -w -D -l /data/router1 -p 9995 -I router1 -T all
nfcapd -w -D -l /data/router2 -p 9996 -I router2 -T all

# 存储结构:
# /data/netflow/
#   └── YYYY/
#       └── MM/
#           └── DD/
#               └── nfcapd.YYYYMMDDHHMM (5分钟间隔文件)

# === sfcapd — sFlow 收集器 ===
sfcapd -w -D -l /data/sflow -p 6343

# 或直接抓取PCAP并转NetFlow (软件流导出)
nfpcapd -r capture.pcap -l /data/flow_from_pcap -T all
# 从PCAP生成NetFlow记录!
```

### 3.3 开源 Flow 收集器对比

| 工具 | 类型 | 支持协议 | 存储 | 适用规模 |
|------|:--:|------|------|------|
| **nfdump** | CLI工具集 | NetFlow v5/9/IPFIX | 二进制文件 (nfcapd格式) | 中小型 |
| **siLK** | CLI工具集 | NetFlow v5/9/IPFIX/sFlow | 二进制文件 (SiLK格式) | 大/Tier1 ISP级 |
| **ElastiFlow** | 现代平台 | NetFlow v5/9/IPFIX/sFlow | Elasticsearch | 中大型 |
| **pmacct** | CLI/SQL | NetFlow/sFlow/IPFIX | SQL/内存/文件 | 中型 |
| **GoFlow2** | 收集器 | NetFlow v9/IPFIX/sFlow | Kafka/JSON | 大型分布式 |
| **Flowtbag** | 流特征提取 | NetFlow | CSV/特征向量 | ML研究 |

---

## 四、nfdump 工具链实战

### 4.1 基本查询

```bash
# === nfdump 命令语法 ===
# nfdump -r <数据路径> [过滤条件] [统计选项] [输出格式]

# 1. 查看最近5分钟的流
nfdump -r /data/netflow/2026/05/25/nfcapd.202605251400

# 2. 查看最近1小时 (合并多个5分钟文件)
nfdump -R /data/netflow/2026/05/25/nfcapd.2026052514*

# 3. Top N 统计
# Top 10 源IP (按流数)
nfdump -r nfcapd.latest -s srcip -n 10
# Top 10 目标端口 (按流量)
nfdump -r nfcapd.latest -s dstport/bytes -n 10
# Top 10 通信对
nfdump -r nfcapd.latest -s srcip/dstip -n 10
# Top 10 协议
nfdump -r nfcapd.latest -s proto -n 10

# 4. 聚合统计
# 按源IP聚合流数和字节数
nfdump -r nfcapd.latest -a -s srcip -o "fmt:%sa %sp %byt %fl"
# 按目标端口聚合
nfdump -r nfcapd.latest -A dstport -o "fmt:%dp %byt %fl %bps"

# 5. 过滤语法
nfdump -r nfcapd.latest \
  'src ip 192.168.1.100 and dst port 443 and proto tcp'

# 过滤特定时间段
nfdump -R /data/netflow/2026/05/25/ \
  -t '2026/05/25.14:00:00-2026/05/25.16:00:00' \
  'src ip 10.0.0.50'
```

### 4.2 取证查询实战

```bash
# === 场景1: 追踪可疑IP的全部通信 ===
SUSPECT_IP="203.0.113.50"
TIMEFRAME="/data/netflow/2026/05/25"

# 1. 该IP的所有出站通信
nfdump -R $TIMEFRAME "src ip $SUSPECT_IP" \
  -o "fmt:%ts %sa %da %pr %sp %dp %byt %flg"

# 2. 与该IP通信的所有IP (双向)
nfdump -R $TIMEFRAME "host $SUSPECT_IP" \
  -a -s ip/flows -n 30

# 3. 该IP的时间分布 (每小时)
nfdump -R $TIMEFRAME "src ip $SUSPECT_IP" \
  -o "fmt:%ts %byt %fl" | awk '{
    hour=substr($1,1,13)
    bytes[hour]+=$2
    flows[hour]+=$3
  } END {
    for(h in bytes) printf "%s → %d MB / %d flows\n", h, bytes[h]/1e6, flows[h]
  }' | sort

# === 场景2: 检测数据渗出 ===
# 1. 查找出站/入站流量比异常 (>10:1 → 渗出)
nfdump -R $TIMEFRAME "src net 192.168.0.0/16 and dst net not 192.168.0.0/16" \
  -a -s srcip/dstip -o "fmt:%sa %da %byt %pkt" | \
  awk '{
    ratio=$3/($4+1)
    if(ratio > 10000) printf "EXFIL: %s→%s %.1f MB (%d pkts)\n", $1, $2, $3/1e6, $4
  }'

# === 场景3: 端口扫描检测 ===
# 同一源IP → 大量不同目标端口 (TCP SYN)
nfdump -R $TIMEFRAME 'proto tcp and src net 192.168.0.0/16' \
  -a -s srcip/dstport -n 1000 | awk '{
    count[$1]++
  } END {
    for(ip in count) if(count[ip]>50) print "SCAN: "ip" → "count[ip]" ports"
  }'

# === 场景4: Beacon 检测 (固定间隔通信) ===
# 利用 First/Last 时间差异 + 流数
nfdump -R $TIMEFRAME 'proto tcp and dst port 443' \
  -a -s srcip/dstip -o "fmt:%sa %da %byt %fl %bps" | \
  awk '{
    # 低数据量(<100KB) + 高流数(>50) → 可能Beacon
    if($3 < 100000 && $4 > 50) printf "BEACON_CANDIDATE: %s→%s (%d flows, %d bytes)\n", $1, $2, $4, $3
  }'

# === 场景5: 非工作时间流量 ===
# 提取 22:00-06:00 时段的流量
nfdump -R $TIMEFRAME -t '2026/05/25.22:00:00-2026/05/26.06:00:00' \
  -a -s srcip -o "fmt:%sa %byt %fl" -n 20
```

### 4.3 高级 nfdump 技巧

```bash
# 1. 统计输出格式自定义
nfdump -r nfcapd.latest 'host 10.0.0.1' \
  -o "fmt:%ts %td %sa %sp %da %dp %pr %byt %pkt %flg %bps %bpp"
# 字段说明:
# %ts = 流开始时间
# %td = 流持续时间
# %sa/%da = 源/目标IP
# %sp/%dp = 源/目标端口
# %pr = 协议
# %byt = 字节数
# %pkt = 包数
# %flg = TCP标志
# %bps = 比特率
# %bpp = 每包字节

# 2. 分布式查询 (多目录)
nfdump -R /data/node1:/data/node2:/data/node3 \
  'src ip 10.0.0.50 and dst port 443'

# 3. 实时监控 (类似 tcpdump)
nfdump -r nfcapd.latest -c 100  # 显示最近100条流

# 4. 导出为 CSV
nfdump -r nfcapd.latest \
  -o "csv" 'src net 10.0.0.0/8' > flows.csv

# 5. 与威胁情报IP列表交叉匹配
THREAT_IPS="threat_feeds.txt"
while read ip; do
  nfdump -R $TIMEFRAME "host $ip" -s record -n 5
done < "$THREAT_IPS"
```

---

## 五、siLK 工具套件

### 5.1 siLK 简介

```
siLK (System for Internet-Level Knowledge) — CERT/CC 开发
用于大规模流分析 (Tier 1 ISP 级别)

核心工具:
  rwfilter → 过滤流记录
  rwstats  → 统计分析
  rwcut    → 格式化输出
  rwcount  → 时间序列统计
  rwuniq   → 去重统计
  rwbag    → 聚合计数
  rwflowpack → 流收集守护进程

数据格式:
  SiLK Flow Record (二进制) → 每条记录 ~44 bytes
  Repository: /data/silk/{class}/{type}/{YYYY}/{MM}/{DD}/
```

### 5.2 siLK 取证查询

```bash
# === siLK 基本查询 ===

# 1. 流量过滤
rwfilter --saddress=192.168.1.100 --pass=stdout | rwcut

# 2. 时间范围过滤
rwfilter --start-date=2026/05/25:14 --end-date=2026/05/25:16 \
  --type=all --pass=stdout | rwcut

# 3. Top N 统计
# Top 10 源IP (按字节)
rwfilter --type=all --pass=stdout | \
  rwstats --fields=sIP --values=bytes --count=10

# Top 10 目标端口
rwfilter --protocol=6 --pass=stdout | \
  rwstats --fields=dPort --values=records --count=10

# 4. 时间序列统计 (每5分钟的出站流量)
rwfilter --sclass=internal --dclass=external --pass=stdout | \
  rwcount --bin-size=300 --column-sep=','

# 5. 去重计数 (与某IP通信的唯一目标IP数)
rwfilter --saddress=10.0.0.50 --pass=stdout | \
  rwuniq --field=dIP --values=records

# === siLK 取证场景 ===

# 场景: 检测可疑的出站数据渗出 (>100MB单流)
rwfilter --sclass=internal --dclass=external \
  --bytes=100000000- --pass=stdout | \
  rwcut --fields=sIP,dIP,dPort,bytes,packets,stime | head -50

# 场景: 检测 ICMP 大包 (>500 bytes)
rwfilter --protocol=1 --bytes=500- --pass=stdout | \
  rwcut --fields=sIP,dIP,bytes,packets,stime | head -50

# 场景: 非标准端口上的长连接 (>30分钟)
rwfilter --duration=1800- --pass=stdout | \
  rwcut --fields=sIP,dIP,dPort,protocol,duration,bytes | head -50

# 场景: RST 大量出现 (端口扫描特征)
rwfilter --tcp-flags=RST/RST --pass=stdout | \
  rwstats --fields=sIP --values=records --count=20
```

---

## 六、ElastiFlow — 现代流分析平台

### 6.1 架构

```
┌─────────────┐     ┌────────────────┐     ┌──────────────┐
│ 网络设备     │────→│ ElastiFlow     │────→│ Elasticsearch │
│ NetFlow/    │ UDP │ Collector      │     │              │
│ IPFIX/sFlow│     │ (Golang)        │     │              │
└─────────────┘     └────────────────┘     └──────┬───────┘
                                                   │
                                            ┌──────▼───────┐
                                            │    Kibana     │
                                            │ (可视化面板)   │
                                            └──────────────┘
```

### 6.2 取证面板与查询

```json
// ElastiFlow 常见取证 Kibana 查询

// 1. 可疑出站流量 (非80/443出站)
{
  "query": {
    "bool": {
      "must": [
        {"term": {"flow.direction": "egress"}},
        {"range": {"flow.bytes": {"gte": 1000000}}}
      ],
      "must_not": [
        {"terms": {"destination.port": [80, 443, 53, 8080, 8443]}}
      ]
    }
  }
}

// 2. 内网横向移动 (同一网段内的SMB/WinRM/RDP)
{
  "query": {
    "bool": {
      "must": [
        {"term": {"flow.direction": "internal"}},
        {"terms": {"destination.port": [445, 135, 5985, 5986, 3389]}}
      ]
    }
  }
}

// 3. 异常 DNS 流量 (>1000次查询/5min)
{
  "query": {
    "bool": {
      "must": [
        {"term": {"destination.port": 53}},
        {"term": {"network.transport": "udp"}}
      ]
    }
  },
  "aggs": {
    "dns_srcs": {
      "terms": {"field": "source.ip", "min_doc_count": 1000}
    }
  }
}

// 4. 新出现的通信对 (基线外)
// 对比30天基线, 检测首次出现的 src↔dst 组合
```

### 6.3 ElastiFlow vs nfdump vs siLK

| 维度 | nfdump | siLK | ElastiFlow |
|------|------|------|------|
| **部署复杂度** | 低 | 中 | 中高 (需ES集群) |
| **查询性能** | 中 (文件扫描) | 高 (索引) | 高 (ES分布式) |
| **可视化** | 无 (需第三方) | 无 (需第三方) | Kibana集成 |
| **存储效率** | 中等 | 高 (~44B/记录) | 低 (ES索引膨胀) |
| **扩展性** | 单机为主 | 分布式 | Elasticsearch原生 |
| **适用规模** | <10Gbps链路 | >10Gbps链路 | 1-100Gbps |
| **学习曲线** | 低 | 高 | 中 |

---

## 七、流级异常检测

### 7.1 流级威胁信号

```
已知恶意IOC匹配:
  □ 目标IP在威胁情报库中 → C2通信
  □ 目标端口为非标准且指向高风险AS → C2
  □ DNS查询到已知DGA域 → 恶意软件感染

流量模式异常:
  □ 出站/入站流量比 > 20:1 → 数据渗出
  □ 单流大小 > 100MB → 大文件渗出
  □ 流持续时间 > 2小时且流量极低 → C2长心跳
  □ 同一源IP的流数突增 > 10x基线 → 扫描/蠕虫

端口/协议异常:
  □ 非标准端口上的TLS (非443/8443) → C2
  □ ICMP流大小 > 200 bytes → ICMP隧道
  □ DNS端口(53)上的TCP大流量 → 区域传输/隧道

时间模式异常:
  □ 非工作时间(22:00-06:00)大量外联 → 自动渗出
  □ 固定间隔通信 (流间隔方差 < 5s) → Beacon
  □ 周末/节假日流量异常 → 员工异常或自动化恶意

连接模式异常:
  □ 内网IP→内网IP的SMB/RDP (横向移动)
  □ 单源IP→多目标IP:同一端口 (蠕虫传播)
  □ 单源IP→单目标IP:多端口 (端口扫描)
  □ 新出现的 src→dst 通信对 → 潜在入侵
```

### 7.2 自动异常检测脚本

```python
#!/usr/bin/env python3
"""Flow-based Anomaly Detection using nfdump output"""
import subprocess, sys, json
from collections import defaultdict
from datetime import datetime, timedelta

class FlowAnomalyDetector:
    def __init__(self, flow_dir, timeframe):
        self.flow_dir = flow_dir
        self.timeframe = timeframe
        self.baseline = {}
    
    def fetch_flows(self, extra_filter=""):
        """获取流数据"""
        cmd = f'nfdump -R {self.flow_dir} -t {self.timeframe} {extra_filter} ' + \
              '-o "fmt:%sa %da %sp %dp %pr %byt %pkt %flg %td"'
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.stdout.strip().split('\n')
    
    def detect_port_scan(self, threshold=50):
        """检测端口扫描: 单源IP→多目标端口"""
        lines = self.fetch_flows()
        src_ports = defaultdict(set)
        
        for line in lines:
            if not line.strip(): continue
            parts = line.split()
            if len(parts) < 9: continue
            src, sport, dport = parts[0], parts[2], parts[3]
            src_ports[src].add(dport)
        
        alerts = []
        for src, ports in src_ports.items():
            if len(ports) > threshold:
                alerts.append(f"PORT_SCAN: {src} scanned {len(ports)} unique ports")
        return alerts
    
    def detect_data_exfil(self, ratio_threshold=20, min_bytes=10000000):
        """检测数据渗出: 出站/入站比异常"""
        lines = self.fetch_flows()
        src_out_bytes = defaultdict(int)
        src_in_bytes = defaultdict(int)
        
        for line in lines:
            if not line.strip(): continue
            parts = line.split()
            if len(parts) < 9: continue
            src, dst, out_bytes = parts[0], parts[1], int(parts[5])
            # 简化: 假设所有字节都是出站 (实际需要结合方向字段)
            src_out_bytes[src] += out_bytes
        
        alerts = []
        for src, outb in src_out_bytes.items():
            inb = src_in_bytes.get(src, 1)
            ratio = outb / inb
            if ratio > ratio_threshold and outb > min_bytes:
                alerts.append(f"DATA_EXFIL: {src} → out/in ratio={ratio:.1f}:1 "
                            f"({outb/1e6:.1f} MB out)")
        return alerts
    
    def detect_beacon(self, min_flows=10, jitter_threshold=5.0):
        """检测Beacon: 固定间隔通信"""
        lines = self.fetch_flows()
        pair_times = defaultdict(list)
        
        for line in lines:
            if not line.strip(): continue
            parts = line.split()
            if len(parts) < 9: continue
            src, dst, dport = parts[0], parts[1], parts[3]
            key = (src, dst, dport)
            # 需要时间戳 (nfdump fmt:%ts 提供)
            pair_times[key].append('timestamp_placeholder')
        
        alerts = []
        for key, times in pair_times.items():
            if len(times) < min_flows: continue
            # 计算流间隔的jitter (需要实际时间戳)
            # jitter = stdev(intervals)
            # if jitter < jitter_threshold: alert
            pass
        return alerts

# 使用
detector = FlowAnomalyDetector(
    '/data/netflow/2026/05/25/',
    '2026/05/25.00:00:00-2026/05/25.23:59:59'
)

print("=== Port Scan Detection ===")
for alert in detector.detect_port_scan():
    print(alert)

print("\n=== Data Exfiltration Detection ===")
for alert in detector.detect_data_exfil():
    print(alert)
```

---

## 八、元数据 vs 全包捕获：取证决策

### 8.1 分场景取舍

```
┌─────────────────────┬──────────────┬──────────────┐
│ 场景                 │ 全包捕获      │ 流元数据      │
├─────────────────────┼──────────────┼──────────────┤
│ 实时入侵检测          │ ★★★ (必需)   │ ★★☆ (辅助)   │
│ 历史行为追溯 (>90天)  │ ★☆☆ (太贵)   │ ★★★ (主体)   │
│ 数据渗出检测           │ ★★★ (内容)   │ ★★★ (量+方向) │
│ C2 Beacon检测         │ ★★★ (精确)   │ ★★★ (流模式)  │
│ 端口扫描检测           │ ★★☆          │ ★★★ (最佳)   │
│ SQL注入/Web攻击       │ ★★★ (必需)   │ ★☆☆ (不可见) │
│ DDoS检测/溯源         │ ★★☆          │ ★★★ (最佳)   │
│ 横向移动检测           │ ★★★ (协议)   │ ★★★ (端口)   │
│ 恶意软件投递           │ ★★★ (必需)   │ ★☆☆ (不可见) │
│ 带宽/流量基线          │ ★★☆          │ ★★★ (天然)   │
│ 合规审计               │ ★★★          │ ★★★          │
│ 威胁情报IOC匹配        │ ★★★          │ ★★★ (仅IP)   │
│ 邮件内容分析           │ ★★★ (必需)   │ ★☆☆ (仅大小) │
│ DNS隧道检测            │ ★★★ (内容)   │ ★★☆ (统计)   │
│ 加密流量分析(不解密)    │ ★★★ (JA4+)   │ ★★☆ (流量)   │
└─────────────────────┴──────────────┴──────────────┘
```

### 8.2 混合策略

```
建议的分层采集策略:
┌─────────────────────────────────────────────┐
│ Layer 1: 全量流元数据 (NetFlow/IPFIX)        │ ← 保留180天+
│   - 所有网络设备的NetFlow开启                │
│   - 覆盖: 谁+谁+何时+多少                    │
├─────────────────────────────────────────────┤
│ Layer 2: 智能全包捕获 (Suricata/Zeek)        │ ← 保留30天
│   - 关键网段: SPAN/TAP → IDS                 │
│   - 触发式: 告警触发时保留PCAP               │
├─────────────────────────────────────────────┤
│ Layer 3: 按需深度捕获 (tcpdump/Wireshark)     │ ← 事件驱动
│   - 事件响应时在特定端点启动                  │
│   - 短期(小时级), 高保真                      │
└─────────────────────────────────────────────┘

分层联动:
  NetFlow 发现异常流量 → 触发 Suricata 规则 → 保留PCAP → 深度分析
```

---

## 九、2025-2026 流分析工具态势

### 9.1 工具全景

| 工具 | 类型 | 2025-2026 关键更新 |
|------|:--:|------|
| **nfdump 2.x** | CLI流处理 | 持续维护, 性能优化, IPFIX增强 |
| **siLK 3.x** | CLI流处理 | BaNG (Bag and NetFlow Graph) 可视化模块 |
| **ElastiFlow 7.x** | 企业平台 | 新的 Unified Flow Collector, AWS VPC Flow Logs |
| **pmacct** | CLI/SQL | NetFlow/IPFIX/BMP/Streaming Telemetry |
| **Akvorado** | 现代开源 | Go + ClickHouse, 高性能流存储 |
| **GoFlow2** | 收集器 | Kafka + Protobuf, 云原生, 多协议 |
| **Kafka Streams NF** | 流处理 | 实时的Kafka流处理 + ML特征提取 |
| **Cisco Stealthwatch** | 商业 | 加密流量分析 + 网络分段 + AI |
| **Plixer Scrutinizer** | 商业 | 行为分析 + 自动溯源 |
| **Kentik** | SaaS | 云原生, 全球BGP + 威胁情报 |

### 9.2 新兴趋势

```
1. Streaming Telemetry (流遥测)
   替代SNMP轮询 → gRPC/gNMI推模式
   更高频率 (10s vs 5min)
   Cisco Model-Driven Telemetry (MDT)

2. 加密流量流分析
   不解密即可判断流量性质
   TLS指纹 (JA4+) + 流量模式 + DNS上下文
   开源: Joy (Cisco) → 从流中提取TLS特征

3. VPC Flow Logs (云流日志)
   AWS VPC Flow Logs / Azure NSG Flow Logs / GCP VPC Flow Logs
   原生流记录, 无需网络设备导出
   关键是统一格式: 云流日志格式不同于NetFlow/IPFIX

4. eBPF流生成
   在Linux内核层面生成流记录
   Cilium Hubble: eBPF + 流可视化
   替代传统NetFlow导出

5. ML驱动的流异常检测
   基于流特征的实时异常评分
   在线学习 (流式ML)
   NDR平台的内置能力
```

---

## 十、快速参考

### 10.1 端口号速查

```
常用NetFlow端口:
  2055  — NetFlow (传统)
  4739  — IPFIX (标准)
  9995  — nfcapd 默认
  6343  — sFlow 默认
  9996  — nfcapd 备用

网络设备NetFlow配置示例 (Cisco):
  ip flow-export destination 10.0.0.100 9995
  ip flow-export version 9
  ip flow-export template timeout-rate 1
  ip flow-export template refresh-rate 30

网络设备NetFlow配置示例 (Juniper):
  set services flow-monitoring version9 template FLOW-TEMPLATE
  set services flow-monitoring version9 server 10.0.0.100 port 9995
```

### 10.2 最常用10个nfdump命令

```bash
# 1. 查看今天所有流量概览
nfdump -R /data/netflow/$(date +%Y/%m/%d) -s statistic -q

# 2. Top 10 源IP
nfdump -R /data/netflow/$(date +%Y/%m/%d) -s srcip/bytes -n 10

# 3. Top 10 通信对
nfdump -R /data/netflow/$(date +%Y/%m/%d) -s srcip/dstip/bytes -n 10

# 4. 某IP的完整通信记录
nfdump -R /data/netflow/$(date +%Y/%m/%d) 'host 192.168.1.100' -s record -n 100

# 5. 今天的外部连接 (非内网)
nfdump -R /data/netflow/$(date +%Y/%m/%d) \
  'src net 192.168.0.0/16 and dst net not 192.168.0.0/16' \
  -s dstip/bytes -n 20

# 6. 按时间段的流量分布 (每小时聚合)
nfdump -R /data/netflow/$(date +%Y/%m/%d) -A srcip \
  -o "fmt:%sa %byt %fl %bps" -n 20

# 7. 统计总流量
nfdump -R /data/netflow/$(date +%Y/%m/%d) -s statistic -q

# 8. 导出为 CSV 用于ML分析
nfdump -R /data/netflow/$(date +%Y/%m/%d) \
  -o "csv" 'src net 10.0.0.0/8' > flows_$(date +%Y%m%d).csv

# 9. 实时监控 (最近100条)
nfdump -r /data/netflow/$(date +%Y/%m/%d)/nfcapd.$(date +%Y%m%d%H%M) -c 100

# 10. 统计 ICMP 流量
nfdump -R /data/netflow/$(date +%Y/%m/%d) 'proto icmp' \
  -s srcip/dstip -n 20
```

---

## 相关页面

- [[03-技术体系/03.4-网络取证/网络流量分析深度指南|网络流量分析深度指南]]
- [[03-技术体系/03.4-网络取证/入侵检测与流量异常|入侵检测与流量异常]]
- [[03-技术体系/03.4-网络取证/流量捕获基础|流量捕获基础]]
- [[03-技术体系/03.4-网络取证/隐蔽信道检测|隐蔽信道检测]]
- [[03-技术体系/03.4-网络取证/邮件头分析|邮件头分析]]
- [[03-技术体系/03.14-取证数据分析/大数据取证分析|大数据取证分析]]
