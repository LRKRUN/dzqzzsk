# LVS、HA集群与高可用深度取证指南

> 覆盖LVS (Linux Virtual Server) IPVS负载均衡、Heartbeat/Pacemaker/Corosync高可用集群、STONITH Fencing机制、DRBD分布式存储以及脑裂(Split-Brain)深度取证方法论。
> 2025-2026前沿：Corosync 3.x双环冗余配置诊断、fence_heuristics_ping取证测试、IPVS连接表实时dump。

---

## 1. LVS (Linux Virtual Server) 取证

### 1.1 LVS架构与三种工作模式

```
LVS 三种转发模式取证视角:

┌─────────────────────────┐
│  Clients                 │
│  (Source IP: C)         │
└──────────┬──────────────┘
           ▼
┌─────────────────────────────────────────────────────────────┐
│              LVS Director (负载调度器)                       │
│                                                             │
│  ┌───────────────────────────────────────────────────────┐ │
│  │ IPVS (IP Virtual Server)                              │ │
│  │  /proc/net/ip_vs                                      │ │
│  │  /proc/net/ip_vs_conn      ← 连接表 (核心证据!)       │ │
│  │  /proc/net/ip_vs_stats     ← 统计信息                │ │
│  │  /proc/net/ip_vs_stats_percpu                         │ │
│  └───────────────────────────────────────────────────────┘ │
├─────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │  NAT模式     │  │  DR模式      │  │  TUN模式     │     │
│  │              │  │              │  │              │     │
│  │ Client → VIP │  │ Client → VIP │  │ Client → VIP │     │
│  │ DIP → RS     │  │ → RS MAC     │  │ → IPIP隧道   │     │
│  │ RS → DIP     │  │ RS → VIP →   │  │ RS → Client  │     │
│  │ → Client     │  │ Client       │  │              │     │
│  │              │  │              │  │              │     │
│  │ 取证: 连接表 │  │ 取证: arp表  │  │ 取证: 隧道   │     │
│  │ 含双向映射   │  │ + RS MAC     │  │ 接口配置    │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
└─────────────────────────────────────────────────────────────┘
```

### 1.2 LVS IPVS 核心取证命令

```bash
#!/bin/bash
# lvs_forensic_collect.sh — LVS调度器取证采集

OUTDIR="./lvs_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] LVS Director Forensic Collection"

# 1. IPVS虚拟服务配置
echo "[1/10] IPVS Virtual Services"
ipvsadm -L -n > "$OUTDIR/ipvsadm_list.txt"
ipvsadm -L -n --stats > "$OUTDIR/ipvsadm_stats.txt"
ipvsadm -L -n --rate > "$OUTDIR/ipvsadm_rates.txt"
ipvsadm -L -n --timeout > "$OUTDIR/ipvsadm_timeouts.txt"
ipvsadm -L -n --daemon > "$OUTDIR/ipvsadm_daemon.txt" 2>/dev/null
ipvsadm -L -n -c > "$OUTDIR/ipvsadm_save.txt" 2>/dev/null

# 2. IPVS连接表（核心取证证据 — 记录所有活动连接）
echo "[2/10] IPVS Connection Table"
cat /proc/net/ip_vs_conn > "$OUTDIR/ip_vs_conn.txt"
# 连接表格式: Pro FromIP Port ToIP Port State
# State关键值:
#   ESTABLISHED(0004) = 活跃连接
#   SYN_SENT(0002) = 握手进行中
#   CLOSE_WAIT(0020) = 等待关闭
#   TIME_WAIT(0040) = 时间等待

# 3. IPVS统计信息
echo "[3/10] IPVS Statistics"
cat /proc/net/ip_vs > "$OUTDIR/ip_vs.txt"
cat /proc/net/ip_vs_stats > "$OUTDIR/ip_vs_stats.txt"
cat /proc/net/ip_vs_stats_percpu > "$OUTDIR/ip_vs_stats_percpu.txt" 2>/dev/null

# 4. keepalived.conf (LVS最常见的高可用前端)
echo "[4/10] Keepalived Configuration"
cat /etc/keepalived/keepalived.conf > "$OUTDIR/keepalived_conf.txt" 2>/dev/null
cp /var/log/keepalived.log "$OUTDIR/keepalived_log.txt" 2>/dev/null
journalctl -u keepalived --since "30 days ago" > "$OUTDIR/keepalived_journal.txt" 2>/dev/null

# 5. 网络接口与VIP绑定
echo "[5/10] Network Interfaces & VIPs"
ip addr show > "$OUTDIR/ip_addr_show.txt"
ip link show > "$OUTDIR/ip_link_show.txt"
# 检测所有VIP (Virtual IP)
ip addr show | grep "inet " | grep -v "127.0.0.1" > "$OUTDIR/all_ips.txt"

# 6. ARP表 (DR模式关键证据 — RS的MAC地址绑定)
echo "[6/10] ARP Table"
arp -a > "$OUTDIR/arp_table.txt"
ip neigh show > "$OUTDIR/ip_neigh.txt"

# 7. iptables/nftables (LVS通常配合netfilter使用)
echo "[7/10] Firewall Rules"
iptables -t nat -L -n -v > "$OUTDIR/iptables_nat.txt" 2>/dev/null
iptables -t mangle -L -n -v > "$OUTDIR/iptables_mangle.txt" 2>/dev/null
iptables -L -n -v > "$OUTDIR/iptables_filter.txt" 2>/dev/null
nft list ruleset > "$OUTDIR/nft_ruleset.txt" 2>/dev/null

# 8. 后端Real Server健康检查状态
echo "[8/10] Real Server Health Check"
# keepalived方式: 检查health check日志
grep -E "(Adding|Removing|check|health)" /var/log/keepalived.log > "$OUTDIR/keepalived_health_checks.txt" 2>/dev/null
# 手动健康检查: 对每个后端RS尝试TCP连接
ipvsadm -L -n | grep "Route" | awk '{print $2}' | while read rs; do
    [ -z "$rs" ] && continue
    port=$(ipvsadm -L -n | grep "$rs" | awk '{print $3}' | head -1)
    timeout 2 bash -c "echo > /dev/tcp/${rs%:*}/${port}" 2>/dev/null && \
        echo "UP: $rs:$port" >> "$OUTDIR/health_check_results.txt" || \
        echo "DOWN: $rs:$port" >> "$OUTDIR/health_check_results.txt"
done

# 9. IPVS调度算法与连接超时
echo "[9/10] Scheduling & Timeouts"
ipvsadm -L -n --timeout > "$OUTDIR/connection_timeouts.txt"
# 记录调度算法 (rr/wrr/lc/wlc/lblc/lblcr/dh/sh/sed/nq)

# 10. 系统日志中的LVS事件
echo "[10/10] System Logs"
dmesg | grep -i "ipvs\|lvs" > "$OUTDIR/dmesg_ipvs.txt" 2>/dev/null
grep -i "ipvs\|lvs\|keepalived" /var/log/messages > "$OUTDIR/messages_ipvs.txt" 2>/dev/null
grep -i "ipvs\|lvs\|keepalived" /var/log/syslog > "$OUTDIR/syslog_ipvs.txt" 2>/dev/null

echo "[*] Collection complete: $OUTDIR"
```

### 1.3 IPVS连接表深度分析

```python
#!/usr/bin/env python3
# ipvs_forensic_analyzer.py — IPVS连接表取证分析

import re
from collections import Counter, defaultdict
from datetime import datetime

class IPVSForensicAnalyzer:
    """IPVS连接表取证分析器"""
    
    # /proc/net/ip_vs_conn 格式: Pro FromIP Port ToIP Port State
    CONN_RE = re.compile(
        r'^(TCP|UDP)\s+([0-9A-F]+)\s+([0-9A-F]+)\s+([0-9A-F]+)\s+([0-9A-F]+)\s+([0-9A-F]+)$'
    )
    
    CONN_STATES = {
        '01': 'ESTABLISHED',     # TCP_ESTABLISHED
        '02': 'SYN_SENT',        # TCP_SYN_SENT
        '04': 'SYN_RECV',        # TCP_SYN_RECV
        '08': 'FIN_WAIT',
        '10': 'TIME_WAIT',
        '20': 'CLOSE_WAIT',
        '40': 'LAST_ACK',
        '00': 'NONE',            # UDP
    }
    
    def __init__(self, conn_file='/proc/net/ip_vs_conn'):
        self.conn_file = conn_file
        self.connections = []
        
    def parse_connections(self):
        """解析IPVS连接表"""
        with open(self.conn_file, 'r') as f:
            for line in f:
                match = self.CONN_RE.match(line.strip())
                if not match:
                    continue
                
                proto = match.group(1)
                # 将hex IP转换为点分十进制
                from_ip = self._hex_to_ip(match.group(2))
                from_port = int(match.group(3), 16)
                to_ip = self._hex_to_ip(match.group(4))
                to_port = int(match.group(5), 16)
                state = match.group(6)
                
                self.connections.append({
                    'protocol': proto,
                    'from_ip': from_ip,
                    'from_port': from_port,
                    'to_ip': to_ip,        # Virtual Service IP
                    'to_port': to_port,    # Virtual Service Port
                    'state_hex': state,
                    'state_name': self.CONN_STATES.get(state, f'UNKNOWN({state})')
                })
        
        return len(self.connections)
    
    def get_client_ips(self):
        """获取所有客户端IP及其连接数"""
        ip_counter = Counter(c['from_ip'] for c in self.connections)
        return ip_counter.most_common(100)
    
    def detect_ddos_from_conn_table(self, threshold=100):
        """从连接表检测DDoS（单个IP大量连接）"""
        ip_counter = Counter(c['from_ip'] for c in self.connections)
        
        alerts = []
        for ip, count in ip_counter.items():
            if count > threshold:
                # 检查是否大量为SYN_SENT状态（SYN Flood）
                syn_count = len([
                    c for c in self.connections 
                    if c['from_ip'] == ip and c['state_name'] == 'SYN_SENT'
                ])
                alerts.append({
                    'type': 'POTENTIAL_DDOS',
                    'severity': 'HIGH' if syn_count > threshold * 0.5 else 'MEDIUM',
                    'source_ip': ip,
                    'total_connections': count,
                    'syn_sent_count': syn_count,
                    'details': f'{ip} has {count} connections ({syn_count} SYN_SENT) — possible SYN flood'
                })
        return alerts
    
    def detect_suspicious_state_patterns(self):
        """检测异常的连接状态分布"""
        state_dist = Counter(c['state_name'] for c in self.connections)
        total = len(self.connections)
        
        anomalies = []
        
        # 大量CLOSE_WAIT表示后端RS未正确关闭连接
        close_wait_pct = state_dist.get('CLOSE_WAIT', 0) / max(total, 1) * 100
        if close_wait_pct > 30:
            anomalies.append({
                'type': 'HIGH_CLOSE_WAIT',
                'severity': 'MEDIUM',
                'percentage': round(close_wait_pct, 1),
                'details': f'{close_wait_pct:.1f}% connections in CLOSE_WAIT — possible RS connection leak or attack'
            })
        
        return anomalies
    
    def get_per_service_stats(self):
        """按虚拟服务(VIP:Port)统计连接"""
        service_stats = defaultdict(lambda: {'total': 0, 'states': Counter()})
        
        for conn in self.connections:
            service = f"{conn['to_ip']}:{conn['to_port']}"
            service_stats[service]['total'] += 1
            service_stats[service]['states'][conn['state_name']] += 1
        
        return dict(service_stats)
    
    def _hex_to_ip(self, hex_str):
        """将hex格式IP (如C0A80101) 转换为点分十进制 (192.168.1.1)"""
        hex_val = hex_str.zfill(8)
        parts = [str(int(hex_val[i:i+2], 16)) for i in range(0, 8, 2)]
        return '.'.join(parts)
```

### 1.4 LVS DR模式特有的取证考量

```
DR (Direct Routing) 模式取证风险:

1. Director与RS必须在同一二层网络
   → 取证: arp表检查 Director的VIP MAC是否与RS MAC匹配
   → 攻击: ARP欺骗可使流量绕过Director直接到达RS

2. RS必须绑定VIP到lo接口 (抑制ARP响应)
   → 取证检查点:
     RS配置: /etc/sysctl.conf → net.ipv4.conf.lo.arp_ignore=1
                               net.ipv4.conf.lo.arp_announce=2
   → 篡改检测: arp_ignore=0 时RS会响应VIP的ARP请求 (破坏DR模式)

3. 不对称流量: 入站走Director, 出站RS直接回复Client
   → 取证: 无法在Director端看到完整的TCP流数据
   → 需要联合Director连接表 + RS日志进行全流量还原

4. Director与RS间无加密 (明文)
   → 中间人风险: 任何在同一二层的机器可嗅探VIP流量
```

---

## 2. Heartbeat v1/v2 取证

### 2.1 Heartbeat 历史背景

Heartbeat是Linux-HA项目的早期组件（v1 1999-2008, v2 2005-2012），现已大多被Pacemaker+Corosync取代。但在遗留系统取证中仍常见。

```
Heartbeat v2 证据布局:
├── /etc/ha.d/
│   ├── ha.cf              ← 主配置 (节点名、心跳方式、deadtime、warntime)
│   ├── authkeys           ← 认证密钥 (取证关键！含集群间通信密钥)
│   ├── haresources        ← 资源定义 (VIP, 服务, 文件系统)
│   └── hb_uuid            ← 节点唯一标识 (UUID/GUID)
├── /var/log/ha-log        ← 主日志文件
├── /var/log/ha-debug      ← 调试日志
├── /var/lib/heartbeat/crm/ ← CIB (集群信息库 — v2才有的CRM层)
└── /var/run/heartbeat/    ← 运行时PID/状态文件
```

### 2.2 Heartbeat 取证采集

```bash
#!/bin/bash
# heartbeat_forensic_collect.sh — Heartbeat取证

OUTDIR="./heartbeat_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Heartbeat Forensic Collection"

# 1. 配置与密钥（authkeys是取证金矿）
echo "[1/10] Configuration & Keys"
[ -d /etc/ha.d ] && cp -r /etc/ha.d "$OUTDIR/ha_config/"
# 特别注意: authkeys含集群间通信密钥
[ -f /etc/ha.d/authkeys ] && echo "WARNING: authkeys present — capture for cluster authentication analysis" > "$OUTDIR/authkeys_warning.txt"

# 2. Heartbeat日志
echo "[2/10] Heartbeat Logs"
for logfile in /var/log/ha-log /var/log/ha-debug /var/log/ha-log.*; do
    [ -f "$logfile" ] && cp "$logfile" "$OUTDIR/"
done

# 3. CIB (集群信息库 — Heartbeat v2 + CRM)
echo "[3/10] Cluster Information Base"
[ -d /var/lib/heartbeat/crm ] && cp -r /var/lib/heartbeat/crm "$OUTDIR/crm/"
# CIB文件备份 (通常是一个XML文件)
find /var/lib/heartbeat -name "cib.xml*" -exec cp {} "$OUTDIR/" \;

# 4. 运行时状态
echo "[4/10] Runtime State"
[ -f /var/run/heartbeat/heartbeat.pid ] && cat /var/run/heartbeat/heartbeat.pid > "$OUTDIR/heartbeat_pid.txt"
ls -la /var/run/heartbeat/ > "$OUTDIR/run_heartbeat.txt" 2>/dev/null

# 5. 心跳方式推断
echo "[5/10] Heartbeat Method"
# 从ha.cf推断通信方式
grep -E "(bcast|ucast|mcast|serial|ping)" /etc/ha.d/ha.cf > "$OUTDIR/heartbeat_method.txt" 2>/dev/null

# 6. 资源状态历史
echo "[6/10] Resource State History"
grep -E "(start|stop|failover|takeover|switch)" /var/log/ha-log > "$OUTDIR/resource_changes.txt" 2>/dev/null

# 7. 节点间通信记录
echo "[7/10] Node Communication"
grep -E "(ping|node|partner|link)" /var/log/ha-log > "$OUTDIR/node_communication.txt" 2>/dev/null
# 检测节点失联事件
grep -i "(dead|lost|unreachable|timeout)" /var/log/ha-log > "$OUTDIR/node_failure_events.txt" 2>/dev/null

# 8. HA资源切换时间线
echo "[8/10] Failover Timeline"
grep -E "Taking over|Releasing|Starting resource|Stopping resource" /var/log/ha-log > "$OUTDIR/failover_timeline.txt" 2>/dev/null

# 9. hb_uuid(节点标识)
echo "[9/10] Node UUID"
[ -f /etc/ha.d/hb_uuid ] && cat /etc/ha.d/hb_uuid > "$OUTDIR/hb_uuid.txt"

# 10. CRM资源管理器日志（v2特有）
echo "[10/10] CRM Manager"
[ -f /var/log/ha-log ] && grep -i "crm\|lrm\|pengine\|tengine\|stonith" /var/log/ha-log > "$OUTDIR/crm_events.txt"

echo "[*] Collection complete: $OUTDIR"
```

---

## 3. Pacemaker/Corosync HA 深度取证

### 3.1 Pacemaker/Corosync 架构与证据分布

```
Pacemaker/Corosync 高可用集群证据模型:

┌──────────────────────────────────────────────────────┐
│  Pacemaker (资源管理器层 — 用户态)                     │
│  ┌──────────────────────────────────────────────┐    │
│  │ CIB (Cluster Information Base)               │    │
│  │ /var/lib/pacemaker/cib/cib.xml              │    │
│  │ /var/lib/pacemaker/cib/cib-<seq>.raw        │    │
│  │ 含: 节点定义、资源、约束、STONITH设备        │    │
│  ├──────────────────────────────────────────────┤    │
│  │ Policy Engine (pengine)                      │    │
│  │ /var/lib/pacemaker/pengine/pe-input-*.bz2    │    │
│  │ 每次决策的完整输入快照 (取证回放关键!)        │    │
│  ├──────────────────────────────────────────────┤    │
│  │ 日志: /var/log/pacemaker/pacemaker.log        │    │
│  │ 状态: crm_mon -1 / pcs status                │    │
│  └──────────────────────────────────────────────┘    │
├──────────────────────────────────────────────────────┤
│  Corosync (消息与成员层 — 内核+用户态)                │
│  ┌──────────────────────────────────────────────┐    │
│  │ /var/log/corosync/corosync.log               │    │
│  │ /etc/corosync/corosync.conf                  │    │
│  │ corosync-cfgtool -s (Ring状态)               │    │
│  │ corosync-quorumtool -s (Quorum状态)          │    │
│  │ corosync-cmapctl (配置映射)                   │    │
│  └──────────────────────────────────────────────┘    │
├──────────────────────────────────────────────────────┤
│  STONITH (Shoot The Other Node In The Head)          │
│  ┌──────────────────────────────────────────────┐    │
│  │ Fence Agent: fence_ipmilan/fence_azure/...   │    │
│  │ 日志: grep stonith /var/log/pacemaker/*     │    │
│  │ 配置: pcs stonith config                     │    │
│  │ 历史: pcs stonith history                    │    │
│  └──────────────────────────────────────────────┘    │
└──────────────────────────────────────────────────────┘
```

### 3.2 Pacemaker/Corosync 完整取证采集

```bash
#!/bin/bash
# pacemaker_corosync_forensic.sh — Pacemaker/Corosync HA深度取证

OUTDIR="./ha_forensic_$(hostname)_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Pacemaker/Corosync HA Deep Forensic Collection"

# ===== 集群状态快照 =====
echo "[1/15] Cluster Status Snapshot"
pcs status --full > "$OUTDIR/pcs_status_full.txt" 2>/dev/null
crm_mon -1 -f -A > "$OUTDIR/crm_mon_full.txt" 2>/dev/null
crm_mon -1 -X > "$OUTDIR/crm_mon_xml.xml" 2>/dev/null
pcs config > "$OUTDIR/pcs_config.txt" 2>/dev/null

# ===== CIB (集群信息库) =====
echo "[2/15] CIB (Cluster Information Base)"
CIB_PATH="/var/lib/pacemaker/cib"
if [ -d "$CIB_PATH" ]; then
    cp -r "$CIB_PATH" "$OUTDIR/cib/"
    # cib.xml是主文件
    [ -f "$CIB_PATH/cib.xml" ] && cp "$CIB_PATH/cib.xml" "$OUTDIR/cib_current.xml"
    # cib-*.raw是历史快照（每次修改序列号递增）
    ls -la "$CIB_PATH/cib-"*.raw > "$OUTDIR/cib_history_files.txt" 2>/dev/null
fi

# ===== Policy Engine 决策输入快照 =====
echo "[3/15] Policy Engine Input Snapshots"
PE_PATH="/var/lib/pacemaker/pengine"
if [ -d "$PE_PATH" ]; then
    # pe-input-*.bz2 是每次调度决策的完整输入（可回放复现）
    ls -la "$PE_PATH/pe-input-"*.bz2 > "$OUTDIR/pe_input_files.txt" 2>/dev/null
    # 解压最近的几个pe-input用于分析
    find "$PE_PATH" -name "pe-input-*.bz2" -mtime -7 | while read pe_file; do
        bzcat "$pe_file" > "$OUTDIR/$(basename $pe_file .bz2).txt" 2>/dev/null
    done
fi

# ===== Corosync Ring状态 =====
echo "[4/15] Corosync Ring Status"
corosync-cfgtool -s > "$OUTDIR/corosync_cfgtool_status.txt" 2>/dev/null
corosync-cmapctl > "$OUTDIR/corosync_cmapctl_dump.txt" 2>/dev/null
corosync-quorumtool -s > "$OUTDIR/corosync_quorum_status.txt" 2>/dev/null
corosync-quorumtool -p > "$OUTDIR/corosync_quorum_params.txt" 2>/dev/null

# ===== 集群节点信息 =====
echo "[5/15] Node Information"
pcs status nodes > "$OUTDIR/pcs_nodes.txt" 2>/dev/null
pcs status nodes both > "$OUTDIR/pcs_nodes_both.txt" 2>/dev/null
crm_node -l > "$OUTDIR/crm_node_list.txt" 2>/dev/null
crm_node -n $(hostname) > "$OUTDIR/crm_node_self.txt" 2>/dev/null
# 各节点的属性与能力
cibadmin -Ql --xpath "//nodes" > "$OUTDIR/cib_nodes.xml" 2>/dev/null

# ===== STONITH/Fencing 取证 =====
echo "[6/15] STONITH/Fencing"
pcs stonith config > "$OUTDIR/pcs_stonith_config.txt" 2>/dev/null
pcs stonith status --full > "$OUTDIR/pcs_stonith_status.txt" 2>/dev/null
pcs stonith history > "$OUTDIR/pcs_stonith_history.txt" 2>/dev/null
grep -i "stonith\|fence" /var/log/pacemaker/pacemaker.log > "$OUTDIR/stonith_events.txt" 2>/dev/null
# Fencing设备可达性测试
pcs stonith list --full > "$OUTDIR/pcs_stonith_devices.txt" 2>/dev/null

# ===== 资源与约束 =====
echo "[7/15] Resources & Constraints"
pcs resource config > "$OUTDIR/pcs_resource_config.txt" 2>/dev/null
pcs resource status > "$OUTDIR/pcs_resource_status.txt" 2>/dev/null
pcs resource list --full > "$OUTDIR/pcs_resource_list.txt" 2>/dev/null
pcs constraint config --full > "$OUTDIR/pcs_constraints.txt" 2>/dev/null
pcs constraint location > "$OUTDIR/pcs_constraint_location.txt" 2>/dev/null
pcs constraint colocation > "$OUTDIR/pcs_constraint_colocation.txt" 2>/dev/null
pcs constraint order > "$OUTDIR/pcs_constraint_order.txt" 2>/dev/null

# ===== 集群属性 =====
echo "[8/15] Cluster Properties"
pcs property config > "$OUTDIR/pcs_properties.txt" 2>/dev/null
pcs property list --all > "$OUTDIR/pcs_properties_all.txt" 2>/dev/null
# 关键属性取证:
grep -E "stonith-enabled|no-quorum-policy|symmetric-cluster|maintenance-mode" \
    "$OUTDIR/pcs_properties_all.txt" > "$OUTDIR/pcs_properties_key.txt"

# ===== 故障与告警历史 =====
echo "[9/15] Failure & Alert History"
pcs status failures > "$OUTDIR/pcs_failures.txt" 2>/dev/null
pcs alert config > "$OUTDIR/pcs_alert_config.txt" 2>/dev/null
pcs alert status > "$OUTDIR/pcs_alert_status.txt" 2>/dev/null

# ===== Corosync日志分析 =====
echo "[10/15] Corosync Logs"
cp /var/log/corosync/corosync.log* "$OUTDIR/" 2>/dev/null
journalctl -u corosync --since "90 days ago" > "$OUTDIR/corosync_journal.txt" 2>/dev/null
# TOTEM协议事件（成员变更）
grep -E "TOTEM|membership|token|ringid" "$OUTDIR/corosync_journal.txt" > "$OUTDIR/corosync_totem_events.txt" 2>/dev/null

# ===== Pacemaker日志分析 =====
echo "[11/15] Pacemaker Logs"
cp /var/log/pacemaker/pacemaker.log* "$OUTDIR/" 2>/dev/null
journalctl -u pacemaker --since "90 days ago" > "$OUTDIR/pacemaker_journal.txt" 2>/dev/null

# ===== 资源迁移历史 =====
echo "[12/15] Resource Migration History"
grep -E "Moving|move|migrate|relocate" /var/log/pacemaker/pacemaker.log > "$OUTDIR/resource_migrations.txt" 2>/dev/null
grep -E "failover|failover|fail.count" /var/log/pacemaker/pacemaker.log > "$OUTDIR/failover_events.txt" 2>/dev/null

# ===== 配置的认证和通信密钥 =====
echo "[13/15] Authentication & Communication"
cat /etc/corosync/authkey > /dev/null 2>&1 && echo "authkey PRESENT" > "$OUTDIR/corosync_authkey_status.txt"
cat /etc/pacemaker/authkey > /dev/null 2>&1 && echo "authkey PRESENT" > "$OUTDIR/pacemaker_authkey_status.txt"
# 不复制实际密钥文件内容，仅记录存在性

# ===== DRBD集成状态 (如果存在) =====
echo "[14/15] DRBD Integration"
if command -v drbdadm > /dev/null 2>&1; then
    drbdadm status > "$OUTDIR/drbd_status.txt"
    cat /proc/drbd > "$OUTDIR/drbd_proc.txt" 2>/dev/null
    drbdsetup status --verbose --statistics > "$OUTDIR/drbd_setup_status.txt" 2>/dev/null
    # DRBD元数据
    drbdadm dump > "$OUTDIR/drbd_config_dump.txt" 2>/dev/null
fi

# ===== Cluster ACL & 用户 =====
echo "[15/15] Cluster ACL & Users"
pcs acl show > "$OUTDIR/pcs_acl.txt" 2>/dev/null
pcs user list > "$OUTDIR/pcs_users.txt" 2>/dev/null
hacluster_status=$(id hacluster 2>/dev/null)
echo "$hacluster_status" > "$OUTDIR/hacluster_user.txt"

echo "[*] Collection complete: $OUTDIR"
find "$OUTDIR" -type f -exec sha256sum {} \; > "$OUTDIR/hashes_sha256.txt"
```

### 3.3 脑裂（Split-Brain）取证检测

```bash
#!/bin/bash
# split_brain_detector.sh — HA脑裂取证检测

OUTDIR="./splitbrain_analysis_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Split-Brain Detection Analysis"

# 1. 检测VIP在多个节点同时存在（脑裂直接证据）
echo "[1/10] VIP Duplication Check"
pcs resource config 2>/dev/null | grep "ocf::heartbeat:IPaddr2" | grep -oP 'ip="?\K[^"]+' | while read vip; do
    [ -z "$vip" ] && continue
    echo "=== Checking VIP: $vip ==="
    # 在本地检查
    local_has=$(ip addr show | grep "$vip" && echo "YES" || echo "NO")
    echo "  Local: $local_has"
    # 在远程节点检查（需要SSH到各节点）
    for node in $(pcs status nodes 2>/dev/null | awk '{print $1}' | grep -v "^$"); do
        [ "$node" = "$(hostname)" ] && continue
        ssh -o ConnectTimeout=3 "$node" "ip addr show | grep '$vip'" 2>/dev/null && \
            echo "  WARNING: VIP $vip ALSO FOUND ON $node — SPLIT-BRAIN DETECTED!" >> "$OUTDIR/splitbrain_vip_conflicts.txt"
    done
done

# 2. Corosync双环状态检查（单环/同子网 = 高风险）
echo "[2/10] Corosync Ring Configuration Audit"
corosync-cmapctl 2>/dev/null | grep "nodelist.node" > "$OUTDIR/corosync_node_config.txt"
# 检查双环是否在不同子网
corosync-cmapctl 2>/dev/null | grep "totem.interface" | while read line; do
    echo "$line" >> "$OUTDIR/corosync_ring_config.txt"
done
# 从corosync.conf检查
grep -A5 "ringnumber\|bindnetaddr\|mcastaddr" /etc/corosync/corosync.conf > "$OUTDIR/corosync_ring_network.txt" 2>/dev/null
# 单环警告
ring_count=$(grep -c "ringnumber" /etc/corosync/corosync.conf 2>/dev/null || echo 0)
if [ "$ring_count" -lt 2 ]; then
    echo "WARNING: Single Corosync ring — no network redundancy for split-brain prevention" > "$OUTDIR/single_ring_warning.txt"
fi

# 3. Quorum机制检查
echo "[3/10] Quorum Mechanism Audit"
corosync-quorumtool -s > "$OUTDIR/quorum_detail.txt" 2>/dev/null
# 无Quorum策略 (ignore/freeze/suicide/stop)
no_quorum_policy=$(pcs property show no-quorum-policy 2>/dev/null | awk '{print $2}')
echo "no-quorum-policy = $no_quorum_policy" > "$OUTDIR/no_quorum_policy.txt"
if [ "$no_quorum_policy" = "ignore" ]; then
    echo "WARNING: no-quorum-policy=ignore — cluster continues without quorum, risk of split-brain!" >> "$OUTDIR/quorum_risk.txt"
fi
# 2节点集群风险（没有quorum的天然问题）
node_count=$(crm_node -l 2>/dev/null | wc -l)
if [ "$node_count" -eq 2 ]; then
    echo "WARNING: 2-node cluster — traditional quorum impossible, STONITH must be properly configured!" >> "$OUTDIR/quorum_risk.txt"
fi

# 4. STONITH状态检查
echo "[4/10] STONITH Status"
stonith_enabled=$(pcs property show stonith-enabled 2>/dev/null | awk '{print $2}')
echo "stonith-enabled = $stonith_enabled" > "$OUTDIR/stonith_status.txt"
if [ "$stonith_enabled" != "true" ]; then
    echo "CRITICAL: STONITH DISABLED — guaranteed split-brain on partition!" >> "$OUTDIR/stonith_risk.txt"
fi
# 检查STONITH设备拓扑
pcs stonith config 2>/dev/null > "$OUTDIR/stonith_config.txt"

# 5. 从日志检测脑裂历史事件
echo "[5/10] Split-Brain History from Logs"
# Pacemaker日志中的脑裂签名
grep -iE "split.brain|partition|UNCLEAN|fencing.*failed|stonith.*failed" \
    /var/log/pacemaker/pacemaker.log > "$OUTDIR/splitbrain_log_evidence.txt" 2>/dev/null
# Corosync日志中的成员变更
grep -E "TOTEM.*membership|left|joined|new membership" \
    /var/log/corosync/corosync.log > "$OUTDIR/totem_membership_changes.txt" 2>/dev/null

# 6. 文件系统双重挂载检测（脑裂时共享存储的危险状态）
echo "[6/10] Shared Filesystem Double-Mount Detection"
# 检查是否同一共享存储被两个节点同时挂载
# (需要跨节点检查，这里记录本地状态)
mount | grep -E "nfs|iscsi|drbd|gfs2|ocfs2" > "$OUTDIR/shared_mounts_local.txt"
df -h | grep -E "nfs|iscsi|drbd" > "$OUTDIR/shared_storage_usage.txt"

# 7. fencing事件时间线重建
echo "[7/10] Fencing Timeline"
grep -i "stonith\|fence" /var/log/pacemaker/pacemaker.log | \
    grep -E "request|execute|complete|success|fail|timeout" > "$OUTDIR/fencing_timeline.txt" 2>/dev/null

# 8. 时钟漂移检测（可能导致脑裂的底层原因）
echo "[8/10] Clock Drift Detection"
# 检查chronyd/ntpd同步状态
chronyc tracking > "$OUTDIR/chrony_tracking.txt" 2>/dev/null
ntpq -p > "$OUTDIR/ntpq_peers.txt" 2>/dev/null

# 9. CIB历史变更
echo "[9/10] CIB Change History"
# CIB sequence跟踪集群状态修改
ls -lt /var/lib/pacemaker/cib/cib-*.raw 2>/dev/null | head -20 > "$OUTDIR/cib_sequence_history.txt"
# 比较最近的CIB变更
latest_cib=$(ls -t /var/lib/pacemaker/cib/cib-*.raw 2>/dev/null | head -1)
if [ -n "$latest_cib" ]; then
    cp "$latest_cib" "$OUTDIR/latest_cib_raw.xml"
fi

# 10. 综合风险评估
echo "[10/10] Comprehensive Risk Assessment"
cat > "$OUTDIR/risk_assessment.txt" << EOF
Split-Brain Risk Assessment — $(date)
======================================
Node Count: $node_count
STONITH Enabled: $stonith_enabled
no-quorum-policy: $no_quorum_policy
Corosync Rings: $ring_count
Shared Storage: $(mount | grep -c "nfs\|drbd\|iscsi\|gfs2\|ocfs2")
EOF

echo "[*] Analysis complete: $OUTDIR"
```

### 3.4 STONITH/Fencing 取证分析

```python
#!/usr/bin/env python3
# stonith_forensic_analyzer.py — STONITH Fencing取证分析

import re
from datetime import datetime
from collections import defaultdict

class STONITHForensicAnalyzer:
    """STONITH Fencing事件取证分析器"""
    
    FENCE_PATTERNS = {
        'fence_request': re.compile(
            r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*?'
            r'(stonith|fence).*?(request|initiate).*?'
            r'node[= ]*(\S+)', re.I
        ),
        'fence_result': re.compile(
            r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*?'
            r'(stonith|fence).*?'
            r'(success|complete|fail|timeout|error).*?'
            r'node[= ]*(\S+)', re.I
        ),
        'fence_reason': re.compile(
            r'(no.heartbeat|token.timeout|monitor.fail|'
            r'stonith.timeout|corosync.*fail)',
            re.I
        ),
        'node_status_change': re.compile(
            r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*?'
            r'(online|offline|unclean|UNCLEAN|shutdown)',
            re.I
        ),
    }
    
    def __init__(self, pacemaker_log):
        self.log_path = pacemaker_log
        self.fence_events = []
        self.node_states = defaultdict(list)
    
    def parse_logs(self):
        """解析Pacemaker日志中的Fencing事件"""
        with open(self.log_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                # Fence请求
                m = self.FENCE_PATTERNS['fence_request'].search(line)
                if m:
                    self.fence_events.append({
                        'timestamp': m.group(1),
                        'type': 'FENCE_REQUEST',
                        'target_node': m.group(4),
                        'raw': line.strip()
                    })
                    continue
                
                # Fence结果
                m = self.FENCE_PATTERNS['fence_result'].search(line)
                if m:
                    self.fence_events.append({
                        'timestamp': m.group(1),
                        'type': 'FENCE_RESULT',
                        'result': m.group(3).lower(),
                        'target_node': m.group(4),
                        'raw': line.strip()
                    })
                    continue
                
                # 节点状态变更
                m = self.FENCE_PATTERNS['node_status_change'].search(line)
                if m:
                    state = m.group(2)
                    self.fence_events.append({
                        'timestamp': m.group(1),
                        'type': 'NODE_STATUS',
                        'state': state,
                        'raw': line.strip()
                    })
        
        return self.fence_events
    
    def detect_failed_fencing(self):
        """检测失败的Fencing（可能导致脑裂）"""
        failed = []
        fence_requests = {}
        
        for evt in self.fence_events:
            if evt['type'] == 'FENCE_REQUEST':
                node = evt['target_node']
                fence_requests[node] = {
                    'request_time': evt['timestamp'],
                    'result': None,
                    'result_time': None
                }
            
            elif evt['type'] == 'FENCE_RESULT':
                node = evt['target_node']
                if node in fence_requests:
                    fence_requests[node]['result'] = evt['result']
                    fence_requests[node]['result_time'] = evt['timestamp']
                    
                    if evt['result'] in ('fail', 'timeout', 'error'):
                        failed.append({
                            'node': node,
                            'request_time': fence_requests[node]['request_time'],
                            'result': evt['result'],
                            'result_time': evt['timestamp'],
                            'details': 'Fencing failed — risk of split-brain or hung cluster'
                        })
        
        return failed
    
    def build_fence_timeline(self):
        """构建Fencing事件时间线"""
        timeline = sorted(self.fence_events, key=lambda e: e['timestamp'])
        
        # 计算fencing响应时间
        requests = {}
        for evt in timeline:
            if evt['type'] == 'FENCE_REQUEST':
                requests[evt['target_node']] = evt['timestamp']
            elif evt['type'] == 'FENCE_RESULT':
                node = evt['target_node']
                if node in requests:
                    try:
                        req_ts = datetime.fromisoformat(requests[node])
                        res_ts = datetime.fromisoformat(evt['timestamp'])
                        delta = (res_ts - req_ts).total_seconds()
                        evt['response_time_seconds'] = delta
                    except:
                        pass
        
        return timeline
```

---

## 4. DRBD 分布式存储取证

### 4.1 DRBD证据模型

```
DRBD (Distributed Replicated Block Device) 状态机:
┌─────────────────────────────────────────────────────────┐
│  DRBD Role States:                                       │
│  ┌─────────┐     ┌─────────┐     ┌──────────┐          │
│  │ Primary │ ←→  │Secondary│     │ Unknown  │          │
│  │ (读写)  │     │ (只读/  │     │ (无连接)  │          │
│  │         │     │  复制)  │     │          │          │
│  └─────────┘     └─────────┘     └──────────┘          │
│                                                         │
│  DRBD Connection States:                                │
│  StandAlone → Disconnecting → Unconnected → Connecting  │
│  → Connected → SyncSource/SyncTarget → Connected        │
│                                                         │
│  DRBD Disk States:                                      │
│  Diskless → Attaching → Failed → Negotiating →          │
│  Consistent → Outdated → DUnknown → UpToDate            │
│                                                         │
│  取证危险连接状态:                                        │
│  StandAlone = 无对等连接 (可能脑裂后手动断开)            │
│  WFConnection = 等待连接 (节点失联)                      │
│  SplitBrain = 双方都自称Primary (数据分叉!)              │
└─────────────────────────────────────────────────────────┘
```

### 4.2 DRBD 取证命令

```bash
#!/bin/bash
# drbd_forensic_collect.sh — DRBD取证

OUTDIR="./drbd_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] DRBD Forensic Collection"

# 1. DRBD状态（核心证据）
echo "[1/8] DRBD Status"
cat /proc/drbd > "$OUTDIR/drbd_proc.txt"
drbdadm status all > "$OUTDIR/drbdadm_status.txt"
drbdsetup status --verbose --statistics > "$OUTDIR/drbdsetup_status_verbose.txt" 2>/dev/null

# 2. DRBD配置
echo "[2/8] DRBD Configuration"
drbdadm dump all > "$OUTDIR/drbdadm_dump.txt" 2>/dev/null
cat /etc/drbd.conf > "$OUTDIR/drbd_conf.txt" 2>/dev/null
find /etc/drbd.d -name "*.res" -exec cat {} \; > "$OUTDIR/drbd_resources.txt" 2>/dev/null

# 3. DRBD元数据（每个资源的metadata area）
echo "[3/8] DRBD Metadata"
for drbd_dev in $(ls /dev/drbd[0-9]* 2>/dev/null); do
    drbdadm dump-md $(basename $drbd_dev) > "$OUTDIR/metadata_$(basename $drbd_dev).txt" 2>/dev/null
done
# 元数据包含: 当前UUID, 对等UUID, 位图同步状态, 生成标识符(GI)

# 4. DRBD连接历史
echo "[4/8] DRBD Connection History"
dmesg | grep -i drbd > "$OUTDIR/dmesg_drbd.txt" 2>/dev/null
journalctl -u drbd --since "90 days ago" > "$OUTDIR/drbd_journal.txt" 2>/dev/null
grep -i drbd /var/log/syslog > "$OUTDIR/syslog_drbd.txt" 2>/dev/null
grep -i drbd /var/log/messages > "$OUTDIR/messages_drbd.txt" 2>/dev/null

# 5. DRBD脑裂检测
echo "[5/8] Split-Brain Detection"
drbdadm status all | grep -i "split.brain" > "$OUTDIR/splitbrain_current.txt" 2>/dev/null
# 从日志检测历史脑裂
grep -i "split.brain\|Split.Brain\|Both.*Primary" /var/log/syslog > "$OUTDIR/splitbrain_history.txt" 2>/dev/null

# 6. 同步状态记录
echo "[6/8] Sync State History"
grep -i "sync\|resync\|drbd.*state" /var/log/syslog > "$OUTDIR/drbd_sync_history.txt" 2>/dev/null
# 检查是否正在同步（不一致可能在同步过程中丢失）
cat /proc/drbd | grep -E "sync|Sync" > "$OUTDIR/drbd_sync_current.txt" 2>/dev/null

# 7. DRBD设备与LVM/文件系统映射
echo "[7/8] DRBD Device Mappings"
ls -la /dev/drbd/by-res/ > "$OUTDIR/drbd_by_res.txt" 2>/dev/null
ls -la /dev/drbd/by-disk/ > "$OUTDIR/drbd_by_disk.txt" 2>/dev/null
# 检查是否有文件系统直接在DRBD设备上
mount | grep drbd > "$OUTDIR/drbd_mounts.txt"
pvscan 2>/dev/null | grep drbd > "$OUTDIR/drbd_lvm_pv.txt"
vgs 2>/dev/null | grep drbd > "$OUTDIR/drbd_lvm_vg.txt"

# 8. 生成标识符 (Generation Identifier — 脑裂后决定数据方向的依据)
echo "[8/8] Generation Identifiers"
drbdadm status all | grep -E "cs:|ro:|ds:" > "$OUTDIR/drbd_roles_states.txt"
# GI比较: 脑裂后需要手动比较两端的GI来确定哪个节点数据更新

echo "[*] Collection complete: $OUTDIR"
```

---

## 5. 跨组件攻击链路追踪

```python
#!/usr/bin/env python3
# ha_cluster_attack_tracer.py — HA集群攻击链追踪

import re
from datetime import datetime
from collections import defaultdict

class HAClusterAttackTracer:
    """跨LVS→HA Proxy→Pacemaker→DRBD的攻击链追踪"""
    
    def __init__(self):
        self.events = []
        self.attack_chains = []
    
    def feed_lvs_events(self, ipvs_connections):
        """输入IPVS连接事件"""
        for conn in ipvs_connections:
            self.events.append({
                'layer': 'LVS',
                'timestamp': conn.get('timestamp'),
                'source': conn.get('from_ip'),
                'destination': conn.get('to_ip'),
                'details': f"{conn.get('from_ip')}:{conn.get('from_port')} → {conn.get('to_ip')}:{conn.get('to_port')} [{conn.get('state_name')}]"
            })
    
    def feed_keepalived_events(self, keepalived_logs):
        """输入Keepalived VIP切换事件"""
        for log in keepalived_logs:
            if 'VRRP_Instance' in log or 'Entering' in log:
                ts = self._extract_ts(log)
                self.events.append({
                    'layer': 'Keepalived',
                    'timestamp': ts,
                    'event': 'VIP_TRANSITION' if 'MASTER' in log or 'BACKUP' in log else 'UNKNOWN',
                    'details': log.strip()
                })
    
    def feed_pacemaker_events(self, pacemaker_events):
        """输入Pacemaker资源切换事件"""
        for evt in pacemaker_events:
            self.events.append({
                'layer': 'Pacemaker',
                'timestamp': evt.get('timestamp'),
                'event': evt.get('event_type', 'UNKNOWN'),
                'node': evt.get('node'),
                'details': evt.get('raw', '')
            })
    
    def feed_drbd_events(self, drbd_events):
        """输入DRBD状态变更事件"""
        for evt in drbd_events:
            self.events.append({
                'layer': 'DRBD',
                'timestamp': evt.get('timestamp'),
                'event': evt.get('state'),
                'details': str(evt)
            })
    
    def correlate(self, time_window_seconds=30):
        """关联多层的同步攻击事件"""
        self.events.sort(key=lambda e: str(e.get('timestamp', '')))
        
        clusters = []
        current_cluster = []
        last_ts = None
        
        for evt in self.events:
            ts_str = str(evt.get('timestamp', ''))
            if not ts_str:
                continue
            
            try:
                ts = datetime.fromisoformat(ts_str)
            except:
                continue
            
            if last_ts is None:
                current_cluster = [evt]
                last_ts = ts
            elif (ts - last_ts).total_seconds() <= time_window_seconds:
                current_cluster.append(evt)
            else:
                if len(current_cluster) >= 2:  # 至少2个层的事件
                    clusters.append(current_cluster)
                current_cluster = [evt]
                last_ts = ts
        
        if len(current_cluster) >= 2:
            clusters.append(current_cluster)
        
        self.attack_chains = clusters
        return clusters
    
    def detect_cascade_failure(self):
        """检测级联故障: DRBD Split → Pacemaker Fence → VIP迁移 → LVS连接中断"""
        cascade_pattern = ['DRBD', 'Pacemaker', 'Keepalived', 'LVS']
        cascades = []
        
        for cluster in self.attack_chains:
            layers_in_order = [e['layer'] for e in cluster]
            # 检查层是否按FAILURE顺序出现
            if len(set(layers_in_order)) >= 3:
                cascades.append({
                    'layers_affected': set(layers_in_order),
                    'events': len(cluster),
                    'timeline': [f"{e['layer']}: {e.get('event', 'N/A')}" for e in cluster]
                })
        
        return cascades
    
    def _extract_ts(self, line):
        m = re.search(r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})', line)
        return m.group(1) if m else None
```

---

## 6. 完整性总结

本指南覆盖四类高可用基础设施的深度取证：

1. **LVS (IPVS)** — 三种转发模式(NAT/DR/TUN)的取证差异、连接表实时dump与DDoS检测、DR模式ARP欺骗风险
2. **Heartbeat v1/v2** — authkeys集群密钥取证、ha.cf配置分析、CIB与CRM日志的回溯分析
3. **Pacemaker/Corosync** — 完整的15步取证采集、pe-input决策快照回放、脑裂综合检测(10维)、STONITH/Fencing事件时间线重建
4. **DRBD** — 连接/角色/磁盘三态机制、Generation Identifier脑裂仲裁、元数据dump与UUID追踪

**核心取证原则：**
- LVS连接表是实时的网络行为证据，NAT模式包含完整双向映射
- Corosync TOTEM成员变更日志是脑裂事件的精确时间锚点
- Pacemaker pe-input-*.bz2快照可用于事后回放集群决策过程
- DRBD的GI (Generation Identifier) 是脑裂后确定数据方向的唯一权威依据
- STONITH未启用的2节点集群 = 必然脑裂（只是时间问题）

> **相关指南**: [[服务器集群架构与负载均衡取证深度指南]] | [[Kubernetes与OpenShift深度取证指南]] | [[Docker Swarm、Mesos、OpenStack与科学计算集群深度取证指南]]
