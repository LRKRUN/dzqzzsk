# Docker Swarm、Mesos、OpenStack与科学计算集群深度取证指南

> 覆盖Docker Swarm Raft共识日志、Apache Mesos/Marathon、OpenStack私有云平台、SLURM/HTCondor科学计算集群的深度取证方法论。
> 2025-2026前沿：Swarm Secrets明文提取、Mesos内存取证、OpenStack安全组溯源、HPC作业调度的AI滥用检测。

---

## 1. Docker Swarm 深度取证

### 1.1 Swarm架构与证据分布

K8s指南覆盖了容器编排的整体取证框架，本节聚焦Swarm特有的Raft共识层和Secrets存储。

```
Swarm Manager Node 证据布局:
/var/lib/docker/swarm/
├── raft/
│   ├── snap-*.snap          ← Raft快照（集群状态快照，关键证据）
│   ├── wal-*.wal            ← Raft WAL日志（未提交的操作）
│   └── docker-state.json    ← 当前集群状态
├── certificates/
│   ├── swarm-node.crt       ← 节点TLS证书（含节点ID）
│   ├── swarm-root-ca.crt    ← Swarm内部CA根证书
│   └── swarm-node.key       ← 节点私钥
├── worker/
│   └── tasks/               ← 分配给该节点Worker的task定义
└── docker-state/            ← 引擎状态快照

Swarm Secrets (加密存储):
/var/lib/docker/swarm/secrets/
# 每个secret一个文件，AES-256-GCM加密
# 密钥存储在Raft日志中（需要Manager quorum解密）
```

### 1.2 Swarm Raft日志取证

Raft是Swarm Manager集群的共识协议。Raft日志记录了所有集群状态变更。

```bash
#!/bin/bash
# swarm_raft_forensic.sh — Swarm Raft日志取证

OUTDIR="./swarm_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Swarm Raft Forensic Collection"

# 1. 集群拓扑与成员资格
echo "[1/10] Cluster Topology"
docker node ls --format "{{json .}}" > "$OUTDIR/node_list.json"
docker node ls | while read line; do
    node_id=$(echo "$line" | awk '{print $1}')
    [ "$node_id" = "ID" ] && continue
    docker node inspect "$node_id" > "$OUTDIR/node_${node_id}_inspect.json"
done

# 2. Raft日志基本信息
echo "[2/10] Raft Log Summary"
docker system info | grep -A 20 "Swarm" > "$OUTDIR/swarm_info.txt"
# Raft日志路径
ls -la /var/lib/docker/swarm/raft/ > "$OUTDIR/raft_directory.txt"

# 3. Raft快照解析（snap文件）
echo "[3/10] Raft Snapshots"
for snap in /var/lib/docker/swarm/raft/snap-*.snap; do
    [ ! -f "$snap" ] && continue
    cp "$snap" "$OUTDIR/"
    # snap文件是protobuf格式，需要解析
    strings "$snap" | grep -E "(Service|Network|Config|Secret|Node)" > "$OUTDIR/$(basename $snap)_strings.txt"
done

# 4. Raft WAL日志
echo "[4/10] Raft WAL Logs"
for wal in /var/lib/docker/swarm/raft/wal-*.wal; do
    [ ! -f "$wal" ] && continue
    cp "$wal" "$OUTDIR/"
    # WAL: protobuf records，提取操作序列
    strings "$wal" > "$OUTDIR/$(basename $wal)_strings.txt"
done

# 5. 服务定义与历史
echo "[5/10] Service Definitions"
docker service ls --format "{{json .}}" > "$OUTDIR/service_list.json"
docker service ls --format "{{.ID}}" | while read svc_id; do
    [ -z "$svc_id" ] && continue
    docker service inspect "$svc_id" > "$OUTDIR/service_${svc_id}.json"
    docker service ps "$svc_id" --format "{{json .}}" > "$OUTDIR/service_${svc_id}_tasks.json"
    docker service logs "$svc_id" --tail 5000 > "$OUTDIR/service_${svc_id}_logs.txt" 2>/dev/null
done

# 6. Swarm Secrets（取证关键！）
echo "[6/10] Swarm Secrets"
docker secret ls --format "{{json .}}" > "$OUTDIR/secret_list.json"
docker secret ls --format "{{.ID}}" | while read secret_id; do
    [ -z "$secret_id" ] && continue
    docker secret inspect "$secret_id" > "$OUTDIR/secret_${secret_id}_inspect.json"
done
# Secrets在容器内挂载为/run/secrets/<name>，对运行中的容器可直接提取
docker ps --format "{{.ID}}" | while read cid; do
    [ -z "$cid" ] && continue
    cname=$(docker inspect "$cid" --format '{{.Name}}')
    docker exec "$cid" ls -la /run/secrets/ > "$OUTDIR/container_${cname}_secrets.txt" 2>/dev/null
done

# 7. 网络与Overlay
echo "[7/10] Swarm Networks"
docker network ls --filter driver=overlay --format "{{json .}}" > "$OUTDIR/overlay_networks.json"
docker network ls --filter driver=overlay --format "{{.ID}}" | while read net_id; do
    [ -z "$net_id" ] && continue
    docker network inspect "$net_id" > "$OUTDIR/network_${net_id}.json"
done

# 8. Config Objects
echo "[8/10] Swarm Configs"
docker config ls --format "{{json .}}" > "$OUTDIR/config_list.json"
docker config ls --format "{{.ID}}" | while read cfg_id; do
    [ -z "$cfg_id" ] && continue
    docker config inspect "$cfg_id" > "$OUTDIR/config_${cfg_id}.json"
done

# 9. Manager节点间通信
echo "[9/10] Manager Communication"
# 检查Manager Raft端口（2377）连接
ss -tunap | grep 2377 > "$OUTDIR/raft_connections.txt"
netstat -an | grep 2377 >> "$OUTDIR/raft_connections.txt"

# 10. Swarm锁定状态
echo "[10/10] Swarm Lock Status"
docker swarm unlock-key 2>/dev/null > "$OUTDIR/swarm_unlock_key.txt"
# 如果集群被lock，记录lock状态
docker node ls 2>&1 | grep -i "swarm is locked" >> "$OUTDIR/swarm_lock_status.txt"

echo "[*] Swarm forensic collection complete: $OUTDIR"
```

### 1.3 Swarm Raft快照深度分析

```python
#!/usr/bin/env python3
# swarm_raft_analyzer.py — Raft WAL/Snapshot取证解析器

import os
import re
import struct
import json
from collections import defaultdict

class SwarmRaftForensicAnalyzer:
    """Docker Swarm Raft日志取证分析"""
    
    # Raft protobuf message types
    MSG_TYPES = {
        0: 'MsgProp',       # Propose — 新提议
        1: 'MsgApp',        # AppendEntries
        2: 'MsgAppResp',    # AppendEntries Response
        3: 'MsgVote',       # RequestVote
        4: 'MsgVoteResp',   # RequestVote Response
        5: 'MsgSnap',       # InstallSnapshot
        6: 'MsgHeartbeat',  # Heartbeat
        7: 'MsgHeartbeatResp',
        8: 'MsgUnreachable',
        9: 'MsgSnapStatus',
        10: 'MsgCheckQuorum',
        11: 'MsgTransferLeader',
        12: 'MsgTimeoutNow',
    }
    
    def __init__(self, raft_dir='/var/lib/docker/swarm/raft'):
        self.raft_dir = raft_dir
        self.wal_entries = []
        self.snapshot_objects = []
    
    def extract_wal_entries(self):
        """从WAL文件中提取protobuf记录"""
        wal_files = sorted(
            [f for f in os.listdir(self.raft_dir) if f.endswith('.wal')]
        )
        
        for wal_file in wal_files:
            path = os.path.join(self.raft_dir, wal_file)
            with open(path, 'rb') as f:
                data = f.read()
            
            # WAL: [record_type:8B][length:8B][data:length][padding]
            offset = 0
            while offset < len(data) - 16:
                rec_type = struct.unpack_from('<Q', data, offset)[0]
                rec_len = struct.unpack_from('<Q', data, offset + 8)[0]
                offset += 16
                
                if offset + rec_len > len(data):
                    break
                
                rec_data = data[offset:offset + rec_len]
                offset += rec_len
                
                # 提取可读字符串
                strings_in_record = []
                for s in re.findall(b'[\x20-\x7e]{8,}', rec_data):
                    strings_in_record.append(s.decode('ascii', errors='ignore'))
                
                self.wal_entries.append({
                    'file': wal_file,
                    'record_type': rec_type,
                    'record_length': rec_len,
                    'offset': offset - rec_len - 16,
                    'extracted_strings': strings_in_record
                })
        
        return self.wal_entries
    
    def analyze_snapshot(self, snap_file):
        """分析Raft快照文件"""
        with open(snap_file, 'rb') as f:
            data = f.read()
        
        objects = {
            'services': [],
            'networks': [],
            'secrets': [],
            'configs': [],
            'nodes': [],
        }
        
        # 解析snap中protobuf编码的Swarm对象
        text = data.decode('latin-1', errors='ignore')
        
        for match in re.finditer(r'(docker/.*?)(?=\x00)', text):
            obj_path = match.group(1)
            for obj_type in objects:
                if obj_type in obj_path:
                    objects[obj_type].append(obj_path)
        
        # 提取密钥相关字符串
        secret_patterns = [
            re.compile(rb'(password|secret|key|token|pwd)[:=][^\x00]{3,100}'),
            re.compile(rb'[A-Za-z0-9+/]{32,}={0,2}'),  # base64
        ]
        
        found_credentials = []
        for pattern in secret_patterns:
            for match in pattern.finditer(data):
                found_credentials.append(match.group(0).decode('latin-1', errors='ignore'))
        
        return {
            'file': snap_file,
            'size': len(data),
            'objects': objects,
            'credential_strings': found_credentials[:50]  # 限制输出
        }
    
    def detect_manager_changes(self):
        """检测Manager节点变更（可能的安全事件）"""
        cluster_changes = []
        
        for entry in self.wal_entries:
            strings = entry['extracted_strings']
            for s in strings:
                if 'Manager' in s or 'manager' in s:
                    cluster_changes.append({
                        'file': entry['file'],
                        'offset': entry['offset'],
                        'event': s
                    })
                elif 'node' in s.lower() and ('join' in s.lower() or 'leave' in s.lower()):
                    cluster_changes.append({
                        'file': entry['file'],
                        'offset': entry['offset'],
                        'event': s
                    })
        
        return cluster_changes
    
    def build_swarm_timeline(self):
        """从Raft日志构建集群事件时间线"""
        timeline = []
        
        for entry in self.wal_entries:
            strings = entry['extracted_strings']
            
            # 检测操作类型
            for s in strings:
                event_type = None
                if 'Service' in s or 'service' in s:
                    if 'Create' in s: event_type = 'SERVICE_CREATE'
                    elif 'Update' in s: event_type = 'SERVICE_UPDATE'
                    elif 'Remove' in s: event_type = 'SERVICE_REMOVE'
                elif 'Secret' in s or 'secret' in s:
                    if 'Create' in s: event_type = 'SECRET_CREATE'
                    elif 'Remove' in s: event_type = 'SECRET_REMOVE'
                elif 'Node' in s and ('Join' in s or 'Leave' in s):
                    event_type = 'NODE_MEMBERSHIP_CHANGE'
                elif 'Network' in s:
                    event_type = 'NETWORK_CHANGE'
                
                if event_type:
                    timeline.append({
                        'file': entry['file'],
                        'offset': entry['offset'],
                        'event_type': event_type,
                        'detail': s
                    })
        
        return sorted(timeline, key=lambda e: (e['file'], e['offset']))
```

### 1.4 Swarm Secrets明文提取

Secrets是Swarm中安全性最高的存储机制，但存在以下取证获取路径：

```
Swarm Secrets取证路径:
┌──────────────────────────────────────────────────────┐
│ 路径1 (管理平面): Manager quorum + Raft日志            │
│ docker secret inspect <name>  → 仅元数据              │
│ 需要解密Raft WAL → 需Manager节点TLS密钥               │
├──────────────────────────────────────────────────────┤
│ 路径2 (数据平面): 运行中容器的/run/secrets/            │
│ docker exec <cid> cat /run/secrets/<name>              │
│ 容器运行时可直接读取挂载的secret文件                    │
│ 注意：容器停止后/run/secrets消失                       │
├──────────────────────────────────────────────────────┤
│ 路径3 (主机平面): Worker节点task目录                   │
│ /var/lib/docker/swarm/worker/tasks/<task-id>/         │
│ 包含task的完整定义（含secrets引用）                   │
│ 需要Manager解密后才能获取明文                          │
├──────────────────────────────────────────────────────┤
│ 路径4 (内存取证): Manager节点RAM dump                  │
│ Raft WAL在内存中可能包含已解密的数据                   │
│ Manager进程(dockerd)内存dump → strings检索secret内容   │
└──────────────────────────────────────────────────────┘
```

```bash
#!/bin/bash
# swarm_secret_extraction.sh — Secrets取证提取

OUTDIR="./swarm_secrets_extracted_$(date +%Y%m%d)"
mkdir -p "$OUTDIR"

echo "[*] Swarm Secrets Extraction"

# 方法1: 从运行中容器提取挂载的secrets
echo "[1/3] Extracting secrets from running containers"
docker ps --format "{{.ID}} {{.Names}}" | while read cid cname; do
    [ -z "$cid" ] && continue
    echo "  Container: $cname ($cid)"
    docker exec "$cid" find /run/secrets -type f 2>/dev/null | while read secret_file; do
        secret_name=$(basename "$secret_file")
        mkdir -p "$OUTDIR/containers/$cname"
        docker exec "$cid" cat "$secret_file" > "$OUTDIR/containers/${cname}/${secret_name}.txt" 2>/dev/null
        echo "    Extracted: $secret_name"
    done
done

# 方法2: 从容器overlay2文件系统提取
echo "[2/3] Extracting from overlay2 filesystem"
docker ps --format "{{.ID}} {{.Names}}" | while read cid cname; do
    [ -z "$cid" ] && continue
    # 获取容器的merged层路径
    merged_dir=$(docker inspect "$cid" --format '{{.GraphDriver.Data.MergedDir}}')
    if [ -d "$merged_dir/run/secrets" ]; then
        mkdir -p "$OUTDIR/overlay2/$cname"
        cp -r "$merged_dir/run/secrets/"* "$OUTDIR/overlay2/$cname/" 2>/dev/null
        echo "    $cname: copied from merged layer"
    fi
done

# 方法3: 检查停止容器的残留secrets
echo "[3/3] Checking stopped containers"
docker ps -a --filter "status=exited" --format "{{.ID}} {{.Names}}" | while read cid cname; do
    [ -z "$cid" ] && continue
    # 停止容器的merged层可能已被清理，但workdir可能还保留
    upper_dir=$(docker inspect "$cid" --format '{{.GraphDriver.Data.UpperDir}}' 2>/dev/null)
    if [ -n "$upper_dir" ] && [ -d "$upper_dir/run/secrets" ]; then
        mkdir -p "$OUTDIR/stopped/$cname"
        cp -r "$upper_dir/run/secrets/"* "$OUTDIR/stopped/$cname/" 2>/dev/null
    fi
done

echo "[*] Extraction complete: $OUTDIR"
```

---

## 2. Apache Mesos 与 Marathon 取证

### 2.1 Mesos架构与证据分布

```
Mesos Cluster 证据布局:
┌──────────────────────────────────────────────────┐
│  ZooKeeper Ensemble                                │
│  /mesos/  → Master选举、Framework注册、Slave状态   │
│  /marathon/ → 应用定义、实例状态、部署历史          │
├──────────────────────────────────────────────────┤
│  Mesos Master                                      │
│  /var/log/mesos/mesos-master.INFO                  │
│  /var/log/mesos/mesos-master.WARNING               │
│  /var/lib/mesos/ (持久化状态)                      │
│    ├── replicated_log/ (Master HA replicated log)  │
│    └── registry/ (agent状态注册表)                 │
├──────────────────────────────────────────────────┤
│  Mesos Agent (Slave)                               │
│  /var/log/mesos/mesos-slave.INFO                   │
│  /var/lib/mesos/slaves/<slave-id>/                 │
│    ├── frameworks/<framework-id>/executors/<exec>/ │
│    │   └── runs/<run-id>/                         │
│    │       ├── stdout / stderr (任务输出日志)       │
│    │       └── pids/ (进程/容器运行时信息)          │
│    └── meta/slaves/<id>/                           │
│        └── SlaveInfo + 资源分配状态                 │
├──────────────────────────────────────────────────┤
│  Marathon                                          │
│  /var/log/marathon/marathon.log                    │
│  /var/lib/marathon/store/ (持久化存储目录)         │
│    └── state.json (当前状态, 每event更新)          │
└──────────────────────────────────────────────────┘
```

### 2.2 Mesos/Marathon取证采集

```bash
#!/bin/bash
# mesos_forensic_collect.sh — Mesos/Marathon取证采集

OUTDIR="./mesos_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Mesos/Marathon Forensic Collection"

# 1. ZooKeeper核心状态（Mesos所有状态依赖ZK）
echo "[1/10] ZooKeeper State"
ZK_HOSTS=$(cat /etc/mesos/zk 2>/dev/null || echo "localhost:2181")
for zk_host in $(echo "$ZK_HOSTS" | tr ',' ' '); do
    host=$(echo "$zk_host" | cut -d: -f1)
    port=$(echo "$zk_host" | cut -d: -f2)
    echo "stat" | nc -w 5 "$host" "$port" > "$OUTDIR/zk_stat_${host}_${port}.txt" 2>/dev/null
    echo "dump" | nc -w 5 "$host" "$port" > "$OUTDIR/zk_dump_${host}_${port}.txt" 2>/dev/null
    echo "mntr" | nc -w 5 "$host" "$port" > "$OUTDIR/zk_mntr_${host}_${port}.txt" 2>/dev/null
done

# 2. Mesos Master状态
echo "[2/10] Mesos Master State"
curl -s http://localhost:5050/state.json > "$OUTDIR/master_state.json" 2>/dev/null
curl -s http://localhost:5050/state-summary > "$OUTDIR/master_state_summary.json" 2>/dev/null
curl -s http://localhost:5050/registrar\(1\)/registry > "$OUTDIR/master_registry.json" 2>/dev/null
curl -s http://localhost:5050/tasks > "$OUTDIR/master_tasks.json" 2>/dev/null
curl -s http://localhost:5050/frameworks > "$OUTDIR/master_frameworks.json" 2>/dev/null
curl -s http://localhost:5050/maintenance/schedule > "$OUTDIR/master_maintenance.json" 2>/dev/null
curl -s http://localhost:5050/machine/down > "$OUTDIR/master_machine_down.json" 2>/dev/null

# 3. Mesos Agent状态（每个Agent节点）
echo "[3/10] Mesos Agent State"
curl -s http://localhost:5051/state.json > "$OUTDIR/agent_state.json" 2>/dev/null
curl -s http://localhost:5051/monitor/statistics > "$OUTDIR/agent_statistics.json" 2>/dev/null
curl -s http://localhost:5051/containers > "$OUTDIR/agent_containers.json" 2>/dev/null
# 列举所有执行器
find /var/lib/mesos/slaves -name "stdout" -o -name "stderr" | while read f; do
    rel_path=$(dirname "$f")
    cp "$f" "$OUTDIR/agent_output_$(echo $rel_path | tr '/' '_').txt" 2>/dev/null
done

# 4. Mesos日志
echo "[4/10] Mesos Logs"
cp /var/log/mesos/mesos-master.* "$OUTDIR/" 2>/dev/null
cp /var/log/mesos/mesos-slave.* "$OUTDIR/" 2>/dev/null
journalctl -u mesos-master --since "90 days ago" > "$OUTDIR/mesos_master_journal.txt" 2>/dev/null
journalctl -u mesos-slave --since "90 days ago" > "$OUTDIR/mesos_slave_journal.txt" 2>/dev/null

# 5. Marathon状态与应用
echo "[5/10] Marathon State"
curl -s http://localhost:8080/v2/apps > "$OUTDIR/marathon_apps.json" 2>/dev/null
curl -s http://localhost:8080/v2/deployments > "$OUTDIR/marathon_deployments.json" 2>/dev/null
curl -s http://localhost:8080/v2/groups > "$OUTDIR/marathon_groups.json" 2>/dev/null
curl -s http://localhost:8080/v2/tasks > "$OUTDIR/marathon_tasks.json" 2>/dev/null
curl -s http://localhost:8080/v2/queue > "$OUTDIR/marathon_queue.json" 2>/dev/null
curl -s http://localhost:8080/v2/events > "$OUTDIR/marathon_events.txt" 2>/dev/null &
sleep 5; kill %1 2>/dev/null  # 订阅5秒事件流

# 6. Marathon日志
echo "[6/10] Marathon Logs"
cp /var/log/marathon/marathon.log "$OUTDIR/" 2>/dev/null
journalctl -u marathon --since "90 days ago" > "$OUTDIR/marathon_journal.txt" 2>/dev/null

# 7. Marathon持久化存储（state.json）
echo "[7/10] Marathon State Backup"
[ -f /var/lib/marathon/store/state.json ] && cp /var/lib/marathon/store/state.json "$OUTDIR/marathon_state.json"

# 8. Mesos replicated log
echo "[8/10] Mesos Replicated Log"
find /var/lib/mesos/replicated_log -type f -exec cp {} "$OUTDIR/replicated_log/" \; 2>/dev/null

# 9. Mesos agent工作目录（容器运行时状态）
echo "[9/10] Agent Work Directories"
find /var/lib/mesos/slaves -maxdepth 5 -type d | head -500 > "$OUTDIR/agent_directory_tree.txt"
# 采集容器元数据
find /var/lib/mesos/slaves -name "executor.info" -exec cat {} \; > "$OUTDIR/executor_infos.txt" 2>/dev/null

# 10. 配置与认证
echo "[10/10] Configuration & Auth"
cat /etc/mesos/* > "$OUTDIR/mesos_config_all.txt" 2>/dev/null
cat /etc/mesos-slave/* > "$OUTDIR/mesos_slave_config_all.txt" 2>/dev/null
cat /etc/default/mesos* > "$OUTDIR/mesos_defaults.txt" 2>/dev/null
cat /etc/marathon/conf/* > "$OUTDIR/marathon_config_all.txt" 2>/dev/null
# Mesos ACL
curl -s http://localhost:5050/acls > "$OUTDIR/master_acls.json" 2>/dev/null
curl -s http://localhost:5050/roles > "$OUTDIR/master_roles.json" 2>/dev/null

echo "[*] Collection complete: $OUTDIR"
find "$OUTDIR" -type f -exec sha256sum {} \; > "$OUTDIR/hashes_sha256.txt"
```

### 2.3 Mesos Marathon ZooKeeper取证

```bash
#!/bin/bash
# zk_mesos_forensic.sh — ZooKeeper Mesos/Marathon取证

ZK_HOST="${1:-localhost:2181}"
OUTDIR="./zk_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

# 连接ZK Shell批量导出
zkCli_cmd() {
    echo "$1" | zkCli.sh -server "$ZK_HOST" 2>/dev/null | grep -v "^Connecting\|^WatchedEvent\|^WATCHER\|^$"
}

# 1. 导出Mesos ZNode树
echo "[1/5] Mesos ZK tree"
zkCli_cmd "ls /mesos" > "$OUTDIR/zk_mesos_root.txt"
for zn in master state json_reducers log_replicas; do
    zkCli_cmd "get /mesos/$zn" > "$OUTDIR/zk_mesos_${zn}.txt" 2>/dev/null
done

# 2. Mesos Master选举信息
echo "[2/5] Mesos Master election"
zkCli_cmd "ls /mesos/master" > "$OUTDIR/zk_mesos_master.txt"

# 3. Marathon ZNode树
echo "[3/5] Marathon ZK tree"
zkCli_cmd "ls /marathon" > "$OUTDIR/zk_marathon_root.txt"
for zn in state leader; do
    zkCli_cmd "get /marathon/$zn" > "$OUTDIR/zk_marathon_${zn}.txt" 2>/dev/null
done

# 4. Leader历史
echo "[4/5] Marathon leader"
zkCli_cmd "get /marathon/leader" > "$OUTDIR/zk_marathon_leader.txt"

# 5. Framework注册状态
echo "[5/5] Framework registration"
zkCli_cmd "ls /mesos/frameworks" > "$OUTDIR/zk_frameworks.txt" 2>/dev/null

echo "[*] ZK forensic complete: $OUTDIR"
```

---

## 3. OpenStack 私有云取证

### 3.1 OpenStack架构与各组件证据分布

```
OpenStack 核心组件取证矩阵:
┌──────────────┬──────────────────────────┬──────────────────────────┐
│   组件       │       证据源             │        取证命令           │
├──────────────┼──────────────────────────┼──────────────────────────┤
│ Keystone     │ /var/log/keystone/       │ openstack user list       │
│ (身份认证)   │ keystone.log             │ openstack token issue     │
│              │ Keystone数据库(MySQL)    │ openstack role assignment │
│              │ Fernet Key目录           │   list                   │
├──────────────┼──────────────────────────┼──────────────────────────┤
│ Nova         │ /var/log/nova/           │ openstack server list     │
│ (计算)       │ nova-compute.log         │ openstack hypervisor list │
│              │ nova-api.log             │ openstack console log show│
│              │ Nova数据库               │ nova-manage cell_v2 list  │
│              │ /var/lib/nova/instances/ │ nova migration-list       │
├──────────────┼──────────────────────────┼──────────────────────────┤
│ Neutron      │ /var/log/neutron/        │ openstack network list    │
│ (网络)       │ server.log               │ openstack security group  │
│              │ /var/lib/neutron/dhcp/   │   rule list              │
│              │ Linux Bridge/OVS配置     │ openstack port list       │
│              │ Neutron数据库            │ openstack router list     │
├──────────────┼──────────────────────────┼──────────────────────────┤
│ Glance       │ /var/log/glance/         │ openstack image list      │
│ (镜像)       │ Glance数据库             │ openstack image show <id> │
│              │ /var/lib/glance/images/  │ glance image-download <id>│
├──────────────┼──────────────────────────┼──────────────────────────┤
│ Cinder       │ /var/log/cinder/         │ openstack volume list     │
│ (块存储)     │ Cinder数据库             │ openstack volume snapshot │
│              │ /var/lib/cinder/         │   list                   │
│              │ LVM/iSCSI/NFS后端        │ cinder backup-list        │
├──────────────┼──────────────────────────┼──────────────────────────┤
│ Swift        │ /var/log/swift/          │ openstack container list  │
│ (对象存储)   │ /srv/node/<disk>/        │ swift stat <container>    │
│              │ account/container/object │ swift list <container>    │
│              │ ring文件与builder文件    │ swift download <cont> <obj>│
└──────────────┴──────────────────────────┴──────────────────────────┘
```

### 3.2 OpenStack 综合取证采集

```bash
#!/bin/bash
# openstack_forensic_collect.sh — OpenStack全栈取证采集

OUTDIR="./openstack_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] OpenStack Forensic Collection"

# ===== Keystone: 身份认证取证 =====
echo "[1/12] Keystone Identity Forensics"
openstack user list --long > "$OUTDIR/keystone_users.txt" 2>/dev/null
openstack project list --long > "$OUTDIR/keystone_projects.txt" 2>/dev/null
openstack role list > "$OUTDIR/keystone_roles.txt" 2>/dev/null
openstack role assignment list --names > "$OUTDIR/keystone_role_assignments.txt" 2>/dev/null
openstack endpoint list > "$OUTDIR/keystone_endpoints.txt" 2>/dev/null
openstack service list > "$OUTDIR/keystone_services.txt" 2>/dev/null
openstack application credential list > "$OUTDIR/keystone_app_credentials.txt" 2>/dev/null
openstack token issue > "$OUTDIR/keystone_token_issue.txt" 2>/dev/null
# Fernet密钥（加密所有token）
find /etc/keystone/fernet-keys -type f -exec ls -la {} \; > "$OUTDIR/keystone_fernet_keys.txt"

# ===== Nova: 计算资源取证 =====
echo "[2/12] Nova Compute Forensics"
openstack server list --all-projects --long > "$OUTDIR/nova_servers.txt"
openstack hypervisor list --long > "$OUTDIR/nova_hypervisors.txt"
openstack hypervisor stats show > "$OUTDIR/nova_hypervisor_stats.txt"
openstack flavor list > "$OUTDIR/nova_flavors.txt"
openstack keypair list > "$OUTDIR/nova_keypairs.txt"
openstack aggregate list > "$OUTDIR/nova_aggregates.txt"
openstack availability zone list > "$OUTDIR/nova_az.txt"
openstack server migration list --all-projects > "$OUTDIR/nova_migrations.txt" 2>/dev/null

# Nova实例详细信息（每个VM）
openstack server list --all-projects -f value -c ID | while read server_id; do
    [ -z "$server_id" ] && continue
    openstack server show "$server_id" > "$OUTDIR/nova_server_${server_id}.txt" 2>/dev/null
    openstack console log show "$server_id" > "$OUTDIR/nova_console_${server_id}.log" 2>/dev/null
done

# ===== Neutron: 网络取证 =====
echo "[3/12] Neutron Network Forensics"
openstack network list --long > "$OUTDIR/neutron_networks.txt"
openstack subnet list --long > "$OUTDIR/neutron_subnets.txt"
openstack port list --long > "$OUTDIR/neutron_ports.txt"
openstack router list > "$OUTDIR/neutron_routers.txt"
openstack floating ip list --long > "$OUTDIR/neutron_floating_ips.txt"
openstack security group list --all-projects > "$OUTDIR/neutron_secgroups.txt"
openstack security group rule list --all-projects > "$OUTDIR/neutron_secgroup_rules.txt"
openstack network agent list > "$OUTDIR/neutron_agents.txt"

# 安全组规则详细分析（每个安全组）
openstack security group list --all-projects -f value -c ID | while read sg_id; do
    [ -z "$sg_id" ] && continue
    openstack security group show "$sg_id" > "$OUTDIR/neutron_secgroup_${sg_id}.txt" 2>/dev/null
done

# 检测危险安全组规则（0.0.0.0/0所有端口开放）
echo "=== DANGEROUS SECURITY GROUP RULES ===" > "$OUTDIR/neutron_dangerous_rules.txt"
openstack security group rule list --all-projects -f json 2>/dev/null | \
    python3 -c "
import json, sys
data = json.load(sys.stdin)
for rule in data:
    ip = rule.get('IP Range', '')
    port = rule.get('Port Range', '')
    if ip == '0.0.0.0/0' and (port == '' or '-1:-1' in str(port) or '1:65535' in str(port)):
        print(f\"DANGER: SG={rule['Security Group']}, IP={ip}, Port={port}, Proto={rule.get('IP Protocol')}, Dir={rule.get('Direction')}\")
" >> "$OUTDIR/neutron_dangerous_rules.txt"

# ===== Glance: 镜像取证 =====
echo "[4/12] Glance Image Forensics"
openstack image list --long > "$OUTDIR/glance_images.txt"
openstack image list --long -f value -c ID | while read img_id; do
    [ -z "$img_id" ] && continue
    openstack image show "$img_id" > "$OUTDIR/glance_image_${img_id}.txt" 2>/dev/null
done

# ===== Cinder: 块存储取证 =====
echo "[5/12] Cinder Volume Forensics"
openstack volume list --all-projects --long > "$OUTDIR/cinder_volumes.txt"
openstack volume snapshot list --all-projects --long > "$OUTDIR/cinder_snapshots.txt"
openstack volume backup list --all-projects --long > "$OUTDIR/cinder_backups.txt" 2>/dev/null
openstack volume transfer request list --all-projects > "$OUTDIR/cinder_transfers.txt" 2>/dev/null
openstack consistency group list > "$OUTDIR/cinder_consistency_groups.txt" 2>/dev/null

# Cinder后端LVM状态
vgs > "$OUTDIR/cinder_vgs.txt" 2>/dev/null
lvs > "$OUTDIR/cinder_lvs.txt" 2>/dev/null

# ===== Swift: 对象存储取证 =====
echo "[6/12] Swift Object Forensics"
openstack container list --long > "$OUTDIR/swift_containers.txt"
openstack container list -f value -c Name | while read container; do
    [ -z "$container" ] && continue
    openstack object list "$container" --long > "$OUTDIR/swift_objects_${container}.txt" 2>/dev/null
    swift stat "$container" > "$OUTDIR/swift_stat_${container}.txt" 2>/dev/null
done

# ===== 日志系统 =====
echo "[7/12] OpenStack Log Collection"
for svc in keystone nova neutron glance cinder swift heat ceilometer; do
    [ -d "/var/log/$svc" ] && cp -r "/var/log/$svc" "$OUTDIR/logs_$svc/"
    journalctl -u "openstack-${svc}*" --since "30 days ago" > "$OUTDIR/journal_${svc}.txt" 2>/dev/null
    journalctl -u "${svc}-*" --since "30 days ago" > "$OUTDIR/journal_${svc}_alt.txt" 2>/dev/null
done
# Apache日志（API端点）
cp /var/log/apache2/*.log "$OUTDIR/logs_apache/" 2>/dev/null
cp /var/log/httpd/*.log "$OUTDIR/logs_httpd/" 2>/dev/null

# ===== 数据库（如果需要深度分析）=====
echo "[8/12] Databases (schema dump only)"
for db in keystone nova neutron glance cinder heat; do
    mysqldump --no-data "$db" > "$OUTDIR/db_${db}_schema.sql" 2>/dev/null
    # 仅导出用户/项目/角色等关键表
    case $db in
        keystone)
            mysql -e "SELECT * FROM keystone.user" --batch > "$OUTDIR/db_keystone_users.tsv" 2>/dev/null
            mysql -e "SELECT * FROM keystone.assignment" --batch > "$OUTDIR/db_keystone_assignments.tsv" 2>/dev/null
            mysql -e "SELECT * FROM keystone.token" --batch > "$OUTDIR/db_keystone_tokens.tsv" 2>/dev/null
            ;;
        nova)
            mysql -e "SELECT uuid,hostname,host,power_state,created_at,updated_at FROM nova.instances" --batch > "$OUTDIR/db_nova_instances.tsv" 2>/dev/null
            mysql -e "SELECT * FROM nova.migrations" --batch > "$OUTDIR/db_nova_migrations.tsv" 2>/dev/null
            ;;
        neutron)
            mysql -e "SELECT * FROM neutron.securitygrouprules" --batch > "$OUTDIR/db_neutron_secgrouprules.tsv" 2>/dev/null
            mysql -e "SELECT * FROM neutron.securitygroups" --batch > "$OUTDIR/db_neutron_secgroups.tsv" 2>/dev/null
            ;;
    esac
done

# ===== 配置文件 =====
echo "[9/12] Configuration Files"
for svc in keystone nova neutron glance cinder swift heat; do
    find "/etc/$svc" -type f -exec cp {} "$OUTDIR/config_$svc/" \; 2>/dev/null
done

# ===== RabbitMQ 消息队列 =====
echo "[10/12] RabbitMQ State"
rabbitmqctl list_queues name messages > "$OUTDIR/rabbitmq_queues.txt" 2>/dev/null
rabbitmqctl list_connections > "$OUTDIR/rabbitmq_connections.txt" 2>/dev/null
rabbitmqctl list_exchanges > "$OUTDIR/rabbitmq_exchanges.txt" 2>/dev/null
rabbitmqctl cluster_status > "$OUTDIR/rabbitmq_cluster_status.txt" 2>/dev/null

# ===== var/lib/nova/instances VM磁盘位置 =====
echo "[11/12] Nova Instance Disk Locations"
find /var/lib/nova/instances -type d -maxdepth 2 > "$OUTDIR/nova_instance_dirs.txt"
ls -laR /var/lib/nova/instances/ > "$OUTDIR/nova_instances_tree.txt" 2>/dev/null

# ===== Cell与Placement =====
echo "[12/12] Cell & Placement"
nova-manage cell_v2 list_cells > "$OUTDIR/nova_cells.txt" 2>/dev/null
openstack resource provider list > "$OUTDIR/placement_providers.txt" 2>/dev/null
openstack allocation list --all-projects > "$OUTDIR/placement_allocations.txt" 2>/dev/null

echo "[*] Collection complete: $OUTDIR"
find "$OUTDIR" -type f -exec sha256sum {} \; > "$OUTDIR/hashes_sha256.txt"
```

### 3.3 OpenStack 攻击取证分析

```python
#!/usr/bin/env python3
# openstack_attack_tracer.py — OpenStack攻击行为分析

import json
import re
from datetime import datetime
from collections import Counter, defaultdict

class OpenStackAttackTracer:
    """从OpenStack日志重建攻击链"""
    
    def __init__(self):
        self.events = []
        self.iocs = []
    
    def load_keystone_logs(self, log_path):
        """解析Keystone认证日志"""
        events = []
        with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                # Keystone认证事件
                if 'authenticate' in line.lower() or 'token' in line.lower():
                    ts = self._extract_timestamp(line)
                    user = self._extract_field(line, 'user', r'user[=:]\s*(\S+)')
                    ip = self._extract_field(line, 'ip', r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
                    status = 'SUCCESS' if '200' in line or 'success' in line.lower() else 'FAILURE'
                    
                    events.append({
                        'timestamp': ts,
                        'service': 'keystone',
                        'user': user,
                        'source_ip': ip,
                        'status': status,
                        'raw': line.strip()
                    })
        return events
    
    def load_nova_logs(self, log_path):
        """解析Nova操作日志"""
        events = []
        nova_actions = {
            'create': re.compile(r'create.*?instance|instance.*?create', re.I),
            'delete': re.compile(r'delete.*?instance|instance.*?delete|terminate', re.I),
            'migrate': re.compile(r'migrate|live.migrat', re.I),
            'resize': re.compile(r'resize', re.I),
            'snapshot': re.compile(r'snapshot|createImage', re.I),
            'shelve': re.compile(r'shelve|unshelve', re.I),
            'rescue': re.compile(r'rescue|unrescue', re.I),
            'rebuild': re.compile(r'rebuild', re.I),
        }
        
        with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                ts = self._extract_timestamp(line)
                for action, pattern in nova_actions.items():
                    if pattern.search(line):
                        events.append({
                            'timestamp': ts,
                            'service': 'nova',
                            'action': action,
                            'instance': self._extract_field(line, 'instance', r'instance[=: ]+(\S+)'),
                            'user': self._extract_field(line, 'user', r'user[=:]\s*(\S+)'),
                            'raw': line.strip()
                        })
                        break
        return events
    
    def _extract_timestamp(self, line):
        """提取时间戳"""
        patterns = [
            r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)',
            r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})',
        ]
        for p in patterns:
            m = re.search(p, line)
            if m:
                return m.group(1)
        return None
    
    def _extract_field(self, line, field_name, pattern):
        m = re.search(pattern, line)
        return m.group(1) if m else None
    
    def detect_anomalous_operations(self, events):
        """检测异常操作"""
        anomalies = []
        
        # 1. 短时间内大量删除实例
        delete_events = [e for e in events if e.get('action') == 'delete']
        delete_timestamps = [e['timestamp'] for e in delete_events if e['timestamp']]
        if len(delete_timestamps) >= 5:
            anomalies.append({
                'type': 'MASS_DELETION',
                'count': len(delete_timestamps),
                'details': f'{len(delete_timestamps)} instances deleted — possible ransomware/shutdown attack'
            })
        
        # 2. 认证失败后短时间内的成功操作
        auth_events = sorted(
            [e for e in events if e['service'] == 'keystone'],
            key=lambda e: e.get('timestamp', '')
        )
        failures = [e for e in auth_events if e.get('status') == 'FAILURE']
        successes = [e for e in auth_events if e.get('status') == 'SUCCESS']
        
        if len(failures) >= 10:
            anomalies.append({
                'type': 'BRUTE_FORCE_ATTEMPT',
                'count': len(failures),
                'source_ips': list(set(e.get('source_ip') for e in failures if e.get('source_ip'))),
                'details': f'{len(failures)} failed authentications — possible credential brute-force'
            })
        
        # 3. 从异常IP登录
        known_ips = set()  # 日常使用的IP（需要基线学习）
        for e in auth_events:
            ip = e.get('source_ip')
            if ip and ip not in known_ips and len(known_ips) > 10:
                anomalies.append({
                    'type': 'NEW_SOURCE_IP',
                    'ip': ip,
                    'user': e.get('user'),
                    'timestamp': e.get('timestamp')
                })
        
        return anomalies
    
    def trace_security_group_changes(self, neutron_log_path):
        """追踪安全组变更"""
        changes = []
        with open(neutron_log_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if 'security_group' in line.lower():
                    if any(kw in line.lower() for kw in ['create', 'delete', 'update', 'rule']):
                        changes.append({
                            'timestamp': self._extract_timestamp(line),
                            'raw': line.strip()
                        })
        return changes
```

---

## 4. 科学计算集群取证（SLURM/HTCondor）

### 4.1 科学计算集群证据矩阵

```
HPC集群取证模型:
┌──────────────────────────────────────────────────────────┐
│                  Head Node (管理节点)                      │
│  ┌────────────────────┐  ┌────────────────────────────┐  │
│  │ SLURM:              │  │ HTCondor:                  │  │
│  │ slurmctld (控制器)  │  │ condor_master (主进程)     │  │
│  │ slurmdbd (数据库)   │  │ condor_collector (采集器)  │  │
│  │ sacct (作业统计)    │  │ condor_negotiator (协商)   │  │
│  │ scontrol (作业控制) │  │ condor_schedd (调度器)     │  │
│  │ 日志:               │  │ 日志:                      │  │
│  │ /var/log/slurm/     │  │ /var/log/condor/           │  │
│  │ slurmctld.log       │  │ CollectorLog, SchedLog,   │  │
│  │ slurmd.log          │  │ NegotiatorLog, MasterLog   │  │
│  └────────────────────┘  └────────────────────────────┘  │
│  ┌─────────────────────────────────────────────────┐     │
│  │ 共享存储: /home, /opt/software, /scratch          │     │
│  │ 取证关键: .bash_history, module load,             │     │
│  │ 作业脚本(.sbatch/.submit), 输出文件               │     │
│  └─────────────────────────────────────────────────┘     │
├──────────────────────────────────────────────────────────┤
│              Compute Nodes (计算节点 × N)                  │
│  ┌────────────────────┐  ┌────────────────────────────┐  │
│  │ slurmd (SLURM守护) │  │ condor_startd (HTCondor)   │  │
│  │ /var/log/slurm/    │  │ /var/log/condor/           │  │
│  │ slurmd.log          │  │ StartLog, StarterLog      │  │
│  │ /tmp/slurm_<jobid>/│  │ /var/lib/condor/execute/   │  │
│  │ (作业工作目录)     │  │ (sandbox目录含代码/数据)   │  │
│  └────────────────────┘  └────────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
```

### 4.2 SLURM 取证采集

```bash
#!/bin/bash
# slurm_forensic_collect.sh — SLURM HPC取证采集

OUTDIR="./slurm_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] SLURM Forensic Collection"

# 1. 作业统计（sacct — 核心证据源）
echo "[1/12] Job Accounting"
sacct -a -P --starttime=$(date -d '365 days ago' +%Y-%m-%d) \
    --format=jobid,jobname,user,account,partition,state,submit,start,end,elapsed,nnodes,ncpus,node_list,exitcode,workdir \
    > "$OUTDIR/sacct_all_jobs.csv"

# 2. 当前队列与挂起作业
echo "[2/12] Current Queue"
squeue -a -o "%all" > "$OUTDIR/squeue_all.txt"
squeue -a --json > "$OUTDIR/squeue_all.json" 2>/dev/null

# 3. 分区配置
echo "[3/12] Partition Configuration"
sinfo -a -o "%all" > "$OUTDIR/sinfo_partitions.txt"
sinfo -a --json > "$OUTDIR/sinfo_partitions.json" 2>/dev/null
scontrol show partitions > "$OUTDIR/scontrol_partitions.txt"

# 4. 节点状态
echo "[4/12] Node Status"
scontrol show nodes > "$OUTDIR/scontrol_nodes.txt"
sinfo -N -a -o "%N %t %c %m %e %a %D" > "$OUTDIR/node_status.txt"

# 5. 单个作业详细信息（最近N个作业）
echo "[5/12] Job Details"
sacct -a -P --starttime=$(date -d '90 days ago' +%Y-%m-%d) --noheader \
    --format=jobid | head -500 | while read jobid; do
    [ -z "$jobid" ] && continue
    scontrol show job "$jobid" > "$OUTDIR/job_${jobid}.txt" 2>/dev/null
    sacct -j "$jobid" -P --format=all > "$OUTDIR/job_${jobid}_sacct.csv" 2>/dev/null
done

# 6. 用户列表与配额
echo "[6/12] Users & Associations"
sacctmgr list associations --parsable2 > "$OUTDIR/sacctmgr_associations.csv"
sacctmgr list users --parsable2 > "$OUTDIR/sacctmgr_users.csv"
sacctmgr list accounts --parsable2 > "$OUTDIR/sacctmgr_accounts.csv"
sacctmgr list qos --parsable2 > "$OUTDIR/sacctmgr_qos.csv" 2>/dev/null

# 7. SLURM日志
echo "[7/12] SLURM Logs"
cp /var/log/slurm/slurmctld.log* "$OUTDIR/" 2>/dev/null
cp /var/log/slurm/slurmdbd.log* "$OUTDIR/" 2>/dev/null
journalctl -u slurmctld --since "90 days ago" > "$OUTDIR/slurmctld_journal.txt" 2>/dev/null
journalctl -u slurmdbd --since "90 days ago" > "$OUTDIR/slurmdbd_journal.txt" 2>/dev/null

# 8. SLURM配置
echo "[8/12] SLURM Configuration"
cp /etc/slurm/slurm.conf "$OUTDIR/slurm.conf" 2>/dev/null
cp /etc/slurm/slurmdbd.conf "$OUTDIR/slurmdbd.conf" 2>/dev/null
find /etc/slurm -name "*.conf" -exec cp {} "$OUTDIR/" \;

# 9. 作业脚本与输出（从共享存储）
echo "[9/12] Job Scripts & Output"
# 典型SLURM输出位置
find /home -name "slurm-*.out" -mtime -30 -exec cp {} "$OUTDIR/job_outputs/" \; 2>/dev/null
find /home -name "*.sbatch" -o -name "*.sh" | while read f; do
    if head -5 "$f" | grep -q "SBATCH"; then
        cp "$f" "$OUTDIR/job_scripts/"
    fi
done 2>/dev/null

# 10. 已删除作业的残留痕迹
echo "[10/12] Deleted Job Artifacts"
find /tmp -name "slurm_*" -type d -exec ls -laR {} \; > "$OUTDIR/tmp_slurm_dirs.txt" 2>/dev/null
find /scratch -name "slurm-*" -type f -exec file {} \; > "$OUTDIR/scratch_slurm_files.txt" 2>/dev/null

# 11. 用户模块加载记录
echo "[11/12] Module Load History"
find /home -name ".bash_history" -exec grep -h "module" {} \; | sort | uniq -c | sort -rn > "$OUTDIR/module_load_frequency.txt"
# Lmod/Environment Modules的日志
[ -f /var/log/lmod/lmod.log ] && cp /var/log/lmod/lmod.log "$OUTDIR/" 2>/dev/null

# 12. SLURM REST API状态（如果启用）
echo "[12/12] SLURM REST API"
curl -s http://localhost:6820/slurm/v0.0.36/jobs > "$OUTDIR/slurm_rest_jobs.json" 2>/dev/null
curl -s http://localhost:6820/slurm/v0.0.36/nodes > "$OUTDIR/slurm_rest_nodes.json" 2>/dev/null
curl -s http://localhost:6820/slurm/v0.0.36/partitions > "$OUTDIR/slurm_rest_partitions.json" 2>/dev/null

echo "[*] Collection complete: $OUTDIR"
```

### 4.3 SLURM 取证分析脚本

```python
#!/usr/bin/env python3
# slurm_forensic_analyzer.py — SLURM HPC取证分析器

import csv
import re
from datetime import datetime, timedelta
from collections import Counter, defaultdict

class SLURMForensicAnalyzer:
    """SLURM作业调度器取证分析"""
    
    def __init__(self, sacct_csv_path):
        self.sacct_csv = sacct_csv_path
        self.jobs = []
        self.anomalies = []
    
    def load_sacct(self):
        """加载sacct导出的CSV"""
        with open(self.sacct_csv, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                self.jobs.append(row)
        return len(self.jobs)
    
    def find_anomalous_jobs(self):
        """检测异常作业"""
        
        # 1. 超高CPU/GPU利用率作业（加密货币挖矿特征）
        for job in self.jobs:
            ncpus = int(job.get('ncpus', 0) or 0)
            elapsed = job.get('elapsed', '00:00:00')
            node_list = job.get('node_list', '')
            
            # GPU作业 = 可能的挖矿
            if 'gpu' in str(job.get('partition', '')).lower() and ncpus >= 4:
                elapsed_secs = self._parse_elapsed(elapsed)
                if elapsed_secs and elapsed_secs > 86400:  # 超过24小时
                    self.anomalies.append({
                        'type': 'LONG_GPU_JOB',
                        'severity': 'MEDIUM',
                        'jobid': job.get('jobid'),
                        'user': job.get('user'),
                        'partition': job.get('partition'),
                        'elapsed': elapsed,
                        'details': f'GPU job running {elapsed} — possible cryptomining'
                    })
        
        # 2. 用户短时间提交大量作业
        user_submits = defaultdict(list)
        for job in self.jobs:
            submit_ts = job.get('submit')
            if submit_ts and submit_ts != 'Unknown':
                user = job.get('user', 'unknown')
                user_submits[user].append(submit_ts)
        
        for user, timestamps in user_submits.items():
            if len(timestamps) >= 50:
                try:
                    sorted_ts = sorted(timestamps)
                    first = datetime.fromisoformat(sorted_ts[0])
                    last = datetime.fromisoformat(sorted_ts[-1])
                    window = (last - first).total_seconds()
                    if window > 0:
                        rate = len(timestamps) / (window / 3600)  # jobs/hour
                        if rate > 100:  # 100 jobs/hour
                            self.anomalies.append({
                                'type': 'HIGH_SUBMIT_RATE',
                                'severity': 'HIGH',
                                'user': user,
                                'count': len(timestamps),
                                'rate_per_hour': round(rate, 1),
                                'details': f'{len(timestamps)} jobs in {window/3600:.1f}h ({rate:.0f}/hr) — possible automated attack'
                            })
                except:
                    pass
        
        # 3. 异常退出码的作业
        exit_codes = Counter(job.get('exitcode', '') for job in self.jobs)
        for code, count in exit_codes.items():
            if code and code not in ('0:0', '0', ''):
                if count >= 10:
                    self.anomalies.append({
                        'type': 'ABNORMAL_EXIT_MASS',
                        'severity': 'LOW',
                        'exit_code': code,
                        'count': count,
                        'details': f'{count} jobs exited with code {code}'
                    })
        
        # 4. 检测作业中的敏感命令
        for job in self.jobs:
            workdir = job.get('workdir', '')
            if any(kw in workdir.lower() for kw in ['/root', '/etc', '/var', 'crack', 'exploit', 'miner']):
                self.anomalies.append({
                    'type': 'SUSPICIOUS_WORKDIR',
                    'severity': 'HIGH',
                    'jobid': job.get('jobid'),
                    'user': job.get('user'),
                    'workdir': workdir
                })
        
        return self.anomalies
    
    def trace_user_activity(self, username):
        """追踪特定用户的作业历史"""
        user_jobs = [j for j in self.jobs if j.get('user') == username]
        
        # 按时间排序的作业时间线
        timeline = sorted(
            [j for j in user_jobs if j.get('submit') and j['submit'] != 'Unknown'],
            key=lambda j: j.get('submit', '')
        )
        
        # 资源使用统计
        total_cpu_hours = 0
        for job in user_jobs:
            ncpus = int(job.get('ncpus', 0) or 0)
            elapsed = self._parse_elapsed(job.get('elapsed', '00:00:00'))
            if elapsed:
                total_cpu_hours += ncpus * (elapsed / 3600)
        
        return {
            'username': username,
            'total_jobs': len(user_jobs),
            'successful': len([j for j in user_jobs if j.get('exitcode') == '0:0']),
            'failed': len([j for j in user_jobs if j.get('exitcode') not in ('0:0', '')]),
            'total_cpu_hours': round(total_cpu_hours, 1),
            'partitions_used': list(set(j.get('partition') for j in user_jobs)),
            'nodes_used': list(set(j.get('node_list') for j in user_jobs))[:20],
            'timeline': [{'jobid': j['jobid'], 'submit': j.get('submit'), 
                         'partition': j.get('partition'), 'exitcode': j.get('exitcode')} 
                         for j in timeline[-50:]]
        }
    
    def detect_cryptomining_pattern(self):
        """检测加密货币挖矿模式"""
        mining_indicators = []
        
        # 特征：GPU分区 + 高CPU核数 + 长时间运行 + 特定用户名/作业名
        mining_keywords = ['miner', 'xmrig', 'ethminer', 't-rex', 'phoenix', 'lol', 'nbminer']
        
        for job in self.jobs:
            jobname = (job.get('jobname', '') or '').lower()
            partition = (job.get('partition', '') or '').lower()
            
            # 匹配挖矿软件名
            for kw in mining_keywords:
                if kw in jobname:
                    mining_indicators.append({
                        'jobid': job.get('jobid'),
                        'user': job.get('user'),
                        'jobname': jobname,
                        'partition': partition,
                        'match': kw
                    })
            
            # GPU分区 + 超过100% CPU利用率
            if 'gpu' in partition:
                ncpus = int(job.get('ncpus', 0) or 0)
                if ncpus >= 8:
                    mining_indicators.append({
                        'jobid': job.get('jobid'),
                        'user': job.get('user'),
                        'ncpus': ncpus,
                        'partition': partition,
                        'match': 'GPU_HIGH_CPU_PATTERN'
                    })
        
        return mining_indicators
    
    def _parse_elapsed(self, elapsed_str):
        """解析SLURM elapsed时间格式"""
        if not elapsed_str or elapsed_str == 'Unknown':
            return None
        
        parts = elapsed_str.split(':')
        if len(parts) == 2:  # MM:SS
            return int(parts[0]) * 60 + int(parts[1].split('.')[0])
        elif len(parts) == 3:  # HH:MM:SS or D-HH:MM:SS
            if '-' in parts[0]:  # D-HH
                days, hours = parts[0].split('-')
                return int(days) * 86400 + int(hours) * 3600 + int(parts[1]) * 60 + int(parts[2].split('.')[0])
            else:  # HH:MM:SS
                return int(parts[0]) * 3600 + int(parts[1]) * 60 + int(parts[2].split('.')[0])
        return None
```

### 4.4 HTCondor 取证

```bash
#!/bin/bash
# htcondor_forensic_collect.sh — HTCondor取证采集

OUTDIR="./htcondor_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] HTCondor Forensic Collection"

# 1. Pool状态（所有节点）
echo "[1/10] Pool Status"
condor_status -any > "$OUTDIR/condor_status_any.txt"
condor_status -autoformat Name State Activity LoadAvg Memory TotalCPUs > "$OUTDIR/condor_status_summary.txt"
condor_status -json > "$OUTDIR/condor_status.json" 2>/dev/null
condor_status -submitters > "$OUTDIR/condor_submitters.txt"

# 2. 作业队列（当前和历史）
echo "[2/10] Job Queue"
condor_q -all -af:j ClusterId ProcId Owner Cmd Args JobStatus SubmitTime RemoteHost > "$OUTDIR/condor_q_all.txt"
condor_q -all -json > "$OUTDIR/condor_q.json" 2>/dev/null
# 历史作业（如果启用condor_history）
condor_history -all -limit 5000 -af:j ClusterId ProcId Owner Cmd Args JobStatus SubmitTime CompletionDate RemoteHost > "$OUTDIR/condor_history.txt" 2>/dev/null

# 3. 收集器（Collector）状态
echo "[3/10] Collector State"
condor_status -collector -af Name Machine > "$OUTDIR/collector_info.txt"
condor_status -schedd -af Name Machine > "$OUTDIR/schedd_info.txt"

# 4. HTCondor日志
echo "[4/10] HTCondor Logs"
for logfile in /var/log/condor/CollectorLog /var/log/condor/SchedLog \
               /var/log/condor/NegotiatorLog /var/log/condor/MasterLog \
               /var/log/condor/StartLog /var/log/condor/StarterLog; do
    [ -f "$logfile" ] && cp "$logfile" "$OUTDIR/$(basename $logfile)"
done
journalctl -u condor --since "90 days ago" > "$OUTDIR/condor_journal.txt" 2>/dev/null

# 5. HTCondor配置
echo "[5/10] Configuration"
condor_config_val -dump > "$OUTDIR/condor_config_dump.txt"
cat /etc/condor/condor_config > "$OUTDIR/condor_config.txt" 2>/dev/null
find /etc/condor/config.d -name "*.config" -exec cat {} \; > "$OUTDIR/condor_config_d.txt" 2>/dev/null

# 6. 执行节点sandbox目录
echo "[6/10] Execute Sandbox"
find /var/lib/condor/execute -type f -name "*.out" -o -name "*.err" | while read f; do
    cp "$f" "$OUTDIR/sandbox_outputs/"
done 2>/dev/null
find /var/lib/condor/spool -type f | head -500 > "$OUTDIR/spool_directory.txt"

# 7. 用户提交记录
echo "[7/10] User Submit History"
find /home -name "*.submit" -o -name "*.sub" | while read f; do
    cp "$f" "$OUTDIR/submit_files/"
done 2>/dev/null

# 8. HTCondor安全（认证/授权）
echo "[8/10] Security Configuration"
condor_config_val SEC_DEFAULT_AUTHENTICATION > "$OUTDIR/auth_method.txt" 2>/dev/null
condor_config_val ALLOW_WRITE > "$OUTDIR/allow_write.txt" 2>/dev/null
condor_config_val DENY_WRITE > "$OUTDIR/deny_write.txt" 2>/dev/null
condor_config_val SEC_* > "$OUTDIR/security_config.txt" 2>/dev/null

# 9. 资源使用统计
echo "[9/10] Resource Usage"
condor_userprio -allusers > "$OUTDIR/user_priorities.txt"
condor_userprio -all -af Name Priority ResourcesUsed WeightedResourcesUsed > "$OUTDIR/user_usage.txt"

# 10. 检查点/Checkpoint残留（恢复数据）
echo "[10/10] Checkpoint Files"
find /var/lib/condor -name "*.ckpt" -o -name "*.chkp" -exec file {} \; > "$OUTDIR/checkpoint_files.txt" 2>/dev/null

echo "[*] Collection complete: $OUTDIR"
find "$OUTDIR" -type f -exec sha256sum {} \; > "$OUTDIR/hashes_sha256.txt"
```

---

## 5. 跨平台集群取证工具矩阵

| 工具 | 适用平台 | 关键功能 |
|------|---------|---------|
| `docker node inspect` | Swarm | 节点+Manager Raft状态 |
| `sacct` / `scontrol` | SLURM | 作业历史/集群状态 |
| `condor_q` / `condor_history` | HTCondor | 作业队列/历史 |
| `openstack` CLI | OpenStack | 全栈资源查询 |
| `zkCli.sh` | Mesos/Marathon | ZK状态导出 |
| `zkCli.sh` / `etcdctl` | 通用分布式协调 | ZK/etcd取证 |
| `rabbitmqctl` | OpenStack | 消息队列审计 |

---

## 6. 完整性总结

本指南覆盖四大类分布式基础设施的取证方法：
1. **Docker Swarm** — Raft日志与快照的protobuf解析、Secrets多种提取路径、集群成员变更追踪
2. **Apache Mesos/Marathon** — ZK状态树导出、Master/Agent REST API、replicated log取证、任务sandbox残留
3. **OpenStack** — Keystone/Nova/Neutron/Glance/Cinder/Swift全组件取证、危险安全组规则自动检测、Nova实例操作回溯
4. **科学计算集群(SLURM/HTCondor)** — 作业调度历史取证、加密货币挖矿检测、异常提交模式识别

> **相关指南**: [[Kubernetes与OpenShift深度取证指南]] | [[Docker注册表与镜像深度取证指南]] | [[LVS、HA集群与高可用深度取证指南]] | [[大数据平台Hadoop与Spark取证深度指南]]
