# Docker与容器取证固定深度指南

## 1. 容器取证模型

### 1.1 容器证据全景图

```
容器环境取证层次:

L4 — 编排层 (Orchestration)
├── K8s / K3s / OpenShift / Docker Swarm
├── etcd: 集群状态/所有K8s对象 → 关键证据!
├── kube-apiserver审计日志
├── Deployment/Pod/Service历史版本 (revisionHistoryLimit)
└── RBAC: RoleBinding/ClusterRoleBinding

L3 — 容器引擎层 (Container Engine)
├── Docker / containerd / Podman / CRI-O
├── 容器列表: docker ps -a → 所有容器(含已停止)
├── 镜像列表: docker images → 所有镜像+tag
├── 网络: docker network ls → 跨容器通信
├── 卷: docker volume ls → 持久化存储
└── 守护进程日志: dockerd / containerd log

L2 — 容器层 (Container Runtime)
├── 文件系统层: 多写时复制层叠加 (Overlay2/aufs/btrfs)
├── 进程: 隔离但共享内核
├── 网络: veth pair → bridge → iptables NAT
├── 日志: docker logs → stdout/stderr
└── 资源限制: cgroups / namespace

L1 — 宿主层 (Host OS)
├── Docker数据目录: /var/lib/docker/
├── /var/lib/docker/overlay2/ → 所有层数据
├── /var/lib/docker/containers/ → 容器配置+mounts
├── /var/lib/docker/image/ → 镜像层元数据
├── /var/lib/docker/volumes/ → 命名卷数据
└── Host syslog: dockerd启动/停止/配置变更
```

### 1.2 写时复制(CoW)与层模型

```
Overlay2 文件系统取证:

镜像 = 多个只读层堆叠 + 一个读写层
├── LowerDir: 所有镜像层 (read-only)
│   ├── layer1: base image (ubuntu:22.04)
│   ├── layer2: RUN apt install nginx
│   ├── layer3: COPY webapp /var/www/html
│   └── layerN: ...
├── UpperDir: 容器读写层 (container-specific)
│   └── 容器运行期间的所有文件修改
├── MergedDir: 合并视图 (容器看到的/)
│   └── LowerDir + UpperDir的叠加结果
└── WorkDir: OverlayFS工作目录

取证含义:
- docker export → 仅获取MergedDir (合并视图)
- docker commit + save → 获取所有层的完整历史
- docker diff → 仅显示UpperDir的变更

docker diff结果解读:
A = Added (新增)    → 攻击者上传的文件
C = Changed (修改)  → 被篡改的系统文件
D = Deleted (删除)  → 攻击者删除的日志/证据
```

## 2. 容器证据固定方法

### 2.1 commit vs export 双轨策略

```bash
#!/bin/bash
# docker_forensic_acquisition.sh — Docker取证完整采集

CASE_ID="CASE-2025-001"
OUTPUT="/mnt/evidence/$CASE_ID/containers"
mkdir -p "$OUTPUT"

# === 1. 环境信息采集 ===
echo "[1/8] 环境信息..."
docker version > "$OUTPUT/docker_version.txt"
docker info > "$OUTPUT/docker_info.txt"
docker system df -v > "$OUTPUT/docker_disk_usage.txt"

# === 2. 全量清单 ===
echo "[2/8] 容器/镜像/网络/卷清单..."
docker ps -a --no-trunc > "$OUTPUT/container_list.txt"
docker images --no-trunc > "$OUTPUT/image_list.txt"
docker network ls --no-trunc > "$OUTPUT/network_list.txt"
docker volume ls > "$OUTPUT/volume_list.txt"

# === 3. 容器详情 ===
echo "[3/8] 容器inspect..."
for container in $(docker ps -aq); do
    name=$(docker inspect --format='{{.Name}}' "$container" | sed 's/^\///')
    mkdir -p "$OUTPUT/containers/$name"
    
    # 完整inspect (JSON)
    docker inspect "$container" > "$OUTPUT/containers/$name/inspect.json"
    
    # 运行时配置 (提取关键字段)
    docker inspect --format='
        Name: {{.Name}}
        Image: {{.Config.Image}}
        Created: {{.Created}}
        State: {{.State.Status}}
        Privileged: {{.HostConfig.Privileged}}
        CapAdd: {{.HostConfig.CapAdd}}
        NetworkMode: {{.HostConfig.NetworkMode}}
        PidMode: {{.HostConfig.PidMode}}
        Volumes: {{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}
        PortBindings: {{range $k,$v := .NetworkSettings.Ports}}{{$k}}->{{(index $v 0).HostPort}} {{end}}
    ' "$container" > "$OUTPUT/containers/$name/config_summary.txt"
    
    # 日志采集
    docker logs "$container" --timestamps > "$OUTPUT/containers/$name/logs.txt" 2>&1
    
    # 运行时进程
    docker top "$container" > "$OUTPUT/containers/$name/processes.txt" 2>/dev/null
    
    # 容器内文件变更 (diff)
    docker diff "$container" > "$OUTPUT/containers/$name/diff.txt"
done

# === 4. 镜像保存 (commit + save, 保留层历史) ===
echo "[4/8] 镜像保存 (有层历史)..."
for container in $(docker ps -aq); do
    name=$(docker inspect --format='{{.Name}}' "$container" | sed 's/^\///')
    
    # Commit: 容器当前状态 → 新镜像 (保留层历史)
    docker commit "$container" "forensic/${name}:${CASE_ID}"
    
    # Save: 导出所有层为tar
    docker save "forensic/${name}:${CASE_ID}" \
        > "$OUTPUT/containers/$name/image_layered.tar"
    
    # 校验
    sha256sum "$OUTPUT/containers/$name/image_layered.tar" \
        >> "$OUTPUT/containers/$name/hashes.sha256"
done

# === 5. 文件系统导出 (export, 扁平文件系统) ===
echo "[5/8] 文件系统导出 (扁平)..."
for container in $(docker ps -aq); do
    name=$(docker inspect --format='{{.Name}}' "$container" | sed 's/^\///')
    
    docker export "$container" > "$OUTPUT/containers/$name/filesystem_flat.tar"
    sha256sum "$OUTPUT/containers/$name/filesystem_flat.tar" \
        >> "$OUTPUT/containers/$name/hashes.sha256"
done

# === 6. 网络配置 ===
echo "[6/8] 网络配置..."
docker network inspect $(docker network ls -q) > "$OUTPUT/networks.json"
# iptables规则 (容器网络层)
iptables -t nat -L DOCKER -n -v > "$OUTPUT/iptables_docker_nat.txt"
iptables -L DOCKER -n -v > "$OUTPUT/iptables_docker_filter.txt"

# === 7. 卷数据 ===
echo "[7/8] 卷数据采集..."
for vol in $(docker volume ls -q); do
    mountpoint=$(docker volume inspect "$vol" --format '{{.Mountpoint}}')
    tar czf "$OUTPUT/volumes/${vol}.tar.gz" -C "$mountpoint" .
    sha256sum "$OUTPUT/volumes/${vol}.tar.gz" >> "$OUTPUT/volumes/hashes.sha256"
done

# === 8. Docker守护进程日志 ===
echo "[8/8] 守护进程日志..."
journalctl -u docker --no-pager > "$OUTPUT/dockerd_journal.log" 2>/dev/null
```

### 2.2 离线容器取证 (无Docker守护进程)

```bash
# === Docker离线取证 (从磁盘镜像) ===

# 1. 定位Docker数据目录
# 默认: /var/lib/docker/
# Kali/自定义: /data/docker/

# 2. overlay2目录结构
# /var/lib/docker/overlay2/<layer-id>/diff/  → 每层的实际文件
# /var/lib/docker/overlay2/<layer-id>/link   → 短名称ID
# /var/lib/docker/image/overlay2/layerdb/    → 层的链式关系

# 3. 使用 docker-explorer 离线分析
pip install docker-explorer
# 从磁盘镜像中提取容器信息
de.py extract -d /mnt/forensic/var/lib/docker/ \
    -o ./extracted/

# 4. 手动重建容器文件系统
# overlay2 merged目录结构:
# /var/lib/docker/overlay2/<container-id>/merged/
# 直接rsync/cp该目录 = 容器完整文件系统

# 5. 容器配置
# /var/lib/docker/containers/<container-id>/config.v2.json
# → 完整的运行时配置 (env/cmd/mounts/network/privileges)

# 6. 容器日志 (JSON格式)
# /var/lib/docker/containers/<container-id>/<container-id>-json.log
```

### 2.3 容器逃逸检测

```python
"""
容器逃逸取证检查 — 危险配置自动识别
"""
import json
import os

class ContainerEscapeDetector:
    """检测容器逃逸风险配置"""
    
    ESCAPE_INDICATORS = [
        # (条件, 风险等级, 说明)
        ('HostConfig.Privileged == True', 'CRITICAL', 
         '特权容器 → 等效root全部能力, 几乎肯定可逃逸'),
        ('HostConfig.CapAdd contains "SYS_ADMIN"', 'CRITICAL',
         'SYS_ADMIN权能 → 可挂载/mount namespace操作'),
        ('HostConfig.CapAdd contains "SYS_PTRACE"', 'HIGH',
         'SYS_PTRACE → 可ptrace宿主进程, 内存注入'),
        ('HostConfig.CapAdd contains "NET_ADMIN"', 'MEDIUM',
         'NET_ADMIN → 可操作iptables/网络设备'),
        ('HostConfig.PidMode == "host"', 'HIGH',
         '共享宿主PID namespace → 可见所有进程, 可ptrace'),
        ('HostConfig.NetworkMode == "host"', 'HIGH',
         '共享宿主网络 → 可监听宿主端口/劫持网络'),
        ('mounts contain /var/run/docker.sock', 'CRITICAL',
         '挂载Docker Socket → 可通过API创建特权容器逃逸'),
        ('mounts contain "/" (rootfs)', 'CRITICAL',
         '挂载宿主机根目录 → 直接读写宿主所有文件'),
        ('mounts contain "/etc" or "/var/log" (rw)', 'HIGH',
         '挂载关键系统目录, 可写 → 持久化/日志清除'),
        ('Config.Env contains "PASSWORD|SECRET|KEY|TOKEN"', 'MEDIUM',
         '环境变量暴露凭据'),
    ]
    
    def analyze_container(self, inspect_json_path: str) -> list:
        """分析单个容器的逃逸风险"""
        with open(inspect_json_path) as f:
            config = json.load(f)
        
        findings = []
        
        # 特权模式
        if config[0]['HostConfig'].get('Privileged'):
            findings.append({'level': 'CRITICAL', 
                           'finding': 'Privileged mode enabled'})
        
        # 危险权能
        caps = config[0]['HostConfig'].get('CapAdd', [])
        dangerous = ['SYS_ADMIN', 'SYS_PTRACE', 'NET_ADMIN', 'SYS_MODULE']
        for cap in caps:
            if cap in dangerous:
                findings.append({'level': 'CRITICAL' if cap == 'SYS_ADMIN' else 'HIGH',
                               'finding': f'Dangerous capability: {cap}'})
        
        # 共享namespace
        if config[0]['HostConfig'].get('PidMode') == 'host':
            findings.append({'level': 'HIGH', 
                           'finding': 'PID namespace: host (shared)'})
        
        # Docker socket挂载
        for mount in config[0].get('Mounts', []):
            if 'docker.sock' in mount.get('Source', ''):
                findings.append({'level': 'CRITICAL',
                               'finding': 'Docker socket mounted inside container!'})
            if mount.get('Source') == '/' and not mount.get('ReadOnly', True):
                findings.append({'level': 'CRITICAL',
                               'finding': f"Host rootfs mounted at {mount['Destination']}"})
        
        # 环境变量凭据
        env_vars = config[0]['Config'].get('Env', [])
        for env in env_vars:
            if any(kw in env.upper() for kw in ['PASSWORD', 'SECRET', 'TOKEN', 'KEY']):
                findings.append({'level': 'MEDIUM',
                               'finding': f'Credential in env: {env.split("=")[0]}'})
        
        return findings

# 批量检测所有容器
detector = ContainerEscapeDetector()
# 分析docker inspect输出
for container_file in glob('*/inspect.json'):
    findings = detector.analyze_container(container_file)
    if findings:
        print(f"\n[!] {container_file}:")
        for f in findings:
            print(f"  [{f['level']}] {f['finding']}")
```

## 3. K8s取证

### 3.1 K8s证据采集

```bash
#!/bin/bash
# k8s_forensic_acquisition.sh

OUTPUT="/mnt/evidence/k8s"
mkdir -p "$OUTPUT"

# === 1. 集群状态快照 ===
kubectl get all --all-namespaces -o yaml > "$OUTPUT/all_resources.yaml"
kubectl get nodes -o wide > "$OUTPUT/nodes.txt"
kubectl get namespaces > "$OUTPUT/namespaces.txt"

# === 2. 所有Pod详情 ===
for ns in $(kubectl get ns -o jsonpath='{.items[*].metadata.name}'); do
    mkdir -p "$OUTPUT/namespaces/$ns"
    
    # Pod列表
    kubectl -n $ns get pods -o wide > "$OUTPUT/namespaces/$ns/pods.txt"
    
    # 每个Pod的详细配置
    for pod in $(kubectl -n $ns get pods -o jsonpath='{.items[*].metadata.name}'); do
        kubectl -n $ns get pod $pod -o yaml > "$OUTPUT/namespaces/$ns/pod_${pod}.yaml"
        kubectl -n $ns logs $pod --all-containers --timestamps \
            > "$OUTPUT/namespaces/$ns/logs_${pod}.txt" 2>&1
    done
    
    # Deployment/StatefulSet/DaemonSet
    kubectl -n $ns get deploy,sts,ds -o yaml > "$OUTPUT/namespaces/$ns/workloads.yaml"
    
    # Services/Ingress
    kubectl -n $ns get svc,ing -o yaml > "$OUTPUT/namespaces/$ns/networking.yaml"
    
    # ConfigMap/Secret (小心处理!)
    kubectl -n $ns get cm -o yaml > "$OUTPUT/namespaces/$ns/configmaps.yaml"
    kubectl -n $ns get secret -o yaml > "$OUTPUT/namespaces/$ns/secrets_redacted.yaml"
done

# === 3. RBAC ===
kubectl get clusterroles,clusterrolebindings -o yaml > "$OUTPUT/rbac_cluster.yaml"
kubectl get roles,rolebindings --all-namespaces -o yaml > "$OUTPUT/rbac_namespaced.yaml"

# === 4. etcd数据 (最关键!) ===
# etcd = K8s的"at-rest"数据库 → 所有资源的状态
# 需要etcdctl或直接访问etcd pod
ETCD_POD=$(kubectl -n kube-system get pods -l component=etcd \
    -o jsonpath='{.items[0].metadata.name}')
kubectl -n kube-system exec $ETCD_POD -- etcdctl snapshot save /tmp/etcd_snapshot.db
kubectl -n kube-system cp $ETCD_POD:/tmp/etcd_snapshot.db "$OUTPUT/etcd_snapshot.db"

# === 5. 审计日志 ===
# 审计日志路径取决于K8s部署方式
# kubeadm: /var/log/kubernetes/kube-apiserver-audit.log
# managed: 通过cloud provider日志服务
cp /var/log/kubernetes/kube-apiserver-audit.log "$OUTPUT/" 2>/dev/null

# === 6. 节点级Docker取证 ===
# 在每个Node上:
# docker ps -a → 所有容器(含K8s系统容器)
# 关键kube-system容器:
#   - etcd
#   - kube-apiserver
#   - kube-controller-manager
#   - kube-scheduler
#   - coredns
#   - 网络插件 (Calico/Flannel/Cilium)
```

## 4. 层分析工具

### 4.1 dive — 交互式层检查

```bash
# 安装
go install github.com/wagoodman/dive@latest

# 交互式探索每个层的文件变更
dive forensic/nginx-compromised:case-001

# CI模式 (无交互, 输出JSON)
dive forensic/nginx-compromised:case-001 --ci --json dive_report.json

# 关注: 可疑的新增文件/修改的系统二进制/异常大小层

# === container-diff — 镜像对比 ===
# Google出品, 对比两个镜像的差异
container-diff diff \
    daemon://nginx:latest \
    daemon://forensic/nginx-compromised:case-001 \
    --type=file --type=apt --type=history \
    --json > image_diff_report.json

# 输出:
# - 新增/删除/修改的文件完整列表
# - 包管理器的安装/卸载历史
# - 镜像构建历史变更

# === Trivy — 漏洞/密钥扫描 ===
trivy image forensic/nginx-compromised:case-001 \
    --scanners vuln,secret \
    --format json -o trivy_report.json
```

## 5. 实战快速检查

```bash
# Docker快速取证检查清单 (一行命令版)

# 所有容器(含停止的)
docker ps -a --format "table {{.ID}}\t{{.Image}}\t{{.Names}}\t{{.Status}}\t{{.Ports}}"

# 特权容器
docker ps --format '{{.Names}}: Privileged={{.Privileged}}' --all | grep true

# 挂载Docker Socket的容器
docker inspect $(docker ps -aq) | jq -r '.[] | select(.Mounts[]?.Source=="/var/run/docker.sock") | .Name'

# 最近创建的容器
docker ps -a --format '{{.CreatedAt}}\t{{.Names}}' | sort -r | head -10

# 异常大镜像
docker images --format '{{.Size}}\t{{.Repository}}:{{.Tag}}' | sort -rh | head -10

# 24小时内修改的容器文件
docker diff <container_id> | head -50

# 容器内运行的shell
docker exec <container_id> ps aux | grep -E 'bash|sh|zsh'
```

---

## 工具速查

| 工具 | 用途 |
|------|------|
| docker commit/save/export | 容器状态保存 |
| docker diff | 文件变更审计 |
| docker-explorer | 离线Docker镜像分析 |
| dive | 交互式镜像层分析 |
| container-diff (Google) | 镜像-镜像对比 |
| Docker Forensics Toolkit | 取证磁盘镜像分析(无dockerd) |
| Trivy | CVE+密钥扫描 |
| kubectl | K8s资源导出 |
| etcdctl snapshot | K8s etcd快照 |
| kube-apiserver audit log | K8s API审计 |

---

**参考:**
- Docker Forensics Toolkit: https://github.com/docker-forensics-toolkit/toolkit
- dive: https://github.com/wagoodman/dive
- container-diff: https://github.com/GoogleContainerTools/container-diff
- NIST CSF 2.0: Container Forensics Mapping (RS.AN-01/RS.AN-03/DE.AE-02/RS.MA-01)
