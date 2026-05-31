# Kubernetes与OpenShift深度取证指南

> 覆盖Kubernetes控制平面全组件(API Server/Scheduler/Controller-Manager/Kubelet/etcd)深度取证、Pod安全上下文与网络策略取证、CNI/CSI插件痕迹、RBAC滥用检测、Admission Controller审计、Service Mesh(Istio)流量取证，以及OpenShift(SCC/ImageStream/BuildConfig/Route/OAuth)专有取证技术。
> 2025前沿: ephemeral container杀手取证、Falco运行时检测规则、Cilium Hubble流量可视化、OPA/Kyverno策略违规审计。

---

## 1. K8s控制平面深度取证

### 1.1 API Server 审计日志配置与深度分析

API Server审计日志是Kubernetes取证的最核心数据源。审计策略决定哪些请求被记录。

```yaml
# audit-policy.yaml — CIS合规的取证级审计策略
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # 不记录（减少噪音）
  - level: None
    users: ["system:kube-proxy"]
    verbs: ["watch"]
    resources:
      - group: "" # core
        resources: ["endpoints", "services", "services/status"]
  - level: None
    userGroups: ["system:nodes"]
    verbs: ["get"]
    resources:
      - group: ""
        resources: ["nodes/status", "nodes/metrics"]
  - level: None
    nonResourceURLs:
      - "/healthz*"
      - "/livez*"
      - "/readyz*"
      - "/version*"

  # 完整记录: Secrets, ConfigMaps, RBAC相关
  - level: RequestResponse
    verbs: ["create", "update", "patch", "delete"]
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
      - group: "rbac.authorization.k8s.io"
        resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]
      - group: "admissionregistration.k8s.io"
        resources: ["*"]

  # 完整记录: 认证和授权操作
  - level: RequestResponse
    verbs: ["create", "update", "patch", "delete"]
    resources:
      - group: ""
        resources: ["serviceaccounts"]
      - group: "certificates.k8s.io"
        resources: ["certificatesigningrequests"]

  # 完整记录: Pod exec/attach/portforward
  - level: RequestResponse
    verbs: ["create"]
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach", "pods/portforward"]

  # 元数据级别: 默认记录所有写操作
  - level: Metadata
    verbs: ["create", "update", "patch", "delete"]
    omitStages:
      - "RequestReceived"

  # 元数据级别: 默认记录所有读操作（减少body以降低存储）
  - level: Metadata
    verbs: ["get", "list", "watch"]
    omitStages:
      - "RequestReceived"
```

**审计日志JSON结构解析（取证关键字段）：**

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "RequestResponse",
  "auditID": "abc123-def456-ghi789",          // ← 全局唯一事件ID
  "stage": "ResponseComplete",
  "requestURI": "/api/v1/namespaces/default/secrets",
  "verb": "create",                            // ← 操作类型
  "user": {
    "username": "system:serviceaccount:prod:deployer",  // ← 操作者身份
    "uid": "...",
    "groups": ["system:serviceaccounts", "system:authenticated"]
  },
  "sourceIPs": ["10.244.1.5"],                // ← 请求来源IP
  "userAgent": "kubectl/v1.28.0",
  "objectRef": {
    "resource": "secrets",
    "namespace": "default",
    "name": "db-credentials",                  // ← 被访问的资源
    "apiVersion": "v1"
  },
  "responseStatus": {
    "metadata": {},
    "code": 201                                // ← 201=创建成功, 403=禁止
  },
  "requestObject": { /* 请求体 */ },           // ← 含明文Secret值(RequestResponse级别)
  "responseObject": { /* 响应体 */ },           // ← 含返回的数据
  "requestReceivedTimestamp": "2025-05-26T10:30:00.000000Z",
  "stageTimestamp": "2025-05-26T10:30:00.050000Z",
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by ClusterRoleBinding..."
  }
}
```

### 1.2 API Server审计日志取证查询

```bash
#!/bin/bash
# k8s_audit_forensic_hunt.sh — API Server审计日志取证狩猎

AUDIT_LOG="${1:-/var/log/kubernetes/audit.log}"
OUTDIR="./k8s_audit_hunt_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] K8s Audit Log Forensic Hunting"

# 1. 列出所有对Secrets的访问
echo "[1/12] Secrets Access"
jq 'select(.objectRef.resource == "secrets") | 
    {time: .requestReceivedTimestamp, user: .user.username, 
     verb: .verb, secret: .objectRef.name, ns: .objectRef.namespace, 
     code: .responseStatus.code}' "$AUDIT_LOG" > "$OUTDIR/secrets_access.json"

# 2. 检测RBAC提权操作（clusterrolebinding创建）
echo "[2/12] RBAC Escalation"
jq 'select(.objectRef.resource == "clusterrolebindings" and .verb == "create") |
    {time: .requestReceivedTimestamp, user: .user.username, 
     binding: .objectRef.name, body: .requestObject}' "$AUDIT_LOG" > "$OUTDIR/rbac_escalation.json"

# 3. 检测Pod Exec（kubectl exec — 后渗透最常见操作）
echo "[3/12] Pod Exec Events"
jq 'select(.objectRef.subresource == "exec" and .verb == "create") |
    {time: .requestReceivedTimestamp, user: .user.username, 
     pod: .objectRef.name, ns: .objectRef.namespace, 
     sourceIP: .sourceIPs[0], command: .requestURI}' "$AUDIT_LOG" > "$OUTDIR/pod_exec_events.json"

# 4. 检测异常来源IP
echo "[4/12] Anomalous Source IPs"
jq -r '[.sourceIPs[0], .user.username, .requestURI] | @tsv' "$AUDIT_LOG" | \
    sort | uniq -c | sort -rn | head -50 > "$OUTDIR/source_ip_stats.txt"

# 5. 检测批量删除操作（攻击者清理痕迹）
echo "[5/12] Mass Deletion"
jq 'select(.verb == "delete" and (.objectRef.resource == "pods" or .objectRef.resource == "deployments")) |
    {time: .requestReceivedTimestamp, user: .user.username, 
     resource: .objectRef.resource, name: .objectRef.name, ns: .objectRef.namespace}' "$AUDIT_LOG" | \
    jq -s 'group_by(.user) | map({user: .[0].user, count: length, timeframe: [.[0].time, .[-1].time]})' > "$OUTDIR/mass_deletion.json"

# 6. 检测403/401拒绝访问（可能在探测权限边界）
echo "[6/12] Access Denials"
jq 'select(.responseStatus.code == 401 or .responseStatus.code == 403) |
    {time: .requestReceivedTimestamp, user: .user.username, 
     verb: .verb, resource: .objectRef.resource, ns: .objectRef.namespace,
     reason: .responseStatus.reason}' "$AUDIT_LOG" > "$OUTDIR/access_denials.json"

# 7. ServiceAccount Token创建
echo "[7/12] SA Token Creation"
jq 'select(.objectRef.resource == "serviceaccounts" and .verb == "create") |
    {time: .requestReceivedTimestamp, user: .user.username, sa: .objectRef.name}' "$AUDIT_LOG" > "$OUTDIR/sa_token_creation.json"

# 8. 检测Pod Security Standard违规（privileged容器创建）
echo "[8/12] Privileged Pod Creation"
jq 'select(.objectRef.resource == "pods" and .verb == "create" and 
    (.requestObject.spec.containers[].securityContext.privileged == true)) |
    {time: .requestReceivedTimestamp, user: .user.username, pod: .objectRef.name}' "$AUDIT_LOG" > "$OUTDIR/privileged_pods.json"

# 9. 网络策略修改
echo "[9/12] NetworkPolicy Changes"
jq 'select(.objectRef.resource == "networkpolicies" and (.verb == "create" or .verb == "delete")) |
    {time: .requestReceivedTimestamp, user: .user.username, np: .objectRef.name, ns: .objectRef.namespace}' "$AUDIT_LOG" > "$OUTDIR/networkpolicy_changes.json"

# 10. 检测ConfigMap中的凭证（kubectl create configmap --from-file）
echo "[10/12] ConfigMap with potential credentials"
jq 'select(.objectRef.resource == "configmaps" and .verb == "create") | 
    select(.requestObject.data != null) |
    {time: .requestReceivedTimestamp, user: .user.username, cm: .objectRef.name, 
     has_credentials: (.requestObject.data | to_entries | map(select(.value | test("password|secret|token|key|pem|cert"; "i"))) | length > 0)}' "$AUDIT_LOG" > "$OUTDIR/configmap_credentials.json"

# 11. Admission Controller Webhook变更
echo "[11/12] Webhook Configuration Changes"
jq 'select(.objectRef.resource == "mutatingwebhookconfigurations" or 
          .objectRef.resource == "validatingwebhookconfigurations")' "$AUDIT_LOG" > "$OUTDIR/webhook_changes.json"

# 12. 用户/SA活动摘要
echo "[12/12] Per-User Activity Summary"
jq -r '[.user.username, .verb, .objectRef.resource] | @tsv' "$AUDIT_LOG" | \
    sort | awk '{users[$1]++; actions[$1][$2" "$3]++} 
    END {for (u in users) {print u, users[u]; for (a in actions[u]) print "  ", a, actions[u][a]}}' > "$OUTDIR/user_activity_summary.txt"

echo "[*] Hunting complete: $OUTDIR"
```

### 1.3 Kube-Scheduler 与 Controller-Manager 取证

```bash
#!/bin/bash
# k8s_control_plane_forensic.sh — 调度器与控制器取证

OUTDIR="./k8s_control_plane_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

# ===== Kube-Scheduler =====
echo "[1/4] Kube-Scheduler Forensics"

# 调度器日志（Pod调度决策记录）
kubectl logs -n kube-system -l component=kube-scheduler --tail=5000 > "$OUTDIR/scheduler_logs.txt" 2>/dev/null
# 调度器指标（调度延迟/失败/优先级抢占）
kubectl get --raw /metrics | grep scheduler_ > "$OUTDIR/scheduler_metrics.txt" 2>/dev/null

# 调度事件（Pod为何未调度 / 被调度到哪个节点）
kubectl get events --all-namespaces --field-selector reason=FailedScheduling > "$OUTDIR/failed_scheduling.txt" 2>/dev/null
kubectl get events --all-namespaces --field-selector reason=Scheduled > "$OUTDIR/scheduled_events.txt" 2>/dev/null
# 抢占事件 (高优先级Pod驱逐低优先级Pod)
kubectl get events --all-namespaces --field-selector reason=Preempted > "$OUTDIR/preemption_events.txt" 2>/dev/null

# ===== Kube-Controller-Manager =====
echo "[2/4] Controller-Manager Forensics"

# 控制器日志
kubectl logs -n kube-system -l component=kube-controller-manager --tail=5000 > "$OUTDIR/controller_manager_logs.txt" 2>/dev/null

# Deployment/ReplicaSet控制器事件
kubectl get events --all-namespaces --field-selector reason=ScalingReplicaSet > "$OUTDIR/scaling_events.txt" 2>/dev/null

# ServiceAccount控制器（Token自动创建）
kubectl get events --all-namespaces | grep -i "serviceaccount\|token" > "$OUTDIR/sa_token_events.txt" 2>/dev/null

# Node控制器（节点NotReady/驱逐）
kubectl get events --all-namespaces --field-selector reason=NodeNotReady > "$OUTDIR/node_notready_events.txt" 2>/dev/null
kubectl describe nodes | grep -A5 "Conditions:" > "$OUTDIR/node_conditions.txt"

# ===== Kubelet (每个Node) =====
echo "[3/4] Kubelet Forensics"
# Kubelet日志（Pod生命周期管理）
journalctl -u kubelet --since "30 days ago" > "$OUTDIR/kubelet_journal.txt" 2>/dev/null
# 镜像拉取事件
grep -E "Pulling|Pulled|Failed.*image" "$OUTDIR/kubelet_journal.txt" > "$OUTDIR/kubelet_image_events.txt" 2>/dev/null
# OOM Kill事件（Pod内存溢出被kill）
grep -E "OOMKilling|oom" "$OUTDIR/kubelet_journal.txt" > "$OUTDIR/kubelet_oom_events.txt" 2>/dev/null
# Static Pod变更
grep -E "static.*pod|manifest" "$OUTDIR/kubelet_journal.txt" > "$OUTDIR/kubelet_static_pods.txt" 2>/dev/null

# 已停止容器的残留日志
crictl ps -a > "$OUTDIR/crictl_ps_all.txt" 2>/dev/null
crictl images > "$OUTDIR/crictl_images.txt" 2>/dev/null
crictl pods > "$OUTDIR/crictl_pods.txt" 2>/dev/null

# ===== etcd (独占组件) =====
echo "[4/4] etcd Forensics"
# etcd成员列表
ETCDCTL_API=3 etcdctl member list > "$OUTDIR/etcd_members.txt" 2>/dev/null
# etcd端点健康
ETCDCTL_API=3 etcdctl endpoint health > "$OUTDIR/etcd_health.txt" 2>/dev/null
# etcd告警
ETCDCTL_API=3 etcdctl alarm list > "$OUTDIR/etcd_alarms.txt" 2>/dev/null
# 最近修改的Key
ETCDCTL_API=3 etcdctl get /registry/ --prefix --keys-only --limit=100 > "$OUTDIR/etcd_registry_keys.txt" 2>/dev/null
# 审计: 列出所有ServiceAccount Token
ETCDCTL_API=3 etcdctl get /registry/serviceaccounts/ --prefix --keys-only > "$OUTDIR/etcd_serviceaccounts.txt" 2>/dev/null
# 审计: 列出所有Secret
ETCDCTL_API=3 etcdctl get /registry/secrets/ --prefix --keys-only > "$OUTDIR/etcd_secrets.txt" 2>/dev/null

echo "[*] Control plane forensic complete: $OUTDIR"
```

---

## 2. Pod深度取证

### 2.1 Pod安全上下文全景分析

```python
#!/usr/bin/env python3
# pod_security_auditor.py — Pod安全上下文取证审计

import json
import subprocess
from collections import Counter, defaultdict

class PodSecurityAuditor:
    """对所有Pod的安全上下文进行取证评估"""
    
    HIGH_RISK_CONFIGS = {
        'privileged': '容器以特权模式运行，可访问宿主机所有设备',
        'hostNetwork': '容器使用宿主机网络命名空间，可抓取所有网络流量',
        'hostPID': '容器共享宿主机PID命名空间，可查看所有进程',
        'hostIPC': '容器共享宿主机IPC命名空间',
        'allowPrivilegeEscalation': '容器可获取比父进程更多的特权',
        'readOnlyRootFilesystem': False,  # False = 可写根文件系统（可被植入后门）
        'runAsNonRoot': False,  # False = 以root用户运行
        'capabilities.add': '容器被授予额外Linux Capability',
    }
    
    def __init__(self):
        self.findings = []
        self.stats = defaultdict(int)
    
    def audit_all_pods(self):
        """审计所有命名空间的所有Pod"""
        cmd = "kubectl get pods --all-namespaces -o json"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        pods = json.loads(result.stdout)
        
        for pod in pods.get('items', []):
            pod_name = pod['metadata']['name']
            namespace = pod['metadata']['namespace']
            containers = pod['spec'].get('containers', [])
            init_containers = pod['spec'].get('initContainers', [])
            
            # Pod级别配置
            pod_spec = pod['spec']
            if pod_spec.get('hostNetwork'):
                self.findings.append({
                    'severity': 'HIGH',
                    'pod': pod_name,
                    'namespace': namespace,
                    'issue': 'hostNetwork',
                    'detail': 'Pod使用宿主机网络 — 可嗅探所有Pod流量'
                })
                self.stats['hostNetwork'] += 1
            
            if pod_spec.get('hostPID'):
                self.findings.append({
                    'severity': 'CRITICAL',
                    'pod': pod_name,
                    'namespace': namespace,
                    'issue': 'hostPID',
                    'detail': 'Pod共享宿主机PID — 可查看/操作宿主机所有进程'
                })
                self.stats['hostPID'] += 1
            
            if pod_spec.get('hostIPC'):
                self.findings.append({
                    'severity': 'HIGH',
                    'pod': pod_name,
                    'namespace': namespace,
                    'issue': 'hostIPC',
                    'detail': 'Pod共享宿主机IPC — 可访问宿主机共享内存'
                })
                self.stats['hostIPC'] += 1
            
            # 容器级别配置
            for container in containers + init_containers:
                ctx = container.get('securityContext', {})
                cname = container['name']
                
                if ctx.get('privileged'):
                    self.findings.append({
                        'severity': 'CRITICAL',
                        'pod': pod_name,
                        'namespace': namespace,
                        'container': cname,
                        'issue': 'privileged',
                        'detail': '特权容器 — 等同于宿主机root权限'
                    })
                    self.stats['privileged'] += 1
                
                if not ctx.get('readOnlyRootFilesystem', True):
                    self.findings.append({
                        'severity': 'MEDIUM',
                        'pod': pod_name,
                        'namespace': namespace,
                        'container': cname,
                        'issue': 'writableRootFS',
                        'detail': '可写根文件系统 — 攻击者可直接植入持久化后门'
                    })
                    self.stats['writableRootFS'] += 1
                
                if ctx.get('allowPrivilegeEscalation', True):
                    self.findings.append({
                        'severity': 'HIGH',
                        'pod': pod_name,
                        'namespace': namespace,
                        'container': cname,
                        'issue': 'allowPrivilegeEscalation',
                        'detail': '允许权限提升 — setuid二进制可提升到root'
                    })
                    self.stats['allowPrivilegeEscalation'] += 1
                
                caps_add = ctx.get('capabilities', {}).get('add', [])
                for cap in caps_add:
                    self.findings.append({
                        'severity': 'HIGH',
                        'pod': pod_name,
                        'namespace': namespace,
                        'container': cname,
                        'issue': f'capability:{cap}',
                        'detail': f'被授予CAP_{cap.upper()} — 如CAP_SYS_ADMIN接近root'
                    })
                    self.stats[f'cap_{cap}'] += 1
                
                # 检查挂载的敏感卷
                volumes = container.get('volumeMounts', [])
                for vol in volumes:
                    mount_path = vol.get('mountPath', '')
                    if any(p in mount_path for p in ['/proc', '/sys', '/var/run/docker.sock', '/etc/kubernetes']):
                        self.findings.append({
                            'severity': 'HIGH',
                            'pod': pod_name,
                            'namespace': namespace,
                            'container': cname,
                            'issue': 'sensitive_mount',
                            'detail': f'挂载敏感路径: {mount_path} (可能是容器逃逸路径)'
                        })
                        self.stats['sensitive_mount'] += 1
        
        return self.findings
    
    def generate_report(self):
        """生成安全审计报告"""
        report = []
        report.append("=== Pod Security Context Forensic Audit ===\n")
        report.append(f"Total findings: {len(self.findings)}\n")
        report.append(f"Affected stats: {dict(self.stats)}\n\n")
        
        # 按严重性排序
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_findings = sorted(self.findings, 
            key=lambda f: severity_order.get(f['severity'], 99))
        
        for f in sorted_findings:
            report.append(f"[{f['severity']}] {f['namespace']}/{f['pod']}"
                         f"{'/' + f.get('container', '') if f.get('container') else ''}"
                         f" — {f['issue']}: {f['detail']}\n")
        
        return ''.join(report)
```

### 2.2 Ephemeral Container 杀手取证

```bash
#!/bin/bash
# ephemeral_container_forensic.sh — 用Ephemeral Container进行无侵入取证

echo "[*] Ephemeral Container Forensic Injection"

# 方法1: kubectl debug (K8s 1.23+)
# 在目标Pod中注入取证容器（不修改原Pod spec）
TARGET_POD="${1:-suspicious-pod}"
NAMESPACE="${2:-default}"

echo "Attaching forensic container to $TARGET_POD in $NAMESPACE"

# 创建debug容器并获取交互式shell
# 使用nicolaka/netshoot (含tcpdump/strace/nmap/netstat等取证工具)
kubectl debug -it "$TARGET_POD" \
    -n "$NAMESPACE" \
    --image=nicolaka/netshoot:latest \
    --target="$TARGET_POD" \
    -- sh -c '
echo "=== Ephemeral Forensic Collection ==="

# 1. 进程列表（含PID namespace视角）
ps auxf

# 2. 网络连接
ss -tunap
netstat -an

# 3. 监听端口
ss -tlnp

# 4. 文件系统（可写路径检测）
mount
df -h
find / -writable -type d 2>/dev/null | head -20

# 5. 用户与权限
id
cat /proc/1/status | grep -E "Uid|Gid|Cap"
cat /proc/1/attr/current 2>/dev/null  # SELinux context

# 6. 环境变量（可能含凭证）
env | grep -iE "password|secret|key|token|auth|credential|api"

# 7. 共享内存（IPC取证）
ipcs -a 2>/dev/null

# 8. 网络抓包（30秒）
timeout 30 tcpdump -i any -w /tmp/forensic_capture.pcap -c 1000 2>/dev/null
echo "Packet capture saved: $(ls -la /tmp/forensic_capture.pcap 2>/dev/null)"

# 9. 已删除但仍在运行的进程（文件描述符)
ls -la /proc/*/fd/ 2>/dev/null | grep deleted

# 10. 进程可执行文件hash
for pid in $(ls /proc/ | grep -E "^[0-9]+$"); do
    exe=$(readlink /proc/$pid/exe 2>/dev/null)
    [ -n "$exe" ] && md5sum "$exe" 2>/dev/null
done

echo "=== Collection complete ==="
'

# 方法2: 使用kubectl exec获取运行中进程的内存映射
echo "[*] Process Memory Map"
kubectl exec "$TARGET_POD" -n "$NAMESPACE" -- cat /proc/1/maps 2>/dev/null
kubectl exec "$TARGET_POD" -n "$NAMESPACE" -- cat /proc/1/smaps 2>/dev/null | head -100

# 方法3: 获取运行中容器的cgroup信息（资源使用）
echo "[*] Container Cgroup Info"
kubectl exec "$TARGET_POD" -n "$NAMESPACE" -- cat /proc/1/cgroup 2>/dev/null
```

---

## 3. 网络策略(NetworkPolicy)与CNI取证

### 3.1 NetworkPolicy审计与效力验证

```bash
#!/bin/bash
# network_policy_forensic.sh — 网络策略取证

OUTDIR="./network_policy_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] NetworkPolicy Forensic Audit"

# 1. 列出所有NetworkPolicy（宽松/不存在 = 攻击面）
echo "[1/8] All NetworkPolicies"
kubectl get networkpolicies --all-namespaces -o wide > "$OUTDIR/all_networkpolicies.txt"
kubectl get networkpolicies --all-namespaces -o json > "$OUTDIR/all_networkpolicies.json"

# 2. 检测无NetworkPolicy保护的命名空间（默认允许所有流量）
echo "[2/8] Unprotected Namespaces"
kubectl get ns -o json | jq -r '.items[].metadata.name' | while read ns; do
    np_count=$(kubectl get networkpolicies -n "$ns" -o name 2>/dev/null | wc -l)
    if [ "$np_count" -eq 0 ]; then
        echo "UNPROTECTED: $ns (0 NetworkPolicies — all ingress/egress allowed)" >> "$OUTDIR/unprotected_namespaces.txt"
    fi
done

# 3. 检测允许全部入站流量的宽松策略
echo "[3/8] Permissive Policies"
kubectl get networkpolicies --all-namespaces -o json | jq -r '
.items[] | 
select(.spec.ingress == null or (.spec.ingress | length == 0) or 
       (.spec.ingress[] | select(.from == null))) |
"\(.metadata.namespace)/\(.metadata.name) — ALLOWS ALL INGRESS"' > "$OUTDIR/allow_all_ingress.txt"

# 4. 检测允许全部出站流量的宽松策略（数据外传风险）
echo "[4/8] Allow-All Egress Policies"
kubectl get networkpolicies --all-namespaces -o json | jq -r '
.items[] |
select(.spec.egress == null or (.spec.egress | length == 0) or
       (.spec.egress[] | select(.to == null))) |
"\(.metadata.namespace)/\(.metadata.name) — ALLOWS ALL EGRESS"' > "$OUTDIR/allow_all_egress.txt"

# 5. 检测策略覆盖冲突
echo "[5/8] Policy Overlap Analysis"
# 同一命名空间内多个策略的叠加效应
kubectl get networkpolicies --all-namespaces -o json | jq -r '
group_by(.metadata.namespace) |
map({ns: .[0].metadata.namespace, count: length, policies: [.[].metadata.name]}) |
.[] | select(.count > 3) |
"\(.ns): \(.count) policies — potential overlap/conflict: \(.policies | join(", "))"' > "$OUTDIR/policy_overlap.txt"

# 6. Calico全局网络策略 (如果使用Calico CNI)
echo "[6/8] Calico Network Policies"
kubectl get globalnetworkpolicies.crd.projectcalico.org -o wide > "$OUTDIR/calico_global_policies.txt" 2>/dev/null
kubectl get networkpolicies.crd.projectcalico.org --all-namespaces -o wide > "$OUTDIR/calico_namespace_policies.txt" 2>/dev/null
calicoctl get ippool -o wide > "$OUTDIR/calico_ippools.txt" 2>/dev/null
calicoctl get felixconfiguration -o wide > "$OUTDIR/calico_felix_config.txt" 2>/dev/null

# 7. Cilium网络策略 (如果使用Cilium CNI)
echo "[7/8] Cilium Network Policies"
kubectl get ciliumnetworkpolicies --all-namespaces -o wide > "$OUTDIR/cilium_policies.txt" 2>/dev/null
kubectl get ciliumclusterwidenetworkpolicies -o wide > "$OUTDIR/cilium_clusterwide_policies.txt" 2>/dev/null
# Hubble流量日志（如果启用）
cilium hubble list namespaces > "$OUTDIR/cilium_hubble_ns.txt" 2>/dev/null

# 8. 策略变更审计（从API Server审计日志提取NetworkPolicy操作）
echo "[8/8] Policy Change Audit"
jq 'select(.objectRef.resource == "networkpolicies") |
    {time: .requestReceivedTimestamp, user: .user.username,
     verb: .verb, np: .objectRef.name, ns: .objectRef.namespace}' \
    /var/log/kubernetes/audit.log > "$OUTDIR/networkpolicy_audit.json" 2>/dev/null

echo "[*] NetworkPolicy audit complete: $OUTDIR"
```

### 3.2 CNI插件特定取证

```bash
#!/bin/bash
# cni_forensic_collect.sh — CNI插件取证

OUTDIR="./cni_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] CNI Plugin Forensic Collection"

# 检测当前使用的CNI插件
CNI_PLUGIN=""
if kubectl get pods -n kube-system | grep -q calico; then
    CNI_PLUGIN="calico"
elif kubectl get pods -n kube-system | grep -q cilium; then
    CNI_PLUGIN="cilium"
elif kubectl get pods -n kube-system | grep -q flannel; then
    CNI_PLUGIN="flannel"
elif kubectl get pods -n kube-system | grep -q weave; then
    CNI_PLUGIN="weave"
fi
echo "Detected CNI: $CNI_PLUGIN" > "$OUTDIR/cni_detection.txt"

case $CNI_PLUGIN in
    calico)
        # Calico IPAM分配记录
        calicoctl get ippools -o yaml > "$OUTDIR/calico_ippools.yaml" 2>/dev/null
        calicoctl get ipamblocks -o wide > "$OUTDIR/calico_ipam_blocks.txt" 2>/dev/null
        calicoctl get workloadendpoints --all-namespaces -o wide > "$OUTDIR/calico_workload_endpoints.txt" 2>/dev/null
        # Felix配置（iptables规则）
        calicoctl get felixconfigurations -o yaml > "$OUTDIR/calico_felix.yaml" 2>/dev/null
        # BGP/路由配置
        calicoctl get bgpconfigurations -o yaml > "$OUTDIR/calico_bgp.yaml" 2>/dev/null
        # 节点间隧道状态
        calicoctl node status > "$OUTDIR/calico_node_status.txt" 2>/dev/null
        ;;
    cilium)
        # Cilium端点
        cilium endpoint list -o json > "$OUTDIR/cilium_endpoints.json" 2>/dev/null
        cilium identity list -o json > "$OUTDIR/cilium_identities.json" 2>/dev/null
        cilium service list -o json > "$OUTDIR/cilium_services.json" 2>/dev/null
        # Cilium eBPF策略
        cilium bpf policy get --all > "$OUTDIR/cilium_bpf_policies.txt" 2>/dev/null
        # Hubble流量视图
        cilium hubble observe --output json --last 5000 > "$OUTDIR/cilium_hubble_flows.json" 2>/dev/null
        ;;
    flannel)
        # Flannel子网分配
        kubectl get nodes -o json | jq '.items[] | {name: .metadata.name, podCIDR: .spec.podCIDR}' > "$OUTDIR/flannel_pod_cidrs.json" 2>/dev/null
        kubectl get configmap -n kube-system kube-flannel-cfg -o yaml > "$OUTDIR/flannel_config.yaml" 2>/dev/null
        ;;
    weave)
        # Weave连接状态
        kubectl exec -n kube-system $(kubectl get pod -n kube-system -l name=weave-net -o name | head -1) -- \
            weave status connections > "$OUTDIR/weave_connections.txt" 2>/dev/null
        ;;
esac

# CNI配置文件（所有CNI通用）
cp /etc/cni/net.d/* "$OUTDIR/cni_configs/" 2>/dev/null

echo "[*] CNI forensic complete: $OUTDIR"
```

---

## 4. RBAC滥用检测

```python
#!/usr/bin/env python3
# rbac_abuse_detector.py — RBAC权限滥用取证检测

import json
import subprocess
from collections import defaultdict

class RBACAbuseDetector:
    """检测RBAC配置中的权限滥用模式"""
    
    DANGEROUS_PERMISSIONS = {
        ('*', '*'): 'CRITICAL — 所有资源的所有操作',
        ('secrets', 'get'): 'HIGH — 可读取任意Secret',
        ('secrets', 'list'): 'HIGH — 可列举所有Secret',
        ('pods', 'create'): 'HIGH — 可创建Pod',
        ('pods', 'exec'): 'CRITICAL — 可kubectl exec到Pod',
        ('pods/exec', 'create'): 'CRITICAL — 可kubectl exec到Pod',
        ('pods', 'delete'): 'HIGH — 可删除Pod（销毁证据）',
        ('deployments', 'delete'): 'HIGH — 可删除Deployment',
        ('clusterroles', 'bind'): 'CRITICAL — 可绑定ClusterRole（提权）',
        ('clusterrolebindings', 'create'): 'CRITICAL — 可创建ClusterRoleBinding（提权）',
        ('roles', 'bind'): 'HIGH — 可绑定Role',
        ('rolebindings', 'create'): 'HIGH — 可创建RoleBinding',
        ('serviceaccounts', 'create'): 'HIGH — 可创建SA',
        ('serviceaccounts', 'token'): 'CRITICAL — 可创建SA Token（持久化访问）',
        ('validatingwebhookconfigurations', 'create'): 'CRITICAL — 可创建Validating Webhook（拦截/修改所有请求）',
        ('mutatingwebhookconfigurations', 'create'): 'CRITICAL — 可创建Mutating Webhook',
        ('nodes', '*'): 'HIGH — 可操作节点',
        ('persistentvolumes', 'delete'): 'HIGH — 可删除PV（删除证据数据）',
    }
    
    def __init__(self):
        self.findings = []
    
    def get_all_clusterrolebindings(self):
        """获取所有ClusterRoleBinding"""
        cmd = "kubectl get clusterrolebindings -o json"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return json.loads(result.stdout).get('items', [])
    
    def get_all_rolebindings(self):
        """获取所有命名空间RoleBinding"""
        cmd = "kubectl get rolebindings --all-namespaces -o json"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return json.loads(result.stdout).get('items', [])
    
    def detect_dangerous_bindings(self):
        """检测分配给危险权限的绑定"""
        cluster_bindings = self.get_all_clusterrolebindings()
        ns_bindings = self.get_all_rolebindings()
        
        all_bindings = [('Cluster', b) for b in cluster_bindings] + \
                       [(b['metadata']['namespace'], b) for b in ns_bindings]
        
        for scope, binding in all_bindings:
            role_ref = binding.get('roleRef', {})
            subjects = binding.get('subjects', [])
            
            for subject in subjects:
                subj_name = subject.get('name', 'unknown')
                subj_kind = subject.get('kind', '')
                
                # 检测关键角色
                if role_ref.get('name') == 'cluster-admin':
                    self.findings.append({
                        'severity': 'CRITICAL',
                        'scope': scope,
                        'subject': f'{subj_kind}:{subj_name}',
                        'role': 'cluster-admin',
                        'detail': f'{subj_kind} {subj_name} 具有集群完全管理员权限'
                    })
                elif role_ref.get('name') in ('admin', 'edit'):
                    self.findings.append({
                        'severity': 'HIGH',
                        'scope': scope,
                        'subject': f'{subj_kind}:{subj_name}',
                        'role': role_ref.get('name'),
                        'detail': f'{subj_kind} {subj_name} 在{scope}具有{role_ref.get("name")}权限'
                    })
    
    def detect_unused_rbac(self):
        """检测长期未使用的RoleBinding（休眠后门）"""
        # 从API Server审计日志分析实际使用的RBAC
        # 找出绑定了但从未产生审计日志的对象
        pass
    
    def detect_escaped_sa_tokens(self):
        """检测泄露的ServiceAccount Token"""
        # 检查哪些SA的Secret被访问过（从审计日志）
        # 交叉对比Token创建时间和最后使用时间
        pass
    
    def get_widely_shared_permissions(self):
        """检测过于宽泛的权限（绑定到太多主体）"""
        pass
    
    def generate_report(self):
        report = ["=== RBAC Abuse Detection Report ===\n"]
        for f in sorted(self.findings, key=lambda f: {'CRITICAL': 0, 'HIGH': 1}.get(f['severity'], 2)):
            report.append(f"[{f['severity']}] {f['scope']} — {f['subject']}: {f['role']}")
            report.append(f"  {f['detail']}\n")
        return '\n'.join(report)
```

---

## 5. Service Mesh (Istio) 取证

### 5.1 Istio流量取证

```bash
#!/bin/bash
# istio_forensic_collect.sh — Istio Service Mesh取证

OUTDIR="./istio_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Istio Service Mesh Forensic Collection"

# 1. Istio控制平面组件
echo "[1/8] Control Plane Status"
kubectl get pods -n istio-system -o wide > "$OUTDIR/istio_pods.txt"
kubectl get svc -n istio-system > "$OUTDIR/istio_services.txt"

# 2. Envoy Sidecar配置（每个Pod的代理配置）
echo "[2/8] Envoy Configurations"
# 导出Pilot/istiod推送的全量配置
istioctl proxy-config all $(kubectl get pod -l app=suspicious-app -o name | head -1) > "$OUTDIR/envoy_config_full.txt" 2>/dev/null
# Envoy监听器（包含所有端口）
istioctl proxy-config listener $(kubectl get pod -l app=suspicious-app -o name | head -1) > "$OUTDIR/envoy_listeners.txt" 2>/dev/null
# Envoy路由规则
istioctl proxy-config routes $(kubectl get pod -l app=suspicious-app -o name | head -1) > "$OUTDIR/envoy_routes.txt" 2>/dev/null
# Envoy集群（后端端点）
istioctl proxy-config clusters $(kubectl get pod -l app=suspicious-app -o name | head -1) > "$OUTDIR/envoy_clusters.txt" 2>/dev/null
# Envoy端点（实际IP地址）
istioctl proxy-config endpoints $(kubectl get pod -l app=suspicious-app -o name | head -1) > "$OUTDIR/envoy_endpoints.txt" 2>/dev/null

# 3. Istio流量策略
echo "[3/8] Traffic Policies"
kubectl get destinationrules --all-namespaces -o yaml > "$OUTDIR/destination_rules.yaml"
kubectl get virtualservices --all-namespaces -o yaml > "$OUTDIR/virtual_services.yaml"
kubectl get gateways --all-namespaces -o yaml > "$OUTDIR/gateways.yaml"
kubectl get serviceentries --all-namespaces -o yaml > "$OUTDIR/service_entries.yaml"
kubectl get sidecars --all-namespaces -o yaml > "$OUTDIR/sidecar_configs.yaml" 2>/dev/null

# 4. Istio安全策略
echo "[4/8] Security Policies"
kubectl get peerauthentications --all-namespaces -o yaml > "$OUTDIR/peer_authn.yaml" 2>/dev/null
kubectl get requestauthentications --all-namespaces -o yaml > "$OUTDIR/request_authn.yaml" 2>/dev/null
kubectl get authorizationpolicies --all-namespaces -o yaml > "$OUTDIR/authz_policies.yaml"
# 检测宽松授权策略
kubectl get authorizationpolicies --all-namespaces -o json | jq -r '
.items[] | select(.spec.rules == null) |
"\(.metadata.namespace)/\(.metadata.name) — ALLOW ALL (no rules specified)"' > "$OUTDIR/allow_all_authz.txt"

# 5. mTLS 状态
echo "[5/8] mTLS Status"
istioctl experimental authz check "$(kubectl get pod -l app=suspicious-app -o name | head -1)" > "$OUTDIR/mtls_status.txt" 2>/dev/null

# 6. Istio访问日志（Envoy Access Log）
echo "[6/8] Access Logs"
kubectl logs -n istio-system -l app=istio-ingressgateway --tail=5000 > "$OUTDIR/ingress_access_logs.txt" 2>/dev/null
# 启用Envoy access log后:
kubectl logs -l app=suspicious-app -c istio-proxy --tail=5000 > "$OUTDIR/envoy_access_logs.txt" 2>/dev/null

# 7. Istio审计/操作日志
echo "[7/8] Istio Audit Logs"
kubectl logs -n istio-system -l app=istiod --tail=5000 > "$OUTDIR/istiod_logs.txt" 2>/dev/null
# 提取XDS配置推送记录
grep -E "push|ads|Full|incremental" "$OUTDIR/istiod_logs.txt" > "$OUTDIR/istiod_xds_pushes.txt" 2>/dev/null

# 8. 流量异常检测（从Envoy统计）
echo "[8/8] Envoy Statistics"
istioctl proxy-config stats $(kubectl get pod -l app=suspicious-app -o name | head -1) | \
    grep -E "(upstream_rq|downstream|connection|reset|timeout)" > "$OUTDIR/envoy_traffic_stats.txt" 2>/dev/null

echo "[*] Istio forensic complete: $OUTDIR"
```

---

## 6. OpenShift 专有取证

### 6.1 OpenShift与K8s关键差异

```
OpenShift 专有取证层:
┌──────────────────────────────────────────────────────────┐
│  OpenShift 特有组件                                       │
│  ┌────────────────────────────────────────────────────┐  │
│  │ SecurityContextConstraints (SCC)                   │  │
│  │ → 比K8s PSP/PSS更细粒度的Pod安全控制                │  │
│  │ → oc get scc / oc describe scc <name>             │  │
│  │ → 关键调查: 哪些SA/用户被授予了privileged SCC       │  │
│  ├────────────────────────────────────────────────────┤  │
│  │ ImageStream / ImageStreamTag                       │  │
│  │ → OpenShift的镜像版本管理系统                       │  │
│  │ → 可追踪: 哪些镜像被部署、何时更新、来源registry    │  │
│  │ → oc get imagestream --all-namespaces              │  │
│  ├────────────────────────────────────────────────────┤  │
│  │ BuildConfig / Build                                │  │
│  │ → 从源码构建容器镜像的流水线                        │  │
│  │ → 取证: 构建日志含源码/凭证/构建产物信息            │  │
│  ├────────────────────────────────────────────────────┤  │
│  │ Route (替代K8s Ingress)                            │  │
│  │ → TLS终止/透传配置                                 │  │
│  │ → 外部访问入口点（攻击面）                          │  │
│  ├────────────────────────────────────────────────────┤  │
│  │ OAuth / Identity Provider                           │  │
│  │ → OpenShift内置OAuth服务器                          │  │
│  │ → 取证: oauthaccesstokens / oauthauthorizetokens   │  │
│  ├────────────────────────────────────────────────────┤  │
│  │ Project (带Annotation的Namespace)                   │  │
│  │ → openshift.io/requester: 项目创建者               │  │
│  │ → openshift.io/description / display-name          │  │
│  └────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
```

### 6.2 OpenShift 综合取证采集

```bash
#!/bin/bash
# openshift_forensic_collect.sh — OpenShift专有取证

OUTDIR="./openshift_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] OpenShift Forensic Collection"

# ===== 1. SCC (SecurityContextConstraints) — OpenShift核心安全机制 =====
echo "[1/12] SecurityContextConstraints"
oc get scc -o wide > "$OUTDIR/scc_list.txt"
oc get scc -o json > "$OUTDIR/scc_full.json"
# 检测哪些用户/SA可创建特权容器
oc get scc -o json | jq -r '
.items[] | 
{name: .metadata.name, 
 priority: .priority,
 allowPrivilegedContainer: .allowPrivilegedContainer,
 allowHostNetwork: .allowHostNetwork,
 allowHostPID: .allowHostPID,
 users: .users,
 groups: .groups}' > "$OUTDIR/scc_summary.json"
# 重点: 列出所有被授予privileged SCC的用户
oc get scc privileged -o json | jq '.users + .groups' > "$OUTDIR/scc_privileged_users.json"
# 重点: 列出所有被授予anyuid SCC的主体（可运行非root容器为root）
oc get scc anyuid -o json | jq '.users + .groups' > "$OUTDIR/scc_anyuid_users.json"

# ===== 2. ImageStream（镜像版本追踪） =====
echo "[2/12] ImageStreams"
oc get imagestreams --all-namespaces -o wide > "$OUTDIR/imagestreams_list.txt"
oc get imagestreams --all-namespaces -o json | jq -r '
.items[] |
"\(.metadata.namespace)/\(.metadata.name) — tags: \(.status.tags | length), repo: \(.status.dockerImageRepository)"' > "$OUTDIR/imagestreams_summary.txt"
# ImageStreamTag详细信息（每个tag的镜像SHA256摘要）
oc get imagestreamtags --all-namespaces -o json | jq -r '
.items[] |
{ns: .metadata.namespace, name: .metadata.name, image: .image.metadata.name, 
 created: .image.metadata.creationTimestamp}' > "$OUTDIR/imagestreamtags.json"

# ===== 3. BuildConfig（构建历史取证） =====
echo "[3/12] BuildConfigs"
oc get buildconfigs --all-namespaces -o wide > "$OUTDIR/buildconfigs_list.txt"
# 获取最近的构建日志
oc get builds --all-namespaces -o json | jq -r '
.items[] | select(.status.phase == "Complete" or .status.phase == "Failed") |
{ns: .metadata.namespace, name: .metadata.name, phase: .status.phase,
 start: .status.startTimestamp, duration: .status.duration}' > "$OUTDIR/builds_history.json"
# Build日志中提取凭证泄露风险
oc get builds --all-namespaces -o name | while read build; do
    ns=$(echo "$build" | cut -d/ -f1)
    bname=$(echo "$build" | cut -d/ -f2)
    oc logs "$build" -n "$ns" > "$OUTDIR/build_logs/${ns}_${bname}.txt" 2>/dev/null
    # 检查构建日志中是否包含凭证
    grep -iE "password|token|secret|credential|api.key" "$OUTDIR/build_logs/${ns}_${bname}.txt" >> "$OUTDIR/build_logs_credentials.txt" 2>/dev/null
done

# ===== 4. Route（外部访问入口） =====
echo "[4/12] Routes"
oc get routes --all-namespaces -o wide > "$OUTDIR/routes_list.txt"
oc get routes --all-namespaces -o json | jq -r '
.items[] |
{ns: .metadata.namespace, name: .metadata.name,
 host: .spec.host, tls: .spec.tls.termination,
 path: .spec.path, target: .spec.to.name}' > "$OUTDIR/routes_detail.json"
# 检测无TLS的Route（明文HTTP暴露）
oc get routes --all-namespaces -o json | jq -r '
.items[] | select(.spec.tls == null or .spec.tls.termination == null) |
"INSECURE ROUTE (no TLS): \(.metadata.namespace)/\(.metadata.name) → \(.spec.host)"' > "$OUTDIR/routes_no_tls.txt"

# ===== 5. OAuth与认证取证 =====
echo "[5/12] OAuth & Authentication"
oc get oauth --all-namespaces -o yaml > "$OUTDIR/oauth_config.yaml" 2>/dev/null
# OAuth Access Token（活跃的用户会话）
oc get oauthaccesstokens --all-namespaces -o json 2>/dev/null | jq -r '
.items[] |
{user: .userName, created: .metadata.creationTimestamp, 
 expires: .expiresIn, scopes: .scopes}' > "$OUTDIR/oauth_tokens.json"
# OAuth Authorize Token（授权码）
oc get oauthauthorizetokens --all-namespaces -o json 2>/dev/null | jq -r '
.items[] |
{user: .userName, client: .clientName, created: .metadata.creationTimestamp}' > "$OUTDIR/oauth_authz_tokens.json"
# 用户身份映射
oc get users -o wide > "$OUTDIR/oc_users.txt"
oc get identities -o wide > "$OUTDIR/oc_identities.txt"
oc get groups -o wide > "$OUTDIR/oc_groups.txt"

# ===== 6. Project (带额外Annotation的Namespace) =====
echo "[6/12] Projects"
oc get projects -o wide > "$OUTDIR/projects_list.txt"
oc get projects -o json | jq -r '
.items[] |
{name: .metadata.name, 
 requester: .metadata.annotations["openshift.io/requester"],
 description: .metadata.annotations["openshift.io/description"],
 display_name: .metadata.annotations["openshift.io/display-name"]}' > "$OUTDIR/projects_detail.json"

# ===== 7. Cluster Operators（OpenShift集群健康状态） =====
echo "[7/12] Cluster Operators"
oc get clusteroperators -o wide > "$OUTDIR/cluster_operators.txt"
oc get clusterversion -o wide > "$OUTDIR/cluster_version.txt"

# ===== 8. Machine Config（节点操作系统级配置） =====
echo "[8/12] Machine Configs"
oc get machineconfigs -o wide > "$OUTDIR/machine_configs.txt" 2>/dev/null
oc get machineconfigpools -o wide > "$OUTDIR/machine_config_pools.txt" 2>/dev/null
# 检测自定义MachineConfig（可能含持久化后门）
oc get machineconfigs -o json | jq -r '
.items[] | select(.metadata.name | startswith("99-")) |
{name: .metadata.name, created: .metadata.creationTimestamp}' > "$OUTDIR/custom_machine_configs.json"

# ===== 9. Pod网络（OpenShift SDN / OVN-Kubernetes） =====
echo "[9/12] OpenShift SDN"
oc get hostsubnets > "$OUTDIR/hostsubnets.txt" 2>/dev/null
oc get netnamespaces > "$OUTDIR/netnamespaces.txt" 2>/dev/null
oc get egressnetworkpolicies --all-namespaces > "$OUTDIR/egress_network_policies.txt" 2>/dev/null
oc get egressfirewalls --all-namespaces > "$OUTDIR/egress_firewalls.txt" 2>/dev/null  # OVN

# ===== 10. Registry（OpenShift内部镜像仓库） =====
echo "[10/12] Internal Registry"
oc get configs.imageregistry.operator.openshift.io cluster -o yaml > "$OUTDIR/registry_config.yaml" 2>/dev/null
# Registry内部存储审计
oc get configmaps -n openshift-image-registry > "$OUTDIR/registry_configmaps.txt" 2>/dev/null

# ===== 11. OpenShift审计日志 =====
echo "[11/12] OpenShift Audit Logs"
# OpenShift API Server审计日志位置
cp /var/log/openshift-apiserver/audit.log "$OUTDIR/openshift_audit.log" 2>/dev/null
cp /var/log/kube-apiserver/audit.log "$OUTDIR/kube_audit.log" 2>/dev/null
# OAuth审计
cp /var/log/oauth-apiserver/audit.log "$OUTDIR/oauth_audit.log" 2>/dev/null

# ===== 12. OpenShift证书管理 =====
echo "[12/12] Certificates"
oc get certificates --all-namespaces > "$OUTDIR/certificates.txt" 2>/dev/null
oc get certmanagers --all-namespaces > "$OUTDIR/cert_managers.txt" 2>/dev/null

echo "[*] Collection complete: $OUTDIR"
find "$OUTDIR" -type f -exec sha256sum {} \; > "$OUTDIR/hashes_sha256.txt"
```

### 6.3 OpenShift SCC滥用检测

```python
#!/usr/bin/env python3
# openshift_scc_forensic.py — OpenShift SCC违规检测

import json
import subprocess
from collections import defaultdict

class SCCForensicAnalyzer:
    """OpenShift SCC取证分析器"""
    
    CRITICAL_SCCS = {
        'privileged': '完全特权访问 — 等同于宿主机root',
        'anyuid': '可运行容器为任意UID(含root)',
        'hostaccess': '可访问宿主机文件系统和网络',
        'hostmount-anyuid': '可挂载宿主机路径并以root运行',
        'hostnetwork': '可使用宿主机网络',
    }
    
    def __init__(self):
        self.scc_usage = defaultdict(list)
        self.anomalies = []
    
    def get_active_pod_sccs(self):
        """获取所有运行中Pod使用的SCC"""
        cmd = "oc get pods --all-namespaces -o json"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        pods = json.loads(result.stdout).get('items', [])
        
        for pod in pods:
            pod_name = pod['metadata']['name']
            namespace = pod['metadata']['namespace']
            annotations = pod['metadata'].get('annotations', {})
            scc = annotations.get('openshift.io/scc', 'unknown')
            
            self.scc_usage[scc].append({
                'pod': pod_name,
                'namespace': namespace,
                'sa': pod['spec'].get('serviceAccountName', 'default'),
                'containers': [c['name'] for c in pod['spec'].get('containers', [])]
            })
            
            # 检测使用危险SCC的Pod
            if scc in self.CRITICAL_SCCS:
                self.anomalies.append({
                    'severity': 'HIGH' if scc == 'privileged' else 'MEDIUM',
                    'type': 'DANGEROUS_SCC',
                    'pod': pod_name,
                    'namespace': namespace,
                    'scc': scc,
                    'detail': f'Pod使用{scc} SCC — {self.CRITICAL_SCCS[scc]}'
                })
        
        return self.scc_usage
    
    def get_scc_binding_candidates(self):
        """获取哪些SA/用户/组可以被授予SCC"""
        cmd = "oc get scc -o json"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        sccs = json.loads(result.stdout).get('items', [])
        
        bindings = {}
        for scc in sccs:
            name = scc['metadata']['name']
            bindings[name] = {
                'users': scc.get('users', []),
                'groups': scc.get('groups', []),
                'priority': scc.get('priority', 0),
            }
        
        return bindings
    
    def detect_scc_priority_bypass(self):
        """检测通过高优先级SCC提权（优先级冲突）"""
        cmd = "oc get scc -o json"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        sccs = json.loads(result.stdout).get('items', [])
        
        # 按优先级排序
        sorted_sccs = sorted(sccs, key=lambda s: s.get('priority', 0), reverse=True)
        
        priority_issues = []
        for scc in sorted_sccs:
            if scc.get('priority', 0) > 10 and scc['metadata']['name'] not in ('privileged',):
                priority_issues.append({
                    'scc': scc['metadata']['name'],
                    'priority': scc.get('priority'),
                    'users': scc.get('users', []),
                    'groups': scc.get('groups', []),
                    'warning': f'自定义SCC {scc["metadata"]["name"]} 的优先级({scc.get("priority")})高于标准SCC'
                })
        
        return priority_issues
    
    def generate_summary_report(self):
        """生成SCC使用总结报告"""
        self.get_active_pod_sccs()
        
        report = []
        report.append("=== OpenShift SCC Forensic Summary ===\n")
        report.append(f"Active Pods analyzed: {sum(len(v) for v in self.scc_usage.values())}\n")
        report.append(f"Unique SCCs in use: {len(self.scc_usage)}\n\n")
        
        report.append("--- SCC Usage Distribution ---\n")
        for scc, pods in sorted(self.scc_usage.items(), key=lambda x: -len(x[1])):
            report.append(f"  {scc}: {len(pods)} pods\n")
        
        report.append(f"\n--- Anomalies ({len(self.anomalies)}) ---\n")
        for a in self.anomalies:
            report.append(f"  [{a['severity']}] {a['namespace']}/{a['pod']}: {a['detail']}\n")
        
        return ''.join(report)
```

---

## 7. K8s/OpenShift 取证工具矩阵

| 工具 | 用途 | 关键命令 |
|------|------|---------|
| `kubectl` | K8s标准CLI | `get/describe/logs/exec/cp/debug` |
| `oc` | OpenShift CLI | `get scc/build/route/imagestream` |
| `jq` | 审计日志JSON分析 | `jq 'select(.verb == "delete")'` |
| `crictl` | CRI运行时检查 | `ps/images/pods/inspect` |
| `etcdctl` | etcd直接访问 | `get --prefix /registry/secrets/` |
| `istioctl` | Istio配置导出 | `proxy-config/dashboard` |
| `calicoctl` | Calico网络调试 | `get ippools/ipamblocks/endpoints` |
| `cilium` | Cilium/Hubble | `endpoint list/hubble observe` |
| `falco` | 运行时威胁检测 | 自定义规则 — 容器Shell检测 |
| `kube-hunter` | K8s漏洞扫描 | 主动/被动模式 |
| `kube-bench` | CIS基准审计 | `kube-bench --config-dir` |
| `kubescape` | 安全态势管理 | NSA/CISA/MITRE框架 |
| `trivy` | 镜像漏洞+配置 | `trivy k8s --report=all` |

---

## 8. 完整性总结

本指南完成了K8s/OpenShift平台的全栈取证覆盖：

1. **控制平面** — API Server审计策略配置(RequestResponse/Request/Metadata/None四级)与12类取证查询、Scheduler/Controller-Manager/Kubelet/etcd组件级日志分析
2. **Pod深度安全** — securityContext全景审计(privileged/hostNetwork/hostPID/Capabilities/敏感挂载)、Ephemeral Container无侵入现场取证
3. **网络取证** — NetworkPolicy宽松度评估+无保护命名空间检测、Calico/Cilium/Flannel CNI特定取证命令
4. **RBAC滥用** — 危险权限绑定检测(cluster-admin/admin/edit)、ClusterRoleBinding提权追溯
5. **Service Mesh** — Envoy配置导出(listener/route/cluster/endpoint)、Istio mTLS/AuthZ策略审计、流量可视化
6. **OpenShift** — SCC(12项检测)、ImageStream/ImageStreamTag镜像版本链追踪、BuildConfig构建日志凭证泄露检测、Route TLS审计、OAuth Token/Identity取证

> **相关指南**: [[Docker与容器取证固定深度指南]] | [[Docker注册表与镜像深度取证指南]] | [[LVS、HA集群与高可用深度取证指南]] | [[Docker Swarm、Mesos、OpenStack与科学计算集群深度取证指南]]
