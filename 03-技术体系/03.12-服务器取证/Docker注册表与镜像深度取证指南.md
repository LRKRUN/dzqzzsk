# Docker 注册表与镜像深度取证指南

> 服务器取证·容器篇——覆盖 Docker Registry（Hub / Harbor / 私有仓库）/ Dockerfile 逆向与恶意分析 / 镜像供应链取证 / 数据持久化深度分析的体系化取证方法论。

---

## 一、Docker Registry 取证

### 1.1 Registry API 取证枚举

Registry 是容器镜像的分发中心，无论官方 Docker Hub、私有 Harbor 还是云 ECR/ACR，均遵循 OCI Distribution Spec API。

```bash
#!/bin/bash
# registry_forensic_enum.sh — Docker Registry 取证枚举

REGISTRY="${1:?Usage: $0 <registry_url>}"  # 如 https://harbor.internal 或 https://registry-1.docker.io

# ===== 1. 基础发现 =====
echo "===== Registry 基本信息 ====="

# API 版本
curl -s "https://$REGISTRY/v2/" | jq '.' 2>/dev/null

# 目录列举(_catalog——可能需认证)
echo ""
echo "===== 镜像仓库列表 ====="
curl -s -u "${REG_USER}:${REG_PASS}" "https://$REGISTRY/v2/_catalog" | jq '.repositories[]' 2>/dev/null

# ===== 2. 特定镜像标签枚举 =====
echo ""
echo "===== 镜像标签枚举 ====="
enumerate_tags() {
    local repo="$1"
    curl -s -u "${REG_USER}:${REG_PASS}" \
      "https://$REGISTRY/v2/$repo/tags/list" | jq '.tags[]' 2>/dev/null
}

# ===== 3. Manifest 分析(取证核心) =====
echo ""
echo "===== Image Manifest 取证 ====="
get_manifest() {
    local repo="$1"; local tag="$2"
    
    # OCI Image Manifest (每条指令对应一个layer)
    curl -s -u "${REG_USER}:${REG_PASS}" \
      -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
      "https://$REGISTRY/v2/$repo/manifests/$tag" | \
      jq '{
        schemaVersion: .schemaVersion,
        mediaType: .mediaType,
        layers: [.layers[]? | {
          size: .size,
          digest: .digest,
          mediaType: .mediaType
        }],
        config: {
          size: .config.size,
          digest: .config.digest,
          mediaType: .config.mediaType
        }
      }' 2>/dev/null
}

# ===== 4. Image Config 取证 =====
get_image_config() {
    local repo="$1"; local tag="$2"
    
    # 获取config digest
    local config_digest=$(curl -s -u "${REG_USER}:${REG_PASS}" \
      -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
      "https://$REGISTRY/v2/$repo/manifests/$tag" | \
      jq -r '.config.digest' 2>/dev/null)
    
    # 下载blob (config JSON)
    curl -s -L -u "${REG_USER}:${REG_PASS}" \
      "https://$REGISTRY/v2/$repo/blobs/$config_digest" | jq '{
        created: .created,
        architecture: .architecture,
        os: .os,
        env: .config.Env,
        cmd: .config.Cmd,
        entrypoint: .config.Entrypoint,
        workingdir: .config.WorkingDir,
        user: .config.User,
        exposed_ports: .config.ExposedPorts,
        volumes: .config.Volumes,
        history: [.history[]? | {
          created: .created,
          created_by: .created_by,
          empty_layer: .empty_layer
        }]
      }' 2>/dev/null
}

# 使用示例
enumerate_tags "library/nginx"
get_manifest "library/nginx" "latest"
get_image_config "library/nginx" "latest"
```

### 1.2 私有 Registry 取证（Harbor / 阿里云ACR）

**Harbor 私有 Registry：**
```bash
#!/bin/bash
# harbor_forensic_collection.sh

HARBOR_DIR="${1:-/opt/harbor}"
OUTDIR="/tmp/harbor_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Harbor 取证采集..."

# Harbor使用docker-compose管理，PostgreSQL存储元数据
# 核心容器: harbor-core, harbor-db, harbor-jobservice, registry, registryctl

# 1. Harbor 配置
cp "$HARBOR_DIR/harbor.yml" "$OUTDIR/" 2>/dev/null
cp "$HARBOR_DIR/docker-compose.yml" "$OUTDIR/" 2>/dev/null

# 2. Harbor 数据库取证(PostgreSQL)
docker exec harbor-db pg_dump -U postgres registry > "$OUTDIR/harbor_db_dump.sql" 2>/dev/null

# 关键数据库表:
#   project — 项目(ID, name, public, owner_id)
#   repository — 仓库(ID, name, project_id)
#   artifact — 镜像制品(ID, digest, size, push_time, pull_time)
#   tag — 标签(ID, name, artifact_id)
#   harbor_user — 用户
#   access_log — 访问审计(★取证核心★: username, repo_name, operation, op_time, 源IP)
#   audit_log — 操作审计(项目创建/删除, 成员变更, 配置修改)

# 3. Registry 日志
mkdir -p "$OUTDIR/registry_logs"
docker cp harbor-registry:/var/log/registry/ "$OUTDIR/registry_logs/" 2>/dev/null

# 4. Harbor Core 日志(API访问审计)
docker logs harbor-core --since 168h > "$OUTDIR/harbor_core_logs.txt" 2>&1

# 5. 提取Harbor审计日志中的关键信息
echo ""
echo "=== 关键取证指标(Harbor审计) ==="
grep -iE "DELETE|REMOVE|unauthorized|auth.*fail|pull.*denied" "$OUTDIR/harbor_core_logs.txt" | tail -30
```

**阿里云 ACR (容器镜像服务)：**
```bash
# ACR 访问审计通过 ActionTrail 获取
aliyun actiontrail LookupEvents \
  --ServiceName cr \
  --StartTime "2024-03-01T00:00:00Z" \
  --EndTime "2024-03-18T00:00:00Z" \
  --MaxResults 50

# 关键事件:
#  GetRepository, ListRepository — 仓库枚举
#  DeleteRepository, DeleteNamespace — 删除证据销毁
#  GetAuthorizationToken — 登录凭证获取(docker login)
#  CreateRepoBuildRule — 自动构建规则(供应链后门)
#  CreateChartNamespace — Helm Chart仓库操作
```

### 1.3 Docker 客户端凭证取证

```bash
# Docker 客户端存储的 Registry 凭证
# Linux: ~/.docker/config.json
# Windows: %USERPROFILE%\.docker\config.json

# 检查凭证存储
cat ~/.docker/config.json 2>/dev/null | jq '{
  auths: .auths,
  credsStore: .credsStore,
  credHelpers: .credHelpers
}'

# 解码base64凭证(auth字段 = base64(username:password))
cat ~/.docker/config.json | jq -r '.auths | to_entries[] | "\(.key) → \(.value.auth)"' 2>/dev/null | \
  while read line; do
    registry=$(echo "$line" | awk -F' → ' '{print $1}')
    auth=$(echo "$line" | awk -F' → ' '{print $2}')
    if [ "$auth" != "null" ]; then
        decoded=$(echo "$auth" | base64 -d 2>/dev/null)
        echo "  $registry: $decoded"
    fi
done

# 检查外部凭证助手
# docker-credential-pass, docker-credential-secretservice, docker-credential-osxkeychain
ls -la $(which docker-credential-* 2>/dev/null)

# 列出所有已登录的Registry
docker system info 2>/dev/null | grep -A20 "Registry"
```

---

## 二、Dockerfile 取证

### 2.1 Dockerfile 逆向重建

从已存在的Docker镜像重建Dockerfile：

```bash
#!/bin/bash
# dockerfile_reconstruct.sh — 从镜像重建Dockerfile

IMAGE="${1:?Usage: $0 <image:tag>}"

echo "===== Dockerfile 逆向重建: $IMAGE ====="

# 方法1: docker history(显示层构建命令)
echo ""
echo "--- docker history ---"
docker history --no-trunc --format 'table {{.CreatedBy}}' "$IMAGE"

# 方法2: docker image inspect(完整层信息)
echo ""
echo "--- layer details ---"
docker image inspect "$IMAGE" | jq -r '.[0].RootFS.Layers[]'

# 方法3: 使用 dive 查看每层文件变更
# dive "$IMAGE"

# 方法4: 使用 dfimage 别名(从history重建Dockerfile风格输出)
# alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm ghcr.io/laniksj/dfimage"
# dfimage "$IMAGE"

# 方法5: 使用 whaler (从镜像层重建Dockerfile)
# docker run -v /var/run/docker.sock:/var/run/docker.sock --rm pegleg/whaler "$IMAGE"

# 方法6: 完全手动重建
echo ""
echo "--- 手动重建Dockerfile ---"
docker image inspect "$IMAGE" | jq -r '
  .[0].Config | {
    FROM: "FROM (基础镜像需通过RootFS Layers推断)",
    ENV: (.Env // []),
    CMD: (.Cmd // []),
    ENTRYPOINT: (.Entrypoint // []),
    WORKDIR: .WorkingDir,
    USER: .User,
    EXPOSE: (.ExposedPorts // {} | keys),
    VOLUME: (.Volumes // {} | keys),
    LABEL: .Labels,
    HEALTHCHECK: .Healthcheck
  }' 2>/dev/null

echo ""
echo "--- 各层创建指令(docker history) ---"
docker history --no-trunc "$IMAGE" | tac | awk 'NR>1 {print NR-1, $0}'
```

### 2.2 Dockerfile 恶意指令检测

```python
#!/usr/bin/env python3
"""
dockerfile_malicious_scanner.py — Dockerfile 恶意指令检测引擎
检测: 凭证泄露、后门注入、供应链攻击、层逃逸(CVE-2025-9074/gh0stEdit)
"""
import re
from pathlib import Path

class DockerfileMaliciousScanner:
    
    # 高危模式库
    CREDENTIAL_PATTERNS = [
        (r'(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\s*[=:]\s*\S+',
         'HIGH', '凭证硬编码'),
        (r'(?i)(-----BEGIN\s+(RSA|DSA|EC|OPENSSH|PGP)\s+PRIVATE\s+KEY-----)',
         'CRITICAL', '私钥嵌入'),
        (r'(?i)(mongodb|mysql|postgres|redis)://[^@\s]+@',
         'CRITICAL', '数据库连接字符串(含密码)'),
        (r'(?i)AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AZURE_STORAGE_KEY',
         'HIGH', '云凭证暴露'),
    ]
    
    DANGEROUS_INSTRUCTIONS = [
        (r'curl\s+.*\|\s*(bash|sh|python)', 'CRITICAL', 'curl-pipe-bash(远程代码执行)'),
        (r'wget\s+.*\|\s*(bash|sh)', 'CRITICAL', 'wget-pipe-shell(远程代码执行)'),
        (r'nc\s+-[nlvp]|ncat\s+-[nlvp]|socat\s+', 'HIGH', '反向Shell监听器'),
        (r'/dev/tcp/', 'CRITICAL', 'Bash TCP反向Shell'),
        (r'chmod\s+[0-7]*7[0-7]*7\s+/etc/(shadow|passwd|sudoers)', 'CRITICAL', '系统文件权限修改'),
        (r'useradd|adduser|usermod.*-aG\s+(sudo|wheel|root)', 'HIGH', '后门用户创建'),
        (r'ssh-keygen|ssh-copy-id|authorized_keys', 'MEDIUM', 'SSH密钥部署(可能为后门)'),
        (r'(?i)(wget|curl).*\.(onion|tor2web)', 'HIGH', '暗网资源下载'),
        (r'crontab\s+-[el]|echo.*>>\s*/etc/crontab|echo.*>>\s*/var/spool/cron',
         'MEDIUM', 'Cron持久化'),
        (r'systemctl\s+enable|update-rc\.d', 'MEDIUM', 'Systemd服务持久化'),
    ]
    
    COPY_ATTACK_PATTERNS = [
        # gh0stEdit (2025.06): 层访问漏洞——镜像历史与实际层内容不一致
        # CVE-2025-9074: COPY 指令可被用于路径穿越
        (r'COPY\s+\.\.\/', 'CRITICAL', 'COPY上级目录(路径穿越风险)'),
        (r'COPY\s+--from=0', 'MEDIUM', 'COPY from stage 0(多阶段构建污染)'),
        (r'COPY\s+.*\.ssh|.*\.gnupg|.*\.aws', 'HIGH', 'COPY敏感目录'),
        (r'COPY\s+.*\.git', 'MEDIUM', 'COPY .git目录(源码泄露)'),
    ]
    
    BASE_IMAGE_RISKS = [
        (r'FROM\s+(?!.*:.*(alpine|slim|distroless)).*:latest', 'MEDIUM',
         'latest标签(不可重复构建)'),
        (r'FROM\s+(?!.*(alpine|slim|slim-)).*:(?!.*(alpine|slim)).*',
         'LOW', '全量基础镜像(size>100MB可能存在攻击面)'),
    ]
    
    def __init__(self, dockerfile_path):
        self.path = Path(dockerfile_path)
        self.findings = []
        self.lines = []
    
    def load(self):
        with open(self.path, 'r') as f:
            self.lines = f.readlines()
        return self
    
    def scan_all(self):
        self._scan_patterns(self.CREDENTIAL_PATTERNS, '凭证泄露')
        self._scan_patterns(self.DANGEROUS_INSTRUCTIONS, '恶意指令')
        self._scan_patterns(self.COPY_ATTACK_PATTERNS, 'COPY攻击')
        self._scan_patterns(self.BASE_IMAGE_RISKS, '基础镜像风险')
        
        self._check_layer_smuggling()
        self._check_secret_cleanup()
        
        return self.findings
    
    def _scan_patterns(self, patterns, category):
        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or not stripped:
                continue
            for pattern, severity, description in patterns:
                if re.search(pattern, stripped):
                    self.findings.append({
                        'line': line_no,
                        'category': category,
                        'severity': severity,
                        'description': description,
                        'snippet': stripped[:120]
                    })
    
    def _check_layer_smuggling(self):
        """检测gh0stEdit风格层走私攻击——通过分析RUN指令链的层关系"""
        run_commands = [(i, l.strip()) for i, l in enumerate(self.lines, 1)
                       if l.strip().upper().startswith('RUN ')]
        
        for i in range(len(run_commands) - 1):
            current_line, current_cmd = run_commands[i]
            next_line, next_cmd = run_commands[i+1]
            
            # 典型走私模式: 写文件→RUN(在单独层执行) → 下一层删除文件
            # 文件在中间层存在，但最终镜像中"不可见"
            if re.search(r'(?i)(wget|curl|cp|dd|tee).*>(/tmp/|/var/tmp/)', current_cmd) and \
               re.search(r'(?i)rm\s+-[rf].*(/tmp/|/var/tmp/)', next_cmd):
                self.findings.append({
                    'line': current_line,
                    'category': '层走私',
                    'severity': 'HIGH',
                    'description': 'gh0stEdit风格——文件写入后在下层删除(中间层残留)',
                    'snippet': current_cmd[:120]
                })
    
    def _check_secret_cleanup(self):
        """检测秘密清理是否有效——在Dockerfile中'删除'的秘密仍存在于中间层"""
        for line_no, line in enumerate(self.lines, 1):
            stripped = line.strip().upper()
            # 检测 "安装→使用秘密→删除" 的无效清理模式
            if stripped.startswith('RUN ') and \
               re.search(r'(?i)rm\s+-[rf].*(/tmp/|\.secret|\.key|\.pem|id_rsa)', stripped):
                self.findings.append({
                    'line': line_no,
                    'category': '秘密清理无效',
                    'severity': 'HIGH',
                    'description': '秘密文件在RUN中删除-但仍存在于该层(层不可变-RUN内删除无效)',
                    'snippet': line.strip()[:120],
                    'recommendation': '使用BuildKit secret mounts(--mount=type=secret)而非层内删除'
                })
    
    def report(self):
        print(f"\n===== Dockerfile 恶意检测报告: {self.path} =====")
        severities = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for f in self.findings:
            severities[f['severity']] = severities.get(f['severity'], 0) + 1
        
        print(f"  CRITICAL: {severities['CRITICAL']}  HIGH: {severities['HIGH']}  "
              f"MEDIUM: {severities['MEDIUM']}  LOW: {severities['LOW']}")
        
        categories = {}
        for f in self.findings:
            cat = f['category']
            if cat not in categories:
                categories[cat] = []
            categories[cat].append(f)
        
        for cat, findings in categories.items():
            print(f"\n--- {cat} ({len(findings)}) ---")
            for f in findings[:10]:  # 每类最多显示10条
                print(f"  [{f['severity']}] L{f['line']}: {f['description']}")
                print(f"    {f['snippet']}")

# 命令行使用
if __name__ == '__main__':
    import sys
    scanner = DockerfileMaliciousScanner(sys.argv[1] if len(sys.argv) > 1 else 'Dockerfile')
    scanner.load().scan_all()
    scanner.report()
```

### 2.3 GhostEdit (2025) 层走私检测

```
gh0stEdit 攻击模型 (arXiv:2506.08218, Mills et al. 2025):
  
  Docker 镜像构造过程:
  ┌─────────────────────────────────────────────────────┐
  │ Layer 1: FROM ubuntu:22.04                         │
  │ Layer 2: RUN apt-get update && apt-get install ... │
  │ Layer 3: COPY app.py /app/                         │
  │ Layer 4: RUN echo "clean" && rm /tmp/payload       │ ← 合法的history
  │                                                     │
  │ gh0stEdit 修改Layer 3的tar blob:                     │
  │   → 在app.py同级目录插入 /app/backdoor.py            │
  │   → 不修改Image Config和Manifest(history不变)        │
  │   → Docker Content Trust签名仍然"有效"               │
  │                                                     │
  │ 检测方法: 逐层解压tar blob → 重建实际文件树           │
  │          → 与docker history声称的文件变更对比         │
  │          → 不一致 = gh0stEdit攻击                    │
  └─────────────────────────────────────────────────────┘
```

```bash
#!/bin/bash
# ghostedit_detect.sh — gh0stEdit 层走私检测

# 从docker save的tar文件中逐层验证
IMAGE_TAR="$1"
WORKDIR="/tmp/ghostedit_check_$$"
mkdir -p "$WORKDIR"

# 解压镜像
tar xf "$IMAGE_TAR" -C "$WORKDIR"

# 遍历每个层的tar blob并列出文件
echo "===== 逐层文件列表(检测与history不一致) ====="

for layer_dir in "$WORKDIR"/blobs/sha256/*; do
    layer_hash=$(basename "$layer_dir")
    
    # 仅处理layer类型的blob(非config)
    if file "$layer_dir" | grep -q "gzip compressed"; then
        echo ""
        echo "Layer: $layer_hash"
        # 解压并列出该层的所有文件
        gzip -dc "$layer_dir" | tar -tvf - 2>/dev/null | head -20
    fi
done

# 与docker history对比
echo ""
echo "===== Docker History(声称的层变更) ====="
docker history --no-trunc "${2:-test-image}" 2>/dev/null

echo ""
echo "提示: 对比逐层文件列表和docker history输出"
echo "      如果某层包含history中未提及的文件 → gh0stEdit攻击迹象"

rm -rf "$WORKDIR"
```

---

## 三、Docker 数据持久化深度取证

### 3.1 三种持久化模型取证

```
Docker 容器数据存储模型:
┌───────────────────────────────────────────────────────────┐
│ 模型1: Volumes (Named/Anonymous)                          │
│   /var/lib/docker/volumes/<name>/_data/                   │
│   生命周期: 独立于容器(docker rm不删除; 需docker volume rm) │
│   取证价值: 即使在容器被删除后数据仍可恢复                     │
│                                                           │
│ 模型2: Bind Mounts                                        │
│   /host/path:/container/path                              │
│   生命周期: 跟随主机文件系统(rm容器不影响主机文件)             │
│   取证价值: 容器与主机的双向数据通道(横向移动路径)             │
│                                                           │
│ 模型3: tmpfs Mounts                                       │
│   --tmpfs /container/path                                 │
│   生命周期: 容器停止即消失(仅存于RAM)                        │
│   取证价值: 仅可从运行中容器的内存镜像中恢复                    │
└───────────────────────────────────────────────────────────┘
```

### 3.2 Docker 持久化取证采集脚本

```bash
#!/bin/bash
# docker_persistence_forensic.sh — Docker 持久化层完整采集

OUTDIR="/tmp/docker_persistence_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Docker 持久化取证..."

# ===== 1. Volume 清单与详情 =====
echo "[1] Named/Anonymous Volumes"
docker volume ls > "$OUTDIR/volume_list.txt"

# 每个volume的详细信息
docker volume ls -q | while read vol; do
    echo "=== Volume: $vol ===" >> "$OUTDIR/volume_details.txt"
    docker volume inspect "$vol" | jq '.' >> "$OUTDIR/volume_details.txt" 2>/dev/null
    
    # 复制volume数据
    vol_dir="$OUTDIR/volumes/$vol"
    mkdir -p "$vol_dir"
    if docker run --rm -v "$vol:/data" alpine tar czf - -C /data . 2>/dev/null > "$vol_dir/data.tar.gz"; then
        sha256sum "$vol_dir/data.tar.gz" > "$vol_dir/data.tar.gz.sha256"
    fi
done

# ===== 2. Bind Mounts 采集 =====
echo "[2] Bind Mounts"
docker ps -q | while read cid; do
    name=$(docker inspect "$cid" | jq -r '.[0].Name' | sed 's/^\///')
    echo "=== Container: $name ===" >> "$OUTDIR/bind_mounts.txt"
    docker inspect "$cid" | jq -r '.[0].Mounts[] | select(.Type=="bind") | 
      "  Source: \(.Source) → Destination: \(.Destination) [\(.Mode)]"' >> "$OUTDIR/bind_mounts.txt"
done

# ===== 3. tmpfs Mounts =====
echo "[3] tmpfs Mounts"
docker ps -q | while read cid; do
    name=$(docker inspect "$cid" | jq -r '.[0].Name' | sed 's/^\///')
    tmpfs_count=$(docker inspect "$cid" | jq '[.[0].Mounts[] | select(.Type=="tmpfs")] | length')
    if [ "$tmpfs_count" -gt 0 ]; then
        echo "Container: $name (tmpfs mounts: $tmpfs_count)" >> "$OUTDIR/tmpfs_mounts.txt"
        docker inspect "$cid" | jq '.[0].Mounts[] | select(.Type=="tmpfs")' >> "$OUTDIR/tmpfs_mounts.txt"
    fi
done

# ===== 4. 跨容器共享Volume检测 =====
echo "[4] 跨容器共享Volume检测"
docker volume ls -q | while read vol; do
    containers=$(docker ps -a --filter "volume=$vol" --format '{{.Names}}' 2>/dev/null)
    container_count=$(echo "$containers" | grep -c . 2>/dev/null || echo 0)
    if [ "$container_count" -gt 1 ]; then
        echo "  Volume $vol 共享于 $container_count 个容器:" >> "$OUTDIR/shared_volumes.txt"
        echo "    $containers" >> "$OUTDIR/shared_volumes.txt"
        echo "    (可能为横向移动通道/数据交换点)" >> "$OUTDIR/shared_volumes.txt"
    fi
done

# ===== 5. Docker Compose 持久化分析 =====
echo "[5] Docker Compose 持久化配置"
find / -maxdepth 4 -name "docker-compose*.yml" -o -name "docker-compose*.yaml" 2>/dev/null | while read compose_file; do
    echo "=== $compose_file ===" >> "$OUTDIR/compose_volumes.txt"
    grep -A5 "volumes:" "$compose_file" >> "$OUTDIR/compose_volumes.txt" 2>/dev/null
done

# ===== 6. /var/lib/docker 直接取证 =====
echo "[6] Docker 根目录元数据"
DOCKER_ROOT="/var/lib/docker"
ls -laR "$DOCKER_ROOT/volumes/" > "$OUTDIR/docker_volumes_fs.txt" 2>/dev/null
ls -laR "$DOCKER_ROOT/overlay2/" > "$OUTDIR/docker_overlay2_fs.txt" 2>/dev/null

# ===== 7. 容器退出后残留数据 =====
echo "[7] 已退出容器残留Volume"
docker ps -a --filter "status=exited" --format '{{.Names}}' | while read cname; do
    volumes=$(docker inspect "$cname" | jq -r '.[0].Mounts[]?.Name' 2>/dev/null)
    if [ -n "$volumes" ]; then
        echo "Container: $cname (EXITED)" >> "$OUTDIR/exited_container_volumes.txt"
        echo "  Volumes: $volumes" >> "$OUTDIR/exited_container_volumes.txt"
    fi
done

echo ""
echo "[√] 持久化取证完成: $OUTDIR"
```

### 3.3 数据持久化生命周期追踪

| 操作 | Volume | Bind Mount | tmpfs | 容器文件系统(CoW) |
|------|--------|------------|-------|-------------------|
| `docker stop` | 保留 | 保留 | **消失** | 保留 |
| `docker start` | 保留 | 保留 | 重建(空) | 保留 |
| `docker restart` | 保留 | 保留 | **消失→重建** | 保留 |
| `docker rm` | **保留** | 保留(主机) | **消失** | **消失** |
| `docker rm -v` | **删除** | 保留(主机) | **消失** | **消失** |
| `docker volume rm` | **删除** | N/A | N/A | N/A |
| `docker-compose down` | 保留 | 保留(主机) | **消失** | **消失** |
| `docker-compose down -v` | **删除** | 保留(主机) | **消失** | **消失** |
| 主机磁盘快照恢复 | 恢复到快照时状态 | 恢复到快照时状态 | **消失** | 恢复到快照时状态 |

---

## 四、镜像供应链取证

### 4.1 SBOM / 签名验证

```bash
#!/bin/bash
# image_supply_chain_forensic.sh

IMAGE="$1"

echo "===== 镜像供应链取证: $IMAGE ====="

# 1. SBOM 生成 (Software Bill of Materials)
echo "[1] SBOM 生成"
syft "$IMAGE" -o json > "sbom_$(echo $IMAGE | tr '/:' '_').json" 2>/dev/null && \
  echo "  SBOM已生成: sbom_$(echo $IMAGE | tr '/:' '_').json" || \
  echo "  syft未安装(brew install syft / apt install syft)"

# 2. Docker Content Trust (DCT) 签名状态
echo ""
echo "[2] 镜像签名验证"
DOCKER_CONTENT_TRUST=1 docker trust inspect "$IMAGE" 2>/dev/null | jq '.' || \
  echo "  未签名或DCT未启用"

# 3. Cosign 签名验证 (Sigstore)
echo ""
echo "[3] Cosign签名验证"
cosign verify "$IMAGE" 2>/dev/null && echo "  Cosign签名有效" || echo "  无Cosign签名"

# 4. cosign verify-attestation (SLSA Provenance)
echo ""
echo "[4] SLSA Provenance 验证"
cosign verify-attestation --type slsaprovenance "$IMAGE" 2>/dev/null | jq '.' || \
  echo "  无SLSA Provenance声明"

# 5. Trivy CVE + 密钥扫描
echo ""
echo "[5] 漏洞与密钥扫描"
trivy image --severity HIGH,CRITICAL "$IMAGE" 2>/dev/null | head -30

# 6. 基础镜像溯源
echo ""
echo "[6] 基础镜像溯源(第1层FROM)"
docker history --no-trunc "$IMAGE" 2>/dev/null | tail -3
```

### 4.2 OCI Image Spec 层级结构取证

```
OCI 镜像结构:
┌─────────────────────────────────────────────────────────┐
│ Image Index (manifest list — 多架构镜像)                 │
│   └── Manifest (per-arch):                              │
│       ├── config (JSON):                                │
│       │   ├── created, architecture, os                  │
│       │   ├── config.Env, Cmd, Entrypoint, WorkingDir    │
│       │   └── rootfs.diff_ids[]  ← 每层的diff ID         │
│       └── layers[]:                                     │
│           └── [layer.tar.gz] × N                        │
│               (每层是一个tar.gz，包含相对文件系统的增量)     │
│                                                         │
│ Content-Addressable Storage:                             │
│   sha256(file) = blob name                              │
│   同一内容=同一digest=全局去重                             │
│   取证优势: 每个blob有唯一身份，可追踪跨镜像共享             │
└─────────────────────────────────────────────────────────┘
```

---

## 五、Docker 镜像清理与垃圾回收取证

```bash
#!/bin/bash
# docker_dangling_gc_forensic.sh — 悬空镜像与GC取证

echo "===== Docker 废弃资源取证 ====="

# 1. 悬空镜像(dangling——标签被覆盖但层仍存在)
echo "[1] 悬空镜像"
docker images -f "dangling=true" --format 'table {{.ID}}\t{{.CreatedAt}}\t{{.Size}}\t{{.Repository}}'

# 2. 悬空构建缓存
echo ""
echo "[2] BuildKit 构建缓存"
docker buildx du 2>/dev/null  # BuildKit缓存磁盘使用
docker system df 2>/dev/null   # 所有Docker磁盘使用

# 3. 检查docker system prune 历史(可能销毁证据)
echo ""
echo "[3] 最近的prune操作"
grep -i "prune\|rmi.*force\|system.*df" /root/.bash_history /home/*/.bash_history 2>/dev/null

# 4. 从/var/lib/docker中恢复已删除但未GC的层
echo ""
echo "[4] overlay2 中存在的层(包括悬空)"
ls -la /var/lib/docker/overlay2/ | grep -vE "^\s*l$" | wc -l
echo "  个层目录存在于 overlay2/"

# 5. Docker构建缓存检查(/var/lib/docker/buildkit/)
echo ""
echo "[5] BuildKit缓存"
if [ -d /var/lib/docker/buildkit ]; then
    du -sh /var/lib/docker/buildkit/*
fi
```

---

## 六、Docker Swarm / K8s 联动取证

### 6.1 Docker Swarm 取证

```bash
#!/bin/bash
# docker_swarm_forensic.sh

echo "===== Docker Swarm 取证 ====="

# Swarm 集群状态
echo "[1] Swarm集群成员"
docker node ls 2>/dev/null

# 服务清单
echo ""
echo "[2] 部署的服务"
docker service ls 2>/dev/null

# 每个服务的详细配置
docker service ls -q 2>/dev/null | while read svc; do
    echo "=== Service: $svc ===" >> /tmp/swarm_services.txt
    docker service inspect "$svc" | jq '.[0].Spec' 2>/dev/null >> /tmp/swarm_services.txt
done

# Swarm Raft日志(manager节点)
echo ""
echo "[3] Swarm Raft日志(加密密钥/配置变更)"
ls -la /var/lib/docker/swarm/ 2>/dev/null

# Swarm网络
echo ""
echo "[4] Overlay网络"
docker network ls --filter "driver=overlay" 2>/dev/null

# Swarm Secrets
echo ""
echo "[5] Swarm Secrets"
docker secret ls 2>/dev/null
# docker secret inspect <secret_name>  # 可查看secret元数据(非内容)
```

### 6.2 K8s联动取证快速索引

```bash
# 与Docker层联动的K8s证据(继 Docker与容器取证固定深度指南.md 之后)
# K8s节点上的Docker/Pod对应关系

# K8s Pod→Docker 容器映射
kubectl get pods -A -o json | jq -r '.items[] | "\(.metadata.namespace)/\(.metadata.name) → \(.status.containerStatuses[]?.containerID)"'

# K8s Volume与Docker Volume关联
kubectl get pv -A -o json | jq -r '.items[] | "PV: \(.metadata.name) → \(.spec.csi.volumeHandle // .spec.hostPath.path // .spec.nfs.server)"'
```

---

## 七、2025-2026 容器取证前沿

| 趋势 | 描述 | 影响 |
|------|------|------|
| **gh0stEdit 层走私** | OCI层篡改绕过history+DCT签名 (2025.06) | 必须逐层解压验证，不能依赖history |
| **COSOCO CV检测** | 将镜像文件系统转像素图像→CV模型分类恶意/正常 (2025.06) | 新型检测范式，3364样本数据集 |
| **BuildKit Secret Mounts** | `--mount=type=secret` 秘密不写入层 | 减少层泄露风险但秘密使用过程更难追踪 |
| **SLSA L3 构建证明** | 构建环境/参数/依赖的加密声明 | 供应链可追溯性大幅增强 |
| **SBOM 强制化** | 越来越多Registry要求SBOM上传 | 取证人员可直接查询SBOM了解组件构成 |
| **WASM/WASI容器** | 非传统Linux容器(仅WASM运行时) | 新类型容器取证方法论空白 |
| **Rootless Docker** | 非root运行Docker守护进程 | 取证路径从/var/lib/docker变为~/.local/share/docker |

---

## 八、取证检查清单

**Registry 取证：**
- [ ] 枚举 `/_catalog` → 所有仓库清单
- [ ] 枚举每个仓库的 `/tags/list` → 所有标签
- [ ] 下载关键镜像的 Manifest + Config JSON
- [ ] Harbor/私有Registry审计日志(access_log/audit_log表)导出
- [ ] Registry容器日志采集(harbor-core, registry, registryctl)
- [ ] 云 Registry (ECR/ACR/GCR) ActionTrail/CloudTrail事件导出
- [ ] `~/.docker/config.json` 凭证解码与分析

**Dockerfile 取证：**
- [ ] `docker history` → 层构建命令还原
- [ ] 恶意指令检测(凭证硬编码/curl-pipe-bash/后门用户/私钥嵌入)
- [ ] gh0stEdit 层走私检测(逐层 tar blob 与 history 对比)
- [ ] Secret 清理有效性验证(RUN内rm无效→需BuildKit secret mount)
- [ ] COPY 路径穿越检测(`COPY ../` 模式)
- [ ] FROM 基础镜像审计(latest标签/未签名/非官方镜像)

**持久化取证：**
- [ ] Volume清单 + 数据备份
- [ ] Bind Mount 映射关系（重点：敏感主机路径如 /etc, /var/run/docker.sock）
- [ ] 跨容器共享 Volume 检测（横向移动通道）
- [ ] 退出容器残留 Volume 恢复
- [ ] Docker Compose volume 声明分析
- [ ] tmpfs 消失取证指导（仅内存镜像可恢复）

**供应链取证：**
- [ ] SBOM 生成 (syft / trivy / grype)
- [ ] 签名验证 (DCT / Cosign / Notary)
- [ ] SLSA Provenance 声明检查
- [ ] 基础镜像 CVE 扫描
- [ ] 跨镜像共享 Blob 去重分析（当多镜像共享同一恶意层时）
