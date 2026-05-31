---
tags: [技术体系, Linux, 容器]
category: Linux取证
aliases: [Docker取证, 容器取证]
related: [服务器取证, 云取证]
---

# Linux 容器取证

## 容器 vs 虚拟机

| 维度 | 容器(Docker/Podman) | 虚拟机 |
|---|---|---|
| 隔离级别 | 进程级（共享内核） | 硬件虚拟化（独立内核） |
| 取证镜像 | 容器文件系统层（OverlayFS） | 完整虚拟磁盘 |
| 数据持久性 | 默认不持久 | 持久 |
| 痕迹来源 | 宿主机上的容器文件 + 日志 | 虚拟磁盘镜像 |

容器取证的挑战：容器停止后 OverlayFS 层保留，但容器内运行时的状态（进程、网络连接、内存）全部消失。

## 一、Docker 证据源

### 宿主机上的关键路径

| 路径 | 内容 |
|---|---|
| `/var/lib/docker/overlay2/` | 容器的文件系统层（OverlayFS） |
| `/var/lib/docker/containers/<id>/` | 容器元数据和日志 |
| `/var/lib/docker/image/overlay2/layerdb/` | 镜像层数据库 |
| `/var/lib/docker/volumes/` | Docker 卷（持久化数据） |
| `/var/lib/docker/network/files/` | 网络配置 |
| `/var/run/docker.sock` | Docker API 套接字 |

### 容器配置文件
```bash
# 容器的完整配置（JSON）
cat /var/lib/docker/containers/<container_id>/config.v2.json

# 关键信息：
# - 启动命令 (Cmd/Entrypoint)
# - 环境变量 (Env) — 常常含有密码/密钥
# - 挂载卷 (Mounts)
# - 网络设置 (NetworkSettings)
# - 创建时间 (Created)
```

### 容器日志
```bash
# 容器 stdout/stderr 日志
cat /var/lib/docker/containers/<id>/<id>-json.log

# 或通过 docker 命令（如守护进程仍在运行）
docker logs <container_name>
docker logs --since 2h <container_name>
```

## 二、取证命令

### 无守护进程的取证（从磁盘直接分析）

```bash
# 列出所有容器（从磁盘）
docker-containers --root /var/lib/docker

# 查看容器文件系统层
ls /var/lib/docker/overlay2/
# 每个目录是一个层，merged/ 是最上层的完整视图

# 挂载容器的文件系统
MOUNT_ID=$(ls /var/lib/docker/overlay2/ | grep <layer_id>)
mount -o ro /var/lib/docker/overlay2/$MOUNT_ID/merged /mnt/container
```

### 有守护进程时的取证

```bash
# 列出所有容器（包括停止的）
docker ps -a

# 查看容器详情
docker inspect <container_name>

# 查看容器文件系统更改
docker diff <container_name>

# 导出容器文件系统
docker export <container_name> > container.tar

# 查看镜像历史
docker history <image_name>

# 查看容器进程（运行时）
docker top <container_name>
```

## 三、OverlayFS 取证

OverlayFS 是多层文件系统，理解层次结构对取证至关重要：

```
Merged View (容器内看到的)
├── Upperdir (容器运行时的修改 — 可写层)
├── Lowerdir (镜像层 — 只读，多层)
└── Workdir (OverlayFS 内部)
```

### 取证价值
- Upperdir 中的文件是容器运行后的修改（被攻击者上传/修改的文件）
- Lowerdir 是原始镜像内容（可用于对比基线）
- 即使容器被删除，层目录可能还保留在磁盘上

```bash
# 查看 OverlayFS 挂载信息
mount | grep overlay

# 查看特定层的文件
ls -la /var/lib/docker/overlay2/<layer_id>/diff/
```

## 四、容器逃跑检测

| 逃跑方法 | 检测线索 |
|---|---|
| `--privileged` 模式 | config.v2.json 中 `"Privileged": true` |
| 挂载宿主机根文件系统 | config.v2.json 中 Mounts 含 `"Source": "/"` |
| Docker socket 挂载 | Mounts 中含 `/var/run/docker.sock` |
| 使用宿主机网络 | `"NetworkMode": "host"` |
| 添加 Linux Capability | `"CapAdd": ["SYS_ADMIN"]` |
| cgroup 逃逸 | 检查 /sys/fs/cgroup/ 下的异常写入 |
| `/proc` 逃逸 | 容器内挂载了宿主机 /proc |

## 五、Kubernetes 取证补充

```bash
# 获取 Pod 列表
kubectl get pods -A

# Pod 详情
kubectl describe pod <pod_name> -n <namespace>

# Pod 日志
kubectl logs <pod_name> -n <namespace> --previous

# 导出 Pod YAML（含环境变量、挂载卷等）
kubectl get pod <pod_name> -n <namespace> -o yaml
```

## 相关页面

- [[03-技术体系/03.12-服务器取证/Docker容器取证|Docker 容器取证（服务器）]]
- [[03-技术体系/03.7-云取证/容器与K8s取证|容器与 K8s 取证]]
- [[03-技术体系/03.2-操作系统取证/Linux取证框架|Linux 取证框架]]
