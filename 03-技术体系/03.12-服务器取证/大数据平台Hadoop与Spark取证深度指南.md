# 大数据平台(Hadoop/Spark)取证深度指南

> 服务器取证·大数据平台篇——覆盖 Hadoop HDFS / Spark / YARN / Hive / HBase / ZooKeeper / Kafka 生态系统的取证方法论，从分布式架构下的证据定位、RAM优先采集到数据块重建。

---

## 一、Hadoop 架构取证基础

### 1.1 分布式架构的取证挑战

```
传统取证: [单台服务器] → dd全盘镜像 → 分析
大数据取证: [NameNode×1] + [DataNode×N] + [ResourceManager] + [NodeManager×N]
            └── PB级数据, 全盘镜像需要56+天, 不可行
            └── 解决方案: RAM优先 + 定向采集 + 分布式分析
```

**Hadoop 核心组件与取证价值：**

| 组件 | 角色 | 取证价值 | 易失性 |
|------|------|----------|--------|
| **NameNode** | 元数据管理(文件→块映射) | **最关键**——块到DataNode的物理偏移映射 | 极高(仅存于RAM) |
| **DataNode** | 数据块存储 | 实际数据块文件(包括已删除但未覆盖的块) | 中(块文件持久，但过期会被删除) |
| **Secondary NameNode** | 检查点合并 | Fsimage+Edits合并副本 | 中 |
| **ResourceManager** | YARN资源调度 | 应用历史、队列状态、用户提交记录 | 中 |
| **NodeManager** | YARN节点代理 | 容器日志、本地应用状态 | 中 |
| **JobHistory Server** | MR/Spark作业历史 | 作业配置、执行时间线、输入输出路径 | 低(持久化日志) |

### 1.2 NameNode —— 集群取证核心

```
NameNode 关键证据文件:
┌─────────────────────────────────────────────────────────────┐
│ /dfs/name/current/                                          │
│   ├── fsimage_0000000000000123456     ← 文件系统元数据快照     │
│   │   (inode→block映射, 权限, 时间戳, 复制因子)               │
│   ├── fsimage_0000000000000123456.md5 ← 完整性校验            │
│   ├── edits_0000000000000123457-0000000000000234567           │
│   │   ← 事务日志(所有文件变更操作——创建/删除/重命名/追加)      │
│   ├── edits_inprogress_0000000000000234568 ← 当前活跃事务      │
│   └── VERSION                     ← 命名空间ID/集群ID/存储类型  │
└─────────────────────────────────────────────────────────────┘
```

**Fsimage 内容解析：**
```bash
# 离线镜像查看器——将二进制Fsimage转为可读XML/CSV
hdfs oiv -i fsimage_0000000000000123456 -o fsimage.xml -p XML
hdfs oiv -i fsimage_0000000000000123456 -o fsimage.csv -p Delimited \
  -delimiter ',' -temp /tmp

# Fsimage 包含信息:
# - inode ID, 文件类型, 文件名, 完整路径
# - block ID列表(每个文件对应的数据块)
# - 复制因子, 文件大小, block大小
# - 权限(owner/group/mode)
# - 修改时间(mtime), 访问时间(atime) → 时间线重建关键

# Edits 日志查看器——事务操作回放
hdfs oev -i edits_0000000000000123457-0000000000000234567 -o edits.xml -p XML

# Edits 操作类型:
# OP_ADD, OP_CLOSE, OP_DELETE, OP_RENAME, OP_SET_PERMISSIONS,
# OP_SET_REPLICATION, OP_SET_OWNER, OP_APPEND, OP_TRUNCATE
```

### 1.3 DataNode —— 数据块物理存储

```
DataNode 存储结构:
/dfs/data/current/
  ├── BP-1079595417-192.168.1.10-1412613236279/  ← Block Pool
  │   ├── current/
  │   │   ├── finalized/
  │   │   │   └── subdir0/subdir1/
  │   │   │       ├── blk_1073741825              ← 数据块(128MB)
  │   │   │       └── blk_1073741825_1001.meta    ← 元数据(checksum+header)
  │   │   ├── rbw/              ← 正在写入的块(rbw=replica being written)
  │   │   └── lazyPersist/      ← 延迟持久化块(RAM disk)
  │   └── scanner.cursor        ← 块扫描进度
  └── VERSION                   ← 存储ID/集群ID
```

**DataNode 块取证关键点：**
- 块文件以 `blk_<blockID>` 命名，前缀为10位数字→可匹配Fsimage中的block ID
- `.meta` 文件包含块checksum和生成戳(generation stamp)
- `finalized/` 目录中的块即使被HDFS删除，文件可能仍保留（直到DataNode定期清理）
- 已删除但未覆盖的块 → 可用数据雕刻技术恢复

---

## 二、HDFS 9阶段取证方法(SOP)

基于 Edinburgh Napier University 提出的RAM优先取证模型：

```python
#!/usr/bin/env python3
"""
hdfs_forensic_acquisition.py — HDFS 9阶段取证采集框架
基于 Leimich, Harrison & Buchanan (Digital Investigation, 2016) 方法论
"""
import subprocess, os, json, shutil
from datetime import datetime

class HDFSCrimeAcquisition:
    """HDFS 分布式取证采集器——RAM优先+定向策略"""
    
    def __init__(self, namenode_host, forensic_ws_path, hadoop_user='hdfs'):
        self.namenode = namenode_host
        self.forensic_ws = forensic_ws_path  # 取证工作站路径
        self.user = hadoop_user
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        self.outdir = f"{forensic_ws_path}/hdfs_case_{self.timestamp}"
        os.makedirs(self.outdir, exist_ok=True)
        
        self.evidence = {
            'phase1_preparation': {},
            'phase2_namenode_ram': {},
            'phase3_reconnaissance': {},
            'phase4_checkpoint': {},
            'phase5_live_analysis': {},
            'phase6_transaction_mapping': {},
            'phase7_datanode_acquisition': [],
            'phase8_reconstruction': [],
            'phase9_findings': []
        }
    
    # ===== Phase 1: 准备 =====
    def phase1_preparation(self):
        """确认集群基本信息、权限、网络访问"""
        print("[Phase 1/9] 集群识别与准备...")
        
        # 获取集群报告
        cmd = f"ssh {self.user}@{self.namenode} 'hdfs dfsadmin -report'"
        report = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        # 提取关键信息
        for line in report.stdout.split('\n'):
            if 'Configured Capacity' in line:
                self.evidence['phase1_preparation']['total_capacity'] = line.strip()
            if 'Live datanodes' in line:
                self.evidence['phase1_preparation']['live_datanodes'] = line.strip()
            if 'Name:' in line and ':' not in line.split(':')[0]:
                self.evidence['phase1_preparation']['datanode_list'] = \
                    self.evidence['phase1_preparation'].get('datanode_list', []) + [line.strip()]
        
        print(f"  集群容量: {self.evidence['phase1_preparation'].get('total_capacity', 'N/A')}")
        return self.evidence['phase1_preparation']
    
    # ===== Phase 2: NameNode RAM 采集（最关键） =====
    def phase2_namenode_ram(self, use_lime=True):
        """采集NameNode内存——块偏移映射仅存于RAM中"""
        print("[Phase 2/9] NameNode RAM采集 (关键——仅存于RAM的块映射)...")
        
        nn_ram_out = f"{self.outdir}/namenode_ram.lime"
        
        if use_lime:
            # 使用LiME采集(需预先部署LiME内核模块)
            lime_cmd = (
                f"ssh root@{self.namenode} "
                f"'insmod /tmp/lime.ko path={nn_ram_out} format=lime dio=1'"
            )
        else:
            # 备选: fmem (需/dev/fmem支持)
            lime_cmd = (
                f"ssh root@{self.namenode} "
                f"'dd if=/dev/fmem of={nn_ram_out} bs=512'"
            )
        
        result = subprocess.run(lime_cmd, shell=True, capture_output=True, text=True)
        self.evidence['phase2_namenode_ram']['method'] = 'LiME' if use_lime else 'fmem'
        self.evidence['phase2_namenode_ram']['output'] = nn_ram_out
        
        # 同步采集Fsimage+Edits快照
        nn_metadata_dir = f"{self.outdir}/namenode_metadata"
        os.makedirs(nn_metadata_dir, exist_ok=True)
        subprocess.run(
            f"ssh {self.user}@{self.namenode} 'tar czf - /dfs/name/current/' > {nn_metadata_dir}/namenode_current.tar.gz",
            shell=True
        )
        
        print(f"  RAM镜像: {nn_ram_out}")
        print(f"  元数据: {nn_metadata_dir}")
        return self.evidence['phase2_namenode_ram']
    
    # ===== Phase 3: 集群侦察（远程取证工作站执行，避免污染NameNode） =====
    def phase3_reconnaissance(self):
        """从远程工作站查询集群状态——不在NameNode本地执行命令"""
        print("[Phase 3/9] 集群侦察...")
        
        cmds = {
            'fsck_report': f"hdfs fsck / -files -blocks -locations -racks > {self.outdir}/fsck_report.txt 2>&1",
            'dfsadmin_report': f"hdfs dfsadmin -report > {self.outdir}/dfsadmin_report.txt 2>&1",
            'topology': f"hdfs dfsadmin -printTopology > {self.outdir}/topology.txt 2>&1",
            'namenode_status': f"hdfs haadmin -getAllServiceState > {self.outdir}/ha_status.txt 2>&1",
        }
        
        for name, cmd in cmds.items():
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            self.evidence['phase3_reconnaissance'][name] = result.returncode == 0
        
        print(f"  查询完成: {list(cmds.keys())}")
        return self.evidence['phase3_reconnaissance']
    
    # ===== Phase 4: 取证工作站检查点合并 =====
    def phase4_checkpoint(self):
        """在隔离的取证工作站上合并Fsimage+Edits"""
        print("[Phase 4/9] 取证工作站检查点合并...")
        
        # 复制Fsimage+Edits到取证工作站
        fsimage = f"{self.outdir}/namenode_metadata/fsimage_latest"
        edits = f"{self.outdir}/namenode_metadata/edits_latest"
        
        # 在取证HDFS伪分布模式下合并
        merge_cmd = (
            f"hdfs dfsadmin -safemode enter && "
            f"hdfs dfsadmin -saveNamespace && "
            f"hdfs dfsadmin -safemode leave"
        )
        # 注意：实际执行需在隔离的Hadoop伪分布集群中操作
        subprocess.run(merge_cmd, shell=True)
        
        # 输出合并后的Fsimage（XML格式，可人工分析）
        merged_fsimage = f"{self.outdir}/merged_fsimage.xml"
        subprocess.run(f"hdfs oiv -i {fsimage} -o {merged_fsimage} -p XML", shell=True)
        
        self.evidence['phase4_checkpoint']['merged_fsimage'] = merged_fsimage
        print(f"  合并后Fsimage: {merged_fsimage}")
        return self.evidence['phase4_checkpoint']
    
    # ===== Phase 5: NameNode RAM 分析 =====
    def phase5_ram_analysis(self):
        """搜索NameNode RAM中的块映射和删除痕迹"""
        print("[Phase 5/9] RAM实时分析...")
        
        ram_file = f"{self.outdir}/namenode_ram.lime"
        
        # 关键搜索魔数
        magic_strings = {
            'block_id_marker': b'browseBlock.jsp?blockId=',
            'deletion_marker': b'Scheduling blk_',
            'fsimage_magic': b'FSIMAGE',
        }
        
        findings = {}
        try:
            with open(ram_file, 'rb') as f:
                data = f.read()
            
            for name, marker in magic_strings.items():
                count = data.count(marker)
                findings[name] = count
            
            # 提取block ID（browseBlock.jsp?blockId=之后的数字）
            import re
            block_ids = re.findall(rb'browseBlock\.jsp\?blockId=(\d+)', data)
            findings['unique_block_ids'] = len(set(block_ids))
            findings['total_block_refs'] = len(block_ids)
            
            # 提取删除记录
            deletions = re.findall(rb'Scheduling (blk_\d+)', data)
            findings['deleted_blocks'] = len(deletions)
            findings['deleted_block_ids'] = list(set(d.decode() for d in deletions))[:50]
            
        except Exception as e:
            findings['error'] = str(e)
        
        self.evidence['phase5_live_analysis'] = findings
        print(f"  块引用: {findings.get('total_block_refs', 0)}, 删除记录: {findings.get('deleted_blocks', 0)}")
        return findings
    
    # ===== Phase 6: 可疑事务映射 =====
    def phase6_transaction_mapping(self):
        """将删除记录映射到具体DataNode和物理偏移"""
        print("[Phase 6/9] 事务映射...")
        
        # 分析Edits日志找到被删除的block ID
        edits_xml = f"{self.outdir}/namenode_metadata/edits.xml"
        deleted_blocks = []
        
        import xml.etree.ElementTree as ET
        try:
            tree = ET.parse(edits_xml)
            root = tree.getroot()
            for record in root.findall('.//RECORD'):
                opcode = record.find('OPCODE')
                if opcode is not None and 'DELETE' in opcode.text:
                    block_ids_elem = record.find('.//BLOCKIDS')
                    if block_ids_elem is not None:
                        deleted_blocks.append({
                            'txid': record.find('TXID').text if record.find('TXID') is not None else 'N/A',
                            'block_ids': block_ids_elem.text
                        })
        except Exception as e:
            print(f"  解析警告: {e}")
        
        # 关联Fsimage获取原始文件路径(被删除前的文件信息)
        fsimage_xml = f"{self.outdir}/merged_fsimage.xml"
        # ... (按block ID匹配原文件路径)
        
        self.evidence['phase6_transaction_mapping'] = {
            'deleted_blocks_count': len(deleted_blocks),
            'sample': deleted_blocks[:10]
        }
        print(f"  删除事务: {len(deleted_blocks)}")
        return self.evidence['phase6_transaction_mapping']
    
    # ===== Phase 7: DataNode 定向采集 =====
    def phase7_datanode_acquisition(self, target_ip, disk_device='/dev/sdb',
                                     start_offset=None, length=None):
        """定向采集——仅获取相关DataNode或特定偏移的块"""
        print(f"[Phase 7/9] DataNode定向采集: {target_ip}...")
        
        dn_out = f"{self.outdir}/datanode_{target_ip}.dd"
        
        if start_offset and length:
            # 定向部分镜像（仅获取相关块）
            cmd = f"ssh root@{target_ip} 'dd if={disk_device} of={dn_out} bs=1M skip={start_offset//1048576} count={length//1048576}'"
        else:
            # 全盘镜像（offset未知时）
            cmd = f"ssh root@{target_ip} 'dd if={disk_device} bs=1M | gzip' > {dn_out}.gz"
        
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        self.evidence['phase7_datanode_acquisition'].append({
            'target': target_ip,
            'disk': disk_device,
            'targeted': start_offset is not None,
            'output': dn_out
        })
        return self.evidence['phase7_datanode_acquisition']
    
    # ===== Phase 8: 数据重建 =====
    def phase8_reconstruction(self, block_ids, datanode_images):
        """从DataNode镜像中雕刻和重建数据块"""
        print(f"[Phase 8/9] 数据块重建...")
        
        recovered = []
        
        # 对每个DataNode镜像进行块雕刻
        for dn_image in datanode_images:
            # 搜索blk_前缀的块文件头部
            # HDFS块文件格式: [数据内容] + [16字节校验和尾部]
            
            with open(dn_image, 'rb') as f:
                data = f.read()
            
            for bid in block_ids:
                # 搜索块魔数或通过文件系统元数据定位
                marker = f"blk_{bid}".encode()
                pos = data.find(marker)
                if pos >= 0:
                    # 提取块数据（128MB默认块大小）
                    block_size = 128 * 1024 * 1024
                    block_data = data[pos:pos + block_size]
                    recovered.append({
                        'block_id': bid,
                        'datanode_image': dn_image,
                        'offset': pos,
                        'size': len(block_data)
                    })
        
        self.evidence['phase8_reconstruction'] = recovered
        print(f"  恢复块: {len(recovered)}")
        return recovered
    
    # ===== Phase 9: 报告 =====
    def phase9_report(self):
        """生成综合取证报告"""
        print("[Phase 9/9] 生成报告...")
        
        report_path = f"{self.outdir}/forensic_report.json"
        with open(report_path, 'w') as f:
            json.dump(self.evidence, f, indent=2, default=str)
        
        # 生成摘要
        summary = f"""
===== HDFS取证报告摘要 =====
集群容量: {self.evidence['phase1_preparation'].get('total_capacity', 'N/A')}
活DataNode数: {self.evidence['phase1_preparation'].get('live_datanodes', 'N/A')}
RAM中块引用数: {self.evidence['phase5_live_analysis'].get('total_block_refs', 0)}
RAM中删除记录: {self.evidence['phase5_live_analysis'].get('deleted_blocks', 0)}
删除事务数: {self.evidence['phase6_transaction_mapping'].get('deleted_blocks_count', 0)}
恢复数据块: {len(self.evidence['phase8_reconstruction'])}
报告路径: {report_path}
        """
        print(summary)
        return report_path


# ===== 使用示例 =====
if __name__ == '__main__':
    acquisition = HDFSCrimeAcquisition(
        namenode_host='10.0.0.10',
        forensic_ws_path='/mnt/forensic_evidence/',
        hadoop_user='hdfs'
    )
    
    acquisition.phase1_preparation()
    acquisition.phase2_namenode_ram()
    acquisition.phase3_reconnaissance()
    acquisition.phase4_checkpoint()
    acquisition.phase5_ram_analysis()
    acquisition.phase6_transaction_mapping()
    # Phase 7: 根据Phase 5/6的结果定向采集DataNode
    # Phase 8: 块雕刻与数据重建
    acquisition.phase9_report()
```

---

## 三、Spark 集群取证

### 3.1 Spark 证据源全景

```
Spark Application 生命周期证据:

[提交] → [等待] → [运行] → [完成/失败]
   ↓        ↓        ↓         ↓
spark-submit  YARN队列  Executor日志  History Server
命令行日志    RM Web UI  stderr/stdout Spark Event Log
                ↓           ↓              ↓
         ResourceManager  NodeManager    Spark UI → Environment/SQL/Stages
         审计日志         容器日志
```

| 证据源 | 位置 | 取证内容 |
|--------|------|----------|
| **Spark Event Log** | `spark.eventLog.dir` (默认HDFS) | 完整的应用执行细节(Stage/Task/Executor/配置) |
| **Spark History Server** | `http://history-server:18080` | 已完成应用的Web UI回放 |
| **YARN ResourceManager日志** | `/var/log/hadoop-yarn/` | 应用提交/接受/完成/杀死记录 |
| **YARN NodeManager日志** | `/var/log/hadoop-yarn/` | 容器启动/失败/kill记录，本地化资源 |
| **Executor stderr/stdout** | `yarn.nodemanager.log-dirs` | 应用实际输出(包括错误和打印信息) |
| **Spark Driver日志** | 客户端或Cluster模式下的AM日志 | SparkSession配置、DataFrame操作、ML Pipeline参数 |
| **Spark UI Environment Tab** | `http://driver:4040/environment/` | 完整Spark配置、JVM参数、Classpath Entries |
| **Spark SQL Tab** | `http://driver:4040/SQL/` | 执行的SQL查询计划(逻辑/物理)、DataFrame操作链 |

### 3.2 Spark Event Log 取证分析

```bash
#!/bin/bash
# spark_event_log_forensic.sh

SPARK_EVENT_DIR="${1:?Usage: $0 <spark_event_log_dir>}"

echo "===== Spark Event Log 取证分析 ====="

# 列出所有应用
echo "[1] 应用清单"
find "$SPARK_EVENT_DIR" -name "app-*" -type f | while read event_file; do
    app_id=$(basename "$event_file" | cut -d'-' -f1,2)
    size=$(stat -c%s "$event_file" 2>/dev/null)
    mtime=$(stat -c%y "$event_file" 2>/dev/null)
    echo "  $app_id | ${size}B | $mtime"
done | head -50

# 关键事件类型解析
echo ""
echo "[2] 应用配置信息"
for event_file in $(find "$SPARK_EVENT_DIR" -name "app-*" -mtime -7 | head -5); do
    app_id=$(basename "$event_file")
    echo "--- $app_id ---"
    # SparkListenerApplicationStart → 用户信息
    grep -oP '"Event":"SparkListenerApplicationStart".*?"App Name":"[^"]*"' "$event_file" | head -1
done

echo ""
echo "[3] SQL查询记录"
for event_file in $(find "$SPARK_EVENT_DIR" -name "app-*" -mtime -7 | head -5); do
    grep -oP '"Event":"org\.apache\.spark\.sql\.execution\.ui\.SparkListenerSQLExecutionStart".*?"description":"[^"]*"' \
      "$event_file" 2>/dev/null | head -20
done

echo ""
echo "[4] 输入数据源路径"
for event_file in $(find "$SPARK_EVENT_DIR" -name "app-*" -mtime -7 | head -5); do
    grep -oP 'fs\.FileScan.*Location: InMemoryFileIndex\[([^\]]+)\]' "$event_file" 2>/dev/null | head -10
    grep -oP 'path":"[^"]*parquet|[^"]*orc|[^"]*json' "$event_file" 2>/dev/null | head -10
done

echo ""
echo "[5] 输出路径"
for event_file in $(find "$SPARK_EVENT_DIR" -name "app-*" -mtime -7 | head -5); do
    grep -oP 'SaveIntoDataSourceCommand.*"path":"[^"]*"' "$event_file" 2>/dev/null | head -10
    grep -oP 'InsertIntoHadoopFsRelationCommand.*outputPath":"[^"]*"' "$event_file" 2>/dev/null | head -10
done

echo ""
echo "[6] 异常与失败"
for event_file in $(find "$SPARK_EVENT_DIR" -name "app-*" -mtime -7 | head -5); do
    grep -oP '"SparkListenerTaskEnd".*"Task Failed.*?"Error Message":"[^"]*"' "$event_file" 2>/dev/null | head -20
done
```

### 3.3 Spark 集群攻击检测

```bash
#!/bin/bash
# spark_attack_detection.sh

echo "===== Spark 集群攻击检测 ====="

# 1. 异常应用（用户+执行时间）
echo "[1] 非预期用户提交的应用"
yarn application -list -appStates ALL 2>/dev/null | grep -vE "hive|spark|yarn|hdfs|root|mapred"

# 2. 异常Spark配置（可能为恶意利用）
echo ""
echo "[2] 高危Spark配置指标"
# spark.executor.extraJavaOptions → 可注入命令
# spark.driver.extraClassPath → 可加载恶意JAR
grep -rn "spark\.executor\.extraJavaOptions\|spark\.driver\.extraJavaOptions\|spark\.executor\.extraClassPath" \
  "$SPARK_EVENT_DIR" /etc/spark*/conf/ 2>/dev/null | grep -v '^#'

# 3. YARN应用审计
echo ""
echo "[3] YARN TimeLine Server 应用历史"
yarn application -list -appStates ALL 2>/dev/null | awk '{print $1, $2, $3, $4, $5, $7, $8}'

# 4. Spark History Server 最近应用
echo ""
echo "[4] Spark History Server 应用清单"
curl -s http://localhost:18080/api/v1/applications?status=completed 2>/dev/null | \
  python3 -m json.tool 2>/dev/null | grep -E '"id"|"name"|"attempts"'

# 5. Spark动态资源分配异常
echo ""
echo "[5] 资源异常（挖矿/GPU滥用）"
yarn top -delay 1 2>/dev/null | head -20
yarn node -list -all 2>/dev/null

# 6. 最近的Spark submit命令（.bash_history）
echo ""
echo "[6] 用户Spark提交历史"
grep -h "spark-submit\|spark-shell\|pyspark\|spark-sql" /root/.bash_history /home/*/.bash_history 2>/dev/null | tail -30
```

---

## 四、Hive / HBase / ZooKeeper / Kafka 取证

### 4.1 Hive Metastore 取证

```bash
# Hive Metastore 通常使用MySQL/PostgreSQL作为后端数据库
# 取证关键表:
#   TBLS — 表定义(TBL_ID, TBL_NAME, DB_ID, OWNER, CREATE_TIME)
#   DBS — 数据库定义
#   SDS — 存储描述(LOCATION HDFS路径, INPUT_FORMAT, SERDE)
#   COLUMNS_V2 — 列定义
#   PARTITIONS — 分区信息
#   PARTITION_PARAMS — 分区参数(如transient_lastDdlTime=修改时间)
#   TABLE_PARAMS — 表参数(如last_modified_time, numRows, totalSize)

# 查询最近被删除的表(从Metastore的HDFS路径+审计推断)
mysql -D metastore -e "
  SELECT t.TBL_NAME, d.NAME as DB_NAME, t.OWNER, t.CREATE_TIME,
         FROM_UNIXTIME(t.CREATE_TIME) as create_date
  FROM TBLS t JOIN DBS d ON t.DB_ID = d.DB_ID
  ORDER BY t.CREATE_TIME DESC LIMIT 50;
"

# 查询表数据位置(HDFS路径——可追踪DataNode)
mysql -D metastore -e "
  SELECT t.TBL_NAME, s.LOCATION
  FROM TBLS t JOIN SDS s ON t.SD_ID = s.SD_ID
  WHERE s.LOCATION LIKE '%sensitive%';  -- 替换为调查关键词
"
```

### 4.2 HBase 取证

```bash
# HBase 数据存储于HDFS: /hbase/data/<namespace>/<table>/<region>/<cf>/
# WAL (Write-Ahead Log): /hbase/WALs/  ← 事务日志取证(类似MySQL binlog)

# HBase Shell取证命令
echo "scan 'hbase:meta'" | hbase shell 2>/dev/null  # 所有region→server映射
echo "list" | hbase shell 2>/dev/null  # 所有表

# HBase表级审计
hbase org.apache.hadoop.hbase.mapreduce.RowCounter <table_name> 2>/dev/null
```

### 4.3 ZooKeeper 取证

```bash
# ZK存储关键集群元数据:
# /hadoop-ha/ → NameNode HA 主备状态
# /yarn-leader-election/ → ResourceManager HA
# /hbase/ → HBase Master/RegionServer注册
# /kafka/ → Kafka Broker/Topic/Controller

# ZK取证命令
echo "ls /" | zkCli.sh -server localhost:2181 2>/dev/null
echo "get /hadoop-ha/namenode/ActiveStandbyElectorLock" | zkCli.sh 2>/dev/null  # 当前Active NameNode

# ZK ACL检查（未授权访问风险）
echo "getAcl /" | zkCli.sh -server localhost:2181 2>/dev/null
```

### 4.4 Kafka 取证

```bash
# Kafka 数据存储路径: log.dirs (默认 /tmp/kafka-logs/)
# 每个Topic Partition: <topic>-<partition>/ 
#   00000000000000000000.log  ← 消息段文件
#   00000000000000000000.index ← 稀疏偏移索引
#   leader-epoch-checkpoint    ← Leader Epoch

# Consumer Group偏移（审计谁读取了什么）
kafka-consumer-groups.sh --bootstrap-server localhost:9092 \
  --describe --group <group_name>

# Topic消息保留时间与清理策略
kafka-topics.sh --bootstrap-server localhost:9092 \
  --describe --topic <topic_name>

# Kafka审计日志 (需启用Authorizer)
grep -E "kafka\.authorizer|kafka\.security" /var/log/kafka/server.log
```

---

## 五、Hadoop 安全取证

### 5.1 Kerberos 票据取证

```bash
# Kerberos是Hadoop集群认证基础，票据是取证关键
# 关键文件:
# /etc/krb5.conf — Kerberos配置
# /etc/security/keytab/ — 服务密钥表(keytab)(服务认证凭证)
# /tmp/krb5cc_* — 用户凭证缓存(ticket cache)

# 检查用户TGT(Ticket Granting Ticket)
klist -c /tmp/krb5cc_$(id -u) 2>/dev/null

# 列出所有缓存票据
ls -la /tmp/krb5cc_* 2>/dev/null

# 查看keytab中的主体
klist -kt /etc/security/keytab/nn.service.keytab 2>/dev/null

# Hadoop委托令牌(delegation token)检查
hdfs fetchdt --renewer hdfs /tmp/dt.bin 2>/dev/null
```

### 5.2 Ranger / Sentry 审计

```bash
# Apache Ranger审计日志(HDFS/Hive/HBase/Kafka访问审计)
# 默认存储: Solr/Elasticsearch 或 HDFS JSON文件
# 审计日志路径: /var/log/ranger/audit/

# 关键审计内容:
# - 用户名, 访问时间, 客户端IP
# - 资源(表名/文件路径/topic)
# - 操作类型(SELECT/INSERT/ALTER/DROP/CREATE)
# - 访问结果(允许/拒绝)

grep -E '"result":\s*0' /var/log/ranger/audit/hdfs/*.log 2>/dev/null  # 被拒绝的访问
grep -E '"action":"DROP|"action":"ALTER|"action":"TRUNCATE"' \
  /var/log/ranger/audit/hive/*.log 2>/dev/null | head -20  # DDL高危操作
```

---

## 六、Hadoop FTK 离线取证工具

```bash
# Hadoop FTK (Forensic Toolkit)
# https://github.com/securycore/hadoop_ftk

git clone https://github.com/securycore/hadoop_ftk.git

# 用法示例:
python3 hadoop_ftk.py fsimage --file fsimage_0000000000000123456 --output yaml

python3 hadoop_ftk.py search --fsimage fsimage.xml --path "/user/hive/warehouse/*" \
  --include "DELETE IN THE LAST 7 DAYS" --output csv

python3 hadoop_ftk.py recover --datanode-image /mnt/evidence/datanode1.dd \
  --block-ids 1073741825,1073741826 --output-dir /mnt/forensic/recovered/
```

---

## 七、取证检查清单

**HDFS 采集阶段：**
- [ ] Phase 1: 确认集群规模、NameNode地址、获取管理员凭证
- [ ] Phase 2: **NameNode RAM镜像(Fmem/LiME) —— 最关键且最紧急**
- [ ] Phase 2: 同步采集 Fsimage + Edits 日志快照
- [ ] Phase 3: 远程查询 `hdfs fsck -blocks -files -locations`
- [ ] Phase 3: `hdfs dfsadmin -report` 获取所有DataNode列表
- [ ] Phase 4: 在取证工作站上合并 Fsimage+Edits
- [ ] Phase 5: RAM分析——搜索 browseBlock.jsp 和 Scheduling blk_ 魔数

**DataNode 采集阶段：**
- [ ] Phase 6: 将删除事务映射到对应DataNode和块ID
- [ ] Phase 7: 定向采集相关DataNode（已知偏移则部分镜像）
- [ ] Phase 8: 从DataNode镜像中雕刻恢复数据块

**Spark/YARN 采集：**
- [ ] Spark Event Log 目录全量备份
- [ ] Spark History Server API 数据导出
- [ ] YARN ResourceManager/NodeManager 日志采集
- [ ] YARN Timeline Server 历史数据导出

**生态系统采集：**
- [ ] Hive Metastore数据库dump (MySQL/PostgreSQL)
- [ ] HBase WAL 采集
- [ ] ZooKeeper znode 快照
- [ ] Kafka Topic配置 + Consumer Group偏移导出
- [ ] Ranger/Sentry 审计日志
- [ ] Kerberos keytab + 用户票据缓存
- [ ] `/etc/hadoop/conf/` 全套配置文件

**分析阶段：**
- [ ] Fsimage 时间线构建（mtime/atime 排序）
- [ ] Edits 操作类型分析（OP_DELETE统计）
- [ ] 跨页面对比（修改前后Fsimage diff）
- [ ] 恢复文件的来源用户追踪（owner→Kerberos票据关联）
- [ ] Spark SQL查询审计（谁查询了什么数据）
- [ ] 未授权访问检测（Ranger拒绝记录+无票据访问）
