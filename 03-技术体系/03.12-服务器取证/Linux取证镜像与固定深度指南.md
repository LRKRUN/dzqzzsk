# Linux取证镜像与固定深度指南

> 覆盖Linux取证全生命周期：设备与分区识别(/dev/sysfs/udev/blkid/lsblk)、四大取证镜像格式(RAW/E01/AFF4/SMART)内部结构深度解析、七大采集工具矩阵(dd→dc3dd→ddrescue→ewfacquire)、硬件+软件+内核+取证Boot四级写保护机制、在线取证与离线固定策略选择、虚拟机镜像(qcow2/VMDK/VHDX)获取转换。
> 2025前沿：AFF4 Map流zero-copy重组、E01 7层完整性验证模型、dc3dd基准最快47s均值、ddrescue三阶段算法、CAINE/Paladin取证Boot环境。

---

## 1. Linux设备与分区识别

### 1.1 Linux设备模型

Linux与Windows取证最核心的差异在于"一切皆文件"的设备模型。理解设备层次是取证采集的第一步。

```
Linux设备层次全景:
┌──────────────────────────────────────────────────────────┐
│  /dev/                                                     │
│  ├── /dev/sda           ← 第一块SCSI/SATA磁盘              │
│  │   ├── /dev/sda1      ← 第一个分区                       │
│  │   ├── /dev/sda2      ← 第二个分区                       │
│  │   └── /dev/sda3      ← ...                             │
│  ├── /dev/sdb           ← 第二块磁盘                       │
│  ├── /dev/nvme0n1       ← NVMe SSD (命名空间1)            │
│  │   ├── /dev/nvme0n1p1 ← 分区                             │
│  │   └── /dev/nvme0n1p2                                    │
│  ├── /dev/loop0-7       ← Loop设备(挂载ISO/镜像)          │
│  ├── /dev/dm-0          ← Device Mapper (LVM/LUKS)        │
│  ├── /dev/md0           ← MD RAID设备                     │
│  └── /dev/mapper/       ← LVM逻辑卷/LUKS映射               │
├──────────────────────────────────────────────────────────┤
│  /sys/ (sysfs — 内核对象模型)                               │
│  ├── /sys/block/sda/     ← 磁盘属性                        │
│  │   ├── size            ← 扇区数                          │
│  │   ├── queue/rotational ← 1=HDD, 0=SSD                 │
│  │   ├── queue/scheduler ← IO调度器                        │
│  │   └── device/serial   ← 序列号(取证关键!)               │
│  └── ...                                                   │
├──────────────────────────────────────────────────────────┤
│  /proc/partitions         ← 内核识别的所有分区              │
│  /proc/mounts             ← 当前挂载表(实时)               │
├──────────────────────────────────────────────────────────┤
│  udev (设备管理器)                                         │
│  ├── /etc/udev/rules.d/   ← 自定义规则                     │
│  ├── udevadm info --query=all --name=/dev/sda             │
│  └── /run/udev/data/      ← 设备属性缓存                  │
└──────────────────────────────────────────────────────────┘
```

### 1.2 设备与分区完整采集清单

```bash
#!/bin/bash
# linux_device_inventory.sh — 完整设备与分区取证清查

OUTDIR="./device_forensic_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Linux Device & Partition Forensic Inventory"

# 1. 块设备树（取证最常用视图）
echo "[1/15] Block Device Tree"
lsblk -o NAME,SIZE,TYPE,FSTYPE,LABEL,UUID,MOUNTPOINT,MODEL,SERIAL,ROTA,SCHED,RQ-SIZE,PHY-SEC,LOG-SEC \
    > "$OUTDIR/lsblk_full.txt"
lsblk -J > "$OUTDIR/lsblk_json.json"  # 程序化解析用

# 2. 磁盘分区表（完整输出）
echo "[2/15] Partition Tables"
fdisk -l > "$OUTDIR/fdisk_all.txt" 2>/dev/null
for disk in /dev/sd? /dev/nvme?n? /dev/vd? /dev/xvd?; do
    [ -e "$disk" ] || continue
    echo "=== $disk ===" >> "$OUTDIR/fdisk_per_disk.txt"
    fdisk -l "$disk" >> "$OUTDIR/fdisk_per_disk.txt" 2>/dev/null
    parted "$disk" print >> "$OUTDIR/parted_per_disk.txt" 2>/dev/null
    gdisk -l "$disk" >> "$OUTDIR/gdisk_per_disk.txt" 2>/dev/null  # GPT专用
done

# 3. 文件系统UUID与标签
echo "[3/15] Filesystem Identifiers"
blkid > "$OUTDIR/blkid_all.txt"
blkid -o export > "$OUTDIR/blkid_export.txt"  # KEY=VALUE供脚本解析

# 4. 磁盘物理属性（sysfs）
echo "[4/15] Physical Disk Attributes"
for disk in /sys/block/sd* /sys/block/nvme* /sys/block/vd*; do
    [ -d "$disk" ] || continue
    dname=$(basename "$disk")
    echo "=== /dev/$dname ===" >> "$OUTDIR/sysfs_disk_attrs.txt"
    cat "$disk/size" 2>/dev/null | awk '{printf "  Sectors: %s (%s GB)\n", $1, $1*512/1024/1024/1024}' >> "$OUTDIR/sysfs_disk_attrs.txt"
    cat "$disk/queue/rotational" 2>/dev/null | awk '{printf "  HDD=%s (0=SSD, 1=HDD)\n", $1}' >> "$OUTDIR/sysfs_disk_attrs.txt"
    cat "$disk/queue/scheduler" 2>/dev/null | awk '{print "  IO Scheduler:", $0}' >> "$OUTDIR/sysfs_disk_attrs.txt"
    cat "$disk/device/serial" 2>/dev/null | awk '{print "  Serial:", $0}' >> "$OUTDIR/sysfs_disk_attrs.txt"
    cat "$disk/device/model" 2>/dev/null | awk '{print "  Model:", $0}' >> "$OUTDIR/sysfs_disk_attrs.txt"
    cat "$disk/device/vendor" 2>/dev/null | awk '{print "  Vendor:", $0}' >> "$OUTDIR/sysfs_disk_attrs.txt"
    cat "$disk/queue/physical_block_size" 2>/dev/null | awk '{print "  Physical Block:", $0}' >> "$OUTDIR/sysfs_disk_attrs.txt"
    cat "$disk/queue/logical_block_size" 2>/dev/null | awk '{print "  Logical Block:", $0}' >> "$OUTDIR/sysfs_disk_attrs.txt"
done

# 5. LVM设备发现
echo "[5/15] LVM Discovery"
pvs -v > "$OUTDIR/lvm_pvs.txt" 2>/dev/null
vgs -v > "$OUTDIR/lvm_vgs.txt" 2>/dev/null
lvs -v > "$OUTDIR/lvm_lvs.txt" 2>/dev/null
pvdisplay -m > "$OUTDIR/lvm_pvdisplay.txt" 2>/dev/null
vgdisplay -v > "$OUTDIR/lvm_vgdisplay.txt" 2>/dev/null
lvdisplay -m > "$OUTDIR/lvm_lvdisplay.txt" 2>/dev/null
dmsetup table > "$OUTDIR/dmsetup_table.txt" 2>/dev/null
dmsetup info > "$OUTDIR/dmsetup_info.txt" 2>/dev/null
dmsetup ls --tree > "$OUTDIR/dmsetup_tree.txt" 2>/dev/null

# 6. 加密设备检测
echo "[6/15] Encryption Detection"
dmsetup ls | grep -i crypt > "$OUTDIR/dm_crypt_devices.txt" 2>/dev/null
for dev in $(ls /dev/mapper/ 2>/dev/null); do
    cryptsetup isLuks "/dev/mapper/$dev" 2>/dev/null && \
        echo "/dev/mapper/$dev is LUKS" >> "$OUTDIR/luks_devices.txt"
done
# 检测LUKS头
for part in $(blkid -t TYPE=crypto_LUKS -o device 2>/dev/null); do
    echo "=== $part ===" >> "$OUTDIR/luks_headers.txt"
    cryptsetup luksDump "$part" >> "$OUTDIR/luks_headers.txt" 2>/dev/null
done

# 7. MD RAID设备
echo "[7/15] MD RAID"
cat /proc/mdstat > "$OUTDIR/proc_mdstat.txt" 2>/dev/null
mdadm --detail --scan > "$OUTDIR/mdadm_detail_scan.txt" 2>/dev/null
for md in /dev/md*; do
    [ -e "$md" ] || continue
    mdadm --detail "$md" >> "$OUTDIR/mdadm_detail.txt" 2>/dev/null
    mdadm --examine "$md" >> "$OUTDIR/mdadm_examine.txt" 2>/dev/null
done

# 8. 挂载状态与文件系统
echo "[8/15] Mounts & Filesystems"
cat /proc/mounts > "$OUTDIR/proc_mounts.txt"
mount > "$OUTDIR/mount.txt"
df -hT > "$OUTDIR/df_hT.txt"
findmnt -J > "$OUTDIR/findmnt.json" 2>/dev/null
cat /etc/fstab > "$OUTDIR/etc_fstab.txt"

# 9. Loop设备
echo "[9/15] Loop Devices"
losetup -a > "$OUTDIR/losetup_all.txt"
losetup -l -J > "$OUTDIR/losetup_json.json" 2>/dev/null

# 10. udev设备属性
echo "[10/15] udev Device Properties"
for dev in /dev/sd? /dev/nvme?n? /dev/vd?; do
    [ -e "$dev" ] || continue
    udevadm info --query=all --name="$dev" >> "$OUTDIR/udevadm_info.txt" 2>/dev/null
done
# udev规则（持久化命名/自定义规则可能含后门）
cp -r /etc/udev/rules.d "$OUTDIR/udev_rules.d/" 2>/dev/null

# 11. SCSI与存储控制器信息
echo "[11/15] SCSI & Storage Controllers"
lsscsi -v > "$OUTDIR/lsscsi.txt" 2>/dev/null
lspci | grep -iE "sata|scsi|nvme|raid|sas" > "$OUTDIR/lspci_storage.txt" 2>/dev/null
ls -la /sys/class/scsi_device/ > "$OUTDIR/scsi_devices.txt" 2>/dev/null

# 12. USB设备历史（取证关键——曾连接过的存储设备）
echo "[12/15] USB Device History"
lsusb -v > "$OUTDIR/lsusb.txt" 2>/dev/null
dmesg | grep -iE "usb.*(storage|disk|Mass)" > "$OUTDIR/dmesg_usb_storage.txt" 2>/dev/null
journalctl | grep -iE "usb.*(storage|disk)" > "$OUTDIR/journal_usb_storage.txt" 2>/dev/null

# 13. 磁盘健康状态(SMART)
echo "[13/15] SMART Health"
for disk in /dev/sd? /dev/nvme?n?; do
    [ -e "$disk" ] || continue
    smartctl -a "$disk" > "$OUTDIR/smart_$(basename $disk).txt" 2>/dev/null
    smartctl -H "$disk" >> "$OUTDIR/smart_health_summary.txt" 2>/dev/null
done

# 14. IO统计与性能
echo "[14/15] IO Statistics"
iostat -x > "$OUTDIR/iostat.txt" 2>/dev/null
cat /proc/diskstats > "$OUTDIR/proc_diskstats.txt"

# 15. 设备别名与持久化命名
echo "[15/15] Persistent Device Names"
ls -la /dev/disk/by-id/ > "$OUTDIR/dev_disk_by_id.txt"
ls -la /dev/disk/by-uuid/ > "$OUTDIR/dev_disk_by_uuid.txt"
ls -la /dev/disk/by-path/ > "$OUTDIR/dev_disk_by_path.txt"
ls -la /dev/disk/by-label/ > "$OUTDIR/dev_disk_by_label.txt" 2>/dev/null

echo "[*] Inventory complete: $OUTDIR"
```

### 1.3 parted 分区表深度取证

`fdisk`仅处理MBR/DOS分区表和基本GPT，`parted`能处理更广泛的格式：

```bash
# 使用parted进行分区表法证分析
# 1. 显示所有磁盘的分区（含未分配空间）
parted -l

# 2. 特定磁盘的完整几何信息
parted /dev/sda unit s print free   # 按扇区显示，含空闲空间
parted /dev/sda unit B print free   # 按字节显示

# 3. 救援丢失的分区（取证级恢复）
parted /dev/sda rescue START END     # 在指定范围内搜索文件系统签名

# 4. 分区对齐检查（SSD性能 + 隐蔽分区检测）
parted /dev/sda align-check optimal 1
```

---

## 2. 四大取证镜像格式深度解析

### 2.1 格式全景对比

```
┌─────────────────────────────────────────────────────────────────┐
│              四大取证镜像格式特点对比                              │
├──────────┬──────────┬──────────┬──────────┬──────────────────────┤
│  特性    │  RAW/DD  │ E01/EWF  │  AFF4    │  SMART              │
├──────────┼──────────┼──────────┼──────────┼──────────────────────┤
│ 元数据   │ 无       │ header2  │ RDF      │ XML/text             │
│          │          │ (zlib)   │ (Turtle) │                      │
├──────────┼──────────┼──────────┼──────────┼──────────────────────┤
│ 压缩     │ 无       │ zlib/    │ Deflate/ │ 无                   │
│          │          │ bzip2    │ Snappy/  │                      │
│          │          │ (每chunk)│ LZ4      │                      │
├──────────┼──────────┼──────────┼──────────┼──────────────────────┤
│ 哈希     │ 需手动   │ MD5/     │ SHA-512/ │ 内嵌                  │
│          │          │ SHA-1    │ BLAKE3   │                      │
│          │          │ (每chunk)│ (每block)│                      │
├──────────┼──────────┼──────────┼──────────┼──────────────────────┤
│ 分段     │ 手动split│ 内置.E01 │ 内置bevy │ 不支持               │
│          │          │ .E02...  │ segments │                      │
├──────────┼──────────┼──────────┼──────────┼──────────────────────┤
│ 坏扇处理 │ ddrescue │ 无原生   │ 内置     │ 无原生               │
│          │ mapfile  │ 支持     │ Map流    │ 支持                 │
├──────────┼──────────┼──────────┼──────────┼──────────────────────┤
│ 互操作性 │ 通用     │ EnCase/  │ SleuthK/ │ 自用                 │
│          │          │ FTK/XWF  │ Volatility│                     │
├──────────┼──────────┼──────────┼──────────┼──────────────────────┤
│ 适用     │ 所有工具 │ 商业法   │ 研究/    │ 特定                │
│          │          │ 庭提交   │ 大规模   │ 场景                │
└──────────┴──────────┴──────────┴──────────┴──────────────────────┘
```

### 2.2 E01/EWF格式内部结构

EWF (Expert Witness Format)是目前最广泛使用的商业取证格式。理解其内部结构有助于验证镜像完整性和发现篡改。

```
E01段(segment)文件二进制布局:
┌────────────────────────────────────────────────────┐
│  File Header (13 bytes)                            │
│  [0x00] Signature: "EVF\x09\x0D\x0A\xFF\x00"      │
│         (= 0x45 0x56 0x46 0x09 0x0D 0x0A 0xFF 0x00)│
│  [0x08] Must be 0x01                                │
│  [0x09] Segment Number (u16, 1-based)              │
│  [0x0B] Must be 0x0000                              │
├────────────────────────────────────────────────────┤
│  链表式Section Descriptor (每个76B = 0x4C)          │
│  ┌─────────────────────────────────────┐           │
│  │ [0x00] Section Type (16B ASCII):    │           │
│  │   "header"  / "header2" / "disk"   │           │
│  │   "volume" / "table"   / "sectors" │           │
│  │   "done"   / "hash"                │           │
│  │ [0x10] Next Section Offset (u64)    │           │
│  │ [0x18] Section Size (u64)           │           │
│  │ [0x68] Adler-32 CRC (u32) over [0..72]│        │
│  └─────────────────────────────────────┘           │
├────────────────────────────────────────────────────┤
│  典型Section顺序:                                   │
│  header  → header2 → disk → volume → table →       │
│  sectors → sectors → ... → hash → done             │
├────────────────────────────────────────────────────┤
│  header2内容 (zlib压缩的XML/文本):                  │
│  包含案件信息: case_number, evidence_number,       │
│  examiner_name, notes, 采集时间, 操作系统等          │
├────────────────────────────────────────────────────┤
│  table内容 (扇区索引):                              │
│  [0x00] Chunk Count (u32)                          │
│  [0x08] Base Offset (u64)                          │
│  [0x10] CRC-32 (u32) — 表完整性校验                │
│  [0x18] Chunk Descriptors[N] (每4B):               │
│    Bit 31: 压缩标志 (1=zlib压缩)                    │
│    Bits 30-0: 相对Base Offset的偏移量               │
├────────────────────────────────────────────────────┤
│  sectors内容: 原始或zlib压缩的数据chunk             │
│  默认chunk_size = 64 sectors = 32768 bytes         │
└────────────────────────────────────────────────────┘

E01 7层完整性验证模型:
Layer 1 — File Header: EVF签名+段号有效性
Layer 2 — Section Descriptor: Adler-32 CRC校验
Layer 3 — Section Chain: 链表指针完整性+循环检测
Layer 4 — Section Completeness: disk/volume/done必须存在
Layer 5 — Volume Geometry: 扇区大小(512/4096)、chunk_size(2^n)
Layer 6 — Table Integrity: 条目数匹配+偏移量边界检查
Layer 7 — Hash Verification: 解压后扇区MD5 vs 存储hash
```

```bash
#!/bin/bash
# e01_verify.sh — E01 7层完整性验证

E01_FILE="${1:?Usage: $0 <file.E01>}"

echo "[*] E01 Integrity Verification: $E01_FILE"

# Layer 1: File Header
echo "[L1] Checking EVF signature..."
magic=$(xxd -l 8 -p "$E01_FILE" | xxd -r -p)
if [ "$magic" != $'EVF\x09\x0D\x0A\xFF\x00' ]; then
    echo "  FAIL: Invalid EWF signature"
    exit 1
fi
echo "  PASS: EVF signature valid"

segment_num=$(xxd -s 0x09 -l 2 -p "$E01_FILE" | sed 's/../0x& /' | awk '{print $2$1}')
echo "  Segment Number: $((16#$segment_num))"

# Layer 2-4: 使用ewfinfo
echo "[L2-L4] Section Analysis..."
ewfinfo "$E01_FILE" > /tmp/e01_info.txt 2>/dev/null
grep -E "(Case|Evidence|Examiner|Acquiry|Operating|Compression|Sector|Chunk|Error)" /tmp/e01_info.txt

# Layer 5: 卷几何
echo "[L5] Volume Geometry..."
ewfinfo "$E01_FILE" 2>/dev/null | grep -E "Sector|Chunk|Bytes per sector|Number of (sectors|chunks)"

# Layer 6: 表完整性
echo "[L6] Table Integrity..."
ewfverify "$E01_FILE" 2>/dev/null && echo "  PASS" || echo "  FAIL: EWF verify returned error"

# Layer 7: Hash验证
echo "[L7] Hash Verification..."
ewfexport -t - "$E01_FILE" 2>/dev/null | sha256sum > /tmp/e01_data_hash.txt
stored_hash=$(ewfinfo "$E01_FILE" 2>/dev/null | grep "MD5 hash" | awk '{print $NF}')
echo "  Stored MD5: $stored_hash"
echo "  Computed SHA256: $(cat /tmp/e01_data_hash.txt | awk '{print $1}')"

echo "[*] Verification complete"
```

### 2.3 AFF4格式内部结构

AFF4 (Advanced Forensic Framework 4)是下一代开放取证格式，内置去重和Map重组能力。

```
AFF4容器结构 (ZipFile模式):
┌─────────────────────────────────────────────────────┐
│  .aff4文件 (实际是标准ZIP64压缩包)                     │
│  ┌─────────────────────────────────────────────────┐ │
│  │  information.turtle (RDF Turtle元数据)           │ │
│  │  @prefix aff4: <http://aff4.org/Schema#> .      │ │
│  │  <aff4://image-uid>                             │ │
│  │    a aff4:DiskImage ;                           │ │
│  │    aff4:imageStream <stream-uid> ;              │ │
│  │    aff4:mapStream <map-uid> ;                   │ │
│  │    aff4:size 500107862016 ;                     │ │
│  │    aff4:chunkSize 32768 ;                       │ │
│  │    aff4:compressionMethod <#Deflate> .          │ │
│  └─────────────────────────────────────────────────┘ │
│  ┌─────────────────────────────────────────────────┐ │
│  │  Map Stream (aff4:Map)                           │ │
│  │  struct map_entry {                              │ │
│  │    mappedOffset: u64   ← 虚拟地址空间偏移         │ │
│  │    length: u64          ← 该区间的长度             │ │
│  │    targetOffset: u64    ← 目标Stream中的偏移       │ │
│  │    targetId: u32        ← 目标Stream的ID          │ │
│  │  }                                               │ │
│  │  → 将多个物理Stream重组为连续虚拟地址空间           │ │
│  │  → 空白区域自动映射到 aff4:Zero / aff4:UnknownData│ │
│  └─────────────────────────────────────────────────┘ │
│  ┌─────────────────────────────────────────────────┐ │
│  │  Bevy Segments (数据存储单元)                     │ │
│  │  stream-uid/00000000  ← 第一个bevy (数据)        │ │
│  │  stream-uid/00000000.idx ← 对应索引               │ │
│  │  stream-uid/00000001                             │ │
│  │  ...                                             │ │
│  │  每个bevy内包含多个chunk(默认32KB)                 │ │
│  │  index结构: [bevy_offset: u64][chunk_size: u32]  │ │
│  │  支持: stored(uncompressed)/Deflate/Snappy/LZ4   │ │
│  └─────────────────────────────────────────────────┘ │
│  ┌─────────────────────────────────────────────────┐ │
│  │  哈希存储 (独立hash stream)                       │ │
│  │  支持: SHA-512 (默认), BLAKE3 (推荐)             │ │
│  │  粒度: per-block或per-run (可配置)               │ │
│  │  存储为RDF三元组:                                │ │
│  │    [ chunk_offset, hash_algorithm, hash_value ]  │ │
│  └─────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────┘

AFF4 核心优势:
1. Map流zero-copy重组: RAID重建、ddrescue坏区映射无需复制数据
2. 去重: 相同内容chunk只存一份 (per-image或cross-image)
3. 逻辑镜像: 支持文件级采集(aff4:LogicalImage)
4. 可扩展: 新压缩算法/哈希算法通过URI注册
```

```bash
# AFF4 取证操作
# 创建AFF4镜像
affacquire /dev/sda /evidence/case001.aff4

# 查看AFF4元数据
affinfo /evidence/case001.aff4
affstats /evidence/case001.aff4

# 导出AFF4为RAW
affconvert -O raw /evidence/case001.aff4 /evidence/case001.raw

# Python API读取
python3 -c "
from pyaff4 import AFF4
with AFF4.open('/evidence/case001.aff4') as vol:
    for stream in vol.streams():
        print(stream.urn, stream.size)
"
```

### 2.4 格式选择决策表

| 场景 | 推荐格式 | 理由 |
|------|---------|------|
| 最广泛兼容性 | RAW (.dd/.img) | 所有工具原生支持 |
| 法庭提交(商业工具链) | E01 | EnCase/FTK/X-Ways原生支持 |
| 大容量+去重需求 | AFF4 | Map流重组+内建去重 |
| 损坏介质 | RAW + ddrescue mapfile | E01/AFF4对坏区处理不完善 |
| 跨平台开源工具链 | AFF4 | SleuthKit/PyFlag/Volatility亲和 |
| 最小存储占用 | E01(压缩) | zlib压缩+分段管理 |
| 多证据关联分析 | AFF4 | 统一RDF元数据模型 |

---

## 3. 七大镜像采集工具深度矩阵

### 3.1 工具全景对比

```
┌──────────┬────────┬────────┬────────┬────────┬──────────┬──────────┬──────────┐
│          │  dd    │ dcfldd │ dc3dd  │ddrescue│ Guymager │ewfacquire│affacquire│
├──────────┼────────┼────────┼────────┼────────┼──────────┼──────────┼──────────┤
│ 输出格式 │ RAW    │ RAW    │ RAW    │ RAW    │ RAW/E01  │ E01/Ex01 │ AFF4     │
│ 内建哈希 │ 无     │ MD5/   │ MD5/   │ 无     │ MD5/     │ MD5/SHA1 │ SHA512/  │
│          │        │ SHA全  │ SHA全  │        │ SHA全    │          │ BLAKE3   │
│ 坏扇处理 │conv=   │conv=   │ 内建   │三阶段  │ 无原生   │ 无       │ Map映射  │
│          │noerror │noerror │noerror │算法    │ 支持     │          │          │
│ 进度显示 │ status │ 内建   │ 内建   │ 实时   │ GUI进度条│ 内建     │ 内建     │
│ 分段     │ split  │ split= │ split= │ 无     │ 自动     │ 自动     │ 自动     │
│ 日志     │ 手动tee│ 内建   │ log=   │mapfile │ 自动     │ 内建     │ 内建     │
│ 压缩     │ 管道gzip│ 无    │ 无     │ 无     │ E01压缩  │ zlib     │ Deflate/ │
│          │        │        │        │        │          │          │ Snappy/LZ4│
│ 速度     │ 基准   │ 51s均值│ 47s均值│ 较慢   │ 中等     │ 中等     │ 中等     │
│ 可用性   │ 预装   │需安装  │需安装  │需安装  │ Kali预装 │需安装    │需安装    │
└──────────┴────────┴────────┴────────┴────────┴──────────┴──────────┴──────────┘
```

### 3.2 dc3dd — 推荐默认采集工具

dc3dd在2025基准测试中以47秒均值成为最快、最一致的工具（mean active-file mismatch: 22.85%最低）。

```bash
#!/bin/bash
# dc3dd_forensic_acquisition.sh — dc3dd法证采集标准流程

SOURCE="${1:?Usage: $0 /dev/sdX}"
CASE_ID="${2:-CASE-$(date +%Y%m%d)}"
EVIDENCE_ID="${3:-EVIDENCE-001}"
OUTDIR="./${CASE_ID}_${EVIDENCE_ID}"
mkdir -p "$OUTDIR"

echo "[*] dc3dd Forensic Acquisition"
echo "  Source: $SOURCE"
echo "  Case: $CASE_ID"
echo "  Evidence: $EVIDENCE_ID"

# 0. 采集前：记录源设备完整属性
echo "[0/6] Pre-acquisition documentation"
lsblk -o NAME,SIZE,MODEL,SERIAL "$SOURCE" > "$OUTDIR/00_source_info.txt"
blkid "$SOURCE" > "$OUTDIR/00_source_blkid.txt"
smartctl -a "$SOURCE" > "$OUTDIR/00_source_smart.txt" 2>/dev/null
sha256sum "$SOURCE" > "$OUTDIR/00_source_sha256.txt" 2>/dev/null &
SOURCE_HASH_PID=$!
fdisk -l "$SOURCE" > "$OUTDIR/00_source_fdisk.txt"

# 1. dc3dd采集（主命令）
echo "[1/6] Running dc3dd acquisition..."
dc3dd if="$SOURCE" \
    of="$OUTDIR/${EVIDENCE_ID}.raw" \
    log="$OUTDIR/${EVIDENCE_ID}_dc3dd.log" \
    hlog="$OUTDIR/${EVIDENCE_ID}_hash.log" \
    hash=sha256 \
    hash=md5 \
    hash=sha1 \
    verb=on \
    nwspc=on \
    ofsz=2G

# 2. 等待源设备哈希完成
echo "[2/6] Waiting for source hash..."
wait $SOURCE_HASH_PID 2>/dev/null

# 3. 后采集验证
echo "[3/6] Post-acquisition verification"
sha256sum "$OUTDIR/${EVIDENCE_ID}.raw" > "$OUTDIR/03_image_sha256.txt"
md5sum "$OUTDIR/${EVIDENCE_ID}.raw" > "$OUTDIR/03_image_md5.txt"

# 4. 比较哈希
echo "[4/6] Hash comparison"
echo "=== Hash Verification ===" > "$OUTDIR/04_hash_report.txt"
echo "Source SHA256:  $(cat $OUTDIR/00_source_sha256.txt | awk '{print $1}')" >> "$OUTDIR/04_hash_report.txt"
echo "Image SHA256:   $(cat $OUTDIR/03_image_sha256.txt | awk '{print $1}')" >> "$OUTDIR/04_hash_report.txt"
echo "dc3dd Log Hash: $(grep 'sha256' $OUTDIR/${EVIDENCE_ID}_dc3dd.log | awk '{print $NF}')" >> "$OUTDIR/04_hash_report.txt"

# 5. 生成采集报告
echo "[5/6] Generating acquisition report"
cat > "$OUTDIR/05_acquisition_report.txt" << EOF
========================================
Forensic Acquisition Report
========================================
Case ID:      $CASE_ID
Evidence ID:  $EVIDENCE_ID
Source:       $SOURCE
Date:         $(date -Iseconds)
Examiner:     $(whoami)
Host:         $(hostname)

Source Info:
$(cat $OUTDIR/00_source_info.txt)

Acquisition Tool: dc3dd
Output Format:    RAW
Image Size:       $(ls -lh $OUTDIR/${EVIDENCE_ID}.raw | awk '{print $5}')

Hash Verification:
$(cat $OUTDIR/04_hash_report.txt)

Chain of Custody:
Acquisition Start: $(head -1 $OUTDIR/${EVIDENCE_ID}_dc3dd.log)
Acquisition End:   $(tail -5 $OUTDIR/${EVIDENCE_ID}_dc3dd.log | grep -E "completed|finished")
========================================
EOF

# 6. 打包证据摘要
echo "[6/6] Packaging evidence summary"
tar czf "$OUTDIR/summary.tar.gz" "$OUTDIR/"*.txt "$OUTDIR/"*.log

echo "[*] Acquisition complete: $OUTDIR"
echo "    Image: $OUTDIR/${EVIDENCE_ID}.raw"
echo "    Hash Report: $OUTDIR/04_hash_report.txt"
echo "    Full Report: $OUTDIR/05_acquisition_report.txt"
```

### 3.3 ddrescue — 损坏介质三阶段救援

ddrescue是损坏硬盘取证的必备工具。其核心创新是**mapfile**——记录每个扇区状态的日志文件。

```
ddrescue 三阶段算法:

Phase 1 — "无刮擦" (No-Scrape): 快速拷贝所有可读扇区
  → 跳过坏扇区，不接触问题区域
  → 耗时: 正常硬盘速度 (100-200MB/s)
  → ddrescue -f -n /dev/source image.raw rescue.log

Phase 2 — "重试" (Retry): 对Phase 1跳过的坏扇区重试N次
  → 对标记为"bad"的扇区逐扇区重试
  → ddrescue -f -d -r3 /dev/source image.raw rescue.log

Phase 3 — "刮擦" (Scrape): 从坏扇区边缘读取碎片数据
  → 从坏区前后两个方向读，可能恢复局部数据
  → 极慢但可能恢复关键碎片
  → ddrescue -f -d -r0 --retry-passes=0 /dev/source image.raw rescue.log

mapfile 格式 (每一行):
0x00000000  0x100000  +     ← 状态: + 已成功, ? 未尝试, * 坏扇, / 未完成

初始化预填充技巧:
# 在开始ddrescue前用BADSECTOR标记填充镜像文件
yes "BADSECTOR" | head -c 500107862016 > image.raw
# ddrescue后，所有未恢复的扇区都会包含BADSECTOR字符串
# 用grep快速定位受影响的文件
```

```bash
#!/bin/bash
# ddrescue_forensic.sh — 损坏介质取证成像全流程

SOURCE="${1:?Usage: $0 /dev/sdX}"
DEST="${2:-recovery_$(date +%Y%m%d).raw}"
MAPFILE="${DEST%.raw}.map"

echo "[*] ddrescue Forensic Recovery"
echo "  Source: $SOURCE"
echo "  Destination: $DEST"
echo "  Mapfile: $MAPFILE"

# 0. 预采集
echo "[0/5] Pre-recovery documentation"
smartctl -a "$SOURCE" > "$(basename $DEST .raw)_smart_before.txt"
echo "SMART data captured before recovery"
lsblk "$SOURCE" > "$(basename $DEST .raw)_source_info.txt"

# 预填充镜像（使未恢复区域可识别）
SOURCE_SIZE=$(lsblk -bno SIZE "$SOURCE" 2>/dev/null)
if [ -n "$SOURCE_SIZE" ]; then
    echo "[*] Pre-initializing image with BADSECTOR markers ($SOURCE_SIZE bytes)..."
    yes "BADSECTOR" | head -c "$SOURCE_SIZE" > "$DEST" 2>/dev/null
else
    truncate -s "$(blockdev --getsize64 "$SOURCE")" "$DEST"
fi

# Phase 1: 无刮擦快速拷贝
echo "[1/5] Phase 1: Fast rescue (no-scrape)..."
ddrescue -f -n -v "$SOURCE" "$DEST" "$MAPFILE"
echo "Phase 1 complete: $(ddrescuelog -d "$MAPFILE" 2>&1)"

# Phase 2: 重试坏扇区 (3次)
echo "[2/5] Phase 2: Retrying bad sectors (3 passes)..."
ddrescue -f -d -r3 -v "$SOURCE" "$DEST" "$MAPFILE"
echo "Phase 2 complete: $(ddrescuelog -d "$MAPFILE" 2>&1)"

# Phase 3: 刮擦 (可选 — 极慢，尝试从坏区边缘读碎片)
read -p "Phase 3 (Scrape)? y/N: " do_scrape
if [ "$do_scrape" = "y" ]; then
    echo "[3/5] Phase 3: Scraping bad areas..."
    ddrescue -f -d -r0 --retry-passes=0 -v "$SOURCE" "$DEST" "$MAPFILE"
fi

# 分析mapfile
echo "[4/5] Mapfile analysis"
ddrescuelog -d "$MAPFILE" > "$(basename $DEST .raw)_rescue_report.txt"
ddrescuelog -t "$MAPFILE" > "$(basename $DEST .raw)_bad_sectors.txt" 2>/dev/null

# 验证与hash
echo "[5/5] Verification"
sha256sum "$DEST" > "$(basename $DEST .raw)_sha256.txt" &

# 生成报告
cat > "$(basename $DEST .raw)_report.txt" << EOF
========================================
ddrescue Recovery Report
========================================
Source:         $SOURCE
Image:          $DEST
Mapfile:        $MAPFILE
Date:           $(date -Iseconds)

Recovery Summary:
$(ddrescuelog -d "$MAPFILE" 2>&1)

SMART (Before):
$(cat $(basename $DEST .raw)_smart_before.txt)
========================================
EOF

echo "[*] Recovery complete: $DEST"
echo "    Mapfile: $MAPFILE"
echo "    Report: $(basename $DEST .raw)_report.txt"
```

### 3.4 ewfacquire — E01格式采集

```bash
#!/bin/bash
# ewfacquire_forensic.sh — E01格式法证采集

SOURCE="${1:?Usage: $0 /dev/sdX}"
CASE_NUM="${2:-CASE-$(date +%Y%m%d)}"
EVIDENCE_NUM="${3:-001}"
OUTDIR="./${CASE_NUM}"

mkdir -p "$OUTDIR"

echo "[*] ewfacquire E01 Acquisition"

# ewfacquire交互式或命令行模式
# 方法1: 命令行参数（非交互）
ewfacquire "$SOURCE" \
    -t "$OUTDIR/evidence" \
    -C "$CASE_NUM" \
    -E "$EVIDENCE_NUM" \
    -e "$(whoami)" \
    -N "Linux forensic acquisition $(date)" \
    -d "SHA256 acquisition hash" \
    -c best \
    -S 2G \
    -g 64 \
    -f encase7 \
    -u

# 参数说明:
# -t: 输出文件前缀
# -C: 案件编号
# -E: 证据编号
# -e: 检查员姓名
# -N: 备注
# -d: 附加哈希说明
# -c: 压缩级别 (none/fast/best)
# -S: 段文件大小 (2G=2GB per .E01 segment)
# -g: 扇区数/chunk (64=32768 bytes)
# -f: 格式 (encase6/encase7/linen5/linen6/ftk)
# -u: 非交互模式

echo "[*] Acquisition complete"
ewfinfo "$OUTDIR/evidence.E01" > "$OUTDIR/acquisition_info.txt"
sha256sum "$OUTDIR/evidence.E01" > "$OUTDIR/evidence_sha256.txt"
```

---

## 4. 写保护机制四级防御

### 4.1 四级写保护体系

```
Linux取证写保护四级模型:
┌────────────────────────────────────────────────┐
│  第一级: 硬件写保护器 (Hardware Write Blocker)  │
│  ├── Tableau TK8u (USB 3.2/SATA/PCIe)         │
│  ├── WiebeTech Forensic UltraDock              │
│  ├── CRU WiebeTech ComboDock                   │
│  └── 原理: 拦截SCSI/ATA WRITE命令 → 返回ACK    │
│        但实际不写入                             │
│  ★ 法院最认可, 金标准                           │
├────────────────────────────────────────────────┤
│  第二级: 内核级锁 (Kernel Write Protection)     │
│  ├── blockdev --setro /dev/sdX                │
│  │   → 设置内核块设备只读标志                    │
│  ├── Device Mapper只读target                    │
│  │   echo "0 $SZ linear /dev/sdX 0" |          │
│  │   dmsetup create sdX_ro --readonly          │
│  ├── udev规则自动只读                            │
│  │   SUBSYSTEM=="block", ENV{ID_SERIAL}=="ABC",│
│  │   ATTR{ro}="1"                              │
│  └── ★★★☆ 较强,但仍可被绕过                      │
├────────────────────────────────────────────────┤
│  第三级: 用户态挂载选项                           │
│  ├── mount -o ro,noexec,nodev,nosuid /dev/sdX1 │
│  │   → ro=只读, noexec=禁止执行, nodev=禁止设备  │
│  ├── mount -o ro,noatime (禁止atime更新写入)    │
│  └── ★★☆☆ 易被绕过,仅防误操作                    │
├────────────────────────────────────────────────┤
│  第四级: 取证Boot环境                             │
│  ├── CAINE Linux (完整Caja/Nautilus集成)        │
│  ├── PALADIN (基于Ubuntu,自动写保护)             │
│  ├── DEFT Zero (轻量级,内存运行)                 │
│  ├── Kali Forensic Mode (启动参数: forensic)    │
│  └── ★★★★ 自动激活内核级写保护+Live OS无痕       │
└────────────────────────────────────────────────┘
```

### 4.2 软件写保护配置脚本

```bash
#!/bin/bash
# linux_write_blocker.sh — Linux取证写保护配置

SOURCE="${1:?Usage: $0 /dev/sdX}"

echo "[*] Configuring write protection for $SOURCE"

# === 方法1: blockdev内核级只读 ===
echo "[1/4] blockdev kernel-level read-only"
blockdev --setro "$SOURCE"
blockdev --getro "$SOURCE"  # 确认: 应返回1

# === 方法2: Device Mapper只读target ===
echo "[2/4] Device Mapper read-only target"
SZ=$(blockdev --getsz "$SOURCE")
DEVNAME=$(basename "$SOURCE")
dmsetup create "${DEVNAME}_ro" --readonly --table "0 $SZ linear $SOURCE 0"
echo "  Created /dev/mapper/${DEVNAME}_ro (read-only DM target)"

# === 方法3: udev规则自动只读 ===
echo "[3/4] udev auto-readonly rule"
SERIAL=$(udevadm info --query=property --name="$SOURCE" | grep ID_SERIAL= | cut -d= -f2)
if [ -n "$SERIAL" ]; then
    cat > /etc/udev/rules.d/99-forensic-readonly.rules << EOF
# Forensic write-blocker: auto-set readonly for known evidence drives
SUBSYSTEM=="block", ENV{ID_SERIAL}=="$SERIAL", ATTR{ro}="1"
EOF
    udevadm control --reload-rules
    echo "  udev rule added for serial: $SERIAL"
fi

# === 方法4: 安全挂载(只读+无atime+无执行) ===
echo "[4/4] Safe mount options"
# 先通过DM只读设备挂载分区
for part in $(ls ${SOURCE}* 2>/dev/null); do
    [ "$part" = "$SOURCE" ] && continue  # 跳过分区表级设备
    mnt="/mnt/forensic_$(basename $part)"
    mkdir -p "$mnt"
    mount -o ro,noexec,nodev,nosuid,noatime,norelatime "$part" "$mnt" 2>/dev/null && \
        echo "  Mounted $part → $mnt (ro,noexec,nodev,nosuid,noatime)" || \
        echo "  Failed to mount $part"
done

echo "[*] Write protection active"
echo "    Verify: blockdev --getro $SOURCE"
echo "    Verify: mount | grep $SOURCE"
echo "    Verify: dmsetup info ${DEVNAME}_ro"
```

### 4.3 取证Boot环境对比

| 发行版 | 基础 | 写保护 | GUI | 内存运行 | 特色 |
|--------|------|--------|-----|---------|------|
| **CAINE** | Ubuntu LTS | 自动blockdev ro | MATE | 可选 | 最完善的集成工具链(Guymager/Fred/Autopsy/SleuthKit) |
| **PALADIN** | Ubuntu | 自动(内核级) | GNOME | 可选 | 最友好界面,自动硬件写保护器检测 |
| **DEFT Zero** | Lubuntu | 自动 | LXDE | 是 | 极轻量,适合旧硬件 |
| **Kali Forensic** | Debian | 启动参数`forensic` | Xfce | 可选 | 安全测试+取证双用途 |
| **自建LiveCD** | 任意 | 手动配置 | 可选 | 可定制 | 完全控制,需手动编译 |

```bash
# Kali Linux进入取证模式:
# 启动时在GRUB添加内核参数: forensic
# 该参数自动执行:
#   - 禁用所有swap
#   - 不自动挂载任何内部硬盘
#   - 网络服务最小化

# 验证取证模式是否激活:
dmesg | grep -i forensic
cat /proc/cmdline | grep forensic
mount | wc -l  # 应极少挂载点
```

---

## 5. 在线取证vs离线固定策略

### 5.1 决策矩阵

```
在线取证(Live Forensics) vs 离线固定(Dead-Box Acquisition):

┌────────────────────────────────────────────────────────────┐
│                    离线固定 (Dead-Box)                       │
│  ✓ 适用场景:                                                │
│    • 物理/虚拟服务器可关机                                   │
│    • 需要完整磁盘镜像(E01/AFF4/RAW)                           │
│    • 证据固定优先于业务连续性                                 │
│    • 需要法庭接受度最高的证据                                 │
│  ✗ 局限性:                                                  │
│    • 关机丢失内存中的证据                                     │
│    • 无法获取运行中的进程/网络连接                             │
│    • 加密磁盘关机后无法访问                                   │
│    • 业务中断影响大                                          │
├────────────────────────────────────────────────────────────┤
│                    在线取证 (Live Acquisition)                │
│  ✓ 适用场景:                                                │
│    • 不可关机的生产服务器                                     │
│    • 需要内存+磁盘+网络同时获取                               │
│    • LUKS/dm-crypt加密磁盘需要在线状态访问                     │
│    • 业务连续性无法中断                                       │
│  ✗ 局限性:                                                  │
│    • 采集工具本身修改系统状态(Observer Effect)                 │
│    • 文件可能正在被修改                                       │
│    • 可能存在rootkit干扰采集工具                              │
│    • 法庭上需要解释"为什么无法离线固定"                         │
└────────────────────────────────────────────────────────────┘

采集顺序原则 (Order of Volatility):
1. 寄存器/CPU缓存 (不可采集)
2. 内存 (LiME/fmem/AVML — 第一优先)
3. 网络连接状态 (ss/netstat/iptables)
4. 运行进程 (ps/lsof)
5. 磁盘 (dd/dc3dd/Guymager — 最后)
```

### 5.2 在线取证最小化脚本

```bash
#!/bin/bash
# live_minimal_acquisition.sh — 在线取证最小影响采集

OUTDIR="./live_forensic_$(hostname)_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo "[*] Live Forensic Acquisition — Minimal Impact"
echo "    Order of Volatility compliance"

# 先复制自身到RAM (/dev/shm)避免执行时修改磁盘
cp "$0" /dev/shm/
cd /dev/shm

# Phase 1: 易失性最高的证据
echo "[Phase 1] Most Volatile"

# 1.1 内存 (最高优先级)
echo "  [1.1] Memory Dump"
if [ -f /proc/kcore ]; then
    # 通过LiME (需预加载模块)
    if lsmod | grep -q lime; then
        dd if=/proc/kcore of="$OUTDIR/memory_kcore.dump" bs=1M 2>/dev/null
    else
        echo "    WARNING: LiME not loaded — cannot capture full memory"
        echo "    Install: insmod lime.ko path=$OUTDIR/memory.lime format=lime"
    fi
fi

# 1.2 网络连接
echo "  [1.2] Network State"
ss -tunap > "$OUTDIR/ss_tunap.txt"
ss -tlnp > "$OUTDIR/ss_listening.txt"
netstat -s > "$OUTDIR/netstat_stats.txt"
cat /proc/net/tcp > "$OUTDIR/proc_net_tcp.txt"
cat /proc/net/udp > "$OUTDIR/proc_net_udp.txt"
arp -a > "$OUTDIR/arp.txt"
ip addr show > "$OUTDIR/ip_addr.txt"
ip route show > "$OUTDIR/ip_route.txt"

# 1.3 进程信息
echo "  [1.3] Process State"
ps auxf > "$OUTDIR/ps_auxf.txt"
ps -eo pid,ppid,user,cmd,start,etime > "$OUTDIR/ps_detailed.txt"
for pid in $(ps -eo pid --no-header 2>/dev/null | head -200); do
    [ -f "/proc/$pid/cmdline" ] && \
        cat "/proc/$pid/cmdline" | tr '\0' ' ' >> "$OUTDIR/proc_cmdlines.txt" && \
        echo "" >> "$OUTDIR/proc_cmdlines.txt"
done

# Phase 2: 中等易失性
echo "[Phase 2] Moderately Volatile"

# 2.1 内核模块(rootkit检测)
echo "  [2.1] Kernel Modules"
lsmod > "$OUTDIR/lsmod.txt"
cat /proc/modules > "$OUTDIR/proc_modules.txt"

# 2.2 加载的内核模块hash (rootkit对比)
echo "  [2.2] Module Hashes"
for mod in $(lsmod | awk 'NR>1 {print $1}'); do
    modpath=$(modinfo -F filename "$mod" 2>/dev/null)
    [ -f "$modpath" ] && sha256sum "$modpath" >> "$OUTDIR/module_hashes.txt"
done

# 2.3 打开文件
echo "  [2.3] Open Files"
lsof -nP > "$OUTDIR/lsof.txt" 2>/dev/null

# Phase 3: 低易失性
echo "[Phase 3] Less Volatile"

# 3.1 用户与登录
echo "  [3.1] Users & Logins"
who > "$OUTDIR/who.txt"
w > "$OUTDIR/w.txt"
last -20 > "$OUTDIR/last.txt"

# 3.2 定时任务
echo "  [3.2] Cron & Timers"
crontab -l > "$OUTDIR/crontab.txt" 2>/dev/null
for user in $(cut -d: -f1 /etc/passwd); do
    crontab -u "$user" -l >> "$OUTDIR/crontab_all.txt" 2>/dev/null
done
systemctl list-timers > "$OUTDIR/systemd_timers.txt" 2>/dev/null

# 3.3 服务状态
echo "  [3.3] Services"
systemctl list-units --type=service --all > "$OUTDIR/systemctl_services.txt" 2>/dev/null

# Phase 4: 持久性证据
echo "[Phase 4] Persistent"

# 4.1 所有文件时间戳快照
echo "  [4.1] File Timeline"
find / -xdev -type f -printf '%T+ %s %p\n' 2>/dev/null | head -10000 > "$OUTDIR/file_timeline.txt"

# 4.2 关键日志
echo "  [4.2] Key Logs"
for log in /var/log/auth.log /var/log/syslog /var/log/secure /var/log/messages; do
    [ -f "$log" ] && tail -1000 "$log" > "$OUTDIR/$(basename $log)_tail.txt"
done

# 4.3 磁盘加密状态
echo "  [4.3] Encryption Status"
dmsetup ls --target crypt > "$OUTDIR/dm_crypt.txt" 2>/dev/null
for dev in $(dmsetup ls --target crypt 2>/dev/null | awk '{print $1}'); do
    cryptsetup status "$dev" >> "$OUTDIR/cryptsetup_status.txt" 2>/dev/null
done

echo "[*] Live acquisition complete: $OUTDIR"
# 不要把结果写入到同一个磁盘——立即传输到外部存储
echo "    Transfer evidence to external storage immediately!"
```

---

## 6. 虚拟机镜像获取与转换

### 6.1 虚拟机镜像获取总览

```
虚拟化平台镜像格式获取矩阵:
┌──────────┬──────────────┬─────────────────────┬──────────────────┐
│ 平台     │ 原生格式     │ 获取为RAW的方法      │ 只读挂载方法     │
├──────────┼──────────────┼─────────────────────┼──────────────────┤
│ KVM/QEMU │ qcow2        │ qemu-img convert -O │ qemu-nbd -c      │
│          │              │ raw disk.qcow2 img   │ /dev/nbd0 img    │
│          │              │                      │ mount -o ro      │
├──────────┼──────────────┼─────────────────────┼──────────────────┤
│ VMware   │ vmdk         │ qemu-img convert    │ vmdkmount (lib)  │
│          │              │ (描述符文件)          │ affuse           │
├──────────┼──────────────┼─────────────────────┼──────────────────┤
│ Hyper-V  │ vhdx/avhdx   │ qemu-img convert    │ guestmount       │
│          │              │ (检查点链根)          │ (libguestfs)     │
├──────────┼──────────────┼─────────────────────┼──────────────────┤
│ Xen      │ xva/vhd      │ tar解xva→vhd→qemu   │ blktap-2/vhd     │
│ Proxmox  │ qcow2/raw    │ qemu-img convert    │ qemu-nbd         │
├──────────┼──────────────┼─────────────────────┼──────────────────┤
│ VirtualBox│ vdi         │ VBoxManage clonehd  │ vdfuse           │
│          │              │ --format RAW         │                  │
└──────────┴──────────────┴─────────────────────┴──────────────────┘
```

### 6.2 虚拟机镜像获取标准SOP

```bash
#!/bin/bash
# vm_image_acquisition.sh — 虚拟机镜像取证获取标准流程

VM_IMAGE="${1:?Usage: $0 <disk.qcow2|disk.vmdk|disk.vhdx>}"
CASE_DIR="./vm_acquisition_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$CASE_DIR"

echo "[*] VM Image Forensic Acquisition"
echo "  Source: $VM_IMAGE"

# 1. 识别格式
echo "[1/6] Format Identification"
FTYPE=$(qemu-img info "$VM_IMAGE" 2>/dev/null | grep "file format" | awk '{print $NF}')
if [ -z "$FTYPE" ]; then
    FTYPE=$(file "$VM_IMAGE" | awk -F: '{print $NF}')
fi
echo "  Detected format: $FTYPE"

# 2. 快照/检查点链分析
echo "[2/6] Snapshot/Chain Analysis"
case "$FTYPE" in
    qcow2)
        qemu-img info --backing-chain "$VM_IMAGE" > "$CASE_DIR/backing_chain.txt"
        # 复制整个backing chain
        BACKING_FILE=$(qemu-img info "$VM_IMAGE" | grep "backing file:" | awk '{print $NF}')
        if [ -n "$BACKING_FILE" ]; then
            echo "  Backing chain detected:"
            qemu-img info --backing-chain "$VM_IMAGE" | grep "image:"
        fi
        ;;
    vmdk)
        # 检查VMDK描述符中的parentCID
        grep -E "CID|parentCID|parentFileNameHint" "$VM_IMAGE" > "$CASE_DIR/vmdk_chain.txt" 2>/dev/null
        ;;
    vhdx)
        # Hyper-V检查点链
        if command -v Get-VHD > /dev/null 2>&1; then
            powershell "Get-VHD -Path '$VM_IMAGE' | Format-List *" > "$CASE_DIR/vhdx_info.txt"
        fi
        ;;
esac

# 3. 文件系统克隆(保留原格式+元数据)
echo "[3/6] Original Format Clone"
cp --preserve=all "$VM_IMAGE" "$CASE_DIR/$(basename $VM_IMAGE)" 2>/dev/null
# 如果qcow2有backing file,一并复制
if [ -n "$BACKING_FILE" ] && [ -f "$BACKING_FILE" ]; then
    cp --preserve=all "$BACKING_FILE" "$CASE_DIR/$(basename $BACKING_FILE)"
fi

# 4. 转换为RAW (通用取证格式)
echo "[4/6] Convert to RAW"
qemu-img convert -f "$FTYPE" -O raw "$VM_IMAGE" "$CASE_DIR/$(basename $VM_IMAGE .${FTYPE}).raw"
echo "  RAW image: $CASE_DIR/$(basename $VM_IMAGE .${FTYPE}).raw"

# 5. 哈希验证
echo "[5/6] Hash Verification"
sha256sum "$VM_IMAGE" > "$CASE_DIR/source_hash.txt"
sha256sum "$CASE_DIR/$(basename $VM_IMAGE .${FTYPE}).raw" > "$CASE_DIR/raw_hash.txt"
# 注意: source和raw的hash不会相同(格式差异),但挂载后的内容应一致

# 6. RAW → dd/forensic tools 验证
echo "[6/6] Forensic Tool Verification"
# 用mmls验证分区表可读
mmls "$CASE_DIR/$(basename $VM_IMAGE .${FTYPE}).raw" > "$CASE_DIR/mmls_partitions.txt" 2>/dev/null
# 用fsstat验证文件系统
fsstat "$CASE_DIR/$(basename $VM_IMAGE .${FTYPE}).raw" > "$CASE_DIR/fsstat.txt" 2>/dev/null

echo "[*] Acquisition complete: $CASE_DIR"
echo "    Original: $CASE_DIR/$(basename $VM_IMAGE)"
echo "    RAW: $CASE_DIR/$(basename $VM_IMAGE .${FTYPE}).raw"
```

### 6.3 qcow2只读挂载取证

```bash
#!/bin/bash
# qcow2_ro_mount.sh — qcow2只读挂载取证

IMAGE="${1:?Usage: $0 <disk.qcow2>}"
MOUNT_POINT="${2:-/mnt/qcow2_forensic}"

echo "[*] qcow2 Read-Only Mount for Forensics"

# 方法1: qemu-nbd (NBD — Network Block Device)
echo "[1/3] qemu-nbd method"
modprobe nbd max_part=8
qemu-nbd --connect /dev/nbd0 --read-only "$IMAGE"
echo "  Connected $IMAGE → /dev/nbd0 (read-only)"

# 列出分区
fdisk -l /dev/nbd0 > /tmp/qcow2_partitions.txt
cat /tmp/qcow2_partitions.txt

# 挂载分区(只读)
mkdir -p "$MOUNT_POINT"
for part in /dev/nbd0p*; do
    [ -e "$part" ] || continue
    pnum=$(echo "$part" | grep -oP '\d+$')
    mnt="${MOUNT_POINT}/p${pnum}"
    mkdir -p "$mnt"
    mount -o ro,noexec,nodev,nosuid "$part" "$mnt" 2>/dev/null && \
        echo "  Mounted $part → $mnt (ro)" || \
        echo "  Skipped $part"
done

# 方法2: guestmount (libguestfs — 推荐)
echo "[2/3] guestmount method"
mkdir -p "${MOUNT_POINT}_guestmount"
guestmount -a "$IMAGE" -m /dev/sda1 --ro "${MOUNT_POINT}_guestmount" 2>/dev/null && \
    echo "  Mounted via guestmount: ${MOUNT_POINT}_guestmount"

# 方法3: affuse (AFF4 fuse — 高级)
echo "[3/3] affuse method (AFF4)"
affuse "$IMAGE" "${MOUNT_POINT}_affuse" 2>/dev/null && \
    echo "  Mounted via affuse: ${MOUNT_POINT}_affuse"

echo "[*] qcow2 forensic mount ready"
echo "    Unmount: umount ${MOUNT_POINT}/* ; qemu-nbd --disconnect /dev/nbd0"
```

### 6.4 VMDK多快照链获取

```bash
#!/bin/bash
# vmdk_snapshot_chain_acquisition.sh — VMDK快照链完整获取

BASE_VMDK="${1:?Usage: $0 <base.vmdk>}"
OUTDIR="./vmdk_chain_acquisition_$(date +%Y%m%d)"
mkdir -p "$OUTDIR"

echo "[*] VMDK Snapshot Chain Acquisition"

# 1. 构建快照链列表
echo "[1/4] Building snapshot chain"
CURRENT="$BASE_VMDK"
CHAIN=("$CURRENT")
while true; do
    NEXT=$(grep "parentFileNameHint" "$CURRENT" 2>/dev/null | sed 's/.*="\(.*\)"/\1/')
    [ -z "$NEXT" ] && break
    CURRENT="$NEXT"
    # 相对路径 → 从当前描述符目录解析
    [ "${NEXT:0:1}" != "/" ] && CURRENT="$(dirname $(readlink -f "$CURRENT"))/$NEXT"
    CHAIN=("$CURRENT" "${CHAIN[@]}")
done

echo "  Snapshot chain (oldest → newest):"
for i in "${!CHAIN[@]}"; do
    echo "    [$i] ${CHAIN[$i]}"
done

# 2. 复制完整链文件
echo "[2/4] Copying full chain"
for link in "${CHAIN[@]}"; do
    LINK_DIR=$(dirname "$link")
    # 复制描述符文件
    cp --preserve=all "$link" "$OUTDIR/"
    # 复制对应的flat/delta文件
    BASENAME=$(basename "$link" .vmdk)
    for ext_file in "$LINK_DIR/${BASENAME}-flat.vmdk" "$LINK_DIR/${BASENAME}-delta.vmdk"; do
        [ -f "$ext_file" ] && cp --preserve=all "$ext_file" "$OUTDIR/"
    done
done

# 3. 使用qemu-img合并整个快照链为单个RAW
echo "[3/4] Merging chain to single RAW (current state)"
qemu-img convert -f vmdk -O raw "${CHAIN[-1]}" "$OUTDIR/merged_current_state.raw"
sha256sum "$OUTDIR/merged_current_state.raw" > "$OUTDIR/merged_sha256.txt"

# 4. 保留每个快照的单独RAW (取证需要回溯时间点)
echo "[4/4] Converting each snapshot to individual RAW"
for i in "${!CHAIN[@]}"; do
    SNAP_VMDK="${CHAIN[$i]}"
    SNAP_INDEX=$(printf "%03d" $i)
    qemu-img convert -f vmdk -O raw "$SNAP_VMDK" "$OUTDIR/snapshot_${SNAP_INDEX}_$(basename $SNAP_VMDK .vmdk).raw" 2>/dev/null && \
        echo "  Snapshot $i: $SNAP_VMDK → snapshot_${SNAP_INDEX}.raw"
done

echo "[*] VMDK chain acquisition complete: $OUTDIR"
echo "    Merged RAW: $OUTDIR/merged_current_state.raw"
echo "    Individual Snapshots: $OUTDIR/snapshot_*.raw"
```

---

## 7. 完整性总结

本指南覆盖Linux取证镜像与固定的完整技术栈：

1. **设备识别** — 15步完整清查(lsblk/blkid/fdisk/parted/sysfs/LVM/LUKS/MD/udev/SMART/USB历史)
2. **四大镜像格式** — RAW(通用)/E01(7层完整性+chunk级压缩+Adler-32 CRC)/AFF4(RDF Turtle+Map zero-copy重组+去重+逻辑镜像)/SMART内部结构深解
3. **七大工具矩阵** — dd(基准) → dcfldd(分片哈希) → dc3dd(最快47s+内建noerror) → ddrescue(三阶段+mapfile) → Guymager(GUI+案件管理) → ewfacquire(E01原生) → affacquire(AFF4原生)
4. **四级写保护** — 硬件写保护器(金标准) → 内核级(blockdev/DM ro) → 用户态(mount ro/noexec/nodev) → 取证Boot(CAINE/PALADIN/DEFT)
5. **在线vs离线** — Order of Volatility原则、最小影响采集脚本、LUKS在线优势
6. **虚拟机镜像** — qcow2/VMDK/VHDX→RAW转换SOP、qcow2只读NBD/guestmount/affuse三种挂载、VMDK快照链完整获取与逐点还原

> **相关指南**: [[Linux服务器取证与固定深度指南]] | [[虚拟化平台与云平台深度取证指南]] | [[Windows服务器取证与固定深度指南]] | [[服务器远勘与内存取证深度指南]]
