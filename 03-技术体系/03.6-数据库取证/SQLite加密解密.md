---
tags: [技术体系, 数据库取证, SQLite, 加密]
category: 数据库取证
aliases: [SQLite Encryption, SQLCipher, 数据库加密]
related: [SQLite存储机制, SQLite删除恢复, 应用数据加密与解密, 全盘加密对抗]
---

# SQLite 加密解密

移动应用中大量使用加密 SQLite 数据库保护用户数据，微信、QQ、企业微信等国民级 App 都使用了不同程度的加密。

## 一、SQLite 加密方案总览

| 方案 | 提供方 | 加密粒度 | 使用率 | 典型 App |
|---|---|---|---|---|
| **SQLCipher** | Zetetic (开源) | 页级 (每页独立加密) | ★★★★★ | 微信、企业微信、部分版本QQ |
| **SQLite SEE** | SQLite 官方 (付费) | 页级 | ★★★ | 少数商业App |
| **wxSQLite3** | 开源 (C++) | 页级 / 记录级 | ★★ | 部分跨平台App |
| **SQLiteCrypt** | 第三方 | 文件级 | ★ | 老式App |
| **Custom AES Wrapper** | App 自研 | 文件级 / 字段级 | ★★ | 各种App |
| **Android SQLiteCipher** | Android 官方支持 | 页级 | ★★★ | 使用了Jetpack Security的App |

## 二、SQLCipher 深度分析

### 2.1 加密原理

```
┌─────────────────────────────────────────┐
│         SQLCipher 加密架构                │
├─────────────────────────────────────────┤
│ 密钥派生 (KDF):                          │
│   PRAGMA key = "password"               │
│        ↓                                │
│   PBKDF2-HMAC-SHA512 (80,000+ rounds)   │
│        ↓                                │
│   Page Key = HMAC-SHA512(master_key,     │
│                page_number + salt)       │
│        ↓                                │
│   每页使用不同的 AES-256-CBC 密钥!        │
├─────────────────────────────────────────┤
│ 页加密结构:                              │
│   ┌──────────────┬──────────────┐       │
│   │ 16 bytes IV  │ Encrypted Data│       │
│   │              │ (page + HMAC) │       │
│   └──────────────┴──────────────┘       │
│   Total: page_size + 16 (IV) + 32 (HMAC)│
└─────────────────────────────────────────┘
```

### 2.2 SQLCipher 版本识别

```bash
# SQLCipher 1.x — AES-128-CBC, 100 rounds PBKDF2
# SQLCipher 2.x — AES-256-CBC, 4000 rounds
# SQLCipher 3.x — AES-256-CBC, 64,000 rounds
# SQLCipher 4.x — AES-256-CBC, 256,000 rounds

# 查看数据库的加密参数
sqlcipher app.db
PRAGMA cipher_version;
# 3.4.1

PRAGMA kdf_iter;
# 64000 (SQLCipher 3.x) / 256000 (SQLCipher 4.x)

PRAGMA cipher_page_size;
# 4096

PRAGMA cipher_hmac_algorithm;
# HMAC_SHA1 (SQLCipher 2-3) / HMAC_SHA256 (SQLCipher 4)
```

### 2.3 SQLCipher 命令行解密

```bash
# 安装 sqlcipher (不是 sqlite3!)
# brew install sqlcipher (macOS)
# apt install sqlcipher (Linux)

# 打开加密数据库
sqlcipher EnMicroMsg.db
sqlite> PRAGMA key = "x'<hex_encoded_key>'";
# 或直接输入
sqlite> PRAGMA key = "password123";
sqlite> SELECT * FROM sqlite_master;
sqlite> .tables

# 验证解密是否成功
sqlite> SELECT COUNT(*) FROM sqlite_master;
# 返回正常数字 → 解密成功
# Error: file is not a database → 密钥错误

# 导出为明文数据库
sqlcipher EnMicroMsg.db
sqlite> PRAGMA key = "x'<hex_key>'";
sqlite> ATTACH DATABASE 'plaintext.db' AS plaintext KEY '';
sqlite> SELECT sqlcipher_export('plaintext');
sqlite> DETACH DATABASE plaintext;
```

### 2.4 SQLCipher 密钥格式

```bash
# Raw key (二进制密钥)
PRAGMA key = "x'2DD29CA851E7B56E4697B0E1F08507293D761A05CE4D1B628663F411A8086D99'";

# Passphrase (文本密码)
PRAGMA key = "MySecretPassword123";

# 带参数的完整配置
PRAGMA key = "x'<hex_key>'";
PRAGMA cipher_page_size = 4096;
PRAGMA kdf_iter = 64000;
PRAGMA cipher_hmac_algorithm = HMAC_SHA1;
PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1;

# 现代 SQLCipher 4 (默认参数)
PRAGMA key = "x'<hex_key>'";
PRAGMA cipher_page_size = 4096;
PRAGMA kdf_iter = 256000;
PRAGMA cipher_hmac_algorithm = HMAC_SHA256;
PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;
```

## 三、微信数据库解密

### 3.1 微信 EnMicroMsg.db 解密流程

```
密钥派生链:
Device IMEI + WeChat UIN → MD5 → 取前7位小写hex → SQLCipher Key

详细步骤:
1. 获取 IMEI (设备唯一标识)
   - 从设备 /data/data/com.tencent.mm/shared_prefs/ 中
   - 从 system_config_prefs.xml 中找 "default_uin"
   - 或从 /data/data/com.tencent.mm/MicroMsg/<hash>/systemInfo.cfg

2. 获取 UIN (微信用户ID)
   - 从 shared_prefs/com.tencent.mm_preferences.xml
   - 或从 MicroMsg/<hash>/ 目录名反推
   - 或从内存转储中提取

3. 组合密钥
   md5_key = MD5(IMEI + UIN).hexdigest()[:7]
   
4. 尝试解密
   PRAGMA key = "x'<md5_key_as_hex>'";
```

### 3.2 多 IMEI 尝试

```python
import hashlib

def wechat_key_candidates(imei_list, uin):
    """生成微信数据库的可能密钥列表"""
    candidates = []
    for imei in imei_list:
        combined = f"{imei}{uin}"
        md5_hash = hashlib.md5(combined.encode()).hexdigest()
        key = md5_hash[:7]  # 取前7位
        candidates.append(key)
    
    # 默认 IMEI (多卡设备)
    default_imei = "1234567890ABCDEF"
    combined = f"{default_imei}{uin}"
    md5_hash = hashlib.md5(combined.encode()).hexdigest()
    candidates.append(md5_hash[:7])
    
    return candidates

# 批量尝试
def try_decrypt_wechat(db_path, uin, imei_list):
    """批量尝试微信数据库解密"""
    keys = wechat_key_candidates(imei_list, uin)
    for key in keys:
        try:
            # 使用 sqlcipher 尝试
            result = subprocess.run(
                ['sqlcipher', db_path, 
                 f"PRAGMA key = \"x'{key}\";",
                 "SELECT COUNT(*) FROM sqlite_master;"],
                capture_output=True, text=True, timeout=5
            )
            if "Error" not in result.stderr:
                return key
        except:
            continue
    return None
```

### 3.3 从 APK 逆向获取密钥生成逻辑

```bash
# 反编译微信 APK
jadx wechat.apk -d wechat_source

# 搜索密钥相关代码
grep -r "EnMicroMsg\|SQLCipher\|getKey\|getSecret\|getPassword" wechat_source/

# 典型密钥生成代码模式:
# String key = MD5Util.getMD5String(imei + uin).substring(0, 7);
# SQLiteDatabase.openOrCreateDatabase(dbPath, key, null);
```

## 四、QQ 数据库解密

QQ 的加密方式在不同版本间变化较大：

```bash
# QQ 常见密钥源:
1. IMEI + QQ号的某种组合
2. 从 QQ 的 SharedPreferences 中提取 (Android)
3. 从 QQ 的 so 库中提取内置密钥
4. 部分较新版本使用 Android KeyStore

# 查找解密方法
jadx qq.apk -d qq_source
grep -r "openDatabase\|SQLiteDatabase\|getSecret\|getPassword\|decrypt" qq_source/
```

## 五、通用 SQLite 加密识别与攻击

### 5.1 识别加密数据库

```bash
# 1. 文件头检查
xxd app.db | head -1
# "SQLite format 3\000" → 明文
# 随机/无明显特征 → 加密或损坏

# 2. 熵值分析
ent -b app.db
# 明文 SQLite: 熵值 ~4-6
# 加密数据库: 熵值 ~7.9-8.0 (接近随机)

# 3. 文件大小判断
ls -la app.db
# 加密 SQLite 文件大小 = (page_size + overhead) × page_count
# overhead = IV(16) + HMAC(32) = 48 bytes/page (SQLCipher 4)

# 4. 魔数搜索
xxd app.db | grep "5351 4c69 7465"  # "SQLite"
# 加密数据库不会有这个魔数

# 5. 字符串搜索
strings app.db | head -20
# 明文: TABLE, CREATE, INSERT ...
# 加密: 无，或仅有随机可打印字符
```

### 5.2 密钥提取策略

```
密钥来源层次:
1. APK 静态分析 → 硬编码密钥 / 密钥派生逻辑
   jadx → 搜索 "key" "secret" "password" "cipher" "encrypt"
   
2. 运行时内存提取
   Frida Hook → 拦截 SQLiteOpenHelper / SQLCipher openDatabase
   内存转储 → 搜索密钥模式 (32/64 byte hex strings)

3. 配置文件提取
   SharedPreferences XML → Token、Key
   plist (iOS) → Keychain items
   
4. 暴力破解 (密码复杂度低的场景)
   hashcat → 基于已知的 KDF 参数
```

### 5.3 Frida Hook 捕获 SQLCipher 密钥

```javascript
// frida -U -l hook_sqlcipher.js com.example.app

// Android SQLCipher Hook
Java.perform(function() {
    var SQLiteDatabase = Java.use('net.sqlcipher.database.SQLiteDatabase');
    
    SQLiteDatabase.openDatabase.overload('java.lang.String', 'java.lang.String', 
        'net.sqlcipher.database.SQLiteDatabase$CursorFactory', 'int').implementation = 
        function(path, password, factory, flags) {
            console.log('[+] SQLCipher openDatabase');
            console.log('    Path: ' + path);
            console.log('    Password: ' + password);
            return this.openDatabase(path, password, factory, flags);
    };
    
    SQLiteDatabase.openOrCreateDatabase.overload('java.io.File', 'java.lang.String', 
        'net.sqlcipher.database.SQLiteDatabase$CursorFactory').implementation = 
        function(file, password, factory) {
            console.log('[+] SQLCipher openOrCreateDatabase');
            console.log('    File: ' + file.getAbsolutePath());
            console.log('    Password: ' + password);
            return this.openOrCreateDatabase(file, password, factory);
    };
});

// iOS SQLCipher Hook
var SQLCipher = ObjC.classes.FMDatabase;
if (SQLCipher) {
    var orig = SQLCipher['- openWithFlags:'];
    Interceptor.attach(orig.implementation, {
        onEnter: function(args) {
            console.log('[+] FMDatabase openWithFlags');
            // 获取 self 的 databasePath 和 key
        }
    });
}
```

### 5.4 从进程内存提取密钥

```bash
# Android
adb shell "su -c 'cat /proc/<pid>/maps | grep sqlcipher'"

# 内存转储后搜索
strings mem.dump | grep -E "^[A-Fa-f0-9]{64}$"  # 可能的256-bit 密钥
strings mem.dump | grep -E "^[A-Fa-f0-9]{32}$"  # 可能的128-bit 密钥

# iOS (越狱)
# /usr/bin/frida-memory-dump 或
# 使用 bfinject / objection
```

## 六、不同 App 的加密数据库总结

| App | 数据库 | 加密方案 | 密钥来源 |
|---|---|---|---|
| **微信** | EnMicroMsg.db | SQLCipher 3/4 | MD5(IMEI + UIN)[:7] |
| **企业微信** | message.db | SQLCipher | CorpID 相关 |
| **QQ (部分版)** | QQ号.db | SQLCipher | IMEI + QQ号 组合 |
| **钉钉** | dingtalk.db | 明文 (部分加密) | — |
| **WhatsApp** | msgstore.db | 明文 (端到端加密在应用层) | — |
| **Telegram** | cache4.db | 明文 (客户端解密后存储) | — |
| **支付宝** | 部分表加密 | 自定义 | 服务端派生 |
| **Chrome** | Cookies | macOS: Keychain | DPAPI (Win), Keychain (Mac) |

## 相关页面

- [[03-技术体系/03.6-数据库取证/SQLite存储机制|SQLite 存储机制]]
- [[03-技术体系/03.6-数据库取证/SQLite删除恢复|SQLite 删除恢复]]
- [[03-技术体系/03.6-数据库取证/SQLite应用数据结构|SQLite 应用数据结构]]
- [[03-技术体系/03.5-移动取证/Android/应用分析/应用数据加密与解密|Android 应用加密]]
- [[03-技术体系/03.9-密码与加密对抗/对称与非对称加密|对称与非对称加密]]
