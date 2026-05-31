---
tags: [技术体系, 网络取证]
category: 网络取证
aliases: [Protocol Analysis]
related: [流量捕获基础, 入侵检测与流量异常, Wireshark]
---

# 协议分析 HTTP/DNS/TLS

## HTTP 分析

### 请求分析要点
```
GET /path HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0 ...
Referer: http://previous-page.com
Cookie: session=abc123
```

| 字段 | 取证价值 |
|---|---|
| URI | 访问了哪些资源 |
| User-Agent | 使用的浏览器/工具（可伪造） |
| Referer | 从哪个页面跳转过来 |
| Cookie | 会话令牌 |
| POST 内容 | 上传的数据、表单提交、登录凭据 |
| 响应状态码 | 200=成功, 302=重定向, 403=禁止, 404=未找到 |

### Wireshark 过滤
```
http.request.method == "POST"
http.host contains "example.com"
http.user_agent contains "curl"
http.content_type contains "multipart/form-data"
http.response.code >= 400
```

## DNS 分析

DNS 查询是取证中最有价值的网络痕迹之一——即使 TLS 加密了通信内容，DNS 查询通常也是明文的。

### 关键过滤
```
dns.qry.name contains "malware"
dns.qry.type == 1           # A 记录
dns.qry.type == 16          # TXT 记录（DNS 隧道常用）
dns.qry.type == 65          # HTTPS 记录
dns.flags.response == 0     # 仅查询
dns.flags.rcode != 0        # 错误响应（NXDOMAIN 可能指示 DGA 域名）
```

### 取证关注点
- **DGA 域名** — 大量 NXDOMAIN 响应（域名生成算法）
- **DNS 隧道** — 异常长的 TXT 记录或大量 TXT 查询
- **Fast Flux** — 同一域名短时间内解析到多个 IP
- **新注册域名** — 威胁情报查询
- **DNS over HTTPS (DoH)** — 绕过传统 DNS 监控

## TLS 分析

TLS 1.3 加密后无法解密内容，但握手阶段的元数据仍有极高价值：

### Client Hello
```wireshark
tls.handshake.type == 1         # Client Hello
tls.handshake.extensions_server_name  # SNI → 目标域名（明文！）
tls.handshake.ciphersuites      # 加密套件列表
tls.handshake.extensions_supported_versions  # TLS 版本
```

### Server Certificate
```
tls.handshake.certificate       # 服务器证书（明文！）
```
从证书中可以提取：
- **Common Name (CN)** — 服务器域名
- **Subject Alternative Name (SAN)** — 证书覆盖的所有域名
- **颁发者 (Issuer)** — CA 信息
- **有效期** — Not Before / Not After
- **证书指纹** — 用于 JA3 指纹识别

### JA3 / JA4 指纹
TLS Client Hello 的哈希指纹，可以识别客户端应用程序（即使 IP 和 User-Agent 变化）。

```bash
# 使用 ja3 工具计算
ja3 client_hello.pcap
```

## 文件提取

### 从 HTTP 提取文件
Wireshark: File → Export Objects → HTTP → 选择文件保存

### 从 SMB 提取文件
```
# tshark 提取 SMB 文件
tshark -r capture.pcap --export-objects "smb,export_dir"
```

## 相关页面

- [[03-技术体系/03.4-网络取证/流量捕获基础|流量捕获基础]]
- [[03-技术体系/03.4-网络取证/隐蔽信道检测|隐蔽信道检测]]
- [[05-工具平台/05.2-开源取证工具/Wireshark|Wireshark]]
