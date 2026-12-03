# Domailm

单文件自建邮局：一个 Go 二进制 + 一个数据目录（SQLite + 邮件文件），没有其他依赖。

- **整域收信**：域名（可含全部子域）下任意地址的来信，默认都进域名所有者的收件箱。
- **分配给别人**：把某个地址（`alice@example.com`）或某个子域（`@team.example.com`）交给另一个用户，TA 登录后只看得到自己的信，也只能用这些地址发信。
- **按收件地址回复**：网页端回复默认用来信的收件地址；邮件客户端用默认地址回复时，服务器根据 `In-Reply-To` 把发件人改成来信的收件地址。
- **App 密码**：邮件客户端（IMAP / SMTP）只用 App 密码登录，可逐个撤销。
- **自动回复**：按域名、子域或单个地址设置，带防循环和频率限制。
- **我的地址 / 泄露检测**：给每家公司一个专用地址（`chase@`、`kp@`…）时，「我的地址」列出所有收到过信的地址和各自的发件方。地址第一次收到信的发件方记为预期发件方（按主域名归并）；之后别的发件方写到这个地址会在侧栏、收件箱和读信页标出「非预期发件方」，可以确认为同一家或标记为泄露。自称预期发件方但没通过 SPF/DKIM 验证的信单独标为「未通过发件验证」。账号的默认地址视为公开地址，不检查。记录不随邮件删除而消失。
- **AI 分类 / 广告拦截**：每封来信交给大模型分成 个人 / 通知 / 订阅 / 广告 / 垃圾 / 钓鱼，各类放进哪个文件夹可配。支持 Claude（Anthropic API）和任何 OpenAI 兼容接口。可以加**例外**：按内容（「相机和镜头的促销」这类一句话描述，由 AI 判断）或按发件人（地址或 `@域名`，需通过 SPF/DKIM 验证，不经过 AI），命中的邮件直接进指定文件夹；被判为钓鱼的邮件不受例外影响。
- **SSO 登录**：网页端支持 OIDC（Casdoor、Keycloak、Authentik 等）。
- **DNS 向导**：逐条列出需要的 DNS 记录，实时检测哪些已就绪、哪些要加、哪些要改。
- 发信 DKIM 签名，收信校验 SPF / DKIM / DMARC。

## 构建

```bash
go build -o domailm .
```

## 本地试用

```bash
./domailm -dev
```

开发模式用高位端口（网页 8080、SMTP 2525、发信 4650/5870、IMAP 9930/1430）、纯 HTTP 和自签名证书。启动日志会打印带令牌的设置向导链接。

## 部署到 VPS

需要：公网 IP、入站和出站 25 端口可用、能设置 IP 反向解析（PTR）。

```bash
./domailm -data /var/lib/domailm -autocert
```

| 端口 | 用途 |
| --- | --- |
| 25 | 接收外部来信 |
| 465 / 587 | 邮件客户端发信（TLS / STARTTLS） |
| 993 / 143 | 邮件客户端收信（TLS / STARTTLS） |
| 443 / 80 | 网页；80 只做证书验证和跳转 |

首次启动后：

1. 在日志里找到 `/setup?token=…` 链接并打开（首次是自签名证书，浏览器会提示）。
2. 创建管理员、填域名和服务器 IP。
3. 按 DNS 页面的提示添加记录，点「重新检测」直到全部就绪。
4. 在「个人设置」生成 App 密码，配置邮件客户端。

### 证书

- `-autocert`：通过 Let's Encrypt 自动申请和续期（需要 80、443 端口；使用即表示同意 Let's Encrypt 订阅者协议）。主机名的 A 记录生效后首次 TLS 连接时签发。
- `-tls-cert` / `-tls-key`：使用已有证书文件，文件更新后自动重新加载。
- 两者都不给时使用自签名证书，仅适合测试。

### 放在反向代理后面

```bash
./domailm -data /var/lib/domailm -https off -http 127.0.0.1:8080 -tls-cert … -tls-key …
```

代理需要传 `X-Forwarded-Proto`。邮件端口仍由 domailm 直接监听，所以依然要给它证书。然后在「系统设置」填写网页访问地址。

### systemd

```ini
[Unit]
Description=Domailm mail server
After=network-online.target

[Service]
ExecStart=/usr/local/bin/domailm -data /var/lib/domailm -autocert
Restart=on-failure
User=domailm
AmbientCapabilities=CAP_NET_BIND_SERVICE
StateDirectory=domailm

[Install]
WantedBy=multi-user.target
```

## 备份

停止服务后复制整个数据目录即可（`domailm.db*`、`blobs/`、`certs/`）。DKIM 私钥在数据库里，换机器时一并带走就不用改 DNS。

## 测试

```bash
go test ./...
```

## 已知限制

- IMAP 的序号在多个客户端同时删除邮件时可能短暂不一致；主流客户端都用 UID，不受影响。
- 没有全文索引，IMAP 搜索是逐封扫描，邮件量很大时会慢。
- DMARC 验证失败且对方策略为 quarantine / reject 的来信会进垃圾箱，而不是在 SMTP 阶段拒收。
