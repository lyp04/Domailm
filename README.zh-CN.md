# Domailm

[![English](https://img.shields.io/badge/README-English-2f6feb?style=for-the-badge)](README.md)
[![简体中文](https://img.shields.io/badge/README-%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-d03b3b?style=for-the-badge)](README.zh-CN.md)
[![CI](https://github.com/lyp04/domailm/actions/workflows/ci.yml/badge.svg)](https://github.com/lyp04/domailm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

单文件自建邮局：一个 Go 二进制，接收整个域名（可含全部子域）下任意地址的来信，带 DKIM 签名发信，给邮件客户端提供 IMAP，并有网页端收发信和管理界面。所有数据都在一个数据目录里：一个 SQLite 数据库加邮件文件；邮件文件也可以（可选）放到 S3 兼容的对象存储。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/zh-inbox-dark.webp">
    <img src="docs/screenshots/zh-inbox-light.webp" alt="Domailm 网页邮箱：收件箱">
  </picture>
</p>

<details>
<summary>更多截图</summary>
<br>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/zh-message-dark.webp">
    <img src="docs/screenshots/zh-message-light.webp" alt="Domailm 网页邮箱：查看带附件的邮件">
  </picture>
</p>
</details>

<sub>截图为演示数据。界面跟随系统切换浅色和深色模式，手机上也能使用；提供简体中文和英文。</sub>

- [功能](#功能)
- [快速试用](#快速试用)
- [生产部署](#生产部署)
- [配置](#配置)
- [存储与可靠性](#存储与可靠性)
- [反垃圾与攻击防护](#反垃圾与攻击防护)
- [发信安全](#发信安全)
- [IMAP](#imap)
- [备份与恢复](#备份与恢复)
- [升级](#升级)
- [迁移指南](#迁移指南)
- [命令参考](#命令参考)
- [开发](#开发)
- [安全问题反馈](#安全问题反馈)

## 功能

- **整域收信**：域名（可含全部子域）下任意地址的来信，默认都进域名所有者的收件箱，不用预先创建邮箱。
- **把地址分给别人**：把某个地址（`alice@example.com`）或某个子域（`@team.example.com`）交给另一个用户，TA 只看得到这些信，也只能用这些地址发信。
- **按收件地址回复**：网页端默认用来信的收件地址回复；邮件客户端用默认地址回复时，服务器按 `In-Reply-To` 把发件人改成来信的收件地址。
- **泄露检测**：给每家公司一个专用地址（`bank@`、`shop@`…）。地址第一次收到信的发件方记为预期发件方；之后别的发件方写到这个地址会被标出，可以标记为泄露。
- **多层反垃圾**：IP 封禁、DNS 黑名单、反向解析与 HELO 检查、发件人黑名单、可选的灰名单、SPF/DKIM/DMARC（`p=reject` 在 SMTP 会话中直接拒收）、信头伪造识别、可执行附件拦截，最后再交给 AI 分类。详见[下文](#反垃圾与攻击防护)。
- **自动封禁攻击 IP**：类似 fail2ban，但内置。暴力破解密码、扫描地址、试图中转、成批发垃圾邮件的来源会被封禁，再犯时长递增。
- **发信验证对方身份**：遵守 MTA-STS 和 DANE，始终校验对方证书，验证不过时怎么处理由你决定。
- **AI 分类**：个人 / 通知 / 订阅 / 广告 / 垃圾 / 钓鱼，各类放进哪个文件夹可配，支持例外规则（Claude 通过 Anthropic API，或任何 OpenAI 兼容接口）。
- **IMAP4rev1，支持 CONDSTORE、QRESYNC、UIDPLUS、MOVE、IDLE、SPECIAL-USE**；搜索走全文索引（中日韩文字同样可用）。
- **App 密码**：邮件客户端只用 App 密码登录，可逐个撤销；网页端支持 OIDC 单点登录（Keycloak、Authentik、Casdoor 等）。
- **DNS 向导**：列出域名需要的每条记录，实时检测是否就绪。
- **自动回复**：按域名、子域或单个地址设置，带防循环。
- **中英文界面**：每个用户可以在「设置」里选择界面语言；选择之前以及登录页上，跟随浏览器的语言。界面文字都在 `locales/` 目录下的语言文件里，增加一种语言不需要改代码。

暂不包含（有意为之）：POP3、JMAP、Sieve 过滤规则、CalDAV/CardDAV、多台服务器共享一个数据目录。

## 快速试用

需要 Go 1.27 或更新版本。

```bash
git clone https://github.com/lyp04/domailm.git
cd domailm
go build -o domailm .
./domailm -dev
```

`-dev` 使用高位端口（网页 8080、SMTP 2525、发信 5870/4650、IMAP 1430/9930）、纯 HTTP 和自签名证书，数据放在 `./data`。启动日志会打印带一次性令牌的设置链接，打开后创建管理员。

## 生产部署

服务器需要：

- 公网 IPv4（IPv6 可选），并且能设置该 IP 的**反向解析（PTR）**，一般在服务商控制台或发工单设置；
- **入站和出站 25 端口都可用**。很多云服务商默认封出站 25 端口，需要申请解封，或者走[中继](#发信安全)发信；
- 一个能改 DNS 的域名。

```bash
sudo useradd --system --home /var/lib/domailm domailm
sudo install -m 0755 domailm /usr/local/bin/
```

`/etc/systemd/system/domailm.service`：

```ini
[Unit]
Description=Domailm mail server
After=network-online.target
Wants=network-online.target

[Service]
User=domailm
ExecStart=/usr/local/bin/domailm -data /var/lib/domailm -autocert
# 可选：S3 凭据等环境变量，见「配置」
EnvironmentFile=-/etc/domailm.env
Restart=on-failure
StateDirectory=domailm
StateDirectoryMode=0700
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now domailm
journalctl -u domailm -f
```

| 端口 | 用途 |
| --- | --- |
| 25 | 接收其他服务器的来信 |
| 587 / 465 | 邮件客户端发信（STARTTLS / TLS） |
| 143 / 993 | 邮件客户端收信 IMAP（STARTTLS / TLS） |
| 443 / 80 | 网页；80 只做证书验证和跳转 |

首次启动后：

1. 打开日志里的 `/setup?token=…` 链接（DNS 就绪前是自签名证书，浏览器会提示一次）。
2. 创建管理员，填写域名和服务器公网 IP。
3. 按 DNS 页面的提示添加记录，点「重新检测」直到全部变绿。
4. 在「设置」里生成 App 密码，配置邮件客户端（IMAP：`mail.example.com:993`，SMTP：`mail.example.com:465`，用户名就是你的用户名）。

### 证书

- `-autocert`：通过 Let's Encrypt 自动申请和续期（需要 80、443 端口；使用即表示同意 Let's Encrypt 订阅者协议）。主机名解析到本机后，第一次 TLS 连接时签发。
- `-tls-cert` / `-tls-key`：使用证书文件，文件变化后自动重新加载，可以交给外部 ACME 客户端续期。
- 两者都不给时使用自签名证书，只适合测试。

### 放在反向代理后面

```bash
domailm -data /var/lib/domailm -https off -http 127.0.0.1:8080 -tls-cert … -tls-key …
```

代理需要传 `X-Forwarded-For` 和 `X-Forwarded-Proto`。只有来自 `-trusted-proxy` 中地址（默认只有本机回环地址）的这两个头才会被采信，所以代理在另一台机器上时要显式填写它的地址。邮件端口仍由 domailm 直接监听，依然需要证书。然后在「系统设置」里填写网页访问地址。

## 配置

启动参数（括号里是对应的环境变量）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-data` | `./data` | 数据目录 [`DOMAILM_DATA`] |
| `-autocert` | 关 | Let's Encrypt 证书 |
| `-tls-cert`、`-tls-key` | | 证书文件（PEM） |
| `-http`、`-https` | `:80`、`:443` | 网页监听地址；`-https off` 表示只用 HTTP（放在反向代理后面） |
| `-smtp` | `:25` | 收信 SMTP |
| `-submission`、`-smtps` | `:587`、`:465` | 邮件客户端发信 |
| `-imap`、`-imaps` | `:143`、`:993` | IMAP |
| `-max-message-mb` | `50` | 单封邮件上限（SMTP、IMAP APPEND、网页发信）[`DOMAILM_MAX_MESSAGE_MB`] |
| `-trusted-proxy` | 本机回环 | 信任其 `X-Forwarded-*` 头的反向代理 [`DOMAILM_TRUSTED_PROXY`] |
| `-dev` | 关 | 开发模式（高位端口、纯 HTTP） |

可选的 S3 存储只通过环境变量配置，避免密钥出现在进程列表里，见[存储](#可选s3-兼容对象存储)。

其余配置都由管理员在网页上设置并保存在数据库里：域名、用户、收信规则、自动回复、AI 分类、SSO、反垃圾与封禁（「安全与反垃圾」）、发信加密策略、MTA-STS 发布、发信中继与频率限制（「系统设置」）。

## 存储与可靠性

```
data/
  domailm.db, domailm.db-wal   SQLite 数据库：账号、设置、邮件元数据、搜索索引
  blobs/ab/abcdef…             邮件文件，按内容寻址（使用 S3 时不在这里）
  spool/                       正在接收的邮件；启动时清理
  certs/                       Let's Encrypt 证书
  backups/                     升级前自动保存的数据库副本
```

- **回复了「收到」就不会因断电丢信。** 邮件先写入临时文件并 `fsync`，再改名到位并对目录 `fsync`；数据库使用 `synchronous=FULL`。这些都完成后才回复 `250 OK`。
- **大邮件撑不垮服务器。** 来信边收边写盘，不放在内存里；解析时限制信头、正文和 MIME 分段的大小；传输过程中就检查大小上限；按 IP 和总数限制连接；数据目录剩余空间低于 512 MB 时返回临时错误让对方稍后重试，而不是收下后丢掉。
- **一封信只存一份文件。** 发给十个本地用户的信只存一次，每个收件人各自的追踪信头存在数据库里。没有任何邮件引用的文件会在宽限期后删除。
- **数据库结构迁移**有版本号，启动时自动执行，每一步单独一个事务，执行前先把数据库复制到 `backups/`。遇到更新版本写入的数据库会拒绝启动，而不是把它弄坏。见[升级](#升级)。

### 可选：S3 兼容对象存储

S3 是**可选**的。默认邮件文件就放在数据目录里，大多数部署这样就够了。如果想把邮件文件放到对象存储（AWS S3、Cloudflare R2、Backblaze B2、Wasabi、MinIO、Ceph 等），设置：

| 环境变量 | 说明 |
| --- | --- |
| `DOMAILM_S3_ENDPOINT` | 例如 `https://s3.eu-central-1.amazonaws.com`、`https://<account>.r2.cloudflarestorage.com` |
| `DOMAILM_S3_BUCKET` | 存储桶名称（设置了它就启用 S3） |
| `DOMAILM_S3_ACCESS_KEY`、`DOMAILM_S3_SECRET_KEY` | 凭据（也可用 `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`） |
| `DOMAILM_S3_REGION` | 默认 `us-east-1`（R2 填 `auto`） |
| `DOMAILM_S3_PREFIX` | 可选的对象名前缀，例如 `domailm/` |
| `DOMAILM_S3_PATH_STYLE` | MinIO 及多数自建服务填 `1` |
| `DOMAILM_S3_ALLOW_HTTP` | 填 `1` 允许用明文 HTTP 访问非本机的端点（仅限可信内网） |

数据库、spool 和证书始终在本地磁盘。存储桶只需要 `GetObject`、`PutObject`、`DeleteObject`、`ListBucket` 权限。Domailm 会记录邮件存在哪种后端，用错后端启动时会拒绝启动；切换用 [`domailm storage migrate`](#本地磁盘--s3)。

## 反垃圾与攻击防护

来信按成本从低到高依次经过这些检查。拒收发生在 SMTP 会话中，由对方服务器通知它的用户，不会给伪造的发件地址发退信。

| 检查 | 作用 | 默认 |
| --- | --- | --- |
| IP 封禁 | 因攻击被封禁的地址连接时直接拒绝 | 开 |
| 连接数限制 | 25 端口每个 IP 最多 10 个并发连接，总共 500 | 开 |
| DNS 黑名单 | `zen.spamhaus.org`、`bl.spamcop.net` | 拒收 |
| 反向解析 | 没有反向解析或正反解析不一致时加分，可设为拒收 | 加分 |
| HELO | 裸 IP、非完整域名、冒用本机名字时加分 | 开 |
| 发件人黑名单 | 拉黑的地址或 `@域名` 直接拒收 | 空 |
| 灰名单 | 陌生的发件网段需要 5 分钟后重发 | 关 |
| SPF / DKIM / DMARC | DMARC `p=reject` 验证失败直接拒收，`p=quarantine` 失败进垃圾箱 | 开 |
| 信头检查 | 显示名伪装（`"paypal.com" <x@evil>`）、未验证却自称本域、缺 Date/Message-ID、日期在未来、主题全大写等 | 开 |
| 可执行附件 | `.exe`、`.scr`、`.js`、`.vbs`、`.iso` 等直接拒收 | 开 |
| 总分 | ≥ 5 进垃圾邮件，≥ 12 拒收 | |
| AI 分类 | 对剩下的邮件判断类别和是否钓鱼 | 配置后启用 |

每封投递的邮件都会记录得分和命中的规则，显示在读信页和 `X-Domailm-Spam` 信头里。阈值和每一层都可以在「安全与反垃圾」页面调整。

**关于 Spamhaus：** Spamhaus 会拒绝经由大型公共 DNS（1.1.1.1、8.8.8.8 等）发来的查询，所以黑名单查询默认走系统解析器。想要结果可靠，可以在本机跑一个缓存 DNS（例如 `unbound`）并让 `/etc/resolv.conf` 指向它。查询失败会显示在「安全与反垃圾」页面上。

### 自动封禁

| 行为 | 阈值 |
| --- | --- |
| 登录失败（网页、IMAP、SMTP） | 10 分钟内 10 次 |
| 发给不存在的本地地址（扫描地址） | 1 小时内 15 次 |
| 试图中转 | 1 小时内 3 次 |
| 发来的信被当作垃圾拒收 | 1 小时内 5 次 |
| 协议滥用 | 10 分钟内 30 次 |

封禁 1 小时；30 天内再犯，每次时长乘以 4，最长 30 天。IPv6 按 /64 网段计数和封禁。封禁记录在数据库里，重启不会失效。不应被封禁的地址（办公室出口、监控探针）加到「安全与反垃圾」页面的白名单里。命令行：`domailm ban list|add|del`。

已登录的用户另有发信频率限制：默认每小时最多发给 500 个收件人（可调），App 密码被盗后也没法在一下午内把服务器 IP 的信誉耗光。

## 发信安全

直接投递到对方 MX 时，只要对方支持就使用 STARTTLS（TLS 1.2 以上），并且始终校验证书。校验失败时怎么办，取决于对方域名发布了什么：

| 收件域名发布了 | 证书必须 | 对方不支持 TLS 时 |
| --- | --- | --- |
| DANE TLSA 记录（DNSSEC 签名） | 与 TLSA 记录匹配 | 不发 |
| `enforce` 模式的 MTA-STS 策略 | 对 MX 主机名有效（公共 CA 签发） | 不发 |
| `testing` 模式或什么都没有 | 由「发信加密策略」决定 | 由策略决定 |

发信加密策略（「系统设置」）可选：

- **尽量加密**（默认）：能加密就加密，证书验证不过或对方不支持 TLS 也照样投递；对方声称支持 STARTTLS 但握手失败（多半是只会 TLS 1.0 的老服务器）时，改用明文重发。各大邮箱都是这么做的，兼容性最好。
- **必须加密**：绝不明文发送。
- **必须加密且证书有效**：证书验证不过就不发。最安全，少数配置不规范的服务器会收不到。

无法安全发送的邮件会重试两天，然后退信给发件人。「发信队列」页面显示每次投递用的 TLS 版本，以及证书是否通过、通过了哪种验证。

DANE 依赖 DNS 解析器做 DNSSEC 验证。解析器在本机，或者是 Cloudflare（1.1.1.1）、Google（8.8.8.8）、Quad9（9.9.9.9）时（此时改用 DNS-over-TLS 查询），Domailm 才信任它的验证结果；其他解析器只有把 DANE 设为「总是信任」时才会使用。

**中继。** 如果经由中继发信（「系统设置 → 发信中继」），中继的证书总是要验证；465 端口用 TLS 直连，其他端口要求 STARTTLS。只有在本机的中继可以明文。

**发布本服务器的 MTA-STS 策略**，告诉别的服务器给你发信时必须加密。在「系统设置」里开启（建议先用「测试」模式），再按 DNS 页面的提示添加 `mta-sts` 和 `_mta-sts` 两条记录。策略发布在 `https://mta-sts.<你的域名>/.well-known/mta-sts.txt`；使用 `-autocert` 时这个域名的证书会自动申请。DNS 页面还会建议一条 TLS-RPT 记录，让其他邮件服务商把 TLS 问题报告发到 `postmaster@`。

## IMAP

IMAP 服务基于 go-imap v2，支持 IMAP4rev1 以及 UIDPLUS、MOVE、IDLE、SPECIAL-USE、ENABLE、CONDSTORE、QRESYNC、APPENDLIMIT、ESEARCH、LIST-EXTENDED、LIST-STATUS、STATUS=SIZE 和 NAMESPACE。有了 CONDSTORE/QRESYNC，Thunderbird、Apple Mail、K-9/Thunderbird for Android 等客户端同步大邮箱时只需要拉取上次之后的变化。

go-imap 的服务端包目前还没有实现 CONDSTORE/QRESYNC，所以 `internal/imapserver` 里放了它的一份副本（v2.0.0-beta.9，MIT 许可证）并补上了这部分；它的 README 列出了相对上游的全部改动。

搜索从不读取邮件文件：每封信到达时就把信头和正文建立索引（SQLite FTS5 + trigram 分词，中日韩文字同样适用），其他条件直接查数据库。从没有索引的旧版本升级后，旧邮件会在后台补建索引，进度显示在「存储与备份」页面。

邮件客户端只能用 App 密码登录，不能用账号密码，并且只能在 TLS 下登录。

## 备份与恢复

```bash
domailm backup -data /var/lib/domailm -out /backup/domailm-$(date +%F).tar.gz
```

服务运行中就可以备份。压缩包里有数据库的一致性快照（用 `VACUUM INTO` 生成）、邮件文件（使用 S3 时除外）和证书。如果邮件文件已经用别的方式备份（例如文件系统快照），可以加 `-no-messages`。邮件文件写入后不会再变，所以 `restic`、`rsync` 这类增量工具对 `blobs/` 非常有效。

恢复：停止服务，把压缩包解压到一个空的数据目录，再启动：

```bash
sudo systemctl stop domailm
sudo -u domailm mkdir /var/lib/domailm.new
sudo -u domailm tar -xzf domailm-2026-12-01.tar.gz -C /var/lib/domailm.new
sudo mv /var/lib/domailm /var/lib/domailm.old && sudo mv /var/lib/domailm.new /var/lib/domailm
sudo systemctl start domailm
```

使用 S3 时，请给存储桶开启版本控制（或跨区域复制）；压缩包里只有数据库和证书。

DKIM 私钥在数据库里，恢复或迁移后的服务器继续用同样的密钥签名，不需要改 DNS。

## 升级

1. 阅读 [CHANGELOG.md](CHANGELOG.md) 里的更新说明。
2. 替换二进制并重启。如果数据库结构有变化，程序会先写一份 `backups/domailm-<时间>-pre-v<N>.db`，再执行迁移，日志里能看到每一步。

想在正式接收流量前先验证升级，可以单独运行迁移：

```bash
sudo systemctl stop domailm
sudo -u domailm domailm migrate -data /var/lib/domailm
sudo systemctl start domailm
```

**回滚。** 迁移只做增量修改，但旧版本程序会拒绝打开新版本的数据库。回滚步骤：停止服务，换回旧的二进制，用 `backups/` 里的 `pre-v<N>` 副本替换 `domailm.db`（并删除 `domailm.db-wal`、`domailm.db-shm`），再启动。这样做会丢失升级之后收到的邮件在数据库里的记录，所以只在必要时、尽早回滚。

### 从第一个版本升级

第一次升级会原地转换数据库（几秒钟），然后在后台为旧邮件建立搜索索引。需要注意的变化：

- `X-Forwarded-For` / `X-Forwarded-Proto` 只采信来自 `-trusted-proxy` 地址的请求（默认只有本机回环）。反向代理在另一台机器上时要加上它的地址。
- 原来的登录失败限速改为 IP 封禁，并且同时作用于 IMAP 和 SMTP。
- DMARC `p=reject` 验证失败、以及得分 12 以上的邮件，现在会在 SMTP 阶段拒收，而不是放进垃圾箱。
- 默认单封邮件上限为 50 MB（`-max-message-mb`）。

## 迁移指南

### 把 Domailm 搬到新服务器

1. 在新服务器上安装相同（或更新）版本的 domailm。
2. 提前一天把邮件主机名 A/AAAA 记录的 TTL 调成 300 秒。
3. 在旧服务器上 `systemctl stop domailm`，然后复制数据目录（`rsync -aH /var/lib/domailm/ new:/var/lib/domailm/`）。如果用了 `/etc/domailm.env` 也一起复制。
4. 在新服务器上启动 domailm，更新 A/AAAA 记录（以及「系统设置 → 公网 IP」），把新 IP 的反向解析（PTR）设为邮件主机名。
5. 主机名切换期间，其他服务器会把发给你的邮件排队重试好几天，所以不会丢信。确认收发正常之前，旧服务器保持停止状态，不要删除。

### 从其他邮箱服务或邮件服务器迁移过来

Gmail / Google Workspace、Microsoft 365、Fastmail、腾讯企业邮、阿里企业邮、mailcow、Mail-in-a-Box、Postfix + Dovecot，或其他任何支持 IMAP 的服务，步骤都一样。

1. **准备。** 在新服务器上部署 Domailm 并添加域名，但先不要改 MX。把 DNS 页面提示的 SPF、DKIM、DMARC 记录*加在*现有记录旁边（SPF 要合并成一条，同时放行两边，例如 `v=spf1 mx include:_spf.google.com -all`）。把 MX 记录的 TTL 调成 300 秒。
2. **创建用户和收信规则**，与旧邮箱和别名对应，并为每个用户生成 App 密码。
3. **用 [imapsync](https://imapsync.lamiral.info/) 复制已有邮件**，每个邮箱执行一次：

   ```bash
   imapsync \
     --host1 imap.old-provider.example --user1 alice@example.com --password1 '旧密码' \
     --host2 mail.example.com --user2 alice --password2 'domailm 的 App 密码' \
     --ssl1 --ssl2 --automap --syncinternaldates
   ```

   `--automap` 会把已发送、草稿、废纸篓、垃圾邮件文件夹对应到 Domailm 的同类文件夹。Gmail 需要应用专用密码，并建议加 `--gmail1`。现在先跑一遍（大邮箱可能要几个小时），切换后再跑一遍补齐遗漏；重复运行只会复制新增的邮件。
4. **切换 MX** 到 Domailm 的主机名。TTL 过后新邮件开始进入 Domailm。旧账号保留一周：缓存了旧 MX 的服务器还会投到那边，第二次 imapsync 会把它们收过来。
5. **收紧配置。** 从 SPF 里去掉旧服务商；DMARC 报告确认没问题后改成 `p=quarantine` 或 `p=reject`；邮件客户端改连 Domailm。

### 本地磁盘 ↔ S3

把邮件文件迁到对象存储（或迁回本地）：

```bash
sudo systemctl stop domailm
sudo -u domailm env $(cat /etc/domailm.env | xargs) domailm storage migrate -data /var/lib/domailm -to s3
sudo systemctl start domailm        # 带上 DOMAILM_S3_* 环境变量
```

每个文件复制后都会校验哈希，全部完成才切换数据库里的记录。源文件保留不动，确认服务正常后再删除。迁回本地用 `-to local`，然后不带 S3 环境变量启动。这个命令可以中断后重跑，已经复制过的文件会跳过。

### 离开 Domailm

邮件是你自己的：每封信都按收到时的原样逐字节保存，任何 IMAP 工具（imapsync、`mbsync`、Thunderbird 导出）都能把它们复制到别处。`domailm backup` 生成的是普通的 tar 包，里面是 SQLite 数据库和原始邮件。

## 命令参考

```
domailm [参数]                         运行服务
domailm migrate [-data 目录]           升级数据库结构后退出
domailm backup -out 文件 [-data 目录]  生成备份压缩包（.tar 或 .tar.gz），运行中可用
domailm storage migrate -to s3|local   在本地磁盘和 S3 之间迁移邮件文件
domailm ban list                       查看封禁中的 IP
domailm ban add 地址 [-reason 原因]     永久封禁一个地址或 IPv6 /64，直到手动解除
domailm ban del 地址                    解除封禁
domailm version                        显示版本和数据库结构版本
```

`migrate` 和 `storage migrate` 需要先停止服务（它们会锁定数据目录）；`backup` 和 `ban` 可以在服务运行时使用，服务会在 30 秒内读到封禁变化。

## 开发

```bash
go build ./...
go vet ./...
go test -race ./...
```

`-dev` 模式下所有服务都用高位端口和纯 HTTP。欢迎贡献代码，请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，其中写明了质量要求和数据库迁移的规则。

## 安全问题反馈

发现安全漏洞请按 [SECURITY.md](SECURITY.md) 私下报告，不要发公开 issue。

## 许可证

Domailm 以 [MIT 许可证](LICENSE) 发布。`internal/imapserver` 中引入的 IMAP 服务端代码保留其来自 go-imap 的 MIT 许可证。

---

<sub>本项目的代码和文档由 AI 辅助编写。</sub>
