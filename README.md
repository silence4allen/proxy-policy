# Proxy Policy · 自托管订阅与分流管理

## 维护与版本

代码与通用规则在本公开仓库维护；部署端跟随经过 CI 验证的 `stable` 分支，开发分支为 `main`。个人机场凭据和设备地址放在使用者自己的加密私有仓库中。

版本变化见 [CHANGELOG.md](CHANGELOG.md)，项目代码使用 [MIT 许可证](LICENSE)。依赖工具、客户端和地理数据库分别遵循其上游许可。

将机场节点与分流规则生成受保护的 Mihomo 订阅，供 Windows、macOS、Android、iOS 和 OpenClash 使用。支持本地生成，以及带独立登录管理页的自托管服务。

公开仓库只放程序、规则、示例和测试。你自己的机场订阅、节点凭据与设备地址应放进**另建的私有仓库，并使用 age 加密**；解密私钥、SSH 私钥和管理密码始终保存在 GitHub 之外。本仓库不提供机场、公共订阅或免费代理节点。

## 可以做什么

- 每小时从你的私有仓库获取节点输入和已通过测试的规则，校验五个平台的配置后发布；失败保留上一版。
- 每台设备独立订阅地址，复制、二维码导入、新增设备，以及确认后立即撤销旧地址。
- 更新主机场地址而不改变设备地址；转发机场实际提供的流量与到期信息。
- 管理页支持修改密码；二维码不使用外部服务，不重复访问 GitHub。
- 有域名时使用域名 HTTPS；无域名时支持公网 IPv4 的正式 HTTPS 证书。
- 不需要服务器时，可以在可信本机解密、生成并手动导入。

服务只发布配置，**不转发设备的日常代理流量**。项目不自动修改现有客户端、路由器、系统代理、网关或 DNS。

## 先选择部署方式

| 方式 | 需要准备 | 适用情况 |
| --- | --- | --- |
| 本地生成 | Python、age、Mihomo、可信地理数据库 | 没有服务器，或保留离线备用 |
| 自托管服务 | Debian/Ubuntu、systemd、GitHub 仓库、可达的 80/443 | 多设备统一管理与定时更新 |

服务端配置通过 Mihomo 校验，不等于所有客户端、系统版本和实际出口都已验收。页面的软件列表是按内核与配置资料匹配的候选，仍需在你的设备导入后检查。

## 1. 获取代码与准备依赖

Fork 本仓库到自己的 GitHub 账号，再克隆自己的 fork。示例中的 `YOUR_ACCOUNT`、域名与路径都需要替换；不要修改源码来填写真实秘密。

```sh
git clone https://github.com/YOUR_ACCOUNT/proxy-policy.git
cd proxy-policy
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Windows 使用 Python 3.12+ 创建同样的虚拟环境，通过 `.venv\Scripts\Activate.ps1` 激活。需要的工具：

| 依赖 | 用途 | 官方来源 |
| --- | --- | --- |
| Python 3.12+ | 生成与管理服务 | [Python](https://www.python.org/downloads/) |
| age 1.4+ | 标准加密与解密 | [age Releases](https://github.com/FiloSottile/age/releases) |
| Mihomo | 校验生成的配置 | [Mihomo Releases](https://github.com/MetaCubeX/mihomo/releases) |
| Caddy 2.11+ | 服务模式 HTTPS；IP 证书需支持 shortlived profile | [Caddy](https://caddyserver.com/download) |
| 地理数据库 | 按规则需要准备 geosite.dat、geoip.dat、Country.mmdb | [MetaCubeX 数据项目](https://github.com/MetaCubeX/meta-rules-dat) |

使用与你的系统与 CPU 架构匹配的正式发行版，按发行方校验和验证下载文件。安装器不会替你下载任意二进制，也不会自动安装到现有代理客户端中。

## 2. 配置域名或公网 IP

### 有域名（建议长期使用）

例如 `proxy.example.com`：

1. 把域名的 DNS `A` 记录指向服务器公网 IPv4。只有 IPv6 也实际可达时才添加 `AAAA`，错误的 IPv6 解析可能导致证书验证失败。
2. 安全组和主机防火墙允许入站 TCP 80、443；保留现有 SSH 规则。不要开放 8788、8789、2020。
3. 在下面的部署配置 `endpoint` 填写域名，**不带** `https://`、端口或路径。
4. 启动 HTTPS 服务后，Caddy 自动申请并续期域名证书。默认使用常规 ACME 证书，不使用 IP 专用的 shortlived profile。

已有网站占用 80/443 时，使用下文的外部 HTTPS 模式。不要替换已有网站或停止其他代理服务。默认模式安装器仍会拒绝占用的端口。

### 没有域名

`endpoint` 填写服务器公网 IPv4。配置器会选择 Let's Encrypt shortlived IP 证书配置，并由 Caddy 自动续期。客户端始终验证证书，不需要关闭 TLS 校验。IP 变化后设备地址也必须替换；域名模式迁移服务器时则可保留原域名。

安装配置器目前支持 DNS 域名和 IPv4，暂不支持 IPv6 字面地址。DNS API 挑战、通配符证书与 CDN 代理不是默认部署路径；若启用 CDN，需另行评估完整订阅 URL 的日志和缓存暴露。

## 3. 在干净服务器安装基础设施

服务器需要 systemd、Python 3、Git 和提供 `ss` 的 iproute2。精简系统先安装基础命令（后续安装器会安装 venv 与服务依赖）：

```sh
sudo apt-get update
sudo apt-get install -y python3 git iproute2
```


新建自己的**私有** `proxy-vault` 仓库，先保持空仓库。服务器安装器只适用于全新部署，拒绝覆盖既有配置；升级见下文。

在服务器的 `/secure/proxy-assets` 准备这些文件，并将四个二进制设为可执行：

```text
age  age-keygen  mihomo  caddy
geosite.dat  geoip.dat  Country.mmdb
```

把 [deploy/install.example.json](deploy/install.example.json) 复制到仓库之外，例如 `/secure/install.json`：

```json
{
  "endpoint": "proxy.example.com",
  "policy_repository": "YOUR_ACCOUNT/proxy-policy",
  "vault_repository": "YOUR_ACCOUNT/proxy-vault",
  "assets_dir": "/secure/proxy-assets",
  "enable_admin": true,
  "admin_password_file": "/secure/admin-password.txt"
}
```

字段均为配置项：两仓库可以有不同 owner 和名称。`admin_password_file` 指向你自行创建的 UTF-8 文本文件，内容只有管理密码（16–128 个字符）。使用权限 0700 的父目录和 0600 的文件；密码不要放进 JSON、命令参数或公开仓库。Windows 本地秘密目录应仅允许本人和 SYSTEM 访问。

```sh
# 在服务器上的项目 checkout 中执行
python3 deploy/configure.py check --config /secure/install.json
sudo bash deploy/install.sh --config /secure/install.json
```

`enable_admin=false` 可以只部署订阅服务，此时不需要密码文件，也不生成公网管理路由。安装器安装依赖、专用用户、三类密钥、配置及 systemd 单元，**不会立即启动公网监听或定时任务**，也不修改防火墙。安装失败时先检查原因，不要用删除配置目录的方式绕过已有部署保护。

### 已有 Nginx / HTTPS 入口

在 install.json 增加 `"manage_https": false`；已有入口使用非标准端口时，再设置 `"https_port": 8443`（按实际端口填写，默认 443）。endpoint 仍只填域名或 IPv4。此模式不安装或启动 Caddy，不申请或复制已有站点私钥，只检查所需的环回后端端口。证书的签发与续期由你原有反向代理负责。

在已有的、证书有效的 HTTPS server 块中增加以下路由。先备份并用 `nginx -t` 验证，再 reload；保留现有 location 和其他业务。示例不依赖不安全的在线订阅转换：

```nginx
location = /admin { proxy_pass http://127.0.0.1:8789; include /etc/nginx/snippets/proxy-policy-headers.conf; }
location ^~ /admin/ { proxy_pass http://127.0.0.1:8789; include /etc/nginx/snippets/proxy-policy-headers.conf; }
location ^~ /s/ { proxy_pass http://127.0.0.1:8788; include /etc/nginx/snippets/proxy-policy-headers.conf; }
```

上面引用的 headers 文件由你创建，内容为：

```nginx
proxy_set_header Host $http_host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto https;
proxy_read_timeout 180s;
access_log off;
error_log /dev/null;
```

`error_log /dev/null` 仅作用于这些路由，以免反代错误把完整令牌 URL 写进日志；原站点其他错误日志保持不变。也可以采用等效的严格脱敏日志方案。`enable_admin=false` 时不要添加 /admin 路由。base_url / bootstrap.json 使用同一个 HTTPS origin，例如 `https://proxy.example.com:8443`，无需修改源码。首次启动时跳过 proxy-policy-https.service；不要把内部 8788 / 8789 暴露到公网。

## 4. 登记服务器公钥

安装器生成的只有以下公钥可以登记到 GitHub / 接收者列表，**不要上传同名无 .pub 的文件**：

| 文件 | 登记位置 | 权限 |
| --- | --- | --- |
| `/etc/proxy-policy/policy_ed25519.pub` | 你的规则仓库 Settings → Deploy keys | 只读 |
| `/etc/proxy-policy/vault_ed25519.pub` | 你的私有 vault 仓库 Deploy keys | 只读 |
| `/etc/proxy-policy-admin/vault_write_ed25519.pub` | 你的私有 vault 仓库 Deploy keys，仅管理页启用时 | 写入 |

服务器的 age 公共接收者通过以下命令获取（输出为公钥，不是私钥）：

```sh
sudo /opt/proxy-policy/bin/age-keygen -y /etc/proxy-policy/service.agekey
```

记录这条 `age1...` 公钥，下一步和你自己的 age 公钥一起使用。服务器独立私钥留在服务器；主恢复私钥留在可信本机。安装器预置 GitHub 官方 Ed25519 主机公钥；更换或校验时参见 [GitHub 官方指纹](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints)，不要自动信任扫描到的任意主机公钥。

## 5. 在可信本机初始化加密私有配置

这一步不在公开代码目录生成秘密。先在可信本机安装 age 并激活项目虚拟环境：

```sh
umask 077
mkdir -p "$HOME/.config/proxy-policy"
age-keygen -o "$HOME/.config/proxy-policy/owner.agekey"
age-keygen -y "$HOME/.config/proxy-policy/owner.agekey" > "$HOME/.config/proxy-policy/recipients.txt"
```

把上一步服务器的 `age1...` **公钥**另起一行追加到 recipients.txt。离线备份 owner.agekey；公钥列表无法替代私钥恢复。

把机场后台提供的 Clash/Mihomo HTTPS 订阅链接保存到受限文件 `airport-subscription-url.txt`，不要粘贴进源码或 GitHub。复制 [examples/bootstrap.example.json](examples/bootstrap.example.json) 到同一受限目录，填写本机的实际绝对路径：

```json
{
  "base_url": "https://proxy.example.com",
  "subscription_file": "/ABSOLUTE/PRIVATE/airport-subscription-url.txt",
  "recipients_file": "/ABSOLUTE/PRIVATE/recipients.txt",
  "vault_dir": "/ABSOLUTE/PRIVATE/proxy-vault"
}
```

```sh
python scripts/init_vault.py --config /ABSOLUTE/PRIVATE/bootstrap.json
```

初始化器从受限文件读取链接，在内存获取节点、生成五台设备的独立随机令牌，向所有接收者加密。不会打印链接、节点密码或令牌，也不会覆盖已有 vault。没有网络时可用 `nodes_file` 指向受限的 Clash YAML 快照；要自动获取机场更新，仍需 `subscription_file`。

生成的 vault 中只有 `.gitignore`、`recipient.txt` 和三个 `.json.age` 密文。确认远程仓库是私有，再仅提交这些文件：

```sh
cd /ABSOLUTE/PRIVATE/proxy-vault
git init -b main
git remote add origin git@github.com:YOUR_ACCOUNT/proxy-vault.git
git add .gitignore recipient.txt private.json.age devices.json.age client-links.json.age
git commit -m "Initialize encrypted configuration"
git push -u origin main
```

初始化器**不会伪造 AI 验证记录**。自动发布需要你实测默认组中至少一条节点（初始为新加坡）的出口及所需 AI 功能，然后按下面步骤写入验证记录、再次提交密文。未验证时首次自动同步会失败；这是预期保护，不能把地区名称当验证结果。

## 6. 记录实际 AI 验证并首次启动

先手动确认节点实际出口和所需服务，再记录（节点名使用机场实际名称）：

```sh
python vault.py --vault /ABSOLUTE/PRIVATE/proxy-vault/private.json.age --identity /ABSOLUTE/PRIVATE/owner.agekey --recipient-file /ABSOLUTE/PRIVATE/proxy-vault/recipient.txt verify-ai --source primary --node 'ACTUAL_NODE_NAME' --region SG --evidence '实际验收日期、出口地区及通过的功能；不要包含秘密'
```

验证绑定完整节点参数，30 天到期，凭据或端点变化后需重验。这里只是记录你已完成的验证，不会代替实测。提交更新后的 `private.json.age`。在你 fork 的规则仓库中启用 Actions；测试成功后工作流会创建 / 推进 `stable` 分支。确认两个仓库和服务器 deploy keys 均可用，再在服务器执行：

```sh
sudo systemctl start proxy-policy-sync.service
# 上一步成功后才启动公网服务与定时器
sudo systemctl enable --now proxy-policy.service
sudo systemctl enable --now proxy-policy-https.service  # 仅 manage_https=true
sudo systemctl enable --now proxy-policy-admin.service  # 仅 enable_admin=true
sudo systemctl enable --now proxy-policy-sync.timer
systemctl status proxy-policy proxy-policy-https proxy-policy-sync.timer --no-pager
```

证书首次签发可能需要等待 DNS 生效。验证浏览器正常信任证书，然后访问 `https://你的域名/admin`，用 `admin` 和你设置的管理密码登录，复制设备地址或二维码。若只启用订阅服务，在可信本机把 client-links.json.age 解密到受限文件查看，不要把解密结果发布到网站。

## 7. 客户端导入与验收

### 短期链接和双服务器

- 短期链接用**手动导入**。服务端直连一次，五个平台通过校验后将节点与用量快照加密写入私库。新快照不保存短期链接，历史提交中的旧密文不会被改写。每小时仍检查规则，只有重新导入才会刷新该来源的节点与用量。
- 长期链接用**自动订阅**。定时获取失败时，同一输入优先沿用上次发布的节点和用量时间。全部配置校验失败则继续提供上一版。主机场必须提供配额信息，AI 默认组仍须有有效验证。
- 主备双地址为可选功能。请先在各设备分别保存两份订阅，主站故障时手动切换。备用服务器和备用机场是两个独立选项。部署和轮换见 [运维说明](deploy/OPERATIONS.md#双服务器)。

### 日常使用

保持客户端的**规则模式**。在当前设备上切换「🌐 节点选择」，Google、海外社交、开发工具和未命中其他规则的流量会一起切换。要让流媒体和游戏平台也跟随，检查这两组是否选中「🌐 节点选择」。客户端可能保留原来的香港或其他地区选择。切换只影响当前设备的新连接。

| 常用入口 | 默认选择 | 用途 |
| --- | --- | --- |
| 🌐 节点选择 | 香港自动 | 普通海外流量，也可选择手动备用 |
| 🤖 人工智能 | AI-新加坡主备 | 可直接选择已验证的单个节点 |
| 🎬 国际流媒体 | 节点选择 | YouTube、Netflix、Disney+、音乐等 |
| 🇺🇸 美区服务 | 美国自动 | TikTok、HBO、Pandora 等 |
| 🎮 游戏平台 | 节点选择 | Steam、Epic 等，Riot 各区另按地区分流 |
| 📥 游戏下载 | DIRECT | 可单独改用代理 |
| 💳 海外支付 | 香港自动 | 独立于日常海外线路 |

默认订阅共 16 组。通过「📋 全部节点」查看主机场所有地区，选择具体节点后在「🌐 节点选择」中选中「📋 全部节点」。其余 8 组包括六个地区自动组、AI 主备和「🛟 备用机场」。自动组和主备组标记为隐藏，实际显示取决于客户端。手动备用保留入口，以便选择备用来源的具体节点。没有备用来源时请勿切到手动备用。

如需单独使用自建节点，可在加密配置的 `sources` 中追加一个来源，设置独立的 `id`、`"mode": "manual"`、`"standby": true`、`"self_hosted": true`，并在 `proxies` 中填写节点。有可用配置时，「🌐 节点选择」会多出「🖥️ 自建线路」。该组只供手动选择，不参与主机场、备用机场、地区自动选择或 AI 主备。所有收到订阅的设备都能读取节点凭据，请只分发给可信设备。

### AI 节点选择

更新订阅后，在客户端检查 `🤖 人工智能` 是否选中 `AI-新加坡主备`。有些客户端会记住旧选择。订阅地址无需更换。

- **主备模式**按已验证节点的名称自然排序，例如 01 在 02 前。每 5 分钟检查一次 ChatGPT 未登录会话接口是否返回 HTTP 200。首选节点健康时，即使其他节点更快也继续用首选。首选不可用时改用同组下一条，恢复后优先回到首选。各设备独立探测，切换可能有延迟。
- **固定节点**直接在 `🤖 人工智能` 中选一条已验证的新加坡、日本或美国节点。手动模式下节点故障需自行切换。机场仍可能调整实际出口 IP。接口可达也无法证明账号登录、对话生成或其他服务可用。
- **更换默认地区**时，在自己的 `policy/policy.json` 中修改主备组的 `selector`（`AI-SG`、`AI-JP` 或 `AI-US`），同步修改主备组名称和 `🤖 人工智能` 中的引用，验证相应地区的节点后再发布。`append-verified-regions` 仅指定手动节点的地区与显示顺序。旧服务需同时更新服务器的 `proxy_policy.py` 并重启管理服务，再触发同步，仅更新规则可能看不到手动节点。
- **到期维护**需要在管理页提示的日期前重新实测并更新加密验证记录。管理页在默认组最早的验证到期前 7 天显示提醒。过期、参数变化、备用来源和未经验证的节点均不参与。默认组没有合格节点时，自动发布暂停，所有设备继续取得上一版配置和用量数据。手动选择其他组不会解除发布保护。

### 常用分流

ChatGPT、Claude、Gemini 等走 AI 组，DeepSeek 直连。Notion、通用身份验证与验证码服务走常规海外策略。Stripe 和国际 PayPal 走海外支付组，默认香港，可手动调整。PayPal 中国默认直连。游戏平台与下载分开，下载域名优先于平台域名。

### 导入配置

设备地址形如 `https://你的域名/s/<独立令牌>/stable/android.yaml`。不同设备令牌不同；同一设备在支持当前 Mihomo 配置的客户端中可复用地址。客户端选择仅改变官方下载入口和导入指引，不是在线格式转换。

当前列出 Clash Verge Rev、FlClash、Clash Mi、Clash Party、Clash Meta for Android 和 OpenClash 的对应平台。Shadowrocket、Surge、Stash 等尚未完成本项目适配与实机验证，不提供“已兼容”保证。

首次仅用一台设备确认：导入与启动、节点连通、国内直连 / 海外分流、AI 实际出口、自动更新、流量和到期显示。手机和软路由的 VPN、TUN、DNS 与端口由客户端配置管理，生成程序不覆盖这些设置。服务失败时客户端可以继续用已缓存的配置。

流量与到期信息来自主机场的标准订阅响应头，并非实时计量。未提供重置日期时不推算倒计时；未提供合法额度信息时自动同步不会伪造后发布。详见 [运维说明](deploy/OPERATIONS.md)。

## 日常管理、换机场与更新

- 更新主机场：管理页“机场与规则”选择来源、更新方式，粘贴有效地址，点击“校验并更新节点”。设备专用地址不变。换机场后需重新验证 AI 节点。
- 轮换设备地址：确认后旧地址立即拒绝继续下载；在目标客户端替换新地址。其他设备不变，已经下载的节点凭据不会远程失效。
- 修改密码：“账号安全”验证当前密码，保存后全部管理会话退出。外部保存的初始密码文件不会自动更新。
- 更新规则：修改 `policy/policy.json`，推送自己的 main，Actions 测试通过推进 stable；服务器下一轮同步读取。服务器不执行从 Git 获取的程序代码。
- 升级程序：先独立加密备份运行配置、密钥和 runtime。审核新版本、在隔离环境测试后，更新 `/opt/proxy-policy` 的程序 / web 文件和虚拟环境依赖，再重启相关服务。**不要重新运行全新安装器，也不要覆盖现有密钥和 credentials.json。**

公开 fork 不会自动获得上游更新；自行审核并合并上游规则 / 程序。默认策略是可修改的示例取舍，不是适合所有用户、网络与地区的唯一方案。

## 无服务器本地生成

只需本机接收者，不需要服务器配置或公钥。用第五步的初始化流程生成密文，随后：

```sh
python proxy_policy.py build --input-age /ABSOLUTE/PRIVATE/proxy-vault/private.json.age --identity /ABSOLUTE/PRIVATE/owner.agekey --runtime /ABSOLUTE/PRIVATE/runtime --core /path/to/mihomo --core-data /path/to/geodata --channel test
```

输出在 runtime/releases 下，按平台手动导入。`--refresh` 才从机场更新节点，默认使用加密快照。Windows 可用 `scripts/generate.ps1`，macOS/Linux 可用 `scripts/generate.sh`。runtime 必须在公开代码目录之外；不要把含凭据的生成结果提交 Git。

## 域名迁移与恢复

- **同一域名换服务器**：在新服务器创建独立密钥，登记新公钥并把密文加密给新接收者；验收后迁移 DNS。保留设备令牌和路径即可保留客户端地址。撤销旧机 deploy keys，并按需要轮换曾暴露的凭据。
- **IP 地址改成域名 / 换域名**：更新反向代理站点与管理配置 `base_url`，同步调整加密 client-links 的 base_url / management_url 元数据。已有客户端不会自行改 URL，需要在各设备替换一次主机部分，路径令牌可以保留。不要重跑初始化器生成新令牌。
- **备份**：保留密文仓库、GitHub 外的 age 私钥、服务器配置与密钥、必要 runtime 和 Caddy 证书状态的独立加密备份。只有密文仓库但丢失全部接收者私钥时无法恢复。
- **回滚**：保留当前设备授权表，回滚程序或 manifest 不能恢复已撤销令牌。恢复前核对较新的管理密码 hash，避免用旧备份恢复旧密码。

## 排错与项目边界

| 现象 | 优先检查 |
| --- | --- |
| HTTPS 失败 | 域名 A/AAAA、端口 80/443、安全组、Caddy 日志、服务器时间 |
| Git 拉取失败 | 仓库 owner/name、stable 分支、两把只读 deploy keys、SSH 443、主机公钥 |
| 同步失败 | 机场链接是否有效、响应是否为 Clash YAML、额度头、AI 验证是否过期、地理数据库 |
| 二维码提示刷新 | 管理会话过期或地址已在另一页面轮换，重新登录 / 刷新设备列表 |
| 导入成功但不可用 | 客户端版本、内核、覆写、DNS/TUN、节点真实连接与出口 |

不要把原始配置、订阅 URL、密钥或完整日志贴进 Issue。只提供脱敏错误、软件版本与可复现的合成配置。反向代理、CDN、客户端和路由器均可能记录完整 URL，必须分别检查。

- [完整隔离安装验收与测试边界](deploy/TESTING.md)
- [完整运维与回滚](deploy/OPERATIONS.md)
- [管理页、加密与权限设计](deploy/ADMIN.md)
- [部署配置示例](deploy/install.example.json)
- [同步运行配置字段](deploy/sync.example.json)
- [本地初始化配置示例](examples/bootstrap.example.json)

已完成干净 Debian 13 + systemd 隔离环境的全新安装与业务流程验收，详情见上方测试记录；公网 ACME 签发和真实节点 / 客户端连接仍需分别验证。

容器 Dockerfile 是可选构建模板，未作为默认部署路径验收。全新安装器面向 Debian/Ubuntu + systemd；其他发行版需自行适配。正式发布前后的测试状态应以仓库 CI 与部署验收记录为准，不能将模板存在当成全部环境都已实测。
