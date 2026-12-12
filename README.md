# 统一代理策略

纯规则、机场无关的生成程序与部署模板。真实节点、订阅地址和设备令牌只保存在独立的 private `proxy-vault` 仓库密文中。初始两仓库均为 private。

本项目支持五种配置：Windows、macOS、OpenClash、Android、iOS。自动订阅服务、逐设备令牌、流量与到期信息转发的部署方式见 [自动同步服务运维](deploy/OPERATIONS.md)。本项目不自动切换现有客户端、路由器、网关或 DNS；语法检查不代表出口或流媒体解锁验收。

管理页位于服务主机 `/admin`，支持复制、二维码、逐设备立即轮换、新增设备、更新机场地址和立即同步。管理页与设备订阅鉴权分离，详见 [管理页说明](deploy/ADMIN.md)。

## 安装与无服务器生成

需要 Python 3.12+、[age 1.4+](https://github.com/FiloSottile/age/releases)、适合本机架构的 [Mihomo](https://github.com/MetaCubeX/mihomo/releases)。解密密钥在 GitHub 外保存。不要在仓库目录生成明文配置。

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python proxy_policy.py build --input-age ../proxy-vault/private.json.age --identity /secure/vault.agekey --runtime /secure/runtime --core /tools/mihomo --core-data /secure/geodata --channel test
```

Windows 可用 `scripts/generate.ps1 -Vault ... -Identity ... -Runtime ... -Core ... -Age ... -CoreData ...`；macOS/Linux 可用 `sh scripts/generate.sh` 传入上述参数。默认读取加密节点快照，完全无需服务器；加 `--refresh` 才从密文中的 HTTPS 订阅重新获取节点。刷新失败整批中止，旧版指针保持不变。仅支持 Clash/Mihomo YAML 订阅；其他格式先在可信本机转换，不能发送给第三方转换站。

生成结果在 `runtime/releases/<release>/windows.yaml`、`macos.yaml`、`openclash.yaml`、`android.yaml`、`ios.yaml`。`test.json` 标明本次版本及文件 SHA-256。本地手动导入对应文件即可；不要把节点配置放进 Git 或聊天。规则/节点刷新后都必须重新生成；单独推送 Git 不会自动更新客户端。

`--core-data` 指向已有可信地理数据库，检查时只复制数据库到隔离临时目录，不改变原目录。没有数据库时 Mihomo 可能尝试下载，需提前准备；本项目不固定数据库版本。广告 GEOSITE 保持原策略，需要 geosite.dat。更新数据库也需验收。

## 平台边界

Windows/macOS 使用相同 Mihomo 策略，默认本地 mixed-port 7890、仅环回监听；端口冲突需导入前在客户端调整。公司 VPN、内网、TUN、DNS、接口与系统代理均由设备管理员管理，本项目不设置这些内容。

OpenClash 输出不设置端口、DNS、TUN、redir/tproxy 或控制器。导入前备份配置，保留路由器自己的 DNS 链路和现存末尾覆写。特别是 OpenClash 全局 tolerance 可能覆盖文件；香港 30ms 需要既有末尾保护或经确认的等效设置。本项目不自动改路由器。Android/iOS 输出不设置监听端口、TUN 或 DNS，由客户端负责 VPN 与 DNS 接入。所有设备均需各自试运行；服务端语法检查不能替代实机验收。

## 换机场与 AI 验证

来源有稳定 `id`，生成名称为 `来源::原节点名`；凭据、端点与传输参数全部来自输入。相同配置去重，不同机场同名节点用来源区分；同一来源重名而配置不同会中止生成。地区匹配中英文、国旗及城市别名，模糊或未知地区不自动归类，可在加密输入 `regions` 中显式指定。

```sh
python vault.py --vault ../proxy-vault/private.json.age --identity /secure/vault.agekey --recipient-file ../proxy-vault/recipient.txt import-source --source primary --nodes /secure/new-airport.yaml --subscription-env AIRPORT_SUBSCRIPTION
```

把订阅地址通过受保护环境变量 `AIRPORT_SUBSCRIPTION` 提供；省略 `--subscription-env` 则只保存节点快照。导入只替换一个来源，并清除其 AI 验证，其他来源保留。`--standby` 标为手动备用；备用节点永不进入日常地区自动组或 AI。输入 YAML 自身含明文凭据，使用后按个人保管流程处理。

AI 验证记录绑定节点全部参数的 SHA-256（不含显示名称），有效期 30 天，限 US/JP/SG 且需非空证据说明。**标签、延迟探测或 OpenAI 401 均不能证明真实出口及 AI 功能可用**；先手动确认地区与所需服务，再记录：

```sh
python vault.py --vault ../proxy-vault/private.json.age --identity /secure/vault.agekey --recipient-file ../proxy-vault/recipient.txt verify-ai --source primary --node 'US demo' --region US --evidence '日期、实际出口及所需 AI 功能验收说明，不含秘密'
```

AI 依次美国、日本、新加坡，每区保持输入顺序故障回退；不因几毫秒延迟追逐出口。未验证、验证过期、凭据/端点变化、空地区都退到 REJECT；AI 没有香港、DIRECT 或备用机场路径。当前初始密文仅沿用既有美国 01 实际验收记录，JP/SG 需重新验收。香港日常组 url-test 容差 30ms；金融默认直连且只手动选择。游戏仅明确 CDN 下载直连，登录/社区独立；Copilot 和 AppleTV 例外位于通用规则前。

## 测试、发布与回滚

每次 build 先生成五份文件，各自执行 `mihomo -t`，全部成功后原子更新指定频道指针。手动 build 默认 `test`，不自动清理；已部署的自动服务校验通过后发布 `stable`，保留最近 24 版及频道仍引用的版本。单设备验收后手动推广：

```sh
python proxy_policy.py activate --runtime /secure/runtime --release 20261212T000000Z-1234abcd --channel stable
```

以上 release 是格式示例，应使用实际生成的编号。回滚用相同命令指定旧编号；校验文件哈希后才更新指针。需要立即在客户端刷新订阅或导入旧版；Git 回滚本身不会改变已缓存客户端配置。进程启动初期、节点故障、Mihomo 嵌套 fallback 行为仍需单设备实测，不承诺所有连接无中断。

## 可迁移服务模式

此服务只发布配置，不转发日常代理流量。准备域名、HTTPS、系统级专用用户和权限 0700 的 runtime/key 目录；Windows 使用仅本人/SYSTEM ACL。密钥不可进镜像、仓库、环境日志或构建参数。每设备一个 256bit 令牌，密文设备表仅含其 SHA-256，订阅路径另存加密 `client-links.json.age`。默认家庭 Windows、外出 Mac、家庭 OpenClash 各独立，未操作公司设备。

```sh
python proxy_policy.py serve --runtime /secure/runtime --devices-age ../proxy-vault/devices.json.age --identity /secure/vault.agekey --port 8788
```

只监听 127.0.0.1，通过 `deploy/Caddyfile.example` 由 Caddy 提供 HTTPS。URL 形如 `https://你的域名/s/<独立令牌>/stable/windows.yaml`，仅允许该设备的平台与频道；禁用应用访问日志，也不要在反代/CDN/监控记录完整路径。客户端的订阅 URL 等同凭据，导入后保护本地配置。增删或轮换设备令牌需更新加密设备表并重启发布进程，旧令牌立即失效。

自动服务使用 systemd 每小时获取规则仓库通过 CI 的 stable 分支和私密仓库 main，刷新节点并校验五平台后发布 stable；不执行从 Git 获取的程序代码。具体安装、日志、回滚、用量头及 IP HTTPS 证书详见 [运维说明](deploy/OPERATIONS.md)。手动流程仍可 build test 后验收 promote。各客户端单独设定订阅刷新周期；稳定指针变化后下一次客户端刷新才生效。失败保留上一版已发布文件；服务主机故障时客户端可继续使用已缓存配置，仍可在本地手动生成。

迁移仅需受审查代码版本、密文仓库、GitHub 外的 age 密钥、Mihomo/地理数据库、runtime 版本目录与域名。先在新机解密生成测试版，校验 HTTPS/各设备隔离及出口，确认后迁移 DNS；撤掉旧机密钥与明文。令牌可保留或按设备轮换。不要把 SSH 私钥加入仓库。

`deploy/Dockerfile` 是 Linux 可选容器构建模板：无秘密，运行时绑定 age 1.4+ 二进制、密钥及密文为只读，runtime 单独挂载。服务固定监听环回，Linux 可用 `--network host` 交给宿主 Caddy；桥接端口映射不会连到容器环回。镜像本身不含 age、Mihomo 或地理数据库；生成器容器还需按架构挂载这些工具。容器构建与服务器部署尚未实测。

加密依据：[age 官方用法](https://github.com/FiloSottile/age/blob/main/doc/age.1.ronn)。策略组字段依据：[Mihomo 文档](https://wiki.metacubex.one/en/config/proxy-groups/)。
