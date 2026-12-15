# 自动订阅服务运维

安装脚本与 systemd 服务面向 Debian/Ubuntu。服务与节点代理流量独立，不修改任何客户端或路由器配置。

## 数据流

每小时触发 `proxy-policy-sync.timer`：

1. 使用两把服务器专用、只读 SSH deploy key，经 GitHub 443 分别拉取 policy `stable` 和 vault `main`。
2. 只用 `git show` 读取 `policy/policy.json` 和所需密文，不签出、不执行仓库脚本。
3. 使用服务器独立 age 身份在内存解密，获取主机场实时节点及 `Subscription-Userinfo`。
4. 生成 Windows、macOS、OpenClash、Android、iOS 五种配置，每种都执行 Mihomo 语法校验；要求 AI 默认组（初始为新加坡主备）至少有一个仍在有效期内的已验证节点。
5. 成功后原子发布 stable 指针，设备授权表、用量快照及规则版本随同切换。失败保留上版并写入脱敏失败状态。

policy 仓库推送 main 后，GitHub Actions 先跑合成数据测试；通过后自动推进 stable 分支。服务器下一轮取得新版规则。程序/依赖更改不会在服务器自动执行，需要单独部署新程序。修改已有 schema 的规则可自动同步，新增未知生成器功能须先升级服务器程序。

vault 新提交在下轮同步读取；更换机场或订阅 token 使用 vault.py，保留服务器公共接收者再加密。新机场 AI 必须重新实测验证。客户端导入自己的固定 HTTPS 地址，按 `Profile-Update-Interval: 1` 建议每小时更新；实际执行受客户端运行和后台调度影响。服务器同步与客户端刷新是两次独立更新，通常需要等待两轮间隔。

## 流量与到期时间

只统计输入 `usage_source` 指定的主机场（默认 primary），不把手动备用机场套餐混入。校验后转发四个数值字段：upload、download、total（字节）、expire（Unix 秒）。缺失或格式错误将阻止自动发布，不伪造额度。客户端卡片是否显示取决于客户端支持；同令牌的 `status.json` 总能给出剩余字节与到期时间、数据取数时间。

`total=0` 表示无明确流量上限，剩余量为 null；`expire=0` 或缺失表示上游没有提供有效到期时间。剩余量按 max(0,total-upload-download) 计算，不是实时计量，以 observed_at 为准。只转发数值白名单，不转发机场链接、Cookie、订阅首页等信息。

GET 和 HEAD 均验证设备独立令牌并附带用量头；HEAD 不发送配置正文。每台设备只允许其平台文件和同令牌的 status.json。管理页轮换在加密提交成功后立即更新独立授权表；同步 worker 取得新设备表后也会在刷新机场前更新授权。因此节点刷新故障不会恢复已撤销的旧令牌。普通 manifest 回滚保留当前授权表，不会重新授权旧令牌。

## 安装与 HTTPS

先核对服务器空闲端口，准备经过官方发行摘要校验的 Linux age 1.4+、Mihomo、Caddy 2.11+ 二进制和可信 geosite/geoip/Country 数据。把文件放进项目目录外的 assets 目录：

```sh
sudo bash deploy/install.sh --config /secure/install.json
```

先按 README 创建 install.json。endpoint 可填写域名或公网 IPv4；域名自动使用常规 ACME HTTPS，IPv4 使用 shortlived IP 证书。安装脚本拒绝覆盖既有部署或占用的监听端口，并且不会自动启动公网服务。

脚本创建专用服务用户、只读程序目录、权限 0700 的状态/密钥目录。服务的主 age 密钥只在原电脑；服务器现场生成独立密钥，把其**公共接收者**添加到 vault/recipient.txt，再用本机主密钥解密并对所有接收者重新加密三个密文。任何私钥都不提交 GitHub。安装生成两把 deploy key，仅将 .pub 分别登记为两仓库只读部署公钥。

无域名时，`Caddyfile.ip.example` 为公网 IP 使用 Let's Encrypt shortlived 正式证书（约 160 小时），由 Caddy 自动续期。443/80 需从公网可达，只有 443 时可使用 TLS-ALPN 验证。受限地区或云安全组可能阻止验证，必须实测证书有效链、IP SAN 及续期配置。无须在客户端关闭证书校验。

HTTPS 访问日志不开启；屏蔽可能包含请求 URI 的反代错误日志，避免令牌进入日志。证书相关日志保留。服务仅监听 127.0.0.1:8788，Caddy 独立用户监听公网 443；API admin 只监听环回 2020。不要开放 8788/2020 到公网。

**公网 IP 变化后需要更新客户端订阅地址。** 以后绑定自有域名，可让地址在服务器迁移时保持不变；IP 模式不承诺地址可跨 IP 迁移。

## 首次启用与检查

先登记只读公钥、更新密文、确认 GitHub stable 分支存在，再运行：

```sh
sudo systemctl start proxy-policy-sync.service
sudo systemctl enable --now proxy-policy.service
sudo systemctl enable --now proxy-policy-https.service  # 仅 manage_https=true
sudo systemctl enable --now proxy-policy-admin.service  # 仅 enable_admin=true 时
sudo systemctl enable --now proxy-policy-sync.timer
systemctl status proxy-policy proxy-policy-https proxy-policy-sync.timer --no-pager
```

只有首次同步成功才启用定时器。先用新设备测试专用订阅，验证国内直连、日常香港、AI 出口和流量显示；不自动切换现有客户端。手机配置仅包含节点、分流和策略组，VPN/TUN/DNS 由客户端适配，安装后仍需实机验收。

客户端固定订阅路径：`/s/<独立令牌>/stable/<platform>.yaml`。状态路径为同一前缀加 `status.json`，需要相同令牌；不要公开分享或贴进日志。客户端不持有 GitHub token 或 age 私钥。

## 状态、失败与回滚

```sh
sudo systemctl start proxy-policy-sync.service  # 手动立即同步
journalctl -u proxy-policy-sync.service -n 20 --no-pager
```

认证状态接口有 last_sync、generated_at、usage_observed_at。同步失败、数据长时间未更新时应处理，而不是把缓存当实时。旧订阅 URL 失效或重置 token 时更新加密输入中的地址即可，各设备专用订阅地址不变。

默认保留最近 24 个成功版本及 stable/test 指针引用的版本；发布节奏每小时，可回退约一天。回滚前先停 timer，避免下一轮自动覆盖回滚：

```sh
sudo systemctl stop proxy-policy-sync.timer
sudo -u proxy-policy /opt/proxy-policy/venv/bin/python /opt/proxy-policy/proxy_policy.py activate --runtime /var/lib/proxy-policy/runtime --release ACTUAL_OLD_RELEASE --channel stable
```

确认故障源已修复后恢复 timer。规则本身需要回滚时，先在 Git main 还原，测试通过推进 stable，再恢复自动同步。

AI 验证绑定完整节点参数，30 天到期，参数变化后不再自动认可。管理页在默认组最早到期前 7 天提示复验。默认组没有有效候选时停止发布并保留旧版（包括旧用量数据），状态标记失败；需要人工确认真实出口及所需服务，再更新验证记录。网络健康探测不能替代真实 AI 功能验收。

## 备份与迁移

备份密文仓库、服务器 age 身份、只读 deploy key、HTTPS 状态和必要的 runtime 版本；私钥备份在 GitHub 外独立加密保存。部署用 SSH 私钥不得提交仓库。迁移时新机优先生成新的 age 身份和 deploy key；为其登记公钥、重新加密后验收，完成后撤销旧机公钥并从接收者列表移除旧身份，再重新加密所有密文。旧 Git 历史仍包含可被旧身份解密的历史密文，因此退役/失窃后还需轮换机场凭据和客户端令牌。


已增加独立登录的管理页，使用与部署见 [管理页说明](ADMIN.md)。

## 双服务器

1. 在两台机器上安装相同版本的生成器及校验内核。备站使用独立的 age 身份、两个仅限读取的 GitHub 部署密钥和独立运行目录。关闭备站管理页，仅启用订阅服务和同步定时器。备站 sync.json 设置 `replica` 为 true，identity 指向备站自己的私钥。
2. 主站 panel.json 增加 `replica_recipient`（备站 age 公钥）、`replica_url`（可信 HTTPS 根地址，无尾斜杠）和 `revocation_key`（指向站外受限文件的绝对路径）。在备站 runtime/revocation.key 放同一份至少 32 字节随机值。两端仅服务账号可读，不提交到 Git。重启管理服务。备站的订阅进程需要单独写入撤销目录，见下方命令。
3. 通过管理页导入节点生成私库 replica.json.age。此文件只包含节点配置、验证记录、用量和设备授权摘要，自动模式还包含原始上游 URL。备站不需要解密 client-links.json.age。后续使用管理页操作，以便在同一提交中更新副本，单独修改主站密文不会同步到副本。
4. 首次启动备站同步并确认通过。反代到本机订阅端口，仅放行 /s/ 下的 GET 和 HEAD、/replica-health 的 GET、/revoke 的 POST。关闭这些路径的访问和错误日志。健康接口仅返回发布标识、时间、版本和同步状态。不要公开后端监听端口。证书续期后重载反代。
5. 两站分别拉取稳定规则与私库。提前保存备用地址，测试两端配置。授权轮换时主站立即失效，同时向备站发送签名撤销通知。若通知失败，管理页提示，需尽快检查备站并触发同步。旧地址在备站收到撤销或成功刷新授权前仍可能有效。新地址在下一次备站同步后生效。

### 仅在备站允许写入撤销记录

默认 systemd 服务对发布目录只读。备站收取签名通知前，按默认安装路径执行以下步骤。自定义 state 时需对应调整路径。

```sh
sudo install -d -m 700 -o proxy-policy -g proxy-policy /var/lib/proxy-policy/runtime/denied
sudo install -d /etc/systemd/system/proxy-policy.service.d
printf '%s\n' '[Service]' 'ReadWritePaths=/var/lib/proxy-policy/runtime/denied' | sudo tee /etc/systemd/system/proxy-policy.service.d/deny-only.conf
sudo systemctl daemon-reload
sudo systemctl restart proxy-policy.service
```

首次演练请新增临时测试设备并等两站同步，轮换该设备后检查原地址两端均返回 404。不要用正在使用的设备做轮换演练。

## 独立身份与固定 AI 出口

在私有配置中启用 fixed_ai，要求恰好一条自建 VLESS 线路。人工智能组使用手选，默认自建线路，保留主机场已验证的手选节点和手动备用组。新策略不依赖旧新加坡主备池的验证期限。旧客户端已经保存的手动选择仍需核对。

每个设备在加密设备表中绑定唯一 client_uuid，主备站收到请求时校验订阅授权和模板摘要，再仅替换自建节点的 UUID。设备授权表和发布目录包含敏感信息，只允许服务账户读取。轮换订阅链接不会轮换已下发的节点身份。遗失设备请同时停用对应的 VLESS 客户端。

在运行客户端数据库的备站安装 deploy/device_usage.py 到 /opt/proxy-policy，安装同目录 proxy-device-usage 的服务和定时器并启用 timer。每分钟更新自建客户端计数快照，主站管理页通过带签名和时间戳的请求读取，超过五分钟不展示。主备站时钟需要同步。计数以客户端流量周期为准，服务器总用量以服务商账单为准。

添加设备时先创建自建客户端，确认它绑定了正确的入站，再在管理页添加设备并填写其 UUID。无效、共用、已停用或重复身份不可绑定。主备站同步后分别验证设备专用地址。一个设备地址不要分享给多台设备。
