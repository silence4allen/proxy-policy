# 管理页

管理入口为同一 HTTPS 主机的 `/admin`。使用独立管理密码，设备订阅令牌不能登录。密码采用随机 salt 的 scrypt 哈希保存；登录 cookie 为 Secure、HttpOnly、SameSite=Strict，一小时过期，服务重启也会清除登录会话。写操作校验 Origin 和 CSRF，登录有失败速率限制。

## 日常操作

- 复制地址：读取当前 GitHub 加密记录，显示每台设备的最新独立 URL。
- 二维码：仅登录后在服务器本地生成 SVG，不发送给在线二维码网站。
- 轮换地址：二次确认后生成新令牌，加密提交私密仓库，再立即切换服务器授权表。旧地址返回拒绝，其他设备地址不变。需要在目标客户端粘贴一次新地址；不会自动远程修改客户端。
- 新增设备：创建独立地址，不改变已有地址。
- 更新主机场地址：在内存中修改后重新加密提交，不回显旧机场 URL。保存后点击立即同步，或者等每小时任务。
- 立即同步：复用现有节点获取、AI 验证和五平台检查流程。更换机场后若没有有效 AI 验证，保留上一版配置并显示同步失败；管理页不会盲目信任新节点的地区标签。

**撤销旧订阅 URL 只阻止继续下载配置，已经下载的节点凭据和正在使用的缓存不会远程失效。** 如果实际节点凭据已被窃取，需要在机场端处理。

## 加密与权限

面板只使用私密仓库独立的写入 deploy key；同步任务仍使用原来的只读 keys，规则仓库不增加写权限。不在服务器保存整个 GitHub 账号 token。

Git 修改仅写入三个 `.json.age` 密文，明文仅在内存处理。公钥接收者列表从仓库读取，保留本机恢复能力。用普通 fast-forward push 防止覆盖外部并发修改。提交成功后写入 `runtime/authorized-devices.json`（仅设备 ID、平台及 token SHA-256），订阅 endpoint 每次请求读取该授权表。同步 worker 也在获取机场节点前更新授权表，因此机场故障不会阻止已经获取到的撤销记录生效。

管理操作和定时同步共用文件锁，避免一边轮换一边被旧授权覆盖。如果有同步正在运行，页面会提示稍后重试。Git 保存失败时不撤销旧地址。

管理员密码 hash 放在 `/var/lib/proxy-policy-admin/credentials.json`，目录 0700、文件 0600；配置和写入 key 留在只读的 `/etc/proxy-policy-admin`；临时 Git index 只保存对象 ID，不包含明文配置。面板监听 `127.0.0.1:8789`，不开放这个端口到公网；Caddy 仅将 `/admin` 与 `/admin/*` 转到它。订阅 endpoint 的 systemd 命名空间禁止访问管理密钥目录和面板 Git 缓存。

页面、API 和二维码均禁止缓存；不加载第三方脚本、统计或二维码服务，响应设置 no-referrer 与防 iframe 策略。Caddy 全局日志删除 request、uri、url 字段，并对 msg/error 中的订阅路径掩码，覆盖普通访问日志之外的反代警告。路由器自身的 OpenClash 下载日志是另一个来源，管理页不会修改它。

## 部署位置

- 程序：`/opt/proxy-policy/admin_service.py`、`web/admin.html`、`web/admin.js`、`web/admin.css`。
- systemd：`deploy/proxy-policy-admin.service`；使用已有 `proxy-policy` 用户。
- 配置：`/etc/proxy-policy-admin/panel.json`。
- 管理密码 hash：`/var/lib/proxy-policy-admin/credentials.json`，由 `admin_service.new_credentials` 生成，不提交 Git。
- Git 缓存：`/var/lib/proxy-policy-admin/vault.git`，只存密文和公钥。
- HTTPS 示例：`deploy/Caddyfile.admin.example`。

安装管理页前先备份旧代码、Caddy 配置和服务文件。安装 requirements、复制程序和 web 目录（目录权限 0755，静态文件 0644，不含秘密），创建权限 0700 的管理配置及状态目录，现场生成专用 vault write deploy key，只把其 `.pub` 登记到私密仓库并授予写入。规则仓库无需新增权限。

`panel.json` 的字段为：base_url、state、panel_state、vault_url、write_ssh_key、known_hosts、identity、age、credentials、sync_config；分别指向既有 HTTPS 主址、状态目录、独立管理状态、私密 GitHub SSH URL、专用写 key、已校验的 GitHub host key、服务器 age 身份、age 二进制、密码 hash 文件和原同步配置。使用只读 root-owned 程序目录，管理用户仅可写两个状态目录。

运行 19 项合成数据测试，验证 Caddy 配置后再 reload。首次部署只读取和复制已有地址，不自动轮换生产设备。应以合成数据验证旧地址拒绝和新地址可用；真实 Git 写入可只更新不影响地址的加密管理元数据，以确认写权限。

## 本机地址清单

面板启用后，以页面为最新来源。部署时生成的本机 `client-subscriptions.txt` 是初始快照，不会在远程操作后自动更新。原“查看专用订阅地址”脚本应改为打开管理页，避免复制过期地址。

如果需要无服务器本地生成最新配置，先在本机 `git pull --ff-only` 更新加密仓库，再运行原本地脚本；网络不可用时仍可用已有快照。初始管理员登录信息放在本机受限目录 `%LOCALAPPDATA%/CodexProxyPolicy/management-login.txt`，不放进仓库。

## 回退与恢复

停用管理页：停止 `proxy-policy-admin`，从 Caddy 移除管理路由后 reload；不影响设备订阅 endpoint 或已发布配置。管理页重启会清除会话，但不会轮换任何设备地址。

回退代码前保留最新授权表，避免旧订阅令牌重新生效。已撤销令牌不应通过旧版本 manifest 回滚重新授权。若怀疑写 key 失窃，先撤销对应 GitHub deploy key 并停止面板；同步只读 keys 可保留。

迁移时独立加密备份管理配置和 write key，或在新机重新生成后登记公钥。主 age 密钥和管理密码都不提交 GitHub。管理密码需要恢复或重设时由服务器管理员通过命令行生成新 hash 并重启面板；当前没有自动邮件找回。


## 页面与修改密码

页面分为“设备订阅 / 服务设置 / 账号安全”。地址默认不展开，复制和二维码可直接使用。“管理”内提供地址查看与轮换，轮换需要单独确认。页面适配手机，不使用外部字体、脚本或统计服务。

“账号安全”验证当前密码后接受 16–128 字符的新密码，需二次输入确认；禁止新旧密码相同。使用新的随机 salt 重新计算 scrypt，原子替换 hash 文件后清除全部会话。登录和密码变更共用认证锁，防止旧密码并发登录产生未撤销会话。当前密码验证失败每会话限制为 15 分钟内 5 次；修改失败保留原 hash 和会话。

`POST /admin/api/password` 校验同源 Origin、登录 cookie 和 CSRF，字段为 current_password、new_password、confirm_password。密码不进入 Git、日志或备份明文。管理服务需要写入 hash 所在的状态目录，但 `/etc` 密钥目录保持只读。现有部署升级时，先将原 hash 原样迁移到状态目录并更新 panel.json 的 credentials 路径，再重启面板；不要重置密码或覆盖已有新 hash。

用户自行修改密码后，本机 management-login.txt / .json 仅代表初始密码，不自动更新。修改密码不会轮换设备地址。恢复旧备份时不要覆盖较新的 credentials.json，否则会恢复旧密码。


## 客户端选择与下载

设备默认显示 Windows、Mac、软路由、Android 手机、iPhone，不绑定家庭或外出场景。页面提供客户端选择、官方发布页 / App Store 下载，以及导入说明。Windows / Mac 列出 Clash Verge Rev、FlClash、Clash Mi；Android 列出 FlClash、Clash Mi；iPhone 列出 Clash Mi；软路由列出 OpenClash。

这些选项使用同一设备原有的 Clash/Mihomo 订阅地址，不创建假冒的软件专用格式，不轮换令牌。下载链接为固定官方地址，不附加设备订阅 URL 或令牌；新窗口使用 noreferrer / noopener。未完成验证的 Shadowrocket、Surge、Stash 不提供已适配入口。实际客户端运行兼容性仍需导入后确认，不把内核校验等同于所有客户端实机测试。


## 二维码响应路径

读取设备列表成功后，仅将该会话的设备地址保存在内存。二维码接口复用此快照，检查当前登录与本机最新授权表后直接生成 SVG，不再重新访问 GitHub 或机场。另一会话不能借用该缓存，旧地址被轮换后也不能通过旧页面继续生成旧二维码；需要刷新设备列表。图像不缓存、不向外部二维码服务传递订阅地址。

页面增加与左上角同步标识一致的 SVG 标签页图标，移除设备卡片文字方块。客户端选择仅改变下载入口与指引，不会触发订阅格式转换；同为 Mihomo 内核不等于已经完成全部客户端与系统的实机验证。


客户端目录补充：Android 首项为 Clash Meta for Android（MetaCubeX/ClashMetaForAndroid），Windows / Mac 增加 Clash Party（mihomo-party-org/clash-party）。均链接官方 releases/latest，不固定版本，不将 CMFA 误列到非安卓平台。Clash Party 提示使用 Mihomo 内核并避免额外覆写改变现有分流。仅扩充目录与指引，不改变订阅格式、设备令牌或运行中的客户端。
