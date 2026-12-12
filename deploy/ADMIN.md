# 管理页与权限设计

管理入口为部署配置中 endpoint 对应的 HTTPS 主机 `/admin`。首次安装设置独立管理密码，设备订阅令牌不能登录。页面提供设备地址复制、二维码、立即轮换、新增设备、来源更新、同步与修改密码。日常部署流程见 [README](../README.md)。

## 运行配置

`/etc/proxy-policy-admin/panel.json` 由部署配置器生成，不提交 Git。字段如下：

| 字段 | 作用 |
| --- | --- |
| base_url | 管理页 HTTPS origin，例如 https://proxy.example.com |
| state | 订阅服务状态目录，默认 /var/lib/proxy-policy |
| panel_state | 管理服务独立状态目录，默认 /var/lib/proxy-policy-admin |
| vault_url | 你的私有仓库 SSH URL |
| write_ssh_key | 仅对私有仓库有写入权限的专用 deploy key |
| known_hosts | 已核对的 GitHub SSH 主机公钥文件 |
| identity、age | 服务器独立 age 身份文件及 age 程序 |
| credentials | 可写状态目录中的密码 hash 文件 |
| sync_config | 同步服务 JSON 配置路径 |

管理服务使用 `proxy-policy` 用户，监听 `127.0.0.1:8789`；订阅服务监听 8788，均由配置的 HTTPS 反向代理提供公网入口（默认自带 Caddy，也可复用既有 Nginx）。不要将内部端口直接开放到公网。程序目录与 `/etc` 配置在 systemd 命名空间中只读，管理服务只能写状态目录。主发布进程禁止访问管理密钥及管理 Git 缓存目录。

## 密码与会话

密码以随机 salt 的 scrypt hash 保存，参数 n=32768、r=8、p=3；新密码为 16–128 个字符，需确认当前密码并二次输入新密码。hash 原子替换后清除全部会话，登录与密码变更共用认证锁。密码验证失败时限制尝试次数，写入失败保留原 hash 与会话。

cookie 使用 Secure、HttpOnly、SameSite=Strict，最长一小时，重启也会清除会话。写操作校验同源 Origin 与 CSRF。密码不进入 Git、应用日志或明文备份。用户更改后，外部自行保存的初始密码文件不会自动更新；没有邮件找回或在线重置入口，忘记密码由服务器管理员现场生成新 hash 并重启管理服务。

管理密码 hash 位于 `/var/lib/proxy-policy-admin/credentials.json`，目录 0700、文件 0600。配置与写 key 位于 `/etc/proxy-policy-admin`。从旧安装迁移 hash 路径时保留原内容和正确所有者，不要覆盖已有新 hash，也不要用恢复旧备份的方式意外恢复旧密码。

## 私密仓库写入

面板只使用私有仓库独立写入 deploy key。同步使用原来的只读 keys，规则仓库不增加写权限；服务器不保存整个 GitHub 账号 token。

Git 事务只写 `private.json.age`、`devices.json.age`、`client-links.json.age` 三个密文。明文在内存处理，临时 index 只存 Git 对象 ID；公共接收者列表从私有仓库读取，保留管理员本机恢复能力。普通 fast-forward push 防止覆盖外部并发修改。

管理事务与定时同步共用文件锁。轮换先完成加密提交，再写入本地授权表；Git 保存失败不会撤销当前地址。同步 worker 在获取节点前先更新授权表，因此机场故障不会恢复已撤销的令牌。只回滚 manifest 不能回滚当前授权表。

撤销 URL 只阻止继续下载，不能远程删除客户端缓存或让已经取得的节点凭据失效。泄露实际节点凭据时，需要在机场端处理。

## 页面、二维码与日志

页面、API、二维码均禁止缓存，不加载外部字体、统计、脚本或在线二维码服务。响应包括 no-referrer、CSP 与禁止 iframe 嵌入策略。客户端下载链接仅为固定官方 URL，不附加设备订阅或令牌；新窗口包含 noreferrer / noopener。

读取设备列表后，当前会话在内存保存设备地址。二维码校验登录与本机最新授权后直接生成 SVG，不额外访问 GitHub 或机场。另一会话不能使用该快照；地址轮换后需要刷新列表。退出或密码更改会失效相关会话。

Caddy 示例删除日志中的 request、uri、url，并对 msg/error 的订阅路径掩码；仍需分别检查 CDN、路由器、客户端和自行新增监控的日志。历史日志不会因修改新日志配置而自动删除。不要在 Issue 中附带原始 URL 或日志。

## 客户端适配边界

设备页面按平台列出常用 Mihomo 客户端的官方下载与导入指引。选择客户端不会转换格式；不能把同一内核或下载入口存在当成已完成所有设备实机验收。与 Mihomo 不同的配置格式需要单独实现转换并验收，目前不声称兼容 Shadowrocket、Surge、Stash 的完整配置。

## 升级与恢复

部署程序包括 `admin_service.py` 和整个 `web` 目录（含标签页 icon.svg）。静态目录 0755、文件 0644；不在程序目录放秘密。升级后重启会话失效，已有订阅地址不会自动轮换。

停用管理页时停止 admin 单元，并从反向代理移除管理路由，不影响订阅服务。迁移时独立加密备份管理配置和写 key，或在新机创建新 key 并登记公钥。恢复时优先保留最新授权表与密码 hash。密钥泄露时撤销对应 GitHub deploy key；必要时在机场端轮换真实凭据。
