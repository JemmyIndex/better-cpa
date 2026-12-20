# Better CPA 0.1.0

独立的 CLIProxyAPI 插件，适用于提供 v0 插件管理接口和 v8 OAuth 接口的 CPA。无需同时安装 Candy 或 Credential Importer。

## 安装

1. 选择 **CPA 服务端** 对应的压缩包。停止 CPA，在 CPA 工作目录解压，保留 plugins 下的目录结构。Windows x64 使用 `plugins/windows/amd64/better-cpa-v0.1.0.dll`，Linux x64 使用 `plugins/linux/amd64/better-cpa-v0.1.0.so`，Linux 构建目标为 glibc 2.17。如果自定义了插件目录，将对应平台的文件放在该目录下的同名平台子目录。
2. 将以下配置合并进现有 config.yaml，保留其他插件和已有配置。不要重复创建 plugins 或 configs 节点。

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    better-cpa:
      enabled: true
```

3. 启动 CPA，在管理面板的插件菜单打开 Better CPA。配置下方的面板会话服务后，页面会自动连接。独立模式可在右上角输入 CPA 管理密钥后点「连接 / 刷新」。Better CPA 不会把管理密钥写入浏览器存储。访问远程管理页面时请使用 HTTPS。
4. 首次使用建议关闭定时任务，取消「立即检查时同步启停」，选择账号支持的模型并保存。点击「立即检查」会检查对应组内的全部 Codex OAuth 账号并消耗额度。

## 复用面板登录

可选的 Linux 会话服务兼容 Better CPA 0.1.0，适用于同一 HTTPS 域名下的 CPAMC、Caddy 和本机 CPA。它提供内嵌页面，复用服务器已有的管理密钥，无需替换插件库。用户仍需登录 CPAMC。插件不会读取主面板的浏览器存储，也不改变主面板的记住密码设置。

1. 在源码目录执行 `CGO_ENABLED=0 go build -trimpath -o better-cpa-session ./cmd/panel-session`，将产物安装为 `/usr/local/bin/better-cpa-session`。示例使用本机 HTTP 端口 8317。
2. 将 `scripts/panel/` 下的 service 和 socket 文件复制到 `/etc/systemd/system/`。把 service 的 `panel.example.org` 改为面板域名，核对 `LoadCredential` 指向受保护的管理密钥文件，并将 socket 的组设为 Caddy 的运行组。密钥只写入服务器上的密钥文件。
3. 执行 `systemctl daemon-reload` 和 `systemctl enable --now better-cpa-session.socket`。备份当前 Caddy 配置，把 `scripts/panel/session.caddy` 的规则放到对应 HTTPS 站点内，置于通用管理接口和插件页面规则之前。移除旧规则中重复的 Better CPA 页面路径。验证 Caddy 配置后重载。
4. 重新打开管理面板，点击 Better CPA，确认出现「已连接 · 服务器密钥」。如出现登录提示，请确认浏览器允许同源 Cookie，CPAMC 使用相同的管理密钥，并在进入插件页时通过同源请求获取插件列表。

只有 CPA 成功验证插件列表请求，且请求密钥与服务器配置一致时，服务器才签发 30 秒有效的一次性 HttpOnly Cookie。页面兑换的会话仅在内存中使用，限 Better CPA 操作和所需的 OAuth 接口。离开页面时浏览器会尝试注销会话，最长有效期为 8 小时。密钥轮换后需重启会话服务和其他使用 systemd 凭据的服务。重启会话服务会撤销所有插件会话。请只在面板同源部署可信代码，并避免记录认证头和 Cookie。

## 配置自动启停

CPA 的插件回调可读写认证文件。状态变更使用 CPA 自带的管理接口，按文件 ID 和 auth_index 定位。**在 CPA 服务进程启动前**配置以下环境变量，修改后重启服务。仅导入、关联、手动交互授权和只读检测不需要服务端管理密钥；自动绑定 SIWC、自动重新登录和自动启停需要。

| 变量 | 作用 |
| --- | --- |
| BETTER_CPA_KEY_FILE | 指向只含 CPA 管理密钥原文的一行文本文件，优先使用。只允许 CPA 服务账号读取，放在插件目录之外。 |
| BETTER_CPA_MANAGEMENT_KEY | 未配置密钥文件时，可通过服务的密钥管理机制注入。请勿使用配置文件中的散列值。 |
| BETTER_CPA_PORT | 默认 8317。管理接口须支持同一网络命名空间内的 HTTP 回环访问。 |
| BETTER_CPA_STATE_FILE | 默认相对工作目录的 plugins/better-cpa-state.json。指定可写、持久化的文件路径，容器更新时请保留此文件。 |
| BETTER_CPA_CREDENTIAL_KEY_FILE | 可选。指向只含账号凭据加密主密钥的一行文本文件，优先于 BETTER_CPA_CREDENTIAL_KEY。只允许 CPA 服务账号读取，并放在插件目录之外。 |
| BETTER_CPA_CREDENTIAL_KEY | 可选。未配置密钥文件时使用。支持 32 字节 Base64/十六进制密钥（可加 base64: 前缀）或任意口令；插件使用 HKDF-SHA256 派生 AES-256 密钥。未配置时从 CPA 管理密钥派生。 |
| BETTER_CPA_AUTH_PROXY | 可选。自动登录访问 OpenAI 时使用的 http:// 或 https:// 代理地址；未配置时遵循进程环境变量代理。 |
| BETTER_CPA_AUTH_USER_AGENT | 可选。覆盖自动登录使用的浏览器 User-Agent，仅在 OpenAI 要求更新浏览器标识时使用。 |
| BETTER_CPA_SENTINEL_VERSION | 可选。覆盖内置纯 Go 自动登录使用的 Sentinel SDK 版本号，默认使用当前已验证版本。 |
| BETTER_CPA_LOGIN_HELPER | 可选。指向受信任的本地 OpenAI 登录辅助程序；设置后自动绑定 SIWC 与自动重新登录优先使用该程序。凭据只通过标准输入传递，辅助程序输出的回调必须验证 state。 |

例如，在 systemd 的 CPA 服务覆盖配置中指定已准备好的密钥文件。将路径换成实际路径，确保 CPA 服务能够读取该文件。

```ini
[Service]
Environment=BETTER_CPA_KEY_FILE=/etc/cli-proxy-api/better-cpa.key
Environment=BETTER_CPA_CREDENTIAL_KEY_FILE=/etc/cli-proxy-api/better-cpa-credentials.key
Environment=BETTER_CPA_PORT=8317
Environment=BETTER_CPA_STATE_FILE=/var/lib/cli-proxy-api/better-cpa-state.json
```

自动启停和自动化只访问本机管理端口，不跟随重定向。保存启用的计划和自动执行前均会核对本机插件注册情况。管理端口仅支持 TLS 时不能使用自动启停。状态文件保存计划、最近一轮进度、每文件最近 20 次记录、已关联邮箱、自动化状态以及账号凭据密文，请按个人数据保护。

账号凭据使用 AES-256-GCM 加密后写入状态文件：每个账号使用独立随机 nonce，并以认证文件 ID、邮箱和格式版本作为附加认证数据，防止密文被跨账号替换。状态文件在支持权限位的系统上限制为 0600。密码、2FA 密钥和解密后的凭据不会写入日志、不会通过状态接口或页面回显。优先配置独立的 BETTER_CPA_CREDENTIAL_KEY_FILE；若使用管理密钥派生，轮换管理密钥也会导致旧凭据密文无法解密。更换加密密钥后旧密文不会自动迁移，需要解除关联后重新关联。备份状态文件时请同时妥善保护对应密钥。

## 使用

- **凭证导入**支持嵌有 JSON 的日志、Markdown、数组和连续对象。预览只列出类型、邮箱、字段名和跳过的序号。确认后逐条交给 CPA 保存为独立文件，并自动加密保存其中的 Codex OAuth 凭证（access/refresh/id token 与账号标识）；现有 CPA 中已存在且带 refresh token 的 Codex 凭据也会在打开页面时被动同步到加密状态。每批最多 2 MiB 和 200 个对象。带 type 的普通日志可能被识别，务必核对。部分失败时只重试未保存项，重复导入会创建新文件。
- **账号关联**可直接粘贴整段卡密或聊天文本，自动剥离使用说明、分组标题、装饰反斜杠、Markdown 转义与末尾接码链接，只提取其中的 `邮箱----密码----2FA 密钥` 记录；支持同一行多条记录，以及密码自身包含 `----` 的情况。2FA 密钥兼容大小写、空格、短横线和可选 padding。粘贴时只在浏览器内存中解析，点击「保存关联」后服务端再次校验邮箱、密码和 Base32 2FA 外形，并按邮箱重新匹配唯一 OAuth 文件；随后立即加密保存凭据。页面只显示「已识别」，不会把密码或 2FA 放入表格 DOM。重复邮箱、格式错误及不存在的文件不会自动关联。解除关联会同时删除邮箱映射、凭据密文和自动化状态。关联与巡检范围独立。
- **OAuth 认证文件页**采用 CPAMC 认证文件页的布局：页头统计、搜索框、全部/启用/停用/问题分段筛选、排序、显示选项、卡片网格、固定底部批量操作栏和分页。卡片内保留 CPAMC 风格的账号标识、勾选框、巡检记录状态条、文件大小/修改时间/优先级、启用开关；同时附加插件独有功能：指纹测试、SIWC 测试、自动绑定 SIWC、自动重新登录、手动授权和解除关联。可勾选任意账号或全选当前页/筛选结果，批量执行指纹测试、SIWC 测试、启用、停用、自动绑定 SIWC 或自动重新登录。指纹测试与 SIWC 测试按指定方式诊断，不受账号默认检测方式限制，也不会临时变更账号启停状态。测试进行时页面显示进度，完成后在认证文件页顶部显示正常/风险/未判定汇总并短暂弹出完成提示；每个账号卡片也会保留最近一次测试方式、结论、详情与时间。批量自动化沿用单账号的凭据加密、并发和校验规则，未关联凭据、正在运行或不符合条件的账号会跳过并在界面汇总。
- **额度查询**每张账号卡片提供「刷新额度」，页头提供「刷新本页额度」。插件通过 CPA 的 `requests/api-call` 使用当前账号令牌查询 Codex `wham/usage`，在卡片中显示方案、5 小时限额、周限额、剩余百分比、重置时间、Credit 余额和重置券数量；查询只使用用量接口，不发起模型补全请求。上游认证失败、限流或不支持时显示安全错误，不回传原始响应或令牌。
- **单账号启停**每个账号行提供「启用账号」或「停用账号」按钮。执行前会核验 CPA 注册状态、账号当前快照以及是否正在巡检或运行自动化，再调用 CPA 的 `auth-files/status` 接口切换状态；不会修改密码、OAuth 令牌或关联关系。巡检或该账号的自动化任务运行中时按钮不可用。
- **自动化绑定 SIWC / 自动化重新登录**在已关联且已保存凭据的账号行发起。自动重新登录优先使用导入时保存的 OAuth refresh token 直接向 OpenAI 更换 access/id/refresh token，并将轮换后的令牌加密保存及写回 CPA 目标认证文件；没有可用 refresh token 时才使用已关联的邮箱、密码和 TOTP 走完整登录流程。刷新令牌缺失、过期或被 OpenAI 标记为 `refresh_token_invalidated` 时会安全失败并提示重新导入最新凭证或手动授权，不会尝试绕过服务端要求。完整登录流程会调用 CPA 创建授权会话，校验 `auth.openai.com` 地址、state、流程和目标文件，再自动提交邮箱、密码和 TOTP；[2fa.fun](https://2fa.fun/) 的验证码由浏览器端按标准 TOTP 计算（Base32、HMAC-SHA1、30 秒周期、6 位数字），没有独立取码 API，因此插件在服务端生成完全等价的验证码，不把 2FA 密钥发送给第三方。每个账号同时只运行一个任务，全局最多并发 2 个，任务超时为 6 分钟，可在账号行停止。成功后复核目标认证文件，SIWC 必须处于已绑定状态，重新登录必须不再要求 sign-in。页面只对已识别且尚未绑定 SIWC 的账号显示绑定按钮，只对 CPA 返回 `requires_sign_in=true` 的账号显示重新登录按钮；状态变化后刷新页面或列表即可隐藏不再需要的操作。
- **手动授权回退**继续保留。若 OpenAI 要求邮箱验证码、手机号验证、Turnstile、额外会话验证，或因 Cloudflare/网络原因返回 403，自动化任务会明确失败并提示使用手动授权，不会无限重试。点击「手动绑定 SIWC」或「手动重新登录」，在官方页面完成验证后把本机回调地址粘贴回弹窗。页面核对 state 并轮询 CPA 状态。授权后请核对「使用 SIWC」开关。
- **账号巡检**两组各自设定 1 至 10080 分钟间隔，默认关闭。按照上轮结束时间计算下一轮，重启后补跑已到期任务。两个组串行执行，手动巡检不重置计划。停止本轮不会关闭后续计划。启用的计划自动同步相应组的启停状态，停用组包含手动停用的账号。若要保留手动停用，请关闭停用组的定时巡检。

## 判断方式与限制

| 条件 | 结果 |
| --- | --- |
| 使用 SIWC 且绑定完整 | 发送一次简短请求。明确的订阅共享不符合资格错误判为受限，完成请求判为正常。 |
| 未使用 SIWC | 随机抽取三道数字题，使用 Candy 的指纹库归因。全部样本有效且置信度至少 90% 时，模型匹配判为正常，不匹配判为疑似风险。 |
| 冷却、限流、认证失败、无法读取配置、SIWC 绑定不完整、低置信度或请求失败 | 保持原状，不自动切换检测方式。 |

模型指纹和 SIWC 可用性是间接信号，均不能证明平台已对某账号做出风控决定。模型别名、路由降级和参考库过时均可能造成误判。默认模型为 gpt-5.4，请按实际可用性选择。

自动登录通过纯 HTTP 协议模拟标准浏览器流程，并使用 Sentinel Proof of Work。OpenAI 可能更新认证接口、增加 Turnstile/行为验证或对服务器出口 IP 返回 Cloudflare 403；这类情况需要配置可用网络代理或使用手动授权，插件不会绕过人工验证，也不会删除或覆盖失败账号的凭据。成功结果以 CPA 状态接口和目标认证文件复核为准；若 CPA 报告凭据已保存但运行态未采用，任务会提示失败而不是宣称成功。

`helper/` 目录包含可选的 Python 登录辅助程序及其固定版本的 Sentinel SDK 资源，使用 MIT 许可的 gpt-register 协议实现。Linux 安装时将 `dist/better-cpa-login-helper-linux-amd64.zip` 解压到仅管理员可写的目录，创建独立的 Python 虚拟环境并安装 `curl_cffi`、`pyotp`、`python-dotenv`、`cryptography`，再将 `BETTER_CPA_LOGIN_HELPER` 指向启动脚本。该辅助程序使用 `curl_cffi` 的浏览器 TLS 指纹、真实 Sentinel SDK 和动态流程解析；OpenAI 要求邮箱验证码、手机号验证或直接返回 Cloudflare 403 时仍会安全失败并要求手动授权。上线新 Sentinel SDK 版本前应先在测试账号验证。

在无可用住宅代理时，插件默认直连；服务器出口 IP 被 OpenAI 要求邮箱验证码或 Turnstile 时，会安全失败并提示手动授权，不会尝试绕过验证。若部署环境已有可用的 HTTP/SOCKS 代理，可通过 `BETTER_CPA_AUTH_PROXY` 交给辅助程序使用。

启用账号通过 CPA 指定凭证请求模型。停用账号不会临时启用，插件使用该文件内已有的相应访问令牌直接向固定的官方 Responses 地址发送诊断请求，不自动刷新令牌，不继承 CPA 全局代理。配置了单独代理的停用账号会跳过。若网络必须经过代理，请保持停用组关闭。执行状态变更前会复核账号、令牌、绑定及启停状态，发生变化则跳过。

## 源码构建与检查

需要 Go 1.24 或更高版本、支持 CGO 的 C 编译器。以下示例在目标平台的源码目录执行。Windows 将输出文件扩展名换成 dll。

```sh
go vet ./...
go test ./...
go test -race ./...
node --test scripts/test-ui.cjs
go build -tags cshared -buildmode=c-shared -trimpath -ldflags "-s -w" -o dist/better-cpa-v0.1.0.so ./cmd/better-cpa
python scripts/smoke.py dist/better-cpa-v0.1.0.so
```

导入模块来自 JemmyIndex/cpa-credential-splitter 的 CPA Credential Importer，版本 d9d638d。C ABI、流解析、数字指纹参考库和部分接口代码基于工作区的 cpa-codex-candy-eval 0.4.8-blvck.3 及 Dubias。可选登录辅助程序包含来自 Turb GPT Free Register 的 MIT 许可协议实现，授权声明见 licenses 目录。
