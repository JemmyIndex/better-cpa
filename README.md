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

CPA 的插件回调可读写认证文件。状态变更使用 CPA 自带的管理接口，按文件 ID 和 auth_index 定位。**在 CPA 服务进程启动前**配置以下环境变量，修改后重启服务。仅导入、关联、交互授权和手动只读检测不需要服务端管理密钥。

| 变量 | 作用 |
| --- | --- |
| BETTER_CPA_KEY_FILE | 指向只含 CPA 管理密钥原文的一行文本文件，优先使用。只允许 CPA 服务账号读取，放在插件目录之外。 |
| BETTER_CPA_MANAGEMENT_KEY | 未配置密钥文件时，可通过服务的密钥管理机制注入。请勿使用配置文件中的散列值。 |
| BETTER_CPA_PORT | 默认 8317。管理接口须支持同一网络命名空间内的 HTTP 回环访问。 |
| BETTER_CPA_STATE_FILE | 默认相对工作目录的 plugins/better-cpa-state.json。指定可写、持久化的文件路径，容器更新时请保留此文件。 |

例如，在 systemd 的 CPA 服务覆盖配置中指定已准备好的密钥文件。将路径换成实际路径，确保 CPA 服务能够读取该文件。

```ini
[Service]
Environment=BETTER_CPA_KEY_FILE=/etc/cli-proxy-api/better-cpa.key
Environment=BETTER_CPA_PORT=8317
Environment=BETTER_CPA_STATE_FILE=/var/lib/cli-proxy-api/better-cpa-state.json
```

自动启停只访问本机管理端口，不跟随重定向。保存启用的计划和自动执行前均会核对本机插件注册情况。管理端口仅支持 TLS 时不能使用自动启停。状态文件保存计划、最近一轮进度、每文件最近 20 次记录及已关联的邮箱与文件 ID，请按个人数据保护。

## 使用

- **凭证导入**支持嵌有 JSON 的日志、Markdown、数组和连续对象。预览只列出类型、邮箱、字段名和跳过的序号。确认后逐条交给 CPA 保存为独立文件。每批最多 2 MiB 和 200 个对象。带 type 的普通日志可能被识别，务必核对。部分失败时只重试未保存项，重复导入会创建新文件。
- **账号关联**接受每行一条的 `邮箱----密码----2FA 密钥`，支持示例中的 Markdown 邮箱链接。仅在浏览器粘贴事件中检查密码非空和 Base32 外形，不验证是否可登录。密码与 2FA 密钥不会保存、上传或显示。点击「保存关联」只发送匹配的邮箱，服务端复核唯一性。重复邮箱、格式错误及不存在的文件不会自动关联。关联与巡检范围独立。
- **重新登录 / 绑定 SIWC**从账号行发起。点击「打开官方授权页」并亲自完成身份验证。若浏览器停留在本机回调地址，将完整地址粘贴到弹窗提交。页面核对 state 并轮询状态，CPA 负责交换令牌和写回目标文件。没有接入第三方验证码服务。授权后请核对「使用 SIWC」开关。
- **账号巡检**两组各自设定 1 至 10080 分钟间隔，默认关闭。按照上轮结束时间计算下一轮，重启后补跑已到期任务。两个组串行执行，手动巡检不重置计划。停止本轮不会关闭后续计划。启用的计划自动同步相应组的启停状态，停用组包含手动停用的账号。若要保留手动停用，请关闭停用组的定时巡检。

## 判断方式与限制

| 条件 | 结果 |
| --- | --- |
| 使用 SIWC 且绑定完整 | 发送一次简短请求。明确的订阅共享不符合资格错误判为受限，完成请求判为正常。 |
| 未使用 SIWC | 随机抽取三道数字题，使用 Candy 的指纹库归因。全部样本有效且置信度至少 90% 时，模型匹配判为正常，不匹配判为疑似风险。 |
| 冷却、限流、认证失败、无法读取配置、SIWC 绑定不完整、低置信度或请求失败 | 保持原状，不自动切换检测方式。 |

模型指纹和 SIWC 可用性是间接信号，均不能证明平台已对某账号做出风控决定。模型别名、路由降级和参考库过时均可能造成误判。默认模型为 gpt-5.4，请按实际可用性选择。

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

导入模块来自 JemmyIndex/cpa-credential-splitter 的 CPA Credential Importer，版本 d9d638d。C ABI、流解析、数字指纹参考库和部分接口代码基于工作区的 cpa-codex-candy-eval 0.4.8-blvck.3 及 Dubias。授权声明见 licenses 目录。
