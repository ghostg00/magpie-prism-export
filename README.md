# magpie-prism-export（Magpie 导出插件）

让 ModelPrism 不用 SSH、只经 HTTP 从一个 Magpie 站导出**一个** ChatGPT（codex）或 Claude 登录，用来把号搬到另一个 Magpie 站。
它是一个 OpenCode 插件，跑在 Magpie 的插件宿主（Bun）里，只提供一个工具 `prism_export_signin`，
Magpie 把它挂在网关的 `/mcp/magpie/tools` 上，名字是「插件短名_prism_export_signin」（从 GitHub/npm 装是
`magpie-prism-export_prism_export_signin`，从目录装是「目录名_prism_export_signin」）。ModelPrism 先 `tools/list` 再按后缀找。

## 安全模型

- 能调到工具 ≠ 能导出：每次调用要带 `ts`（秒）、一次性 `nonce`（16 位以上 hex）和
  `sig = HMAC-SHA256(HMAC-SHA256(MAGPIE_WEB_KEY, "modelprism-export-v1"), agent\nuser\nts\nnonce)`。
  插件在运行任何东西之前拒绝：环境里没有 `MAGPIE_WEB_KEY`、参数形状不对、时间差超过 60 秒、签名不对（常量时间比较）、
  nonce 10 分钟内用过、agent 不是 codex/claude、user 为空或含 `/ \ ..`、控制字符、以 `-` 开头。
- 通过后用 `$MAGPIE_EXE accounts export <agent> <user> --format sub2api --to <私有临时目录> --yes`（参数数组，不经 shell），
  只接受正好一个文件、正好一个号，读完无论成败删掉临时目录。导出不改变源站。
- 返回 `{"ok":true,"agent","user","file"}` 或 `{"ok":false,"error":"简短原因"}`。日志只有
  `prism-export: export <agent> <user> ok|failed: <原因>`，不记签名和文件。Magpie 的请求记录只记工具名、密钥名和耗时。
- 远程调用 `/mcp/magpie/tools` 还要一把**启用的网关密钥**（ModelPrism 用站点的管理密钥；只读密钥、限制了 MCP 服务器且不含
  `magpie-tools` 的密钥会被 403），且站点在网络上共享（Docker 的 `MAGPIE_ADDR=0.0.0.0:3425` 即是）。站内回环不要密钥，但仍要签名。
- 插件和 Magpie 同一用户、同一环境变量运行：装插件就是信任它；站上别的插件同样读得到 `MAGPIE_WEB_KEY`。

## 前提

1. 站点用 `MAGPIE_WEB_KEY` 环境变量固定网页密钥（16 位以上）。没设时网页每次启动换新密钥，插件一律拒绝。
2. 插件宿主能跑：第一次装插件时 Magpie 会下载 Bun（Docker 里放在 `/config/magpie/runtimes/bun`），要能连 GitHub 或镜像。
3. 「插件工具」内置插件开着（默认开）。
4. ModelPrism 的「站点」页给这个站配好了管理密钥和网页密钥。

## 安装（不用 SSH，全部经网页 API）

推荐把本目录放进一个**公开** GitHub 仓库（仓库根目录就是这里的 `package.json`），按完整 commit sha 固定版本：
`#<sha>` 的版本 Magpie 永不自动移动；Bun 从 GitHub 下 tarball，不需要镜像里有 git（Magpie 的 Docker 镜像没有 git）。
代码里没有任何密钥，公开无妨。

```sh
SITE=https://magpie.example.com          # 站点网页地址（magpie web 的端口，或它前面的反代）
SPEC='github:<owner>/magpie-prism-export#<40 位 commit sha>'
# 1. 用网页密钥换登录 cookie（和浏览器打开带 ?k= 的链接一样）
curl -sS -c jar -o /dev/null "$SITE/?k=$MAGPIE_WEB_KEY"
# 2. 安装（第一次可能要等 Bun 下载，最多 5 分钟）
curl -sS -b jar -H 'Content-Type: application/json' -X POST "$SITE/api/plugins/add" -d "{\"Spec\":\"$SPEC\"}"
# 3. 关掉自动更新（sha 本来就不动，这一步是保险）
curl -sS -b jar -H 'Content-Type: application/json' -X POST "$SITE/api/plugins/autoupdate" -d "{\"Spec\":\"$SPEC\",\"Value\":\"off\"}"
# 4. 对 agent 隐藏。Name 取第 5 步 /api/plugins 里这个插件的 toolsServer.plugin（GitHub/npm 装是包名 magpie-prism-export，
#    从目录装是目录的绝对路径）。回 400「has no MCP server in the library」表示宿主还没加载完，过几秒再试
curl -sS -b jar -H 'Content-Type: application/json' -X POST "$SITE/api/library/servers/plugin-on" -d '{"Name":"magpie-prism-export","On":false}'
# 5. 核对：tools 里有 magpie-prism-export_prism_export_signin，toolsServer.on 为 false
curl -sS -b jar "$SITE/api/plugins"
```

「隐藏」把插件在 Library 里的 MCP 服务器标成 hidden：任何 agent、MCP 路由（`/mcp/magpie/hub`）都不再给它；
`/mcp/magpie/tools` 本身不受影响（只给手工接上它的客户端，ModelPrism 就走这里）。无界面的 Docker 站上本来就没有 agent 能拿到它，隐藏是保险。
页面上同样的开关在 Plugins 页这个插件那一行（Tools for agents / Hide from agents）。

## 卸载

```sh
curl -sS -b jar -H 'Content-Type: application/json' -X POST "$SITE/api/plugins/remove" -d "{\"Spec\":\"$SPEC\"}"
```

工具立即从 `/mcp/magpie/tools` 消失。升级＝先 remove 旧 sha，再 add 新 sha（或直接 add 新 sha 后 remove 旧的）。

## 轮换密钥

- 网页密钥：改容器的 `MAGPIE_WEB_KEY` 并重建容器（插件在 `/config` 卷里，跟着保留），再在 ModelPrism「站点」页填新网页密钥。
  旧密钥签的请求立即变成 `bad signature`。
- 管理密钥：在站点上轮换那把网关密钥后，在 ModelPrism「站点」页填新的。插件不认识这把密钥，不用动。

## 本地测试（2026-12-06，上游 magpie @13920a43）

在一次性的 Linux 容器（podman，debian:13-slim，配置卷在 `~/.cache/prism-redesign/magpie-local`，出网走一个不存在的代理）里
跑 `magpie web`，用假令牌写一个 ChatGPT 登录，经 `/api/plugins/add` 从目录装上本插件并隐藏，然后远程（网关端口和网页端口）
和容器内回环各调一遍：正确签名导出成功（1 个号、临时目录已删），错签名、过期 ts、重放 nonce、未知账号都按预期拒绝；
无密钥 401、只读密钥 403、限制 MCP 的密钥 403；轮换网页密钥后旧签名失效；`/api/plugins/remove` 后工具消失。
Go 端 `internal/migrate/plugin.go` 的 `PluginExporter` 也对这个容器跑通。
