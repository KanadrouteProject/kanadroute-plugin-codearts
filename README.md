# Kanadroute 示例插件：CodeArts（码道）

华为云码道（CodeArts Agent）国内版插件。支持 SDK-HMAC-SHA256 请求签名、AK/SK 永久凭证与 PKCE(SHA-256)+DPoP(ES256) OAuth（支持无头环境手动粘贴回调 URL）、双向自定义工具桥接、会话并发上限退避及二阶段自动签到。

独立仓库：[KanadrouteProject/kanadroute-plugin-codearts](https://github.com/KanadrouteProject/kanadroute-plugin-codearts)

本仓库同时作为 [Kanadroute 主仓库](https://github.com/KanadrouteProject/Kanadroute) 的 Git submodule，挂载路径为 `plugins/codearts`。

## 能力概览

- 区域：`cn`
- 认证：AK/SK 与 OAuth（含手动粘贴回调）
- 账号导入/导出、额度探测、二阶段签到、限时权益领取
- 插件图标：根目录 `icon.svg`（来自华为云码道官网 Logo）
- 侧边栏工作区：码道账号页

## 安装到 Kanadroute

在已安装 Kanadroute 的环境中执行：

```powershell
uv run kanadroute plugin validate .
uv run kanadroute plugin pack . -o dist/codearts-1.0.0.zip
```

以 `Root` 登录控制台 →「插件中心」→「上传插件包 (.zip)」。热加载成功后，左侧 **插件工作区** 会显示本插件菜单，并默认使用 `icon.svg`。

主仓库已通过 Git submodule 挂载本仓库到 `plugins/codearts`。克隆主仓库后执行 `git submodule update --init --recursive`，即可作为内置插件加载。

## 使用说明

1. 打开插件工作区或「上游账号池」。
2. 使用 AK/SK 表单，或走 OAuth 授权；无头环境可粘贴回调 URL。
3. 可执行「探测额度」「二阶段签到」「领取限时权益」。
4. 遇到上游会话并发上限时，插件会按 `SESSION_LIMIT` 退避，避免误伤健康账号。

主项目与开发文档见 [KanadrouteProject/Kanadroute](https://github.com/KanadrouteProject/Kanadroute)。

## 开源协议

本插件采用 **MIT License** 开源，详见 [LICENSE](LICENSE)。
