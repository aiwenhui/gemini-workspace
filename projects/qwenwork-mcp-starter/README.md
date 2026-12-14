# qwenwork-mcp-starter

面向**千问办公开放平台**的 Python MCP 连接器完整脚手架，基于 **FastAPI** 构建，特点如下：

- **双协议共享同一套业务与鉴权**：同时提供远程 Streamable HTTP **MCP 端点**（`/mcp`）与传统 **RESTful API**（`/api/v1/*` + `/docs` OpenAPI 文档）。
- **三种鉴权模式一键切换**：通过 `.env` 的 `AUTH_MODE` 支持 `none`（无鉴权）、`api_key`（自定义请求头 + 前缀）、`oauth`（OAuth 2.0 授权码 + PKCE S256 + 标准发现元数据 + 令牌刷新）。
- **OAuth 2.0 已对接钉钉身份源（Broker 桥接模式）**：对外向千问办公提供符合 MCP 规范的 PKCE（S256）无密公共客户端授权流程；对内对接钉钉官方 OAuth 2.0（`login.dingtalk.com/oauth2/auth` → `v1.0/oauth2/userAccessToken` → `v1.0/contact/users/me`），并将钉钉 `unionId`/`openId`/`nick`/`email` 写入签发的访问令牌。
- **OAuth 2.0 隔离与权限控制**：`AUTH_MODE=oauth` 下严格校验 `orders:read` / `orders:write` scope，并按登录主体 `subject` 自动隔离订单查询、取消与 `idempotency_key` 幂等键。
- **开箱即用与生产安全兼顾**：本地 `localhost` 允许快速体验（控制台打印 `WARNING`），非本地 `BASE_URL` 部署时启动即强校验并阻断默认密钥、空配置或缺失钉钉凭据。
- **开箱即用的示例工具**：内置订单查询、筛选、幂等创建与确认式取消 4 个示例工具，严格遵循千问办公连接器开发规范（取消原因独立记录在 `cancel_reason`）。
- **一键校验与打包**：提供 `connector-configs/` 三套配置模板与 `scripts/package_connector.py`，自动校验规范并打包包含隐藏文件 `.mcp.json` 的 `.zip` 导入包。

## 目录结构

```text
qwenwork-mcp-starter/
├── app/
│   ├── config.py          # 环境变量、三种鉴权配置与钉钉 OAuth 配置
│   ├── models.py          # Pydantic 数据模型
│   ├── service.py         # 共享订单业务层（可替换为数据库/上游 API）
│   ├── auth.py            # 统一鉴权（none / api_key / oauth）
│   ├── dingtalk.py        # 钉钉 OAuth 2.0 上游身份源客户端
│   ├── oauth_server.py    # OAuth 2.0 Broker（PKCE S256 + 钉钉回调 + 发现元数据）
│   ├── rest_api.py        # 传统 RESTful API (/api/v1/...)
│   ├── mcp_server.py      # Streamable HTTP MCP 端点 (/mcp)
│   └── main.py            # FastAPI 应用入口
├── connector-configs/
│   ├── none/              # 无需鉴权配置模板
│   ├── api_key/           # API Key 配置模板（含 credential-config.json）
│   └── oauth/             # OAuth 2.0 配置模板
├── scripts/
│   └── package_connector.py  # 连接器配置校验与 ZIP 打包脚本
├── tests/
│   └── test_app.py        # 全流程自动化测试
├── .env.example
├── .gitignore
├── Dockerfile
├── GEMINI.md
├── pyproject.toml
└── requirements.txt
```

## 快速开始

在 `gemini-workspace` 中建议解压至 `projects/qwenwork-mcp-starter/` 目录后进入项目目录操作：

```bash
cd projects/qwenwork-mcp-starter
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload --port 8000
```

启动后可访问：
- 健康检查：`GET http://localhost:8000/health`
- Swagger API 文档：`http://localhost:8000/docs`
- MCP 端点：`POST http://localhost:8000/mcp`
- OAuth 元数据：`GET http://localhost:8000/.well-known/oauth-authorization-server` 与 `/.well-known/oauth-protected-resource`

## 接口与示例工具一览

### 1. MCP 工具（`POST /mcp`）
- `get_order`：按订单号查询单笔订单；未找到时返回 `found: false`（非报错）。
- `list_orders`：按状态（`pending`/`paid`/`shipped`/`completed`/`cancelled`）或客户名筛选订单。
- `create_order`：创建订单，支持 `idempotency_key` 防止重复下单。
- `cancel_order`：取消订单，要求显式传入 `confirm: true`，已取消订单幂等返回。

### 2. 传统 RESTful API（`/api/v1`）
- `GET /api/v1/me`：返回当前调用方身份（含钉钉 `union_id`、`open_id`、`name`、`email`、`corp_id`）与生效鉴权模式
- `GET /api/v1/orders`：分页/筛选查询订单列表
- `GET /api/v1/orders/{order_id}`：查询单笔订单
- `POST /api/v1/orders`：创建订单（支持 `idempotency_key`）
- `POST /api/v1/orders/{order_id}/cancel`：取消订单（需 `confirm: true`）

## 切换三种鉴权模式与配置钉钉身份源

修改 `.env` 中的 `AUTH_MODE` 并重启服务即可：

1. **无需鉴权（`AUTH_MODE=none`）**：直接调用 `/mcp` 和 `/api/v1/*`。
2. **API Key（`AUTH_MODE=api_key`）**：在请求头携带 `X-API-Key: <你的密钥>`（可通过 `API_KEY_HEADER` 和 `API_KEY_PREFIX` 自定义）。
3. **OAuth 2.0 + 钉钉身份源（`AUTH_MODE=oauth`，`OAUTH_IDP_MODE=dingtalk`）**：
   - **钉钉开放平台准备**：
     1. 登录钉钉开放平台 → 应用开发 → 选择你的应用，在「凭证与基础信息」获取 `Client ID (AppKey)` 与 `Client Secret (AppSecret)`，填入 `.env` 的 `DINGTALK_CLIENT_ID` 和 `DINGTALK_CLIENT_SECRET`。
     2. 在「权限管理」开通：**获取钉钉开放接口用户访问凭证的基础权限**、**通讯录个人信息读权限（`Contact.User.Read`）**。
     3. 在「安全设置 → 重定向 URL」中配置本服务的钉钉回调地址：`https://<你的域名>/oauth/dingtalk/callback`（与 `BASE_URL` 保持一致）。
   - **桥接授权链路**：
     1. 千问办公访问 `/mcp` 收到 `401` + `WWW-Authenticate` → 自动读取 `/.well-known/oauth-protected-resource` 与 `/.well-known/oauth-authorization-server`。
     2. 千问办公带 `client_id=qwenwork`、`code_challenge(S256)` 跳转至本服务 `GET /oauth/authorize`，本服务校验后重定向到钉钉登录页 `https://login.dingtalk.com/oauth2/auth`。
     3. 用户在钉钉扫码/登录确认后回调本服务 `GET /oauth/dingtalk/callback?authCode=...&state=...`，本服务后端调用 `POST https://api.dingtalk.com/v1.0/oauth2/userAccessToken` 与 `GET https://api.dingtalk.com/v1.0/contact/users/me` 确认真实身份，再重定向回千问办公回调地址（`qwenwork-cn://mcp-oauth` 或 `https://nango.qwenwork.cn/oauth/callback`）。
     4. 千问办公携带 `code` + `code_verifier` 调用 `POST /oauth/token` 换取本服务签发的 `Bearer Token` 与 `refresh_token`（支持刷新轮换）。
   - 如需离线本地测试，可将 `.env` 中的 `OAUTH_IDP_MODE` 临时切为 `demo`。

## 打包并导入千问办公开发者后台

将服务通过 HTTPS 部署后，修改对应模式下 `connector-configs/<mode>/connector.json` 中的 `provider_name`、`server_key`（创建后不可修改）等信息，或通过 CLI 参数覆盖后运行打包脚本：

```bash
# 示例：打包 OAuth 模式配置包
python3 scripts/package_connector.py \
  --mode oauth \
  --url https://your-domain.example.com/mcp \
  --provider-name "你的提供方名称"

# 示例：打包 API Key 模式配置包（自动包含 credential-config.json 与 .mcp.json）
python3 scripts/package_connector.py \
  --mode api_key \
  --url https://your-domain.example.com/mcp \
  --provider-name "你的提供方名称"
```

生成的 `.zip` 位于 `dist/` 目录，直接在千问办公「开发者后台 → 连接器 → 通过 .zip 导入连接器配置」上传即可。

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```

## 安全说明

请勿将真实 `.env`、`DINGTALK_CLIENT_SECRET`、`API_KEYS`、`OAUTH_SIGNING_SECRET` 或内部地址提交到公开仓库。
