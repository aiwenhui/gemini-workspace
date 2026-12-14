# 项目级上下文：qwenwork-mcp-starter

本项目是面向**千问办公开放平台**的 Python MCP 连接器 + 传统 RESTful API 脚手架，遵循工作区 Monorepo 规范独立运行。

## 技术栈
- Python 3.11+
- FastAPI + Uvicorn + Pydantic v2 + httpx + python-dotenv
- 测试：Python 标准库 `unittest` + `fastapi.testclient.TestClient`（兼容 `pytest`）

## 目录结构
- `app/config.py` — 从 `.env` 加载运行配置、三种鉴权模式（`none` / `api_key` / `oauth`）与钉钉 OAuth 配置
- `app/models.py` — RESTful 与 MCP 共享的数据模型
- `app/service.py` — 共享业务服务层（示例订单 CRUD、幂等下单、确认式取消）
- `app/auth.py` — 统一鉴权依赖（支持无鉴权、API Key、OAuth 2.0 Bearer Token 与 401 发现头）
- `app/dingtalk.py` — 钉钉 OAuth 2.0 上游身份源客户端（授权跳转、`userAccessToken` 换取、`contact/users/me` 查询）
- `app/oauth_server.py` — OAuth 2.0 Broker 服务端（对外提供 RFC 8414/9728 元数据与 PKCE S256，对内桥接钉钉或本地演示表单）
- `app/rest_api.py` — 传统 RESTful API（`/api/v1/*`）
- `app/mcp_server.py` — Streamable HTTP MCP 端点（`/mcp`，JSON-RPC 2.0）
- `connector-configs/` — 三种鉴权模式对应的千问办公配置模板（`connector.json`、`.mcp.json`、`credential-config.json`）
- `scripts/package_connector.py` — 校验并打包可上传至千问办公开发者后台的 `.zip` 配置包（校验占位符、HTTPS URL 与 `credential-config.json` 引用一致性）
- `tests/test_app.py` — 覆盖三种鉴权模式、钉钉 OAuth Broker + PKCE 全流程、MCP 协议、REST API 与打包脚本的集成测试

## 运行与验证
在当前项目目录内执行：
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload --port 8000
```

运行测试：
```bash
python3 -m unittest discover -s tests -v
```

打包连接器配置：
```bash
python3 scripts/package_connector.py --mode oauth --url https://your-domain.com/mcp --provider-name "你的公司名称"
```

## 开发约定
- 新增业务能力时，先在 `app/service.py` 实现共享逻辑，再同时暴露到 `app/rest_api.py` 与 `app/mcp_server.py`。
- `.mcp.json` 中严禁写入非空静态 `headers`；敏感配置（如 `DINGTALK_CLIENT_SECRET`、`OAUTH_SIGNING_SECRET`）一律通过 `.env` 注入，不提交至仓库。
- 写操作工具需保留幂等键或显式确认参数（且须使用严格布尔校验），避免 Agent 误触发副作用。
- `AUTH_MODE=oauth` 下订单读写、取消与 `idempotency_key` 均按调用方 `subject` 隔离，且接口强制校验 `orders:read` / `orders:write` scope。
