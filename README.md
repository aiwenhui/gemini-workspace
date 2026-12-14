# gemini-workspace

Gemini 远程工作区：多项目 Monorepo，作为 Gemini CLI / Jules 等 AI agent 的远程协作环境。

## 目录约定

每个项目放在 `projects/` 下的独立子目录中：

```
projects/
  my-app/          # 一个独立项目
  another-tool/    # 另一个独立项目
```

## 新建项目

1. 在 `projects/` 下创建子目录（建议 kebab-case 命名，如 `ticket-parser`）
2. 每个项目自带独立的 `README.md`、依赖清单和 `.gitignore`（项目级忽略规则写在项目子目录内的 `.gitignore` 中）
3. 项目之间相互独立：不共享依赖，不互相 import，各自可独立构建/测试

## 协作说明

- 根目录的 [`GEMINI.md`](GEMINI.md) 是 Gemini CLI / Jules 的全局上下文文件，描述工作区约定
- 各项目内的 `GEMINI.md` 描述该项目自身的技术栈与约定，agent 进入子目录后会自动叠加读取
- 公共文档放在 `docs/`，跨项目共享的脚本放在 `scripts/`

## 安全约定

本仓库为 **public**，请勿提交任何密钥、token、内部地址或个人敏感信息。敏感配置一律走 `.env`（已被根 `.gitignore` 忽略）或 GitHub Secrets。
