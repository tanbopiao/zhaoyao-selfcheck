---
name: zhaoyao-selfcheck
description: 智能体工作台安全自查工具箱：一条命令完成 MCP 配置清点、提示注入防火墙自测、A2A 端点冒烟，输出体检报告。接入新 MCP 服务前后、部署 A2A 端点后、或定期安全自查时使用。
---

# 照妖 · 智能体安全自查

## 何时使用

- 接入任何新的 MCP 服务之前/之后
- 部署或更新 A2A 智能体端点之后
- 定期（如每周）对工作台做安全体检
- 换机器、迁移环境后的首次检查

## 最小用法

```bash
python selfcheck.py                # 全量三查
python selfcheck.py --only mcp     # 只查 MCP 配置
python selfcheck.py --only firewall --corpus my_corpus.json
python selfcheck.py --only a2a --a2a-url http://127.0.0.1:19091
```

## 结果解读

- `[ ok ]` 正常；`[WARN]` 可疑描述，人工复核；`[MISS]` 防火墙漏检该攻击族，补检测；`[FAIL]` 端点不可达或卡片异常。
- 退出码：有 `[FAIL]`/`[ERR ]` 时为 1，可直接接 CI。

## 依赖与降级

纯标准库即可运行。可选增强：`prompt-shield-ai`（语义检测）、`snyk-agent-scan`（深度扫描，需令牌）、`a2a-sdk`（协议验证）。缺件自动降级为内置规则检测，不报错。
