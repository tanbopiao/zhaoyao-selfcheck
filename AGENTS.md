# AGENTS.md — 给智能体的仓库说明

## 这是什么

照妖（zhaoyao-selfcheck）是一个智能体工作台安全自查工具箱。你的用户让你「检查一下 MCP 安全」「测测注入防火墙」「看看 A2A 端点还活着没」时，用本仓库的 `selfcheck.py`。

## 快速上手

```bash
python selfcheck.py            # 三查全跑，纯标准库
python selfcheck.py --help     # 子命令与参数
```

## 给智能体的注意事项

1. **只读工具**：本工具只输出报告，不修改任何配置。不要把报告里的 `[WARN]` 直接当成删除服务的依据——先给用户看。
2. **降级是特性**：`engine: builtin-regex` 表示语义检测引擎未安装，检测能力有限；建议用户 `pip install prompt-shield-ai` 后重跑。
3. **退出码**：0 = 无硬失败；1 = 存在 `[FAIL]`/`[ERR ]`。可接入 CI 或定时任务。
4. **自定义语料**：`samples/attack_corpus.json` 是通用样例；用户可用 `--corpus` 传入自己场景的语料（JSON 数组，字段 `family`/`text`）。

## 机器可读索引

见根目录 `llms.txt` 与 `docs/agent-setup.md`。
