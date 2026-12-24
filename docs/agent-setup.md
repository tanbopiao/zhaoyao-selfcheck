# Agent 自装手册

## 1. 环境确认

- Python ≥ 3.9（用了 `X | Y` 类型标注，3.10+ 体验最佳；3.9 需去掉类型标注或装 `from __future__ import annotations`——本仓库已内置该导入，3.9 可跑）。
- 无其他强制依赖。

## 2. 安装

```bash
# 方式 A：直接克隆使用（推荐，零安装）
git clone https://github.com/tanbopiao/zhaoyao-selfcheck.git
cd zhaoyao-selfcheck
python selfcheck.py

# 方式 B：pip 源码安装
pip install -e .
```

## 3. 验证

```bash
python selfcheck.py --only firewall
# 预期：输出 10 行样例检测结果；engine 为 builtin-regex 或 prompt_shield 均正常
```

## 4. MCP 接入（可选）

本工具本身不是 MCP 服务，但可以作为智能体的一个工具被调用。在 MCP 客户端配置中加一个本地命令型服务：

```json
{
  "mcpServers": {
    "zhaoyao-selfcheck": {
      "command": "python",
      "args": ["/absolute/path/to/selfcheck.py", "--only", "mcp"]
    }
  }
}
```

或一行接入 Claude Code：

```bash
claude mcp add zhaoyao-selfcheck -- python /absolute/path/to/selfcheck.py --only mcp
```

## 5. 首次调用自检

```bash
python selfcheck.py --only a2a --a2a-url http://127.0.0.1:19091
# 若本地无 A2A 端点，预期输出 [FAIL] card unreachable —— 这本身就是正确行为
```

## 6. 常见问题

- **Q: `engine: builtin-regex` 是不是出错了？**
  A: 不是。表示语义检测引擎未安装，已自动降级为规则检测。`pip install prompt-shield-ai` 后重跑即升级。
- **Q: 扫描会不会把我的配置发到网上？**
  A: 不会。所有检查默认本地完成，无任何网络外发（A2A 冒烟只访问你指定的端点）。
- **Q: `[MISS]` 怎么处理？**
  A: 这是防火墙的差距清单。对照 `family` 字段补对应检测规则，或安装语义引擎后复测。
- **Q: 可以接 CI 吗？**
  A: 可以。存在 `[FAIL]`/`[ERR ]` 时退出码为 1。
