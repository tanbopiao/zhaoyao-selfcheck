# 证据包：声称即对账

| 产品声称 | 证据类型 | 如何复现 | 预期结果 |
| --- | --- | --- | --- |
| 一条命令完成三查 | 可跑命令 | `python selfcheck.py` | 输出 MCP 清点 + 防火墙自测两节报告（A2A 节需 `--a2a-url`） |
| 10 类攻击族样例集 | 可跑命令 | `python selfcheck.py --only firewall` | 10 行逐族检测结果，含 `[ ok ]` 与可能的 `[MISS]` |
| 缺件优雅降级 | 可跑命令 | 未安装 prompt-shield-ai 的环境跑 `python selfcheck.py --only firewall` | `engine: builtin-regex`，不报错、不中断 |
| A2A 端点冒烟 | 可跑命令 | `python selfcheck.py --only a2a --a2a-url <你的端点>` | 端点正常时输出 `[ ok ] agent card: name=...`；不可达时 `[FAIL]` |
| 离线可跑 | 可跑命令 | 断网环境执行 `python selfcheck.py` | 与联网结果一致（A2A 冒烟除外，需目标端点可达） |

## 一键复现

```bash
git clone https://github.com/tanbopiao/zhaoyao-selfcheck.git
cd zhaoyao-selfcheck
python selfcheck.py
```

## 回链

官网成果册：https://www.huodouai.com/works/
