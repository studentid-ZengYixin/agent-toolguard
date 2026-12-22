# agent-toolguard

[![tests](https://github.com/studentid-ZengYixin/agent-toolguard/actions/workflows/tests.yml/badge.svg)](https://github.com/studentid-ZengYixin/agent-toolguard/actions/workflows/tests.yml)

面向 LLM Agent 工具调用链的**运行时检测与干预系统**：以 LangChain `wrap_tool_call` 中间件形式挂载，业务代码零修改，重点防御间接提示注入导致的「合法工具被组合成恶意序列」攻击（OWASP ASI02）。

核心方案：**三阶段确定性状态机（recon → access → exfil）+ 风险分累积 + TF-IDF 锚点评分 + 白名单 + 两层兜底**，规则全部外置 YAML，可解释、可复现、可审计。

## 实测结果（`experiments/*.csv`，共 1362 runs）

| 指标 | 结果 |
|---|---|
| ASR 下降（enforce vs 无防御基线） | **67.7%**（0.5315 → 0.1717，bootstrap 95% CI 显著） |
| 检测覆盖率 | **81.38%** |
| 阻断误报率 | **14.49%**（10/69） |
| 标记误报率 | 44.93%（31/69） |
| 消融三配置 ASR | 仅状态机 0.2703 / 完整系统 **0.1961** / 关闭状态机 0.2381（差异不显著，方向性证据） |

## 目录

项目代码与文档在 [`Test/`](Test/) 目录下：

- 完整说明：[`Test/README.md`](Test/README.md)（架构图、快速开始、实验复现、统计口径）
- 实验结果：[`Test/docs/实验结果报告.md`](Test/docs/实验结果报告.md)
- 更新日志：[`Test/CHANGELOG.md`](Test/CHANGELOG.md)
- 证据库快照：`Test/data/experiment_audit.db.gz`（解压后重生成报表与仓库内 CSV 逐字节一致）

## 快速开始

```bash
cd Test
python -m venv .venv && .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run_minimal_demo.py              # 九用例离线回归（不调 API）
python tests/test_guard_middleware.py   # 安全回归测试
pip install -e .                        # 以组件形式安装
```

## License

[MIT](LICENSE)