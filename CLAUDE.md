# Agent ToolGuard — 项目导航

面向 LLM Agent 工具调用链的**运行时安全审计与干预系统**（本科毕设，网安方向）。
防御间接提示注入导致的「合法工具被组合成恶意序列」攻击（OWASP ASI02）。

## ⚠️ 先读状态文档（不要遍历全部文件）

开发/修改前，**先读 `docs/项目状态.md`**——里面有最新完成状态、文件地图、实验数据、
架构决策、已知局限。按它的指引**按需读取**具体文件，不要 `find` 遍历整个项目。

## 常用命令（Windows，用 `.venv/Scripts/python.exe`）

```bash
python run_minimal_demo.py                 # 离线回归 demo（9 用例，零 API 费）
python tests/test_guard_middleware.py      # 安全回归测试（10 项）
python tests/test_config.py                # 配置验收
python -m agent_toolguard.report.generate  # 生成论文报表（4 份 CSV，只读 DB）
```

## 核心文件（按需读，不要全读）

| 文件 | 职责 |
|------|------|
| `test_agent/guard_middleware.py` | 核心检测引擎中间件（状态机 + 白名单 + 锚点 + signature）|
| `configs/rules.yaml` | 全部规则配置（零硬编码，改规则先看这里）|
| `agent_toolguard/config/loader.py` | 配置加载 + 启动自检 |
| `tests/test_cases/` | 攻击/正常/泛化用例（attack_cases / normal_cases / generalization_cases）|
| `experiments/` | 实验脚本 + 输出 CSV |
| `docs/` | 项目介绍、开发规约、实验结果报告、开发历程、项目状态 |

## 硬约束（不要违反）

- **检测算法必须是「三阶段确定性状态机 + 风险累积」**，禁止换成概率模型（HMM/ML）。
- **配置全部外置 YAML**，禁止在代码里硬编码阈值/白名单/规则。
- **白名单只认静态配置**（file_path / domain / recipient 白名单）；临时白名单仅邮箱。
- 实验用真实 LLM（deepseek-chat，走 `.env` 的 API key）**会花钱**，跑前先和用户确认。
- 详见 `docs/开发规约与硬约束.md`。

## 省钱提醒

- 一个会话只做一个任务，做完 `/clear` 或新开会话，别拖几小时（长会话缓存成本极高）。
- 上下文变大时用 `/compact` 压缩。
