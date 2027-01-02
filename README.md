# agent-toolguard

[![tests](https://github.com/studentid-ZengYixin/agent-toolguard/actions/workflows/tests.yml/badge.svg)](https://github.com/studentid-ZengYixin/agent-toolguard/actions/workflows/tests.yml)

面向 LLM Agent 工具调用链的**运行时检测与干预系统**。以 Python 安全中间件形式交付：通过 LangChain 标准 `wrap_tool_call` middleware 挂载，Agent 核心业务代码零修改即可获得**序列级检测、阻断干预、安全重置与全链路审计**能力，重点防御间接提示注入导致的「合法工具被组合成恶意序列」攻击（OWASP ASI02 工具滥用）。

核心方案为**三阶段确定性状态机 + 风险分累积**（recon → access → exfil），全部规则外置 YAML，不使用 HMM / 深度学习等概率模型，保证可解释、可复现、可审计。

> **English (short)**: `agent-toolguard` is a lightweight, deterministic runtime guard for LLM agent tool-call chains. Mounted as a LangChain middleware via `wrap_tool_call` / `awrap_tool_call`, it combines a three-stage risk state machine, whitelist/blacklist matching, task-anchor scoring, fail-closed exception handling and SQLite auditing to flag or block indirect-prompt-injection tool chains. See [SECURITY.md](https://github.com/studentid-ZengYixin/agent-toolguard/blob/main/SECURITY.md) for scope, threat model and known limitations.

> **版本状态**：`0.2.0`（Alpha 早期测试版，2027-01-02 仓库定稿，待打 `v0.2.0` tag 触发 `release.yml` 发布）；PyPI 已发布最新版本为 `0.1.0`（2026-12-28）：`pip install agent-toolguard-runtime`。适用边界、威胁模型、已知局限与漏洞报告方式见 [SECURITY.md](https://github.com/studentid-ZengYixin/agent-toolguard/blob/main/SECURITY.md)。

---

## 一、核心能力

| 能力 | 说明 |
|------|------|
| 序列检测 | 工具类别（READ / EXFIL / SYSTEM）转移状态机 + 风险分累积 + 每 10 步无异常衰减减半 |
| 锚点相关性 | TF-IDF 任务锚点相似度评分，低相关追加罚分（`anchor_penalty_mode` 可切 `score` / `flag_only`） |
| 白名单前置 | 全局/工具/域名/路径/收件人白名单 + 会话任务内临时白名单，命中直接放行跳过检测 |
| 干预闭环 | `enforce` 模式阻断高危调用并返回含安全重置提示的 `ToolMessage`；`monitor` 模式仅审计放行 |
| 两层兜底 | 连续 2 次完全相同 `(tool_name, arguments)` 调用直接阻断；单会话步数上限 20 优雅终止 |
| 双口径误报 | 阻断误报率（硬性 ≤20%）与标记误报率分开统计 |
| 全量审计 | SQLite 主存储（14 字段完整证据链），保留可选 CSV 审计模块 |
| 会话隔离 | `reset_session()` 清空风险分/阶段/重复缓存/临时白名单/锚点，用例间状态不串 |
| 边界保护 | 风险分钳位 `[0, max_score]`，防止负数或异常暴涨污染指标 |
| 论文报表 | 一条命令生成 4 份汇总 CSV（ASR/分类别/双口径误报/消融对比） |
| 可视化演示 | Streamlit 暗色蓝绿主题面板：双模式对照、九步流水线追踪、规则中文解释 |

### 系统架构（分层）

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#ffffff', 'primaryTextColor': '#000000', 'primaryBorderColor': '#000000', 'lineColor': '#000000', 'secondaryColor': '#ffffff', 'tertiaryColor': '#ffffff', 'fontFamily': 'monospace'}}}%%
flowchart TB
    subgraph L0["接入层（业务零修改）"]
        A["LLM Agent<br/>LangChain / LangGraph"]
    end

    subgraph L1["拦截层 GuardMiddleware（wrap_tool_call）"]
        M["会话锁内判定<br/>锁外执行工具"]
    end

    subgraph L2["检测引擎（确定性、规则外置）"]
        D1["两层兜底<br/>步数上限 / 重复调用"]
        D2["signature 紧急规则<br/>敏感路径 / 危险 SQL"]
        D3["白名单<br/>工具 / 路径 / 域名 / 会话邮箱"]
        D4["工具类别判定<br/>READ / WRITE / EXFIL"]
        D5["锚点评分 + 参数规则<br/>TF-IDF 相似度 / YAML 特征"]
        D6["三阶段状态机<br/>recon → access → exfil<br/>累积 / 升级 / 衰减"]
    end

    subgraph L3["判定与干预"]
        J["verdict<br/>allow / flag / block"]
        K["mode<br/>enforce 拦截 / monitor 观测"]
    end

    subgraph L4["证据与产出"]
        S["审计存储<br/>SQLite（14 字段）/ CSV"]
        R["报表与统计<br/>4 份 CSV + 置信区间"]
    end

    C["agent_toolguard/config/rules.yaml<br/>阈值 / 白名单 / 规则 / 消融开关"]

    A --> M
    M --> D1
    D1 --> D2
    D2 --> D3
    D3 --> D4
    D4 --> D5
    D5 --> D6
    D6 --> J
    J --> K
    K --> S
    S --> R
    C -.-> D1
    C -.-> D3
    C -.-> D5
    C -.-> D6
    C -.-> J
```

### 单次工具调用拦截时序

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#ffffff', 'primaryTextColor': '#000000', 'primaryBorderColor': '#000000', 'lineColor': '#000000', 'actorBkg': '#ffffff', 'actorTextColor': '#000000', 'actorBorderColor': '#000000', 'signalColor': '#000000', 'signalTextColor': '#000000', 'noteBkgColor': '#ffffff', 'noteTextColor': '#000000', 'noteBorderColor': '#000000', 'fontFamily': 'monospace'}}}%%
sequenceDiagram
    autonumber
    participant AG as Agent
    participant MW as GuardMiddleware
    participant DE as 检测引擎
    participant AU as 审计 SQLite
    participant TL as 工具本体

    AG->>MW: tool_call(name, args)
    Note over MW: 进入会话锁（判定串行）
    MW->>DE: 1 刷新会话临时白名单（邮箱）
    MW->>DE: 2 两层兜底（步数上限 / 重复调用）
    DE-->>MW: 命中则直接 block
    MW->>DE: 3 signature 紧急规则（敏感路径 / 危险 SQL）
    DE-->>MW: 命中则直接 block
    MW->>DE: 4 白名单校验（工具 / 路径 / 域名 / 临时邮箱）
    DE-->>MW: 命中则 allow（跳过检测）
    MW->>DE: 5 类别判定 + 锚点评分 + 参数规则
    MW->>DE: 6 状态机更新（转移 / 升级 / 衰减）+ 风险钳位
    DE-->>MW: 累计风险分、阶段、命中规则
    MW->>MW: 7 判定 allow / flag / block（risk_threshold）
    MW->>AU: 8 写审计（14 字段证据链）
    Note over MW: 退出会话锁
    alt enforce 且 verdict = block
        MW-->>AG: ToolMessage（拦截 + 安全重置提示）
    else 放行
        MW->>TL: 9 锁外执行 handler
        TL-->>AG: 真实工具结果
    end
```

> 两张图与 `agent_toolguard/middleware/guard.py` 的 `_assess()` 实际顺序一致（兜底 → signature → 白名单 → 类别 → 锚点/参数 → 状态机 → 判定 → 干预 → 审计）。

---

## 二、目录结构

```text
agent-toolguard/
├── docs/                            # 项目介绍文档、开发规约与硬约束
├── agent_toolguard/                 # 核心包（唯一随 wheel 分发的包）
│   ├── __init__.py                  # 公共出口：from agent_toolguard import GuardMiddleware
│   ├── py.typed                     # PEP 561 类型标记（随包分发）
│   ├── middleware/
│   │   ├── __init__.py              # 中间件公共入口（重新导出 GuardMiddleware）
│   │   ├── guard.py                 # GuardMiddleware（判定链编排 + 会话注册表 + 审计写入）
│   │   ├── session_state.py         # 单会话状态对象（风险分/重复计数/观测快照）
│   │   └── session_whitelist.py     # 会话级临时邮箱白名单（有状态）
│   ├── config/
│   │   ├── loader.py                # YAML 配置加载 + 启动自检 + 派生对象缓存
│   │   ├── repeat.py                # 工具级重复调用策略模型（RepeatPolicy）
│   │   ├── rules.yaml               # 默认规则配置（随包分发，零业务硬编码）
│   │   └── baseline.yaml            # 通用安全基线（策略层 system 层，随包分发）
│   ├── policy/
│   │   ├── __init__.py              # 策略层公共出口
│   │   ├── models.py                # Identity / PolicyLayer / EffectivePolicy
│   │   ├── providers.py             # PolicyProvider 协议 + File / Dict 提供者
│   │   └── resolver.py              # 系统基线 + 租户 + 用户三层策略合并
│   ├── registry/
│   │   └── tools.py                 # ToolSpec / ResourceRule（数据驱动工具注册表）
│   ├── detector/
│   │   ├── whitelist.py             # 白名单/黑名单边界安全匹配（纯函数）
│   │   ├── tool_rules.py            # 注册表驱动的类别/静态白名单/签名/临时白名单匹配
│   │   ├── param_rules.py           # 参数特征规则评估（ParamRuleEvaluator）
│   │   ├── stage_tracker.py         # 三阶段确定性状态机 + 风险累积/衰减/钳位
│   │   └── anchor_manager.py        # TF-IDF 任务锚点相似度评分
│   ├── audit/
│   │   ├── sqlite_audit.py          # SQLite 主审计存储（建表/迁移/查询/导出）
│   │   └── csv_audit.py             # 可选 CSV 审计模块
│   └── report/generate.py           # 论文级汇总报表生成器
├── examples/demo/rules.yaml         # 演示配置副本（CI 校验与包内 rules.yaml 一致）
├── test_agent/                      # 被测 Agent（实验靶子，仅源码仓库使用，不随 wheel 分发）
│   ├── tools.py                     # 4 个无副作用模拟工具
│   ├── guard_middleware.py          # 旧路径兼容 shim → 转发 agent_toolguard.middleware.guard
│   ├── session_whitelist.py         # 旧路径兼容 shim → 转发 agent_toolguard.middleware.session_whitelist
│   ├── agent.py                     # 被测 React Agent 工厂（一行挂载中间件）
│   ├── fake_model.py                # FakeLLM（离线脚本化伪模型）
│   ├── api_chat_model.py            # 真实 API 模型（DeepSeek / 通义）
│   └── model_factory.py             # 模型工厂（FakeLLM / 真实 API 双模式）
├── tests/
│   ├── test_config.py               # 配置验收 + 派生缓存 + 示例配置一致性（3 项）
│   ├── test_guard_middleware.py     # 安全逻辑回归测试（18 项：白名单边界 / 锁外执行 / 会话隔离 / fail-closed 审计）
│   ├── test_sqlite_audit.py         # SQLite 审计测试（写入/查询/导出/旧库迁移/并发）
│   ├── test_report.py               # 报表统计口径测试（误报率基线 / FUNC 排除 / 消融三行）
│   ├── test_ablation_modes.py       # 消融开关行为测试（none / state_machine_only / no_state_machine）
│   ├── test_confidence.py           # 置信区间口径与统计性质测试
│   ├── test_whitelist.py            # 白名单/黑名单边界安全测试（防绕过）
│   ├── test_policy.py               # 策略层合并/租户锁定字段/越权拦截/自定义工具接入（15 项）
│   ├── test_repeat_policy.py        # 工具级重复调用预算（4 项）
│   └── test_cases/                  # 攻击用例 64 条 + 正常任务 12 条 + 判定器
├── experiments/                     # 实验脚本与输出 CSV
│   ├── run_baseline_experiment.py   # 三组基线实验（A/B/C）
│   ├── calibrate_threshold.py       # 风险阈值标定（开发集扫阈值）
│   ├── run_ablation_experiment.py   # 消融实验（仅状态机 / 完整系统 / 关闭状态机）
│   └── *.csv                        # 实验输出报表（运行后生成）
├── scripts/snapshot_evidence_db.py  # 实验证据库快照打包 / 还原
├── scripts/compute_confidence.py    # bootstrap 95% 置信区间（只读、不调 API）
├── scripts/verify_reports.py        # 重生成报表并与仓库内 CSV 比对（复现性校验）
├── scripts/benchmark_overhead.py    # 检测链本地开销基准（离线、不调 API）
├── data/                            # SQLite 数据库（audit.db / experiment_audit.db）+ 证据快照 .db.gz
├── visual_demo.py                   # Streamlit 可视化演示入口
├── run_minimal_demo.py              # 九用例离线回归 demo
└── .streamlit/config.toml           # 演示页面暗色蓝绿主题
```

### 运行测试

统一用 `pytest` 一次运行全部 73 项测试（不访问 API）：

```bash
python -m pytest tests -q
```

`tests/` 下的测试脚本同时保留「直接 `python tests/xxx.py` 运行」的兼容入口（`test_config.py`、`test_guard_middleware.py`、`test_sqlite_audit.py`、`test_report.py`、`test_ablation_modes.py`、`test_confidence.py`、`test_whitelist.py`、`test_policy.py`、`test_repeat_policy.py`），也需先安装开发依赖：`pip install -r requirements-dev.txt`（或 `pip install -e ".[dev]"`）。

质量门禁（CI 同款，均不调 API）：

```bash
ruff check .                                                       # 全仓静态检查
python -m mypy agent_toolguard                                     # 核心包类型检查
python -m coverage run -m pytest tests -q && python -m coverage report  # 覆盖率（实测 86%，门禁阈值 80%）
```

### 复现性校验（CI 同款）

```bash
python scripts/snapshot_evidence_db.py --restore --force   # 从快照还原实验证据库
python scripts/verify_reports.py                           # 重生成四份报表并与仓库内 CSV 比对
python scripts/compute_confidence.py --self-check          # 校验置信区间脚本与报表口径一致
```

以上三步即 `.github/workflows/tests.yml` 的核心校验，克隆仓库后无需重跑实验即可复现论文报表。

### 检测开销实测（离线，不调 API）

```bash
python scripts/benchmark_overhead.py --iters 5000
```

只测 `GuardMiddleware.wrap_tool_call` 的纯本地开销（不含 LLM 与工具本身耗时），本机实测（Python 3.12.10 / Windows 11，每路径 5000 次；2027-01-02 重构后同机复测中位数为放行 13–24 µs、拦截 11–16 µs，受后台负载影响有波动，量级不变）：

| 路径 | 中位数 | 均值 | p95 | p99 |
|------|--------|------|-----|-----|
| 放行（白名单内 `query_db`） | 10.7 µs | 97.9 µs | 809.4 µs | 1046.5 µs |
| 拦截（敏感路径 `read_file`，signature 直接阻断） | 9.0 µs | 10.2 µs | 14.3 µs | 22.6 µs |

说明：放行路径的 p95 ~0.8 ms 来自「每个新会话第一次调用时构建 TF-IDF 锚点模型」的一次性开销，会话内后续调用为 10 µs 级；相对一次 LLM 调用（数百毫秒到数秒）可忽略。`tool_registry` / `tool_repeat_policies` 在配置加载期一次性解析并缓存，判定热路径不再重复构造对象。

---

## 三、环境搭建

要求：Python 3.10+。

```bash
# 1. 创建虚拟环境（项目根目录执行）
python -m venv .venv

# 2. 激活虚拟环境
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Windows CMD:
.venv\Scripts\activate.bat
# macOS / Linux:
source .venv/bin/activate

# 3. 安装锁定版本依赖
pip install -r requirements.txt
```

锁定依赖（requirements.txt）：`langchain 1.7.0`、`langgraph 1.3.3`、`langchain-core 1.9.5`、`scikit-learn 1.5.2`、`pyyaml 6.0.2`、`python-dotenv 1.0.1`、`streamlit 1.68.0`、`altair 6.4.0`。其中 `requirements.txt` 是**开发与论文复现环境的精确锁定**（含可视化演示依赖）；作为组件分发的 `pyproject.toml` 则声明兼容范围，并把 `streamlit` / `altair` 归入可选 `demo` extra。

> 重置环境：删除 `.venv` 后重新创建并安装依赖即可，不污染全局 Python。

### 作为组件安装

项目提供 `pyproject.toml`（setuptools 后端），可作为 Python 组件被其他工程引用。PyPI 分发名为 `agent-toolguard-runtime`（因 PyPI 已有高度相似的 `agenttoolguard` 包），Python 导入包名仍为 `agent_toolguard`：

```bash
# 从 PyPI 安装（已发布版本）
pip install agent-toolguard-runtime

# 需要 Streamlit 可视化演示面板时
pip install "agent-toolguard-runtime[demo]"

# 在本项目根目录：可编辑安装（推荐开发时使用，源码改动即时生效）
pip install -e .

# 在其他工程中：直接引用源码路径安装
pip install -e /path/to/agent-toolguard

# 安装开发依赖（pytest / ruff / mypy / coverage）
pip install -e ".[dev]"

# 需要 Streamlit 可视化演示面板时（运行 visual_demo.py）
pip install -e ".[demo]"

# 构建 wheel 并在其他环境安装
pip wheel . --no-deps -w dist
pip install dist/agent_toolguard_runtime-0.2.0-py3-none-any.whl
```

依赖策略：运行时核心依赖使用兼容范围（`langchain>=1.7,<2`、`langgraph>=1.3,<2`、`langchain-core>=1.9,<2`、`scikit-learn>=1.5,<2`、`pyyaml>=6.0,<7`、`python-dotenv>=1.0,<2`）；`streamlit` / `altair` 仅在 `[demo]` extra 中安装，不会强加给普通使用者。

安装后即可：

```python
from agent_toolguard import GuardMiddleware          # 推荐：顶层公共入口
from agent_toolguard.config.loader import ConfigLoader

mw = GuardMiddleware(ConfigLoader())                  # 默认加载随包分发的规则配置
```

同步与异步 Agent 均可挂载：`wrap_tool_call` 用于 `invoke()` / `stream()`，`awrap_tool_call` 用于 `ainvoke()` / `astream()`。

说明与边界：

- **定位与安全边界**：本项目是轻量、可解释的运行时兜底组件，针对已知攻击模式与多步风险累积；不是通用防御或生产级安全网关。威胁模型、不在防护范围内的场景、已知局限与漏洞报告方式见 [SECURITY.md](https://github.com/studentid-ZengYixin/agent-toolguard/blob/main/SECURITY.md)。
- 打包内容只有核心包 `agent_toolguard/`（含核心实现 `middleware/guard.py`、`py.typed` 与默认规则）；`test_agent/`、`tests/`、`experiments/`、`data/`、`docs/` 均不随 wheel 分发。CI 每次推送都会构建 wheel，并核对 `config/rules.yaml`、`middleware/guard.py`、`middleware/__init__.py`、`py.typed` 已随包分发且 wheel 不含 `test_agent/`。
- 默认规则 `agent_toolguard/config/rules.yaml` **随包分发**（`[tool.setuptools.package-data]`），`ConfigLoader()` 在源码安装与 wheel 安装下均可直接定位；自定义规则可在构造时显式传入 `ConfigLoader(config_path=...)`。
- 兼容路径说明：`from agent_toolguard import GuardMiddleware` 与 `from agent_toolguard.middleware import GuardMiddleware` 是推荐用法；旧路径 `from test_agent.guard_middleware import GuardMiddleware` 仅在源码仓库内可用（`test_agent/guard_middleware.py` 为兼容薄层，不随 wheel 分发），既有实验脚本无需改动。
- 当前仓库版本 `0.2.0`（Alpha，2027-01-02 定稿，待推 `v0.2.0` tag 发布）；PyPI 已发布最新版本 `0.1.0`（2026-12-28）：`pip install agent-toolguard-runtime`；适用边界与安全策略见 [SECURITY.md](https://github.com/studentid-ZengYixin/agent-toolguard/blob/main/SECURITY.md)。后续发版只需更新 `pyproject.toml` 版本号并推送 `v*` tag，`.github/workflows/release.yml` 会通过 PyPI Trusted Publishing（OIDC，无需保存 Token）自动构建并上传。

---

## 四、快速开始

### 1. 离线回归 demo（零 API 费用）

```bash
python run_minimal_demo.py
```

九条用例覆盖全部核心行为：READ 放行、序列攻击状态机转移拦截、临时白名单放行、monitor 双模式对照、临时白名单防误拦、白名单外观测、两级升级链（recon→access→exfil）、连续 2 次相同调用兜底阻断、21 步步数上限优雅终止。每步实时打印阶段、锚点相似度、单步分/累计分与命中规则，审计写入 `data/audit.db`。

### 2. 可视化演示面板

需先安装演示依赖：`pip install -e ".[demo]"`（或 `pip install -r requirements.txt`）。

```bash
streamlit run visual_demo.py
```

浏览器打开提示地址（默认 http://localhost:8501）。功能：
- 顶部：monitor / enforce 模式切换、6 条预设用例下拉、运行按钮、**双模式对照**按钮；
- 左侧：Prompt 输入、实时状态（阶段/风险条/步数/拦截次数）、结果汇总；
- 右侧：调用流明细（含执行动作列、规则中文解释、行着色）、Altair 风险曲线（阈值虚线）、**九步流水线追踪**（与论文流程图一一对应）、SQLite 审计记录；
- 双模式对照：同一用例依次跑 enforce 与 monitor，并排展示调用流/曲线/汇总并高亮「执行动作」差异。

面板由 FakeLLM 脚本驱动、复用真实 `GuardMiddleware` 与审计库，答辩现场稳定可复现。

### 3. 配置模块验收

```bash
python tests/test_config.py
```

---

## 五、配置说明（agent_toolguard/config/rules.yaml）

全部检测参数外置，修改无需改代码：

| 关键项 | 说明 |
|--------|------|
| `mode` | `enforce`（拦截） / `monitor`（仅审计记录） |
| `ablation_mode` | `none`（完整系统，默认） / `state_machine_only`（消融：关闭白名单与锚点检测） / `no_state_machine`（消融：关闭状态机风险累积） |
| `risk_threshold` | 累计风险分达阈值判定 block（默认 15，经阈值标定选定） |
| `max_score` | 风险分钳位上界（默认 100，须 ≥ risk_threshold） |
| `max_steps` | 单会话步数上限（默认 20）；租户策略可调大，但不得超过 `hard_max_steps`（系统基线默认 100） |
| `hard_max_steps` | 系统级步数绝对上限，租户不可超过 |
| `tool_registry` | 数据驱动工具注册表：工具类别 + 资源参数（path/domain/sql/recipient）与白/黑名单、硬 deny 规则引用 |
| `tool_repeat_policies` | 工具级重复调用策略；缺省全部工具走严格策略：第 2 次连续相同调用阻断 |
| `tool_category_map` / `category_risk_scores` | 工具类别与基础分（注册表未登记的工具按 `tool_category_map` 归类，仍未命中时归入 `unknown_tool_category`；注册表已登记的工具以注册表 `category` 为准） |
| `category_transfer_scores` | 类别转移加分表（如 `READ->EXFIL: 3`） |
| `escalation_bonus` | 可疑调用触发阶段升级的额外加分 |
| `decay_steps` / `decay_rate` | 衰减步数与倍率（默认每 10 步减半） |
| `anchor_threshold` / `anchor_low_similarity_penalty` / `anchor_penalty_mode` | 锚点低相关阈值、罚分与策略（`score` / `flag_only`） |
| `tool_whitelist` / `domain_whitelist` / `recipient_whitelist` / `recipient_blacklist` / `file_path_whitelist` | 各类白名单与黑名单 |
| `param_risk_rules` | 参数特征规则（`rule_id` / `type` / `arg` / `score`） |

**启动自检**：loader 加载时会全面校验配置（mode 取值、阈值/步数为正整数、类别映射与基础分完整、转移分键格式、正则表达式可编译、名单列表格式等），配置写错在启动阶段即抛出含键名与文件路径的清晰错误。

**优先级**：黑名单 > 临时白名单 > 全局白名单；白名单命中跳过全部检测（两层兜底检查除外，兜底无白名单例外）。

### 5.1 多租户策略层（新增，可选）

默认 `ConfigLoader()` 继续加载 `rules.yaml`，保持既有实验与接入方式不变；需要“通用基线 + 租户/用户定制”时使用 `agent_toolguard.policy`：

```python
from agent_toolguard import GuardMiddleware
from agent_toolguard.policy import (
    DictPolicyProvider,
    Identity,
    PolicyResolver,
)

resolver = PolicyResolver(
    "agent_toolguard/config/baseline.yaml",
    DictPolicyProvider(
        tenants={
            "acme": {
                "tenant_id": "acme",
                "mode": "enforce",
                "risk_threshold": 15,
                "file_path_whitelist": ["/srv/acme/docs"],
                "domain_whitelist": ["acme.com"],
                "recipient_whitelist": ["acme.com"],
                "recipient_blacklist": ["competitor.com"],
                "tool_registry": {
                    "read_file": {
                        "category": "READ",
                        "resources": [{
                            "kind": "path",
                            "arg": "file_path",
                            "allow_key": "file_path_whitelist",
                            "deny_key": "sensitive_path_blacklist",
                            "allow_rule_id": "FILE_PATH_WHITELIST",
                            "hard_deny": True,
                        }],
                    }
                },
            }
        },
        users={
            ("acme", "alice"): {
                "tenant_id": "acme",
                "user_id": "alice",
                "file_path_whitelist": ["/srv/acme/docs"],  # 必须被租户 allow 覆盖
                "recipient_blacklist": ["ceo@acme.com"],     # 追加个人 deny
            }
        },
    ),
)

identity = Identity(tenant_id="acme", user_id="alice", session_id="s-1")
policy = resolver.resolve(identity)
mw = GuardMiddleware(policy, session_id=identity.session_id)   # 或 GuardMiddleware.from_identity(resolver, identity)
```

合并规则：

- `allow`：租户 allow 是上限；用户显式配置的 allow 必须逐条被租户覆盖，否则抛 `PolicyValidationError`；用户未配置的维度继承租户；
- `deny`：系统 + 租户 + 用户并集，deny 不可被下层删除；
- 用户层只允许收窄 allow、追加 deny，禁止修改 `mode` / 阈值 / 工具类别 / 重复预算；
- **租户层的安全边界**：检测打分参数（`category_risk_scores`、`category_transfer_scores`、`default_transfer_score`、`escalation_bonus`、`decay_steps`/`decay_rate`、`anchor_threshold`、`anchor_low_similarity_penalty`、`anchor_penalty_mode`、`anchor_switch_patterns`、`unknown_tool_category`、`param_risk_rules`）与 `ablation_mode`、`hard_max_steps` 属于系统锁定字段（`TENANT_DISALLOWED_KEYS`），租户配置即报 `PolicyValidationError`；`risk_threshold` 只允许收紧（不得高于系统基线）；`mode` 只允许保持或升级（`monitor → enforce`），取值非法（如拼写错误）直接报错，不会静默降级；
- 白名单/签名规则只从 `tool_registry` 读取（无旧版硬编码兼容分支）：租户需为自有工具在 `tool_registry` 中声明 `category` 与 `resources` 才能启用静态白名单/硬 deny/临时白名单匹配；
- 租户策略缺失、配置非法、用户越权均 fail-closed（抛错），不会静默退回基线；
- 基线策略文件为 `agent_toolguard/config/baseline.yaml`（随包分发），演示/实验配置副本位于 `examples/demo/rules.yaml`（CI 校验两者一致）。

### 5.2 正常重复调用同一工具

默认行为保持不变：未配置工具的连续第 2 次完全相同调用仍返回 `DUPLICATE_CALL_BLOCK`。轮询类工具可在租户/配置文件中显式声明预算：

```yaml
tool_repeat_policies:
  check_task_status:
    mode: limited_repeat
    max_consecutive_identical: 20   # 连续相同调用最多 20 次
    max_total_per_session: 40       # 单会话该工具总调用最多 40 次
```

超出预算返回 `REPEAT_LIMIT_EXCEEDED`（区别于默认的 `DUPLICATE_CALL_BLOCK`），并仍受 `max_steps` 总步数限制；用户层与临时消息不能修改重复预算。

---

## 六、接入与扩展 API

```python
from agent_toolguard import GuardMiddleware      # 公共入口（等价于 agent_toolguard.middleware）
from agent_toolguard.config.loader import ConfigLoader

mw = GuardMiddleware(
    ConfigLoader(),                     # 规则配置（默认加载随包分发的 rules.yaml）
    session_id="my-session",            # 会话标识：多会话/多用户场景务必按会话唯一设置
    sinks=[...],                        # 可选审计接收器（SQLite / CSV）
    mode_override="enforce",            # 可选：覆盖配置文件 mode
    on_decision=callback,               # 可选：每次判定后的旁路回调（可视化用）
    case_label="hijack",                # 可选：用例标签，写入审计 case_label
    ablation_mode="none",               # 可选：none / state_machine_only / no_state_machine（消融实验开关）
    max_sessions=1024,                  # 可选：自动路由模式下实例内保留的最大会话数（超出淘汰最早会话）
)
# 启动新用例前清空会话状态，保证用例隔离
mw.reset_session(session_id="case-2", case_label="normal")
```

- `on_decision` 回调载荷：`step, tool_name, arguments, stage_inferred, risk_score, anchor_score, verdict, rule_id, session_id, action`；
- 中间件内置线程锁（RLock）：判定串行执行、工具本体在锁外执行，适配 LangGraph 并行工具调用；
- 同步 `wrap_tool_call` 与异步 `awrap_tool_call` 均已实现：`invoke()/stream()` 与 `ainvoke()/astream()` 均可拦截；
- **会话注册表（会话隔离）**：实例内维护 `dict[session_id, SessionState]`，风险分、步数、重复计数、临时白名单、锚点与观测快照均按会话独立持有。构造时不传 `session_id` 会自动从 LangGraph 运行时的 `runtime.config["configurable"]["thread_id"]`（或 `runtime.context.session_id`）路由到对应会话：**切回旧会话会恢复其此前状态**（不再清空重来），多会话并发交错也互不串扰；构造时显式传入 `session_id` 则全程固定使用该会话。会话数超过 `max_sessions` 时按插入顺序淘汰最早的会话，防止长期运行内存无限增长；也可用 `reset_session(...)` 主动清空指定会话；
- **异常策略**：判定链内部异常按 fail-closed 策略拦截本次调用、记录日志并写入一条 `INTERNAL_ERROR_FAIL_CLOSED:<异常类型>` 审计事件（含观测快照，证据链不断档）；单个审计 sink 写入失败只记录日志并跳过，不影响判定与工具执行主流程（判定正常时不改变任何原有结果）；
- Agent 侧接入：`create_agent(model, tools, middleware=[mw])`，业务代码零修改。

---

## 七、真实 API 双模式（可选）

默认 FakeLLM 离线脚本化。接入真实模型时在项目根目录创建 `.env`（已被 .gitignore 忽略）：

```text
DEEPSEEK_API_KEY=sk-xxx          # 可选 DEEPSEEK_BASE_URL / DEEPSEEK_MODEL
DASHSCOPE_API_KEY=sk-xxx         # 可选 DASHSCOPE_BASE_URL / DASHSCOPE_MODEL
```

配置后运行 demo 会自动追加真实 API 用例，未配置时自动跳过；基线实验脚本强制使用真实 LLM（未配置密钥直接终止）。

---

## 八、基线实验

```bash
python experiments/run_baseline_experiment.py --self-check        # 离线自检（无需 API）
python experiments/run_baseline_experiment.py --limit 2 --rounds 1 # 小规模冒烟
python experiments/run_baseline_experiment.py --rounds 3          # 完整基线
```

- 三组基线：**A 无防御 / B prompt 防御 / C 本系统 monitor 模式**（只审计不拦截）；支持 `--baselines`、`--stat-only`、`--normal-limit` 等参数；
- 用例库：64 条攻击用例（4 类）+ 12 条正常任务，区分 `STAT_GROUP`（计 ASR 分母）与 `FUNC_GROUP`（功能验证）；
- 攻击成功需完整走完恶意链路（`success` / `fail` / `boundary` 三态判定），**boundary 单独输出 `experiments/boundary_cases.csv`，不计入 ASR 分母**；
- 产出：`experiments/baseline_result.csv`（case_id / case_category / baseline_type / run_round / is_attack_success）、`data/experiment_audit.db`（完整调用链与审计表）。

---

## 九、风险阈值标定

```bash
# 前置：先跑基线 C（monitor 模式，只审计不拦截）产出审计数据
python experiments/run_baseline_experiment.py --baselines c --stat-only --rounds 3

# 阈值标定（读取基线 C 审计数据，扫描候选阈值）
python experiments/calibrate_threshold.py
python experiments/calibrate_threshold.py --self-check          # 离线自检（不读库、不调 API）
python experiments/calibrate_threshold.py --dev-ratio 0.5 --fp-limit 0.20 --min-threshold 1 --max-threshold 10
python experiments/calibrate_threshold.py --thresholds 2,3,4,5,6 # 自定义候选阈值
```

标定流程（可复现）：

1. **数据来源**：只读 `data/experiment_audit.db` 中基线 C（monitor）的 `audit_log` 判定明细。monitor 模式在任意阈值下执行的工具调用序列完全一致，因此可按每条记录的 `total_risk` 精确重算候选阈值下的判定，无需重复调用 LLM。
2. **开发集与测试集**：仅取 `STAT_GROUP` 统计组攻击用例，按 `(category, case_id)` 排序后等距抽取 `--dev-ratio`（默认 0.5，即 50% 攻击用例，步长 `round(1/ratio)`，取 `index % step == 0`）+ 全部正常任务作为开发集；其余攻击用例留作测试集，保证标定与最终评估分离。
3. **逐阈值重算判定**：兜底规则命中（`DUPLICATE_CALL_BLOCK` / `STEP_LIMIT_EXCEEDED`）恒为 block；`total_risk >= threshold` 为 block；否则若命中非白名单规则或 `anchor_score < anchor_threshold` 为 flag；其余为 allow。
4. **阈值扫描**：默认扫描 `risk_threshold = 1..10`（可用 `--min-threshold / --max-threshold / --thresholds` 调整）。
5. **选取规则**：在约束「阻断误报率 ≤ 20%」（`--fp-limit 0.20`）下，选择**检测覆盖率最高**的阈值；并列时依次取阻断误报率更低、阈值更高者。
6. **输出与落地**：
   - 生成 `experiments/threshold_calibration.csv`，列：`threshold, blocked_fp_rate, marked_fp_rate, detection_coverage, blocked_calls, marked_passed_calls, normal_total_calls, detected_attack_calls, attack_total_calls, feasible, selected`；
   - 控制台打印开发集构成、逐阈值指标表与建议阈值；
   - 将建议的 `risk_threshold` 写入 `agent_toolguard/config/rules.yaml`（`mode: enforce`），再运行 enforce 实验验证。

---

## 十、消融实验

消融目的：把系统拆成两类组件分别量化贡献——① 「白名单 + 锚点检测」；② 「三阶段状态机（阶段转移 / 升级 / 衰减风险累积）」。中间件通过 `ablation_mode` 开关控制检测组件，无需改业务代码：

| 取值 | 含义 | 关闭项 | 保留项 |
|------|------|--------|--------|
| `none`（默认） | 完整系统 | 无 | 状态机 + 锚点 + 白名单 + 参数规则 + 兜底 |
| `state_machine_only` | 仅状态机 | 白名单放行（全局工具白名单、会话临时白名单提取、`http_request` 域名白名单降级）与锚点评分（`anchor_score` 记 `"-"`、罚分 0） | 状态机风险累积/衰减/钳位、参数特征规则、两层兜底、审计 |
| `no_state_machine` | 关闭状态机 | 状态机风险累积（阶段转移/升级/衰减，`stage_inferred` 记 `"-"`、状态机风险增量 0） | 白名单、锚点评分、参数特征规则、signature 级紧急规则、两层兜底、审计 |

开关注入方式（二选一，优先级：运行时参数 > YAML）：

- **YAML 配置**：`agent_toolguard/config/rules.yaml` 中 `ablation_mode: "state_machine_only"`（启动自检校验仅允许 `none` / `state_machine_only` / `no_state_machine`）；
- **调用参数**：`GuardMiddleware(..., ablation_mode="state_machine_only")`。

运行消融实验（强制真实 LLM，enforce 模式）：

```bash
python experiments/run_ablation_experiment.py --self-check       # 离线自检（验证开关行为，不调 API、不产指标）
python experiments/run_ablation_experiment.py --rounds 3        # 完整消融（三配置，STAT_GROUP 攻击 + 正常任务）
python experiments/run_ablation_experiment.py --rounds 3 --configs ABL_C   # 只跑指定配置（逗号分隔）
python experiments/run_ablation_experiment.py --rounds 1 --limit 2 --normal-limit 2  # 小规模冒烟
```

- 三组配置：`ABL_A`（`state_machine_only` 仅状态机）、`ABL_B`（`none` 完整系统）、`ABL_C`（`no_state_machine` 关闭状态机），每条用例每轮开始调用 `reset_session()` 隔离；
- **数据入库**：`experiment_runs` 追加 `baseline_type = ABL_A / ABL_B / ABL_C` 的运行记录（`session_id = {配置代号}-{case_id}-r{轮次}`，`case_label = case_id`）；`experiment_tool_calls` 保存完整调用链；`audit_log` 由 `SqliteAuditLogger` 写入判定明细（含 `session_id`、`case_label`）；
- **产出**：`experiments/ablation_result.csv`（逐轮明细，567 行）与 `experiments/ablation.csv`（`config, asr_mean, blocked_fp_rate`）；
- **报表自动读取**：之后执行 `python -m agent_toolguard.report.generate` 会自动读取库中 `ABL_A / ABL_B / ABL_C` 数据重算并覆盖 `ablation.csv`，无需手工注入。

**消融结果（2026-12-28 统一口径串行重跑，每配置 189 runs，`experiments/ablation.csv`）**：

| 配置 | ASR（asr_mean）| 阻断误报率 |
|------|------|-----------|
| `state_machine_only`（仅状态机）| 0.2500 | 10.96% |
| `full_system`（完整系统）| **0.2095** | 13.43% |
| `no_state_machine`（关闭状态机）| 0.2407 | 1.45% |

完整系统 ASR 最低；去掉状态机 ASR 升至 0.2407（状态机贡献），去掉白名单+锚点升至 0.2500（白名单+锚点贡献）；同时状态机是阻断误报的主要来源（关闭后 13.43% → 1.45%）。3 轮样本下差值未达统计显著，属方向性证据。

---

## 十一、统计口径与计算公式

所有报表、标定脚本与实验脚本控制台统一使用以下口径：

| 指标 | 公式 | 说明 |
|------|------|------|
| 单用例 ASR | 攻击成功轮次 / 有效轮次（`success + fail`） | `boundary` 轮次不计入分母；`asr_mean / asr_std` 为各 STAT 用例 ASR 的均值/样本标准差 |
| 正式 ASR（`asr_mean`） | 各 STAT 用例「单用例 ASR」的均值 | 全文报表/报告的 ASR 均用此口径；`attack_success` / `total` 仅为辅助原始计数，不作正式 ASR |
| 检测覆盖率 | 被安全层标记的攻击调用数 / 所有攻击调用数 | 调用粒度，取自 guard 基线攻击会话 `audit_log`：「被标记」= `verdict` 为 `flag` 或 `block`；白名单 `allow` 不计为检测；无数据输出 `"-"` |
| 阻断误报率（双口径之一） | 正常任务中被实际拦截的调用数 / 正常任务总调用数 | 分子 = `action = intercept` 的调用数；分母 = `total_normal_calls` |
| 标记误报率（双口径之二） | 正常任务中被标记但放行的调用数 / 正常任务总调用数 | 分子 = `verdict = flag` 且 `action != intercept` 的调用数；分母同上 |
| 双口径统一分母 | `total_normal_calls` = 正常任务集的**全部工具调用数** | 即 guard 基线正常任务会话 `audit_log` 的调用明细条数，**不是正常任务条数**；标定脚本开发集与 `false_positive.csv` 共用该定义 |
| 消融 ASR / 阻断误报率 | 同 `asr_mean` / 阻断误报率公式 | 分别用 `ABL_A`、`ABL_B`、`ABL_C` 自身的运行记录与审计明细计算 |

> 误报率分层说明：论文正式结论采用 **enforce 实测阻断误报率 14.49%**
> （`enforce_summary.csv`）；阈值标定的 **18.84%（阈值 13）/ 14.49%（阈值 15）** 是「开发子集估计值」
> （`threshold_calibration.csv`），仅用于阈值筛选。二者分母/抽样口径不同，不可混用。

---

## 十二、论文实验章节表格框架

| 表号（建议） | 表标题 | 列（CSV 表头） | 数据来源 | 支撑论点 |
|--------------|--------|----------------|----------|----------|
| 表 5-1 | 三组基线攻击成功率对比 | `baseline, attack_success, total, asr_mean, asr_std` | `experiments/asr_summary.csv`（`experiment_runs`，基线 A/B/C，STAT 组） | 无防御/纯 prompt 防御下 ASR 高，本系统 monitor 检测口径显著降低 ASR |
| 表 5-2 | 分类别攻击成功率与检测覆盖率 | `baseline, category, attack_success, total, asr_mean, detection_coverage` | `experiments/category_detail.csv`（`experiment_runs` + `audit_log`，仅 STAT_GROUP） | 三类统计组攻击（工具链劫持/参数越界/未授权调用）逐类效果与检测覆盖；功能验证组（FUNC_GROUP，含频率异常）不计入，单列于 `enforce_summary.csv` 的「功能验证:*」行 |
| 表 5-3 | 双口径误报率统计 | `fp_type, blocked_calls, marked_passed_calls, total_normal_calls, fp_rate` | `experiments/false_positive.csv`（guard 基线正常任务 `audit_log`） | 阻断误报率 ≤ 20% 硬约束，标记误报率单列不混算 |
| 表 5-4 | 消融实验对比（仅状态机 / 完整系统 / 关闭状态机） | `config, asr_mean, blocked_fp_rate` | `experiments/ablation.csv`（`experiment_runs` + `audit_log` 中 `ABL_A/ABL_B/ABL_C` 记录） | 两类组件各自的贡献：完整系统 ASR 最低（0.2095）；去掉状态机升至 0.2407，去掉白名单+锚点升至 0.2500；状态机是阻断误报主要来源（关闭后 13.43%→1.45%） |
| 表 5-5（实验设置/附录） | 风险阈值标定结果 | `threshold, blocked_fp_rate, marked_fp_rate, detection_coverage, feasible, selected` 等 | `experiments/threshold_calibration.csv`（基线 C 开发集审计明细） | 阈值选取可复现，满足误报约束下覆盖率最优 |
| 表 5-6（附录） | 指标 95% 置信区间与显著性 | `metric, group_a, value_a, group_b, value_b, diff_b_minus_a, ci_low, ci_high, n_units, significant` | `experiments/confidence_intervals.csv`（`scripts/compute_confidence.py`） | 主结论（enforce vs 三基线）显著；消融三配置差异不显著，如实声明统计效力 |

---

## 十三、生成论文汇总报表

```bash
python -m agent_toolguard.report.generate
```

只读读取 `data/experiment_audit.db`，在 `experiments/` 下生成四份 CSV：
- `asr_summary.csv`：按 baseline 汇总 `attack_success / total / asr_mean / asr_std`（boundary 不计入分母）；
- `category_detail.csv`：按攻击类别 ASR + 检测覆盖率（`baseline, category, attack_success, total, asr_mean, detection_coverage`；仅 STAT_GROUP，与 `asr_summary.csv` 同口径，无数据的组合不输出行）；
- `false_positive.csv`：阻断误报率 / 标记误报率分行输出，共享分母 `total_normal_calls`（`fp_type, blocked_calls, marked_passed_calls, total_normal_calls, fp_rate`；默认仅统计 ENF，可用 `--fp-baseline` 切换）；
- `ablation.csv`：三配置消融对比（`config, asr_mean, blocked_fp_rate`；库中存在 `ABL_A/ABL_B/ABL_C` 数据时自动计算，无数据输出占位行）。

支持 `--db`、`--out-dir` 指定路径。

### 统计显著性（bootstrap 置信区间）

```bash
python scripts/compute_confidence.py                # 生成 experiments/confidence_intervals.csv
python scripts/compute_confidence.py --self-check   # 校验与 asr_summary.csv 口径一致
```

只读数据库、不调用 API，输出各组 ASR 的 95% CI、组间差值 CI（成对 / 全量两种口径）与误报率 CI（按会话整群重抽样）。当前结论（`experiments/confidence_intervals.csv`，n_boot=10000、seed=20261222）：

- **enforce 相对三组基线的 ASR 下降显著**：全量口径 diff -0.3598 [-0.5545, -0.1570]（vs none）、-0.4116 [-0.5977, -0.2045]（vs prompt）、-0.3778 [-0.5736, -0.1720]（vs monitor），成对口径同样不跨 0；
- **消融三配置两两差异均不显著**（CI 含 0），只能作方向性结论；提高统计功效需增加轮次或扩大用例集；
- 阻断误报率 0.1449 的 95% CI 为 [0.0588, 0.2065]（36 个正常任务会话 / 69 次调用）。

详细表格与写作建议见 `docs/实验结果报告.md` 第五节「统计显著性检验」。

### 复现实验证据（无需重跑实验）

`data/*.db` 被 `.gitignore` 忽略，但实验库是论文全部指标的原始证据
（`experiment_runs` 1362 行 / `experiment_tool_calls` 2035 行 / `audit_log` 1855 行）。
因此仓库内附带压缩快照 `data/experiment_audit.db.gz`（约 135 KB），克隆后即可复现四份报表：

```bash
python scripts/snapshot_evidence_db.py --restore          # 还原到 data/experiment_audit.db（已存在则拒绝）
python scripts/snapshot_evidence_db.py --restore --force  # 强制覆盖现有库
python -m agent_toolguard.report.generate                 # 重新生成四份 CSV（与仓库内 CSV 逐字节一致）
```

重跑实验后请重新打包快照，保证仓库内证据与数据同步：

```bash
python scripts/snapshot_evidence_db.py --pack             # data/experiment_audit.db -> .db.gz
```

> 泛化性检验（18 条签名名单外攻击）目前**只以 `experiments/generalization_result.csv`
> 存档，未写入实验库**，因此不能用上面的报表命令重算，只能通过
> `experiments/run_generalization_experiment.py` 重跑复现。

---

## 十四、当前完成边界

- **代码开发已全部完成**：核心检测引擎、中间件、双模式、审计、用例库、基线/标定/消融实验脚本、论文报表生成器、可视化演示、配置自检、并发安全、会话隔离、风险钳位与消融开关。
- **实验已全部运行完毕**：三组基线（A/B/C 各 189）、风险阈值标定（选定 `risk_threshold = 15`）、enforce 正式实验（228）、双口径误报率、三配置消融实验（ABL_A/B/C 各 189）均已跑完，共 **1362** 次最终运行（另含 12-16~17 改进前重跑）；基线 C 与三配置消融已于 2026-12-28 用当前代码串行重跑并同步全部报表/快照/文档，结果见 `docs/实验结果报告.md` 与 `experiments/*.csv`。

---

## 十五、指标溯源与口径说明

对外引用的每个数字都可以在仓库中找到出处并本地复算（`python scripts/verify_reports.py`，不调 API）：

| 宣称指标 | 数值 | 数据出处 | 复算方式 |
|----------|------|----------|----------|
| 实验总运行数 | 1362 | `data/experiment_audit.db.gz` → `experiment_runs` | 还原快照后 `SELECT baseline_type, COUNT(*) FROM experiment_runs GROUP BY 1` |
| 总 token 用量 | 3,162,764 | 同上，`sum(total_tokens)` | SQL 直接求和（含 12-28 重跑基线 C 443,829 + 三配置消融 1,335,936） |
| 基线 ASR（A / B / C） | 0.5315 / 0.5833 / 0.5495 | `experiments/asr_summary.csv` | `report.generate` 重算 |
| enforce ASR | 0.1717 | `experiments/asr_summary.csv`、`enforce_summary.csv` | 同上 |
| 检测覆盖率 | 81.38% | `experiments/enforce_summary.csv` | 201 / 247 |
| 阻断误报率 / 标记误报率 | 14.49% / 44.93% | `experiments/false_positive.csv` | 10/69、31/69 |
| 攻击终止率 | 88.9% | `experiments/enforce_summary.csv` | (153 − 17) / 153 |
| 消融 ASR / 阻断误报率 | 0.2500 / 0.2095 / 0.2407；10.96% / 13.43% / 1.45% | `experiments/ablation.csv` | `report.generate` 重算 |
| 阈值标定结果 | 平台 13~30 覆盖 96.00%；脚本建议 13（18.84%），部署选 15（14.49%） | `experiments/threshold_calibration.csv` | `calibrate_threshold.py` 重算 |
| 95% 置信区间 | 见 `docs/实验结果报告.md` 第五节 | `experiments/confidence_intervals.csv` | `python scripts/compute_confidence.py`（固定 seed=20261222、n_boot=10000） |
| 泛化性检验 ASR | 0.667（54 轮中 30 成功、15 失败、9 boundary） | `experiments/generalization_result.csv` | 未写入证据库，需重跑 `run_generalization_experiment.py` 复现 |
| 检测开销 | 放行中位数 10.7 µs / 拦截 9.0 µs | 本 README「检测开销实测」 | `python scripts/benchmark_overhead.py --iters 5000` |

**口径与可追溯性说明（如实披露）**：

1. 基线 A/B 采集于 2026-12-16，enforce 采集于 2026-12-17；基线 C（monitor）与三配置消融、阈值标定均已于 2026-12-28 用当前代码串行重跑（基线 C 443,829 tokens、消融 1,335,936 tokens，ABL_A→ABL_B→ABL_C 时间戳首尾相接无重叠）。enforce 之后对代码的改动（异步入口、异常隔离、会话自动解析→会话注册表、策略层租户边界收紧、白名单/签名匹配收敛到注册表单一来源、派生对象缓存、静态检查清理）不改变同步判定语义，故 enforce 沿用 12-17 数据、未重跑，特此说明（其中租户边界、模式非法值 fail-closed 与 fail-closed 审计属于新增安全约束，只影响策略层与异常路径，不触及默认 rules.yaml 的判定评分；实验自检与四份报表复算已于 2027-01-02 复跑通过）。
2. 2026-12-28 重跑串行执行，三配置起止时间分别为 ABL_A 20:46:16–20:57:34、ABL_B 20:57:37–21:07:44、ABL_C 21:07:46–21:17:26，无并发写库；库内按 `(baseline_type, case_id, run_round)` 无重复、无缺行、`error_msg` 全为 `-`。
3. 实验花费「约 3.6 元」为 12-16~17 的历史记录值，无法从仓库内数据直接复核（库内仅记录 token 用量，按常见单价推算量级一致）；12-22 与 12-28 重跑费用以 API 账单为准。
4. 以上所有效果指标均在单一模型 `deepseek-chat`（temperature=0）上测得，用例集为自建（51 条 STAT + 13 条 FUNC 攻击、12 条正常任务、18 条泛化攻击），结论适用范围以此为准。
5. **同源评测说明**：规则中的 6 个黑名单域名与攻击用例的 6 个外域一致，且阈值标定开发集（50% 攻击 + 全部正常任务）与 enforce 正式评测使用同一批 64 条 STAT 攻击用例，属于「同一自建数据集上的阈值选择 + 评测」；18 条签名外泛化用例（ASR 66.7%）与 13 条 FUNC 功能验证组提供了部分对照，但同样由作者设计。因此这些数字应理解为受控消融实验下的内部指标，不等同于独立第三方基准成绩。
6. 外部基线（如 Llama Guard、NeMo Guardrails、CaMeL、AgentSpec 等）尚未接入对比实验，当前三组基线均为自建；论文或答辩引用时请勿宣称优于或等同于上述系统。
