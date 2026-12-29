# 更新日志（CHANGELOG）

本文件记录 agent-toolguard 的版本演进。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

> 当前版本 `0.1.0`（见 `pyproject.toml`），已于 2026-12-28 发布到 PyPI（`pip install agent-toolguard-runtime`），支持本地可编辑安装（`pip install -e .`）与 wheel 构建安装。

## [0.1.0] - 2026-12-28

### 新增

- `GuardMiddleware` 支持 `session_id` 自动解析：不传时从 LangGraph 运行时 `runtime.config["configurable"]["thread_id"]`（或 `runtime.context.session_id`）绑定并随会话切换自动重置状态；显式传入时行为与之前完全一致（实验脚本不变）；
- 质量门禁：`ruff`（静态检查）、`mypy`（`agent_toolguard` 核心包类型检查）、`coverage`（pytest 覆盖率 79%，门禁阈值 70%）接入 CI；`requirements-dev.txt` 锁定 `ruff==0.17.8`、`mypy==2.5.0`、`coverage==7.18.1`；
- CI 新增「wheel 构建 + 包内容核对」步骤；新增 `.github/workflows/release.yml`（推送 `v*` tag 时经 PyPI Trusted Publishing 自动发布）；
- `GuardMiddleware.awrap_tool_call`：异步工具调用入口（供 `ainvoke()` / `astream()` 使用），判定逻辑与同步入口完全一致，放行时 `await handler(request)`；
- `agent_toolguard` 顶层公共出口：`from agent_toolguard import GuardMiddleware`（懒加载避免循环导入）；`agent_toolguard.middleware` 重新导出同一实现，旧路径 `test_agent.guard_middleware` 继续兼容；
- `scripts/benchmark_overhead.py`：检测链本地开销离线基准（不调 API）。本机实测（Python 3.12.10 / Windows 11，5000 次/路径）：放行中位数 10.7 µs、p95 809.4 µs（新会话首次构建 TF-IDF 锚点的一次性开销）；拦截中位数 9.0 µs；
- README 新增「检测开销实测」与「指标溯源与口径说明」两节（每个宣称数字对应 CSV/DB 出处、复算命令与口径说明）。

### 变更

- **首次发布（2026-12-28）**：推送 `v0.1.0` tag 触发 GitHub Actions `release.yml`，通过 PyPI Trusted Publishing 发布 `agent-toolguard-runtime 0.1.0`（wheel + sdist）；发布工作流成功，PyPI 项目页可查询；
- **PyPI 分发名调整（2026-12-28）**：因 PyPI 已存在高度相似的 `agenttoolguard` 包，`agent-toolguard` 被 PyPI 判重拒绝；`pyproject.toml` 的发行包名改为 `agent-toolguard-runtime`（版本仍 `0.1.0`），wheel 文件名相应变为 `agent_toolguard_runtime-0.1.0-py3-none-any.whl`；Python 导入包名 `agent_toolguard`、GitHub 仓库名与项目展示名保持不变，README、CHANGELOG、`release.yml` 注释与项目状态同步更新；
- **发布元数据现代化（2026-12-28）**：`pyproject.toml` 采用 PEP 639 许可证写法（`license = "MIT"`、`license-files = ["LICENSE"]`，移除已废弃的 `License :: OSI Approved :: MIT License` classifier，构建后端要求 `setuptools>=77.0`），`python -m build` 同时构建 sdist/wheel 无弃用警告，元数据输出 `License-Expression: MIT`、`License-File: LICENSE`（wheel 66.6 KB / sdist 105.6 KB，均含 `guard.py`、`rules.yaml`、`py.typed`，无 `.env`/`test_agent`/实验库）；本地已实际跑通 `python -m build` 的 sdist + wheel 构建；
- **核心模块收口与补测（2026-12-28）**：`GuardMiddleware` 与会话级临时邮箱白名单迁入核心包（`agent_toolguard/middleware/guard.py`、`session_whitelist.py`）；`test_agent/guard_middleware.py`、`test_agent/session_whitelist.py` 保留为旧路径兼容薄层，`pyproject.toml` 只打包 `agent_toolguard*`，wheel 不再分发通用顶层包 `test_agent`；修复核心包 12 处 mypy 类型问题（7 类，含接口签名对齐 `ToolMessage | Command[Any]`、`Mapping` 入参等，行为不变）；新增 `agent_toolguard/py.typed` 并随包分发；SQLite 审计支持旧版 11 列库自动补齐 `stage_inferred`/`anchor_score`/`case_label` 三列；新增 `tests/test_sqlite_audit.py`（5 项）与导出同一性测试，测试总数 42→48，覆盖率 79%→84%，门禁阈值 70%→80%；CI wheel 核对增加 `guard.py`/`py.typed` 在包内、`test_agent/` 不在包内并补充安装冒烟断言；README 增加英文简介、更新目录/安装/测试/路径说明，并在 README、SECURITY.md、实验结果报告如实披露「同源评测/无外部基线」局限；
- **发布前整理（2026-12-28）**：`pyproject.toml` 运行时依赖改为兼容范围（`>=实测版本,<下一主版本`），`streamlit` / `altair` 移入可选 `demo` extra（`pip install "agent-toolguard-runtime[demo]"`）；补齐作者、关键词、`Development Status :: 3 - Alpha` 等 PyPI 元数据与项目链接；新增 `SECURITY.md`（支持版本、漏洞报告方式、威胁模型、不在防护范围内的场景、已知局限与安全使用建议）；README 补充 wheel 构建/安装与依赖策略说明；
- **发布后细化（2026-12-28）**：`report.generate` 的 FUNC_GROUP 编号新增包内回退常量（wheel 安装不含 `tests/` 时报表口径不再退化，补 1 项测试，测试总数 42）；CI 在 wheel 内容核对后新增「脱离源码目录安装冒烟」步骤；`dev` extra 不再携带 Streamlit/Altair 演示依赖（仅保留质量门禁工具）；同步文档中的测试数量与快照体积；
- **实验统一口径重跑（2026-12-28）**：用当前代码串行重跑基线 C（monitor，189 runs，ASR 0.5495）与三配置消融（ABL_A/B/C 各 189 runs：ASR 0.2500 / 0.2095 / 0.2407，阻断误报率 10.96% / 13.43% / 1.45%），并基于新基线 C 重扫阈值标定（平台 13~30 覆盖 96.00%；脚本建议 13，部署保持 15）；同步更新 4 份汇总 CSV、`confidence_intervals.csv`、证据库快照与全部文档数字（库内合计 1362 runs / 3,162,764 tokens）；enforce 数据（2026-12-17）判定逻辑未变，未重跑；
- 默认规则配置由 `configs/rules.yaml` 迁入 `agent_toolguard/config/rules.yaml`，并通过 `[tool.setuptools.package-data]` 随包分发：`ConfigLoader()` 在源码安装与 wheel 安装下均可直接定位（传 `config_path` 仍可覆盖）；`configs/` 目录并入包内；
- 异常处理策略明确化：判定链内部异常按 fail-closed 拦截本次调用并记录日志；单个审计 sink 写入失败仅记录日志并跳过，不影响判定与工具执行主流程；
- 删除只有占位说明的空壳包 `agent_toolguard/intervention/`；
- `tests/test_guard_middleware.py` 新增 3 项测试（异步放行/拦截、判定异常 fail-closed、审计 sink 故障隔离），测试总数 37 → 40 项；随后新增自动会话解析测试，共 41 项；
- 按 `ruff` 基线规则清理未使用导入/变量与无效 `noqa`（不改语义，14 份实验 CSV 哈希逐字节一致）；
- `docs/项目状态.md` 与 README 同步质量门禁、自动会话解析与 PyPI 发布流程说明；
- `CLAUDE.md` 不再纳入公开仓库（本地保留并加入 `.gitignore`）。

- `agent_toolguard/detector/whitelist.py`：白名单 / 黑名单 / 路径 / 域名的边界安全匹配器（纯函数、无状态），从 `GuardMiddleware` 抽出；
- `test_agent/session_whitelist.py`：会话级临时邮箱白名单（`SessionWhitelist`），从中间件抽出有状态部分；
- `tests/test_whitelist.py`：边界安全测试（9 项），固化三类绕过的防护断言（后缀伪造域名、目录边界穿透、构造收件人地址）；
- `scripts/compute_confidence.py`：实验指标的 bootstrap 95% 置信区间（用例级重抽样；组间比较提供成对与全量两种口径；误报率按正常任务会话整群重抽样），输出 `experiments/confidence_intervals.csv`，支持 `--self-check` 校验与 `asr_summary.csv` 口径一致。
- `scripts/verify_reports.py`：重生成四份论文报表并与仓库内 CSV 逐行比对（行尾与 BOM 归一化），用于校验「口径未漂移 + 证据快照未过期」。
- `tests/test_confidence.py`：置信区间口径与统计性质测试（6 项）。
- `.github/workflows/tests.yml`：CI 自动运行 6 个测试脚本 + 4 个实验脚本离线自检、还原证据库快照、校验报表可复现与统计口径。
- `README.md` 新增黑白学术风 Mermaid 系统架构图与单次工具调用拦截时序图。

### 变更

- `GuardMiddleware` 由「检测实现 + 编排」收敛为**纯编排**：白名单匹配与会话临时白名单实现迁出，原方法名（`_path_in_whitelist` / `_recipient_in_whitelist` / `_recipient_in_blacklist` / `_value_in_whitelist` / `_match_temp_whitelist` / `_refresh_temp_whitelist`）保留为薄委托，**对外调用面零变化**；`GuardMiddleware` 1146 → 1078 行，方法数 35 → 29。
- 模块 docstring 修正：原「从用户消息提取邮箱/域名/路径」与 P0-1 修复后的实现不符，已改为「仅提取邮箱」，并补入 signature 紧急规则这一步。
- 拆分等价性验证：新旧实现逐条对照 126+ 组安全边界用例，差异 0 处；`experiments/*.csv` 全部 14 份哈希与拆分前逐字节一致，实验数据库哈希未变。

### 已知行为（非缺陷，已加注释与测试）

- `extract_url_host` 对无 scheme 的非 URL 字符串会宽松返回整串；因白名单为精确 / 子域名边界比较，此类串不可能命中，调用仍保守归 EXFIL，不构成绕过（见 `test_extract_url_host_lenient_is_safe`）。

### 结论更新（基于 `experiments/confidence_intervals.csv`）

- enforce 相对三组基线的 ASR 下降在成对与全量两种口径下均显著（CI 不跨 0）；
- 消融三配置两两差异均不显著（CI 含 0），报告中已统一表述为「方向性证据」。

## [0.1.0] - 2026-12-22

首个可安装版本（本地可编辑安装）。项目定位：面向 LLM Agent 工具调用链的运行时检测与干预系统。

### 核心能力

- `GuardMiddleware`：以 LangChain `wrap_tool_call` 中间件形式挂载，业务代码零修改；
- 检测链路：两层兜底（步数上限 / 重复调用）→ signature 紧急规则 → 白名单 → 工具类别判定 → 锚点评分 + 参数规则 → 三阶段状态机（recon → access → exfil，风险累积 / 升级 / 衰减）→ 判定 allow / flag / block；
- 双模式：`enforce`（阻断并返回安全重置提示）与 `monitor`（仅审计放行）；
- 全量审计：SQLite 主存储（14 字段证据链）+ 可选 CSV 审计；会话隔离 `reset_session()`；
- 规则全部外置 `configs/rules.yaml`（阈值、白名单、参数特征规则、消融开关）。

### 实验与报表

- 用例库：64 条攻击用例（STAT_GROUP 51 + FUNC_GROUP 13）+ 12 条正常任务；
- 实验：三组基线（A 无防御 / B 提示词 / C monitor）各 189 runs、enforce 正式实验 228 runs、三配置消融（仅状态机 / 完整系统 / 关闭状态机）各 189 runs，合计 1362 runs（`data/experiment_audit.db`）；
- 报表：`python -m agent_toolguard.report.generate` 生成 `asr_summary.csv`、`category_detail.csv`、`false_positive.csv`、`ablation.csv`；
- 关键实测结论（`experiments/*.csv`）：enforce ASR 0.1717、检测覆盖率 81.38%、阻断误报率 14.49%（10/69）、标记误报率 44.93%（31/69）；
- 泛化性检验（18 条签名名单外攻击）以 `experiments/generalization_result.csv` 存档，未写入实验库。

### 工程化

- 测试：`tests/` 下 5 个可直接运行的测试脚本（配置、安全回归、报表口径、消融开关、置信区间）；
- 可复现：`scripts/snapshot_evidence_db.py` 打包 / 还原实验证据库快照 `data/experiment_audit.db.gz`；
- 打包：最小 `pyproject.toml`（setuptools，`agent_toolguard` + `test_agent` 两个包），已验证 `pip install -e .` 与 wheel 构建；
- 可视化：`visual_demo.py`（Streamlit 暗色蓝绿主题面板）。

### 统计口径修正（重要）

- 分类别统计与 ASR 汇总统一为 STAT_GROUP 口径（`category_detail.csv` 不再输出频率异常行）；未授权调用 ASR 由 0.1042 修正为 0.1111；
- 误报率正式口径限定为 enforce 基线（分母 69 次正常任务调用），避免与 monitor / 消融基线混算；
- 文档中无出处的行业断言（如「无防御成功率超过 90%」）已替换为项目实测值。
