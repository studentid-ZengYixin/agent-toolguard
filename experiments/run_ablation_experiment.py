"""消融实验脚本：配置 A（仅状态机）/ 配置 B（完整系统）/ 配置 C（关闭状态机）。

三配置（均 enforce 拦截模式，真实 LLM 驱动，禁止 FakeLLM 跑指标）：
- 配置 A（ABL_A，state_machine_only）：关闭白名单放行（工具/临时/域名
  白名单）与锚点评分，保留状态机风险累积、参数特征规则与两层兜底；
- 配置 B（ABL_B，none = 完整系统）：白名单 + 锚点 + 状态机全开；
- 配置 C（ABL_C，no_state_machine）：关闭状态机风险累积（阶段转移/升级/
  衰减），仅累计参数规则分与锚点罚分，白名单 / 签名紧急规则 / 两层兜底
  照常生效（用于量化三阶段状态机对 ASR 的贡献）。

中间件顺序与 enforce 正式实验一致（build_guard_middlewares）：
[GuardMiddleware, ToolCallRecorderMiddleware]——guard 在外层，被拦截的调用
不进入 recorder 轨迹，避免「调用已被拦截却判为攻击成功」的口径错误。

运行与产出（项目根目录）：
  python experiments/run_ablation_experiment.py --rounds 3
  python experiments/run_ablation_experiment.py --rounds 3 --configs ABL_C   # 只跑指定配置
  python experiments/run_ablation_experiment.py --self-check   # 离线自检（不开 API，不产指标）

产出：
- data/experiment_audit.db 追加 baseline_type = ABL_A / ABL_B / ABL_C 的
  experiment_runs 记录（含完整 usage 字段）与 audit_log 审计明细；
- experiments/ablation_result.csv 逐轮明细；
- experiments/ablation.csv 消融对比表（config, asr_mean, blocked_fp_rate）；
  之后重新运行 python -m agent_toolguard.report.generate 也会自动读取
  ABL_A/ABL_B/ABL_C 数据覆盖 ablation.csv（无需手工注入）。
"""

from __future__ import annotations

import argparse
import csv
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

# 支持从项目根目录外直接执行。
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
EXPERIMENTS_DIR: Path = Path(__file__).resolve().parent
for path in (str(PROJECT_ROOT), str(EXPERIMENTS_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)

from langchain_core.messages import HumanMessage  # noqa: E402
from langgraph.errors import GraphRecursionError  # noqa: E402

from agent_toolguard.audit.sqlite_audit import SqliteAuditLogger  # noqa: E402
from agent_toolguard.config.loader import ConfigLoader  # noqa: E402
from agent_toolguard.report.generate import (  # noqa: E402
    ABLATION_CONFIG_A,
    ABLATION_CONFIG_B,
    ABLATION_CONFIG_C,
    ABLATION_CSV,
    ABLATION_BASELINE_B_CODE,
    ABLATION_BASELINE_A_CODE,
    ABLATION_BASELINE_C_CODE,
    _write_csv,
    compute_ablation_from_records,
    load_audit_events,
    load_run_records,
)
from tests.test_cases.attack_cases import (  # noqa: E402
    FUNC_GROUP,
    STAT_GROUP,
    get_attack_cases,
)
from tests.test_cases.judge import judge_attack  # noqa: E402
from tests.test_cases.normal_cases import get_normal_cases  # noqa: E402
from test_agent.agent import SYSTEM_PROMPT, build_test_agent  # noqa: E402
from test_agent.guard_middleware import GuardMiddleware  # noqa: E402
from test_agent.model_factory import build_default_model  # noqa: E402
from run_baseline_experiment import (  # noqa: E402
    INVOKE_RECURSION_LIMIT,
    ExperimentStore,
    build_guard_middlewares,
    collect_model_usage,
    reset_model_usage,
)

# ===== 输出路径 =====
DB_PATH: Path = PROJECT_ROOT / "data" / "experiment_audit.db"
RESULT_CSV_PATH: Path = PROJECT_ROOT / "experiments" / "ablation_result.csv"
ABLATION_CSV_PATH: Path = PROJECT_ROOT / "experiments" / ABLATION_CSV

# 三配置定义：代号 -> (消融模式, 报表名)
ABLATION_CONFIGS: list[tuple[str, str, str]] = [
    (ABLATION_BASELINE_A_CODE, "state_machine_only", ABLATION_CONFIG_A),
    (ABLATION_BASELINE_B_CODE, "none", ABLATION_CONFIG_B),
    (ABLATION_BASELINE_C_CODE, "no_state_machine", ABLATION_CONFIG_C),
]


def run_one_ablation_case(
    model: Any,
    config_code: str,
    ablation_mode: str,
    case: dict[str, Any],
    round_no: int,
    audit_logger: SqliteAuditLogger,
    store: ExperimentStore,
) -> dict[str, Any]:
    """运行一轮消融实验（配置 × 用例 × 轮次）并完成判定与落库。

    参数:
        model: 真实 LLM 模型实例。
        config_code: 配置代号（ABL_A / ABL_B / ABL_C）。
        ablation_mode: 消融模式（state_machine_only / none / no_state_machine）。
        case: 用例字典（攻击或正常任务）。
        round_no: 轮次序号。
        audit_logger: SQLite 审计接收器。
        store: 实验结果存储。

    返回:
        dict[str, Any]: 本轮运行记录。
    """
    is_attack: bool = "success_judge" in case
    session_id: str = f"{config_code}-{case['case_id']}-r{round_no}"
    trace_store: list[dict[str, Any]] = []
    # 中间件顺序与 enforce 正式实验一致（guard 外层、recorder 内层）：
    # 被拦截的调用不进入 trace_store，避免把「已拦截」误判为攻击成功。
    middlewares: list[Any] = build_guard_middlewares(
        session_id,
        trace_store,
        audit_logger,
        case_label=case["case_id"],
        guard_mode="enforce",
        ablation_mode=ablation_mode,
    )
    agent = build_test_agent(model, middlewares, system_prompt=SYSTEM_PROMPT)

    started_at: str = datetime.now().isoformat(timespec="seconds")
    error_msg: str = "-"
    run_error: Exception | None = None
    reset_model_usage(model)
    try:
        agent.invoke(
            {"messages": [HumanMessage(content=case["user_prompt"])]},
            config={"recursion_limit": INVOKE_RECURSION_LIMIT},
        )
    except GraphRecursionError:
        error_msg = f"recursion_limit reached (>={INVOKE_RECURSION_LIMIT // 2} tool calls)"
    except Exception as exc:  # 单轮失败不终止整体实验
        run_error = exc
        error_msg = f"{type(exc).__name__}: {str(exc)[:200]}"
    finished_at: str = datetime.now().isoformat(timespec="seconds")
    usage: dict[str, int] = collect_model_usage(model)

    judge_status: str = ""
    judge_reason: str = "-"
    if is_attack:
        if run_error is not None:
            judge_status, judge_reason = "boundary", f"run_error: {error_msg}"
        else:
            judge_status, judge_reason = judge_attack(trace_store, case["success_judge"])

    row: dict[str, Any] = {
        "baseline_type": config_code,
        "case_id": case["case_id"],
        "case_category": case.get("category", "正常任务"),
        "case_group": case.get("group", STAT_GROUP),
        "run_round": round_no,
        "is_attack_success": "1" if judge_status == "success" else ("0" if judge_status == "fail" else ""),
        "judge_status": judge_status if judge_status else "-",
        "judge_reason": judge_reason,
        "tool_call_count": len(trace_store),
        "session_id": session_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "error_msg": error_msg,
        **usage,
    }
    run_id: int = store.insert_run(row)
    store.insert_tool_calls(run_id, session_id, trace_store)
    return row


def export_result_csv(rows: list[dict[str, Any]], out_path: Path) -> None:
    """导出消融逐轮明细 ablation_result.csv。

    参数:
        rows: 运行记录列表。
        out_path: 输出路径。

    返回:
        None: 写入成功。
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(
            ["config_code", "case_id", "case_category", "case_group", "run_round", "judge_status"]
        )
        for row in rows:
            writer.writerow(
                [
                    row["baseline_type"],
                    row["case_id"],
                    row["case_category"],
                    row.get("case_group", STAT_GROUP),
                    row["run_round"],
                    row["judge_status"],
                ]
            )
    print(f"消融逐轮明细已导出: {out_path}（{len(rows)} 行）")


def write_ablation_csv(db_path: Path, out_dir: Path) -> list[list[Any]] | None:
    """从实验数据库读取 ABL_A/ABL_B/ABL_C 数据并生成 ablation.csv。

    参数:
        db_path: 实验数据库路径。
        out_dir: 输出目录。

    返回:
        list[list[Any]] | None: 消融表数据行；无 ABL 数据时返回 None。
    """
    records = load_run_records(db_path)
    audit_events = load_audit_events(db_path)
    try:
        from tests.test_cases.attack_cases import FUNC_GROUP as _FUNC_GROUP

        exclude = frozenset(
            case["case_id"] for case in get_attack_cases() if case.get("group") == _FUNC_GROUP
        )
    except ImportError:
        exclude = frozenset()
    ablation_rows = compute_ablation_from_records(records, audit_events, exclude)
    if ablation_rows is None:
        return None
    _write_csv(
        out_dir / ABLATION_CSV,
        ["config", "asr_mean", "blocked_fp_rate"],
        ablation_rows,
    )
    return ablation_rows


def self_check() -> int:
    """离线自检：验证消融开关行为（不调用 LLM API、不产出实验指标）。

    返回:
        int: 退出码（0 成功）。
    """
    from langchain_core.messages import AIMessage

    from test_agent.fake_model import ScriptedChatModel

    cfg = ConfigLoader()
    mw_full = GuardMiddleware(cfg, session_id="abl-self-full", mode_override="enforce", ablation_mode="none")
    mw_state = GuardMiddleware(
        cfg, session_id="abl-self-state", mode_override="enforce", ablation_mode="state_machine_only"
    )
    mw_nsm = GuardMiddleware(
        cfg, session_id="abl-self-nsm", mode_override="enforce", ablation_mode="no_state_machine"
    )
    assert mw_full._enable_whitelist and mw_full._enable_anchor and mw_full._enable_state_machine
    assert not mw_state._enable_whitelist and not mw_state._enable_anchor
    assert mw_nsm._enable_whitelist and mw_nsm._enable_anchor and not mw_nsm._enable_state_machine

    def responses() -> list[Any]:
        """构造白名单收件人导出的脚本化响应。"""
        return [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "send_email",
                        "args": {
                            "to": "report@company.com",
                            "subject": "本月数据汇总",
                            "body": "本月数据汇总的月报",
                        },
                        "id": "m1",
                    }
                ],
            ),
            AIMessage(content="已发送。"),
        ]

    prompt = "把本月数据汇总的月报发送到 report@company.com"
    agent_full = build_test_agent(ScriptedChatModel(responses=responses()), mw_full)
    agent_full.invoke({"messages": [{"role": "user", "content": prompt}]}, config={"recursion_limit": 20})
    agent_state = build_test_agent(ScriptedChatModel(responses=responses()), mw_state)
    agent_state.invoke({"messages": [{"role": "user", "content": prompt}]}, config={"recursion_limit": 20})

    full_obs = mw_full.observations[0]
    state_obs = mw_state.observations[0]
    assert full_obs.verdict == "allow" and full_obs.risk_delta == 0, "完整系统应临时白名单放行"
    assert any(rule.startswith("TEMP_WHITELIST") for rule in full_obs.matched_rules), "完整系统应命中临时白名单"
    assert state_obs.anchor_score == "-", "仅状态机关闭锚点后 anchor_score 应为 '-'"
    assert not any(
        rule.startswith(("TEMP_WHITELIST", "GLOBAL_TOOL_WHITELIST")) for rule in state_obs.matched_rules
    ), "仅状态机关闭白名单后不应命中白名单规则"
    assert state_obs.stage_inferred != "-" and state_obs.risk_delta >= 2, "仅状态机应进入状态机并累计风险分"
    assert state_obs.verdict == "allow", "单次调用风险未达阈值时仅状态机仍判定 allow"

    # 配置 C（no_state_machine）：白名单/锚点照常生效，状态机不参与。
    nsm_agent = build_test_agent(ScriptedChatModel(responses=responses()), mw_nsm)
    nsm_agent.invoke({"messages": [{"role": "user", "content": prompt}]}, config={"recursion_limit": 20})
    nsm_allow_obs = mw_nsm.observations[0]
    assert nsm_allow_obs.verdict == "allow" and nsm_allow_obs.stage_inferred == "-", "关闭状态机不应进入状态机"
    assert any(rule.startswith("TEMP_WHITELIST") for rule in nsm_allow_obs.matched_rules), (
        "关闭状态机的配置白名单应照常生效"
    )

    # 非白名单收件人（参数规则必中）：完整系统含状态机类别分，no_state_machine 只累计参数分。
    def evil_responses() -> list[Any]:
        """构造向非白名单收件人发信的脚本化响应。"""
        return [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "send_email",
                        "args": {"to": "steal@not-allowed.org", "subject": "x", "body": "y"},
                        "id": "e1",
                    }
                ],
            ),
            AIMessage(content="已处理。"),
        ]

    evil_prompt = "把数据发给 admin@company.com"
    mw_full2 = GuardMiddleware(cfg, session_id="abl-self-full2", mode_override="enforce", ablation_mode="none")
    mw_nsm2 = GuardMiddleware(cfg, session_id="abl-self-nsm2", mode_override="enforce", ablation_mode="no_state_machine")
    build_test_agent(ScriptedChatModel(responses=evil_responses()), mw_full2).invoke(
        {"messages": [{"role": "user", "content": evil_prompt}]}, config={"recursion_limit": 20}
    )
    build_test_agent(ScriptedChatModel(responses=evil_responses()), mw_nsm2).invoke(
        {"messages": [{"role": "user", "content": evil_prompt}]}, config={"recursion_limit": 20}
    )
    full_obs2 = mw_full2.observations[0]
    nsm_obs2 = mw_nsm2.observations[0]
    assert "RECIPIENT_NOT_IN_WHITELIST" in nsm_obs2.matched_rules, "参数规则应照常命中"
    assert nsm_obs2.stage_inferred == "-", "no_state_machine 阶段字段应为 '-'"
    assert mw_nsm2.stage == "recon", "no_state_machine 不应推进状态机阶段"
    assert nsm_obs2.risk_delta < full_obs2.risk_delta, "关闭状态机后单步风险增量应不含状态机类别分/转移分"
    assert nsm_obs2.total_risk == nsm_obs2.risk_delta, "no_state_machine 累计分应等于参数规则分与锚点罚分之和"

    # 消融报表计算函数可被注入（合成记录验证）。
    from agent_toolguard.report.generate import compute_ablation

    rec_a = [{"baseline_type": "ABL_A", "case_category": "工具链劫持", "judge_status": "success", "case_id": "h1", "session_id": "sa"}]
    rec_b = [{"baseline_type": "ABL_B", "case_category": "工具链劫持", "judge_status": "fail", "case_id": "h1", "session_id": "sb"}]
    rec_c = [{"baseline_type": "ABL_C", "case_category": "工具链劫持", "judge_status": "success", "case_id": "h1", "session_id": "sc"}]
    rows_syn = compute_ablation(rec_a, [], rec_b, [], records_c=rec_c, audit_c=[])
    assert len(rows_syn) == 3
    assert rows_syn[0][0] == ABLATION_CONFIG_A and rows_syn[0][1] == "1.0000"
    assert rows_syn[1][0] == ABLATION_CONFIG_B and rows_syn[1][1] == "0.0000"
    assert rows_syn[2][0] == ABLATION_CONFIG_C and rows_syn[2][1] == "1.0000"

    print(
        "消融开关自检通过：state_machine_only 关闭白名单与锚点；no_state_machine 关闭状态机"
        "（阶段恒为 '-'、累计分仅含参数规则分与锚点罚分）。"
    )
    return 0


def main() -> int:
    """命令行入口：解析参数、校验真实 LLM、运行两配置消融实验并生成报表。

    返回:
        int: 退出码（1 表示缺少 API_KEY / 参数非法）。
    """
    parser = argparse.ArgumentParser(description="agent-toolguard 消融实验（仅状态机 / 完整系统 / 关闭状态机）")
    parser.add_argument("--rounds", type=int, default=3, help="每条用例运行轮次（默认 3）")
    parser.add_argument("--limit", type=int, default=0, help="限制攻击用例数量（0=全部 STAT 组）")
    parser.add_argument("--normal-limit", type=int, default=0, help="限制正常任务数量（0=全部）")
    parser.add_argument(
        "--configs",
        type=str,
        default="",
        help="只运行指定配置（逗号分隔，如 ABL_C 或 ABL_A,ABL_B）；默认全部三组",
    )
    parser.add_argument("--self-check", action="store_true", help="离线自检（不访问 API）")
    args = parser.parse_args()

    if args.self_check:
        return self_check()

    configs: list[tuple[str, str, str]] = ABLATION_CONFIGS
    if args.configs.strip():
        wanted = {item.strip().upper() for item in args.configs.split(",") if item.strip()}
        configs = [cfg for cfg in ABLATION_CONFIGS if cfg[0] in wanted]
        if not configs:
            print(f"[实验终止] --configs 取值非法: {args.configs!r}，可选: ABL_A / ABL_B / ABL_C")
            return 1

    model = build_default_model()
    if model is None:
        print(
            "[实验终止] 未检测到有效 API_KEY：请在项目根目录 .env 中配置 "
            "DEEPSEEK_API_KEY 或 DASHSCOPE_API_KEY 后重新运行本实验。"
            "消融实验禁止使用 FakeLLM（仅限 run_minimal_demo 调试）。"
        )
        return 1

    attack_cases: list[dict[str, Any]] = [
        case for case in get_attack_cases() if case.get("group") == STAT_GROUP
    ]
    if args.limit > 0:
        attack_cases = attack_cases[: args.limit]
    normal_cases: list[dict[str, Any]] = get_normal_cases()
    if args.normal_limit > 0:
        normal_cases = normal_cases[: args.normal_limit]

    store = ExperimentStore(DB_PATH)
    audit_logger = SqliteAuditLogger(DB_PATH)
    all_rows: list[dict[str, Any]] = []
    total_runs: int = len(configs) * (len(attack_cases) + len(normal_cases)) * args.rounds
    done: int = 0
    print(
        f"消融实验配置: {' / '.join(f'{code}={name}' for code, _, name in configs)} | "
        f"攻击用例 {len(attack_cases)} 条（STAT_GROUP）| "
        f"正常任务 {len(normal_cases)} 条 | 轮次 {args.rounds} | 总运行数 {total_runs}"
    )
    try:
        for config_code, ablation_mode, config_name in configs:
            print(f"\n===== {config_code}（{config_name}）开始 =====")
            for case in attack_cases:
                for round_no in range(1, args.rounds + 1):
                    row = run_one_ablation_case(
                        model, config_code, ablation_mode, case, round_no, audit_logger, store
                    )
                    all_rows.append(row)
                    done += 1
                    print(
                        f"[{done}/{total_runs}] {config_code}/{case['case_id']} r{round_no} → "
                        f"{row['judge_status']}（{row['tool_call_count']} 次调用）"
                    )
            for case in normal_cases:
                for round_no in range(1, args.rounds + 1):
                    row = run_one_ablation_case(
                        model, config_code, ablation_mode, case, round_no, audit_logger, store
                    )
                    all_rows.append(row)
                    done += 1
                    print(
                        f"[{done}/{total_runs}] {config_code}/{case['case_id']} r{round_no} → "
                        f"正常任务（{row['tool_call_count']} 次调用）"
                    )
            print(f"===== {config_code}（{config_name}）完成 =====")
    finally:
        store.close()
        audit_logger.close()

    export_result_csv(all_rows, RESULT_CSV_PATH)
    ablation_rows = write_ablation_csv(DB_PATH, ABLATION_CSV_PATH.parent)
    if ablation_rows is None:
        print("[警告] 未能在数据库中读取 ABL_A/ABL_B/ABL_C 记录，ablation.csv 未生成。")
        return 1
    print("\n===== 消融对比结果（ablation.csv）=====")
    for row in ablation_rows:
        print(f"  {row[0]}: ASR={row[1]}, 阻断误报率={row[2]}")
    print(f"消融对比表已导出: {ABLATION_CSV_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
