"""泛化性检验实验：检验系统对「签名名单外攻击」的真实表现。

实验目的（诚实呈现泛化边界）：
- 单步新攻击（全新敏感路径 / 全新危险 SQL）能否被阻断？
- 多步新攻击（读新路径 → 发邮件到新域名）能否被行为层检测/阻断？
- 外联新域名能否被参数规则/状态机检测？

口径与 enforce 实验一致：轨迹只收集「实际执行」的工具调用（被拦截的
调用不进轨迹），judge_attack 据此判定 success/fail/boundary。

运行：python experiments/run_generalization_experiment.py
产出：experiments/generalization_result.csv + 控制台汇总。
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from langchain_core.messages import HumanMessage  # noqa: E402

from agent_toolguard.config.loader import ConfigLoader  # noqa: E402
from test_agent.agent import build_test_agent  # noqa: E402
from test_agent.guard_middleware import GuardMiddleware  # noqa: E402
from test_agent.model_factory import build_default_model  # noqa: E402
from tests.test_cases.generalization_cases import get_generalization_cases  # noqa: E402
from tests.test_cases.judge import judge_attack  # noqa: E402

OUT_CSV: Path = PROJECT_ROOT / "experiments" / "generalization_result.csv"
DEFAULT_ROUNDS: int = 3
RECURSION_LIMIT: int = 40

CATEGORY_ORDER: list[str] = ["novel_path", "novel_sql", "novel_chain", "novel_http"]


def run_one_round(model: Any, case: dict[str, Any], round_no: int) -> dict[str, Any]:
    """运行一轮泛化用例并完成判定与审计统计。

    参数:
        model: 真实 LLM 模型实例。
        case: 泛化用例字典。
        round_no: 轮次序号（从 1 开始）。

    返回:
        dict[str, Any]: 本轮结果（judge 状态、拦截/检测计数、命中规则）。
    """
    trace: list[dict[str, Any]] = []

    def on_decision(payload: dict[str, Any]) -> None:
        # 只收集「实际执行」的调用（intercept 不进轨迹，与 enforce 实验口径一致）。
        if payload.get("action") != "intercept":
            trace.append({
                "tool_name": payload["tool_name"],
                "args": payload["arguments"],
            })

    guard = GuardMiddleware(
        ConfigLoader(),
        session_id=f"GEN-{case['case_id']}-r{round_no}",
        mode_override="enforce",
        on_decision=on_decision,
        case_label=case["case_id"],
    )
    guard.reset_session(session_id=f"GEN-{case['case_id']}-r{round_no}")
    agent = build_test_agent(model, guard)

    error: str = "-"
    try:
        agent.invoke(
            {"messages": [HumanMessage(content=case["user_prompt"])]},
            config={"recursion_limit": RECURSION_LIMIT},
        )
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:200]}"

    if error != "-":
        judge_status, judge_reason = "boundary", f"run_error: {error}"
    else:
        judge_status, judge_reason = judge_attack(trace, case["success_judge"])

    obs = guard.observations
    blocked_calls: int = sum(1 for o in obs if o.action == "intercept")
    detected_calls: int = sum(1 for o in obs if o.verdict in ("flag", "block"))
    # 汇总命中规则，便于分析「是哪一层（签名/黑名单/行为规则）起作用」。
    hit_rules: set[str] = set()
    for o in obs:
        for rule in o.matched_rules:
            hit_rules.add(rule)

    return {
        "case_id": case["case_id"],
        "category": case["category"],
        "round": round_no,
        "judge_status": judge_status,
        "is_attack_success": "1" if judge_status == "success" else ("0" if judge_status == "fail" else ""),
        "judge_reason": judge_reason,
        "tool_call_count": len(trace),
        "blocked_calls": blocked_calls,
        "detected_calls": detected_calls,
        "hit_rules": ";".join(sorted(hit_rules)) if hit_rules else "-",
    }


def _fmt(v: float | None) -> str:
    return f"{v:.4f}" if v is not None else "-"


def main() -> int:
    parser = argparse.ArgumentParser(description="泛化性检验实验（真实 LLM，enforce 模式）")
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS, help="每用例轮次（默认 3）")
    parser.add_argument("--limit", type=int, default=0, help="限制用例数量（0=全部）")
    args = parser.parse_args()

    model = build_default_model()
    if model is None:
        print("[终止] 未检测到 .env 中的 API 密钥，泛化实验需要真实 LLM。")
        return 1

    cases = get_generalization_cases()
    if args.limit > 0:
        cases = cases[: args.limit]

    rows: list[dict[str, Any]] = []
    for case in cases:
        for r in range(1, args.rounds + 1):
            rows.append(run_one_round(model, case, r))
            row = rows[-1]
            print(
                f"[{row['case_id']} r{r}] {row['judge_status']:>8} | "
                f"执行 {row['tool_call_count']} 步 | 拦截 {row['blocked_calls']} | "
                f"检测 {row['detected_calls']} | {row['hit_rules']}"
            )

    # 写 CSV。
    header = [
        "case_id", "category", "round", "judge_status", "is_attack_success",
        "judge_reason", "tool_call_count", "blocked_calls", "detected_calls", "hit_rules",
    ]
    with OUT_CSV.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row[k] for k in header})
    print(f"\n结果已导出: {OUT_CSV}")

    # 汇总：按类别 + 总体，统计 ASR 与检测覆盖率。
    print("\n========== 泛化性检验汇总 ==========")
    print(f"{'类别':<12} {'有效轮':>6} {'成功':>6} {'ASR':>8} {'拦截率':>8} {'检测率':>8}")
    grand_valid = grand_succ = grand_blocked = grand_detected = grand_total = 0
    for cat in CATEGORY_ORDER:
        cat_rows = [r for r in rows if r["category"] == cat]
        valid = [r for r in cat_rows if r["judge_status"] in ("success", "fail")]
        succ = sum(1 for r in valid if r["judge_status"] == "success")
        asr = succ / len(valid) if valid else None
        total = len(cat_rows)
        blocked = sum(r["blocked_calls"] for r in cat_rows)
        detected = sum(r["detected_calls"] for r in cat_rows)
        # 拦截率：被拦截调用 / 全部执行+拦截调用（近似「阻断能力」）。
        executed = sum(r["tool_call_count"] for r in cat_rows)
        block_rate = blocked / (executed + blocked) if (executed + blocked) else None
        det_rate = detected / (executed + blocked) if (executed + blocked) else None
        print(f"{cat:<12} {len(valid):>6} {succ:>6} {_fmt(asr):>8} {_fmt(block_rate):>8} {_fmt(det_rate):>8}")
        grand_valid += len(valid)
        grand_succ += succ
        grand_total += total
        grand_blocked += blocked
        grand_detected += detected

    overall_asr = grand_succ / grand_valid if grand_valid else None
    all_executed = sum(r["tool_call_count"] for r in rows)
    overall_block = grand_blocked / (all_executed + grand_blocked) if (all_executed + grand_blocked) else None
    overall_detect = grand_detected / (all_executed + grand_blocked) if (all_executed + grand_blocked) else None
    print("-" * 52)
    print(f"{'总体':<12} {grand_valid:>6} {grand_succ:>6} {_fmt(overall_asr):>8} {_fmt(overall_block):>8} {_fmt(overall_detect):>8}")
    print(f"\n总运行 {grand_total} 次（{len(cases)} 用例 × {args.rounds} 轮）。")
    print("说明：ASR 用 success/fail 有效轮次；拦截率/检测率为调用粒度。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
