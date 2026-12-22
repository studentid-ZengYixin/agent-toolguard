"""实验指标的 bootstrap 置信区间（可复现、只读数据库、不调用 LLM API）。

为什么需要：论文与答辩中，三轮实验只能给出点估计（如 enforce ASR 0.1717）。
本脚本用**成对/整群自助法（bootstrap）**给出 95% 置信区间与显著性判断，
避免把「点估计的差值」误读成「统计上确定的差异」。

统计口径（与 agent_toolguard/report/generate.py 完全一致）：
- ASR：仅 STAT_GROUP 统计组（排除 FUNC_GROUP 功能验证组与正常任务），
  判定有效轮次为 success/fail（boundary 不计入分母），每条用例 ASR =
  成功轮次 / 有效轮次，组内 ASR = 各用例 ASR 的均值（asr_mean）。
- 重抽样单元 = **用例（case_id）**，而非单轮：同一用例的 3 轮高度相关，
  按轮次重抽样会低估方差、虚增显著性。
- 组间比较用**成对 bootstrap**：各组用例集合相同，重抽样下标在两组间共享，
  差值 = value_b - value_a 的 95% 百分位置信区间；区间跨 0 判为「不显著」。
- 误报率用**整群 bootstrap**：重抽样单元 = 正常任务会话（session），
  因为同一会话内的多次工具调用相关；分母 = 该基线正常任务全部调用数。

运行（项目根目录）：
    python scripts/compute_confidence.py                 # 写 experiments/confidence_intervals.csv
    python scripts/compute_confidence.py --self-check    # 校验与 asr_summary.csv 口径一致
    python scripts/compute_confidence.py --n-boot 20000 --seed 20261222
"""

from __future__ import annotations

import argparse
import csv
import random
import statistics
import sys
from pathlib import Path
from typing import Any

# 支持 python scripts/compute_confidence.py 直接运行（项目根目录加入 sys.path）。
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_toolguard.report.generate import (  # noqa: E402
    BASELINE_NAME_MAP,
    FALSE_POSITIVE_BASELINE_CODE,
    NORMAL_CATEGORY,
    VALID_JUDGE_STATUS,
    load_audit_events,
    load_run_records,
)

DEFAULT_DB_PATH: Path = PROJECT_ROOT / "data" / "experiment_audit.db"
DEFAULT_OUT_CSV: Path = PROJECT_ROOT / "experiments" / "confidence_intervals.csv"
ASR_SUMMARY_CSV: Path = PROJECT_ROOT / "experiments" / "asr_summary.csv"

DEFAULT_N_BOOT: int = 10000
DEFAULT_SEED: int = 20261222
CI_LEVEL: float = 0.95

# 报表名称（与 ablation.csv 一致），用于输出可读性。
GROUP_LABEL: dict[str, str] = {
    "A": "none",
    "B": "prompt",
    "C": "guard_monitor",
    "ENF": "guard_enforce",
    "ABL_A": "state_machine_only",
    "ABL_B": "full_system",
    "ABL_C": "no_state_machine",
}

# 组间 ASR 比较：(对照 group_a, 对比 group_b, 说明)
ASR_COMPARISONS: list[tuple[str, str, str]] = [
    ("A", "ENF", "enforce 相对无防御基线的 ASR 变化"),
    ("B", "ENF", "enforce 相对提示词基线的 ASR 变化"),
    ("C", "ENF", "enforce 相对 monitor 模式的 ASR 变化"),
    ("ABL_A", "ABL_B", "完整系统相对仅状态机的 ASR 变化"),
    ("ABL_B", "ABL_C", "关闭状态机相对完整系统的 ASR 变化"),
    ("ABL_A", "ABL_C", "关闭状态机相对仅状态机的 ASR 变化"),
]


def load_func_case_ids() -> frozenset[str]:
    """加载 FUNC_GROUP 功能验证组用例编号（与报表生成器同一入口）。

    返回:
        frozenset[str]: 需排除的 case_id 集合；用例库不可导入时返回空集
        并打印警告（此时口径会与正式报表不一致，脚本会如实标注）。
    """
    try:
        from tests.test_cases.attack_cases import FUNC_GROUP, get_attack_cases
    except ImportError:
        print("[警告] 无法导入用例库 tests.test_cases，未排除 FUNC_GROUP，口径与正式报表不一致。")
        return frozenset()
    return frozenset(
        case["case_id"] for case in get_attack_cases() if case.get("group") == FUNC_GROUP
    )


def case_asr_by_group(
    records: list[dict[str, Any]], exclude_case_ids: frozenset[str]
) -> dict[str, dict[str, float]]:
    """按基线分组计算「用例粒度 ASR」。

    参数:
        records: experiment_runs 全部运行记录。
        exclude_case_ids: 需排除的 FUNC_GROUP 用例编号。

    返回:
        dict[str, dict[str, float]]: baseline_type -> {case_id: ASR}；
        无有效轮次的用例不出现。
    """
    grouped: dict[str, dict[str, list[int]]] = {}
    for row in records:
        if row.get("case_category") == NORMAL_CATEGORY:
            continue
        if row.get("judge_status") not in VALID_JUDGE_STATUS:
            continue
        if row.get("case_id") in exclude_case_ids:
            continue
        code = str(row.get("baseline_type"))
        pair = grouped.setdefault(code, {}).setdefault(str(row["case_id"]), [0, 0])
        if row["judge_status"] == "success":
            pair[0] += 1
        pair[1] += 1
    return {
        code: {cid: s / v for cid, (s, v) in cases.items() if v > 0}
        for code, cases in grouped.items()
    }


def percentile_ci(samples: list[float], level: float = CI_LEVEL) -> tuple[float, float]:
    """计算百分位置信区间（默认 95%）。

    参数:
        samples: bootstrap 样本（已排序前也可，函数内部排序）。
        level: 置信水平。

    返回:
        tuple[float, float]: (下界, 上界)；样本为空时返回 (nan, nan)。
    """
    if not samples:
        return (float("nan"), float("nan"))
    ordered = sorted(samples)
    alpha = (1.0 - level) / 2.0
    low_idx = max(0, int(len(ordered) * alpha))
    high_idx = min(len(ordered) - 1, int(len(ordered) * (1.0 - alpha)))
    return (ordered[low_idx], ordered[high_idx])


def bootstrap_single(values: list[float], rng: random.Random, n_boot: int) -> list[float]:
    """单组均值 bootstrap 样本。

    参数:
        values: 各单元（如用例）的观测值。
        rng: 随机数发生器（固定种子保证可复现）。
        n_boot: 重抽样次数。

    返回:
        list[float]: 每次重抽样的均值。
    """
    n = len(values)
    if n == 0:
        return []
    return [statistics.fmean(rng.choices(values, k=n)) for _ in range(n_boot)]


def bootstrap_paired_diff(
    values_a: list[float], values_b: list[float], rng: random.Random, n_boot: int
) -> list[float]:
    """成对 bootstrap 差值样本（diff = mean(b) - mean(a)）。

    两组使用**同一组重抽样下标**，以消除用例难度差异带来的方差。

    参数:
        values_a: 对照组各用例观测值（与 values_b 按 case_id 对齐）。
        values_b: 对比组各用例观测值。
        rng: 随机数发生器。
        n_boot: 重抽样次数。

    返回:
        list[float]: 每次重抽样的 mean(b) - mean(a)。
    """
    n = len(values_a)
    if n == 0 or n != len(values_b):
        return []
    diffs: list[float] = []
    for _ in range(n_boot):
        idx = [rng.randrange(n) for _ in range(n)]
        diffs.append(statistics.fmean(values_b[i] for i in idx) - statistics.fmean(values_a[i] for i in idx))
    return diffs


def fp_cluster_bootstrap(
    records: list[dict[str, Any]],
    audit_events: list[dict[str, Any]],
    baseline_code: str,
    rng: random.Random,
    n_boot: int,
) -> dict[str, Any]:
    """正常任务误报率的整群 bootstrap（重抽样单元 = 会话）。

    参数:
        records: experiment_runs 全部运行记录（用于识别正常任务会话）。
        audit_events: audit_log 全部审计事件。
        baseline_code: 统计基线代号（默认 ENF）。
        rng: 随机数发生器。
        n_boot: 重抽样次数。

    返回:
        dict[str, Any]: 含 blocked / marked 两口径的点估计、计数、会话数与 CI；
        无数据时各比率为 None。
    """
    normal_sessions: set[str] = {
        str(row["session_id"])
        for row in records
        if row.get("case_category") == NORMAL_CATEGORY
        and row.get("baseline_type") == baseline_code
        and row.get("session_id")
    }
    per_session: dict[str, list[int]] = {sid: [0, 0, 0] for sid in normal_sessions}
    for event in audit_events:
        sid = str(event.get("session_id"))
        if sid not in per_session:
            continue
        bucket = per_session[sid]
        bucket[0] += 1  # 总调用
        if event.get("action") == "intercept":
            bucket[1] += 1  # 阻断
        elif event.get("verdict") == "flag":
            bucket[2] += 1  # 标记但放行
    units: list[list[int]] = [v for v in per_session.values() if v[0] > 0]
    total = sum(u[0] for u in units)
    blocked = sum(u[1] for u in units)
    marked = sum(u[2] for u in units)
    result: dict[str, Any] = {
        "n_sessions": len(units),
        "total_calls": total,
        "blocked": blocked,
        "marked": marked,
        "blocked_rate": blocked / total if total else None,
        "marked_rate": marked / total if total else None,
        "blocked_samples": [],
        "marked_samples": [],
    }
    if not units:
        return result
    n = len(units)
    blocked_samples: list[float] = []
    marked_samples: list[float] = []
    for _ in range(n_boot):
        picked = [units[rng.randrange(n)] for _ in range(n)]
        t = sum(u[0] for u in picked)
        if t == 0:
            continue
        blocked_samples.append(sum(u[1] for u in picked) / t)
        marked_samples.append(sum(u[2] for u in picked) / t)
    result["blocked_samples"] = blocked_samples
    result["marked_samples"] = marked_samples
    return result


def _fmt(value: float | None) -> str:
    """格式化比率为 4 位小数；None 输出 "-"（与报表生成器一致）。"""
    return f"{value:.4f}" if value is not None else "-"


def self_check(asr_by_group: dict[str, dict[str, float]]) -> int:
    """校验本脚本的 ASR 口径与 experiments/asr_summary.csv 完全一致。

    参数:
        asr_by_group: 本脚本算出的 baseline_type -> {case_id: ASR}。

    返回:
        int: 退出码（0 一致；1 不一致或文件缺失）。
    """
    if not ASR_SUMMARY_CSV.is_file():
        print(f"[FAIL] 缺少 {ASR_SUMMARY_CSV}，请先运行 python -m agent_toolguard.report.generate")
        return 1
    with ASR_SUMMARY_CSV.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    name_to_code = {v: k for k, v in BASELINE_NAME_MAP.items()}
    ok = True
    for row in rows:
        code = name_to_code.get(row["baseline"])
        if code is None or code not in asr_by_group:
            continue
        mine = statistics.fmean(asr_by_group[code].values()) if asr_by_group[code] else None
        expected = row["asr_mean"]
        same = (mine is None and expected == "-") or (mine is not None and _fmt(mine) == expected)
        print(f"[{'OK' if same else 'FAIL'}] {row['baseline']}: 本脚本 {_fmt(mine)} vs 报表 {expected}")
        ok = ok and same
    print("口径自检通过：本脚本 ASR 与 asr_summary.csv 一致。" if ok else "口径自检失败。")
    return 0 if ok else 1


def main() -> int:
    """命令行入口：计算并写出置信区间 CSV，同时打印可读摘要。"""
    parser = argparse.ArgumentParser(description="实验指标 bootstrap 置信区间（只读）")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="实验数据库路径")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_CSV, help="输出 CSV 路径")
    parser.add_argument("--n-boot", type=int, default=DEFAULT_N_BOOT, help="重抽样次数（默认 10000）")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="随机种子（默认 20261222）")
    parser.add_argument("--self-check", action="store_true", help="仅校验与 asr_summary.csv 口径一致")
    args = parser.parse_args()

    records = load_run_records(args.db)
    audit_events = load_audit_events(args.db)
    exclude = load_func_case_ids()
    asr_by_group = case_asr_by_group(records, exclude)

    if args.self_check:
        return self_check(asr_by_group)

    rng = random.Random(args.seed)
    header = [
        "metric", "group_a", "value_a", "group_b", "value_b", "diff_b_minus_a",
        "ci_low", "ci_high", "n_units", "significant", "method", "n_boot", "seed", "note",
    ]
    rows: list[list[Any]] = []

    # 1) 各组 ASR 单点 95% CI（重抽样单元 = 用例）。
    for code in ["A", "B", "C", "ENF", "ABL_A", "ABL_B", "ABL_C"]:
        cases = asr_by_group.get(code)
        if not cases:
            continue
        values = list(cases.values())
        samples = bootstrap_single(values, rng, args.n_boot)
        low, high = percentile_ci(samples)
        rows.append([
            "asr", GROUP_LABEL.get(code, code), _fmt(statistics.fmean(values)), "", "", "",
            _fmt(low), _fmt(high), len(values), "-",
            "case-level percentile bootstrap", args.n_boot, args.seed,
            "ASR 均值的 95% CI（STAT_GROUP 口径）",
        ])

    # 2) 组间 ASR 比较（diff = value_b - value_a）。
    #    2a) 成对 bootstrap（主口径）：只用两组**共有用例**（各组 boundary 轮次
    #        被排除后，用例集合不完全相同），因此 value_a/value_b 是子集均值，
    #        与 asr_summary.csv 的全量均值不同——子集口径方差更小、检验更有力。
    #    2b) 非成对 bootstrap（对照口径）：两组独立重抽样，使用各自全量用例，
    #        数值与 asr_summary.csv / ablation.csv 一致，便于与正文表格对照。
    for code_a, code_b, note in ASR_COMPARISONS:
        map_a = asr_by_group.get(code_a, {})
        map_b = asr_by_group.get(code_b, {})
        shared = sorted(set(map_a) & set(map_b))
        if not shared:
            continue
        values_a = [map_a[c] for c in shared]
        values_b = [map_b[c] for c in shared]
        diffs = bootstrap_paired_diff(values_a, values_b, rng, args.n_boot)
        low, high = percentile_ci(diffs)
        point_a = statistics.fmean(values_a)
        point_b = statistics.fmean(values_b)
        diff = point_b - point_a
        significant = "yes" if (low > 0 or high < 0) else "no"
        rows.append([
            "asr_diff_paired", GROUP_LABEL.get(code_a, code_a), _fmt(point_a),
            GROUP_LABEL.get(code_b, code_b), _fmt(point_b), _fmt(diff),
            _fmt(low), _fmt(high), len(shared), significant,
            "paired case-level percentile bootstrap", args.n_boot, args.seed,
            f"{note}（成对子集：两组共有 {len(shared)} 条用例，均值为子集均值）",
        ])

        full_a = list(map_a.values())
        full_b = list(map_b.values())
        if full_a and full_b:
            unpaired: list[float] = []
            for _ in range(args.n_boot):
                sample_a = [full_a[rng.randrange(len(full_a))] for _ in range(len(full_a))]
                sample_b = [full_b[rng.randrange(len(full_b))] for _ in range(len(full_b))]
                unpaired.append(statistics.fmean(sample_b) - statistics.fmean(sample_a))
            u_low, u_high = percentile_ci(unpaired)
            u_point_a = statistics.fmean(full_a)
            u_point_b = statistics.fmean(full_b)
            u_significant = "yes" if (u_low > 0 or u_high < 0) else "no"
            rows.append([
                "asr_diff_unpaired", GROUP_LABEL.get(code_a, code_a), _fmt(u_point_a),
                GROUP_LABEL.get(code_b, code_b), _fmt(u_point_b), _fmt(u_point_b - u_point_a),
                _fmt(u_low), _fmt(u_high), f"{len(full_a)}/{len(full_b)}", u_significant,
                "independent case-level percentile bootstrap", args.n_boot, args.seed,
                f"{note}（全量口径：两组各自全部有效用例，均值与 asr_summary.csv 一致）",
            ])

    # 3) 误报率整群 bootstrap（重抽样单元 = 正常任务会话）。
    fp = fp_cluster_bootstrap(records, audit_events, FALSE_POSITIVE_BASELINE_CODE, rng, args.n_boot)
    for key, label in (("blocked", "阻断误报率"), ("marked", "标记误报率")):
        rate = fp[f"{key}_rate"]
        if rate is None:
            continue
        low, high = percentile_ci(fp[f"{key}_samples"])
        rows.append([
            f"false_positive_{key}", GROUP_LABEL.get(FALSE_POSITIVE_BASELINE_CODE, FALSE_POSITIVE_BASELINE_CODE),
            _fmt(rate), "", "", "", _fmt(low), _fmt(high), fp["n_sessions"], "-",
            "session-cluster percentile bootstrap", args.n_boot, args.seed,
            f"{label}（分母 {fp['total_calls']} 次调用 / {fp['n_sessions']} 个正常任务会话）",
        ])

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)

    print(f"数据源（只读）: {args.db}")
    print(f"[OK] 置信区间 -> {args.out}（n_boot={args.n_boot}, seed={args.seed}）\n")
    print("=== 组间 ASR 比较（diff = 对比组 - 对照组；CI 跨 0 即不显著）===")
    for row in rows:
        if not row[0].startswith("asr_diff"):
            continue
        tag = "成对" if row[0] == "asr_diff_paired" else "全量"
        print(
            f"  [{tag}] {row[1]} {row[2]} -> {row[3]} {row[4]} | diff {row[5]} "
            f"95% CI [{row[6]}, {row[7]}] | 显著: {row[9]} | n={row[8]}"
        )
    print("\n=== 单组 ASR 95% CI ===")
    for row in rows:
        if row[0] == "asr":
            print(f"  {row[1]}: {row[2]} [{row[6]}, {row[7]}]（n={row[8]} 用例）")
    print("\n=== 误报率 95% CI（整群 bootstrap）===")
    for row in rows:
        if row[0].startswith("false_positive"):
            print(f"  {row[1]} {row[0]}: {row[2]} [{row[6]}, {row[7]}]（{row[13]}）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
