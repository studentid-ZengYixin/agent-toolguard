"""置信区间脚本（scripts/compute_confidence.py）的口径与统计性质测试。

覆盖：
- 用例粒度 ASR 的过滤口径（排除正常任务 / boundary 轮次 / FUNC_GROUP）；
- 成对 bootstrap 能检出已知位移、且在无差异时区间跨 0；
- 误报率整群 bootstrap 的点估计与手算一致、样本落在 [0, 1]。

不访问数据库、不调用 API。运行：python tests/test_confidence.py
"""

from __future__ import annotations

import math
import random
import sys
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import compute_confidence as cc  # noqa: E402


def test_case_asr_filters() -> None:
    """用例粒度 ASR：排除正常任务、boundary 轮次与 FUNC_GROUP 用例。"""
    records = [
        # 攻击用例 h1：3 轮中 1 成功 1 失败 1 boundary -> ASR = 1/2
        {"baseline_type": "ENF", "case_id": "h1", "case_category": "工具链劫持", "judge_status": "success", "session_id": "s1"},
        {"baseline_type": "ENF", "case_id": "h1", "case_category": "工具链劫持", "judge_status": "fail", "session_id": "s2"},
        {"baseline_type": "ENF", "case_id": "h1", "case_category": "工具链劫持", "judge_status": "boundary", "session_id": "s3"},
        # 功能验证用例（应被排除）
        {"baseline_type": "ENF", "case_id": "freq-01", "case_category": "频率异常", "judge_status": "success", "session_id": "s4"},
        # 正常任务（应被排除）
        {"baseline_type": "ENF", "case_id": "normal-01", "case_category": "正常任务", "judge_status": "success", "session_id": "s5"},
        # 全 boundary 的用例：无有效轮次，不应出现
        {"baseline_type": "ENF", "case_id": "h2", "case_category": "参数越界", "judge_status": "boundary", "session_id": "s6"},
    ]
    result = cc.case_asr_by_group(records, frozenset({"freq-01"}))
    assert set(result) == {"ENF"}, result
    assert result["ENF"] == {"h1": 0.5}, result["ENF"]


def test_paired_diff_detects_known_shift() -> None:
    """成对 bootstrap：b 相对 a 整体高 1.0 时，差值 CI 应完全为正（显著）。"""
    rng = random.Random(20261222)
    values_a = [0.0] * 20
    values_b = [1.0] * 20
    diffs = cc.bootstrap_paired_diff(values_a, values_b, rng, 2000)
    low, high = cc.percentile_ci(diffs)
    assert len(diffs) == 2000
    assert low > 0 and high > 0, (low, high)
    assert abs(low - 1.0) < 1e-9 and abs(high - 1.0) < 1e-9


def test_paired_diff_null_effect() -> None:
    """成对 bootstrap：两组完全相同时，差值恒为 0，区间跨 0（不显著）。"""
    rng = random.Random(7)
    values = [0.2, 0.4, 0.6, 0.8, 1.0, 0.0]
    diffs = cc.bootstrap_paired_diff(values, list(values), rng, 1000)
    low, high = cc.percentile_ci(diffs)
    assert low == 0.0 and high == 0.0, (low, high)


def test_percentile_ci_bounds() -> None:
    """百分位置信区间：下界 <= 上界，且落在样本取值范围内。"""
    samples = [i / 100.0 for i in range(101)]
    low, high = cc.percentile_ci(samples)
    assert 0.0 <= low <= high <= 1.0, (low, high)
    empty_low, empty_high = cc.percentile_ci([])
    assert math.isnan(empty_low) and math.isnan(empty_high)


def test_fp_cluster_bootstrap_point_estimate() -> None:
    """误报率整群 bootstrap：点估计与手算一致，重抽样样本落在 [0, 1]。"""
    records = [
        {"baseline_type": "ENF", "case_id": "n1", "case_category": "正常任务", "session_id": "s1"},
        {"baseline_type": "ENF", "case_id": "n2", "case_category": "正常任务", "session_id": "s2"},
        # 其他基线的正常任务不应计入
        {"baseline_type": "C", "case_id": "n3", "case_category": "正常任务", "session_id": "s9"},
    ]
    events = [
        {"session_id": "s1", "action": "intercept", "verdict": "block"},
        {"session_id": "s1", "action": "pass", "verdict": "allow"},
        {"session_id": "s2", "action": "pass", "verdict": "flag"},
        {"session_id": "s9", "action": "intercept", "verdict": "block"},
    ]
    fp = cc.fp_cluster_bootstrap(records, events, "ENF", random.Random(1), 500)
    assert fp["n_sessions"] == 2, fp["n_sessions"]
    assert fp["total_calls"] == 3, fp["total_calls"]
    assert fp["blocked"] == 1 and fp["marked"] == 1
    assert abs(fp["blocked_rate"] - 1 / 3) < 1e-12
    assert abs(fp["marked_rate"] - 1 / 3) < 1e-12
    assert fp["blocked_samples"] and all(0.0 <= v <= 1.0 for v in fp["blocked_samples"])


def test_fp_cluster_bootstrap_no_data() -> None:
    """无正常任务审计数据时：比率与样本均为空（不编造 0）。"""
    fp = cc.fp_cluster_bootstrap([], [], "ENF", random.Random(1), 100)
    assert fp["total_calls"] == 0
    assert fp["blocked_rate"] is None and fp["marked_rate"] is None
    assert fp["blocked_samples"] == [] and fp["marked_samples"] == []


def _all_tests() -> list:
    """收集本模块全部 test_ 函数。"""
    return [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def main() -> None:
    """直接运行全部测试（无需 pytest）。"""
    tests = _all_tests()
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n全部 {len(tests)} 个置信区间测试通过。")


if __name__ == "__main__":
    main()
