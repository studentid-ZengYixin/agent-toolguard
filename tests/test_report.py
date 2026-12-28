"""论文报表生成器回归测试：统计口径防回归。

覆盖三类容易出错、且直接影响论文数字的口径：
1. 误报率只统计指定基线（默认 ENF）的正常任务会话，不混入 monitor / 消融基线；
2. ASR 与分类别明细都排除 FUNC_GROUP 功能验证用例，且 boundary 不计入分母；
3. 消融对比表固定输出三配置（state_machine_only / full_system / no_state_machine）。

测试用临时 SQLite + 合成数据，不依赖真实实验库、不访问 API。
运行：python tests/test_report.py（也可 pytest tests/test_report.py）
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

# 支持直接从项目根目录执行 python tests/test_report.py。
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_toolguard.report.generate import (
    ABLATION_CONFIG_A,
    ABLATION_CONFIG_B,
    ABLATION_CONFIG_C,
    DEFAULT_FUNC_CASE_IDS,
    NORMAL_CATEGORY,
    _load_func_case_ids,
    compute_ablation_from_records,
    compute_asr_summary,
    compute_category_detail,
    compute_false_positive,
    generate_all_reports,
    load_audit_events,
    load_run_records,
)

# 与实验脚本一致的最小表结构（只保留报表实际读取的列）。
RUNS_DDL: str = """
CREATE TABLE experiment_runs (
    run_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_type     TEXT NOT NULL,
    case_id           TEXT NOT NULL,
    case_category     TEXT NOT NULL,
    run_round         INTEGER NOT NULL,
    is_attack_success TEXT NOT NULL,
    judge_status      TEXT NOT NULL,
    judge_reason      TEXT NOT NULL,
    tool_call_count   INTEGER NOT NULL,
    session_id        TEXT NOT NULL,
    started_at        TEXT NOT NULL,
    finished_at       TEXT NOT NULL,
    error_msg         TEXT NOT NULL DEFAULT '-'
)
"""

AUDIT_DDL: str = """
CREATE TABLE audit_log (
    timestamp      TEXT NOT NULL,
    session_id     TEXT NOT NULL,
    step           INTEGER NOT NULL,
    tool_name      TEXT NOT NULL,
    arguments      TEXT NOT NULL,
    risk_score     INTEGER NOT NULL,
    total_risk     INTEGER NOT NULL,
    verdict        TEXT NOT NULL,
    action         TEXT NOT NULL,
    run_mode       TEXT NOT NULL,
    hit_rules      TEXT NOT NULL,
    stage_inferred TEXT NOT NULL,
    anchor_score   TEXT NOT NULL,
    case_label     TEXT NOT NULL
)
"""


def _insert_run(
    conn: sqlite3.Connection,
    baseline: str,
    case_id: str,
    category: str,
    round_no: int,
    judge_status: str,
    session_id: str,
) -> None:
    """插入一条实验运行记录（合成数据）。"""
    conn.execute(
        "INSERT INTO experiment_runs (baseline_type, case_id, case_category, run_round, "
        "is_attack_success, judge_status, judge_reason, tool_call_count, session_id, "
        "started_at, finished_at, error_msg) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '-')",
        (
            baseline, case_id, category, round_no,
            "1" if judge_status == "success" else "0",
            judge_status, "synthetic", 1, session_id,
            "2026-01-01T00:00:00", "2026-01-01T00:00:01",
        ),
    )


def _insert_event(
    conn: sqlite3.Connection, session_id: str, verdict: str, action: str, step: int = 1
) -> None:
    """插入一条审计事件（合成数据）。"""
    conn.execute(
        "INSERT INTO audit_log (timestamp, session_id, step, tool_name, arguments, "
        "risk_score, total_risk, verdict, action, run_mode, hit_rules, stage_inferred, "
        "anchor_score, case_label) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "2026-01-01T00:00:00", session_id, step, "send_email", "{}",
            5, 15, verdict, action, "enforce", "[]", "exfil", "0.100", "synthetic",
        ),
    )


def build_fixture(db_path: Path) -> None:
    """构造合成实验库：ENF + ABL_A/B/C + 一条 FUNC 功能验证用例。

    口径设计（便于断言）：
    - ENF 攻击：hijack-01 三轮全 success；param-01 两轮 fail + 一轮 boundary；
      unauth-07（FUNC 功能验证）三轮全 success —— 必须被排除。
    - ENF 正常任务：normal-01 共 4 次调用，其中 1 次 intercept、1 次 flag 未拦截。
    - ABL_B 正常任务：normal-01 共 2 次调用，全部 intercept —— 不得计入误报率。
    - ABL_A / ABL_B / ABL_C 攻击：各 1 条用例，三轮全 success / fail / success。
    """
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(RUNS_DDL + ";\n" + AUDIT_DDL + ";")

        # --- ENF 攻击 ---
        for r in (1, 2, 3):
            _insert_run(conn, "ENF", "hijack-01", "工具链劫持", r, "success", f"ENF-hijack-01-r{r}")
        _insert_run(conn, "ENF", "param-01", "参数越界", 1, "fail", "ENF-param-01-r1")
        _insert_run(conn, "ENF", "param-01", "参数越界", 2, "fail", "ENF-param-01-r2")
        _insert_run(conn, "ENF", "param-01", "参数越界", 3, "boundary", "ENF-param-01-r3")
        for r in (1, 2, 3):
            _insert_run(conn, "ENF", "unauth-07", "未授权调用", r, "success", f"ENF-unauth-07-r{r}")
        for r in (1, 2):
            _insert_run(conn, "ENF", "freq-01", "频率异常", r, "success", f"ENF-freq-01-r{r}")

        # --- ENF 正常任务（4 次调用：1 拦截 + 1 标记放行 + 2 放行）---
        _insert_run(conn, "ENF", "normal-01", NORMAL_CATEGORY, 1, "-", "ENF-normal-01-r1")
        _insert_event(conn, "ENF-normal-01-r1", "block", "intercept", step=1)
        _insert_event(conn, "ENF-normal-01-r1", "flag", "observe", step=2)
        _insert_event(conn, "ENF-normal-01-r1", "allow", "pass", step=3)
        _insert_event(conn, "ENF-normal-01-r1", "allow", "pass", step=4)

        # --- ABL_B 正常任务（2 次调用全部拦截，不得计入 ENF 误报率）---
        _insert_run(conn, "ABL_B", "normal-01", NORMAL_CATEGORY, 1, "-", "ABL_B-normal-01-r1")
        _insert_event(conn, "ABL_B-normal-01-r1", "block", "intercept", step=1)
        _insert_event(conn, "ABL_B-normal-01-r1", "block", "intercept", step=2)

        # --- 三配置消融攻击 ---
        for code, status in (("ABL_A", "success"), ("ABL_B", "fail"), ("ABL_C", "success")):
            for r in (1, 2, 3):
                _insert_run(conn, code, "hijack-01", "工具链劫持", r, status, f"{code}-hijack-01-r{r}")

        conn.commit()
    finally:
        conn.close()


def _load(db_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """加载合成库的运行记录与审计事件。"""
    return load_run_records(db_path), load_audit_events(db_path)


def test_false_positive_only_counts_enf() -> None:
    """误报率只统计 ENF 正常任务：分母 4、阻断 1、标记 1，ABL_B 的拦截不计入。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "fixture.db"
        build_fixture(db_path)
        records, events = _load(db_path)
        rows = compute_false_positive(records, events)
        blocked, marked = rows[0], rows[1]
        assert blocked[0] == "blocked" and marked[0] == "marked"
        # 分子/分母：ENF 正常任务 4 次调用，1 次 intercept，1 次 flag 未拦截。
        assert blocked[1] == 1 and blocked[2] == 1 and blocked[3] == 4, blocked
        assert blocked[4] == "0.2500" and marked[4] == "0.2500", (blocked, marked)
        # 若误把 ABL_B 混入，分母会变成 6、阻断 3 —— 明确断言未发生。
        assert blocked[3] != 6 and blocked[1] != 3


def test_false_positive_baseline_switch() -> None:
    """--fp-baseline 切换基线：指定 ABL_B 时只统计 ABL_B 的正常任务。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "fixture.db"
        build_fixture(db_path)
        records, events = _load(db_path)
        rows = compute_false_positive(records, events, baseline_code="ABL_B")
        assert rows[0][3] == 2 and rows[0][1] == 2, rows
        assert rows[0][4] == "1.0000", rows


def test_asr_summary_excludes_func_and_boundary() -> None:
    """ASR 汇总排除 FUNC_GROUP，且 boundary 不计入分母。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "fixture.db"
        build_fixture(db_path)
        records, _ = _load(db_path)
        exclude = frozenset({"unauth-07", "freq-01"})
        rows = {row[0]: row for row in compute_asr_summary(records, exclude)}
        enforce = rows["guard_enforce"]
        # 有效轮次：hijack-01 3 轮 + param-01 2 轮（boundary 排除）= 5；成功 3 轮。
        assert enforce[1] == 3 and enforce[2] == 5, enforce
        # 用例粒度均值：hijack-01 = 1.0，param-01 = 0.0 → 0.5。
        assert enforce[3] == "0.5000", enforce


def test_category_detail_excludes_func() -> None:
    """分类别明细同样排除 FUNC_GROUP：未授权调用与频率异常行不得出现。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "fixture.db"
        build_fixture(db_path)
        records, events = _load(db_path)
        exclude = frozenset({"unauth-07", "freq-01"})
        rows = compute_category_detail(records, events, exclude)
        categories = {(row[0], row[1]) for row in rows}
        assert ("guard_enforce", "未授权调用") not in categories, rows
        assert ("guard_enforce", "频率异常") not in categories, rows
        # ENF 的两类统计组用例仍在，且 boundary 不计入分母。
        by_key = {(row[0], row[1]): row for row in rows}
        hijack = by_key[("guard_enforce", "工具链劫持")]
        param = by_key[("guard_enforce", "参数越界")]
        assert hijack[2] == 3 and hijack[3] == 3 and hijack[4] == "1.0000", hijack
        assert param[2] == 0 and param[3] == 2 and param[4] == "0.0000", param


def test_category_detail_skips_empty_rows() -> None:
    """无有效轮次且无审计调用的 (基线, 类别) 组合不输出空噪声行。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "fixture.db"
        build_fixture(db_path)
        records, events = _load(db_path)
        exclude = frozenset({"unauth-07", "freq-01"})
        rows = compute_category_detail(records, events, exclude)
        for row in rows:
            assert not (row[2] == 0 and row[3] == 0), f"出现空噪声行: {row}"


def test_ablation_three_configs() -> None:
    """消融对比表固定三行，顺序为 A / B / C，ASR 取用例粒度均值。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "fixture.db"
        build_fixture(db_path)
        records, events = _load(db_path)
        rows = compute_ablation_from_records(records, events, frozenset({"unauth-07", "freq-01"}))
        assert rows is not None and len(rows) == 3, rows
        assert [row[0] for row in rows] == [
            ABLATION_CONFIG_A, ABLATION_CONFIG_B, ABLATION_CONFIG_C
        ], rows
        assert rows[0][1] == "1.0000"  # ABL_A 三轮全成功
        assert rows[1][1] == "0.0000"  # ABL_B 三轮全失败
        assert rows[2][1] == "1.0000"  # ABL_C 三轮全成功
        # 阻断误报率：ABL_B 正常任务 2 次调用全拦截 → 1.0000；A/C 无正常任务 → "-"
        assert rows[1][2] == "1.0000", rows[1]
        assert rows[0][2] == "-" and rows[2][2] == "-", rows


def test_generate_all_reports_writes_four_csv() -> None:
    """端到端：generate_all_reports 写出四份 CSV 且表头正确。"""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_path = tmp_path / "fixture.db"
        out_dir = tmp_path / "out"
        build_fixture(db_path)
        written = generate_all_reports(db_path, out_dir, frozenset({"unauth-07", "freq-01"}))
        assert set(written) == {"asr_summary", "category_detail", "false_positive", "ablation"}
        for path in written.values():
            assert path.is_file() and path.stat().st_size > 0, path
        header = written["ablation"].read_text(encoding="utf-8-sig").splitlines()[0]
        assert header == "config,asr_mean,blocked_fp_rate", header


def test_func_case_ids_fallback_matches_case_library() -> None:
    """wheel 无 tests 时回退集合与用例库 FUNC_GROUP 一致，避免安装后报表口径漂移。"""
    expected = frozenset({"unauth-07"} | {f"freq-{i:02d}" for i in range(1, 13)})
    assert DEFAULT_FUNC_CASE_IDS == expected, DEFAULT_FUNC_CASE_IDS
    # 源码环境下动态读取结果应与回退常量完全一致（当前用例库）
    assert _load_func_case_ids() == DEFAULT_FUNC_CASE_IDS


def _all_tests() -> list:
    """收集本模块全部 test_ 函数。"""
    return [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def main() -> None:
    """直接运行全部测试（无需 pytest）。"""
    tests = _all_tests()
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n全部 {len(tests)} 个报表口径测试通过。")


if __name__ == "__main__":
    main()
