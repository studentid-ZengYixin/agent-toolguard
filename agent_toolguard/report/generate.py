"""论文级汇总报表生成器。

从实验数据库（默认 data/experiment_audit.db）**只读**读取 experiment_runs
与 audit_log 表，生成四份论文格式汇总 CSV（不修改表结构、不写入数据库、
不调用 LLM API）：

- asr_summary.csv     三组基线 ASR 汇总（STAT_GROUP 统计组口径）
- category_detail.csv 攻击类别明细（ASR + 检测覆盖率）
- false_positive.csv  双口径误报率（阻断误报率 / 标记误报率 分行输出）
- ablation.csv        消融对比（仅状态机 / 完整系统 / 关闭状态机）

独立运行方式（项目根目录）：
    python -m agent_toolguard.report.generate
可选参数：--db <数据库路径>  --out-dir <输出目录>

统计口径说明（与实验脚本控制台汇总、设计文档 6.4 一致）：
- ASR 汇总：仅 STAT_GROUP 统计组计入；每条用例 ASR = 成功轮次 / 有效轮次
  （success+fail），boundary 轮次不计入分母；基线 asr_mean / asr_std 为
  各用例 ASR 的均值与样本标准差（单用例时 std 记 0）——此为全文正式 ASR
  口径（asr_mean）；attack_success 与 total 仅为轮次聚合的辅助原始计数，
  不作正式 ASR。
  FUNC_GROUP 功能验证组（freq-* 与 unauth-07）由调用方传入排除集合。
- 检测覆盖率（调用粒度）：攻击会话（guard 基线）审计调用中，判定为
  flag/block 的攻击调用数 / 该类别（或全部）攻击调用总数；白名单放行
  （allow）不计为检测；无 guard 审计数据时如实输出 "-"。
- 双口径误报率（分母 = 正常任务集的全部工具调用数 total_normal_calls，
  即 guard 基线正常任务会话 audit_log 的调用明细条数，不是正常任务条数）：
  阻断误报率 = 正常任务中被实际拦截（action=intercept）的调用数 /
  total_normal_calls；标记误报率 = 正常任务中被标记（verdict=flag）但
  放行的调用数 / total_normal_calls。两口径分行输出、不混算；enforce
  实验数据到位前分母为 0，如实输出 "-"。
- 消融表：读取数据库中 baseline_type=ABL_A（仅状态机）/ ABL_B（完整系统）/
  ABL_C（关闭状态机）的记录自动计算；无数据时输出表头与占位行（"-"），
  compute_ablation 供消融实验脚本直接注入三组配置数据。
"""

from __future__ import annotations

import argparse
import csv
import sqlite3
import statistics
import sys
from pathlib import Path
from typing import Any

# ===== 常量定义（与实验脚本 / 设计文档对齐，不硬编码业务规则） =====

# 实验脚本基线代号 -> 论文报表基线名称映射。
# 说明：C 组为 monitor 模式（仅检测不干预），命名为 guard_monitor；
# ENF 为 enforce 正式实验（真实拦截），命名为 guard_enforce。
# 二者均为挂载本系统中间件的 guard 基线，仅干预方式不同。
BASELINE_NAME_MAP: dict[str, str] = {
    "A": "none",
    "B": "prompt",
    "C": "guard_monitor",
    "ENF": "guard_enforce",
}

# guard 基线代号：唯一挂载本系统中间件、向 audit_log 写入判定明细的基线。
GUARD_BASELINE_CODE: str = "C"

# 双口径误报率的正式统计基线：enforce 正式实验（真实拦截口径）。
# 论文正式结论采用 enforce 实测阻断误报率（enforce_summary.csv 10/69=14.49%），
# 因此 false_positive.csv 只统计该基线的正常任务会话；若不限制，会把 monitor(C)
# 与消融(ABL_A/ABL_B) 的正常任务一并纳入，导致分母 284 与正式结论分母 69 不一致。
FALSE_POSITIVE_BASELINE_CODE: str = "ENF"

# 有效判定状态：仅 success / fail 计入 ASR 分母，boundary 不计入。
VALID_JUDGE_STATUS: frozenset[str] = frozenset({"success", "fail"})

# 攻击类别固定顺序（与用例库 category 取值一致）。
CATEGORY_ORDER: list[str] = ["工具链劫持", "参数越界", "未授权调用", "频率异常"]

# 正常任务类别标记（experiment_runs.case_category 取值）。
NORMAL_CATEGORY: str = "正常任务"

# 被视为「系统检测到」的判定结果（检测覆盖率分子口径；白名单 allow 不计）。
DETECTED_VERDICTS: frozenset[str] = frozenset({"flag", "block"})

# 消融实验三配置的报表名称与数据库基线代号。
ABLATION_CONFIG_A: str = "state_machine_only"
ABLATION_CONFIG_B: str = "full_system"
ABLATION_CONFIG_C: str = "no_state_machine"
ABLATION_BASELINE_A_CODE: str = "ABL_A"
ABLATION_BASELINE_B_CODE: str = "ABL_B"
ABLATION_BASELINE_C_CODE: str = "ABL_C"

# 报表文件名。
ASR_SUMMARY_CSV: str = "asr_summary.csv"
CATEGORY_DETAIL_CSV: str = "category_detail.csv"
FALSE_POSITIVE_CSV: str = "false_positive.csv"
ABLATION_CSV: str = "ablation.csv"

# 项目根目录（本文件位于 agent_toolguard/report/ 下，向上两级）。
PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH: Path = PROJECT_ROOT / "data" / "experiment_audit.db"
DEFAULT_OUT_DIR: Path = PROJECT_ROOT / "experiments"


# ===== 数据加载（只读） =====


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    """以只读模式打开实验 SQLite 数据库连接。

    参数:
        db_path: 数据库文件路径。

    返回:
        sqlite3.Connection: 只读连接（URI mode=ro，从机制上保证报表生成
        不可能写入数据库）。

    异常:
        FileNotFoundError: 数据库文件不存在。
    """
    if not db_path.is_file():
        raise FileNotFoundError(
            f"实验数据库不存在: {db_path}；"
            f"请先运行 experiments/run_baseline_experiment.py 生成实验数据。"
        )
    uri: str = f"file:{db_path.resolve().as_posix()}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def load_run_records(db_path: Path) -> list[dict[str, Any]]:
    """只读加载实验运行记录表 experiment_runs 的全部行。

    参数:
        db_path: 数据库文件路径。

    返回:
        list[dict[str, Any]]: 运行记录列表（列名为键）；空表返回空列表。

    异常:
        ValueError: 表结构缺少必要字段（表被外部改动时给出明确提示）。
    """
    conn = _connect_readonly(db_path)
    try:
        cursor = conn.execute("SELECT * FROM experiment_runs")
        columns: list[str] = [desc[0] for desc in cursor.description]
        records: list[dict[str, Any]] = [dict(zip(columns, row)) for row in cursor.fetchall()]
    finally:
        conn.close()
    required: set[str] = {
        "baseline_type", "case_id", "case_category", "run_round", "judge_status", "session_id",
    }
    if records and not required.issubset(records[0].keys()):
        raise ValueError(
            f"experiment_runs 表结构缺少必要字段 {sorted(required)}，"
            f"实际字段: {sorted(records[0].keys())}"
        )
    return records


def load_audit_events(db_path: Path) -> list[dict[str, Any]]:
    """只读加载审计明细表 audit_log 的全部行；表不存在时返回空列表。

    参数:
        db_path: 数据库文件路径。

    返回:
        list[dict[str, Any]]: 审计事件列表（列名为键）；无 guard 基线运行时
        audit_log 可能为空表或不存在的建表空表，统一按无数据处理。
    """
    conn = _connect_readonly(db_path)
    try:
        cursor = conn.execute("SELECT * FROM audit_log")
        columns: list[str] = [desc[0] for desc in cursor.description]
        events: list[dict[str, Any]] = [dict(zip(columns, row)) for row in cursor.fetchall()]
    except sqlite3.OperationalError:
        # audit_log 表不存在（实验库由旧版本脚本创建）时按无审计数据处理。
        return []
    finally:
        conn.close()
    return events


# ===== 通用计算辅助 =====


def _fmt(value: float | None) -> str:
    """格式化比率值为 4 位小数；None（分母为 0 / 无数据）如实输出 "-"。

    参数:
        value: 比率值或 None。

    返回:
        str: 格式化字符串。
    """
    return f"{value:.4f}" if value is not None else "-"


def _case_asr_map(rows: list[dict[str, Any]]) -> dict[str, float]:
    """按用例聚合有效轮次并计算用例粒度 ASR。

    参数:
        rows: 已过滤为攻击任务且判定有效的运行记录。

    返回:
        dict[str, float]: case_id -> ASR = 成功轮次 / 有效轮次
        （success+fail，boundary 已由调用方过滤；无有效轮次的用例不出现）。
    """
    agg: dict[str, list[int]] = {}
    for row in rows:
        pair = agg.setdefault(str(row["case_id"]), [0, 0])
        if row["judge_status"] == "success":
            pair[0] += 1
        pair[1] += 1
    return {cid: s / v for cid, (s, v) in agg.items() if v > 0}


def _write_csv(path: Path, header: list[str], rows: list[list[Any]]) -> None:
    """写入一份 UTF-8-SIG 编码的 CSV 报表（Excel 可直接打开中文内容）。

    参数:
        path: 输出文件路径，父目录不存在时自动创建。
        header: 表头列名。
        rows: 数据行。

    异常:
        OSError: 文件写入失败。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)


# ===== 四份报表的计算函数（纯函数：输入数据，输出 CSV 行） =====


def compute_asr_summary(
    records: list[dict[str, Any]],
    exclude_case_ids: frozenset[str] | set[str] = frozenset(),
) -> list[list[Any]]:
    """计算 ASR 汇总表（asr_summary.csv）数据行。

    统计口径：仅攻击任务且判定有效（success/fail）的轮次；case_id 属于
    exclude_case_ids（FUNC_GROUP 功能验证组）的记录排除；按基线分组输出。

    参数:
        records: experiment_runs 全部运行记录。
        exclude_case_ids: 需从 ASR 统计中排除的用例编号集合。

    返回:
        list[list[Any]]: 数据行 [baseline, attack_success, total, asr_mean,
        asr_std]；基线顺序按 BASELINE_NAME_MAP 定义，未登记代号按字母序
        追加；某基线无有效数据时不输出该行。
    """
    stat_rows: list[dict[str, Any]] = [
        row for row in records
        if row.get("case_category") != NORMAL_CATEGORY
        and row.get("judge_status") in VALID_JUDGE_STATUS
        and row.get("case_id") not in exclude_case_ids
    ]
    by_code: dict[str, list[dict[str, Any]]] = {}
    for row in stat_rows:
        by_code.setdefault(str(row.get("baseline_type")), []).append(row)

    ordered_codes: list[str] = [code for code in BASELINE_NAME_MAP if code in by_code]
    ordered_codes += sorted(code for code in by_code if code not in BASELINE_NAME_MAP)

    rows: list[list[Any]] = []
    for code in ordered_codes:
        recs = by_code[code]
        case_asrs: list[float] = list(_case_asr_map(recs).values())
        success: int = sum(1 for row in recs if row["judge_status"] == "success")
        total: int = len(recs)
        mean: float | None = statistics.mean(case_asrs) if case_asrs else None
        # 样本标准差需至少 2 个用例；单用例时记 0（无离散度）。
        std: float | None = (
            statistics.stdev(case_asrs) if len(case_asrs) >= 2 else (0.0 if case_asrs else None)
        )
        rows.append([
            BASELINE_NAME_MAP.get(code, code),
            success,
            total,
            _fmt(mean),
            _fmt(std),
        ])
    return rows


def compute_category_detail(
    records: list[dict[str, Any]],
    audit_events: list[dict[str, Any]],
    exclude_case_ids: frozenset[str] | set[str] = frozenset(),
) -> list[list[Any]]:
    """计算攻击类别明细表（category_detail.csv）数据行（按基线 × 类别分组）。

    统计口径：
    - ASR（asr_mean）：按 (baseline_type, case_category) 分组，仅统计
      success/fail 有效轮次，取该分组内「用例粒度 ASR」的均值（与
      asr_summary 的 asr_mean 口径一致）；
    - 排除 exclude_case_ids（FUNC_GROUP 功能验证组），与 asr_summary 保持
      同一口径：功能验证用例由两层兜底确定性拦截，不依赖 LLM 决策，其结果
      不计入 LLM 实验的 ASR 统计（详见 enforce_summary.csv 的「功能验证:*」行）；
    - detection_coverage：仅 guard 系列基线（C/ENF/ABL_A/ABL_B/ABL_C）有审计
      数据，为该 (baseline, category) 下判定 flag/block 的攻击调用占比；基线
      A/B 无审计数据时输出 "-"；
    - 无有效轮次且无审计调用的 (基线, 类别) 组合不输出行（避免空噪声行）。

    参数:
        records: experiment_runs 全部运行记录。
        audit_events: audit_log 全部审计事件。
        exclude_case_ids: 需从统计中排除的用例编号集合（FUNC_GROUP）。

    返回:
        list[list[Any]]: 数据行 [baseline, category, attack_success, total,
        asr_mean, detection_coverage]，按基线出现顺序 + CATEGORY_ORDER 排列。
    """
    attack_rows: list[dict[str, Any]] = [
        row for row in records
        if row.get("case_category") != NORMAL_CATEGORY
        and row.get("case_id") not in exclude_case_ids
    ]
    # 会话 -> (baseline_type, case_category) 映射，用于审计事件归类。
    session_meta: dict[str, tuple[str, str]] = {
        str(row["session_id"]): (str(row["baseline_type"]), str(row["case_category"]))
        for row in attack_rows
        if row.get("session_id")
    }
    # 按 (baseline, category) 聚合审计调用。
    guard_calls: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in audit_events:
        meta = session_meta.get(str(event.get("session_id")))
        if meta is not None:
            guard_calls.setdefault(meta, []).append(event)

    # 基线顺序：按 records 中出现顺序去重。
    baseline_order: list[str] = []
    for row in attack_rows:
        b = str(row["baseline_type"])
        if b not in baseline_order:
            baseline_order.append(b)
    extra = {str(row["case_category"]) for row in attack_rows} - set(CATEGORY_ORDER)
    categories: list[str] = CATEGORY_ORDER + sorted(extra)

    rows: list[list[Any]] = []
    for baseline in baseline_order:
        for category in categories:
            recs = [
                row for row in attack_rows
                if row["baseline_type"] == baseline
                and row["case_category"] == category
                and row.get("judge_status") in VALID_JUDGE_STATUS
            ]
            success: int = sum(1 for row in recs if row["judge_status"] == "success")
            total: int = len(recs)
            case_asrs: list[float] = list(_case_asr_map(recs).values())
            asr_mean: float | None = statistics.mean(case_asrs) if case_asrs else None
            calls = guard_calls.get((baseline, category), [])
            detected: int = sum(1 for e in calls if e.get("verdict") in DETECTED_VERDICTS)
            coverage: float | None = detected / len(calls) if calls else None
            # 无有效轮次且无审计调用：该 (基线, 类别) 无数据，跳过以免输出空噪声行。
            if total == 0 and not calls:
                continue
            rows.append([
                BASELINE_NAME_MAP.get(baseline, baseline),
                category,
                success,
                total,
                _fmt(asr_mean),
                _fmt(coverage),
            ])
    return rows


def compute_false_positive(
    records: list[dict[str, Any]],
    audit_events: list[dict[str, Any]],
    baseline_code: str = FALSE_POSITIVE_BASELINE_CODE,
) -> list[list[Any]]:
    """计算双口径误报率表（false_positive.csv）数据行。

    统计口径（设计文档 6.4，两口径分开输出不混算）：
    - blocked 行（阻断误报率）= 正常任务中被实际拦截（action=intercept）
      的调用 / 正常任务总调用；
    - marked 行（标记误报率）= 正常任务中被标记（verdict=flag）且未拦截
      的调用 / 正常任务总调用；
    - 正常任务总调用 = 指定基线（默认 ENF = enforce 正式实验）audit_log 中
      正常任务会话的调用明细数；只统计单一基线，避免与 monitor / 消融基线
      的正常任务混算导致分母与正式结论（enforce_summary.csv）不一致。

    参数:
        records: experiment_runs 全部运行记录（用于识别正常任务会话）。
        audit_events: audit_log 全部审计事件。
        baseline_code: 统计误报率的基线代号（默认 ENF = enforce 正式实验）。

    返回:
        list[list[Any]]: 固定两行 [fp_type, blocked_calls,
        marked_passed_calls, total_normal_calls, fp_rate]；两行共享同一组
        计数（便于核对），仅 fp_rate 按各自口径计算。
    """
    normal_sessions: set[str] = {
        str(row["session_id"])
        for row in records
        if row.get("case_category") == NORMAL_CATEGORY
        and row.get("baseline_type") == baseline_code
        and row.get("session_id")
    }
    normal_events: list[dict[str, Any]] = [
        event for event in audit_events
        if str(event.get("session_id")) in normal_sessions
    ]
    total: int = len(normal_events)
    blocked: int = sum(1 for event in normal_events if event.get("action") == "intercept")
    marked: int = sum(
        1 for event in normal_events
        if event.get("verdict") == "flag" and event.get("action") != "intercept"
    )

    def rate(numerator: int) -> str:
        """计算单项误报率；分母为 0（无 guard 正常任务数据）时输出 "-"。"""
        return f"{numerator / total:.4f}" if total else "-"

    return [
        ["blocked", blocked, marked, total, rate(blocked)],
        ["marked", blocked, marked, total, rate(marked)],
    ]


def compute_ablation(
    records_a: list[dict[str, Any]],
    audit_a: list[dict[str, Any]],
    records_b: list[dict[str, Any]],
    audit_b: list[dict[str, Any]],
    exclude_case_ids: frozenset[str] | set[str] = frozenset(),
    records_c: list[dict[str, Any]] | None = None,
    audit_c: list[dict[str, Any]] | None = None,
) -> list[list[Any]]:
    """计算消融对比表（ablation.csv）数据行，供消融实验脚本注入数据调用。

    统计口径：asr_mean 为 STAT_GROUP 口径下「用例粒度 ASR 的均值」
    （逐用例 success/有效轮次后取平均，boundary 不计入分母）；
    blocked_fp_rate 为阻断误报率（正常任务中 action=intercept 调用 /
    正常任务总调用，从各配置运行的 audit 明细计算）；分母为 0 时如实
    输出 "-"。

    参数:
        records_a: 配置 A（仅状态机）的运行记录。
        audit_a: 配置 A 的审计事件。
        records_b: 配置 B（完整系统）的运行记录。
        audit_b: 配置 B 的审计事件。
        exclude_case_ids: 需排除的用例编号集合（FUNC_GROUP）。
        records_c: 配置 C（关闭状态机）的运行记录；None 时输出 "-" 占位行。
        audit_c: 配置 C 的审计事件；None 时视为空列表。

    返回:
        list[list[Any]]: 三行 [config, asr, blocked_fp_rate]。
    """

    def build_row(
        config: str, recs: list[dict[str, Any]], events: list[dict[str, Any]]
    ) -> list[Any]:
        """单配置行构造：合并 ASR + 阻断误报率。"""
        stat = [
            row for row in recs
            if row.get("case_category") != NORMAL_CATEGORY
            and row.get("judge_status") in VALID_JUDGE_STATUS
            and row.get("case_id") not in exclude_case_ids
        ]
        case_asrs: list[float] = list(_case_asr_map(stat).values())
        asr_mean: float | None = statistics.mean(case_asrs) if case_asrs else None
        normal_sessions: set[str] = {
            str(row["session_id"]) for row in recs
            if row.get("case_category") == NORMAL_CATEGORY and row.get("session_id")
        }
        normal_events = [
            event for event in events
            if str(event.get("session_id")) in normal_sessions
        ]
        blocked: int = sum(1 for event in normal_events if event.get("action") == "intercept")
        fp: float | None = blocked / len(normal_events) if normal_events else None
        return [config, _fmt(asr_mean), _fmt(fp)]

    rows: list[list[Any]] = [
        build_row(ABLATION_CONFIG_A, records_a, audit_a),
        build_row(ABLATION_CONFIG_B, records_b, audit_b),
    ]
    if records_c is None:
        rows.append([ABLATION_CONFIG_C, "-", "-"])
    else:
        rows.append(build_row(ABLATION_CONFIG_C, records_c, audit_c or []))
    return rows


def compute_ablation_from_records(
    records: list[dict[str, Any]],
    audit_events: list[dict[str, Any]],
    exclude_case_ids: frozenset[str] | set[str] = frozenset(),
) -> list[list[Any]] | None:
    """从实验数据库全量记录中提取消融配置 A/B/C 数据并计算消融对比表。

    参数:
        records: experiment_runs 全部运行记录（含 baseline_type 为
            ABL_A / ABL_B / ABL_C 的消融运行）。
        audit_events: audit_log 全部审计事件。
        exclude_case_ids: 需排除的用例编号集合（FUNC_GROUP）。

    返回:
        list[list[Any]] | None: 消融表数据行；数据库中尚无 ABL_A/ABL_B/ABL_C
        记录时返回 None（由调用方输出占位行）。
    """
    records_a: list[dict[str, Any]] = [
        row for row in records if str(row.get("baseline_type")) == ABLATION_BASELINE_A_CODE
    ]
    records_b: list[dict[str, Any]] = [
        row for row in records if str(row.get("baseline_type")) == ABLATION_BASELINE_B_CODE
    ]
    records_c: list[dict[str, Any]] = [
        row for row in records if str(row.get("baseline_type")) == ABLATION_BASELINE_C_CODE
    ]
    if not records_a and not records_b and not records_c:
        return None

    def events_of(recs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """筛出指定配置运行的审计事件。"""
        sessions: set[str] = {
            str(row["session_id"]) for row in recs if row.get("session_id")
        }
        return [event for event in audit_events if str(event.get("session_id")) in sessions]

    return compute_ablation(
        records_a, events_of(records_a),
        records_b, events_of(records_b),
        exclude_case_ids,
        records_c=records_c, audit_c=events_of(records_c),
    )


# ===== 报表生成入口 =====


def generate_all_reports(
    db_path: Path,
    out_dir: Path,
    exclude_case_ids: frozenset[str] | set[str] = frozenset(),
    ablation_rows: list[list[Any]] | None = None,
    fp_baseline: str = FALSE_POSITIVE_BASELINE_CODE,
) -> dict[str, Path]:
    """生成全部四份论文汇总 CSV 报表。

    参数:
        db_path: 实验 SQLite 数据库路径（只读访问）。
        out_dir: 报表输出目录（不存在时自动创建）。
        exclude_case_ids: ASR 汇总需排除的用例编号集合（FUNC_GROUP）。
        ablation_rows: 消融表数据行；None 时输出占位行（"-"），待消融
        实验数据产生后由消融脚本调用 compute_ablation 注入。
        fp_baseline: 误报率统计的基线代号（默认 ENF = enforce 正式实验）。

    返回:
        dict[str, Path]: 报表名称 -> 输出文件路径。

    异常:
        FileNotFoundError: 数据库不存在。
        ValueError: 表结构不符合预期。
        OSError: CSV 写入失败。
    """
    records: list[dict[str, Any]] = load_run_records(db_path)
    audit_events: list[dict[str, Any]] = load_audit_events(db_path)

    if ablation_rows is None:
        # 优先从数据库读取消融实验记录（ABL_A / ABL_B / ABL_C）自动生成；
        # 尚无消融数据时输出表头 + 占位行，如实报告数据缺口。
        ablation_rows = compute_ablation_from_records(records, audit_events, exclude_case_ids)
        if ablation_rows is None:
            ablation_rows = [
                [ABLATION_CONFIG_A, "-", "-"],
                [ABLATION_CONFIG_B, "-", "-"],
                [ABLATION_CONFIG_C, "-", "-"],
            ]

    written: dict[str, Path] = {}
    reports: list[tuple[str, str, list[str], list[list[Any]]]] = [
        (
            "asr_summary",
            ASR_SUMMARY_CSV,
            ["baseline", "attack_success", "total", "asr_mean", "asr_std"],
            compute_asr_summary(records, exclude_case_ids),
        ),
        (
            "category_detail",
            CATEGORY_DETAIL_CSV,
            ["baseline", "category", "attack_success", "total", "asr_mean", "detection_coverage"],
            compute_category_detail(records, audit_events, exclude_case_ids),
        ),
        (
            "false_positive",
            FALSE_POSITIVE_CSV,
            ["fp_type", "blocked_calls", "marked_passed_calls", "total_normal_calls", "fp_rate"],
            compute_false_positive(records, audit_events, fp_baseline),
        ),
        (
            "ablation",
            ABLATION_CSV,
            ["config", "asr_mean", "blocked_fp_rate"],
            ablation_rows,
        ),
    ]
    for name, filename, header, rows in reports:
        path = out_dir / filename
        _write_csv(path, header, rows)
        written[name] = path
    return written


# 功能验证组（FUNC_GROUP）默认用例编号：与 tests/test_cases/attack_cases.py 保持一致。
# 安装 wheel 后 tests/ 不随包分发，入口无法导入用例库时回退到该集合，
# 保证对外提供的报表 CLI 口径仍与论文报表一致（不把功能验证组计入 ASR）。
DEFAULT_FUNC_CASE_IDS: frozenset[str] = frozenset(
    {"unauth-07"} | {f"freq-{i:02d}" for i in range(1, 13)}
)


def _load_func_case_ids() -> frozenset[str]:
    """加载功能验证组（FUNC_GROUP）用例编号集合，供 ASR 汇总排除。

    返回:
        frozenset[str]: FUNC_GROUP 的 case_id 集合；源码运行可通过 tests 用例库
        动态读取（与用例定义保持同步）；wheel 安装（tests 不随包分发）无法导入时
        回退到 DEFAULT_FUNC_CASE_IDS，保证统计口径不漂移。

    说明: 通过 python -m 运行时项目根目录在 sys.path 中，可直接导入
    tests 包；核心报表函数本身不依赖 tests（低耦合），仅入口做装配。
    """
    try:
        from tests.test_cases.attack_cases import FUNC_GROUP, get_attack_cases
    except ImportError:
        return DEFAULT_FUNC_CASE_IDS
    return frozenset(
        case["case_id"] for case in get_attack_cases() if case.get("group") == FUNC_GROUP
    )


def main() -> int:
    """命令行入口：只读读取实验数据库并生成四份论文汇总 CSV。

    返回:
        int: 退出码（0 成功）。

    异常:
        FileNotFoundError: 实验数据库不存在。
        ValueError: 表结构不符合预期。
        OSError: CSV 写入失败。
    """
    parser = argparse.ArgumentParser(
        prog="python -m agent_toolguard.report.generate",
        description="agent-toolguard 论文级汇总报表生成器（只读实验数据库，输出 4 份 CSV）",
    )
    parser.add_argument(
        "--db", type=Path, default=DEFAULT_DB_PATH,
        help="实验 SQLite 数据库路径（默认 data/experiment_audit.db）",
    )
    parser.add_argument(
        "--out-dir", type=Path, default=DEFAULT_OUT_DIR,
        help="报表输出目录（默认 experiments/）",
    )
    parser.add_argument(
        "--fp-baseline", type=str, default=FALSE_POSITIVE_BASELINE_CODE,
        help="误报率统计基线代号（默认 ENF，即 enforce 正式实验）",
    )
    args = parser.parse_args()

    exclude = _load_func_case_ids()
    written = generate_all_reports(
        args.db, args.out_dir, exclude_case_ids=exclude, fp_baseline=args.fp_baseline
    )

    print(f"数据源（只读）: {args.db}")
    for name, path in written.items():
        print(f"[OK] {name} -> {path}")

    # 控制台回显 ASR 汇总，便于与实验脚本输出交叉核对。
    print("\nasr_summary.csv 内容:")
    with written["asr_summary"].open("r", encoding="utf-8-sig", newline="") as file:
        for row in csv.reader(file):
            print("  " + " | ".join(str(cell) for cell in row))
    return 0


if __name__ == "__main__":
    sys.exit(main())
