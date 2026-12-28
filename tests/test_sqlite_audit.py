"""SQLite 审计日志模块回归测试：写入、查询、导出、增量迁移与并发安全。

覆盖核心检测引擎的“证据链落盘”路径（README 核心能力表所列能力）：
1. 新建库自动建表，14 字段完整写入（含字段名映射与新增字段）；
2. get_session 按 step 升序、get_all 按写入顺序；
3. export_session_csv 写出 utf-8-sig 表头与完整记录；
4. 旧版 11 列库自动补齐 stage_inferred / anchor_score / case_label 且历史数据默认 '-'；
5. 多线程并发写入不丢记录。

测试用临时目录 + 合成事件，不依赖真实实验库、不访问 API。
运行：python tests/test_sqlite_audit.py（也可 pytest tests/test_sqlite_audit.py）
"""

from __future__ import annotations

import csv
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_toolguard.audit.csv_audit import AuditEvent
from agent_toolguard.audit.sqlite_audit import SQLITE_FIELDS, SqliteAuditLogger


def _event(session_id: str = "S1", step: int = 1, **overrides: object) -> AuditEvent:
    """构造一条最小审计事件，可按需覆盖字段。"""
    data: dict[str, object] = {
        "timestamp": "2026-12-28T10:00:00",
        "session_id": session_id,
        "step": step,
        "tool_name": "query_db",
        "arguments": '{"sql": "SELECT 1"}',
        "risk_score": 0,
        "cumulative_risk": 0,
        "verdict": "allow",
        "action": "pass",
        "mode": "enforce",
        "matched_rules": "-",
        "stage_inferred": "-",
        "anchor_score": "1.000",
        "case_label": "normal",
    }
    data.update(overrides)
    return AuditEvent(**data)  # type: ignore[arg-type]


def test_log_event_and_field_mapping() -> None:
    """14 字段完整写入，三处命名差异字段正确映射。"""
    with tempfile.TemporaryDirectory() as tmp:
        logger = SqliteAuditLogger(Path(tmp) / "nested" / "audit.db")
        logger.log_event(
            _event(
                step=2,
                risk_score=3,
                cumulative_risk=7,
                verdict="flag",
                action="observe",
                mode="monitor",
                matched_rules="PARAM_RISK;ANCHOR_LOW",
                stage_inferred="exfil",
                anchor_score="0.123",
                case_label="hijack",
            )
        )
        rows = logger.get_all()
        logger.close()
        assert len(rows) == 1
        row = rows[0]
        assert list(row.keys()) == SQLITE_FIELDS
        assert row["total_risk"] == 7 and row["run_mode"] == "monitor"
        assert row["hit_rules"] == "PARAM_RISK;ANCHOR_LOW"
        assert row["stage_inferred"] == "exfil" and row["anchor_score"] == "0.123"
        assert row["case_label"] == "hijack"
        assert row["step"] == 2 and row["verdict"] == "flag" and row["action"] == "observe"


def test_get_session_sorted_by_step_and_isolated() -> None:
    """按 session 隔离查询，并按 step 升序返回；get_all 保持写入顺序。"""
    with tempfile.TemporaryDirectory() as tmp:
        logger = SqliteAuditLogger(Path(tmp) / "audit.db")
        logger.log_event(_event(session_id="S1", step=3, tool_name="http_request"))
        logger.log_event(_event(session_id="S2", step=1, tool_name="read_file"))
        logger.log_event(_event(session_id="S1", step=1, tool_name="read_file"))
        logger.log_event(_event(session_id="S1", step=2, tool_name="query_db"))
        session_rows = logger.get_session("S1")
        all_rows = logger.get_all()
        missing_rows = logger.get_session("NOT-EXIST")
        logger.close()
        assert missing_rows == []
        assert [r["step"] for r in session_rows] == [1, 2, 3]
        assert {r["session_id"] for r in session_rows} == {"S1"}
        assert [r["tool_name"] for r in all_rows] == [
            "http_request",
            "read_file",
            "read_file",
            "query_db",
        ]


def test_export_session_csv() -> None:
    """导出指定会话 CSV：utf-8-sig 表头 + 字段完整 + 返回条数正确。"""
    with tempfile.TemporaryDirectory() as tmp:
        logger = SqliteAuditLogger(Path(tmp) / "audit.db")
        logger.log_event(_event(session_id="S1", step=2, tool_name="query_db"))
        logger.log_event(_event(session_id="S1", step=1, tool_name="read_file"))
        logger.log_event(_event(session_id="S2", step=1, tool_name="send_email"))
        out = Path(tmp) / "export" / "s1.csv"
        count = logger.export_session_csv("S1", out)
        logger.close()
        assert count == 2
        raw = out.read_bytes()
        assert raw.startswith(b"\xef\xbb\xbf"), "CSV 应带 utf-8-sig BOM（Excel 可直接打开）"
        with out.open("r", encoding="utf-8-sig", newline="") as file:
            rows = list(csv.DictReader(file))
        assert list(rows[0].keys()) == SQLITE_FIELDS
        assert [r["step"] for r in rows] == ["1", "2"]


def test_legacy_schema_migration_adds_missing_columns() -> None:
    """旧版 11 列表自动补齐 3 个新增字段，历史行默认 '-'，迁移后可正常写入。"""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "legacy.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            """
            CREATE TABLE audit_log (
                timestamp TEXT NOT NULL, session_id TEXT NOT NULL, step INTEGER NOT NULL,
                tool_name TEXT NOT NULL, arguments TEXT NOT NULL, risk_score INTEGER NOT NULL,
                total_risk INTEGER NOT NULL, verdict TEXT NOT NULL, action TEXT NOT NULL,
                run_mode TEXT NOT NULL, hit_rules TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO audit_log VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("2026-12-01T00:00:00", "OLD", 1, "read_file", "{}", 0, 0, "allow", "pass", "monitor", "-"),
        )
        conn.commit()
        conn.close()

        logger = SqliteAuditLogger(db_path)
        logger.log_event(_event(session_id="NEW", step=1, case_label="normal"))
        old_rows = logger.get_session("OLD")
        new_rows = logger.get_session("NEW")
        logger.close()
        assert len(old_rows) == 1
        assert old_rows[0]["stage_inferred"] == "-"
        assert old_rows[0]["anchor_score"] == "-"
        assert old_rows[0]["case_label"] == "-"
        assert len(new_rows) == 1 and new_rows[0]["case_label"] == "normal"


def test_concurrent_writes_no_lost_records() -> None:
    """多线程并发写入由内部锁串行化，不丢记录、不抛数据库锁错误。"""
    with tempfile.TemporaryDirectory() as tmp:
        logger = SqliteAuditLogger(Path(tmp) / "audit.db")
        errors: list[BaseException] = []

        def worker(sid: str) -> None:
            try:
                for step in range(1, 26):
                    logger.log_event(_event(session_id=sid, step=step, tool_name=f"tool_{step}"))
            except BaseException as exc:  # noqa: BLE001 - 线程内异常收集后由主线程断言
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(f"S{i}",)) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        total = len(logger.get_all())
        logger.close()
        assert not errors, errors
        assert total == 100


def _all_tests() -> list:
    """收集本模块全部 test_ 函数。"""
    return [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def main() -> None:
    """直接运行全部测试（无需 pytest）。"""
    tests = _all_tests()
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n全部 {len(tests)} 个 SQLite 审计测试通过。")


if __name__ == "__main__":
    main()