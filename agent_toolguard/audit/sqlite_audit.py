"""基于 SQLite 的结构化审计日志模块（主存储）。

设计意图：
- 零运维存储（Python 标准库 sqlite3），程序启动自动建表；支持按 session
  查询完整调用链与导出 CSV，为后续报表与实验统计提供数据底座。
- 字段在 CSV 审计 11 列基础上增加 stage_inferred（状态机阶段）与
  anchor_score（锚点相似度），完整覆盖核心检测引擎的判定证据链。
- 原 csv_audit.py 保留为可选开关，二者实现相同的 log_event 接口，
  中间件按 sinks 列表统一写入，互不耦合。
"""

import csv
import sqlite3
import threading
from pathlib import Path

from agent_toolguard.audit.csv_audit import AuditEvent

# SQLite 审计表字段（含 stage_inferred、anchor_score 与 case_label）。
SQLITE_FIELDS: list[str] = [
    "timestamp",
    "session_id",
    "step",
    "tool_name",
    "arguments",
    "risk_score",
    "total_risk",
    "verdict",
    "action",
    "run_mode",
    "hit_rules",
    "stage_inferred",
    "anchor_score",
    "case_label",
]


# SQLite 字段名到 AuditEvent 属性名的反查映射（语义相同，命名不同）。
SQLITE_FIELD_TO_EVENT_ATTR: dict[str, str] = {
    "total_risk": "cumulative_risk",
    "run_mode": "mode",
    "hit_rules": "matched_rules",
}


class SqliteAuditLogger:
    """将审计事件写入 SQLite 数据库，并提供查询与 CSV 导出接口。"""

    def __init__(self, db_path: str | Path) -> None:
        """初始化审计日志器并确保数据表存在。

        参数:
            db_path: SQLite 数据库文件路径（如 data/audit.db），父目录不存在
                时自动创建。

        异常:
            sqlite3.Error: 数据库连接或建表失败。
        """
        self.db_path: Path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # LangGraph 工具节点在工作线程中执行中间件，连接必须允许跨线程使用；
        # 写入串行化由 _lock 保证（check_same_thread=False 时必须自加锁）。
        self._lock: threading.Lock = threading.Lock()
        self._conn: sqlite3.Connection = sqlite3.connect(
            str(self.db_path), check_same_thread=False
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                timestamp     TEXT NOT NULL,
                session_id    TEXT NOT NULL,
                step          INTEGER NOT NULL,
                tool_name     TEXT NOT NULL,
                arguments     TEXT NOT NULL,
                risk_score    INTEGER NOT NULL,
                total_risk    INTEGER NOT NULL,
                verdict       TEXT NOT NULL,
                action        TEXT NOT NULL,
                run_mode      TEXT NOT NULL,
                hit_rules     TEXT NOT NULL,
                stage_inferred TEXT NOT NULL DEFAULT '-',
                anchor_score  TEXT NOT NULL DEFAULT '-',
                case_label    TEXT NOT NULL DEFAULT '-'
            )
            """
        )
        # 存量库迁移：旧表缺少后续新增列（stage_inferred / anchor_score /
        # case_label）时逐个 ALTER 补列，已有数据自动回填默认值 '-'，保证
        # 历史库直接可用。
        existing_columns: set[str] = {
            row[1] for row in self._conn.execute("PRAGMA table_info(audit_log)").fetchall()
        }
        for column in ("stage_inferred", "anchor_score", "case_label"):
            if column not in existing_columns:
                self._conn.execute(
                    f"ALTER TABLE audit_log ADD COLUMN {column} TEXT NOT NULL DEFAULT '-'"
                )
        self._conn.commit()

    def log_event(self, event: AuditEvent) -> None:
        """写入一条审计事件。

        参数:
            event: 待记录的审计事件（CSV 版 AuditEvent 复用，含新增字段）。

        返回:
            None: 写入成功并提交事务。

        异常:
            sqlite3.Error: 数据库写入失败。
        """
        # AuditEvent 属性名与 SQLite 字段名存在三处命名差异，按反查映射读取。
        row = [
            getattr(event, SQLITE_FIELD_TO_EVENT_ATTR.get(name, name))
            for name in SQLITE_FIELDS
        ]
        placeholders = ", ".join("?" for _ in SQLITE_FIELDS)
        with self._lock:
            self._conn.execute(
                f"INSERT INTO audit_log ({', '.join(SQLITE_FIELDS)}) VALUES ({placeholders})",
                row,
            )
            self._conn.commit()

    def get_session(self, session_id: str) -> list[dict[str, str]]:
        """按 session_id 查询完整调用链（按 step 升序）。

        参数:
            session_id: 会话标识。

        返回:
            list[dict[str, str]]: 该会话全部审计记录，字段名为键。
        """
        cursor = self._conn.execute(
            f"SELECT {', '.join(SQLITE_FIELDS)} FROM audit_log "
            "WHERE session_id = ? ORDER BY step ASC",
            (session_id,),
        )
        return [dict(zip(SQLITE_FIELDS, row)) for row in cursor.fetchall()]

    def get_all(self) -> list[dict[str, str]]:
        """读取全部审计记录（按写入顺序）。

        返回:
            list[dict[str, str]]: 全部审计记录，字段名为键。
        """
        cursor = self._conn.execute(
            f"SELECT {', '.join(SQLITE_FIELDS)} FROM audit_log ORDER BY rowid ASC"
        )
        return [dict(zip(SQLITE_FIELDS, row)) for row in cursor.fetchall()]

    def export_session_csv(self, session_id: str, csv_path: str | Path) -> int:
        """将指定会话的调用链导出为 CSV 文件。

        参数:
            session_id: 会话标识。
            csv_path: 导出 CSV 路径，父目录不存在时自动创建。

        返回:
            int: 导出的记录条数。

        异常:
            OSError: CSV 文件写入失败。
        """
        rows: list[dict[str, str]] = self.get_session(session_id)
        path: Path = Path(csv_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="", encoding="utf-8-sig") as file:
            writer = csv.DictWriter(file, fieldnames=SQLITE_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        return len(rows)

    def close(self) -> None:
        """关闭数据库连接（demo 结束时调用，保证数据落盘）。"""
        self._conn.close()
