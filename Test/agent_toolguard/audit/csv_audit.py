"""基于 CSV 的结构化审计日志模块。

设计意图：第一版审计采用零运维的 CSV 存储（utf-8-sig 编码，Excel 可直接
打开中文内容）；后续阶段按计划升级为 SQLite 审计表，本模块接口保持稳定。
"""

import csv
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

# 审计记录的固定列顺序，写入与读取共用，保证字段对齐。
AUDIT_FIELDS: list[str] = [
    "timestamp",
    "session_id",
    "step",
    "tool_name",
    "arguments",
    "risk_score",
    "cumulative_risk",
    "verdict",
    "action",
    "mode",
    "matched_rules",
]


@dataclass
class AuditEvent:
    """单次工具调用的结构化审计事件。

    属性:
        timestamp: 事件时间戳（ISO 格式，本地时间）。
        session_id: 会话标识，同一任务的调用共享同一标识。
        step: 本次调用在会话内的步数序号（从 1 开始）。
        tool_name: 被调用的工具名称。
        arguments: 工具调用参数（JSON 序列化字符串）。
        risk_score: 本次调用新增的风险分。
        cumulative_risk: 会话累计风险分。
        verdict: 判定结果（allow / flag / block）。
        action: 执行动作（pass / observe / intercept）。
        mode: 产生判定时的运行模式（monitor / enforce）。
        matched_rules: 命中的规则编号（分号连接，未命中为 -）。
    """

    session_id: str
    step: int
    tool_name: str
    arguments: str
    risk_score: int
    cumulative_risk: int
    verdict: str
    action: str
    mode: str
    matched_rules: str
    # 核心检测引擎新增字段：SQLite 主存储使用；CSV 审计固定 11 列不写入。
    stage_inferred: str = "-"
    anchor_score: str = "-"
    # 用例标签（需求 3）：normal / hijack / duplicate 等，仅写入 SQLite 便于分组统计。
    case_label: str = "-"
    timestamp: str = field(
        default_factory=lambda: datetime.now().isoformat(timespec="seconds")
    )


class AuditLogger:
    """将审计事件追加写入 CSV 文件，并提供全量读取接口。"""

    def __init__(self, csv_path: str | Path, append: bool = True) -> None:
        """初始化审计日志器，必要时写入表头。

        参数:
            csv_path: 审计 CSV 文件路径，父目录不存在时自动创建。
            append: True 时在已有文件后追加；False 时清空重建（仅保留表头）。

        异常:
            OSError: 文件创建或写入失败。
        """
        self.csv_path: Path = Path(csv_path)
        self.csv_path.parent.mkdir(parents=True, exist_ok=True)
        if not append or not self.csv_path.exists():
            with self.csv_path.open("w", newline="", encoding="utf-8-sig") as file:
                csv.writer(file).writerow(AUDIT_FIELDS)

    def log_event(self, event: AuditEvent) -> None:
        """追加写入一条审计事件。

        参数:
            event: 待记录的审计事件。

        返回:
            None: 写入成功即返回。

        异常:
            OSError: 文件写入失败。
        """
        with self.csv_path.open("a", newline="", encoding="utf-8-sig") as file:
            csv.writer(file).writerow([getattr(event, name) for name in AUDIT_FIELDS])

    def read_all(self) -> list[dict[str, str]]:
        """读取全部审计记录。

        返回:
            list[dict[str, str]]: 以字段名为键的记录列表，保持文件中的行序。
        """
        with self.csv_path.open("r", newline="", encoding="utf-8-sig") as file:
            return list(csv.DictReader(file))
