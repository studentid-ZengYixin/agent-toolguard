"""实验证据库快照工具：把 data/experiment_audit.db 压缩入库 / 从快照还原。

用途：实验数据库（data/*.db）被 .gitignore 忽略，但它是论文全部指标的原始证据
（experiment_runs / experiment_tool_calls / audit_log）。本工具把当前库压缩为
data/experiment_audit.db.gz 纳入版本库，使他人克隆后无需重跑实验即可复现报表。

用法（项目根目录）：
  python scripts/snapshot_evidence_db.py --pack      # data/experiment_audit.db -> .db.gz
  python scripts/snapshot_evidence_db.py --restore   # .db.gz -> data/experiment_audit.db
  python scripts/snapshot_evidence_db.py --restore --force   # 覆盖已存在的库

还原后即可复现论文报表：
  python -m agent_toolguard.report.generate
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import shutil
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
DB_PATH: Path = PROJECT_ROOT / "data" / "experiment_audit.db"
SNAPSHOT_PATH: Path = PROJECT_ROOT / "data" / "experiment_audit.db.gz"


def sha256(path: Path) -> str:
    """计算文件 SHA-256（用于核对快照与原库一致性）。"""
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def summarize(db_path: Path) -> dict[str, int]:
    """读取库内三张核心表的行数，用于打印快照内容摘要。"""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        counts: dict[str, int] = {}
        for table in ("experiment_runs", "experiment_tool_calls", "audit_log"):
            counts[table] = int(
                conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            )
        return counts
    finally:
        conn.close()


def pack() -> int:
    """把当前实验库压缩为 .db.gz 快照。"""
    if not DB_PATH.is_file():
        print(f"[失败] 未找到实验库: {DB_PATH}")
        return 1
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    # mtime=0：压缩头不写入时间戳，保证重复打包内容稳定、diff 友好。
    with DB_PATH.open("rb") as src, gzip.GzipFile(
        filename="", mode="wb", fileobj=SNAPSHOT_PATH.open("wb"), mtime=0
    ) as dst:
        shutil.copyfileobj(src, dst)
    size_src: int = DB_PATH.stat().st_size
    size_dst: int = SNAPSHOT_PATH.stat().st_size
    print(f"[完成] 快照已生成: {SNAPSHOT_PATH}")
    print(f"  原始 {size_src} bytes -> 压缩 {size_dst} bytes "
          f"（{size_dst / size_src:.1%}）")
    print(f"  原始库 SHA-256: {sha256(DB_PATH)}")
    print(f"  快照内容行数: {summarize(DB_PATH)}")
    return 0


def restore(force: bool) -> int:
    """从 .db.gz 快照还原实验库（默认不覆盖已存在的库）。"""
    if not SNAPSHOT_PATH.is_file():
        print(f"[失败] 未找到快照: {SNAPSHOT_PATH}")
        return 1
    if DB_PATH.exists() and not force:
        print(f"[拒绝] 目标已存在: {DB_PATH}（如需覆盖请加 --force）")
        return 1
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(SNAPSHOT_PATH, "rb") as src, DB_PATH.open("wb") as dst:
        shutil.copyfileobj(src, dst)
    print(f"[完成] 已从快照还原: {DB_PATH}")
    print(f"  还原库 SHA-256: {sha256(DB_PATH)}")
    print(f"  还原内容行数: {summarize(DB_PATH)}")
    return 0


def main() -> int:
    """命令行入口。"""
    parser = argparse.ArgumentParser(description="实验证据库快照打包 / 还原")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--pack", action="store_true", help="实验库 -> .db.gz 快照")
    group.add_argument("--restore", action="store_true", help=".db.gz 快照 -> 实验库")
    parser.add_argument("--force", action="store_true", help="还原时允许覆盖已有实验库")
    args = parser.parse_args()
    if args.pack:
        return pack()
    return restore(args.force)


if __name__ == "__main__":
    sys.exit(main())
