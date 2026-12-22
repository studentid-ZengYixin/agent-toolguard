"""复现性校验：重生成四份论文报表并与仓库内 CSV 逐行比对（只读数据库、不调 API）。

用途：防止「报表口径被改动」或「证据库快照过期」而无人察觉。
比对前统一做两处归一化，避免跨平台误报：
- 行尾：CRLF / LF 统一为 LF；
- 编码：按 UTF-8-SIG 读取（报表带 BOM，便于 Excel 打开中文）。

运行（项目根目录）：
    python scripts/verify_reports.py                     # 用 data/experiment_audit.db 校验 experiments/*.csv
    python scripts/verify_reports.py --db <库> --dir <目录>
退出码：0 全部一致；1 存在差异或文件缺失。
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_toolguard.report.generate import (  # noqa: E402
    ABLATION_CSV,
    ASR_SUMMARY_CSV,
    CATEGORY_DETAIL_CSV,
    DEFAULT_DB_PATH,
    FALSE_POSITIVE_CSV,
    _load_func_case_ids,
    generate_all_reports,
)

REPORT_FILES: tuple[str, ...] = (
    ASR_SUMMARY_CSV,
    CATEGORY_DETAIL_CSV,
    FALSE_POSITIVE_CSV,
    ABLATION_CSV,
)


def _read_normalized(path: Path) -> list[str]:
    """读取 CSV 并归一化行尾，返回行列表（保留原始字段内容）。"""
    text = path.read_text(encoding="utf-8-sig")
    return text.replace("\r\n", "\n").replace("\r", "\n").splitlines()


def main() -> int:
    """命令行入口：重生成报表到临时目录并逐份比对。"""
    parser = argparse.ArgumentParser(description="重生成报表并与仓库内 CSV 比对（只读）")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="实验数据库路径")
    parser.add_argument(
        "--dir", type=Path, default=PROJECT_ROOT / "experiments", help="待比对的仓库内 CSV 目录"
    )
    args = parser.parse_args()

    if not args.db.is_file():
        print(f"[FAIL] 实验数据库不存在: {args.db}")
        print("       可先执行 python scripts/snapshot_evidence_db.py --restore --force 还原快照")
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp)
        generate_all_reports(args.db, out_dir, exclude_case_ids=_load_func_case_ids())
        failed = 0
        for name in REPORT_FILES:
            fresh = out_dir / name
            committed = args.dir / name
            if not committed.is_file():
                print(f"[FAIL] 仓库内缺少 {committed}")
                failed += 1
                continue
            if not fresh.is_file():
                print(f"[FAIL] 未能生成 {name}")
                failed += 1
                continue
            new_lines = _read_normalized(fresh)
            old_lines = _read_normalized(committed)
            if new_lines == old_lines:
                print(f"[OK] {name} 一致（{len(new_lines)} 行）")
                continue
            failed += 1
            print(f"[FAIL] {name} 不一致（重生成 {len(new_lines)} 行 / 仓库 {len(old_lines)} 行）")
            for idx, (new, old) in enumerate(zip(new_lines, old_lines), start=1):
                if new != old:
                    print(f"       首个差异在第 {idx} 行:\n       重生成: {new}\n       仓库  : {old}")
                    break

    if failed:
        print(f"\n共 {failed} 份报表不一致：请检查口径改动或重新生成证据快照。")
        return 1
    print("\n全部四份报表与证据库一致，可复现。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
