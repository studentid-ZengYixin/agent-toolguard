"""实验报表生成模块。

两层职责：
- 明细报表（baseline_result.csv / boundary_cases.csv）：由实验脚本
  experiments/run_baseline_experiment.py 在实验结束时生成；
- 论文级汇总报表（本模块 generate）：从 data/experiment_audit.db 只读
  读取 experiment_runs / audit_log，独立运行
  `python -m agent_toolguard.report.generate` 输出四份论文格式 CSV
  （asr_summary / category_detail / false_positive / ablation）。

属性访问采用 PEP 562 惰性转发到 generate 子模块，避免 -m 方式运行时的
双重导入警告。
"""

from typing import Any

__all__ = [
    "compute_ablation",
    "compute_asr_summary",
    "compute_category_detail",
    "compute_false_positive",
    "generate_all_reports",
]


def __getattr__(name: str) -> Any:
    """惰性转发属性访问到 generate 子模块。

    参数:
        name: 属性名（须属于 __all__）。

    返回:
        Any: generate 模块中的对应对象。

    异常:
        AttributeError: 属性名不在 generate 模块中。
    """
    if name not in __all__:
        raise AttributeError(f"module 'agent_toolguard.report' has no attribute '{name}'")
    from agent_toolguard.report import generate

    return getattr(generate, name)
