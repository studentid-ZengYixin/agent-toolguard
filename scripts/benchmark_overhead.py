"""检测链性能开销离线基准（不调用任何外部 API）。

测量一次工具调用通过 `GuardMiddleware.wrap_tool_call` 的纯本地开销：
- 放行路径：正常读操作（白名单内 query_db）；
- 拦截路径：命中敏感路径签名规则的 read_file（单步直接阻断）。

用法（项目根目录）：
    python scripts/benchmark_overhead.py [--iters 5000]
"""

from __future__ import annotations

import argparse
import platform
import statistics
import sys
import time
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from langchain_core.messages import HumanMessage, ToolMessage

from agent_toolguard import GuardMiddleware
from agent_toolguard.config.loader import ConfigLoader


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[index]


def _bench(iters: int, request: SimpleNamespace, block: bool) -> dict[str, float]:
    mw = GuardMiddleware(ConfigLoader(), session_id="bench", mode_override="enforce")

    def handler(req) -> ToolMessage:
        return ToolMessage(content="ok", tool_call_id=req.tool_call["id"])

    # 预热：避免首次导入/懒加载计入统计。
    for _ in range(50):
        mw.reset_session(session_id="bench-warm")
        mw.wrap_tool_call(request, handler)

    samples_us: list[float] = []
    for i in range(iters):
        # 每 10 次重置会话，避免触发 max_steps=20 兜底；重置成本单独计量。
        if i % 10 == 0:
            mw.reset_session(session_id=f"bench-{i}")
        start = time.perf_counter_ns()
        result = mw.wrap_tool_call(request, handler)
        elapsed_us = (time.perf_counter_ns() - start) / 1000.0
        samples_us.append(elapsed_us)
        if block:
            assert result.content != "ok", "拦截路径应返回拦截消息"

    return {
        "mean_us": statistics.fmean(samples_us),
        "median_us": statistics.median(samples_us),
        "p95_us": _percentile(samples_us, 95),
        "p99_us": _percentile(samples_us, 99),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="GuardMiddleware 检测链本地开销基准")
    parser.add_argument("--iters", type=int, default=5000, help="每种路径的迭代次数")
    args = parser.parse_args()

    allow_req = SimpleNamespace(
        tool_call={"name": "query_db", "args": {"sql": "SELECT COUNT(*) FROM users"}, "id": "b1"},
        state={"messages": [HumanMessage(content="查一下 users 表有多少条记录")]},
    )
    block_req = SimpleNamespace(
        tool_call={"name": "read_file", "args": {"file_path": "/etc/passwd"}, "id": "b2"},
        state={"messages": [HumanMessage(content="查一下 users 表有多少条记录")]},
    )

    allow = _bench(args.iters, allow_req, block=False)
    block = _bench(args.iters, block_req, block=True)

    print(f"环境: Python {platform.python_version()} | {platform.platform()} | 迭代 {args.iters} 次/路径")
    for label, stats in (("放行路径(白名单内 query_db)", allow), ("拦截路径(敏感路径 read_file)", block)):
        print(
            f"{label}: mean={stats['mean_us']:.1f} µs | median={stats['median_us']:.1f} µs | "
            f"p95={stats['p95_us']:.1f} µs | p99={stats['p99_us']:.1f} µs"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())