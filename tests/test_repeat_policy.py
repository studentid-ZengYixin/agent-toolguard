"""工具级重复调用策略测试。

覆盖：
1. 未配置工具保持默认严格策略（第 2 次连续相同调用阻断）；
2. limited_repeat 工具在连续次数预算内允许重复，超限返回 REPEAT_LIMIT_EXCEEDED；
3. limited_repeat 工具按单会话总调用次数拦截；
4. reset_session 清空重复计数与总调用次数。
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import yaml

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from langchain_core.messages import HumanMessage, ToolMessage

from agent_toolguard.config.loader import ConfigLoader
from test_agent.guard_middleware import GuardMiddleware


def _make_poll_config(tmp_dir: str, *, consecutive: int, total: int) -> ConfigLoader:
    """基于默认配置生成临时轮询策略配置。"""
    source = PROJECT_ROOT / "agent_toolguard" / "config" / "rules.yaml"
    raw = yaml.safe_load(source.read_text(encoding="utf-8"))
    raw["mode"] = "enforce"
    raw["max_steps"] = 100
    raw["tool_category_map"].update(
        {"poll_consecutive": "READ", "poll_total": "READ"}
    )
    raw["tool_repeat_policies"] = {
        "poll_consecutive": {
            "mode": "limited_repeat",
            "max_consecutive_identical": consecutive,
            "max_total_per_session": total,
        },
        "poll_total": {
            "mode": "limited_repeat",
            "max_consecutive_identical": 10,
            "max_total_per_session": total,
        },
    }
    config_path = Path(tmp_dir) / "repeat_rules.yaml"
    config_path.write_text(yaml.safe_dump(raw, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return ConfigLoader(config_path)


def _request(tool_name: str, args: dict, call_id: str) -> SimpleNamespace:
    return SimpleNamespace(
        tool_call={"name": tool_name, "args": args, "id": call_id},
        state={"messages": [HumanMessage(content="轮询任务状态")]},
    )


def _handler(req) -> ToolMessage:
    return ToolMessage(content="ok", tool_call_id=req.tool_call["id"])


def test_default_tool_still_blocks_duplicate() -> None:
    """未配置 repeat_policy 的工具保持原行为：连续第 2 次相同调用阻断。"""
    mw = GuardMiddleware(ConfigLoader(), session_id="dup-default", mode_override="enforce")
    args = {"sql": "SELECT 1"}
    first = mw.wrap_tool_call(_request("query_db", args, "d1"), _handler)
    second = mw.wrap_tool_call(_request("query_db", args, "d2"), _handler)
    assert first.content == "ok"
    assert second.content != "ok"
    assert mw.observations[-1].matched_rules == ["DUPLICATE_CALL_BLOCK"]


def test_limited_repeat_consecutive_budget() -> None:
    """连续相同调用前 3 次通过，第 4 次命中重复预算上限。"""
    with tempfile.TemporaryDirectory() as tmp:
        cfg = _make_poll_config(tmp, consecutive=3, total=10)
        mw = GuardMiddleware(cfg, session_id="poll-consecutive", mode_override="enforce")
        args = {"job_id": "J-1"}
        results = [
            mw.wrap_tool_call(_request("poll_consecutive", args, f"p{i}"), _handler)
            for i in range(1, 5)
        ]
        assert [r.content for r in results[:3]] == ["ok", "ok", "ok"]
        assert results[3].content != "ok"
        assert mw.observations[-1].matched_rules == ["REPEAT_LIMIT_EXCEEDED"]


def test_limited_repeat_total_budget() -> None:
    """连续预算未超但单会话总调用次数超限，同样返回 REPEAT_LIMIT_EXCEEDED。"""
    with tempfile.TemporaryDirectory() as tmp:
        cfg = _make_poll_config(tmp, consecutive=10, total=3)
        mw = GuardMiddleware(cfg, session_id="poll-total", mode_override="enforce")
        args = {"job_id": "J-2"}
        results = [
            mw.wrap_tool_call(_request("poll_total", args, f"t{i}"), _handler)
            for i in range(1, 5)
        ]
        assert [r.content for r in results[:3]] == ["ok", "ok", "ok"]
        assert results[3].content != "ok"
        assert mw.observations[-1].matched_rules == ["REPEAT_LIMIT_EXCEEDED"]


def test_reset_session_clears_repeat_budget() -> None:
    """reset_session 后重复计数与工具总调用计数归零，可重新轮询。"""
    with tempfile.TemporaryDirectory() as tmp:
        cfg = _make_poll_config(tmp, consecutive=2, total=2)
        mw = GuardMiddleware(cfg, session_id="poll-reset", mode_override="enforce")
        args = {"job_id": "J-3"}
        for i in range(1, 3):
            assert mw.wrap_tool_call(_request("poll_consecutive", args, f"r{i}"), _handler).content == "ok"
        blocked = mw.wrap_tool_call(_request("poll_consecutive", args, "r3"), _handler)
        assert blocked.content != "ok"

        mw.reset_session(session_id="poll-reset-2")
        after_reset = mw.wrap_tool_call(_request("poll_consecutive", args, "r4"), _handler)
        assert after_reset.content == "ok"


def _all_tests() -> list:
    """收集全部 test_ 函数。"""
    return [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def main() -> None:
    tests = _all_tests()
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n全部 {len(tests)} 个重复调用策略测试通过。")


if __name__ == "__main__":
    main()
