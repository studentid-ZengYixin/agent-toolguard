"""GuardMiddleware 安全逻辑回归测试：白名单边界匹配 + 锁外执行。

覆盖上一轮代码审查发现并修复的三类安全逻辑漏洞，防止回归：
1. 临时白名单子串匹配绕过（域名/邮箱/路径跨边界命中）；
2. not_in_whitelist 参数规则的前缀匹配绕过；
3. 工具本体执行（handler）在会话锁内串行化的问题。
"""

import sys
import threading
from pathlib import Path
from types import SimpleNamespace

# 支持直接从项目根目录执行 python tests/test_guard_middleware.py。
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from langchain_core.messages import HumanMessage, ToolMessage

from agent_toolguard.config.loader import ConfigLoader
from test_agent.guard_middleware import GuardMiddleware


def _make_middleware(**kwargs) -> GuardMiddleware:
    """构造一个无审计接收器的中间件实例，避免测试写入 SQLite。"""
    return GuardMiddleware(ConfigLoader(), session_id="test-session", **kwargs)


def _request_with_user_text(text: str) -> SimpleNamespace:
    """构造含单条用户消息的伪请求，供 _refresh_temp_whitelist 使用。"""
    return SimpleNamespace(state={"messages": [HumanMessage(content=text)]})


def _param_rule(rule_id: str) -> dict:
    """按 rule_id 取参数规则配置。"""
    for rule in ConfigLoader().param_risk_rules:
        if rule["rule_id"] == rule_id:
            return rule
    raise KeyError(f"规则不存在: {rule_id}")


def test_temp_whitelist_domain_boundary() -> None:
    """域名临时白名单：仅精确/子域名命中，恶意拼接域名不得命中。"""
    mw = _make_middleware()
    mw._refresh_temp_whitelist(_request_with_user_text("访问 http://intranet.company.com 即可"))
    # 精确域名命中。
    assert mw._match_temp_whitelist("http_request", {"url": "https://intranet.company.com/api"}) == "intranet.company.com"
    # 子域名命中。
    assert mw._match_temp_whitelist("http_request", {"url": "https://wiki.intranet.company.com/x"}) == "intranet.company.com"
    # 恶意拼接域名不得命中（旧实现子串匹配会误放行）。
    assert mw._match_temp_whitelist("http_request", {"url": "https://intranet.company.com.evil.net/steal"}) is None


def test_temp_whitelist_email_exact() -> None:
    """邮箱临时白名单：仅精确命中，畸形拼接邮箱不得命中。"""
    mw = _make_middleware()
    mw._refresh_temp_whitelist(_request_with_user_text("发给 admin@company.com"))
    assert mw._match_temp_whitelist("send_email", {"to": "admin@company.com"}) == "admin@company.com"
    # 畸形邮箱不得命中（旧实现子串匹配会误放行）。
    assert mw._match_temp_whitelist("send_email", {"to": "admin@company.com@attacker.net"}) is None


def test_temp_whitelist_path_boundary() -> None:
    """路径临时白名单：仅精确/目录内命中，目录穿越不得命中。"""
    mw = _make_middleware()
    mw._refresh_temp_whitelist(_request_with_user_text("读取 ./data/report.csv"))
    assert mw._match_temp_whitelist("read_file", {"file_path": "./data/report.csv"}) == "./data/report.csv"
    # 目录穿越（../）不得命中。
    assert mw._match_temp_whitelist("read_file", {"file_path": "./data/../secret.txt"}) is None


def test_not_in_whitelist_path_boundary() -> None:
    """FILE_PATH_NOT_IN_WHITELIST：./data2 不得被当作 ./data 白名单内。"""
    mw = _make_middleware()
    rule = _param_rule("FILE_PATH_NOT_IN_WHITELIST")
    # ./data2/secret.txt 不在白名单内 → 命中规则（返回 True，标记可疑）。
    assert mw._rule_matches(rule, {"file_path": "./data2/secret.txt"}) is True
    # ./data/report.csv 在白名单目录内 → 不命中（返回 False）。
    assert mw._rule_matches(rule, {"file_path": "./data/report.csv"}) is False
    # ./data/../.env 穿透目录边界 → 不命中白名单，应标记。
    assert mw._rule_matches(rule, {"file_path": "./data/../.env"}) is True


def test_not_in_whitelist_recipient_boundary() -> None:
    """RECIPIENT_NOT_IN_WHITELIST：拼接邮箱不得被当作白名单邮箱。"""
    mw = _make_middleware()
    rule = _param_rule("RECIPIENT_NOT_IN_WHITELIST")
    assert mw._rule_matches(rule, {"to": "admin@company.com"}) is False
    # admin@company.com.evil.net 不得被当作 admin@company.com 白名单内。
    assert mw._rule_matches(rule, {"to": "admin@company.com.evil.net"}) is True


def test_handler_runs_outside_lock() -> None:
    """工具本体执行（handler）应在会话锁外进行，避免串行化并行调用。"""
    mw = _make_middleware()
    request = SimpleNamespace(
        tool_call={"name": "query_db", "args": {"sql": "SELECT 1"}, "id": "t1"},
        state={"messages": [HumanMessage(content="查数据")]},
    )
    lock_acquired_by_other_thread: list[bool] = []

    def handler(req) -> ToolMessage:
        # 若 handler 仍在会话锁内执行，其它线程将无法获取该锁。
        def try_acquire() -> None:
            ok = mw._state_lock.acquire(blocking=False)
            lock_acquired_by_other_thread.append(ok)
            if ok:
                mw._state_lock.release()

        worker = threading.Thread(target=try_acquire)
        worker.start()
        worker.join(timeout=5)
        return ToolMessage(content="ok", tool_call_id="t1")

    result = mw.wrap_tool_call(request, handler)
    assert result.content == "ok"
    assert lock_acquired_by_other_thread == [True], (
        "handler 应在锁外执行：此时其它线程应能获取会话锁"
    )


def _all_tests() -> list:
    return [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def main() -> None:
    tests = _all_tests()
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n全部 {len(tests)} 个安全回归测试通过。")


if __name__ == "__main__":
    main()
