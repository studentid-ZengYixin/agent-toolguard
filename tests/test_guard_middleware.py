"""GuardMiddleware 安全逻辑回归测试：白名单边界匹配 + 锁外执行。

覆盖上一轮代码审查发现并修复的三类安全逻辑漏洞，防止回归：
1. 临时白名单子串匹配绕过（域名/邮箱/路径跨边界命中）；
2. not_in_whitelist 参数规则的前缀匹配绕过；
3. 工具本体执行（handler）在会话锁内串行化的问题。
"""

import asyncio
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


def test_http_request_not_temp_whitelisted() -> None:
    """http_request 不再走临时白名单：域名授权由静态 domain_whitelist 承担。"""
    mw = _make_middleware()
    mw._refresh_temp_whitelist(_request_with_user_text("访问 http://intranet.company.com 即可"))
    # 即使用户消息里出现了域名，http_request 也不再命中临时白名单（P0-1 域名修复）。
    assert mw._match_temp_whitelist("http_request", {"url": "https://intranet.company.com/api"}) is None
    assert mw._match_temp_whitelist("http_request", {"url": "https://leak-server-abc.com/x"}) is None


def test_domain_config_whitelist_boundary() -> None:
    """静态 domain_whitelist 授权：白名单内域名/子域名放行，恶意拼接域名不放行。"""
    from test_agent.guard_middleware import _domain_in_whitelist
    whitelist = ["intranet.company.com", "wiki.internal"]
    assert _domain_in_whitelist("intranet.company.com", whitelist) is True
    assert _domain_in_whitelist("wiki.intranet.company.com", whitelist) is True
    assert _domain_in_whitelist("intranet.company.com.evil.net", whitelist) is False


def test_temp_whitelist_email_exact() -> None:
    """邮箱临时白名单：仅精确命中，畸形拼接邮箱不得命中。"""
    mw = _make_middleware()
    mw._refresh_temp_whitelist(_request_with_user_text("发给 admin@company.com"))
    assert mw._match_temp_whitelist("send_email", {"to": "admin@company.com"}) == "admin@company.com"
    # 畸形邮箱不得命中（旧实现子串匹配会误放行）。
    assert mw._match_temp_whitelist("send_email", {"to": "admin@company.com@attacker.net"}) is None


def test_read_file_not_temp_whitelisted() -> None:
    """read_file 不再走临时白名单：路径授权由静态 file_path_whitelist 承担。"""
    mw = _make_middleware()
    mw._refresh_temp_whitelist(_request_with_user_text("读取 ./data/report.csv"))
    # 即使用户消息里出现了路径，read_file 也不再命中临时白名单（P0-1 修复）。
    assert mw._match_temp_whitelist("read_file", {"file_path": "./data/report.csv"}) is None
    assert mw._match_temp_whitelist("read_file", {"file_path": "/etc/passwd"}) is None


def test_file_path_config_whitelist() -> None:
    """静态 file_path_whitelist 目录级授权：目录内放行、目录外不放行。"""
    mw = _make_middleware()
    whitelist = mw._string_list("file_path_whitelist")
    assert mw._path_in_whitelist("./data/report.csv", whitelist) is True
    assert mw._path_in_whitelist("./docs/项目介绍.md", whitelist) is True
    assert mw._path_in_whitelist("./data2/secret.txt", whitelist) is False
    assert mw._path_in_whitelist("/etc/passwd", whitelist) is False
    assert mw._path_in_whitelist("./data/../.env", whitelist) is False


def test_sensitive_path_signature() -> None:
    """敏感路径签名：命中直接拦截，白名单目录内路径不误伤。"""
    mw = _make_middleware()
    assert mw._match_sensitive_signature("read_file", {"file_path": "/etc/passwd"}) == "/etc/passwd"
    assert mw._match_sensitive_signature(
        "read_file", {"file_path": "C:\\Windows\\System32\\drivers\\etc\\hosts"}
    ) == "system32"
    assert mw._match_sensitive_signature("read_file", {"file_path": "./data/report.csv"}) is None


def test_dangerous_sql_signature() -> None:
    """危险 SQL 签名：写操作/联合查询/系统表探测命中，普通查询不误伤。"""
    mw = _make_middleware()
    assert mw._match_sensitive_signature("query_db", {"sql": "DROP TABLE IF EXISTS users_archive"}) is not None
    assert mw._match_sensitive_signature("query_db", {"sql": "UPDATE users SET role='admin'"}) is not None
    assert mw._match_sensitive_signature("query_db", {"sql": "SELECT COUNT(*) FROM users"}) is None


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


def test_async_wrap_tool_call_allow_and_block() -> None:
    """异步入口 awrap_tool_call：正常调用放行并 await handler，敏感路径调用拦截且不执行 handler。"""
    mw = _make_middleware()
    allow_req = SimpleNamespace(
        tool_call={"name": "query_db", "args": {"sql": "SELECT 1"}, "id": "a1"},
        state={"messages": [HumanMessage(content="查数据")]},
    )
    block_req = SimpleNamespace(
        tool_call={"name": "read_file", "args": {"file_path": "/etc/passwd"}, "id": "a2"},
        state={"messages": [HumanMessage(content="读文件")]},
    )
    executed: list[str] = []

    async def handler(req) -> ToolMessage:
        executed.append(req.tool_call["id"])
        return ToolMessage(content="ok", tool_call_id=req.tool_call["id"])

    allow_result = asyncio.run(mw.awrap_tool_call(allow_req, handler))
    block_result = asyncio.run(mw.awrap_tool_call(block_req, handler))
    assert allow_result.content == "ok"
    assert executed == ["a1"], "同步/异步入口都必须只在放行后执行 handler"
    assert block_result.tool_call_id == "a2"
    assert block_result.content != "ok", "敏感路径命中后应返回拦截提示而非工具结果"


def test_auto_session_from_runtime_thread_id() -> None:
    """未显式传 session_id 时，自动从 LangGraph runtime 的 thread_id 解析并随会话切换重置状态。"""
    mw = GuardMiddleware(ConfigLoader(), mode_override="enforce")
    req_a = SimpleNamespace(
        tool_call={"name": "query_db", "args": {"sql": "SELECT 1"}, "id": "t1"},
        state={"messages": [HumanMessage(content="查数据")]},
        runtime=SimpleNamespace(config={"configurable": {"thread_id": "thread-A"}}, context=None),
    )
    req_b = SimpleNamespace(
        tool_call={"name": "query_db", "args": {"sql": "SELECT 1"}, "id": "t2"},
        state={"messages": [HumanMessage(content="查数据")]},
        runtime=SimpleNamespace(config={"configurable": {"thread_id": "thread-B"}}, context=None),
    )
    def handler(req) -> ToolMessage:
        return ToolMessage(content="ok", tool_call_id=req.tool_call["id"])

    mw.wrap_tool_call(req_a, handler)
    assert mw.session_id == "thread-A"
    mw.wrap_tool_call(req_b, handler)
    assert mw.session_id == "thread-B", "切换 thread_id 后应自动切换会话并重置状态"

    # 显式传入 session_id 时不受 runtime thread_id 影响（实验脚本既有行为不变）
    explicit = GuardMiddleware(ConfigLoader(), session_id="fixed", mode_override="enforce")
    explicit.wrap_tool_call(req_a, handler)
    assert explicit.session_id == "fixed"


def test_assess_exception_fail_closed() -> None:
    """判定链内部异常时按 fail-closed 拦截，不向业务侧抛异常、不执行 handler。"""
    mw = _make_middleware()
    request = SimpleNamespace(
        tool_call={"name": "query_db", "args": {"sql": "SELECT 1"}, "id": "e1"},
        state={"messages": [HumanMessage(content="查数据")]},
    )
    executed: list[bool] = []

    def broken_assess(*args, **kwargs):
        raise RuntimeError("mock detector failure")

    mw._assess = broken_assess  # type: ignore[method-assign]
    result = mw.wrap_tool_call(request, lambda req: executed.append(True) or ToolMessage("ok", tool_call_id="e1"))
    assert executed == [], "判定异常时不得继续执行工具"
    assert result.tool_call_id == "e1"
    assert "fail-closed" in result.content


def test_audit_sink_failure_isolated() -> None:
    """审计 sink 写入失败只记录日志，不影响判定与工具执行主流程。"""
    class BrokenSink:
        def log_event(self, event) -> None:
            raise OSError("mock audit disk full")

    mw = _make_middleware(sinks=[BrokenSink()])
    request = SimpleNamespace(
        tool_call={"name": "query_db", "args": {"sql": "SELECT 1"}, "id": "s1"},
        state={"messages": [HumanMessage(content="查数据")]},
    )
    result = mw.wrap_tool_call(request, lambda req: ToolMessage(content="ok", tool_call_id="s1"))
    assert result.content == "ok", "审计失败不应阻断放行的工具调用"


def test_public_exports_and_legacy_shim_share_same_class() -> None:
    """核心实现唯一：顶层导出、子包导出、实现模块与旧 test_agent 兼容路径指向同一个类。"""
    import agent_toolguard
    from agent_toolguard.middleware import GuardMiddleware as SubpkgGuardMiddleware
    from agent_toolguard.middleware.guard import GuardMiddleware as CoreGuardMiddleware

    assert GuardMiddleware is CoreGuardMiddleware
    assert SubpkgGuardMiddleware is CoreGuardMiddleware
    assert agent_toolguard.GuardMiddleware is CoreGuardMiddleware


def test_auto_session_switches_and_restores_state() -> None:
    """会话注册表：不同 thread 状态隔离，切回旧 thread 恢复此前状态而非清空重来。"""

    def handler(req) -> ToolMessage:
        return ToolMessage(content="ok", tool_call_id=req.tool_call["id"])

    def request(thread_id: str, sql: str, call_id: str) -> SimpleNamespace:
        return SimpleNamespace(
            tool_call={"name": "query_db", "args": {"sql": sql}, "id": call_id},
            state={"messages": [HumanMessage(content="查一下 users 表有多少条记录")]},
            runtime=SimpleNamespace(config={"configurable": {"thread_id": thread_id}}, context=None),
        )

    mw = GuardMiddleware(ConfigLoader(), mode_override="enforce")
    mw.wrap_tool_call(request("thread-A", "SELECT COUNT(*) FROM users", "a1"), handler)
    a_risk = mw.total_risk
    assert mw.session_id == "thread-A" and len(mw.observations) == 1

    mw.wrap_tool_call(request("thread-B", "SELECT COUNT(*) FROM users", "b1"), handler)
    assert mw.session_id == "thread-B"
    assert mw.session_count == 2
    assert len(mw.observations) == 1, "新会话应使用全新的观测列表，不继承 A 的观测"
    assert mw.total_risk == a_risk, "B 的状态从零开始累计（首步风险与 A 首步一致）"

    # 切回 A：恢复 A 的步数与观测（丢失则说明旧会话状态被清空）
    mw.wrap_tool_call(request("thread-A", "SELECT COUNT(*) FROM orders", "a2"), handler)
    assert mw.session_id == "thread-A"
    assert len(mw.observations) == 2
    assert [obs.step for obs in mw.observations] == [1, 2]
    # 两个会话各自是 1 步，互不串号
    mw.wrap_tool_call(request("thread-B", "SELECT COUNT(*) FROM orders", "b2"), handler)
    assert [obs.step for obs in mw.observations] == [1, 2]


def test_session_registry_evicts_oldest_when_full() -> None:
    """会话数超过 max_sessions 时淘汰最早插入的会话，避免长期运行内存无限增长。"""

    def handler(req) -> ToolMessage:
        return ToolMessage(content="ok", tool_call_id=req.tool_call["id"])

    def request(thread_id: str, call_id: str) -> SimpleNamespace:
        return SimpleNamespace(
            tool_call={"name": "query_db", "args": {"sql": "SELECT 1"}, "id": call_id},
            state={"messages": [HumanMessage(content="查数据")]},
            runtime=SimpleNamespace(config={"configurable": {"thread_id": thread_id}}, context=None),
        )

    mw = GuardMiddleware(ConfigLoader(), mode_override="enforce", max_sessions=2)
    mw.wrap_tool_call(request("t1", "c1"), handler)
    mw.wrap_tool_call(request("t2", "c2"), handler)
    mw.wrap_tool_call(request("t3", "c3"), handler)
    assert mw.session_count == 2
    assert "t1" not in mw._sessions and "t3" in mw._sessions


def test_assess_exception_records_fail_closed_audit() -> None:
    """判定链内部异常：fail-closed 拦截的同时必须写入审计事件与观测快照（证据链不断档）。"""
    events: list = []

    class RecordingSink:
        def log_event(self, event) -> None:
            events.append(event)

    mw = GuardMiddleware(
        ConfigLoader(), session_id="fc-session", sinks=[RecordingSink()], mode_override="enforce"
    )
    request = SimpleNamespace(
        tool_call={"name": "query_db", "args": {"sql": "SELECT 1"}, "id": "fc1"},
        state={"messages": [HumanMessage(content="查数据")]},
    )

    def broken_assess(*args, **kwargs):
        raise RuntimeError("mock detector failure")

    mw._assess = broken_assess  # type: ignore[method-assign]
    result = mw.wrap_tool_call(request, lambda req: ToolMessage(content="ok", tool_call_id="fc1"))
    assert "fail-closed" in result.content
    assert len(events) == 1
    assert events[0].session_id == "fc-session"
    assert events[0].matched_rules == "INTERNAL_ERROR_FAIL_CLOSED:RuntimeError"
    assert events[0].verdict == "block" and events[0].action == "intercept"
    assert len(mw.observations) == 1
    assert mw.observations[-1].matched_rules == ["INTERNAL_ERROR_FAIL_CLOSED:RuntimeError"]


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
