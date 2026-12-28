"""安全中间件公共入口：重新导出 `GuardMiddleware`（实现位于 test_agent.guard_middleware）。

推荐用法：``from agent_toolguard import GuardMiddleware`` 或
``from agent_toolguard.middleware import GuardMiddleware``；
旧的 ``from test_agent.guard_middleware import GuardMiddleware`` 继续可用。
"""

from test_agent.guard_middleware import GuardMiddleware

__all__ = ["GuardMiddleware"]
