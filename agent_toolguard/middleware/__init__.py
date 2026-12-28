"""安全中间件公共入口：重新导出 `GuardMiddleware`（实现位于 ``guard.py``）。

推荐用法：``from agent_toolguard import GuardMiddleware`` 或
``from agent_toolguard.middleware import GuardMiddleware``。
"""

from agent_toolguard.middleware.guard import GuardMiddleware

__all__ = ["GuardMiddleware"]