"""兼容旧导入路径：``from test_agent.guard_middleware import GuardMiddleware``。

核心实现已迁入 ``agent_toolguard.middleware.guard``；本模块仅在源码仓库内
保留为薄兼容层（不随 wheel 分发），供既有实验脚本与历史引用继续工作。
"""

from agent_toolguard.middleware import guard as _guard

GuardMiddleware = _guard.GuardMiddleware
_domain_in_whitelist = _guard._domain_in_whitelist

__all__ = ["GuardMiddleware"]