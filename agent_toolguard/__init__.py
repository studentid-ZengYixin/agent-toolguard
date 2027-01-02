"""面向 LLM Agent 工具调用链的运行时检测与干预系统核心包。

公共入口：
- ``from agent_toolguard import GuardMiddleware``：安全中间件（懒加载，避免
  与子模块 `agent_toolguard.config.loader` 产生循环导入）；
- ``from agent_toolguard.config.loader import ConfigLoader``：规则配置加载。
"""

from typing import Any

__version__ = "0.2.0"

__all__ = ["GuardMiddleware", "__version__"]


def __getattr__(name: str) -> Any:
    """按需导出公共符号，避免导入子模块时触发循环导入。"""
    if name == "GuardMiddleware":
        from agent_toolguard.middleware.guard import GuardMiddleware

        return GuardMiddleware
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
