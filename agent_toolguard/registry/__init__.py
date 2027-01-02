"""工具注册表：把工具类别、资源参数与检测规则从核心代码中解耦。"""

from agent_toolguard.registry.tools import ResourceRule, ToolSpec

__all__ = ["ResourceRule", "ToolSpec"]
