"""工具重复调用策略模型。

该模块不依赖配置加载器，供 ``ConfigLoader`` 与策略层复用，避免循环导入。
默认策略保持 v0.1 行为：连续出现第 2 次完全相同的工具调用时阻断。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

VALID_REPEAT_MODES: frozenset[str] = frozenset({"deny_consecutive", "limited_repeat"})


@dataclass(frozen=True)
class RepeatPolicy:
    """单个工具的重复调用预算。

    属性:
        mode: ``deny_consecutive`` 表示按默认严格策略阻断连续相同调用；
            ``limited_repeat`` 表示允许在显式预算内重复调用。
        max_consecutive_identical: 连续相同调用允许的次数。默认 1，
            即第 2 次连续相同调用被阻断。
        max_total_per_session: 单会话内该工具总调用次数上限。
            ``limited_repeat`` 模式下必须为正整数。
    """

    mode: str = "deny_consecutive"
    max_consecutive_identical: int = 1
    max_total_per_session: int | None = None

    def __post_init__(self) -> None:
        """构造后立即校验，配置错误尽早暴露。"""
        self.validate()

    def validate(self) -> None:
        """校验重复策略字段取值。"""
        if self.mode not in VALID_REPEAT_MODES:
            raise ValueError(
                f"repeat_policy.mode 必须为 {sorted(VALID_REPEAT_MODES)}，实际: {self.mode!r}"
            )
        if (
            not isinstance(self.max_consecutive_identical, int)
            or isinstance(self.max_consecutive_identical, bool)
            or self.max_consecutive_identical < 1
        ):
            raise ValueError(
                "repeat_policy.max_consecutive_identical 必须为正整数，"
                f"实际: {self.max_consecutive_identical!r}"
            )
        total = self.max_total_per_session
        if total is not None:
            if not isinstance(total, int) or isinstance(total, bool) or total < 1:
                raise ValueError(
                    "repeat_policy.max_total_per_session 必须为正整数或 None，"
                    f"实际: {total!r}"
                )
        if self.mode == "limited_repeat" and total is None:
            raise ValueError(
                "repeat_policy.mode=limited_repeat 时必须配置 max_total_per_session"
            )

    @property
    def is_repeatable(self) -> bool:
        """是否允许重复调用（仍受预算约束）。"""
        return self.mode == "limited_repeat"

    @classmethod
    def default(cls) -> "RepeatPolicy":
        """返回默认严格策略（连续相同调用第 2 次阻断）。"""
        return cls()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RepeatPolicy":
        """从 YAML 映射构造策略。

        参数:
            data: 策略字典，允许字段 mode / max_consecutive_identical /
                max_total_per_session。

        异常:
            ValueError: 字典不是映射或包含非法字段/取值。
        """
        if not isinstance(data, dict):
            raise ValueError(f"repeat_policy 必须为映射，实际: {data!r}")
        allowed = {"mode", "max_consecutive_identical", "max_total_per_session"}
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise ValueError(f"repeat_policy 包含未知字段: {', '.join(unknown)}")
        return cls(
            mode=str(data.get("mode", "deny_consecutive")).strip().lower(),
            max_consecutive_identical=data.get("max_consecutive_identical", 1),
            max_total_per_session=data.get("max_total_per_session"),
        )
