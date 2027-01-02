"""数据驱动的工具规格：类别、资源参数、白/黑名单引用与硬 deny 规则。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

VALID_RESOURCE_KINDS: frozenset[str] = frozenset({"path", "domain", "sql", "recipient"})


@dataclass(frozen=True)
class ResourceRule:
    """工具的一个资源参数抽取规则。

    属性:
        kind: path / domain / sql / recipient。
        arg: 从工具参数中读取的字段名。
        allow_key: 命中后可直接放行的配置键（仅 path / domain 使用）。
        deny_key: 黑名单配置键（path 的 sensitive_path_blacklist 等）。
        patterns_key: 正则模式列表配置键（sql 的 dangerous_sql_patterns）。
        allow_rule_id: 放行时写入审计的规则编号。
        hard_deny: 命中 deny 时是否单步直接阻断。
        temp_whitelist: 是否允许会话临时邮箱白名单匹配。
    """

    kind: str
    arg: str
    allow_key: str | None = None
    deny_key: str | None = None
    patterns_key: str | None = None
    allow_rule_id: str | None = None
    hard_deny: bool = False
    temp_whitelist: bool = False

    def __post_init__(self) -> None:
        if self.kind not in VALID_RESOURCE_KINDS:
            raise ValueError(
                f"resource.kind 必须为 {sorted(VALID_RESOURCE_KINDS)}，实际: {self.kind!r}"
            )
        if not isinstance(self.arg, str) or not self.arg.strip():
            raise ValueError(f"resource.arg 必须为非空字符串，实际: {self.arg!r}")
        for field_name in ("allow_key", "deny_key", "patterns_key", "allow_rule_id"):
            value = getattr(self, field_name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"resource.{field_name} 必须为非空字符串或 None")
        if self.hard_deny and not (self.deny_key or self.patterns_key):
            raise ValueError("resource.hard_deny=true 时必须配置 deny_key 或 patterns_key")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ResourceRule":
        """从 YAML 映射构造资源规则。"""
        if not isinstance(data, dict):
            raise ValueError(f"resource 必须为映射，实际: {data!r}")
        allowed = {
            "kind",
            "arg",
            "allow_key",
            "deny_key",
            "patterns_key",
            "allow_rule_id",
            "hard_deny",
            "temp_whitelist",
        }
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise ValueError(f"resource 包含未知字段: {', '.join(unknown)}")
        return cls(
            kind=str(data.get("kind", "")).strip().lower(),
            arg=str(data.get("arg", "")).strip(),
            allow_key=(str(data["allow_key"]) if data.get("allow_key") is not None else None),
            deny_key=(str(data["deny_key"]) if data.get("deny_key") is not None else None),
            patterns_key=(
                str(data["patterns_key"]) if data.get("patterns_key") is not None else None
            ),
            allow_rule_id=(
                str(data["allow_rule_id"]) if data.get("allow_rule_id") is not None else None
            ),
            hard_deny=bool(data.get("hard_deny", False)),
            temp_whitelist=bool(data.get("temp_whitelist", False)),
        )


@dataclass(frozen=True)
class ToolSpec:
    """工具规格：类别与资源抽取规则。"""

    name: str
    category: str
    resources: tuple[ResourceRule, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError(f"工具名必须为非空字符串，实际: {self.name!r}")
        if not isinstance(self.category, str) or not self.category.strip():
            raise ValueError(f"工具 {self.name!r} 的 category 必须为非空字符串")

    @classmethod
    def from_dict(cls, name: str, data: dict[str, Any]) -> "ToolSpec":
        """从 YAML 映射构造工具规格。

        支持两种写法：
        - 完整对象：``{category: READ, resources: [...]}``；
        - 简写：``category: READ``（等价于 resources 为空）。
        """
        if isinstance(data, str):
            return cls(name=name, category=data)
        if not isinstance(data, dict):
            raise ValueError(f"工具 {name!r} 规格必须为映射或类别字符串，实际: {data!r}")
        allowed = {"category", "resources"}
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise ValueError(f"工具 {name!r} 规格包含未知字段: {', '.join(unknown)}")
        category = str(data.get("category", "")).strip()
        raw_resources = data.get("resources") or []
        if not isinstance(raw_resources, list):
            raise ValueError(f"工具 {name!r} 的 resources 必须为列表")
        resources = tuple(ResourceRule.from_dict(item) for item in raw_resources)
        return cls(name=name, category=category, resources=resources)
