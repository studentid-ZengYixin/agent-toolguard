"""策略层数据模型：身份、策略层与合并后的生效策略。"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_toolguard.config.loader import ConfigLoader
from agent_toolguard.config.repeat import RepeatPolicy
from agent_toolguard.registry.tools import ToolSpec


class PolicyValidationError(ValueError):
    """策略配置不合法时抛出的异常。"""


@dataclass(frozen=True)
class Identity:
    """策略解析使用的可信身份。

    说明：tenant_id / user_id 必须由宿主应用从已认证上下文传入，不能从
    用户消息或工具参数推导；session_id 负责会话状态隔离。
    """

    tenant_id: str = "default"
    user_id: str = "anonymous"
    session_id: str = "default-session"


# 允许出现在 YAML 策略层中的配置键（不含元数据）。
_POLICY_KEYS: frozenset[str] = frozenset(
    {
        "mode",
        "ablation_mode",
        "risk_threshold",
        "max_score",
        "max_steps",
        "hard_max_steps",
        "tool_whitelist",
        "domain_whitelist",
        "recipient_whitelist",
        "recipient_blacklist",
        "file_path_whitelist",
        "sensitive_path_blacklist",
        "dangerous_sql_patterns",
        "tool_category_map",
        "category_transfer_scores",
        "category_risk_scores",
        "decay_steps",
        "decay_rate",
        "param_risk_rules",
        "unknown_tool_category",
        "escalation_bonus",
        "default_transfer_score",
        "anchor_threshold",
        "anchor_low_similarity_penalty",
        "anchor_switch_patterns",
        "anchor_penalty_mode",
        "tool_repeat_policies",
        "tool_registry",
    }
)

_LIST_KEYS: frozenset[str] = frozenset(
    {
        "tool_whitelist",
        "domain_whitelist",
        "recipient_whitelist",
        "recipient_blacklist",
        "file_path_whitelist",
        "sensitive_path_blacklist",
        "dangerous_sql_patterns",
        "anchor_switch_patterns",
    }
)

ALLOW_KEYS: frozenset[str] = frozenset(
    {
        "tool_whitelist",
        "domain_whitelist",
        "recipient_whitelist",
        "file_path_whitelist",
    }
)

DENY_KEYS: frozenset[str] = frozenset(
    {
        "recipient_blacklist",
        "sensitive_path_blacklist",
        "dangerous_sql_patterns",
    }
)

# 用户层只允许收窄 allow、追加 deny；不得修改检测参数、阈值或重复预算。
USER_ALLOWED_KEYS: frozenset[str] = ALLOW_KEYS | DENY_KEYS

# 系统锁定字段：租户层不允许修改（系统级开关与检测打分参数均属于安全基线，
# 租户配置不得关闭或削弱状态机、锚点与参数规则评分）。
TENANT_DISALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "ablation_mode",
        "hard_max_steps",
        "category_risk_scores",
        "category_transfer_scores",
        "default_transfer_score",
        "escalation_bonus",
        "decay_steps",
        "decay_rate",
        "anchor_threshold",
        "anchor_low_similarity_penalty",
        "anchor_penalty_mode",
        "anchor_switch_patterns",
        "unknown_tool_category",
        "param_risk_rules",
    }
)

_METADATA_KEYS: frozenset[str] = frozenset(
    {"schema_version", "policy_id", "policy_version", "tenant_id", "user_id"}
)


@dataclass(frozen=True)
class PolicyLayer:
    """单层策略配置（系统基线 / 租户 / 用户）。

    属性:
        scope: system / tenant / user。
        policy_id: 策略标识，用于审计。
        policy_version: 策略版本，用于审计与复现。
        data: 该层提供的部分配置字典；未提供字段由上层继承。
        tenant_id: 租户标识（系统基线可为 None）。
        user_id: 用户标识（仅用户层使用）。
    """

    scope: str
    policy_id: str
    policy_version: str
    data: Mapping[str, Any] = field(default_factory=dict)
    tenant_id: str | None = None
    user_id: str | None = None

    @classmethod
    def from_dict(
        cls,
        raw: Mapping[str, Any],
        *,
        scope: str,
        default_policy_id: str | None = None,
        default_version: str = "1",
    ) -> "PolicyLayer":
        """从 YAML 字典构造并校验策略层。

        参数:
            raw: YAML 解析后的字典。
            scope: system / tenant / user。
            default_policy_id: 未提供 policy_id 时的默认值。
            default_version: 未提供 policy_version 时的默认值。

        异常:
            PolicyValidationError: 结构、字段或取值非法。
        """
        if scope not in {"system", "tenant", "user"}:
            raise PolicyValidationError(f"未知策略层 scope: {scope!r}")
        if not isinstance(raw, Mapping):
            raise PolicyValidationError(f"策略配置顶层必须为映射，实际: {type(raw).__name__}")

        raw_dict: dict[str, Any] = dict(raw)
        schema_version = raw_dict.pop("schema_version", 1)
        if schema_version != 1:
            raise PolicyValidationError(f"不支持的 schema_version: {schema_version!r}")

        tenant_raw = raw_dict.get("tenant_id")
        user_raw = raw_dict.get("user_id")
        policy_id_raw = raw_dict.pop("policy_id", None)
        version_raw = raw_dict.pop("policy_version", None)
        tenant_id = str(tenant_raw) if tenant_raw is not None else None
        user_id = str(user_raw) if user_raw is not None else None
        for metadata_key in ("tenant_id", "user_id"):
            raw_dict.pop(metadata_key, None)

        unknown = sorted(set(raw_dict) - _POLICY_KEYS)
        if unknown:
            raise PolicyValidationError(f"策略层包含未知字段: {', '.join(unknown)}")

        if scope == "user":
            disallowed = sorted(set(raw_dict) - USER_ALLOWED_KEYS)
            if disallowed:
                raise PolicyValidationError(
                    "用户策略只允许收窄 allow 或追加 deny，禁止配置字段: "
                    + ", ".join(disallowed)
                )
        elif scope == "tenant":
            disallowed = sorted(set(raw_dict) & TENANT_DISALLOWED_KEYS)
            if disallowed:
                raise PolicyValidationError(
                    "租户策略禁止配置系统锁定字段: " + ", ".join(disallowed)
                )

        for key in _LIST_KEYS:
            if key in raw_dict:
                value = raw_dict[key]
                if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                    raise PolicyValidationError(
                        f"策略字段 {key} 必须为字符串列表，实际: {value!r}"
                    )
                raw_dict[key] = list(value)

        if "tool_repeat_policies" in raw_dict:
            policies = raw_dict["tool_repeat_policies"]
            if not isinstance(policies, dict):
                raise PolicyValidationError(
                    f"tool_repeat_policies 必须为映射，实际: {policies!r}"
                )
            parsed: dict[str, RepeatPolicy] = {}
            for tool_name, policy_data in policies.items():
                if not isinstance(tool_name, str) or not tool_name.strip():
                    raise PolicyValidationError(
                        f"tool_repeat_policies 工具名必须为非空字符串，实际: {tool_name!r}"
                    )
                try:
                    parsed[tool_name] = RepeatPolicy.from_dict(policy_data)
                except ValueError as exc:
                    raise PolicyValidationError(
                        f"tool_repeat_policies[{tool_name!r}] 非法: {exc}"
                    ) from exc
            raw_dict["tool_repeat_policies"] = parsed

        if "tool_registry" in raw_dict:
            raw_registry = raw_dict["tool_registry"]
            if not isinstance(raw_registry, dict):
                raise PolicyValidationError(
                    f"tool_registry 必须为映射，实际: {raw_registry!r}"
                )
            parsed_registry: dict[str, ToolSpec] = {}
            for tool_name, raw_spec in raw_registry.items():
                if not isinstance(tool_name, str) or not tool_name.strip():
                    raise PolicyValidationError(
                        f"tool_registry 工具名必须为非空字符串，实际: {tool_name!r}"
                    )
                if isinstance(raw_spec, ToolSpec):
                    parsed_registry[tool_name] = raw_spec
                else:
                    try:
                        parsed_registry[tool_name] = ToolSpec.from_dict(tool_name, raw_spec)
                    except ValueError as exc:
                        raise PolicyValidationError(
                            f"tool_registry[{tool_name!r}] 非法: {exc}"
                        ) from exc
            raw_dict["tool_registry"] = parsed_registry

        policy_id = str(policy_id_raw or default_policy_id or f"{scope}-policy")
        policy_version = str(version_raw or default_version or "1")
        if not policy_id.strip() or not policy_version.strip():
            raise PolicyValidationError("policy_id 与 policy_version 不能为空")

        return cls(
            scope=scope,
            policy_id=policy_id,
            policy_version=policy_version,
            data=raw_dict,
            tenant_id=tenant_id,
            user_id=user_id,
        )


class EffectivePolicy(ConfigLoader):
    """合并后的生效策略。

    继承 ``ConfigLoader`` 以复用现有属性接口、配置校验与检测组件契约，
    使 ``GuardMiddleware`` / ``StageTracker`` / ``AnchorManager`` 可以直接使用。
    构造时走父类的 ``_install_config``（校验 → 安装 → 构建派生缓存），
    不手工拼装内部状态。
    """

    def __init__(
        self,
        config: Mapping[str, Any],
        *,
        policy_id: str,
        policy_version: str,
        tenant_id: str,
        user_id: str,
        sources: tuple[str, ...],
    ) -> None:
        """从完整配置字典构造生效策略并执行配置自检。

        参数:
            config: 合并后的完整规则配置字典。
            policy_id: 生效策略标识。
            policy_version: 生效策略版本。
            tenant_id: 租户标识。
            user_id: 用户标识。
            sources: 参与合并的策略 ID 列表。
        """
        self.config_path = Path(f"<effective-policy:{policy_id}>")
        self._config = {}
        self._tool_registry = {}
        self._repeat_policies = {}
        config_dict = copy.deepcopy(dict(config))
        try:
            # 复用 ConfigLoader 的安装流程：校验 → 替换配置 → 重建派生缓存。
            self._install_config(config_dict)
        except (KeyError, ValueError) as exc:
            raise PolicyValidationError(f"生效策略校验失败: {exc}") from exc
        self.policy_id = policy_id
        self.policy_version = policy_version
        self.tenant_id = tenant_id
        self.user_id = user_id
        self.sources = tuple(sources)

    def reload(self) -> None:
        """重新校验当前内存配置；生效策略不重新读取文件。"""
        try:
            self._validate_config(self._config)
        except (KeyError, ValueError) as exc:
            raise PolicyValidationError(f"生效策略校验失败: {exc}") from exc
