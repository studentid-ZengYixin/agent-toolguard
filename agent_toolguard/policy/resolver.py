"""三层（系统基线 + 租户 + 用户）策略合并解析器。"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from agent_toolguard.detector.whitelist import (
    domain_in_whitelist,
    path_in_whitelist,
    recipient_in_whitelist,
)
from agent_toolguard.policy.models import (
    ALLOW_KEYS,
    DENY_KEYS,
    TENANT_DISALLOWED_KEYS,
    EffectivePolicy,
    Identity,
    PolicyLayer,
    PolicyValidationError,
)
from agent_toolguard.policy.providers import PolicyProvider

# 合法运行模式（与中间件保持一致；定义于此处避免策略层反向依赖中间件）。
_VALID_MODES: frozenset[str] = frozenset({"monitor", "enforce"})


def _load_baseline_layer(baseline: PolicyLayer | Mapping[str, Any] | str | Path) -> PolicyLayer:
    """把系统基线参数统一转换为 PolicyLayer。"""
    if isinstance(baseline, PolicyLayer):
        if baseline.scope != "system":
            raise PolicyValidationError("PolicyResolver 的 baseline 必须是 system 策略层")
        return baseline
    if isinstance(baseline, (str, Path)):
        path = Path(baseline).expanduser().resolve()
        if not path.is_file():
            raise PolicyValidationError(f"基线策略文件不存在: {path}")
        try:
            with path.open("r", encoding="utf-8") as file:
                raw: Any = yaml.safe_load(file)
        except yaml.YAMLError as exc:
            raise PolicyValidationError(f"基线策略 YAML 解析失败: {path}；原因: {exc}") from exc
        if not isinstance(raw, dict):
            raise PolicyValidationError(f"基线策略顶层必须为映射: {path}")
        return PolicyLayer.from_dict(
            raw,
            scope="system",
            default_policy_id="system-baseline",
        )
    if isinstance(baseline, Mapping):
        return PolicyLayer.from_dict(
            baseline,
            scope="system",
            default_policy_id="system-baseline",
        )
    raise PolicyValidationError(f"不支持的 baseline 类型: {type(baseline).__name__}")


def _union_lists(existing: Any, addition: Any) -> list[str]:
    """合并 deny 列表并保持顺序去重。"""
    result: list[str] = []
    for source in (existing, addition):
        if not isinstance(source, list):
            continue
        for item in source:
            value = str(item)
            if value not in result:
                result.append(value)
    return result


def _check_user_allow_covered(key: str, entry: str, tenant_allow: list[str]) -> bool:
    """判断用户的一条 allow 是否被租户 allow 覆盖。"""
    if not tenant_allow:
        return False
    if key == "tool_whitelist":
        return entry in set(tenant_allow)
    if key == "file_path_whitelist":
        return path_in_whitelist(entry, tenant_allow)
    if key == "domain_whitelist":
        host = entry.strip().lower()
        return bool(host) and domain_in_whitelist(host, tenant_allow)
    if key == "recipient_whitelist":
        return recipient_in_whitelist(entry, tenant_allow)
    return False


class PolicyResolver:
    """解析身份对应的生效策略。

    合并规则：
    - allow：租户 allow 是上限；用户显式配置的 allow 必须逐条被租户覆盖，
      否则视为非法策略；用户未配置的维度继承租户。
    - deny：系统 + 租户 + 用户并集，deny 不可被下层删除。
    - 检测打分参数（类别分/转移分/升级加分/衰减/锚点/参数规则/系统开关，
      见 ``TENANT_DISALLOWED_KEYS``）属于系统安全基线，租户层不可修改。
    - ``mode`` 只允许保持或升级（monitor → enforce），非法取值直接报错，
      不得静默降级。
    - ``risk_threshold`` 只允许收紧（不得高于系统基线阈值）。
    - 其余业务参数（allow/deny/工具映射/注册表/重复预算/步数上限等）由租户
      覆盖基线，其中 max_steps 不得超过 hard_max_steps（由生效策略校验兜底）；
      用户层禁止修改检测参数。
    """

    def __init__(
        self,
        baseline: PolicyLayer | Mapping[str, Any] | str | Path,
        provider: PolicyProvider | None = None,
    ) -> None:
        self._baseline: PolicyLayer = _load_baseline_layer(baseline)
        self._provider: PolicyProvider | None = provider

    @property
    def baseline(self) -> PolicyLayer:
        """返回系统基线策略层。"""
        return self._baseline

    def resolve(self, identity: Identity) -> EffectivePolicy:
        """解析指定身份的生效策略。

        参数:
            identity: 可信身份（tenant_id / user_id / session_id）。

        异常:
            PolicyValidationError: 租户缺失、用户越权、策略非法或合并结果非法。
        """
        base_data: dict[str, Any] = copy.deepcopy(dict(self._baseline.data))
        sources: list[str] = [self._baseline.policy_id]
        tenant_layer: PolicyLayer | None = None
        user_layer: PolicyLayer | None = None

        if self._provider is not None:
            tenant_layer = self._provider.get_tenant_layer(identity.tenant_id)
            if tenant_layer is None:
                raise PolicyValidationError(f"未找到租户策略: {identity.tenant_id!r}")
            if tenant_layer.tenant_id and tenant_layer.tenant_id != identity.tenant_id:
                raise PolicyValidationError(
                    f"租户策略 tenant_id 不匹配: 期望 {identity.tenant_id!r}，"
                    f"实际 {tenant_layer.tenant_id!r}"
                )
            sources.append(tenant_layer.policy_id)
            self._check_tenant_risk_threshold(base_data, tenant_layer)
            self._apply_tenant_layer(base_data, tenant_layer)

            user_layer = self._provider.get_user_layer(identity.tenant_id, identity.user_id)
            if user_layer is not None:
                if user_layer.tenant_id and user_layer.tenant_id != identity.tenant_id:
                    raise PolicyValidationError(
                        f"用户策略 tenant_id 不匹配: 期望 {identity.tenant_id!r}，"
                        f"实际 {user_layer.tenant_id!r}"
                    )
                if user_layer.user_id and user_layer.user_id != identity.user_id:
                    raise PolicyValidationError(
                        f"用户策略 user_id 不匹配: 期望 {identity.user_id!r}，"
                        f"实际 {user_layer.user_id!r}"
                    )
                sources.append(user_layer.policy_id)
                self._apply_user_layer(base_data, user_layer)

        policy_id = f"effective:{self._baseline.policy_id}"
        version_parts = [self._baseline.policy_version]
        if tenant_layer is not None:
            policy_id += f":{tenant_layer.policy_id}"
            version_parts.append(tenant_layer.policy_version)
        if user_layer is not None:
            policy_id += f":{user_layer.policy_id}"
            version_parts.append(user_layer.policy_version)

        return EffectivePolicy(
            base_data,
            policy_id=policy_id,
            policy_version="/".join(version_parts),
            tenant_id=identity.tenant_id,
            user_id=identity.user_id,
            sources=tuple(sources),
        )

    @staticmethod
    def _check_tenant_risk_threshold(
        base_data: dict[str, Any], tenant_layer: PolicyLayer
    ) -> None:
        """校验租户阈值只能收紧：不得高于系统基线 risk_threshold。"""
        if "risk_threshold" not in tenant_layer.data:
            return
        baseline_threshold = base_data.get("risk_threshold")
        tenant_threshold = tenant_layer.data["risk_threshold"]
        if (
            isinstance(baseline_threshold, int)
            and not isinstance(baseline_threshold, bool)
            and isinstance(tenant_threshold, int)
            and not isinstance(tenant_threshold, bool)
            and tenant_threshold > baseline_threshold
        ):
            raise PolicyValidationError(
                f"租户 risk_threshold({tenant_threshold}) 不得高于系统基线"
                f"（{baseline_threshold}）：阈值只允许收紧，不允许放宽"
            )

    @staticmethod
    def _apply_tenant_layer(base_data: dict[str, Any], tenant_layer: PolicyLayer) -> None:
        """把租户层合并进基线配置字典。"""
        # 系统锁定字段（打分参数等）由 PolicyLayer.from_dict 拒绝；此处再防御一次，
        # 防止绕过 from_dict 直接构造的 PolicyLayer 写入基线锁定的字段。
        locked = sorted(set(tenant_layer.data) & TENANT_DISALLOWED_KEYS)
        if locked:
            raise PolicyValidationError(
                "租户策略禁止配置系统锁定字段: " + ", ".join(locked)
            )
        base_mode = str(base_data.get("mode", "monitor")).strip().lower()
        tenant_mode: str | None = None
        for key, value in tenant_layer.data.items():
            if key in ALLOW_KEYS:
                # 租户 allow 是业务允许范围，覆盖空基线 allow。
                base_data[key] = copy.deepcopy(value)
            elif key in DENY_KEYS:
                base_data[key] = _union_lists(base_data.get(key), value)
            elif key == "tool_repeat_policies":
                existing = dict(base_data.get(key) or {})
                existing.update(copy.deepcopy(dict(value)))
                base_data[key] = existing
            elif key == "tool_category_map":
                existing_map = dict(base_data.get(key) or {})
                existing_map.update(copy.deepcopy(dict(value)))
                base_data[key] = existing_map
            elif key == "tool_registry":
                existing_registry = dict(base_data.get(key) or {})
                existing_registry.update(copy.deepcopy(dict(value)))
                base_data[key] = existing_registry
            elif key == "mode":
                tenant_mode = str(value).strip().lower()
                if tenant_mode not in _VALID_MODES:
                    raise PolicyValidationError(
                        f"租户 mode 取值非法: {value!r}，仅支持 monitor / enforce"
                    )
            else:
                base_data[key] = copy.deepcopy(value)

        # 系统基线为 enforce 时租户不可降级到 monitor。
        if tenant_mode is not None:
            base_data["mode"] = (
                "enforce" if "enforce" in {base_mode, tenant_mode} else "monitor"
            )

    @staticmethod
    def _apply_user_layer(base_data: dict[str, Any], user_layer: PolicyLayer) -> None:
        """把用户层合并进已合并租户的配置字典。"""
        for key, value in user_layer.data.items():
            if key in ALLOW_KEYS:
                tenant_allow = [str(item) for item in base_data.get(key) or []]
                entries = [str(item) for item in value]
                rejected = [
                    entry
                    for entry in entries
                    if not _check_user_allow_covered(key, entry, tenant_allow)
                ]
                if rejected:
                    raise PolicyValidationError(
                        f"用户策略越权: {key} 中的 {rejected!r} 未被租户允许范围覆盖"
                    )
                # 用户显式配置（包括 []）即收窄，不再继承租户 allow。
                base_data[key] = entries
            elif key in DENY_KEYS:
                base_data[key] = _union_lists(base_data.get(key), value)
            else:
                # PolicyLayer.from_dict 已拦截用户层非 allow/deny 字段。
                raise PolicyValidationError(f"用户策略不允许配置字段: {key}")
