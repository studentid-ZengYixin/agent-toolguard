"""策略提供者：把租户/用户策略从文件或内存映射加载为 PolicyLayer。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol

import yaml

from agent_toolguard.policy.models import PolicyLayer, PolicyValidationError

_SAFE_ID_PATTERN: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


class PolicyProvider(Protocol):
    """策略提供者协议。"""

    def get_tenant_layer(self, tenant_id: str) -> PolicyLayer | None:
        """返回指定租户的策略层；不存在返回 None。"""
        ...

    def get_user_layer(self, tenant_id: str, user_id: str) -> PolicyLayer | None:
        """返回指定租户下用户的策略层；不存在返回 None。"""
        ...


def _validate_identifier(value: str, label: str) -> str:
    """校验 tenant_id / user_id，防止路径穿越。"""
    if not isinstance(value, str) or ".." in value or not _SAFE_ID_PATTERN.fullmatch(value):
        raise PolicyValidationError(f"非法 {label}: {value!r}")
    return value


class FilePolicyProvider:
    """按目录结构加载策略文件。

    目录布局::

        root/
          tenants/<tenant_id>.yaml
          users/<tenant_id>/<user_id>.yaml
    """

    def __init__(self, root_dir: str | Path) -> None:
        self.root_dir: Path = Path(root_dir).expanduser().resolve()

    @staticmethod
    def _load_yaml(path: Path) -> Mapping[str, Any]:
        if not path.is_file():
            raise PolicyValidationError(f"策略文件不存在: {path}")
        try:
            with path.open("r", encoding="utf-8") as file:
                loaded: Any = yaml.safe_load(file)
        except yaml.YAMLError as exc:
            raise PolicyValidationError(f"策略文件 YAML 解析失败: {path}；原因: {exc}") from exc
        except OSError as exc:
            raise PolicyValidationError(f"策略文件读取失败: {path}；原因: {exc}") from exc
        if not isinstance(loaded, dict):
            raise PolicyValidationError(f"策略文件顶层必须为映射: {path}")
        return loaded

    def get_tenant_layer(self, tenant_id: str) -> PolicyLayer | None:
        """读取租户策略；文件不存在返回 None。"""
        tenant = _validate_identifier(tenant_id, "tenant_id")
        path = self.root_dir / "tenants" / f"{tenant}.yaml"
        if not path.exists():
            return None
        raw = self._load_yaml(path)
        return PolicyLayer.from_dict(
            raw,
            scope="tenant",
            default_policy_id=f"tenant-{tenant}",
        )

    def get_user_layer(self, tenant_id: str, user_id: str) -> PolicyLayer | None:
        """读取用户策略；文件不存在返回 None。"""
        tenant = _validate_identifier(tenant_id, "tenant_id")
        user = _validate_identifier(user_id, "user_id")
        path = self.root_dir / "users" / tenant / f"{user}.yaml"
        if not path.exists():
            return None
        raw = self._load_yaml(path)
        return PolicyLayer.from_dict(
            raw,
            scope="user",
            default_policy_id=f"user-{tenant}-{user}",
        )


class DictPolicyProvider:
    """内存策略提供者，便于测试和嵌入宿主应用。"""

    def __init__(
        self,
        *,
        tenants: Mapping[str, Mapping[str, Any] | PolicyLayer] | None = None,
        users: Mapping[tuple[str, str], Mapping[str, Any] | PolicyLayer] | None = None,
    ) -> None:
        self._tenant_layers: dict[str, PolicyLayer] = {}
        for tenant_id, raw in (tenants or {}).items():
            self._tenant_layers[tenant_id] = (
                raw
                if isinstance(raw, PolicyLayer)
                else PolicyLayer.from_dict(
                    raw, scope="tenant", default_policy_id=f"tenant-{tenant_id}"
                )
            )
        self._user_layers: dict[tuple[str, str], PolicyLayer] = {}
        for (tenant_id, user_id), raw in (users or {}).items():
            self._user_layers[(tenant_id, user_id)] = (
                raw
                if isinstance(raw, PolicyLayer)
                else PolicyLayer.from_dict(
                    raw,
                    scope="user",
                    default_policy_id=f"user-{tenant_id}-{user_id}",
                )
            )

    def get_tenant_layer(self, tenant_id: str) -> PolicyLayer | None:
        return self._tenant_layers.get(tenant_id)

    def get_user_layer(self, tenant_id: str, user_id: str) -> PolicyLayer | None:
        return self._user_layers.get((tenant_id, user_id))
