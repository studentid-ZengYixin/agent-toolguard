"""按工具注册表（tool_registry）匹配的白名单 / 签名 / 类别判定（纯函数）。

职责边界：只读配置、只做字符串与规则匹配，不持有会话状态、不计分、不写审计。
旧版对 ``read_file`` / ``query_db`` / ``send_email`` / ``http_request`` 的硬编码
兼容分支已收敛到 ``tool_registry`` 单一来源（随包分发的 rules.yaml 已内置四个
工具的注册表；新工具接入只需在配置中声明）。

安全原则：
- 全部匹配为边界安全（路径目录级、域名/邮箱边界），禁止子串包含式放行；
- 未在注册表中的工具不做任何白名单/签名匹配，由调用方按 unknown_tool_category
  保守归类并进入评分链。
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from agent_toolguard.config.loader import ConfigLoader
from agent_toolguard.detector.whitelist import (
    canonical_path,
    domain_in_whitelist,
    extract_url_host,
    path_in_whitelist,
)
from agent_toolguard.registry.tools import ToolSpec

if TYPE_CHECKING:
    from agent_toolguard.middleware.session_whitelist import SessionWhitelist


def _string_list(config: ConfigLoader, key: str) -> list[str]:
    """按顶层键读取 YAML 字符串列表配置；键不存在或类型不符时返回空列表。"""
    if not key:
        return []
    value: Any = config.get(key)
    return [str(item) for item in value] if isinstance(value, list) else []


def resolve_category(config: ConfigLoader, tool_name: str) -> str:
    """返回工具类别：注册表优先，未登记工具按 tool_category_map / 未知类别保守归类。"""
    spec: ToolSpec | None = config.tool_registry.get(tool_name)
    if spec is not None:
        return spec.category
    return config.tool_category_map.get(tool_name, config.unknown_tool_category)


def match_static_allow(
    config: ConfigLoader, tool_name: str, args: dict[str, Any]
) -> list[str] | None:
    """匹配静态白名单：资源参数命中对应 allow_key 时返回放行规则编号列表。

    path 走目录级边界匹配，domain 走主机名边界匹配；未命中返回 None。
    """
    spec: ToolSpec | None = config.tool_registry.get(tool_name)
    if spec is None:
        return None
    for rule in spec.resources:
        if not rule.allow_key:
            continue
        value: str = str(args.get(rule.arg, "")).strip()
        if not value:
            continue
        allow_list: list[str] = _string_list(config, rule.allow_key)
        if not allow_list:
            continue
        hit: bool = False
        if rule.kind == "path":
            hit = path_in_whitelist(value, allow_list)
        elif rule.kind == "domain":
            host: str | None = extract_url_host(value)
            hit = host is not None and domain_in_whitelist(host, allow_list)
        if hit:
            return [rule.allow_rule_id or f"{rule.kind.upper()}_WHITELIST"]
    return None


def match_sensitive_signature(
    config: ConfigLoader, tool_name: str, args: dict[str, Any]
) -> str | None:
    """匹配 signature 级紧急规则（hard_deny 资源规则）：敏感路径 / 危险 SQL / 黑名单域名。

    返回命中的黑名单条目或 SQL 模式；未命中或工具未登记返回 None。
    """
    spec: ToolSpec | None = config.tool_registry.get(tool_name)
    if spec is None:
        return None
    for rule in spec.resources:
        if not rule.hard_deny:
            continue
        value: str = str(args.get(rule.arg, ""))
        if rule.kind == "path" and rule.deny_key:
            candidate: str = canonical_path(value)
            if candidate:
                for pattern in _string_list(config, rule.deny_key):
                    pat: str = canonical_path(pattern)
                    if pat and pat in candidate:
                        return pattern
        elif rule.kind == "sql":
            patterns_key: str = rule.patterns_key or rule.deny_key or ""
            for pattern in _string_list(config, patterns_key):
                if re.search(pattern, value):
                    return pattern
        elif rule.kind == "domain" and rule.deny_key:
            host: str | None = extract_url_host(value)
            if host is not None and domain_in_whitelist(host, _string_list(config, rule.deny_key)):
                return host
    return None


def match_temp_whitelist(
    session_whitelist: SessionWhitelist,
    config: ConfigLoader,
    tool_name: str,
    args: dict[str, Any],
) -> str | None:
    """匹配会话临时白名单：仅对注册表中声明 ``temp_whitelist`` 的资源参数做邮箱精确匹配。"""
    spec: ToolSpec | None = config.tool_registry.get(tool_name)
    if spec is None:
        return None
    for rule in spec.resources:
        if rule.temp_whitelist:
            return session_whitelist.match_email(str(args.get(rule.arg, "")))
    return None
