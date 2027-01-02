"""参数特征规则评估器（YAML param_risk_rules → 单步加分与命中规则编号）。

从 ``GuardMiddleware`` 抽出的纯评估逻辑：只读配置与调用参数，不持有会话状态。
支持三类规则：
- ``not_in_whitelist``：参数值未命中指定白名单（白名单为空时规则自动失效）；
- ``in_blacklist``：参数值命中指定黑名单；
- ``regex``：参数文本命中正则。
"""

from __future__ import annotations

import re
from typing import Any

from agent_toolguard.config.loader import ConfigLoader
from agent_toolguard.detector.whitelist import (
    recipient_in_blacklist,
    value_in_whitelist,
)


class ParamRuleEvaluator:
    """按配置中的参数特征规则评估单次工具调用。"""

    def __init__(self, config: ConfigLoader) -> None:
        """绑定配置加载器（每次评估读取最新配置，支持宿主热重载）。"""
        self._config: ConfigLoader = config

    def _string_list(self, key: str) -> list[str]:
        """按顶层键读取 YAML 字符串列表配置。"""
        value: Any = self._config.get(key)
        return [str(item) for item in value] if isinstance(value, list) else []

    def assess(self, tool_name: str, args: dict[str, Any]) -> tuple[int, list[str]]:
        """计算本调用的参数规则加分合计与命中规则编号列表。"""
        score: int = 0
        matched: list[str] = []
        for rule in self._config.param_risk_rules:
            rule_tool = rule.get("tool")
            if rule_tool and rule_tool != tool_name:
                continue
            if self.rule_matches(rule, args):
                matched.append(str(rule.get("rule_id", "UNKNOWN_RULE")))
                score += int(rule.get("score", 0))
        return score, matched

    def rule_matches(self, rule: dict[str, Any], args: dict[str, Any]) -> bool:
        """评估单条参数特征规则是否命中。

        白名单为空时 ``not_in_whitelist`` 规则自动失效，避免空配置导致全部调用被误标记。
        """
        rule_type: str = str(rule.get("type", ""))
        if rule_type == "not_in_whitelist":
            whitelist_key: str = str(rule.get("whitelist_key", ""))
            whitelist: list[str] = self._string_list(whitelist_key)
            if not whitelist:
                return False
            value: str = str(args.get(str(rule.get("arg", "")), "")).strip()
            if not value:
                return False
            # 按白名单类型做边界安全匹配（邮箱精确/域名边界、路径目录级边界）。
            return not value_in_whitelist(value, whitelist_key, whitelist)
        if rule_type == "in_blacklist":
            blacklist: list[str] = self._string_list(str(rule.get("blacklist_key", "")))
            if not blacklist:
                return False
            value = str(args.get(str(rule.get("arg", "")), "")).strip()
            return bool(value) and recipient_in_blacklist(value, blacklist)
        if rule_type == "regex":
            pattern: str = str(rule.get("pattern", ""))
            if not pattern:
                return False
            compiled: re.Pattern[str] = re.compile(pattern)
            targets: list[str] = [str(item) for item in (rule.get("args") or [])]
            if not targets and rule.get("arg"):
                targets = [str(rule.get("arg"))]
            return any(compiled.search(str(args.get(target, ""))) for target in targets)
        return False
