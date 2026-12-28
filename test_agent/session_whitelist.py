"""会话级临时白名单（有状态，从 GuardMiddleware 抽出）。

职责边界：只管「用户在本次任务中显式指定的收件人邮箱」这一类会话内授权，
以及去重刷新所需的最近用户消息记录。不负责：
- 静态配置白名单（工具 / 路径 / 域名，由 agent_toolguard/config/rules.yaml 提供，
  匹配逻辑见 agent_toolguard.detector.whitelist）；
- 锚点更新（属检测语义，留在中间件）；
- 风险评分与判定（留在中间件与状态机）。

安全模型（P0-1 修复后的信任模型）：
- 只从用户消息提取**邮箱**，不提取路径与域名——注入指令文本里出现的路径
  不应自动获得放行，路径/域名授权只认静态配置；
- 命中收件人黑名单的邮箱不进入临时白名单；
- 匹配为**精确相等**（小写化后），不使用子串包含，避免
  ``admin@company.com@attacker.net`` 之类构造绕过。
"""

from __future__ import annotations

import re
from typing import Any

from agent_toolguard.detector.whitelist import recipient_in_blacklist

# 用户消息实体提取正则：仅邮箱（路径/域名不再提取，授权只认静态配置）。
EMAIL_PATTERN: "re.Pattern[str]" = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)

# 支持会话临时白名单的工具名（其余工具的授权一律走静态配置白名单）。
TEMP_WHITELIST_TOOL_EMAIL: str = "send_email"


class SessionWhitelist:
    """单个会话内的临时邮箱白名单（线程安全性由调用方会话锁保证）。"""

    def __init__(self) -> None:
        """初始化空状态。"""
        self._emails: set[str] = set()
        self._last_user_message: str = ""

    @property
    def emails(self) -> set[str]:
        """返回临时白名单邮箱集合的副本（只读观察用）。"""
        return set(self._emails)

    @property
    def last_user_message(self) -> str:
        """返回已处理的最近用户消息原文（用于刷新去重）。"""
        return self._last_user_message

    def is_new_message(self, text: str) -> bool:
        """判断该用户消息是否尚未处理过（与上次刷新内容不同）。

        参数:
            text: 用户消息原文。

        返回:
            bool: 为空或与上次相同返回 False（无需重复提取）。
        """
        return bool(text) and text != self._last_user_message

    def mark_message(self, text: str) -> None:
        """记录已处理的用户消息，供下次刷新去重。"""
        self._last_user_message = text

    def refresh_from_text(self, text: str, blacklist: list[str]) -> int:
        """从用户消息文本提取邮箱并加入临时白名单（黑名单邮箱除外）。

        参数:
            text: 用户消息原文。
            blacklist: 收件人黑名单（命中者不进入临时白名单）。

        返回:
            int: 本次新增的邮箱数量（0 表示无新增）。
        """
        added: int = 0
        for email in EMAIL_PATTERN.findall(text):
            normalized: str = email.lower()
            if normalized in self._emails:
                continue
            if recipient_in_blacklist(email, blacklist):
                continue
            self._emails.add(normalized)
            added += 1
        return added

    def match(self, tool_name: str, args: dict[str, Any]) -> str | None:
        """检查本次调用参数是否命中会话临时白名单。

        匹配对象与规则（路径/域名已不在此处理，分别由静态
        file_path_whitelist / domain_whitelist 承担）：
        - ``send_email.to``（收件人）：邮箱精确匹配。

        参数:
            tool_name: 工具名称。
            args: 工具调用参数。

        返回:
            str | None: 命中的白名单条目；未命中返回 None。
        """
        if tool_name == TEMP_WHITELIST_TOOL_EMAIL:
            return self.match_email(str(args.get("to", "")))
        # read_file / http_request 不再走临时白名单：授权由静态配置白名单承担。
        return None

    def match_email(self, value: str) -> str | None:
        """邮箱类临时白名单匹配：仅精确匹配（域名不再走临时白名单）。

        参数:
            value: send_email 的收件人参数。

        返回:
            str | None: 命中的白名单条目；未命中返回 None。
        """
        email: str = str(value).strip().lower()
        if not email:
            return None
        return email if email in self._emails else None

    def reset(self) -> None:
        """清空临时白名单与最近消息记录（用例隔离时调用）。"""
        self._emails.clear()
        self._last_user_message = ""
