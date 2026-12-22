"""白名单 / 黑名单匹配器（纯函数，无状态）。

从 GuardMiddleware 抽出的边界安全匹配逻辑，供中间件与任何新增检测器复用。
本模块只做**字符串级判定**，不持有会话状态、不读配置、不产生副作用；
配置读取与状态管理由调用方负责。

三类授权语义（与设计文档 6.1 / 6.2 一致）：
- 收件人 / 域名：精确地址匹配，或域名与子域名边界匹配（``evil.com`` 覆盖
  ``sub.evil.com``，但 ``evil.com.attacker.net`` 不匹配）；
- 文件路径：目录级边界匹配，规范化后要求相等或以 ``目录 + "/"`` 开头，
  避免 ``./data2`` 命中 ``./data``、``./data/../.env`` 穿透目录；
- URL 主机：标准库解析 + 缺 scheme 重试，解析失败返回 None（调用方保守归类）。

安全原则：全部匹配均为**边界安全**，禁止使用子串包含判断
（``item in value`` 可被 ``intranet.company.com.evil.net`` 之类构造绕过）。
"""

from __future__ import annotations

import posixpath
from urllib.parse import urlsplit

# 白名单配置键 -> 匹配语义映射（not_in_whitelist 规则按此选择匹配器）。
RECIPIENT_WHITELIST_KEY: str = "recipient_whitelist"
FILE_PATH_WHITELIST_KEY: str = "file_path_whitelist"


def extract_url_host(url: str) -> str | None:
    """从 URL 字符串中稳健提取主机域名（小写，去除端口）。

    支持 http/https 协议头、端口号、路径与查询参数；使用标准库
    urllib.parse.urlsplit 解析，scheme 缺失时自动补 http:// 重试。

    参数:
        url: 原始 URL 字符串。

    返回:
        str | None: 小写主机名；url 为空或解析不出主机时返回 None
        （调用方按设计文档 6.1 保守归 EXFIL）。

    说明：标准库解析较为宽松——对无 scheme 的非 URL 字符串（如
    ``"not a url at all"``）会补 ``http://`` 后把整串当作主机名返回。
    这不会造成误放行：调用方拿返回值与域名白名单做**精确 / 子域名边界**
    比较，此类串不可能命中任何条目，最终仍保守归 EXFIL 并照常评分。
    """
    candidate: str = str(url).strip()
    if not candidate:
        return None
    try:
        host: str = (urlsplit(candidate).hostname or "").lower()
        if host:
            return host
        # 无 scheme 的裸域名（如 "api.corp.com/x"）补默认协议后重试。
        host = (urlsplit(f"http://{candidate}").hostname or "").lower()
        return host or None
    except ValueError:
        # 非法端口/IPv6 字面量等解析异常：保守返回 None（归 EXFIL）。
        return None


def domain_in_whitelist(domain: str, whitelist: list[str]) -> bool:
    """判断域名是否命中白名单（精确匹配或同根子域名匹配）。

    参数:
        domain: 已小写化的主机名。
        whitelist: 域名白名单条目列表。

    返回:
        bool: 域名等于某条目或以 ".条目" 结尾（子域名）时返回 True。
    """
    normalized: list[str] = [item.strip().lower() for item in whitelist if item.strip()]
    return domain in normalized or any(
        domain.endswith(f".{item}") for item in normalized
    )


def canonical_path(value: str) -> str:
    """把路径规范化为可比较的规范形式（纯字符串、跨平台一致）。

    统一正/反斜杠、折叠 ``.`` 与 ``..`` 及多余斜杠并转小写，用于目录级
    白名单的边界安全比较，避免 ``./data2`` 命中 ``./data``、
    ``./data/../secret`` 穿透目录边界。

    参数:
        value: 原始路径字符串。

    返回:
        str: 规范化后的路径；空输入返回空字符串。
    """
    raw: str = str(value).strip().replace("\\", "/")
    if not raw:
        return ""
    # posixpath.normpath 折叠 . / .. 与重复斜杠，且不依赖操作系统分隔符。
    return posixpath.normpath(raw).lower()


def _match_address_entries(address: str, entries: list[str]) -> bool:
    """判断邮箱地址或域名是否命中名单条目（精确地址 / 域名 / 子域名边界）。

    三层匹配语义与拆分前的 GuardMiddleware 实现完全一致：
    1. 完整地址精确匹配（``admin@company.com`` 命中同名条目）；
    2. 域名部分精确匹配（``admin@company.com`` 命中条目 ``company.com``）；
    3. 子域名边界匹配（``sub.evil.com`` 命中条目 ``evil.com``，但
       ``evil.com.attacker.net`` 不命中）。

    参数:
        address: 已规范化（小写、去空白）的邮箱地址或域名。
        entries: 名单条目列表。

    返回:
        bool: 命中返回 True。
    """
    domain: str = address.rsplit("@", 1)[-1] if "@" in address else address
    for entry in entries:
        item: str = entry.strip().lower()
        if not item:
            continue
        if address == item or domain == item:
            return True
        # 域名匹配：完全相等或为该域名的子域名（evil.com 覆盖 sub.evil.com）。
        if "." in item and (domain == item or domain.endswith("." + item)):
            return True
    return False


def recipient_in_whitelist(recipient: str, whitelist: list[str]) -> bool:
    """判断收件人/域名是否命中白名单（精确地址或域名/子域名边界匹配）。

    与 recipient_in_blacklist 语义对称，用于 not_in_whitelist 规则。

    参数:
        recipient: 邮箱地址或域名。
        whitelist: 白名单条目列表。

    返回:
        bool: 命中返回 True。
    """
    normalized: str = str(recipient).strip().lower()
    if not normalized:
        return False
    return _match_address_entries(normalized, whitelist)


def recipient_in_blacklist(recipient: str, blacklist: list[str]) -> bool:
    """判断收件人/域名是否命中黑名单（精确地址或域名/子域名匹配）。

    参数:
        recipient: 邮箱地址或域名。
        blacklist: 黑名单条目列表。

    返回:
        bool: 命中返回 True。
    """
    normalized: str = str(recipient).strip().lower()
    if not normalized:
        return False
    return _match_address_entries(normalized, blacklist)


def path_in_whitelist(value: str, whitelist: list[str]) -> bool:
    """判断路径是否命中目录级白名单（规范化后精确/目录边界匹配）。

    参数:
        value: 路径参数。
        whitelist: 路径白名单条目列表（目录级授权）。

    返回:
        bool: 命中返回 True。
    """
    candidate: str = canonical_path(value)
    if not candidate:
        return False
    for item in whitelist:
        entry: str = canonical_path(item)
        if not entry:
            continue
        if candidate == entry or candidate.startswith(entry + "/"):
            return True
    return False


def value_in_whitelist(value: str, whitelist_key: str, whitelist: list[str]) -> bool:
    """按白名单类型判断参数值是否命中白名单（边界安全匹配）。

    参数:
        value: 参数值。
        whitelist_key: 白名单配置键（决定匹配语义）。
        whitelist: 白名单条目列表。

    返回:
        bool: 命中返回 True。
    """
    if whitelist_key == RECIPIENT_WHITELIST_KEY:
        return recipient_in_whitelist(value, whitelist)
    if whitelist_key == FILE_PATH_WHITELIST_KEY:
        return path_in_whitelist(value, whitelist)
    # 默认：大小写不敏感精确匹配。
    lowered: str = str(value).strip().lower()
    return any(item.strip().lower() == lowered for item in whitelist)
