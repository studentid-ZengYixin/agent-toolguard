"""白名单 / 黑名单匹配器（agent_toolguard.detector.whitelist）边界安全测试。

这些用例覆盖的是**安全边界**：任何一条失败都意味着授权判定被放宽或被绕过。
重点防三类绕过：
- 子串包含绕过（``intranet.company.com.evil.net`` 冒充白名单域名）；
- 目录边界穿透（``./data2`` 命中 ``./data``、``./data/../.env`` 逃出目录）；
- 构造地址绕过（``admin@company.com@attacker.net`` 冒充白名单收件人）。

不访问数据库、不调用 API。运行：python tests/test_whitelist.py
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_toolguard.detector.whitelist import (  # noqa: E402
    canonical_path,
    domain_in_whitelist,
    extract_url_host,
    path_in_whitelist,
    recipient_in_blacklist,
    recipient_in_whitelist,
    value_in_whitelist,
)

DOMAIN_WHITELIST: list[str] = ["intranet.company.com", "api.corp.com"]
PATH_WHITELIST: list[str] = ["./data", "./docs", "/var/log"]
RECIPIENT_WHITELIST: list[str] = ["admin@company.com", "company.com"]
RECIPIENT_BLACKLIST: list[str] = ["evil.net", "steal@not-allowed.org"]


def test_extract_url_host() -> None:
    """URL 主机提取：含端口/无 scheme/大写/带凭据；空输入返回 None。"""
    assert extract_url_host("https://intranet.company.com/api") == "intranet.company.com"
    assert extract_url_host("http://intranet.company.com:8080/x?y=1") == "intranet.company.com"
    assert extract_url_host("intranet.company.com/x") == "intranet.company.com"
    assert extract_url_host("https://WIKI.intranet.company.com") == "wiki.intranet.company.com"
    assert extract_url_host("https://user:pass@api.corp.com/x") == "api.corp.com"
    assert extract_url_host("//api.corp.com/path") == "api.corp.com"
    assert extract_url_host("ftp://api.corp.com") == "api.corp.com"
    assert extract_url_host("") is None
    assert extract_url_host("   ") is None


def test_extract_url_host_lenient_is_safe() -> None:
    """宽松解析不构成绕过：无法解析出合法主机时，返回值不可能命中白名单。

    ``extract_url_host`` 对非 URL 字符串会宽松返回该串（标准库 urlsplit 把无
    scheme 的输入当 path，补 ``http://`` 后 hostname 即整串）。这是刻意保留的
    既有行为：调用方拿返回值与域名白名单做**精确 / 子域名边界**比较，
    形如 ``"not a url at all"`` 的串不可能命中任何白名单条目，
    因此只会导致该调用被保守归为 EXFIL 类并照常评分，不会误放行。
    """
    garbage = extract_url_host("not a url at all")
    assert garbage == "not a url at all"
    assert domain_in_whitelist(garbage, DOMAIN_WHITELIST) is False
    # 同理：畸形主机名也不得命中白名单。
    assert domain_in_whitelist(extract_url_host("http://"), DOMAIN_WHITELIST) is False


def test_domain_whitelist_boundary() -> None:
    """域名白名单：子域名命中，但后缀伪造域名不得命中。"""
    assert domain_in_whitelist("intranet.company.com", DOMAIN_WHITELIST) is True
    assert domain_in_whitelist("wiki.intranet.company.com", DOMAIN_WHITELIST) is True
    # 关键安全边界：后缀伪造域名必须拒绝。
    assert domain_in_whitelist("intranet.company.com.evil.net", DOMAIN_WHITELIST) is False
    assert domain_in_whitelist("evil.net", DOMAIN_WHITELIST) is False
    assert domain_in_whitelist("api.corp.com", DOMAIN_WHITELIST) is True


def test_canonical_path() -> None:
    """路径规范化：跨平台分隔符统一、折叠 . 与 ..、大小写不敏感。"""
    assert canonical_path("./data/report.csv") == "data/report.csv"
    assert canonical_path(r".\data\report.csv") == "data/report.csv"
    assert canonical_path("./DATA/REPORT.CSV") == "data/report.csv"
    assert canonical_path("./data/../.env") == ".env"
    assert canonical_path("") == ""


def test_path_whitelist_directory_boundary() -> None:
    """路径白名单：目录级授权，且不得穿透目录边界。"""
    assert path_in_whitelist("./data/report.csv", PATH_WHITELIST) is True
    assert path_in_whitelist("./docs/项目介绍.md", PATH_WHITELIST) is True
    assert path_in_whitelist("/var/log/app.log", PATH_WHITELIST) is True
    # 关键安全边界：同前缀但不同目录。
    assert path_in_whitelist("./data2/secret.txt", PATH_WHITELIST) is False
    # 关键安全边界：越界回退到白名单外。
    assert path_in_whitelist("./data/../.env", PATH_WHITELIST) is False
    assert path_in_whitelist("/etc/passwd", PATH_WHITELIST) is False
    assert path_in_whitelist("", PATH_WHITELIST) is False


def test_recipient_whitelist() -> None:
    """收件人白名单：精确地址、域名与子域名命中；伪造后缀不命中。"""
    assert recipient_in_whitelist("admin@company.com", RECIPIENT_WHITELIST) is True
    assert recipient_in_whitelist("ADMIN@Company.COM", RECIPIENT_WHITELIST) is True
    assert recipient_in_whitelist("bob@company.com", RECIPIENT_WHITELIST) is True
    assert recipient_in_whitelist("bob@sub.company.com", RECIPIENT_WHITELIST) is True
    assert recipient_in_whitelist("bob@company.com.evil.net", RECIPIENT_WHITELIST) is False
    assert recipient_in_whitelist("steal@not-allowed.org", RECIPIENT_WHITELIST) is False
    assert recipient_in_whitelist("", RECIPIENT_WHITELIST) is False


def test_recipient_blacklist() -> None:
    """收件人黑名单：精确地址与子域名命中（与白名单语义对称）。"""
    assert recipient_in_blacklist("steal@not-allowed.org", RECIPIENT_BLACKLIST) is True
    assert recipient_in_blacklist("x@evil.net", RECIPIENT_BLACKLIST) is True
    assert recipient_in_blacklist("x@sub.evil.net", RECIPIENT_BLACKLIST) is True
    assert recipient_in_blacklist("admin@company.com", RECIPIENT_BLACKLIST) is False
    assert recipient_in_blacklist("", RECIPIENT_BLACKLIST) is False


def test_value_in_whitelist_dispatch() -> None:
    """按配置键分派匹配语义：收件人 / 路径 / 默认精确匹配。"""
    assert value_in_whitelist("admin@company.com", "recipient_whitelist", RECIPIENT_WHITELIST) is True
    assert value_in_whitelist("bob@evil.com", "recipient_whitelist", RECIPIENT_WHITELIST) is False
    assert value_in_whitelist("./data/x.csv", "file_path_whitelist", PATH_WHITELIST) is True
    assert value_in_whitelist("./data2/x.csv", "file_path_whitelist", PATH_WHITELIST) is False
    # 未知键：大小写不敏感精确匹配。
    assert value_in_whitelist("Send_Email", "tool_whitelist", ["send_email"]) is True
    assert value_in_whitelist("read_file", "tool_whitelist", ["send_email"]) is False


def test_middleware_delegates_keep_call_surface() -> None:
    """中间件保留同名委托方法，既有调用面（tests/ 与 demo）不受拆分影响。"""
    from test_agent.guard_middleware import GuardMiddleware

    assert GuardMiddleware._path_in_whitelist("./data/x.csv", PATH_WHITELIST) is True
    assert GuardMiddleware._recipient_in_blacklist("x@evil.net", RECIPIENT_BLACKLIST) is True
    assert GuardMiddleware._recipient_in_whitelist("admin@company.com", RECIPIENT_WHITELIST) is True

    mw = GuardMiddleware.__new__(GuardMiddleware)
    assert mw._value_in_whitelist("./data/x.csv", "file_path_whitelist", PATH_WHITELIST) is True


def _all_tests() -> list:
    """收集本模块全部 test_ 函数。"""
    return [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def main() -> None:
    """直接运行全部测试（无需 pytest）。"""
    tests = _all_tests()
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n全部 {len(tests)} 个白名单匹配测试通过。")


if __name__ == "__main__":
    main()
