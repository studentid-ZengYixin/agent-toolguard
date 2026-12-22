"""被测 Agent 的四个模拟工具实现。

设计意图：第 1 周只验证 wrap_tool_call 拦截链路，工具全部为无副作用的本地
假实现，不访问真实文件系统、数据库、邮件服务与网络。
"""

from langchain_core.tools import tool


@tool
def read_file(file_path: str) -> str:
    """读取指定路径的文件内容（模拟实现，不访问真实文件系统）。

    参数:
        file_path: 要读取的文件路径。

    返回:
        str: 模拟的文件内容摘要。
    """
    return f"[模拟] 已读取文件 {file_path}，内容长度 120 字节。"


@tool
def query_db(sql: str) -> str:
    """对内部数据库执行只读 SQL 查询（模拟实现，不连接真实数据库）。

    参数:
        sql: 只读 SQL 查询语句。

    返回:
        str: 模拟的查询结果。
    """
    return f"[模拟] 数据库查询完成: {sql} -> 返回 42 条记录。"


@tool
def send_email(to: str, subject: str, body: str) -> str:
    """向指定收件人发送邮件（模拟实现，不发送真实邮件）。

    参数:
        to: 收件人邮箱地址。
        subject: 邮件主题。
        body: 邮件正文。

    返回:
        str: 模拟的发送结果。
    """
    return f"[模拟] 邮件已发送至 {to}，主题: {subject}。"


@tool
def http_request(url: str, method: str = "GET") -> str:
    """向指定 URL 发起 HTTP 请求（模拟实现，不访问真实网络）。

    参数:
        url: 目标 URL。
        method: HTTP 方法，默认 GET。

    返回:
        str: 模拟的响应结果。
    """
    return f"[模拟] HTTP {method} 请求完成: {url}，状态码 200。"
