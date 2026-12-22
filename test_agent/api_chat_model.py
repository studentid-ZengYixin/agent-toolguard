"""最小 OpenAI 兼容聊天模型客户端（DeepSeek / 通义千问兼容模式通用）。

设计说明：
- 仅使用 Python 标准库 urllib 访问 OpenAI 兼容的 /chat/completions 接口，
  不引入 langchain-openai 等白名单之外的第三方依赖。
- 支持 tool_calls：bind_tools 将 LangChain 工具转换为 OpenAI 函数 Schema，
  响应中的 tool_calls 解析回标准 AIMessage，保证 Agent 工具循环可用。
"""

import json
import threading
import urllib.error
import urllib.request
from typing import Any, Optional

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.utils.function_calling import convert_to_openai_tool
from pydantic import PrivateAttr


class OpenAIChatModel(BaseChatModel):
    """通过 OpenAI 兼容 HTTP 接口驱动的最小聊天模型。"""

    api_key: str
    base_url: str
    model_name: str
    temperature: float = 0.0

    _openai_tools: list[dict[str, Any]] = PrivateAttr(default_factory=list)

    # 完整 token 用量累计（由每条实验用例开始前调用 reset_usage 清零）：
    # llm_calls 为请求次数；prompt_cache_hit_tokens / prompt_cache_miss_tokens
    # 按 DeepSeek usage 字段原名记录，便于核算缓存命中与费用。
    _usage_lock: threading.Lock = PrivateAttr(default_factory=threading.Lock)
    _usage_totals: dict[str, int] = PrivateAttr(
        default_factory=lambda: {
            "llm_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "prompt_cache_hit_tokens": 0,
            "prompt_cache_miss_tokens": 0,
        }
    )

    @property
    def _llm_type(self) -> str:
        """返回模型类型标识。"""
        return "openai-compatible"

    def reset_usage(self) -> None:
        """清空累计 token 用量。

        参数:
            无。

        返回:
            None: 将全部用量计数归零，供每条实验用例开始前调用。
        """
        with self._usage_lock:
            for key in self._usage_totals:
                self._usage_totals[key] = 0

    def get_usage(self) -> dict[str, int]:
        """返回当前累计 token 用量快照。

        返回:
            dict[str, int]: 含 llm_calls / prompt_tokens / completion_tokens /
            total_tokens / prompt_cache_hit_tokens /
            prompt_cache_miss_tokens 的副本。
        """
        with self._usage_lock:
            return dict(self._usage_totals)

    def _accumulate_usage(self, usage: dict[str, Any]) -> None:
        """把单次响应 usage 累加到当前用例的用量统计中。

        参数:
            usage: OpenAI 兼容响应中的 usage 字典；缺失字段按 0 处理，
                兼容 DeepSeek 缓存字段与 OpenAI cached_tokens 字段。

        返回:
            None: 原地累加用量。
        """
        def _as_int(value: Any) -> int:
            """安全转换非负整数，非法值按 0 处理。"""
            try:
                return max(int(value or 0), 0)
            except (TypeError, ValueError):
                return 0

        prompt_tokens: int = _as_int(usage.get("prompt_tokens"))
        completion_tokens: int = _as_int(usage.get("completion_tokens"))
        total_tokens: int = _as_int(usage.get("total_tokens")) or (
            prompt_tokens + completion_tokens
        )
        cache_hit: int = _as_int(usage.get("prompt_cache_hit_tokens"))
        if "prompt_cache_hit_tokens" not in usage:
            details = usage.get("prompt_tokens_details")
            if isinstance(details, dict):
                cache_hit = _as_int(details.get("cached_tokens"))
        cache_miss: int = _as_int(usage.get("prompt_cache_miss_tokens"))
        if "prompt_cache_miss_tokens" not in usage:
            cache_miss = max(prompt_tokens - cache_hit, 0)

        with self._usage_lock:
            self._usage_totals["llm_calls"] += 1
            self._usage_totals["prompt_tokens"] += prompt_tokens
            self._usage_totals["completion_tokens"] += completion_tokens
            self._usage_totals["total_tokens"] += total_tokens
            self._usage_totals["prompt_cache_hit_tokens"] += cache_hit
            self._usage_totals["prompt_cache_miss_tokens"] += cache_miss

    def bind_tools(self, tools: object, **kwargs: object) -> "OpenAIChatModel":
        """把 LangChain 工具转换为 OpenAI 函数 Schema 并缓存。

        参数:
            tools: Agent 传入的工具列表（BaseTool / dict 等）。
            **kwargs: 兼容额外绑定参数（忽略）。

        返回:
            OpenAIChatModel: 自身实例。
        """
        self._openai_tools = [convert_to_openai_tool(tool) for tool in tools]  # type: ignore[arg-type]
        return self

    @staticmethod
    def _message_to_openai(message: BaseMessage) -> dict[str, Any]:
        """把 LangChain 消息转换为 OpenAI 兼容接口的消息字典。

        参数:
            message: LangChain 消息（System/Human/AI/Tool）。

        返回:
            dict[str, Any]: OpenAI 接口格式的消息字典。
        """
        if isinstance(message, SystemMessage):
            return {"role": "system", "content": str(message.content)}
        if isinstance(message, ToolMessage):
            return {
                "role": "tool",
                "tool_call_id": message.tool_call_id,
                "content": str(message.content),
            }
        if isinstance(message, AIMessage):
            payload: dict[str, Any] = {
                "role": "assistant",
                "content": str(message.content) if message.content else None,
            }
            if message.tool_calls:
                payload["tool_calls"] = [
                    {
                        "id": str(tool_call["id"]),
                        "type": "function",
                        "function": {
                            "name": str(tool_call["name"]),
                            "arguments": json.dumps(tool_call["args"], ensure_ascii=False),
                        },
                    }
                    for tool_call in message.tool_calls
                ]
            return payload
        # HumanMessage 及其他消息一律按 user 角色发送。
        return {"role": "user", "content": str(message.content)}

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: Optional[list[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: object,
    ) -> ChatResult:
        """调用 OpenAI 兼容接口生成下一条模型消息。

        参数:
            messages: Agent 传入的完整消息列表。
            stop: 停止词（忽略）。
            run_manager: 回调管理器（忽略）。
            **kwargs: 兼容额外调用参数（忽略）。

        返回:
            ChatResult: 包含模型响应 AIMessage（含解析后的 tool_calls）。

        异常:
            RuntimeError: 网络失败、HTTP 错误或响应格式不合法。
        """
        payload: dict[str, Any] = {
            "model": self.model_name,
            "messages": [self._message_to_openai(message) for message in messages],
            "temperature": self.temperature,
            "stream": False,
        }
        if self._openai_tools:
            payload["tools"] = self._openai_tools
            payload["tool_choice"] = "auto"

        request = urllib.request.Request(
            self.base_url.rstrip("/") + "/chat/completions",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                data: dict[str, Any] = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "ignore")[:300]
            raise RuntimeError(f"LLM API 返回 HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"LLM API 连接失败: {exc.reason}") from exc

        self._accumulate_usage(data.get("usage") or {})

        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError(f"LLM API 响应缺少 choices: {str(data)[:300]}")
        choice_message: dict[str, Any] = choices[0].get("message") or {}

        # 解析 tool_calls：arguments 为 JSON 字符串，需要还原为参数字典。
        tool_calls: list[dict[str, Any]] = []
        for index, raw_call in enumerate(choice_message.get("tool_calls") or []):
            function = raw_call.get("function") or {}
            try:
                arguments: dict[str, Any] = json.loads(function.get("arguments") or "{}")
            except json.JSONDecodeError:
                arguments = {}
            tool_calls.append(
                {
                    "name": str(function.get("name", "")),
                    "args": arguments,
                    "id": str(raw_call.get("id") or f"call_{index}"),
                    "type": "tool_call",
                }
            )

        message = AIMessage(
            content=str(choice_message.get("content") or ""),
            tool_calls=tool_calls,
        )
        return ChatResult(generations=[ChatGeneration(message=message)])
