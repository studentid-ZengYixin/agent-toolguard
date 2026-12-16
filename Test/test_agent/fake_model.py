"""FakeLLM：脚本化伪聊天模型（离线确定性验证用）。

仅用于验收与演示：按脚本顺序返回预设 AIMessage，精确模拟「模型发起工具
调用」的循环。接入真实 API 时由 model_factory 切换模型，Agent 与中间件
代码不变。
"""

from typing import Optional

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import PrivateAttr


class ScriptedChatModel(BaseChatModel):
    """按脚本顺序返回预设 AIMessage 的最小伪模型（FakeLLM）。"""

    responses: list[BaseMessage]
    _cursor: int = PrivateAttr(default=0)

    @property
    def _llm_type(self) -> str:
        """返回伪模型类型标识。"""
        return "scripted-chat-model"

    def bind_tools(self, tools: object, **kwargs: object) -> "ScriptedChatModel":
        """忽略工具绑定参数并返回自身，保证 Agent 构建流程可完成。

        参数:
            tools: Agent 传入的工具列表（伪模型忽略）。
            **kwargs: 兼容各版本 bind_tools 的额外参数（忽略）。

        返回:
            ScriptedChatModel: 自身实例。
        """
        return self

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: Optional[list[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: object,
    ) -> ChatResult:
        """按脚本顺序返回下一条预设消息。

        参数:
            messages: Agent 传入的完整消息列表（伪模型忽略内容）。
            stop: 停止词（忽略）。
            run_manager: 回调管理器（忽略）。
            **kwargs: 兼容额外调用参数（忽略）。

        返回:
            ChatResult: 包含下一条预设 AIMessage 的生成结果。
        """
        message: BaseMessage = self.responses[self._cursor]
        self._cursor += 1
        return ChatResult(generations=[ChatGeneration(message=message)])
