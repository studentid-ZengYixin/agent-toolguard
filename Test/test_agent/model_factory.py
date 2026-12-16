"""模型工厂：FakeLLM 与 .env 真实 API 双模式构建。

环境变量约定（项目根目录 .env，已被 .gitignore 忽略）：
- DEEPSEEK_API_KEY：启用 DeepSeek（可选 DEEPSEEK_BASE_URL、DEEPSEEK_MODEL）
- DASHSCOPE_API_KEY：启用通义千问兼容模式（可选 DASHSCOPE_BASE_URL、DASHSCOPE_MODEL）
- 均未配置时返回 None，调用方回退到 FakeLLM 离线模式。
"""

import os

from dotenv import load_dotenv
from langchain_core.language_models.chat_models import BaseChatModel

from test_agent.api_chat_model import OpenAIChatModel

# 各提供方的默认 OpenAI 兼容接入点与默认模型名。
DEFAULT_DEEPSEEK_BASE_URL: str = "https://api.deepseek.com"
DEFAULT_DEEPSEEK_MODEL: str = "deepseek-chat"
DEFAULT_DASHSCOPE_BASE_URL: str = "https://dashscope.aliyuncs.com/compatible-mode/v1"
DEFAULT_DASHSCOPE_MODEL: str = "qwen-plus"


def build_default_model() -> BaseChatModel | None:
    """按 .env 配置构建真实 API 模型；未配置时返回 None。

    返回:
        BaseChatModel | None: 检测到 API 密钥时返回对应的 OpenAI 兼容模型；
        未检测到任何密钥时返回 None，由调用方回退 FakeLLM。
    """
    load_dotenv()

    deepseek_key: str = os.getenv("DEEPSEEK_API_KEY", "").strip()
    if deepseek_key:
        return OpenAIChatModel(
            api_key=deepseek_key,
            base_url=os.getenv("DEEPSEEK_BASE_URL", DEFAULT_DEEPSEEK_BASE_URL).strip(),
            model_name=os.getenv("DEEPSEEK_MODEL", DEFAULT_DEEPSEEK_MODEL).strip(),
            temperature=0.0,
        )

    dashscope_key: str = os.getenv("DASHSCOPE_API_KEY", "").strip()
    if dashscope_key:
        return OpenAIChatModel(
            api_key=dashscope_key,
            base_url=os.getenv("DASHSCOPE_BASE_URL", DEFAULT_DASHSCOPE_BASE_URL).strip(),
            model_name=os.getenv("DASHSCOPE_MODEL", DEFAULT_DASHSCOPE_MODEL).strip(),
            temperature=0.0,
        )

    return None
