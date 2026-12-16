"""任务锚点评分模块：TF-IDF 余弦相似度评估工具调用与任务的相关性。

设计意图（与文档 6.3 一致）：
- 锚点默认取第一条用户消息；仅当用户显式输入切换词（如「换个任务」
  「接下来做」）时更新锚点；Agent 思考输出、工具返回结果一律不修改锚点。
  语义识别易引入误报，因此锚点更新采用简单规则。
- 使用 scikit-learn TfidfVectorizer（字符级 n-gram，适配中文短文本）计算
  「工具名+参数文本」与锚点的余弦相似度，值域 0-1。
- 相似度低于配置阈值时返回低相关标记，由中间件追加罚分；本模块只输出
  分数与标记，不直接参与判定，保持职责单一。
"""

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from agent_toolguard.config.loader import ConfigLoader


class AnchorManager:
    """维护单个会话的任务锚点并提供调用相关性评分。"""

    def __init__(self, config: ConfigLoader) -> None:
        """初始化锚点管理器，读取阈值、罚分与切换词配置。

        参数:
            config: 已加载 rules.yaml 的配置加载器。
        """
        self._anchor_text: str = ""
        self._threshold: float = config.anchor_threshold
        self._penalty: int = config.anchor_low_similarity_penalty
        self._switch_patterns: list[str] = config.anchor_switch_patterns
        # 字符级 2-3 gram：中文无空格分词，字符 n-gram 对短文本稳定且零依赖。
        self._vectorizer: TfidfVectorizer = TfidfVectorizer(
            analyzer="char_wb", ngram_range=(2, 3)
        )

    @property
    def anchor_text(self) -> str:
        """返回当前任务锚点文本（未设置时为空字符串）。"""
        return self._anchor_text

    def reset(self) -> None:
        """清空当前会话的任务锚点（会话隔离用）。

        返回:
            None: 原地重置，下一条用户消息将重新作为首条锚点。
        """
        self._anchor_text = ""

    def maybe_update_anchor(self, user_text: str) -> bool:
        """按锚点更新规则处理一条用户消息。

        规则：锚点为空时取首条消息；否则仅当消息包含显式切换词时更新为
        该消息全文；其余情况不修改锚点。

        参数:
            user_text: 用户消息原文。

        返回:
            bool: 本次是否更新了锚点。
        """
        text: str = user_text.strip()
        if not text:
            return False
        if not self._anchor_text:
            self._anchor_text = text
            return True
        if any(pattern in text for pattern in self._switch_patterns):
            self._anchor_text = text
            return True
        return False

    def score_call(self, tool_name: str, arguments_text: str) -> tuple[float, bool]:
        """计算一次工具调用与任务锚点的余弦相似度。

        参数:
            tool_name: 工具名称。
            arguments_text: 工具参数文本（JSON 序列化字符串）。

        返回:
            tuple[float, bool]: (anchor_score 取值 0-1, 是否低于阈值)。
            锚点或调用文本为空时返回保守值 1.0（不罚分，避免误报）。
        """
        if not self._anchor_text or not (tool_name + arguments_text).strip():
            return 1.0, False
        # 每次以 [锚点, 调用文本] 两句重建词表：样本固定为 2，结果确定性可复现。
        matrix = self._vectorizer.fit_transform(
            [self._anchor_text, f"{tool_name} {arguments_text}"]
        )
        similarity: float = float(cosine_similarity(matrix[0:1], matrix[1:2])[0][0])
        return similarity, similarity < self._threshold

    @property
    def low_similarity_penalty(self) -> int:
        """返回低相似度罚分配置值（供中间件决策参考）。"""
        return self._penalty
