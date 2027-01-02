"""会话级状态对象：单会话的风险累积、重复计数、白名单、锚点与观测快照。

``GuardMiddleware`` 通过 ``SessionRegistry``（实例内的 ``dict[session_id, SessionState]``）
按会话隔离状态：同一实例可被多个会话顺序或并发交错调用，每个会话各自维护
风险分/阶段/重复调用计数/临时白名单/锚点，互不串扰；切回旧会话时恢复到该会话
此前的状态，而不是被清空重来。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from agent_toolguard.config.loader import ConfigLoader
from agent_toolguard.detector.anchor_manager import AnchorManager
from agent_toolguard.detector.stage_tracker import StageTracker
from agent_toolguard.middleware.session_whitelist import SessionWhitelist


@dataclass(frozen=True)
class StepObservation:
    """单步检测过程的可观测快照（demo 打印与调试用）。

    属性:
        step: 步数。
        tool_name: 工具名称。
        stage_inferred: 状态机阶段（白名单命中时为 -）。
        anchor_score: 锚点相似度（白名单命中时为 -）。
        risk_delta: 本步新增风险分。
        total_risk: 会话累计风险分。
        matched_rules: 命中规则编号列表。
        verdict: 判定结果。
        action: 执行动作。
    """

    step: int
    tool_name: str
    stage_inferred: str
    anchor_score: str
    risk_delta: int
    total_risk: int
    matched_rules: list[str]
    verdict: str
    action: str


@dataclass
class SessionState:
    """单个会话的全部可变运行状态。"""

    session_id: str
    case_label: str
    stage_tracker: StageTracker
    anchor_manager: AnchorManager
    session_whitelist: SessionWhitelist = field(default_factory=SessionWhitelist)
    step: int = 0
    param_risk_total: int = 0
    total_risk: int = 0
    last_call_key: str = ""
    last_same_call_count: int = 0
    tool_call_counts: dict[str, int] = field(default_factory=dict)
    observations: list[StepObservation] = field(default_factory=list)

    @classmethod
    def create(cls, config: ConfigLoader, session_id: str, case_label: str = "-") -> "SessionState":
        """按配置新建一个干净的会话状态（阶段回到 recon、风险分与计数归零）。"""
        return cls(
            session_id=session_id,
            case_label=case_label,
            stage_tracker=StageTracker(config),
            anchor_manager=AnchorManager(config),
        )
