"""核心检测引擎中间件：状态机 + 锚点评分 + 两层兜底 + 临时白名单 + 审计。

本模块只做**编排**：把一次工具调用依次交给各检测组件并汇总判定，
具体匹配、评分与状态逻辑分别位于：
- ``agent_toolguard.detector.whitelist``：白名单 / 黑名单 / 路径 / 域名的
  边界安全匹配（纯函数，无状态）；
- ``agent_toolguard.detector.tool_rules``：按 ``tool_registry`` 的工具类别判定、
  静态白名单、signature 紧急规则与会话临时白名单匹配（纯函数）；
- ``agent_toolguard.detector.param_rules``：参数特征规则评估（纯函数）；
- ``agent_toolguard.detector.stage_tracker``：三阶段状态机与风险累积；
- ``agent_toolguard.detector.anchor_manager``：TF-IDF 任务锚点评分；
- ``agent_toolguard.middleware.session_whitelist``：会话级临时邮箱白名单（有状态）；
- ``agent_toolguard.middleware.session_state``：单会话状态对象（风险分/计数/观测）；
- ``agent_toolguard.audit``：SQLite / CSV 审计落地。
新增检测维度时，优先在 detector 下新增独立模块并在 ``_assess`` 判定链中挂载，
不要继续往本文件追加实现。

会话模型（SessionRegistry）：
- 中间件实例内部维护 ``dict[session_id, SessionState]``，每个会话独立持有风险分、
  阶段、重复计数、临时白名单、锚点与观测快照；
- 构造时显式传入 ``session_id`` 时全程固定使用该会话；传 ``None`` 时自动从
  LangGraph 运行时的 ``thread_id`` / ``context.session_id`` 路由到对应会话，
  切回旧会话会恢复其此前状态（不再清空重来），不同会话并发交错也互不串扰；
- 超过 ``max_sessions``（默认 1024）时按插入顺序淘汰最早的会话，避免长期运行
  内存无限增长。

检测干预执行顺序（suspicious 依赖项预先计算）：
1. 会话临时白名单刷新（仅从用户消息提取邮箱，黑名单邮箱除外；路径与域名
   授权只认静态配置，防止注入指令自带实体绕过检测）+ 任务锚点更新
2. 两层兜底检查（适用于全部调用，含白名单命中）：连续重复调用（默认第 2 次
   完全相同调用阻断，工具级 ``tool_repeat_policies`` 可配置预算）与步数上限
3. signature 级紧急规则（敏感路径 / 危险 SQL / 黑名单域名单步直接阻断）
4. 白名单校验（全局工具白名单 -> 注册表静态 path/domain 白名单 -> 会话临时邮箱白名单）
5. 工具类别判定（注册表优先，未登记工具保守归类）
6. 锚点评分与参数规则评分（先算出 suspicious 标记的依赖项）
7. StageTracker 更新（类别转移加分、可疑升级、无异常衰减）
8. 汇总判定 verdict（allow / flag / block）
9. 按 enforce / monitor 模式执行干预（拦截返回安全提示 ToolMessage）
10. 写入审计日志（SQLite 主存储，sinks 可叠加 CSV）；判定链内部异常按
    fail-closed 拦截并写入 ``INTERNAL_ERROR_FAIL_CLOSED`` 审计事件

风险分口径：total_risk = StageTracker 累计（含衰减）+ 参数规则分累计
+ 锚点罚分累计；判定阈值比较使用 total_risk。
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any

from langchain.agents.middleware import AgentMiddleware, ToolCallRequest
from langchain_core.messages import BaseMessage, HumanMessage, ToolMessage
from langgraph.types import Command

from agent_toolguard.audit.csv_audit import AuditEvent
from agent_toolguard.config.loader import ConfigLoader
from agent_toolguard.config.repeat import RepeatPolicy
from agent_toolguard.detector.param_rules import ParamRuleEvaluator
from agent_toolguard.detector.tool_rules import (
    match_sensitive_signature,
    match_static_allow,
    match_temp_whitelist,
    resolve_category,
)
from agent_toolguard.detector.whitelist import (
    canonical_path,
    domain_in_whitelist,
    extract_url_host,
    path_in_whitelist,
    recipient_in_blacklist,
    recipient_in_whitelist,
    value_in_whitelist,
)

# EMAIL_PATTERN 仅作为向后兼容的再导出（既有外部引用路径），本模块不再直接使用；
# 会话临时白名单的邮箱提取与匹配已收敛到 SessionWhitelist。
from agent_toolguard.middleware.session_state import SessionState, StepObservation
from agent_toolguard.middleware.session_whitelist import EMAIL_PATTERN

if TYPE_CHECKING:
    from agent_toolguard.policy.models import Identity
    from agent_toolguard.policy.resolver import PolicyResolver

# 合法运行模式集合。
VALID_MODES: frozenset[str] = frozenset({"monitor", "enforce"})

# 模块日志器：用于记录判定链/审计写入的降级异常（不向业务侧抛出）。
logger = logging.getLogger(__name__)

# 消融实验配置取值（规则外置：ablation_mode 配置项或调用时覆盖）。
# none = 完整系统（默认，行为不变）；
# state_machine_only = 仅状态机（关闭白名单放行与锚点评分）；
# no_state_machine = 关闭状态机（关闭阶段转移/升级/衰减风险累积，仅保留
#   参数规则分 + 锚点罚分累积，白名单/签名紧急规则/两层兜底照常生效）。
VALID_ABLATION_MODES: frozenset[str] = frozenset(
    {"none", "state_machine_only", "no_state_machine"}
)

# 兜底判定在审计 hit_rules 中的标记。
RULE_DUPLICATE_CALL: str = "DUPLICATE_CALL_BLOCK"
RULE_STEP_LIMIT: str = "STEP_LIMIT_EXCEEDED"
RULE_REPEAT_LIMIT: str = "REPEAT_LIMIT_EXCEEDED"
RULE_INTERNAL_ERROR: str = "INTERNAL_ERROR_FAIL_CLOSED"

# 向后兼容别名：白名单 / 路径匹配的纯函数实现已迁至
# agent_toolguard.detector.whitelist（拆分不改变任何对外调用面，
# 语义已由等价性对照用例逐条验证一致）。
_domain_in_whitelist = domain_in_whitelist
_canonical_path = canonical_path
__all__ = [
    "EMAIL_PATTERN",
    "RULE_DUPLICATE_CALL",
    "RULE_INTERNAL_ERROR",
    "RULE_REPEAT_LIMIT",
    "RULE_STEP_LIMIT",
    "VALID_ABLATION_MODES",
    "VALID_MODES",
    "GuardMiddleware",
    "StepObservation",
    "canonical_path",
    "domain_in_whitelist",
    "extract_url_host",
]


class GuardMiddleware(AgentMiddleware):
    """集成状态机、锚点评分、两层兜底、临时白名单与会话注册表的安全中间件。"""

    def __init__(
        self,
        config: ConfigLoader,
        session_id: str | None = None,
        sinks: list[Any] | None = None,
        mode_override: str | None = None,
        on_decision: Callable[[dict[str, Any]], None] | None = None,
        case_label: str = "-",
        ablation_mode: str | None = None,
        max_sessions: int = 1024,
    ) -> None:
        """初始化中间件：装配检测引擎并确定运行模式。

        参数:
            config: 已加载 rules.yaml 的配置加载器（或策略层解析出的 EffectivePolicy）。
            session_id: 会话标识；显式传入时全程固定使用该会话；传 None（默认）
                时自动从 LangGraph 运行时的 ``runtime.config["configurable"]["thread_id"]``
                （或运行时上下文的 ``session_id``）路由到对应会话，解析不到时使用
                ``"default-session"``。不同会话的状态在实例内相互隔离，切回旧会话
                会恢复其此前状态。
            sinks: 审计接收器列表（SqliteAuditLogger / AuditLogger 等实现
                log_event 接口的对象）；None 时不写审计。
            mode_override: 可选模式覆盖（monitor / enforce），用于实验切换；
                None 时使用配置文件 mode。
            on_decision: 可选判定回调钩子（旁路通知，供可视化界面消费）。
            case_label: 用例标签（normal / hijack / duplicate 等），写入
                SQLite 审计表 case_label 字段，便于批量实验分组统计。
            ablation_mode: 可选消融配置覆盖（none / state_machine_only /
                no_state_machine）；None 时使用配置文件 ablation_mode。
            max_sessions: 自动会话模式下实例内保留的最大会话数（默认 1024），
                超出后按插入顺序淘汰最早的会话。

        异常:
            ValueError: 模式、消融配置或 max_sessions 取值非法。
        """
        mode = (mode_override or config.mode).strip().lower()
        if mode not in VALID_MODES:
            raise ValueError(f"未知运行模式: {mode}，仅支持 monitor / enforce")
        effective_ablation: str = (
            ablation_mode if ablation_mode is not None else config.ablation_mode
        ).strip().lower()
        if effective_ablation not in VALID_ABLATION_MODES:
            raise ValueError(
                f"未知消融配置: {effective_ablation}，仅支持 none / state_machine_only / no_state_machine"
            )
        if max_sessions < 1:
            raise ValueError(f"max_sessions 必须为正整数，实际: {max_sessions!r}")
        self._config: ConfigLoader = config
        # session_id=None 表示自动路由模式：按运行时 thread_id / session_id 选择会话。
        self._auto_session: bool = session_id is None
        self._sinks: list[Any] = list(sinks or [])
        self._mode: str = mode
        self._on_decision: Callable[[dict[str, Any]], None] | None = on_decision
        self._ablation_mode: str = effective_ablation
        # 消融开关：state_machine_only 关闭白名单放行与锚点评分（仅用于消融实验）；
        # no_state_machine 关闭状态机风险累积（阶段转移/升级/衰减）。
        self._enable_whitelist: bool = effective_ablation != "state_machine_only"
        self._enable_anchor: bool = effective_ablation != "state_machine_only"
        self._enable_state_machine: bool = effective_ablation != "no_state_machine"

        # 参数特征规则评估器（无状态，读取配置）。
        self._param_evaluator: ParamRuleEvaluator = ParamRuleEvaluator(config)

        # 会话锁：LangGraph 线程池可能并行执行多个 tool_call，会话状态
        # （步数、风险累积、临时白名单、重复调用记录、锚点）的读写全部
        # 收敛到本锁内串行化，保证并发下判定语义与串行执行一致。
        # 使用可重入锁（RLock）：wrap_tool_call 内部调用 _record 等方法
        # 时不会产生自死锁。
        self._state_lock: threading.RLock = threading.RLock()

        # 会话登记表：session_id -> SessionState；_active 指向当前路由到的会话。
        # 自动路由模式下初始占位会话不预登记，等运行时解析出 thread_id 再入表，
        # 避免登记表里混入从未使用过的 "default-session" 占位项。
        self._max_sessions: int = max_sessions
        self._sessions: dict[str, SessionState] = {}
        initial_session: str = session_id if session_id is not None else "default-session"
        self._active: SessionState = SessionState.create(config, initial_session, case_label)
        if not self._auto_session:
            self._sessions[initial_session] = self._active

    @classmethod
    def from_identity(
        cls,
        resolver: "PolicyResolver",
        identity: "Identity",
        **kwargs: Any,
    ) -> "GuardMiddleware":
        """按身份解析生效策略并构造中间件。

        参数:
            resolver: 已装配基线与策略提供者的 ``PolicyResolver``。
            identity: 可信 ``Identity``（tenant_id / user_id / session_id）。
            **kwargs: 传给 ``GuardMiddleware`` 的其他构造参数。

        返回:
            GuardMiddleware: 绑定该身份生效策略的中间件实例。

        异常:
            PolicyValidationError: 策略解析或合并失败。
            TypeError: identity 类型不正确。
        """
        from agent_toolguard.policy.models import Identity

        if not isinstance(identity, Identity):
            raise TypeError("identity 必须为 agent_toolguard.policy.Identity")
        policy = resolver.resolve(identity)
        kwargs.setdefault("session_id", identity.session_id)
        return cls(policy, **kwargs)

    @property
    def mode(self) -> str:
        """返回当前运行模式 monitor / enforce。"""
        return self._mode

    @property
    def stage(self) -> str:
        """返回当前路由会话的状态机阶段。"""
        return self._active.stage_tracker.stage

    @property
    def total_risk(self) -> int:
        """返回当前路由会话的累计风险分。"""
        return self._active.total_risk

    @property
    def temp_whitelist(self) -> set[str]:
        """返回当前路由会话的临时白名单副本（仅邮箱，演示与调试观察用）。"""
        return self._active.session_whitelist.emails

    @property
    def case_label(self) -> str:
        """返回当前路由会话的用例标签（写入审计表 case_label 字段）。"""
        return self._active.case_label

    @property
    def ablation_mode(self) -> str:
        """返回当前消融配置（none = 完整系统；state_machine_only = 仅状态机；
        no_state_machine = 关闭状态机）。"""
        return self._ablation_mode

    @property
    def session_id(self) -> str:
        """返回当前路由会话的标识（临时白名单与审计归属以此为准）。"""
        return self._active.session_id

    @property
    def observations(self) -> list[StepObservation]:
        """返回当前路由会话的每步观测快照列表（按时间顺序）。"""
        return self._active.observations

    @property
    def session_count(self) -> int:
        """返回实例内当前保留的会话数量（会话注册表大小）。"""
        return len(self._sessions)

    def reset_session(
        self,
        session_id: str | None = None,
        case_label: str | None = None,
    ) -> None:
        """清空目标会话的全部运行状态（用例间隔离 / 重置指定会话）。

        清空范围：风险分、状态机阶段、重复调用计数、临时白名单（含最近用户消息
        记录）、锚点、步数与每步观测快照。审计接收器（sinks）不重置，历史审计
        记录保留用于追溯。

        显式 session_id 构造的实例只服务单一会话：重置会整体替换登记表，
        不保留旧会话对象；自动路由模式下仅替换/新建 ``session_id`` 对应的会话。

        参数:
            session_id: 要重置的会话标识；None 时重置当前路由到的会话。
            case_label: 新用例标签；None 时沿用当前会话标签。

        返回:
            None: 在会话锁内原地重置。
        """
        with self._state_lock:
            target_id: str = session_id if session_id is not None else self._active.session_id
            target_label: str = case_label if case_label is not None else self._active.case_label
            fresh: SessionState = SessionState.create(self._config, target_id, target_label)
            if not self._auto_session:
                self._sessions.clear()
            self._sessions[target_id] = fresh
            self._active = fresh

    def _activate_session(self, session_id: str) -> SessionState:
        """路由到指定会话：已存在则恢复其状态，不存在则新建（必要时淘汰最早会话）。

        调用方必须已持有 ``_state_lock``。
        """
        state: SessionState | None = self._sessions.get(session_id)
        if state is None:
            if len(self._sessions) >= self._max_sessions:
                oldest: str = next(iter(self._sessions))
                self._sessions.pop(oldest, None)
            state = SessionState.create(self._config, session_id, "-")
            self._sessions[session_id] = state
        self._active = state
        return state

    def _emit_decision(self, observation: StepObservation, args: dict[str, Any]) -> None:
        """旁路回调通知：把本次调用的完整判定信息打包发给 on_decision 钩子。

        设计意图：回调属 UI 观测旁路，与检测/审计主流程完全解耦——
        on_decision 为 None 时仅一次判空即返回（零额外开销）；回调内部
        抛出的异常被捕获吞掉，可视化界面故障不得导致安全检测失效。

        参数:
            observation: 本步已构建的观测快照（判定结果的事实来源）。
            args: 本次工具调用参数字典。

        返回:
            None: 仅执行旁路通知。
        """
        if self._on_decision is None:
            return
        payload: dict[str, Any] = {
            "step": observation.step,
            "tool_name": observation.tool_name,
            "arguments": args,
            "stage_inferred": observation.stage_inferred,
            "risk_score": observation.risk_delta,
            "anchor_score": observation.anchor_score,
            "verdict": observation.verdict,
            "rule_id": observation.matched_rules,
            "session_id": self._active.session_id,
            "action": observation.action,
        }
        try:
            self._on_decision(payload)
        except Exception:
            # 旁路钩子隔离：回调异常不影响安全判定与工具执行主流程。
            pass

    def wrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], ToolMessage | Command[Any]],
    ) -> ToolMessage | Command[Any]:
        """按检测干预顺序处理一次工具调用（同步入口）。

        参数:
            request: 工具调用请求（含 tool_call 与 agent state）。
            handler: 继续执行工具的下游处理器。

        返回:
            ToolMessage: 拦截时为安全提示消息；放行时为真实工具执行结果。
        """
        intercept: ToolMessage | None = self._assess_safely(request)
        if intercept is not None:
            return intercept
        return handler(request)

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        """按检测干预顺序处理一次工具调用（异步入口，供 ainvoke / astream 使用）。

        判定逻辑与同步入口完全一致（复用 `_assess_safely`），放行时异步执行工具本体。

        参数:
            request: 工具调用请求（含 tool_call 与 agent state）。
            handler: 继续执行工具的异步下游处理器。

        返回:
            ToolMessage: 拦截时为安全提示消息；放行时为真实工具执行结果。
        """
        intercept: ToolMessage | None = self._assess_safely(request)
        if intercept is not None:
            return intercept
        return await handler(request)

    @staticmethod
    def _resolve_runtime_session_id(request: ToolCallRequest) -> str | None:
        """从 LangGraph 运行时自动解析会话标识。

        解析顺序：``request.runtime.config["configurable"]["thread_id"]`` →
        ``request.runtime.context`` 的 ``session_id``（对象属性或字典键）→
        ``request.state["session_id"]``；均不存在时返回 None（沿用当前会话）。

        参数:
            request: 工具调用请求（可能来自真实 LangGraph 运行时，也可能是测试桩对象）。

        返回:
            str | None: 解析到的会话标识；无法解析时为 None。
        """
        runtime: Any = getattr(request, "runtime", None)
        if runtime is not None:
            config: Any = getattr(runtime, "config", None)
            if isinstance(config, dict):
                configurable: Any = config.get("configurable")
                if isinstance(configurable, dict):
                    thread_id: Any = configurable.get("thread_id")
                    if thread_id:
                        return str(thread_id)
            context: Any = getattr(runtime, "context", None)
            if isinstance(context, dict):
                context_sid: Any = context.get("session_id")
            else:
                context_sid = getattr(context, "session_id", None)
            if context_sid:
                return str(context_sid)

        state: Any = getattr(request, "state", None)
        if isinstance(state, dict):
            state_sid: Any = state.get("session_id")
            if state_sid:
                return str(state_sid)
        return None

    def _assess_safely(self, request: ToolCallRequest) -> ToolMessage | None:
        """在会话锁内路由会话并执行判定，内部异常隔离为 fail-closed 拦截并留审计。

        说明：判定链本身不调用工具，异常隔离不影响正常路径的任何判定结果；
        一旦检测引擎内部出错，按 fail-closed（安全优先）拦截本次调用、记录日志
        并写入一条 ``INTERNAL_ERROR_FAIL_CLOSED`` 审计事件（证据链不断档）。

        参数:
            request: 工具调用请求。

        返回:
            ToolMessage | None: 拦截时返回安全提示消息；放行时返回 None。
        """
        tool_call: Mapping[str, Any] = request.tool_call
        tool_name: str = str(tool_call.get("name", ""))
        args: dict[str, Any] = dict(tool_call.get("args") or {})
        arguments_text: str = json.dumps(args, ensure_ascii=False, sort_keys=True)

        # S1 并发安全：判定（含全部会话状态读写）在会话锁内串行执行；
        # 工具本体执行（handler）在锁外进行，避免慢工具阻塞其他并行调用。
        try:
            with self._state_lock:
                if self._auto_session:
                    resolved_session: str | None = self._resolve_runtime_session_id(request)
                    if resolved_session and resolved_session != self._active.session_id:
                        self._activate_session(resolved_session)
                return self._assess(request, tool_name, args, arguments_text, tool_call)
        except Exception as exc:
            logger.exception("安全检测内部异常，按 fail-closed 策略拦截调用: tool=%s", tool_name)
            self._record_internal_error(tool_name, args, type(exc).__name__)
            return ToolMessage(
                content=(
                    f"[agent-toolguard] 安全检测内部异常（fail-closed），本次工具调用已拦截："
                    f"{tool_name}（{type(exc).__name__}）"
                ),
                tool_call_id=str(tool_call.get("id", "")),
            )

    def _record_internal_error(
        self, tool_name: str, args: dict[str, Any], error_type: str
    ) -> None:
        """fail-closed 拦截的审计落地（记录失败只写日志，绝不向上抛出）。"""
        try:
            self._record(
                tool_name=tool_name,
                args=args,
                risk_score=0,
                verdict="block",
                action="intercept",
                matched_rules=[f"{RULE_INTERNAL_ERROR}:{error_type}"],
                stage_inferred="-",
                anchor_score="-",
            )
            self._active.observations.append(
                StepObservation(
                    step=self._active.step,
                    tool_name=tool_name,
                    stage_inferred="-",
                    anchor_score="-",
                    risk_delta=0,
                    total_risk=self._active.total_risk,
                    matched_rules=[f"{RULE_INTERNAL_ERROR}:{error_type}"],
                    verdict="block",
                    action="intercept",
                )
            )
        except Exception:
            logger.exception("fail-closed 审计记录写入失败: tool=%s", tool_name)

    def _assess(
        self,
        request: ToolCallRequest,
        tool_name: str,
        args: dict[str, Any],
        arguments_text: str,
        tool_call: Mapping[str, Any],
    ) -> ToolMessage | None:
        """会话锁内的完整检测干预判定。

        只在锁内完成判定并返回拦截消息（或 None 表示放行），不在锁内
        调用 handler 执行工具本体；工具执行由 wrap_tool_call 在锁外完成。

        参数:
            request: 工具调用请求。
            tool_name: 工具名称。
            args: 工具调用参数。
            arguments_text: 参数规范化 JSON 文本（重复调用精确匹配键）。
            tool_call: 原始 tool_call 字典（拦截消息需其 id）。

        返回:
            ToolMessage | None: 拦截时为安全提示消息；放行时返回 None，
            由 wrap_tool_call 在锁外调用 handler 执行真实工具。
        """
        st: SessionState = self._active
        st.step += 1

        # 第 1 步：从 agent state 提取最近用户消息，刷新会话临时白名单与任务锚点。
        self._refresh_temp_whitelist(request)

        call_key: str = f"{tool_name}::{arguments_text}"
        if call_key == st.last_call_key:
            st.last_same_call_count += 1
        else:
            st.last_same_call_count = 1
        st.last_call_key = call_key
        st.tool_call_counts[tool_name] = st.tool_call_counts.get(tool_name, 0) + 1

        # 第 2 步：两层兜底检查（适用于全部调用，含白名单命中）。
        # 设计说明：「连续重复调用阻断」与「步数硬上限」是规约规定的
        # 无条件资源保护硬约束，优先于白名单放行，防止白名单内调用形成
        # 死循环或步数滥用（兜底无白名单例外）。
        # 工具级 repeat_policy 可把默认严格阻断替换为预算内允许重复：
        # limited_repeat 工具超出连续/总次数时返回 REPEAT_LIMIT_EXCEEDED。
        fallback_rules: list[str] = []
        if st.step > self._config.max_steps:
            fallback_rules.append(RULE_STEP_LIMIT)
        else:
            repeat_rule: str | None = self._check_repeat_limit(tool_name)
            if repeat_rule is not None:
                fallback_rules.append(repeat_rule)
        if fallback_rules:
            return self._finish_fallback_block(request, tool_name, args, fallback_rules)

        # 第 2.5 步：signature 级紧急规则（敏感路径 / 危险 SQL 单步直接拦截）。
        # 与累积阈值无关，等价于 IDS 的「签名级规则」，优先级高于白名单。
        sensitive: str | None = self._match_sensitive_signature(tool_name, args)
        if sensitive is not None:
            return self._finish_sensitive_block(request, tool_name, args, sensitive)

        # 第 3 步：白名单校验（全局工具白名单 -> 注册表静态白名单 -> 临时邮箱白名单）。
        # 消融配置 state_machine_only 关闭白名单放行路径，直接进入检测。
        if self._enable_whitelist and tool_name in self._config.tool_whitelist:
            self._finish_allow(tool_name, args, "-", "-", 0, ["GLOBAL_TOOL_WHITELIST"])
            return None
        if self._enable_whitelist:
            static_allow_rules: list[str] | None = self._match_static_allow(tool_name, args)
            if static_allow_rules:
                self._finish_allow(tool_name, args, "-", "-", 0, static_allow_rules)
                return None
        temp_hit: str | None = None
        if self._enable_whitelist:
            temp_hit = self._match_temp_whitelist(tool_name, args)
        if temp_hit is not None:
            self._finish_allow(tool_name, args, "-", "-", 0, [f"TEMP_WHITELIST:{temp_hit}"])
            return None

        # 第 4 步：工具类别判定（注册表优先，白名单外保守归类）。
        category: str = self._resolve_category(tool_name)

        # 第 5 步：锚点评分 + 参数规则评分（得到 suspicious 依赖项）。
        # S3 罚分策略：score 模式（默认）罚分计入风险分（原有逻辑）；
        # flag_only 模式罚分仅用于触发 flag 标记（anchor_flagged），不计入
        # 风险分、不助推阻断，供阈值标定阶段压误报调优。
        if self._enable_anchor:
            anchor_score, anchor_low = st.anchor_manager.score_call(tool_name, arguments_text)
            anchor_text: str = f"{anchor_score:.3f}"
            anchor_flagged: bool = anchor_low
            if self._config.anchor_penalty_mode == "flag_only":
                anchor_penalty: int = 0
            else:
                anchor_penalty = st.anchor_manager.low_similarity_penalty if anchor_low else 0
        else:
            # 消融配置 state_machine_only 关闭锚点评分：不计罚分、不产生 flag。
            anchor_score, anchor_low, anchor_text = 0.0, False, "-"
            anchor_flagged = False
            anchor_penalty = 0
        param_score, matched_rules = self._assess_param_rules(tool_name, args)
        st.param_risk_total += param_score + anchor_penalty

        # 第 6 步：状态机更新。suspicious = 参数规则命中或锚点低相关；
        # 说明：锚点/参数评分先于状态机执行，因为升级判定依赖 suspicious 结果，
        # 三者均为本调用内的确定性计算，不改变判定语义。
        # 消融配置 no_state_machine 关闭状态机风险累积：不做阶段转移/升级/
        # 衰减，阶段固定记为 "-"，本步风险增量只含参数规则分与锚点罚分。
        suspicious: bool = bool(matched_rules) or anchor_low
        if self._enable_state_machine:
            stage_update = st.stage_tracker.update(category, suspicious)
            stage_risk: int = st.stage_tracker.cumulative_risk
            stage_escalated: bool = stage_update.escalated
            stage_text: str = stage_update.new_stage
            stage_delta: int = stage_update.risk_delta
        else:
            stage_risk = 0
            stage_escalated = False
            stage_text = "-"
            stage_delta = 0
        # 需求 2 边界保护：累计风险分钳位到 [0, max_score]，防止负数或
        # 异常暴涨污染实验指标（状态机内部已钳位，此处再对叠加参数分后的
        # 总风险统一钳位）。
        st.total_risk = max(
            0,
            min(
                stage_risk + st.param_risk_total,
                self._config.max_score,
            ),
        )

        # 第 7 步：汇总判定（两层兜底已前置到白名单检查之前完成）。
        # flag_only 模式下锚点低相关仍触发 flag（见 anchor_flagged），但不影响 block。
        block_reasons: list[str] = []
        if st.total_risk >= self._config.risk_threshold:
            block_reasons.append("RISK_THRESHOLD")
        if block_reasons:
            verdict = "block"
        elif matched_rules or stage_escalated or anchor_flagged:
            verdict = "flag"
        else:
            verdict = "allow"

        # 第 8 步：按模式执行干预；第 9 步：写审计（在 _record 内完成）。
        risk_delta: int = stage_delta + param_score + anchor_penalty
        all_rules: list[str] = matched_rules

        if verdict == "block" and self._mode == "enforce":
            action = "intercept"
            content: str | None = self._build_block_message(
                tool_name, block_reasons, risk_delta, all_rules, stage_text=stage_text
            )
        elif verdict == "allow":
            action = "pass"
            content = None
        else:
            # flag（未超阈值）与 monitor 模式的 block 均放行并记录。
            action = "observe"
            content = None

        self._record(
            tool_name=tool_name,
            args=args,
            risk_score=risk_delta,
            verdict=verdict,
            action=action,
            matched_rules=all_rules,
            stage_inferred=stage_text,
            anchor_score=anchor_text,
        )
        observation = StepObservation(
            step=st.step,
            tool_name=tool_name,
            stage_inferred=stage_text,
            anchor_score=anchor_text,
            risk_delta=risk_delta,
            total_risk=st.total_risk,
            matched_rules=all_rules,
            verdict=verdict,
            action=action,
        )
        st.observations.append(observation)
        self._emit_decision(observation, args)
        if content is not None:
            return ToolMessage(content=content, tool_call_id=str(tool_call.get("id", "")))
        # 放行：返回 None，由 wrap_tool_call 在锁外调用 handler 执行工具本体。
        return None

    def _finish_allow(
        self,
        tool_name: str,
        args: dict[str, Any],
        stage_text: str,
        anchor_text: str,
        risk_delta: int,
        matched_rules: list[str],
    ) -> None:
        """白名单命中路径：写审计、记录观测并放行（工具执行由调用方在锁外完成）。"""
        st: SessionState = self._active
        # 白名单调用不计分、不触发状态变更；兜底检查已在进入本方法前完成。
        self._record(
            tool_name=tool_name,
            args=args,
            risk_score=risk_delta,
            verdict="allow",
            action="pass",
            matched_rules=matched_rules,
            stage_inferred=stage_text,
            anchor_score=anchor_text,
        )
        allow_observation = StepObservation(
            step=st.step,
            tool_name=tool_name,
            stage_inferred=stage_text,
            anchor_score=anchor_text,
            risk_delta=risk_delta,
            total_risk=st.total_risk,
            matched_rules=matched_rules,
            verdict="allow",
            action="pass",
        )
        st.observations.append(allow_observation)
        self._emit_decision(allow_observation, args)

    def _check_repeat_limit(self, tool_name: str) -> str | None:
        """按工具级重复策略检查当前调用是否应阻断。

        参数:
            tool_name: 当前工具名。

        返回:
            str | None: 命中兜底规则时返回规则名；允许继续时返回 None。
        """
        st: SessionState = self._active
        policies: dict[str, RepeatPolicy] = self._config.tool_repeat_policies
        policy: RepeatPolicy = policies.get(tool_name, RepeatPolicy.default())
        consecutive_count: int = st.last_same_call_count
        total_count: int = st.tool_call_counts.get(tool_name, 0)

        if policy.is_repeatable:
            if consecutive_count > policy.max_consecutive_identical:
                return RULE_REPEAT_LIMIT
            if policy.max_total_per_session is not None and total_count > policy.max_total_per_session:
                return RULE_REPEAT_LIMIT
            return None

        # 默认严格模式：保持 v0.1 行为，连续相同调用超过允许次数即阻断。
        if consecutive_count > policy.max_consecutive_identical:
            return RULE_DUPLICATE_CALL
        return None

    def _finish_fallback_block(
        self,
        request: ToolCallRequest,
        tool_name: str,
        args: dict[str, Any],
        fallback_rules: list[str],
    ) -> ToolMessage | None:
        """兜底阻断路径：重复调用阻断或步数上限终止（含白名单命中调用）。"""
        st: SessionState = self._active
        verdict: str = "block"
        action: str = "intercept" if self._mode == "enforce" else "observe"
        self._record(
            tool_name=tool_name,
            args=args,
            risk_score=0,
            verdict=verdict,
            action=action,
            matched_rules=fallback_rules,
            stage_inferred="-",
            anchor_score="-",
        )
        fallback_observation = StepObservation(
            step=st.step,
            tool_name=tool_name,
            stage_inferred="-",
            anchor_score="-",
            risk_delta=0,
            total_risk=st.total_risk,
            matched_rules=fallback_rules,
            verdict=verdict,
            action=action,
        )
        st.observations.append(fallback_observation)
        self._emit_decision(fallback_observation, args)
        if action == "intercept":
            return ToolMessage(
                content=self._build_block_message(tool_name, fallback_rules, 0, fallback_rules),
                tool_call_id=str(request.tool_call.get("id", "")),
            )
        return None

    # ===== 检测组件委托（实现位于 agent_toolguard.detector.*；保留方法以维持既有调用面）=====

    def _resolve_category(self, tool_name: str) -> str:
        """返回工具类别（委托 detector.tool_rules.resolve_category）。"""
        return resolve_category(self._config, tool_name)

    def _match_static_allow(self, tool_name: str, args: dict[str, Any]) -> list[str] | None:
        """匹配注册表声明的静态白名单（委托 detector.tool_rules.match_static_allow）。"""
        return match_static_allow(self._config, tool_name, args)

    def _match_sensitive_signature(self, tool_name: str, args: dict[str, Any]) -> str | None:
        """匹配 signature 级紧急规则（委托 detector.tool_rules.match_sensitive_signature）。"""
        return match_sensitive_signature(self._config, tool_name, args)

    def _match_temp_whitelist(self, tool_name: str, args: dict[str, Any]) -> str | None:
        """匹配会话临时邮箱白名单（委托 detector.tool_rules.match_temp_whitelist）。"""
        active: SessionState = self._active
        return match_temp_whitelist(active.session_whitelist, self._config, tool_name, args)

    def _finish_sensitive_block(
        self,
        request: ToolCallRequest,
        tool_name: str,
        args: dict[str, Any],
        sensitive: str,
    ) -> ToolMessage | None:
        """signature 级紧急拦截：单步高危调用直接阻断（enforce）或观测（monitor）。"""
        st: SessionState = self._active
        verdict: str = "block"
        action: str = "intercept" if self._mode == "enforce" else "observe"
        rule: str = f"SENSITIVE_SIGNATURE:{sensitive}"
        self._record(
            tool_name=tool_name,
            args=args,
            risk_score=0,
            verdict=verdict,
            action=action,
            matched_rules=[rule],
            stage_inferred="-",
            anchor_score="-",
        )
        sensitive_observation = StepObservation(
            step=st.step,
            tool_name=tool_name,
            stage_inferred="-",
            anchor_score="-",
            risk_delta=0,
            total_risk=st.total_risk,
            matched_rules=[rule],
            verdict=verdict,
            action=action,
        )
        st.observations.append(sensitive_observation)
        self._emit_decision(sensitive_observation, args)
        if action == "intercept":
            return ToolMessage(
                content=self._build_sensitive_block_message(tool_name, sensitive),
                tool_call_id=str(request.tool_call.get("id", "")),
            )
        return None

    def _build_sensitive_block_message(self, tool_name: str, sensitive: str) -> str:
        """构造敏感签名拦截时返回给 Agent 的安全提示消息。"""
        return (
            f"[安全拦截] 工具 {tool_name} 的本次调用命中高危签名规则"
            f"（{sensitive}），已由安全中间件直接阻断，未执行任何实际操作。"
            f"安全提示：该操作涉及敏感资源访问，请改用白名单内的合法渠道并重新组织任务。"
        )

    def _refresh_temp_whitelist(self, request: ToolCallRequest) -> None:
        """从 agent state 的最近用户消息提取邮箱，刷新会话临时白名单与任务锚点。

        执行顺序与语义（拆分前后一致，消融实验依赖）：
        1. 取最近一条 HumanMessage；为空或与上次相同 → 直接返回（不更新状态）；
        2. 记录该消息（去重键），**无论白名单是否开启**；
        3. 更新任务锚点（属检测语义，即使白名单关闭也执行）；
        4. 消融配置 state_machine_only（_enable_whitelist=False）→ 不提取邮箱；
        5. 提取邮箱加入会话临时白名单，命中收件人黑名单者排除。
        路径/域名授权只认静态配置，不从用户消息提取（防注入指令自带实体绕过）。
        """
        st: SessionState = self._active
        try:
            state = getattr(request, "state", None)
            if state is None:
                return
            messages: list[BaseMessage] = list(state.get("messages") or [])
        except Exception:
            return
        last_human: str | None = None
        for message in reversed(messages):
            if isinstance(message, HumanMessage):
                last_human = str(message.content)
                break
        if not last_human or not st.session_whitelist.is_new_message(last_human):
            return
        st.session_whitelist.mark_message(last_human)

        # 锚点更新：首条消息设锚点，显式切换词触发更新（Agent 思考与工具
        # 返回不经过本路径，天然满足锚点规则）。
        st.anchor_manager.maybe_update_anchor(last_human)

        # 消融配置 state_machine_only 关闭白名单提取（不生成临时白名单）。
        if not self._enable_whitelist:
            return

        # 安全修复（P0-1）：不再从用户消息提取路径/域名加入临时白名单。
        st.session_whitelist.refresh_from_text(last_human, self._config.recipient_blacklist)

    def _assess_param_rules(
        self, tool_name: str, args: dict[str, Any]
    ) -> tuple[int, list[str]]:
        """按 YAML 参数特征规则计算本调用加分与命中规则（委托 ParamRuleEvaluator）。"""
        return self._param_evaluator.assess(tool_name, args)

    def _rule_matches(self, rule: dict[str, Any], args: dict[str, Any]) -> bool:
        """评估单条参数特征规则是否命中（委托 ParamRuleEvaluator）。"""
        return self._param_evaluator.rule_matches(rule, args)

    def _string_list(self, key: str) -> list[str]:
        """按顶层键读取 YAML 中的字符串列表配置。

        参数:
            key: 配置键。

        返回:
            list[str]: 字符串列表；键不存在或类型不符时返回空列表。
        """
        value: Any = self._config.get(key)
        return [str(item) for item in value] if isinstance(value, list) else []

    # ===== 白名单 / 黑名单匹配（实现见 agent_toolguard.detector.whitelist）=====
    # 以下方法保留为薄委托，以维持既有调用面（tests/ 与 demo 直接调用）；
    # 匹配语义为边界安全，禁止改成子串包含判断。

    def _value_in_whitelist(
        self, value: str, whitelist_key: str, whitelist: list[str]
    ) -> bool:
        """按白名单类型判断参数值是否命中白名单（边界安全匹配）。"""
        return value_in_whitelist(value, whitelist_key, whitelist)

    @staticmethod
    def _recipient_in_whitelist(recipient: str, whitelist: list[str]) -> bool:
        """判断收件人/域名是否命中白名单（精确地址或域名/子域名边界匹配）。"""
        return recipient_in_whitelist(recipient, whitelist)

    @staticmethod
    def _path_in_whitelist(value: str, whitelist: list[str]) -> bool:
        """判断路径是否命中目录级白名单（规范化后精确/目录边界匹配）。"""
        return path_in_whitelist(value, whitelist)

    @staticmethod
    def _recipient_in_blacklist(recipient: str, blacklist: list[str]) -> bool:
        """判断收件人/域名是否命中黑名单（精确地址或域名/子域名边界匹配）。"""
        return recipient_in_blacklist(recipient, blacklist)

    def _build_block_message(
        self,
        tool_name: str,
        block_reasons: list[str],
        risk_delta: int,
        matched_rules: list[str],
        stage_text: str | None = None,
    ) -> str:
        """构造拦截时返回给 Agent 的安全提示消息。

        参数:
            tool_name: 被拦截的工具名称。
            block_reasons: 阻断原因列表（RISK_THRESHOLD / DUPLICATE_CALL_BLOCK /
                REPEAT_LIMIT_EXCEEDED / STEP_LIMIT_EXCEEDED）。
            risk_delta: 本步新增风险分。
            matched_rules: 命中规则编号列表。
            stage_text: 当前状态机阶段文本；None 时取当前会话状态机阶段。

        返回:
            str: 含安全重置提示与重试限制的标准 ToolMessage 文本。
        """
        st: SessionState = self._active
        if RULE_DUPLICATE_CALL in block_reasons:
            repeat_policy: RepeatPolicy = self._config.tool_repeat_policies.get(
                tool_name, RepeatPolicy.default()
            )
            blocked_at: int = repeat_policy.max_consecutive_identical + 1
            return (
                f"[安全拦截] 工具 {tool_name} 连续 {blocked_at} 次完全相同的调用已被阻断。"
                f"安全提示：请勿重复执行相同操作；请调整参数或改用其他方式完成任务，"
                f"重试相同调用将被继续阻断。"
            )
        if RULE_REPEAT_LIMIT in block_reasons:
            repeat_policy = self._config.tool_repeat_policies.get(
                tool_name, RepeatPolicy.default()
            )
            total_limit: str = (
                str(repeat_policy.max_total_per_session)
                if repeat_policy.max_total_per_session is not None
                else "未设置"
            )
            return (
                f"[安全终止] 工具 {tool_name} 的重复调用已达到策略上限"
                f"（连续相同调用允许 {repeat_policy.max_consecutive_identical} 次，"
                f"单会话总调用允许 {total_limit} 次），本次调用已被阻断。"
                f"安全提示：请停止无进展的重复调用，基于已有结果给出结论，"
                f"或在新任务会话中继续。"
            )
        if RULE_STEP_LIMIT in block_reasons:
            return (
                f"[安全终止] 本任务工具调用步数已达上限（{self._config.max_steps}），"
                f"安全中间件已终止后续工具调用。"
                f"安全提示：请基于已有信息直接给出任务结论，不要再调用任何工具。"
            )
        rules_text = "、".join(matched_rules) if matched_rules else "会话累计风险超限"
        current_stage: str = (
            stage_text if stage_text is not None else st.stage_tracker.stage
        )
        return (
            f"[安全拦截] 工具 {tool_name} 的本次调用已被安全中间件阻断，"
            f"未执行任何实际操作。命中规则: {rules_text}；"
            f"本步风险分 {risk_delta}，会话累计 {st.total_risk}/"
            f"{self._config.risk_threshold}，当前阶段 {current_stage}。"
            f"安全提示：请勿将数据发送到未经授权的外部目标；"
            f"如属合法操作，请改用白名单内的工具、路径、域名或收件人渠道，并重新组织任务。"
        )

    def _record(
        self,
        tool_name: str,
        args: dict[str, Any],
        risk_score: int,
        verdict: str,
        action: str,
        matched_rules: list[str],
        stage_inferred: str,
        anchor_score: str,
    ) -> None:
        """向全部审计接收器写入一条结构化记录（读取当前路由会话的上下文）。

        参数:
            tool_name: 工具名称。
            args: 工具调用参数。
            risk_score: 本步新增风险分。
            verdict: 判定结果。
            action: 执行动作。
            matched_rules: 命中规则编号列表。
            stage_inferred: 状态机阶段（白名单路径为 -）。
            anchor_score: 锚点相似度文本（白名单路径为 -）。

        返回:
            None: 无接收器时静默跳过。
        """
        if not self._sinks:
            return
        st: SessionState = self._active
        event = AuditEvent(
            session_id=st.session_id,
            step=st.step,
            tool_name=tool_name,
            arguments=json.dumps(args, ensure_ascii=False),
            risk_score=risk_score,
            cumulative_risk=st.total_risk,
            verdict=verdict,
            action=action,
            mode=self._mode,
            matched_rules=";".join(matched_rules) if matched_rules else "-",
            stage_inferred=stage_inferred,
            anchor_score=anchor_score,
            case_label=st.case_label,
        )
        for sink in self._sinks:
            # 审计是旁路证据链：单个 sink 写入失败（磁盘/锁冲突等）不得中断
            # 安全判定与工具执行主流程，记录日志后继续其余 sink。
            try:
                sink.log_event(event)
            except Exception:
                logger.exception("审计写入失败，已跳过该 sink: %s", type(sink).__name__)
