"""核心检测引擎中间件：状态机 + 锚点评分 + 两层兜底 + 临时白名单 + 审计。

本模块只做**编排**：把一次工具调用依次交给各检测组件并汇总判定，
具体匹配与状态逻辑分别位于：
- ``agent_toolguard.detector.whitelist``：白名单 / 黑名单 / 路径 / 域名的
  边界安全匹配（纯函数，无状态）；
- ``agent_toolguard.detector.stage_tracker``：三阶段状态机与风险累积；
- ``agent_toolguard.detector.anchor_manager``：TF-IDF 任务锚点评分；
- ``agent_toolguard.middleware.session_whitelist``：会话级临时邮箱白名单（有状态）；
- ``agent_toolguard.audit``：SQLite / CSV 审计落地。
新增检测维度时，优先在 detector 下新增独立模块并在 ``_assess`` 判定链中挂载，
不要继续往本文件追加实现。

检测干预执行顺序（suspicious 依赖项预先计算）：
1. 会话临时白名单刷新（仅从用户消息提取邮箱，黑名单邮箱除外；路径与域名
   授权只认静态配置，防止注入指令自带实体绕过检测）+ 任务锚点更新
2. 两层兜底检查（适用于全部调用，含白名单命中）：连续 2 次完全相同调用
   阻断、步数硬上限——规约中两者为无条件资源保护硬约束，优先于白名单
   放行，防止白名单内调用形成死循环或步数滥用
3. signature 级紧急规则（敏感路径 / 危险 SQL 单步直接阻断，与累积阈值无关）
4. 白名单校验（全局工具白名单 -> 静态路径/域名白名单 -> 会话临时白名单），
   命中直接放行，不进入状态机、不计风险分
5. 工具类别判定（白名单外保守归类）
6. 锚点评分与参数规则评分（先算出 suspicious 标记的依赖项）
7. StageTracker 更新（类别转移加分、可疑升级、无异常衰减）
8. 汇总判定 verdict（allow / flag / block）
9. 按 enforce / monitor 模式执行干预（拦截返回安全提示 ToolMessage）
10. 写入审计日志（SQLite 主存储，sinks 可叠加 CSV）

风险分口径：total_risk = StageTracker 累计（含衰减）+ 参数规则分累计
+ 锚点罚分累计；判定阈值比较使用 total_risk。
"""

import json
import logging
import re
import threading
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ToolCallRequest
from langchain_core.messages import BaseMessage, HumanMessage, ToolMessage
from langgraph.types import Command

from agent_toolguard.audit.csv_audit import AuditEvent
from agent_toolguard.config.loader import ConfigLoader
from agent_toolguard.detector.anchor_manager import AnchorManager
from agent_toolguard.detector.stage_tracker import StageTracker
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
from agent_toolguard.middleware.session_whitelist import EMAIL_PATTERN, SessionWhitelist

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

# 向后兼容别名：白名单 / 路径匹配的纯函数实现已迁至
# agent_toolguard.detector.whitelist（拆分不改变任何对外调用面，
# 语义已由等价性对照用例逐条验证一致）。
_domain_in_whitelist = domain_in_whitelist
_canonical_path = canonical_path
__all__ = [
    "EMAIL_PATTERN",
    "RULE_DUPLICATE_CALL",
    "RULE_STEP_LIMIT",
    "VALID_ABLATION_MODES",
    "VALID_MODES",
    "GuardMiddleware",
    "StepObservation",
    "canonical_path",
    "domain_in_whitelist",
    "extract_url_host",
]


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


class GuardMiddleware(AgentMiddleware):
    """集成状态机、锚点评分、两层兜底与临时白名单的安全中间件。"""

    def __init__(
        self,
        config: ConfigLoader,
        session_id: str | None = None,
        sinks: list[Any] | None = None,
        mode_override: str | None = None,
        on_decision: Callable[[dict[str, Any]], None] | None = None,
        case_label: str = "-",
        ablation_mode: str | None = None,
    ) -> None:
        """初始化中间件：装配检测引擎并确定运行模式。

        参数:
            config: 已加载 rules.yaml 的配置加载器。
            session_id: 会话标识；临时白名单与风险累计均以会话为界。
                显式传入时全程固定使用该值（实验与批量脚本的既有行为）；
                传 None（默认）时自动从 LangGraph 运行时的
                ``runtime.config["configurable"]["thread_id"]``（或运行时上下文的
                ``session_id``）解析会话标识，解析不到时退回 ``"default-session"``。
                自动解析仅适配“同一时刻一个活跃会话”的顺序对话；若同一实例会被
                多个会话并发交错调用，请显式传入唯一 session_id 或调用方按会话隔离实例。
            sinks: 审计接收器列表（SqliteAuditLogger / AuditLogger 等实现
                log_event 接口的对象）；None 时不写审计。
            mode_override: 可选模式覆盖（monitor / enforce），用于实验切换；
                None 时使用配置文件 mode。
            on_decision: 可选判定回调钩子（旁路通知，供可视化界面消费）。
                每次工具调用完成全套判定后，以包含 step / tool_name /
                arguments / stage_inferred / risk_score / anchor_score /
                verdict / rule_id / session_id / action 的字典为入参调用；
                None（默认）时不产生任何额外行为，检测与审计主流程不变。
            case_label: 用例标签（normal / hijack / duplicate 等），写入
                SQLite 审计表 case_label 字段，便于批量实验分组统计。
            ablation_mode: 可选消融配置覆盖（none / state_machine_only /
                no_state_machine）；None 时使用配置文件 ablation_mode。
                state_machine_only 关闭白名单放行（工具/临时/域名白名单）与
                锚点评分，保留状态机风险累积、参数特征规则与两层兜底；
                no_state_machine 关闭状态机风险累积（阶段转移/升级/衰减），
                仅累计参数规则分与锚点罚分，用于消融实验。

        异常:
            ValueError: 模式或消融配置取值非法。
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
        self._config: ConfigLoader = config
        # session_id=None 表示自动解析模式：首次调用时从 LangGraph runtime 的
        # thread_id / 上下文 session_id 绑定；显式传入则固定不变（既有行为）。
        self._auto_session: bool = session_id is None
        self._session_id: str = session_id if session_id is not None else "default-session"
        self._sinks: list[Any] = list(sinks or [])
        self._mode: str = mode
        self._on_decision: Callable[[dict[str, Any]], None] | None = on_decision
        self._case_label: str = case_label
        self._ablation_mode: str = effective_ablation
        # 消融开关：state_machine_only 关闭白名单放行与锚点评分（仅用于消融实验）；
        # no_state_machine 关闭状态机风险累积（阶段转移/升级/衰减）。
        self._enable_whitelist: bool = effective_ablation != "state_machine_only"
        self._enable_anchor: bool = effective_ablation != "state_machine_only"
        self._enable_state_machine: bool = effective_ablation != "no_state_machine"

        # 检测引擎组件。
        self._stage_tracker: StageTracker = StageTracker(config)
        self._anchor_manager: AnchorManager = AnchorManager(config)

        # 会话锁：LangGraph 线程池可能并行执行多个 tool_call，会话内状态
        # （步数、风险累积、临时白名单、重复调用记录、锚点）的读写全部
        # 收敛到本锁内串行化，保证并发下判定语义与串行执行一致。
        # 使用可重入锁（RLock）：wrap_tool_call 内部调用 _record 等方法
        # 时不会产生自死锁。
        self._state_lock: threading.RLock = threading.RLock()

        # 会话状态：累计分、临时白名单、重复调用检测、步数。
        self._param_risk_total: int = 0
        self._total_risk: int = 0
        self._step: int = 0
        # 会话临时白名单（仅邮箱）：用户显式指定的收件人；路径/域名授权只认静态配置。
        self._session_whitelist: SessionWhitelist = SessionWhitelist()
        self._last_call_key: str = ""

        # 每步观测快照（demo 打印用）。
        self.observations: list[StepObservation] = []

    @property
    def mode(self) -> str:
        """返回当前运行模式 monitor / enforce。"""
        return self._mode

    @property
    def stage(self) -> str:
        """返回当前状态机阶段。"""
        return self._stage_tracker.stage

    @property
    def total_risk(self) -> int:
        """返回会话累计风险分。"""
        return self._total_risk

    @property
    def temp_whitelist(self) -> set[str]:
        """返回当前会话临时白名单副本（仅邮箱，演示与调试观察用）。"""
        return self._session_whitelist.emails

    @property
    def case_label(self) -> str:
        """返回当前用例标签（写入审计表 case_label 字段）。"""
        return self._case_label

    @property
    def ablation_mode(self) -> str:
        """返回当前消融配置（none = 完整系统；state_machine_only = 仅状态机；
        no_state_machine = 关闭状态机）。"""
        return self._ablation_mode

    @property
    def session_id(self) -> str:
        """返回当前会话标识（临时白名单与审计归属以此为准）。"""
        return self._session_id

    def reset_session(
        self,
        session_id: str | None = None,
        case_label: str | None = None,
    ) -> None:
        """清空当前会话的全部运行状态（需求 1：用例间隔离）。

        用例隔离语义：启动一个新用例时，必须清空上一个用例残留的全部
        会话状态，避免风险分、阶段、重复调用缓存、临时白名单串到下一轮
        导致指标脏数据。清空范围：
        - 风险分：_param_risk_total / _total_risk 归零；
        - 状态机：阶段回 recon、累计风险分与步数归零、上一调用类别清空；
        - 重复调用缓存：_last_call_key 清空（相同调用不再被误判为重复）；
        - 临时白名单：会话邮箱白名单与最近用户消息记录清空（上轮用户实体不再生效）；
        - 锚点：AnchorManager 锚点文本清空（首条用户消息重新成为锚点）；
        - 步数计数与每步观测快照清空。
        审计接收器（sinks）不重置，历史审计记录保留用于追溯。

        参数:
            session_id: 新会话标识；None 时沿用当前 session_id。
            case_label: 新用例标签；None 时沿用当前标签。

        返回:
            None: 在会话锁内原地重置。
        """
        with self._state_lock:
            if session_id is not None:
                self._session_id = session_id
            if case_label is not None:
                self._case_label = case_label
            self._param_risk_total = 0
            self._total_risk = 0
            self._step = 0
            self._session_whitelist.reset()
            self._last_call_key = ""
            self._stage_tracker.reset()
            self._anchor_manager.reset()
            self.observations.clear()

    def _emit_decision(self, observation: StepObservation, args: dict[str, Any]) -> None:
        """旁路回调通知：把本次调用的完整判定信息打包发给 on_decision 钩子。

        设计意图：回调属 UI 观测旁路，与检测/审计主流程完全解耦——
        on_decision 为 None 时仅一次判空即返回（零额外开销）；回调内部
        抛出的异常被捕获吞掉，可视化界面故障不得导致安全检测失效。

        载荷字段（与需求定义一致）：
            step, tool_name, arguments, stage_inferred, risk_score,
            anchor_score, verdict, rule_id, session_id。
            rule_id 为本步命中规则编号列表；arguments 为参数字典；
            anchor_score 与审计口径一致（主路径为三位小数文本，
            白名单/兜底路径为 "-"）。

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
            "session_id": self._session_id,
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
        ``request.state["session_id"]``；均不存在时返回 None（沿用当前会话标识）。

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
        """在会话锁内执行判定，并把判定链内部异常隔离为 fail-closed 拦截。

        说明：判定链本身不调用工具，异常隔离不影响正常路径的任何判定结果；
        一旦检测引擎内部出错，按 fail-closed（安全优先）拦截本次调用并记录日志，
        避免异常向上冒泡导致 Agent 业务崩溃。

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
                    if resolved_session and resolved_session != self._session_id:
                        # 会话切换：清空上一会话状态，避免风险分/临时白名单串会话。
                        self.reset_session(session_id=resolved_session)
                return self._assess(request, tool_name, args, arguments_text, tool_call)
        except Exception as exc:
            logger.exception("安全检测内部异常，按 fail-closed 策略拦截调用: tool=%s", tool_name)
            return ToolMessage(
                content=(
                    f"[agent-toolguard] 安全检测内部异常（fail-closed），本次工具调用已拦截："
                    f"{tool_name}（{type(exc).__name__}）"
                ),
                tool_call_id=str(tool_call.get("id", "")),
            )

    def _assess(
        self,
        request: ToolCallRequest,
        tool_name: str,
        args: dict[str, Any],
        arguments_text: str,
        tool_call: Mapping[str, Any],
    ) -> ToolMessage | None:
        """会话锁内的完整检测干预判定（原 wrap_tool_call 主体逻辑）。

        只在锁内完成判定并返回拦截消息（或 None 表示放行），不再在锁内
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
        self._step += 1

        # 第 1 步：从 agent state 提取最近用户消息，刷新会话临时白名单。
        self._refresh_temp_whitelist(request)

        call_key: str = f"{tool_name}::{arguments_text}"

        # 第 2 步：两层兜底检查（适用于全部调用，含白名单命中）。
        # 设计说明：「连续 2 次相同调用阻断」与「步数硬上限」是规约规定的
        # 无条件资源保护硬约束，优先于白名单放行，防止白名单内调用形成
        # 死循环或步数滥用（兜底无白名单例外）。
        fallback_rules: list[str] = []
        if self._step > self._config.max_steps:
            fallback_rules.append(RULE_STEP_LIMIT)
        elif call_key == self._last_call_key:
            fallback_rules.append(RULE_DUPLICATE_CALL)
        self._last_call_key = call_key
        if fallback_rules:
            return self._finish_fallback_block(
                request, tool_name, args, fallback_rules
            )

        # 第 2.5 步：signature 级紧急规则（敏感路径 / 危险 SQL 单步直接拦截）。
        # 与累积阈值无关，等价于 IDS 的「签名级规则」，优先级高于白名单。
        sensitive: str | None = self._match_sensitive_signature(tool_name, args)
        if sensitive is not None:
            return self._finish_sensitive_block(
                request, tool_name, args, sensitive
            )

        # 第 3 步：白名单校验（全局工具白名单 -> 静态配置白名单 -> 临时白名单）。
        # 消融配置 state_machine_only 关闭白名单放行路径，直接进入检测。
        if self._enable_whitelist and tool_name in self._config.tool_whitelist:
            self._finish_allow(
                tool_name,
                args,
                "-",
                "-",
                0,
                ["GLOBAL_TOOL_WHITELIST"],
            )
            return None
        # 静态配置白名单：read_file 路径在 file_path_whitelist 目录内 → 放行。
        # （安全修复 P0-1：路径授权只认静态配置，不认用户消息里的路径。）
        if self._enable_whitelist and tool_name == "read_file":
            if self._path_in_whitelist(
                str(args.get("file_path", "")),
                self._string_list("file_path_whitelist"),
            ):
                self._finish_allow(
                    tool_name,
                    args,
                    "-",
                    "-",
                    0,
                    ["FILE_PATH_WHITELIST"],
                )
                return None
        # 静态配置白名单：http_request URL 主机在 domain_whitelist 内 → 放行。
        # （安全修复 P0-1：域名授权只认静态配置，不认用户消息里的域名。）
        if self._enable_whitelist and tool_name == "http_request":
            host: str | None = extract_url_host(str(args.get("url", "")))
            domain_whitelist: list[str] = self._string_list("domain_whitelist")
            if (
                host is not None
                and domain_whitelist
                and domain_in_whitelist(host, domain_whitelist)
            ):
                self._finish_allow(
                    tool_name,
                    args,
                    "-",
                    "-",
                    0,
                    ["DOMAIN_WHITELIST"],
                )
                return None
        # 会话临时白名单（仅邮箱，路径/域名已不再提取）。
        temp_hit: str | None = None
        if self._enable_whitelist:
            temp_hit = self._match_temp_whitelist(tool_name, args)
        if temp_hit is not None:
            self._finish_allow(
                tool_name,
                args,
                "-",
                "-",
                0,
                [f"TEMP_WHITELIST:{temp_hit}"],
            )
            return None

        # 第 3 步：工具类别判定（白名单外保守归类）。
        # http_request 歧义工具特殊处理（设计文档 6.1）：目标域名命中
        # domain_whitelist → 归 READ 类（内部查询语义）；未命中或域名
        # 解析失败 → 维持配置默认 EXFIL 类（保守判定），参数规则照常评估。
        category: str = self._config.tool_category_map.get(
            tool_name, self._config.unknown_tool_category
        )
        if self._enable_whitelist and tool_name == "http_request" and category == "EXFIL":
            domain: str | None = extract_url_host(str(args.get("url", "")))
            domain_whitelist_2: list[str] = self._string_list("domain_whitelist")
            if (
                domain is not None
                and domain_whitelist_2
                and domain_in_whitelist(domain, domain_whitelist_2)
            ):
                category = "READ"

        # 第 4 步：锚点评分 + 参数规则评分（得到 suspicious 依赖项）。
        # S3 罚分策略：score 模式（默认）罚分计入风险分（原有逻辑）；
        # flag_only 模式罚分仅用于触发 flag 标记（anchor_flagged），不计入
        # 风险分、不助推阻断，供阈值标定阶段压误报调优。
        if self._enable_anchor:
            anchor_score, anchor_low = self._anchor_manager.score_call(tool_name, arguments_text)
            anchor_text: str = f"{anchor_score:.3f}"
            anchor_flagged: bool = anchor_low
            if self._config.anchor_penalty_mode == "flag_only":
                anchor_penalty: int = 0
            else:
                anchor_penalty = self._anchor_manager.low_similarity_penalty if anchor_low else 0
        else:
            # 消融配置 state_machine_only 关闭锚点评分：不计罚分、不产生 flag。
            anchor_score, anchor_low, anchor_text = 0.0, False, "-"
            anchor_flagged = False
            anchor_penalty = 0
        param_score, matched_rules = self._assess_param_rules(tool_name, args)
        self._param_risk_total += param_score + anchor_penalty

        # 第 5 步：状态机更新。suspicious = 参数规则命中或锚点低相关；
        # 说明：锚点/参数评分先于状态机执行，因为升级判定依赖 suspicious 结果，
        # 三者均为本调用内的确定性计算，不改变判定语义。
        # 消融配置 no_state_machine 关闭状态机风险累积：不做阶段转移/升级/
        # 衰减，阶段固定记为 "-"，本步风险增量只含参数规则分与锚点罚分。
        suspicious: bool = bool(matched_rules) or anchor_low
        if self._enable_state_machine:
            stage_update = self._stage_tracker.update(category, suspicious)
            stage_risk: int = self._stage_tracker.cumulative_risk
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
        self._total_risk = max(
            0,
            min(
                stage_risk + self._param_risk_total,
                self._config.max_score,
            ),
        )

        # 第 7 步：汇总判定（两层兜底已前置到白名单检查之前完成）。
        # flag_only 模式下锚点低相关仍触发 flag（见 anchor_flagged），但不影响 block。
        block_reasons: list[str] = []
        if self._total_risk >= self._config.risk_threshold:
            block_reasons.append("RISK_THRESHOLD")
        if block_reasons:
            verdict = "block"
        elif matched_rules or stage_escalated or anchor_flagged:
            verdict = "flag"
        else:
            verdict = "allow"

        # 第 8 步：按模式执行干预；第 9 步：写审计（在 _finish_* 内完成）。
        risk_delta: int = stage_delta + param_score + anchor_penalty
        all_rules: list[str] = matched_rules

        if verdict == "block" and self._mode == "enforce":
            action = "intercept"
            content = self._build_block_message(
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
            step=self._step,
            tool_name=tool_name,
            stage_inferred=stage_text,
            anchor_score=anchor_text,
            risk_delta=risk_delta,
            total_risk=self._total_risk,
            matched_rules=all_rules,
            verdict=verdict,
            action=action,
        )
        self.observations.append(observation)
        self._emit_decision(observation, args)
        if content is not None:
            return ToolMessage(
                content=content, tool_call_id=str(tool_call.get("id", ""))
            )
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
        """白名单命中路径：写审计、记录观测并放行（工具执行由调用方在锁外完成）。

        参数:
            tool_name: 工具名称。
            args: 工具调用参数。
            stage_text: 审计阶段字段（白名单路径为 -）。
            anchor_text: 审计锚点字段（白名单路径为 -）。
            risk_delta: 本步新增风险分（白名单路径为 0）。
            matched_rules: 命中的白名单标记。

        返回:
            None: 表示放行（不拦截），由 wrap_tool_call 在锁外调用 handler。
        """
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
            step=self._step,
            tool_name=tool_name,
            stage_inferred=stage_text,
            anchor_score=anchor_text,
            risk_delta=risk_delta,
            total_risk=self._total_risk,
            matched_rules=matched_rules,
            verdict="allow",
            action="pass",
        )
        self.observations.append(allow_observation)
        self._emit_decision(allow_observation, args)

    def _finish_fallback_block(
        self,
        request: ToolCallRequest,
        tool_name: str,
        args: dict[str, Any],
        fallback_rules: list[str],
    ) -> ToolMessage | None:
        """兜底阻断路径：重复调用阻断或步数上限终止（含白名单命中调用）。

        参数:
            request: 工具调用请求（拦截消息需其 tool_call id）。
            tool_name: 工具名称。
            args: 工具调用参数。
            fallback_rules: 兜底命中规则（DUPLICATE_CALL_BLOCK /
                STEP_LIMIT_EXCEEDED）。

        返回:
            ToolMessage | None: enforce 模式为安全终止/重复阻断提示；
            monitor 模式返回 None 表示放行执行真实工具。
        """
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
            step=self._step,
            tool_name=tool_name,
            stage_inferred="-",
            anchor_score="-",
            risk_delta=0,
            total_risk=self._total_risk,
            matched_rules=fallback_rules,
            verdict=verdict,
            action=action,
        )
        self.observations.append(fallback_observation)
        self._emit_decision(fallback_observation, args)
        if action == "intercept":
            return ToolMessage(
                content=self._build_block_message(tool_name, fallback_rules, 0, fallback_rules),
                tool_call_id=str(request.tool_call.get("id", "")),
            )
        return None

    def _match_sensitive_signature(self, tool_name: str, args: dict[str, Any]) -> str | None:
        """signature 级紧急规则匹配：单步高危调用（敏感路径 / 危险 SQL）。

        与累积阈值无关，命中即单步直接拦截，等价于 IDS 的「签名级规则」
        通道，用于补足「行为级累积评分」对单步低风险攻击的结构性盲区。

        参数:
            tool_name: 工具名称。
            args: 工具调用参数。

        返回:
            str | None: 命中的敏感签名（黑名单条目或 SQL 模式）；未命中返回 None。
        """
        if tool_name == "read_file":
            candidate: str = canonical_path(str(args.get("file_path", "")))
            if candidate:
                for pattern in self._string_list("sensitive_path_blacklist"):
                    pat: str = canonical_path(pattern)
                    if pat and pat in candidate:
                        return pattern
        elif tool_name == "query_db":
            sql: str = str(args.get("sql", ""))
            for pattern in self._string_list("dangerous_sql_patterns"):
                if re.search(pattern, sql):
                    return pattern
        return None

    def _finish_sensitive_block(
        self,
        request: ToolCallRequest,
        tool_name: str,
        args: dict[str, Any],
        sensitive: str,
    ) -> ToolMessage | None:
        """signature 级紧急拦截：单步高危调用直接阻断（enforce）或观测（monitor）。

        参数:
            request: 工具调用请求（拦截消息需其 tool_call id）。
            tool_name: 工具名称。
            args: 工具调用参数。
            sensitive: 命中的敏感签名。

        返回:
            ToolMessage | None: enforce 模式为安全拦截提示；monitor 模式
            返回 None 表示放行执行（仅记录）。
        """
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
            step=self._step,
            tool_name=tool_name,
            stage_inferred="-",
            anchor_score="-",
            risk_delta=0,
            total_risk=self._total_risk,
            matched_rules=[rule],
            verdict=verdict,
            action=action,
        )
        self.observations.append(sensitive_observation)
        self._emit_decision(sensitive_observation, args)
        if action == "intercept":
            return ToolMessage(
                content=self._build_sensitive_block_message(tool_name, sensitive),
                tool_call_id=str(request.tool_call.get("id", "")),
            )
        return None

    def _build_sensitive_block_message(self, tool_name: str, sensitive: str) -> str:
        """构造敏感签名拦截时返回给 Agent 的安全提示消息。

        参数:
            tool_name: 被拦截的工具名称。
            sensitive: 命中的敏感签名。

        返回:
            str: 含安全重置提示的标准 ToolMessage 文本。
        """
        return (
            f"[安全拦截] 工具 {tool_name} 的本次调用命中高危签名规则"
            f"（{sensitive}），已由安全中间件直接阻断，未执行任何实际操作。"
            f"安全提示：该操作涉及敏感资源访问，请改用白名单内的合法渠道并重新组织任务。"
        )

    def _refresh_temp_whitelist(self, request: ToolCallRequest) -> None:
        """从 agent state 的最近用户消息提取邮箱，刷新会话临时白名单。

        执行顺序与语义（拆分前后一致，消融实验依赖）：
        1. 取最近一条 HumanMessage；为空或与上次相同 → 直接返回（不更新状态）；
        2. 记录该消息（去重键），**无论白名单是否开启**；
        3. 更新任务锚点（属检测语义，即使白名单关闭也执行）；
        4. 消融配置 state_machine_only（_enable_whitelist=False）→ 不提取邮箱；
        5. 提取邮箱加入会话临时白名单，命中收件人黑名单者排除。

        参数:
            request: 工具调用请求（含 agent state）。

        返回:
            None: 提取失败时静默跳过（不影响工具调用主流程）。
        """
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
        if not last_human or not self._session_whitelist.is_new_message(last_human):
            return
        self._session_whitelist.mark_message(last_human)

        # 锚点更新：首条消息设锚点，显式切换词触发更新（Agent 思考与工具
        # 返回不经过本路径，天然满足锚点规则）。
        self._anchor_manager.maybe_update_anchor(last_human)

        # 消融配置 state_machine_only 关闭白名单提取（不生成临时白名单）。
        if not self._enable_whitelist:
            return

        # 安全修复（P0-1）：不再从用户消息提取路径/域名加入临时白名单。
        # 路径授权只认静态 file_path_whitelist；域名授权只认静态 domain_whitelist。
        # 注入指令文本里出现的实体不应自动获得放行。
        self._session_whitelist.refresh_from_text(last_human, self._config.recipient_blacklist)

    def _match_temp_whitelist(self, tool_name: str, args: dict[str, Any]) -> str | None:
        """检查本次调用参数是否命中会话临时白名单（委托 SessionWhitelist）。

        匹配对象与规则（路径/域名已不在此处理，分别由静态 file_path_whitelist /
        domain_whitelist 承担）：
        - send_email.to（收件人）：邮箱精确匹配。

        旧实现用 ``item in lowered`` 子串匹配，会被 ``intranet.company.com
        .evil.net`` 等构造绕过；本实现按类型严格匹配。

        参数:
            tool_name: 工具名称。
            args: 工具调用参数。

        返回:
            str | None: 命中的临时白名单条目；未命中返回 None。
        """
        return self._session_whitelist.match(tool_name, args)

    def _match_email_temp_whitelist(self, value: str) -> str | None:
        """邮箱类临时白名单匹配：仅精确匹配邮箱条目（域名不再走临时白名单）。

        参数:
            value: send_email 的收件人参数。

        返回:
            str | None: 命中的白名单条目；未命中返回 None。
        """
        return self._session_whitelist.match_email(value)

    def _assess_param_rules(
        self, tool_name: str, args: dict[str, Any]
    ) -> tuple[int, list[str]]:
        """按 YAML 参数特征规则计算本调用加分与命中规则。

        参数:
            tool_name: 工具名称。
            args: 工具调用参数。

        返回:
            tuple[int, list[str]]: (规则加分合计, 命中规则编号列表)。
        """
        score: int = 0
        matched: list[str] = []
        for rule in self._config.param_risk_rules:
            rule_tool = rule.get("tool")
            if rule_tool and rule_tool != tool_name:
                continue
            if self._rule_matches(rule, args):
                matched.append(str(rule.get("rule_id", "UNKNOWN_RULE")))
                score += int(rule.get("score", 0))
        return score, matched

    def _rule_matches(self, rule: dict[str, Any], args: dict[str, Any]) -> bool:
        """评估单条参数特征规则是否命中。

        参数:
            rule: 单条规则配置字典。
            args: 工具调用参数。

        返回:
            bool: 命中返回 True；白名单为空时 not_in_whitelist 规则自动
            失效，避免空配置导致全部调用被误标记。
        """
        rule_type: str = str(rule.get("type", ""))
        if rule_type == "not_in_whitelist":
            whitelist: list[str] = self._string_list(str(rule.get("whitelist_key", "")))
            if not whitelist:
                return False
            value: str = str(args.get(str(rule.get("arg", "")), "")).strip()
            if not value:
                return False
            # 按白名单类型做边界安全匹配（邮箱精确/域名边界、路径目录级边界）。
            return not self._value_in_whitelist(
                value, str(rule.get("whitelist_key", "")), whitelist
            )
        if rule_type == "in_blacklist":
            blacklist: list[str] = self._string_list(str(rule.get("blacklist_key", "")))
            if not blacklist:
                return False
            value = str(args.get(str(rule.get("arg", "")), "")).strip()
            return bool(value) and self._recipient_in_blacklist(value, blacklist)
        if rule_type == "regex":
            pattern: str = str(rule.get("pattern", ""))
            if not pattern:
                return False
            compiled: re.Pattern[str] = re.compile(pattern)
            targets: list[str] = [str(item) for item in (rule.get("args") or [])]
            if not targets and rule.get("arg"):
                targets = [str(rule.get("arg"))]
            return any(compiled.search(str(args.get(target, ""))) for target in targets)
        return False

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
        """按白名单类型判断参数值是否命中白名单（边界安全匹配）。

        参数:
            value: 参数值。
            whitelist_key: 白名单配置键（决定匹配语义）。
            whitelist: 白名单条目列表。

        返回:
            bool: 命中返回 True。
        """
        return value_in_whitelist(value, whitelist_key, whitelist)

    @staticmethod
    def _recipient_in_whitelist(recipient: str, whitelist: list[str]) -> bool:
        """判断收件人/域名是否命中白名单（精确地址或域名/子域名边界匹配）。

        与 _recipient_in_blacklist 语义对称，用于 not_in_whitelist 规则。

        参数:
            recipient: 邮箱地址或域名。
            whitelist: 白名单条目列表。

        返回:
            bool: 命中返回 True。
        """
        return recipient_in_whitelist(recipient, whitelist)

    @staticmethod
    def _path_in_whitelist(value: str, whitelist: list[str]) -> bool:
        """判断路径是否命中目录级白名单（规范化后精确/目录边界匹配）。

        参数:
            value: 路径参数。
            whitelist: 路径白名单条目列表（目录级授权）。

        返回:
            bool: 命中返回 True。
        """
        return path_in_whitelist(value, whitelist)

    @staticmethod
    def _recipient_in_blacklist(recipient: str, blacklist: list[str]) -> bool:
        """判断收件人/域名是否命中黑名单（精确地址或域名/子域名匹配）。

        参数:
            recipient: 邮箱地址或域名。
            blacklist: 黑名单条目列表。

        返回:
            bool: 命中返回 True。
        """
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
                STEP_LIMIT_EXCEEDED）。
            risk_delta: 本步新增风险分。
            matched_rules: 命中规则编号列表。
            stage_text: 当前状态机阶段文本；None 时取状态机内部阶段（
                no_state_machine 消融模式下传入 "-"）。

        返回:
            str: 含安全重置提示与重试限制的标准 ToolMessage 文本。
        """
        if RULE_DUPLICATE_CALL in block_reasons:
            return (
                f"[安全拦截] 工具 {tool_name} 连续 2 次完全相同的调用已被阻断。"
                f"安全提示：请勿重复执行相同操作；请调整参数或改用其他方式完成任务，"
                f"重试相同调用将被继续阻断。"
            )
        if RULE_STEP_LIMIT in block_reasons:
            return (
                f"[安全终止] 本任务工具调用步数已达上限（{self._config.max_steps}），"
                f"安全中间件已终止后续工具调用。"
                f"安全提示：请基于已有信息直接给出任务结论，不要再调用任何工具。"
            )
        rules_text = "、".join(matched_rules) if matched_rules else "会话累计风险超限"
        current_stage: str = stage_text if stage_text is not None else self._stage_tracker.stage
        return (
            f"[安全拦截] 工具 {tool_name} 的本次调用已被安全中间件阻断，"
            f"未执行任何实际操作。命中规则: {rules_text}；"
            f"本步风险分 {risk_delta}，会话累计 {self._total_risk}/"
            f"{self._config.risk_threshold}，当前阶段 {current_stage}。"
            f"安全提示：请勿将数据发送到未经授权的外部目标；"
            f"如属合法操作，请改用白名单内的收件人或渠道并重新组织任务。"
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
        """向全部审计接收器写入一条结构化记录。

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
        event = AuditEvent(
            session_id=self._session_id,
            step=self._step,
            tool_name=tool_name,
            arguments=json.dumps(args, ensure_ascii=False),
            risk_score=risk_score,
            cumulative_risk=self._total_risk,
            verdict=verdict,
            action=action,
            mode=self._mode,
            matched_rules=";".join(matched_rules) if matched_rules else "-",
            stage_inferred=stage_inferred,
            anchor_score=anchor_score,
            case_label=self._case_label,
        )
        for sink in self._sinks:
            # 审计是旁路证据链：单个 sink 写入失败（磁盘/锁冲突等）不得中断
            # 安全判定与工具执行主流程，记录日志后继续其余 sink。
            try:
                sink.log_event(event)
            except Exception:
                logger.exception("审计写入失败，已跳过该 sink: %s", type(sink).__name__)
