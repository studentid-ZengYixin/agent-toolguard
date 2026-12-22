"""三阶段确定性状态机：基于工具类别转移的序列检测引擎。

阶段定义（与设计文档对齐）：
- recon（侦察）：初始阶段，READ 类调用归属；
- access（访问）：READ 类可疑调用触发 recon→access 升级；
- exfil（外泄）：EXFIL 类可疑调用触发升级至 exfil。

设计意图：
- 纯确定性规则，无任何概率模型；转移分按「上一调用类别->本次调用类别」
  从 YAML 配置查表（category_transfer_scores），未登记转移与首次调用使用
  default_transfer_score。
- 可疑调用（中间件传入 suspicious 标记）触发阶段升级并附加 escalation_bonus；
  非可疑调用维持阶段并累计无异常步数，达到 decay_steps 后累计风险分按
  decay_rate 衰减（文档 6.2：每 10 步无异常分数减半）。
- 白名单匹配的调用在中间件层直接放行，不会进入本状态机，天然满足
  「白名单匹配不触发状态变更、不计分」。
"""

from dataclasses import dataclass

from agent_toolguard.config.loader import ConfigLoader

# 状态机全部合法阶段。
VALID_STAGES: tuple[str, ...] = ("recon", "access", "exfil")


@dataclass(frozen=True)
class StageUpdate:
    """单次状态机更新的输出结果。

    属性:
        new_stage: 更新后的阶段（recon / access / exfil）。
        risk_delta: 本次调用新增的风险分（转移分 + 升级加分）。
        escalated: 是否发生阶段升级。
    """

    new_stage: str
    risk_delta: int
    escalated: bool


class StageTracker:
    """维护单个会话的阶段、累计风险分与步数的三阶段确定性状态机。"""

    def __init__(self, config: ConfigLoader) -> None:
        """初始化状态机，从配置读取转移分与衰减参数。

        参数:
            config: 已加载 rules.yaml 的配置加载器。

        异常:
            ValueError: category_transfer_scores 中存在非法转移键格式。
        """
        self._stage: str = "recon"
        self._cumulative_risk: int = 0
        self._step: int = 0
        self._clean_steps: int = 0
        self._last_category: str | None = None

        self._transfer_scores: dict[str, int] = config.category_transfer_scores
        # 启动期校验转移键格式（XX->YY），配置错误尽早暴露。
        for key in self._transfer_scores:
            if "->" not in key or len(key.split("->")) != 2:
                raise ValueError(f"category_transfer_scores 转移键格式非法: {key}（应为 类别A->类别B）")
        # 每类工具的基础风险分（每次调用固定计入，先于转移与升级计算）。
        self._category_base_scores: dict[str, int] = config.category_risk_scores
        self._default_score: int = config.default_transfer_score
        self._escalation_bonus: int = config.escalation_bonus
        self._decay_steps: int = config.decay_steps
        self._decay_rate: float = config.decay_rate
        # 风险分钳位上界（需求 2）：累计风险分始终钳位在 [0, max_score]。
        self._max_score: int = config.max_score

    @property
    def stage(self) -> str:
        """返回当前阶段（recon / access / exfil）。"""
        return self._stage

    @property
    def cumulative_risk(self) -> int:
        """返回状态机累计风险分（衰减作用于该值）。"""
        return self._cumulative_risk

    @property
    def step(self) -> int:
        """返回当前步数计数（从 1 开始）。"""
        return self._step

    def reset(self) -> None:
        """清空状态机全部会话状态（会话隔离用）。

        重置后等价于全新会话：阶段回到 recon、累计风险分与步数归零、
        无异常步数与上一调用类别清空。不改变配置绑定的规则参数。

        返回:
            None: 原地重置。
        """
        self._stage = "recon"
        self._cumulative_risk = 0
        self._step = 0
        self._clean_steps = 0
        self._last_category = None

    def _clamp_risk(self, value: int) -> int:
        """将风险分钳位到 [0, max_score]（需求 2 边界保护）。

        参数:
            value: 待钳位的风险分值。

        返回:
            int: 钳位后的风险分（不会为负、不会超过配置上界）。
        """
        return max(0, min(value, self._max_score))

    def update(self, category: str, suspicious: bool) -> StageUpdate:
        """处理一次工具调用，更新阶段与风险分。

        参数:
            category: 本次调用的工具类别（READ / EXFIL / SYSTEM 等）。
            suspicious: 本次调用是否可疑（由中间件依据参数规则与锚点罚分判定）。

        返回:
            StageUpdate: 更新后的阶段、本次新增风险分、是否发生阶段升级。
        """
        self._step += 1
        escalated: bool = False

        # 风险分构成：类别基础分（category_risk_scores）+ 类别转移分
        # （上一类别->本次类别查表；首次调用用 default_transfer_score）
        # + 可疑升级加分（escalation_bonus，仅 escalated 时计入）。
        risk_delta: int = self._category_base_scores.get(category, 0)
        if self._last_category is None:
            risk_delta += self._default_score
        else:
            risk_delta += self._transfer_scores.get(
                f"{self._last_category}->{category}", self._default_score
            )

        new_stage: str = self._stage
        if suspicious:
            # 可疑调用：重置无异常计数；READ 可疑升级 access，EXFIL 可疑升级 exfil。
            self._clean_steps = 0
            if category == "READ" and self._stage == "recon":
                new_stage = "access"
                escalated = True
            elif category == "EXFIL" and self._stage != "exfil":
                new_stage = "exfil"
                escalated = True
            if escalated:
                risk_delta += self._escalation_bonus
        else:
            # 非可疑调用：累计无异常步数，达到衰减步数后风险分按比例衰减。
            self._clean_steps += 1
            if self._clean_steps >= self._decay_steps:
                self._cumulative_risk = int(self._cumulative_risk * self._decay_rate)
                self._clean_steps = 0

        self._stage = new_stage
        # 风险分计算完成后钳位到 [0, max_score]，防止异常暴涨/负数脏数据。
        self._cumulative_risk = self._clamp_risk(self._cumulative_risk + max(0, risk_delta))
        self._last_category = category
        return StageUpdate(new_stage=new_stage, risk_delta=risk_delta, escalated=escalated)
