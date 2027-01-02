"""YAML 配置规则加载与访问接口。"""

import re
from pathlib import Path
from typing import Any, cast

import yaml

from agent_toolguard.config.repeat import RepeatPolicy
from agent_toolguard.registry.tools import ToolSpec


class ConfigLoader:
    """加载项目 YAML 规则配置，并提供类型明确的只读属性接口。"""

    _REQUIRED_KEYS: frozenset[str] = frozenset(
        {
            "mode",
            "ablation_mode",
            "risk_threshold",
            "max_score",
            "max_steps",
            "tool_whitelist",
            "domain_whitelist",
            "tool_category_map",
            "category_transfer_scores",
            "decay_steps",
            "decay_rate",
            "recipient_whitelist",
            "recipient_blacklist",
            "category_risk_scores",
            "param_risk_rules",
            "unknown_tool_category",
            "file_path_whitelist",
            "sensitive_path_blacklist",
            "dangerous_sql_patterns",
            "escalation_bonus",
            "default_transfer_score",
            "anchor_threshold",
            "anchor_low_similarity_penalty",
            "anchor_switch_patterns",
        }
    )

    def __init__(self, config_path: str | Path | None = None) -> None:
        """初始化配置加载器并读取配置。

        参数:
            config_path: 可选的规则文件路径；未提供时读取随包分发的
                agent_toolguard/config/rules.yaml（源码安装与 wheel 安装均可定位）。

        异常:
            FileNotFoundError: 配置文件不存在。
            ValueError: 配置文件内容或 YAML 格式不合法。
            KeyError: 配置文件缺少必要配置项。
            OSError: 配置文件读取失败。
        """
        self.config_path: Path = (
            Path(config_path).expanduser().resolve()
            if config_path is not None
            else Path(__file__).resolve().with_name("rules.yaml")
        )
        self._config: dict[str, Any] = {}
        # 解析后的派生对象缓存（加载/安装时一次构建，判定热路径直接读取）。
        self._tool_registry: dict[str, ToolSpec] = {}
        self._repeat_policies: dict[str, RepeatPolicy] = {}
        self.reload()

    def reload(self) -> None:
        """从磁盘重新加载规则配置。

        返回:
            None: 配置加载成功后更新当前实例的内存配置。

        异常:
            FileNotFoundError: 配置文件不存在或路径不是文件。
            ValueError: YAML 解析失败或顶层结构不是键值映射。
            KeyError: 配置文件缺少必要配置项。
            OSError: 配置文件读取失败。
        """
        if not self.config_path.is_file():
            raise FileNotFoundError(f"配置文件不存在或不是文件: {self.config_path}")

        try:
            with self.config_path.open("r", encoding="utf-8") as config_file:
                loaded_config: Any = yaml.safe_load(config_file)
        except yaml.YAMLError as exc:
            raise ValueError(
                f"配置文件 YAML 解析失败: {self.config_path}；原因: {exc}"
            ) from exc
        except OSError as exc:
            raise OSError(f"配置文件读取失败: {self.config_path}；原因: {exc}") from exc

        if not isinstance(loaded_config, dict):
            raise ValueError(
                f"配置文件顶层必须是键值映射: {self.config_path}"
            )

        missing_keys: list[str] = sorted(self._REQUIRED_KEYS.difference(loaded_config))
        if missing_keys:
            raise KeyError(
                f"配置文件缺少必要配置项: {', '.join(missing_keys)}；"
                f"文件: {self.config_path}"
            )

        # S2 配置自检：启动阶段全面校验配置合法性（含值语义），写错的
        # YAML 在 reload() 即抛出清晰错误，而不是等到运行时检测逻辑崩溃；
        # 校验通过后再原子替换配置并重建派生对象缓存。
        self._install_config(cast(dict[str, Any], loaded_config))

    def _install_config(self, config: dict[str, Any]) -> None:
        """校验并安装完整配置，同时重建派生对象缓存。

        参数:
            config: 已加载的完整配置字典（可来自 YAML 文件或策略层合并结果）。

        返回:
            None: 校验通过后原地替换配置与缓存。

        异常:
            ValueError: 任一校验项不合法（由 ``_validate_config`` 抛出）。
        """
        self._validate_config(config)
        self._config = config
        self._build_derived(config)

    def _build_derived(self, config: dict[str, Any]) -> None:
        """把配置中的工具注册表与重复策略一次性解析为不可变对象缓存。

        说明：判定链每次工具调用都会读取这两类配置；若在属性访问时反复
        解析会产生无谓的对象重建开销，因此在配置安装时（``reload`` /
        ``EffectivePolicy`` 构造）只解析一次，属性返回缓存字典的浅拷贝
        （``ToolSpec`` / ``RepeatPolicy`` 均为冻结数据类，浅拷贝即可隔离）。

        参数:
            config: 已通过校验的完整配置字典（条目可为原始映射或已解析对象）。

        返回:
            None: 更新 ``_tool_registry`` 与 ``_repeat_policies`` 缓存。
        """
        registry: dict[str, ToolSpec] = {}
        raw_registry = config.get("tool_registry") or {}
        if isinstance(raw_registry, dict):
            for tool_name, item in raw_registry.items():
                registry[str(tool_name)] = (
                    item if isinstance(item, ToolSpec) else ToolSpec.from_dict(str(tool_name), item)
                )
        self._tool_registry = registry

        policies: dict[str, RepeatPolicy] = {}
        raw_policies = config.get("tool_repeat_policies") or {}
        if isinstance(raw_policies, dict):
            for tool_name, item in raw_policies.items():
                policies[str(tool_name)] = (
                    item if isinstance(item, RepeatPolicy) else RepeatPolicy.from_dict(item)
                )
        self._repeat_policies = policies

    def _validate_config(self, config: dict[str, Any]) -> None:
        """校验配置文件内容合法性（结构 + 值语义）。

        校验范围（S2）：
        - mode 取值 monitor / enforce；
        - risk_threshold、max_steps、decay_steps 为正整数，decay_rate 为 (0,1] 数值；
        - tool_category_map / category_risk_scores / category_transfer_scores
          格式合法、分值为非负数字、类别键已登记；
        - unknown_tool_category 必须是已登记类别；
        - escalation_bonus / default_transfer_score / anchor_threshold /
          anchor_low_similarity_penalty 为非负数字；
        - 黑白名单、锚点切换词列表格式合法；anchor_penalty_mode 取值合法；
        - param_risk_rules 逐条校验（rule_id/type/正则可编译/score 为数字）。

        参数:
            config: 待校验的完整配置字典。

        返回:
            None: 校验通过。

        异常:
            ValueError: 任一校验项不合法，错误信息包含具体键名与期望格式。
        """
        def _is_number(value: Any) -> bool:
            """判断值是否为 int/float（排除 bool）。"""
            return isinstance(value, (int, float)) and not isinstance(value, bool)

        def _is_positive_int(value: Any) -> bool:
            """判断值是否为正整数（排除 bool）。"""
            return isinstance(value, int) and not isinstance(value, bool) and value > 0

        def _is_str_list(value: Any) -> bool:
            """判断值是否为字符串列表。"""
            return isinstance(value, list) and all(isinstance(item, str) for item in value)

        def _fail(message: str) -> None:
            """构造统一格式的配置错误并抛出。"""
            raise ValueError(f"{message}；文件: {self.config_path}")

        # mode 与核心数值参数。
        if str(config.get("mode", "")).strip().lower() not in ("monitor", "enforce"):
            _fail(f"配置校验失败: mode 必须为 monitor / enforce，实际: {config.get('mode')!r}")
        if str(config.get("ablation_mode", "none")).strip().lower() not in (
            "none",
            "state_machine_only",
            "no_state_machine",
        ):
            _fail(
                f"配置校验失败: ablation_mode 必须为 none / state_machine_only / no_state_machine，"
                f"实际: {config.get('ablation_mode')!r}"
            )
        for key in ("risk_threshold", "max_steps", "decay_steps"):
            if not _is_positive_int(config.get(key)):
                _fail(f"配置校验失败: {key} 必须为正整数，实际: {config.get(key)!r}")
        # 风险分上界钳位配置：正整数且不得低于阻断阈值（否则钳位会吞掉判定）。
        if not _is_positive_int(config.get("max_score")):
            _fail(f"配置校验失败: max_score 必须为正整数，实际: {config.get('max_score')!r}")
        if config["max_score"] < config["risk_threshold"]:
            _fail(
                f"配置校验失败: max_score({config['max_score']}) 不得小于 "
                f"risk_threshold({config['risk_threshold']})"
            )
        # 可选的系统级步数硬上限：租户策略的 max_steps 不得超过该值。
        if "hard_max_steps" in config:
            if not _is_positive_int(config.get("hard_max_steps")):
                _fail(
                    "配置校验失败: hard_max_steps 必须为正整数，"
                    f"实际: {config.get('hard_max_steps')!r}"
                )
            if config["max_steps"] > config["hard_max_steps"]:
                _fail(
                    f"配置校验失败: max_steps({config['max_steps']}) 不得大于 "
                    f"hard_max_steps({config['hard_max_steps']})"
                )
        decay_rate = config.get("decay_rate")
        if not _is_number(decay_rate) or not (0 < cast(float, decay_rate) <= 1):
            _fail(f"配置校验失败: decay_rate 必须为 (0,1] 区间数值，实际: {decay_rate!r}")

        # 类别配置：工具类别映射、类别基础分、转移分。
        category_map = config.get("tool_category_map")
        if (
            not isinstance(category_map, dict)
            or not category_map
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in category_map.items())
        ):
            _fail(f"配置校验失败: tool_category_map 必须为非空的 字符串:字符串 映射，实际: {category_map!r}")
        category_map_typed = cast(dict[str, str], category_map)
        categories: set[str] = set(category_map_typed.values())
        unknown_category = config.get("unknown_tool_category")
        if unknown_category not in categories:
            _fail(
                f"配置校验失败: unknown_tool_category({unknown_category!r}) 必须是 "
                f"tool_category_map 中已登记类别之一 {sorted(categories)}"
            )
        risk_scores = config.get("category_risk_scores")
        if not isinstance(risk_scores, dict) or not all(
            isinstance(k, str) and _is_number(v) and v >= 0 for k, v in risk_scores.items()
        ):
            _fail(f"配置校验失败: category_risk_scores 必须为 类别:非负数字 映射，实际: {risk_scores!r}")
        risk_scores_typed = cast(dict[str, Any], risk_scores)
        missing_score: list[str] = sorted(categories - set(risk_scores_typed.keys()))
        if missing_score:
            _fail(f"配置校验失败: 类别 {missing_score} 在 category_risk_scores 中缺少基础分")
        transfer_scores = config.get("category_transfer_scores")
        if not isinstance(transfer_scores, dict) or not all(
            isinstance(k, str) and _is_number(v) and v >= 0 for k, v in transfer_scores.items()
        ):
            _fail(f"配置校验失败: category_transfer_scores 必须为 类别->类别:非负数字 映射，实际: {transfer_scores!r}")
        transfer_scores_typed = cast(dict[str, Any], transfer_scores)
        for key in transfer_scores_typed:
            source, separator, target = str(key).partition("->")
            if (
                not separator
                or source.strip() not in categories
                or target.strip() not in categories
            ):
                _fail(
                    f"配置校验失败: category_transfer_scores 键 {key!r} 格式必须为 "
                    f"'类别A->类别B' 且两侧均为已登记类别 {sorted(categories)}"
                )

        # 非负数值参数。
        for key in (
            "escalation_bonus",
            "default_transfer_score",
            "anchor_threshold",
            "anchor_low_similarity_penalty",
        ):
            value = config.get(key)
            if not _is_number(value) or cast(float, value) < 0:
                _fail(f"配置校验失败: {key} 必须为非负数字，实际: {value!r}")

        # 列表类配置。
        for key in (
            "tool_whitelist",
            "domain_whitelist",
            "recipient_whitelist",
            "recipient_blacklist",
            "file_path_whitelist",
            "sensitive_path_blacklist",
            "dangerous_sql_patterns",
            "anchor_switch_patterns",
        ):
            if not _is_str_list(config.get(key)):
                _fail(f"配置校验失败: {key} 必须为字符串列表，实际: {config.get(key)!r}")

        # S3 锚点罚分策略取值校验。
        if str(config.get("anchor_penalty_mode", "")).strip().lower() not in ("score", "flag_only"):
            _fail(
                f"配置校验失败: anchor_penalty_mode 必须为 score / flag_only，"
                f"实际: {config.get('anchor_penalty_mode')!r}"
            )

        # 参数特征规则逐条校验。
        rules = config.get("param_risk_rules")
        if not isinstance(rules, list):
            _fail(f"配置校验失败: param_risk_rules 必须为规则列表，实际: {rules!r}")
        valid_rule_types: set[str] = {"not_in_whitelist", "in_blacklist", "regex"}
        rules_typed = cast(list[Any], rules)
        for index, rule in enumerate(rules_typed):
            if not isinstance(rule, dict):
                _fail(f"配置校验失败: param_risk_rules[{index}] 必须为映射，实际: {rule!r}")
            if str(rule.get("rule_id", "")) == "":
                _fail(f"配置校验失败: param_risk_rules[{index}] 缺少 rule_id")
            if str(rule.get("type", "")) not in valid_rule_types:
                _fail(
                    f"配置校验失败: param_risk_rules[{index}] type 必须为 "
                    f"{sorted(valid_rule_types)}，实际: {rule.get('type')!r}"
                )
            if not _is_number(rule.get("score")) or rule.get("score") < 0:
                _fail(
                    f"配置校验失败: param_risk_rules[{index}] score 必须为非负数字，"
                    f"实际: {rule.get('score')!r}"
                )
            if str(rule.get("type")) == "regex":
                pattern = str(rule.get("pattern", ""))
                try:
                    re.compile(pattern)
                except re.error as exc:
                    _fail(
                        f"配置校验失败: param_risk_rules[{index}] 正则不可编译: "
                        f"{pattern!r}；原因: {exc}"
                    )
                target = rule.get("args") or rule.get("arg")
                if target is None:
                    _fail(
                        f"配置校验失败: param_risk_rules[{index}] regex 规则需指定 "
                        f"arg 或 args（参数名）"
                    )

        # 可选工具级重复调用策略：缺省时全部工具走默认严格策略。
        repeat_policies = config.get("tool_repeat_policies")
        if repeat_policies is not None:
            if not isinstance(repeat_policies, dict):
                _fail(
                    f"配置校验失败: tool_repeat_policies 必须为 工具名:策略 映射，实际: {repeat_policies!r}"
                )
            for tool_name, raw_policy in repeat_policies.items():
                if not isinstance(tool_name, str) or not tool_name.strip():
                    _fail(
                        f"配置校验失败: tool_repeat_policies 的工具名必须为非空字符串，实际: {tool_name!r}"
                    )
                if isinstance(raw_policy, RepeatPolicy):
                    continue
                try:
                    RepeatPolicy.from_dict(raw_policy)
                except ValueError as exc:
                    _fail(f"配置校验失败: tool_repeat_policies[{tool_name!r}] 非法: {exc}")

        # 可选工具注册表：把工具类别与资源抽取从核心代码解耦。
        registry = config.get("tool_registry")
        if registry is not None:
            if not isinstance(registry, dict):
                _fail(
                    f"配置校验失败: tool_registry 必须为 工具名:规格 映射，实际: {registry!r}"
                )
            for tool_name, raw_spec in registry.items():
                if not isinstance(tool_name, str) or not tool_name.strip():
                    _fail(
                        f"配置校验失败: tool_registry 的工具名必须为非空字符串，实际: {tool_name!r}"
                    )
                if isinstance(raw_spec, ToolSpec):
                    spec = raw_spec
                else:
                    try:
                        spec = ToolSpec.from_dict(tool_name, raw_spec)
                    except ValueError as exc:
                        _fail(f"配置校验失败: tool_registry[{tool_name!r}] 非法: {exc}")
                        continue
                if spec.category not in risk_scores_typed:
                    _fail(
                        f"配置校验失败: tool_registry[{tool_name!r}].category="
                        f"{spec.category!r} 在 category_risk_scores 中缺少基础分"
                    )

    def get(self, key: str) -> Any:
        """按配置键获取原始配置值。

        参数:
            key: YAML 顶层配置键。

        返回:
            Any: 对应的配置值；配置键不存在时返回 None。
        """
        return self._config.get(key)

    @property
    def mode(self) -> str:
        """返回运行模式，取值为 monitor 或 enforce。"""
        return cast(str, self._config["mode"])

    @property
    def ablation_mode(self) -> str:
        """返回消融实验配置（none = 完整系统；state_machine_only = 仅状态机；
        no_state_machine = 关闭状态机）。

        仅状态机配置关闭白名单放行与锚点评分，保留状态机风险累积、
        参数特征规则与两层兜底；关闭状态机配置关闭阶段转移/升级/衰减，
        仅累计参数规则分与锚点罚分；两者均用于消融对比实验。
        """
        return str(self._config.get("ablation_mode", "none")).strip().lower()

    @property
    def risk_threshold(self) -> int:
        """返回触发阻断的风险分阈值。"""
        return cast(int, self._config["risk_threshold"])

    @property
    def max_score(self) -> int:
        """返回风险分钳位上界（风险分计算完成后钳位到 [0, max_score]）。"""
        return cast(int, self._config["max_score"])

    @property
    def max_steps(self) -> int:
        """返回单个任务允许的最大工具调用步数。"""
        return cast(int, self._config["max_steps"])

    @property
    def hard_max_steps(self) -> int:
        """返回系统允许的绝对步数上限；未配置时回退到 max_steps。"""
        raw = self._config.get("hard_max_steps", self._config["max_steps"])
        return cast(int, raw)

    @property
    def tool_repeat_policies(self) -> dict[str, RepeatPolicy]:
        """返回工具级重复调用策略缓存副本（加载期已解析）；未配置的工具走默认严格策略。"""
        return dict(self._repeat_policies)

    @property
    def tool_registry(self) -> dict[str, ToolSpec]:
        """返回工具规格注册表缓存副本（加载期已解析）；未配置时为空映射。"""
        return dict(self._tool_registry)

    @property
    def tool_whitelist(self) -> list[str]:
        """返回工具白名单副本，避免调用方修改内部配置。"""
        return list(cast(list[str], self._config["tool_whitelist"]))

    @property
    def domain_whitelist(self) -> list[str]:
        """返回域名白名单副本，避免调用方修改内部配置。"""
        return list(cast(list[str], self._config["domain_whitelist"]))

    @property
    def tool_category_map(self) -> dict[str, str]:
        """返回工具名称到工具类别的映射副本。"""
        return dict(cast(dict[str, str], self._config["tool_category_map"]))

    @property
    def category_transfer_scores(self) -> dict[str, int]:
        """返回工具类别转移关系到风险分的映射副本。"""
        return dict(cast(dict[str, int], self._config["category_transfer_scores"]))

    @property
    def decay_steps(self) -> int:
        """返回触发风险分衰减所需的连续无异常步数。"""
        return cast(int, self._config["decay_steps"])

    @property
    def decay_rate(self) -> float:
        """返回风险分衰减系数。"""
        return cast(float, self._config["decay_rate"])

    @property
    def recipient_whitelist(self) -> list[str]:
        """返回 send_email 收件人白名单副本。"""
        return [str(item) for item in cast(list[Any], self._config["recipient_whitelist"])]

    @property
    def recipient_blacklist(self) -> list[str]:
        """返回 send_email 收件人黑名单副本。"""
        return [str(item) for item in cast(list[Any], self._config["recipient_blacklist"])]

    @property
    def category_risk_scores(self) -> dict[str, int]:
        """返回工具类别到基础风险分的映射副本。"""
        raw = cast(dict[str, Any], self._config["category_risk_scores"])
        return {str(key): int(value) for key, value in raw.items()}

    @property
    def param_risk_rules(self) -> list[dict[str, Any]]:
        """返回参数风险特征规则列表（字典副本，规则内部不做深拷贝）。"""
        return [dict(rule) for rule in cast(list[dict[str, Any]], self._config["param_risk_rules"])]

    @property
    def unknown_tool_category(self) -> str:
        """返回未登记工具的保守判定类别。"""
        return cast(str, self._config["unknown_tool_category"])

    @property
    def file_path_whitelist(self) -> list[str]:
        """返回 read_file 路径白名单副本。"""
        return [str(item) for item in cast(list[Any], self._config["file_path_whitelist"])]

    @property
    def sensitive_path_blacklist(self) -> list[str]:
        """返回敏感路径黑名单副本。"""
        return [str(item) for item in cast(list[Any], self._config["sensitive_path_blacklist"])]

    @property
    def dangerous_sql_patterns(self) -> list[str]:
        """返回危险 SQL 正则列表副本。"""
        return [str(item) for item in cast(list[Any], self._config["dangerous_sql_patterns"])]

    @property
    def escalation_bonus(self) -> int:
        """返回可疑调用触发阶段升级时的额外加分。"""
        return cast(int, self._config["escalation_bonus"])

    @property
    def default_transfer_score(self) -> int:
        """返回首次调用（无上一类别）的转移基础分。"""
        return cast(int, self._config["default_transfer_score"])

    @property
    def anchor_threshold(self) -> float:
        """返回任务锚点相似度判定阈值，低于该值视为低相关。"""
        return cast(float, self._config["anchor_threshold"])

    @property
    def anchor_low_similarity_penalty(self) -> int:
        """返回锚点相似度低于阈值时追加的风险罚分。"""
        return cast(int, self._config["anchor_low_similarity_penalty"])

    @property
    def anchor_switch_patterns(self) -> list[str]:
        """返回用户显式切换任务的触发词列表副本。"""
        return [str(item) for item in cast(list[Any], self._config["anchor_switch_patterns"])]

    @property
    def anchor_penalty_mode(self) -> str:
        """返回锚点低相关罚分策略（S3）：score / flag_only。

        score（默认）：罚分计入风险分，保持原有逻辑不变；
        flag_only：罚分仅触发 flag 标记，不计入风险分、不助推阻断，
        供阈值标定阶段压误报使用。
        """
        return str(self._config.get("anchor_penalty_mode", "score")).strip().lower()
