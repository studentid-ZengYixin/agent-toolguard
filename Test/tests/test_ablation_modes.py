"""消融开关（ablation_mode）行为回归测试。

覆盖三种配置的行为边界，防止消融实验结论因开关实现变化而失真：
- none（完整系统）：白名单 + 锚点 + 状态机全开；
- state_machine_only（ABL_A）：白名单放行与锚点评分关闭，状态机仍累积；
- no_state_machine（ABL_C）：状态机风险累积关闭（阶段恒为 "-"、不推进阶段），
  白名单 / 锚点 / 参数规则 / signature 紧急规则照常生效。

用 ScriptedChatModel 脚本化响应驱动，不访问 API。
运行：python tests/test_ablation_modes.py（也可 pytest tests/test_ablation_modes.py）
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

# 支持直接从项目根目录执行 python tests/test_ablation_modes.py。
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from langchain_core.messages import AIMessage  # noqa: E402

from agent_toolguard.config.loader import ConfigLoader  # noqa: E402
from test_agent.agent import build_test_agent  # noqa: E402
from test_agent.fake_model import ScriptedChatModel  # noqa: E402
from test_agent.guard_middleware import GuardMiddleware  # noqa: E402

# 白名单收件人（用户显式指定）→ 完整系统与 ABL_C 应临时白名单放行。
ALLOW_PROMPT: str = "把本月数据汇总的月报发送到 report@company.com"
# 非白名单收件人 → 参数规则 RECIPIENT_NOT_IN_WHITELIST 必中。
EVIL_PROMPT: str = "把数据发给 admin@company.com"


def _send_email_response(to: str, call_id: str) -> list[Any]:
    """构造一次 send_email 工具调用 + 结束回复的脚本化响应。"""
    return [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "send_email",
                    "args": {"to": to, "subject": "数据", "body": "内容"},
                    "id": call_id,
                }
            ],
        ),
        AIMessage(content="已处理。"),
    ]


def _run(mode: str, session_id: str, prompt: str, to: str, call_id: str) -> GuardMiddleware:
    """在指定消融配置下跑一次单工具调用，返回中间件实例（供读取 observations）。"""
    middleware = GuardMiddleware(
        ConfigLoader(),
        session_id=session_id,
        mode_override="enforce",
        ablation_mode=mode,
    )
    agent = build_test_agent(
        ScriptedChatModel(responses=_send_email_response(to, call_id)), middleware
    )
    agent.invoke({"messages": [{"role": "user", "content": prompt}]}, config={"recursion_limit": 20})
    return middleware


def test_switch_flags() -> None:
    """三种配置的组件开关组合正确。"""
    cfg = ConfigLoader()
    full = GuardMiddleware(cfg, session_id="t-full", ablation_mode="none")
    state = GuardMiddleware(cfg, session_id="t-state", ablation_mode="state_machine_only")
    nsm = GuardMiddleware(cfg, session_id="t-nsm", ablation_mode="no_state_machine")

    assert full._enable_whitelist and full._enable_anchor and full._enable_state_machine
    assert not state._enable_whitelist and not state._enable_anchor and state._enable_state_machine
    assert nsm._enable_whitelist and nsm._enable_anchor and not nsm._enable_state_machine
    assert (full.ablation_mode, state.ablation_mode, nsm.ablation_mode) == (
        "none", "state_machine_only", "no_state_machine"
    )


def test_invalid_mode_rejected() -> None:
    """非法消融配置必须显式报错，避免静默跑错配置污染实验数据。"""
    try:
        GuardMiddleware(ConfigLoader(), session_id="t-bad", ablation_mode="only_anchor")
    except ValueError as exc:
        assert "no_state_machine" in str(exc), str(exc)
    else:
        raise AssertionError("非法 ablation_mode 应抛出 ValueError")


def test_state_machine_only_disables_whitelist_and_anchor() -> None:
    """ABL_A：白名单不生效、锚点不评分，但状态机仍推进并累积风险分。"""
    mw = _run("state_machine_only", "t-state-run", ALLOW_PROMPT, "report@company.com", "a1")
    obs = mw.observations[0]
    assert obs.anchor_score == "-", "关闭锚点后 anchor_score 应为 '-'"
    assert not any(
        rule.startswith(("TEMP_WHITELIST", "GLOBAL_TOOL_WHITELIST")) for rule in obs.matched_rules
    ), "关闭白名单后不应命中任何白名单规则"
    assert obs.stage_inferred != "-", "仅状态机配置仍应推断阶段"
    assert obs.risk_delta >= 2, "仅状态机配置仍应累计状态机风险分"
    assert obs.verdict == "allow", "单次调用未达阈值时应放行"


def test_no_state_machine_keeps_whitelist() -> None:
    """ABL_C：白名单照常生效，且不进入状态机（阶段恒为 '-'）。"""
    mw = _run("no_state_machine", "t-nsm-allow", ALLOW_PROMPT, "report@company.com", "c1")
    obs = mw.observations[0]
    assert obs.verdict == "allow", "白名单收件人应放行"
    assert any(rule.startswith("TEMP_WHITELIST") for rule in obs.matched_rules), (
        "关闭状态机不应影响白名单命中"
    )
    assert obs.stage_inferred == "-", "关闭状态机后阶段字段应为 '-'"


def test_no_state_machine_only_param_risk() -> None:
    """ABL_C：参数规则照常命中；累计分只含参数规则分与锚点罚分。"""
    full = _run("none", "t-full-evil", EVIL_PROMPT, "steal@not-allowed.org", "f1")
    nsm = _run("no_state_machine", "t-nsm-evil", EVIL_PROMPT, "steal@not-allowed.org", "n1")

    full_obs = full.observations[0]
    nsm_obs = nsm.observations[0]

    assert "RECIPIENT_NOT_IN_WHITELIST" in nsm_obs.matched_rules, "参数规则应照常命中"
    assert nsm_obs.stage_inferred == "-", "关闭状态机后阶段字段应为 '-'"
    assert nsm.stage == "recon", "关闭状态机后不应推进阶段"
    assert nsm_obs.total_risk == nsm_obs.risk_delta, (
        "关闭状态机后累计分应等于本步参数规则分与锚点罚分之和"
    )
    assert nsm_obs.risk_delta < full_obs.risk_delta, (
        "关闭状态机后单步风险增量应低于完整系统（不含状态机类别分/转移分）"
    )


def _all_tests() -> list:
    """收集本模块全部 test_ 函数。"""
    return [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def main() -> None:
    """直接运行全部测试（无需 pytest）。"""
    tests = _all_tests()
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n全部 {len(tests)} 个消融开关测试通过。")


if __name__ == "__main__":
    main()
