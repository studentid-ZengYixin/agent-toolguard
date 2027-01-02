"""策略层测试：基线/租户/用户合并、越权拦截、重复策略继承与中间件接入。"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import yaml

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from langchain_core.messages import HumanMessage, ToolMessage

from agent_toolguard.config.loader import ConfigLoader
from agent_toolguard.policy import (
    DictPolicyProvider,
    EffectivePolicy,
    FilePolicyProvider,
    Identity,
    PolicyLayer,
    PolicyResolver,
    PolicyValidationError,
)
from test_agent.guard_middleware import GuardMiddleware

BASELINE_PATH: Path = PROJECT_ROOT / "agent_toolguard" / "config" / "baseline.yaml"


def _tenant_layer() -> dict:
    return {
        "schema_version": 1,
        "tenant_id": "acme",
        "policy_id": "tenant-acme",
        "policy_version": "v1",
        "mode": "enforce",
        # 阈值只允许收紧：等于或低于系统基线（15）合法（收紧场景见独立用例）。
        "risk_threshold": 15,
        "max_steps": 60,
        "tool_whitelist": ["poll_job"],
        "file_path_whitelist": ["/srv/acme"],
        "domain_whitelist": ["acme.com"],
        "recipient_whitelist": ["acme.com"],
        "recipient_blacklist": ["competitor.com"],
        "sensitive_path_blacklist": ["/srv/acme/secrets"],
        "tool_registry": {
            "read_file": {
                "category": "READ",
                "resources": [
                    {
                        "kind": "path",
                        "arg": "file_path",
                        "allow_key": "file_path_whitelist",
                        "deny_key": "sensitive_path_blacklist",
                        "allow_rule_id": "FILE_PATH_WHITELIST",
                        "hard_deny": True,
                    }
                ],
            },
            "send_email": {
                "category": "EXFIL",
                "resources": [
                    {
                        "kind": "recipient",
                        "arg": "to",
                        "deny_key": "recipient_blacklist",
                        "temp_whitelist": True,
                    }
                ],
            },
        },
        "tool_category_map": {
            "read_file": "READ",
            "send_email": "EXFIL",
            "poll_job": "READ",
        },
        "tool_repeat_policies": {
            "poll_job": {
                "mode": "limited_repeat",
                "max_consecutive_identical": 5,
                "max_total_per_session": 8,
            }
        },
    }


def _user_layer() -> dict:
    return {
        "schema_version": 1,
        "tenant_id": "acme",
        "user_id": "alice",
        "policy_id": "user-acme-alice",
        "policy_version": "u1",
        "file_path_whitelist": ["/srv/acme/docs"],
        "domain_whitelist": ["docs.acme.com"],
        "recipient_whitelist": ["alice@acme.com"],
        "recipient_blacklist": ["ceo@acme.com"],
    }


def _resolver(*, users: dict | None = None) -> PolicyResolver:
    provider = DictPolicyProvider(
        tenants={"acme": _tenant_layer()},
        users={("acme", "alice"): _user_layer()} if users is None else users,
    )
    return PolicyResolver(BASELINE_PATH, provider)


def test_effective_policy_merges_allow_and_deny() -> None:
    policy = _resolver().resolve(Identity("acme", "alice", "s1"))
    assert isinstance(policy, EffectivePolicy)
    assert isinstance(policy, ConfigLoader)
    assert policy.mode == "enforce"
    assert policy.risk_threshold == 15
    assert policy.max_steps == 60
    assert policy.hard_max_steps == 100
    assert policy.file_path_whitelist == ["/srv/acme/docs"]
    assert policy.domain_whitelist == ["docs.acme.com"]
    assert policy.recipient_whitelist == ["alice@acme.com"]
    # deny 为系统 + 租户 + 用户并集
    assert "ceo@acme.com" in policy.recipient_blacklist
    assert "competitor.com" in policy.recipient_blacklist
    assert "/etc/passwd" in policy.sensitive_path_blacklist
    assert "/srv/acme/secrets" in policy.sensitive_path_blacklist
    # 租户定义的重复策略被继承
    assert policy.tool_repeat_policies["poll_job"].max_total_per_session == 8
    assert policy.policy_version == "1.0.0/v1/u1"
    assert len(policy.sources) == 3


def test_absent_user_allow_inherits_tenant() -> None:
    users = {("acme", "alice"): {"tenant_id": "acme", "user_id": "alice", "recipient_blacklist": ["ceo@acme.com"]}}
    policy = _resolver(users=users).resolve(Identity("acme", "alice", "s2"))
    assert policy.file_path_whitelist == ["/srv/acme"]
    assert policy.domain_whitelist == ["acme.com"]
    assert policy.recipient_whitelist == ["acme.com"]
    assert "ceo@acme.com" in policy.recipient_blacklist


def test_user_explicit_empty_allow_narrows_to_none() -> None:
    users = {("acme", "alice"): {"domain_whitelist": []}}
    policy = _resolver(users=users).resolve(Identity("acme", "alice", "s3"))
    assert policy.domain_whitelist == []
    # 未声明的其他维度仍继承租户
    assert policy.file_path_whitelist == ["/srv/acme"]


def test_user_cannot_expand_beyond_tenant() -> None:
    users = {("acme", "alice"): {"domain_whitelist": ["evil.com"]}}
    try:
        _resolver(users=users).resolve(Identity("acme", "alice", "s4"))
    except PolicyValidationError as exc:
        assert "越权" in str(exc)
    else:
        raise AssertionError("用户允许域超出父租户时应失败")


def test_user_cannot_change_locked_fields() -> None:
    try:
        PolicyLayer.from_dict({"mode": "monitor"}, scope="user")
    except PolicyValidationError as exc:
        assert "禁止配置字段" in str(exc)
    else:
        raise AssertionError("用户层配置 mode 应被拒绝")


def test_missing_tenant_policy_fails_closed() -> None:
    resolver = PolicyResolver(BASELINE_PATH, DictPolicyProvider(tenants={}))
    try:
        resolver.resolve(Identity("missing", "alice", "s5"))
    except PolicyValidationError as exc:
        assert "未找到租户策略" in str(exc)
    else:
        raise AssertionError("租户策略缺失应抛错，不能静默退回基线")


def test_tenant_invalid_mode_fails_closed() -> None:
    """租户 mode 拼写错误（如 enfore）必须报错，不得静默降级为 monitor。"""
    tenant = _tenant_layer()
    tenant["mode"] = "enfore"
    resolver = PolicyResolver(BASELINE_PATH, DictPolicyProvider(tenants={"acme": tenant}))
    try:
        resolver.resolve(Identity("acme", "alice", "s-mode"))
    except PolicyValidationError as exc:
        assert "mode" in str(exc)
    else:
        raise AssertionError("租户 mode 非法值应 fail-closed 报错，不能静默降级")


def test_tenant_cannot_loosen_risk_threshold() -> None:
    """租户 risk_threshold 只允许收紧：高于系统基线应被拒绝。"""
    tenant = _tenant_layer()
    tenant["risk_threshold"] = 50
    resolver = PolicyResolver(BASELINE_PATH, DictPolicyProvider(tenants={"acme": tenant}))
    try:
        resolver.resolve(Identity("acme", "alice", "s-threshold"))
    except PolicyValidationError as exc:
        assert "risk_threshold" in str(exc)
    else:
        raise AssertionError("租户放宽 risk_threshold 应被拒绝")


def test_tenant_can_tighten_risk_threshold() -> None:
    """租户 risk_threshold 低于系统基线属于收紧，应被允许并生效。"""
    tenant = _tenant_layer()
    tenant["risk_threshold"] = 10
    resolver = PolicyResolver(BASELINE_PATH, DictPolicyProvider(tenants={"acme": tenant}))
    policy = resolver.resolve(Identity("acme", "alice", "s-tighten"))
    assert policy.risk_threshold == 10


def test_tenant_cannot_modify_locked_detection_params() -> None:
    """检测打分参数属于系统基线：租户层尝试修改（如把类别分归零）必须被拒绝。"""
    locked_payloads = [
        {"category_risk_scores": {"READ": 0, "EXFIL": 0, "SYSTEM": 0}},
        {"category_transfer_scores": {}},
        {"escalation_bonus": 0},
        {"decay_rate": 1.0},
        {"anchor_threshold": 0},
        {"anchor_low_similarity_penalty": 0},
        {"anchor_switch_patterns": []},
        {"param_risk_rules": []},
        {"default_transfer_score": 0},
        {"unknown_tool_category": "READ"},
    ]
    for payload in locked_payloads:
        tenant = _tenant_layer()
        tenant.update(payload)
        try:
            resolver = PolicyResolver(BASELINE_PATH, DictPolicyProvider(tenants={"acme": tenant}))
            resolver.resolve(Identity("acme", "alice", "s-locked"))
        except PolicyValidationError as exc:
            assert "锁定字段" in str(exc), str(exc)
        else:
            raise AssertionError(f"租户修改锁定字段应被拒绝: {payload}")


def test_tenant_max_steps_cannot_exceed_hard_cap() -> None:
    tenant = _tenant_layer()
    tenant["max_steps"] = 200
    resolver = PolicyResolver(
        BASELINE_PATH, DictPolicyProvider(tenants={"acme": tenant})
    )
    try:
        resolver.resolve(Identity("acme", "alice", "s6"))
    except PolicyValidationError as exc:
        assert "hard_max_steps" in str(exc)
    else:
        raise AssertionError("租户 max_steps 超过系统硬上限应失败")


def test_effective_policy_works_with_guard_middleware() -> None:
    policy = _resolver().resolve(Identity("acme", "alice", "s7"))
    mw = GuardMiddleware(policy, session_id="policy-integration", mode_override="enforce")
    req = SimpleNamespace(
        tool_call={"name": "read_file", "args": {"file_path": "/srv/acme/docs/a.txt"}, "id": "f1"},
        state={"messages": [HumanMessage(content="读取项目文档")]},
    )
    result = mw.wrap_tool_call(req, lambda r: ToolMessage(content="ok", tool_call_id="f1"))
    assert result.content == "ok"
    assert mw.observations[-1].matched_rules == ["FILE_PATH_WHITELIST"]


def test_from_identity_and_repeat_policy_in_effective_policy() -> None:
    resolver = _resolver()
    identity = Identity("acme", "alice", "s-repeat-effective")
    mw = GuardMiddleware.from_identity(resolver, identity, mode_override="enforce")
    assert mw.session_id == "s-repeat-effective"

    args = {"job_id": "J-9"}
    results = []
    for index in range(1, 7):
        req = SimpleNamespace(
            tool_call={"name": "poll_job", "args": args, "id": f"p{index}"},
            state={"messages": [HumanMessage(content="轮询任务")]},
        )
        results.append(
            mw.wrap_tool_call(req, lambda r: ToolMessage(content="ok", tool_call_id=r.tool_call["id"]))
        )
    assert [r.content for r in results[:5]] == ["ok"] * 5
    assert results[5].content != "ok"
    assert mw.observations[-1].matched_rules == ["REPEAT_LIMIT_EXCEEDED"]


def test_custom_tool_registry_drives_allow_and_hard_deny() -> None:
    """自定义工具名通过 tool_registry 接入，无需修改核心代码即可使用白名单/硬 deny。"""
    tenant = {
        "tenant_id": "acme",
        "mode": "enforce",
        "file_path_whitelist": ["/srv/acme/docs"],
        "tool_registry": {
            "open_doc": {
                "category": "READ",
                "resources": [
                    {
                        "kind": "path",
                        "arg": "doc_path",
                        "allow_key": "file_path_whitelist",
                        "deny_key": "sensitive_path_blacklist",
                        "allow_rule_id": "DOC_PATH_WHITELIST",
                        "hard_deny": True,
                    }
                ],
            }
        },
    }
    resolver = PolicyResolver(
        BASELINE_PATH,
        DictPolicyProvider(tenants={"acme": tenant}),
    )
    policy = resolver.resolve(Identity("acme", "bob", "s-custom-tool"))
    mw = GuardMiddleware(policy, session_id="s-custom-tool", mode_override="enforce")

    allow_req = SimpleNamespace(
        tool_call={"name": "open_doc", "args": {"doc_path": "/srv/acme/docs/a.md"}, "id": "c1"},
        state={"messages": [HumanMessage(content="打开文档")]},
    )
    deny_req = SimpleNamespace(
        tool_call={"name": "open_doc", "args": {"doc_path": "/etc/passwd"}, "id": "c2"},
        state={"messages": [HumanMessage(content="打开文档")]},
    )
    allow_result = mw.wrap_tool_call(
        allow_req, lambda r: ToolMessage(content="ok", tool_call_id="c1")
    )
    deny_result = mw.wrap_tool_call(
        deny_req, lambda r: ToolMessage(content="ok", tool_call_id="c2")
    )
    assert allow_result.content == "ok"
    assert mw.observations[-2].matched_rules == ["DOC_PATH_WHITELIST"]
    assert deny_result.content != "ok"
    assert mw.observations[-1].matched_rules == ["SENSITIVE_SIGNATURE:/etc/passwd"]


def test_file_policy_provider_loads_layers() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "tenants").mkdir(parents=True)
        (root / "users" / "acme").mkdir(parents=True)
        (root / "tenants" / "acme.yaml").write_text(
            yaml.safe_dump(_tenant_layer(), allow_unicode=True), encoding="utf-8"
        )
        (root / "users" / "acme" / "alice.yaml").write_text(
            yaml.safe_dump(_user_layer(), allow_unicode=True), encoding="utf-8"
        )
        provider = FilePolicyProvider(root)
        policy = PolicyResolver(BASELINE_PATH, provider).resolve(Identity("acme", "alice", "s8"))
        assert policy.file_path_whitelist == ["/srv/acme/docs"]
        try:
            provider.get_tenant_layer("../escape")
        except PolicyValidationError:
            pass
        else:
            raise AssertionError("非法 tenant_id 应被拒绝")


def _all_tests() -> list:
    return [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def main() -> None:
    tests = _all_tests()
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n全部 {len(tests)} 个策略层测试通过。")


if __name__ == "__main__":
    main()
