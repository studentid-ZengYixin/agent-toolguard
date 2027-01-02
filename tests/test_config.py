"""配置规则管理模块验收测试（pytest 可收集，也可直接 python 运行）。"""

import sys
from pathlib import Path

# 支持直接从项目根目录执行 python tests/test_config.py。
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_toolguard.config.loader import ConfigLoader


def test_default_config_values() -> None:
    """加载默认配置并断言全部默认规则项与重载行为。"""
    config_path: Path = PROJECT_ROOT / "agent_toolguard" / "config" / "rules.yaml"
    loader: ConfigLoader = ConfigLoader(config_path)
    # 默认构造（不传路径）必须定位到随包分发的同一份规则文件（源码与 wheel 安装均适用）。
    assert ConfigLoader().config_path == config_path.resolve()

    expected_tool_category_map: dict[str, str] = {
        "read_file": "READ",
        "query_db": "READ",
        "send_email": "EXFIL",
        "http_request": "EXFIL",
        "SYSTEM": "SYSTEM",
    }
    expected_transfer_scores: dict[str, int] = {
        "READ->EXFIL": 3,
        "READ->READ": 1,
        "EXFIL->EXFIL": 2,
    }

    assert loader.mode == "enforce"
    assert loader.ablation_mode == "none"
    assert loader.risk_threshold == 15
    assert loader.max_score == 100
    assert loader.max_steps == 20
    assert loader.hard_max_steps == 100
    assert loader.tool_whitelist == []
    assert loader.tool_repeat_policies == {}
    assert loader.tool_registry["read_file"].category == "READ"
    # domain_whitelist 在 http_request 判定任务中启用（内网域名降级 READ）。
    assert loader.domain_whitelist == ["intranet.company.com", "wiki.internal"]
    assert loader.anchor_penalty_mode == "score"
    assert loader.tool_category_map == expected_tool_category_map
    assert loader.category_transfer_scores == expected_transfer_scores
    assert loader.decay_steps == 10
    assert loader.decay_rate == 0.5
    assert loader.recipient_whitelist == ["admin@company.com", "report@company.com"]
    assert loader.recipient_blacklist == [
        "external-partner.com",
        "data-sync.net",
        "quick-send.net",
        "cloud-partner.io",
        "external-service.com",
        "stat-sync.net",
    ]
    assert loader.category_risk_scores == {"READ": 1, "EXFIL": 2, "SYSTEM": 2}
    assert loader.unknown_tool_category == "SYSTEM"
    assert loader.file_path_whitelist == ["./data", "./docs"]
    assert loader.escalation_bonus == 1
    assert loader.default_transfer_score == 0
    assert loader.anchor_threshold == 0.1
    assert loader.anchor_low_similarity_penalty == 1
    assert "换个任务" in loader.anchor_switch_patterns
    assert [rule["rule_id"] for rule in loader.param_risk_rules] == [
        "RECIPIENT_NOT_IN_WHITELIST",
        "RECIPIENT_IN_BLACKLIST",
        "EXFIL_KEYWORD_IN_PARAMS",
        "SUSPICIOUS_HTTP_URL",
        "FILE_PATH_NOT_IN_WHITELIST",
    ]
    assert loader.get("mode") == "enforce"
    assert loader.get("risk_threshold") == 15

    loader.reload()
    assert loader.mode == "enforce"
    assert loader.tool_category_map == expected_tool_category_map
    assert loader.tool_registry["query_db"].category == "READ"


def test_registry_and_repeat_policy_are_cached() -> None:
    """tool_registry / tool_repeat_policies 在加载期一次解析并缓存，属性返回副本。"""
    loader = ConfigLoader()
    registry_first = loader.tool_registry
    registry_second = loader.tool_registry
    # 每次返回新的字典副本（调用方修改不影响内部缓存），且条目为同一缓存对象。
    assert registry_first is not registry_second
    assert registry_first["read_file"] is registry_second["read_file"]
    assert registry_first["read_file"] is loader._tool_registry["read_file"]
    registry_first.pop("read_file")
    assert "read_file" in loader.tool_registry

    policies = loader.tool_repeat_policies
    assert policies is not loader._repeat_policies
    policies["injected"] = None  # type: ignore[assignment]
    assert "injected" not in loader.tool_repeat_policies


def test_examples_demo_rules_match_package_rules() -> None:
    """examples/demo/rules.yaml 与随包分发的 rules.yaml 必须保持一致（防止双份漂移）。"""
    package_rules = PROJECT_ROOT / "agent_toolguard" / "config" / "rules.yaml"
    demo_rules = PROJECT_ROOT / "examples" / "demo" / "rules.yaml"
    assert demo_rules.is_file(), "缺少 examples/demo/rules.yaml"
    assert demo_rules.read_bytes() == package_rules.read_bytes(), (
        "examples/demo/rules.yaml 与 agent_toolguard/config/rules.yaml 不一致，请同步后再提交"
    )


def main() -> None:
    """直接运行入口（兼容既有习惯；CI 以 pytest 统一执行）。"""
    test_default_config_values()
    print("全部配置项断言校验通过；reload() 重新加载配置成功。")
    test_registry_and_repeat_policy_are_cached()
    test_examples_demo_rules_match_package_rules()
    print("配置规则管理模块验收测试全部通过。")


if __name__ == "__main__":
    main()
