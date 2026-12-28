"""配置规则管理模块验收脚本。"""

from pathlib import Path
import sys

# 支持直接从项目根目录执行 python tests/test_config.py。
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_toolguard.config.loader import ConfigLoader


def main() -> None:
    """加载全部默认配置，执行断言并演示配置重载。

    返回:
        None: 所有验收断言通过后打印成功信息。

    异常:
        AssertionError: 任一配置项与默认规则不一致。
    """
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
    assert loader.tool_whitelist == []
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
    print("全部配置项断言校验通过。")

    loader.reload()
    assert loader.mode == "enforce"
    assert loader.tool_category_map == expected_tool_category_map
    print("reload() 重新加载配置成功。")
    print("配置规则管理模块验收测试全部通过。")


if __name__ == "__main__":
    main()
