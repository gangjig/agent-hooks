import pytest

from agent_hooks.config import ConfigError, load_config
from conftest import write


def test_missing_config_returns_defaults(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = load_config()
    assert config.rules == []
    assert config.secrets.extra_patterns == []
    assert config.secrets.allow == []


def test_load_rules_and_secrets(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(
        tmp_path,
        ".agent-hooks.yaml",
        "rules:\n"
        "  - pattern: 'print\\('\n"
        "    paths: ['src/**']\n"
        "    message: 'Use the logger.'\n"
        "  - pattern: 'TODO'\n"
        "    message: 'No TODOs in commits.'\n"
        "secrets:\n"
        "  extra_patterns: ['*.token']\n"
        "  allow: ['.env.example']\n",
    )
    config = load_config()
    assert len(config.rules) == 2
    assert config.rules[0].pattern == "print\\("
    assert config.rules[0].paths == ["src/**"]
    assert config.rules[0].message == "Use the logger."
    assert config.rules[1].paths == []
    assert config.secrets.extra_patterns == ["*.token"]
    assert config.secrets.allow == [".env.example"]


def test_load_monitoring_section(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(
        tmp_path,
        ".agent-hooks.yaml",
        "monitoring:\n"
        "  extra_patterns: ['infra/dashboards/**']\n"
        "  allow: ['docs/monitoring-overview.md']\n",
    )
    config = load_config()
    assert config.monitoring.extra_patterns == ["infra/dashboards/**"]
    assert config.monitoring.allow == ["docs/monitoring-overview.md"]


def test_missing_monitoring_section_defaults_empty(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = load_config()
    assert config.monitoring.extra_patterns == []
    assert config.monitoring.allow == []


def test_rule_missing_message_is_a_config_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path, ".agent-hooks.yaml", "rules:\n  - pattern: 'x'\n")
    with pytest.raises(ConfigError):
        load_config()


# --- strict validation: typos must fail loudly, never silently drop config ---


def _load(tmp_path, monkeypatch, text):
    monkeypatch.chdir(tmp_path)
    write(tmp_path, ".agent-hooks.yaml", text)
    return load_config()


def test_allow_as_bare_string_is_a_config_error(tmp_path, monkeypatch):
    # The dangerous typo: a string where a list belongs used to be read
    # character by character, and the '*' in '.env.*' allowed everything.
    with pytest.raises(ConfigError, match=r"secrets\.allow"):
        _load(tmp_path, monkeypatch, "secrets:\n  allow: '.env.*'\n")


@pytest.mark.parametrize(
    "text",
    [
        "secrets:\n  extra_patterns: '*.token'\n",
        "monitoring:\n  allow: 'docs/x.md'\n",
        "monitoring:\n  extra_patterns: 'infra/**'\n",
        "skills:\n  allow: 'vendor/**'\n",
        "danger_reminder:\n  disable: 'reset-hard'\n",
        "rules:\n  - pattern: 'x'\n    message: 'm'\n    paths: 'src/**'\n",
    ],
)
def test_every_list_field_rejects_a_bare_string(tmp_path, monkeypatch, text):
    with pytest.raises(ConfigError, match="list of strings"):
        _load(tmp_path, monkeypatch, text)


@pytest.mark.parametrize(
    "text",
    [
        "secrets:\n  allow: [123]\n",
        "secrets:\n  allow: [true]\n",
        "secrets:\n  allow: [null]\n",
        "secrets:\n  allow: [['.env.example']]\n",
        "danger_reminder:\n  disable: [42]\n",
    ],
)
def test_non_string_list_element_is_a_config_error(tmp_path, monkeypatch, text):
    with pytest.raises(ConfigError, match="must be a string"):
        _load(tmp_path, monkeypatch, text)


def test_list_field_as_mapping_is_a_config_error(tmp_path, monkeypatch):
    with pytest.raises(ConfigError, match=r"secrets\.allow"):
        _load(tmp_path, monkeypatch, "secrets:\n  allow:\n    '.env.example': true\n")


def test_top_level_typo_is_a_config_error_with_hint(tmp_path, monkeypatch):
    with pytest.raises(ConfigError, match=r"unknown key 'secret'.*did you mean 'secrets'"):
        _load(
            tmp_path,
            monkeypatch,
            "secret:\n  extra_patterns: ['*.token']\n",
        )


def test_singular_subkey_typo_is_a_config_error_with_hint(tmp_path, monkeypatch):
    with pytest.raises(
        ConfigError, match=r"unknown key 'extra_pattern'.*did you mean 'extra_patterns'"
    ):
        _load(tmp_path, monkeypatch, "secrets:\n  extra_pattern: ['*.token']\n")


@pytest.mark.parametrize(
    "text",
    [
        "skills:\n  alloww: ['vendor/**']\n",
        "danger_reminder:\n  disables: ['reset-hard']\n",
        "rules:\n  - pattern: 'x'\n    message: 'm'\n    path: ['src/**']\n",
        "danger_reminder:\n  rules:\n    - pattern: 'x'\n      danger: 'd'\n"
        "      consequence: 'c'\n      tools: 'Bash'\n",
        "monitoring:\n  extra_pattern: ['infra/**']\n",
    ],
)
def test_unknown_keys_anywhere_are_config_errors(tmp_path, monkeypatch, text):
    with pytest.raises(ConfigError, match="unknown key"):
        _load(tmp_path, monkeypatch, text)


@pytest.mark.parametrize(
    "text",
    [
        "rules:\n  pattern: 'x'\n  message: 'm'\n",
        "rules: 'print'\n",
        "danger_reminder:\n  rules:\n    pattern: 'x'\n",
        "secrets: false\n",
        "secrets: 'allow everything'\n",
    ],
)
def test_wrong_container_types_are_config_errors(tmp_path, monkeypatch, text):
    with pytest.raises(ConfigError):
        _load(tmp_path, monkeypatch, text)


def test_full_valid_config_still_loads(tmp_path, monkeypatch):
    config = _load(
        tmp_path,
        monkeypatch,
        "rules:\n"
        "  - pattern: 'requests\\\\.get\\\\('\n"
        "    paths: ['src/**']\n"
        "    message: 'Use the shared HTTP client.'\n"
        "secrets:\n"
        "  extra_patterns: ['*.token']\n"
        "  allow: ['.env.example']\n"
        "monitoring:\n"
        "  extra_patterns: ['infra/dashboards/**']\n"
        "  allow: ['docs/monitoring-overview.md']\n"
        "skills:\n"
        "  allow: ['vendor/skills/**']\n"
        "danger_reminder:\n"
        "  rules:\n"
        "    - pattern: 'psql.*prod'\n"
        "      tool: 'Bash'\n"
        "      unless: 'SELECT'\n"
        "      danger: 'this opens a shell on the production database'\n"
        "      consequence: 'any statement acts on live user data'\n"
        "  disable: ['reset-hard']\n",
    )
    assert config.secrets.allow == [".env.example"]
    assert config.skills.allow == ["vendor/skills/**"]
    assert config.danger_reminder.disable == ["reset-hard"]
    assert config.danger_reminder.rules[0].tool == "Bash"
    assert config.danger_reminder.rules[0].unless == "SELECT"


def test_empty_sections_and_null_fields_still_load(tmp_path, monkeypatch):
    config = _load(
        tmp_path,
        monkeypatch,
        "rules:\nsecrets:\n  allow:\nmonitoring:\nskills:\ndanger_reminder:\n",
    )
    assert config.rules == []
    assert config.secrets.allow == []
    assert config.danger_reminder.rules == []
