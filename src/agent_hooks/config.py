"""Loading and validating ``.agent-hooks.yaml`` from the user's repo.

Config format::

    rules:
      - pattern: 'requests\\.get\\('
        paths: ['src/**']            # optional glob list
        message: 'Use the shared HTTP client in app/http.py instead.'

    secrets:
      extra_patterns: ['*.token']
      allow: ['.env.example']

    monitoring:
      extra_patterns: ['infra/dashboards/**']
      allow: ['docs/monitoring-overview.md']

    skills:
      allow: ['vendor/skills/**']

    danger_reminder:
      rules:
        - pattern: 'deploy\\.sh\\s+prod'
          danger: 'this deploys to production'
          consequence: 'a bad deploy takes the live site down until it is rolled back'
        - pattern: 'psql.*prod'
          tool: 'Bash'
          danger: 'this opens a shell on the production database'
          consequence: 'any statement you run here acts on live user data'
      disable: ['reset-hard']

A missing config file is not an error: pattern rules default to none,
the secrets guard falls back to its built-in patterns, and the
test-weakening and monitoring-integrity hooks use their built-ins.
The danger reminder likewise falls back to its built-in rules.

A config file that exists is validated strictly: unknown keys (at the
top level, in any section, or in a rule entry) and list fields that
are not lists of strings raise :class:`ConfigError`. A typo must fail
loudly, never silently drop a rule or an allow-list entry -- the
classic case is ``allow: '.env.*'`` (a string where a list belongs),
which would otherwise be read character by character and match
everything.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from pathlib import Path

import yaml

CONFIG_NAMES = (".agent-hooks.yaml", ".agent-hooks.yml")


class ConfigError(Exception):
    """The config file exists but is not valid."""


@dataclass
class Rule:
    pattern: str
    message: str
    paths: list[str] = field(default_factory=list)


@dataclass
class SecretsConfig:
    extra_patterns: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)


@dataclass
class MonitoringConfig:
    extra_patterns: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)


@dataclass
class SkillsConfig:
    allow: list[str] = field(default_factory=list)


@dataclass
class DangerRule:
    pattern: str
    danger: str
    consequence: str
    tool: str = ""
    unless: str = ""


@dataclass
class DangerReminderConfig:
    rules: list[DangerRule] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)


@dataclass
class Config:
    rules: list[Rule] = field(default_factory=list)
    secrets: SecretsConfig = field(default_factory=SecretsConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    skills: SkillsConfig = field(default_factory=SkillsConfig)
    danger_reminder: DangerReminderConfig = field(default_factory=DangerReminderConfig)


def find_config(start: Path | None = None) -> Path | None:
    """Look for a config file in ``start`` (default: current directory)."""
    start = start or Path.cwd()
    for name in CONFIG_NAMES:
        candidate = start / name
        if candidate.is_file():
            return candidate
    return None


def _check_keys(path: Path, where: str, mapping: dict, valid: tuple[str, ...]) -> None:
    """Reject unknown keys so a typo cannot silently drop configuration."""
    for key in mapping:
        if key not in valid:
            hint = ""
            if isinstance(key, str):
                close = difflib.get_close_matches(key, valid, n=1)
                if close:
                    hint = f" (did you mean '{close[0]}'?)"
            raise ConfigError(
                f"{path}: unknown key '{key}' in {where}{hint}; "
                f"valid keys are: {', '.join(valid)}"
            )


def _section(path: Path, raw: dict, name: str, valid: tuple[str, ...]) -> dict:
    """Return a config section as a mapping, validating its keys."""
    section = raw.get(name)
    if section is None:
        return {}
    if not isinstance(section, dict):
        raise ConfigError(f"{path}: '{name}' must be a mapping")
    _check_keys(path, f"'{name}'", section, valid)
    return section


def _str_list(path: Path, where: str, value: object) -> list[str]:
    """Validate a list-of-strings field.

    A bare string is the dangerous case: iterating it yields single
    characters, so ``allow: '.env.*'`` would silently allow everything.
    """
    if value is None:
        return []
    if isinstance(value, str):
        raise ConfigError(
            f"{path}: '{where}' must be a list of strings, got a single "
            f"string (write ['{value}'] for one entry)"
        )
    if not isinstance(value, list):
        raise ConfigError(
            f"{path}: '{where}' must be a list of strings, "
            f"got {type(value).__name__}"
        )
    for i, item in enumerate(value):
        if not isinstance(item, str):
            raise ConfigError(
                f"{path}: '{where}[{i}]' must be a string, "
                f"got {type(item).__name__}"
            )
    return list(value)


def _rule_list(path: Path, where: str, value: object) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(
            f"{path}: '{where}' must be a list, got {type(value).__name__}"
        )
    return value


def load_config(path: Path | None = None) -> Config:
    """Load the config, returning defaults when there is no config file."""
    if path is None:
        path = find_config()
    if path is None:
        return Config()

    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    if raw is None:
        return Config()
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top level must be a mapping, got {type(raw).__name__}")
    _check_keys(
        path,
        "top level",
        raw,
        ("rules", "secrets", "monitoring", "skills", "danger_reminder"),
    )

    rules: list[Rule] = []
    for i, item in enumerate(_rule_list(path, "rules", raw.get("rules"))):
        if not isinstance(item, dict) or "pattern" not in item or "message" not in item:
            raise ConfigError(
                f"{path}: rules[{i}] must have both 'pattern' and 'message' keys"
            )
        _check_keys(path, f"rules[{i}]", item, ("pattern", "message", "paths"))
        rules.append(
            Rule(
                pattern=str(item["pattern"]),
                message=str(item["message"]),
                paths=_str_list(path, f"rules[{i}].paths", item.get("paths")),
            )
        )

    secrets_raw = _section(path, raw, "secrets", ("extra_patterns", "allow"))
    secrets = SecretsConfig(
        extra_patterns=_str_list(
            path, "secrets.extra_patterns", secrets_raw.get("extra_patterns")
        ),
        allow=_str_list(path, "secrets.allow", secrets_raw.get("allow")),
    )

    monitoring_raw = _section(path, raw, "monitoring", ("extra_patterns", "allow"))
    monitoring = MonitoringConfig(
        extra_patterns=_str_list(
            path, "monitoring.extra_patterns", monitoring_raw.get("extra_patterns")
        ),
        allow=_str_list(path, "monitoring.allow", monitoring_raw.get("allow")),
    )

    skills_raw = _section(path, raw, "skills", ("allow",))
    skills = SkillsConfig(
        allow=_str_list(path, "skills.allow", skills_raw.get("allow")),
    )

    danger_raw = _section(path, raw, "danger_reminder", ("rules", "disable"))
    danger_rules: list[DangerRule] = []
    for i, item in enumerate(
        _rule_list(path, "danger_reminder.rules", danger_raw.get("rules"))
    ):
        if not isinstance(item, dict) or not all(
            k in item for k in ("pattern", "danger", "consequence")
        ):
            raise ConfigError(
                f"{path}: danger_reminder.rules[{i}] must have 'pattern', "
                f"'danger', and 'consequence' keys"
            )
        _check_keys(
            path,
            f"danger_reminder.rules[{i}]",
            item,
            ("pattern", "danger", "consequence", "tool", "unless"),
        )
        danger_rules.append(
            DangerRule(
                pattern=str(item["pattern"]),
                danger=str(item["danger"]),
                consequence=str(item["consequence"]),
                tool=str(item.get("tool") or ""),
                unless=str(item.get("unless") or ""),
            )
        )
    danger_reminder = DangerReminderConfig(
        rules=danger_rules,
        disable=_str_list(path, "danger_reminder.disable", danger_raw.get("disable")),
    )
    return Config(
        rules=rules,
        secrets=secrets,
        monitoring=monitoring,
        skills=skills,
        danger_reminder=danger_reminder,
    )
