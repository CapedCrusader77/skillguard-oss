"""Settings from a TOML file named with ``--config``.

SkillGuard never picks up a configuration file on its own. The usual target is
someone else's repository, and a file found there would let its author switch
off the rules that catch them.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from skillguard.core.rules import RULES, SEVERITY_ORDER

FAIL_ON_CHOICES = ("dangerous", *(severity.lower() for severity in SEVERITY_ORDER), "never")


class ConfigError(ValueError):
    """The configuration file is missing or invalid."""


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full: bool = False
    trust: bool = False
    exclude: list[str] = Field(default_factory=list)
    disable_rules: list[str] = Field(default_factory=list)
    fail_on: str = "dangerous"
    min_trust: int | None = Field(None, ge=0, le=100)
    baseline: str | None = None

    @field_validator("disable_rules")
    @classmethod
    def _known_rules(cls, value: list[str]) -> list[str]:
        cleaned = [rule_id.upper() for rule_id in value]
        unknown = [rule_id for rule_id in cleaned if rule_id not in RULES]
        if unknown:
            raise ValueError(f"unknown rule: {', '.join(unknown)}")
        return cleaned

    @field_validator("fail_on")
    @classmethod
    def _known_level(cls, value: str) -> str:
        if value.lower() not in FAIL_ON_CHOICES:
            raise ValueError(f"must be one of: {', '.join(FAIL_ON_CHOICES)}")
        return value.lower()


def load_config(path: Path) -> ScanConfig:
    """Read the ``[skillguard]`` table, or the whole file when it has none."""
    try:
        data: dict[str, Any] = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ConfigError(f"Configuration file could not be read: {error}") from error
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"Configuration file is not valid TOML: {error}") from error
    table = data.get("skillguard", data)
    try:
        config = ScanConfig.model_validate(table)
    except ValidationError as error:
        problems = "; ".join(
            f"{'.'.join(map(str, item['loc']))}: {item['msg'].removeprefix('Value error, ')}" for item in error.errors()
        )
        raise ConfigError(f"Invalid configuration in {path.name}: {problems}") from error
    if config.baseline:
        # Relative paths in a config file are relative to that file.
        config.baseline = str((path.parent / config.baseline).resolve())
    return config
