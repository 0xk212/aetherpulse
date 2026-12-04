"""Tests for the bundled detection rulesets and hunts."""

from __future__ import annotations

from pathlib import Path

import aetherpulse
from aetherpulse.analysis.hunts import HuntManager
from aetherpulse.core.config import Config
from aetherpulse.detection.falco_rules import compile_ruleset, load_ruleset
from aetherpulse.detection.rules import RuleContext, build_rules, rule_catalogue
from aetherpulse.detection.sigma import build_sigma_rules
from aetherpulse.detection.yara_scan import YaraRuleSet

PACKAGE = Path(aetherpulse.__file__).resolve().parent
RULESETS = PACKAGE / "rulesets"


def test_behavioural_catalogue_is_complete_and_unique() -> None:
    catalogue = rule_catalogue()
    names = [entry["name"] for entry in catalogue]
    assert len(names) == 23
    assert len(names) == len(set(names))
    assert "net_port_scan" in names
    assert "yara_match" in names


def test_build_rules_returns_catalogue_rules() -> None:
    context = RuleContext(host="test-host", config=Config())
    rules = build_rules(context)
    catalogue = {entry["name"] for entry in rule_catalogue()}
    assert rules
    assert {rule.name for rule in rules} <= catalogue


def test_bundled_yara_rules_load_cleanly() -> None:
    ruleset = YaraRuleSet.load()
    assert not ruleset.errors
    assert len(ruleset.rules) == 29


def test_bundled_sigma_rules_compile_cleanly() -> None:
    context = RuleContext(host="test-host", config=Config())
    rules, errors = build_sigma_rules(context, [RULESETS / "sigma"])
    assert not errors
    assert len(rules) == 9


def test_bundled_falco_rules_load_and_compile() -> None:
    specs, macros, lists, errors = load_ruleset(RULESETS / "falco")
    assert not errors
    assert len(specs) == 17
    warnings: list[str] = []
    compile_ruleset(specs, macros, lists, warnings)


def test_bundled_hunts_load_cleanly() -> None:
    manager = HuntManager()
    errors = manager.load_directory(RULESETS / "hunts")
    assert not errors
    assert len(manager.hunts) == 6
