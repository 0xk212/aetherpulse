"""Tests for the command-line surface."""

from __future__ import annotations

import json

from aetherpulse.ui.cli import build_parser, main


def test_parser_exposes_the_documented_commands() -> None:
    parser = build_parser()
    actions = [
        action for action in parser._actions if action.dest == "command"
    ]
    assert actions, "the parser must have a command sub-parser"
    commands = set(actions[0].choices)
    expected = {
        "monitor",
        "rules",
        "query",
        "story",
        "evidence",
        "hunts",
        "plugins",
        "graph",
        "targets",
        "report",
        "doctor",
        "capabilities",
        "inspect",
        "baseline",
        "pcap",
        "scan",
        "response",
        "selftest",
    }
    assert expected <= commands


def test_json_mode_is_banner_free(capsys) -> None:
    assert main(["rules", "--json"]) == 0
    captured = capsys.readouterr().out
    payload = json.loads(captured)
    assert isinstance(payload, list)
    assert payload
    assert "AetherPulse v" not in captured


def test_no_command_prints_help(capsys) -> None:
    assert main([]) == 0
    captured = capsys.readouterr().out
    assert "usage:" in captured
    assert "AetherPulse v" in captured


def test_version_flag(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    captured = capsys.readouterr().out
    assert "AetherPulse" in captured
