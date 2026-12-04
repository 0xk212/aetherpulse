"""Tests for the synthetic self-test scenarios."""

from __future__ import annotations

from aetherpulse.support.selftest import run_selftest


def test_selftest_passes() -> None:
    assert run_selftest(verbose=False) == 0
