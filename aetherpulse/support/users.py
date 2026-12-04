"""User name resolution.

Alerts and timelines are far more useful when they say ``root`` instead
of ``0``. The lookup is cached, because it is called for every process
signal and the passwd database does not change while the engine runs.
"""

from __future__ import annotations

import os
from typing import Any

try:  # pragma: no cover - POSIX only
    import pwd
except ImportError:  # pragma: no cover - non POSIX
    pwd = None  # type: ignore[assignment]

_CACHE: dict[int, str] = {}
_NEGATIVE = {"-1": "?", "": "?"}


def username_for(uid: Any) -> str:
    """The login name that owns a uid.

    Unknown or unreadable uids resolve to ``?`` so that the timeline
    never shows a bare number where a name was expected.
    """
    try:
        value = int(uid)
    except (TypeError, ValueError):
        return "?"
    if value < 0:
        return "?"
    cached = _CACHE.get(value)
    if cached is not None:
        return cached
    name = "?"
    if pwd is not None:
        try:
            name = pwd.getpwuid(value).pw_name
        except (KeyError, OSError, OverflowError):
            name = str(value)
    _CACHE[value] = name
    return name


def user_for_signal(entities: dict[str, Any]) -> str:
    """The user of a signal, taken from its entities."""
    if entities.get("user"):
        return str(entities["user"])
    return username_for(entities.get("uid", -1))


def current_user() -> str:
    """The user the engine itself runs as."""
    try:
        return username_for(os.getuid())
    except Exception:  # pragma: no cover - defensive
        return "?"
