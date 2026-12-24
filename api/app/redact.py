# SPDX-License-Identifier: AGPL-3.0-or-later
"""The one redaction rule (LIVE-01): drop every key whose name looks like a credential, at any depth.

Applied to every payload the API returns (VM config, status, storage config, node status, resources, ...), so nothing
depends on knowing which call can carry which secret. Public SSH keys (`sshkeys`) and the console `keyboard` layout
match the pattern by name only and are kept.
"""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY = re.compile(r"(password|passwd|secret|token|key|cipassword)", re.IGNORECASE)
KEEP_KEYS = frozenset({"keyboard", "sshkeys"})


def is_sensitive(key: str) -> bool:
    return bool(SENSITIVE_KEY.search(key)) and key.lower() not in KEEP_KEYS


def redact(value: Any) -> Any:
    """A copy of `value` with every sensitive key removed from every dict, however deeply nested."""
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items() if not (isinstance(k, str) and is_sensitive(k))}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value
