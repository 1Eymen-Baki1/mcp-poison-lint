"""Rule registry."""

from __future__ import annotations

from .agent_settings import RULES as AGENT_SETTINGS_RULES
from .base import FuncRule, Hit, RegexRule, Rule, ScanContext
from .crossfile import RULES as CROSSFILE_RULES
from .encoding import RULES as ENCODING_RULES
from .exfil import RULES as EXFIL_RULES
from .injection import RULES as INJECTION_RULES
from .lock import RULES as LOCK_RULES
from .privileges import RULES as PRIVILEGE_RULES
from .typosquat import RULES as TYPOSQUAT_RULES

ALL_RULES: list[Rule] = [*INJECTION_RULES, *CROSSFILE_RULES, *EXFIL_RULES, *ENCODING_RULES, *PRIVILEGE_RULES, *AGENT_SETTINGS_RULES, *TYPOSQUAT_RULES, *LOCK_RULES]
RULES_BY_ID: dict[str, Rule] = {r.id: r for r in ALL_RULES}

assert len(RULES_BY_ID) == len(ALL_RULES), "duplicate rule ids"

__all__ = ["ALL_RULES", "RULES_BY_ID", "FuncRule", "Hit", "RegexRule", "Rule", "ScanContext"]
