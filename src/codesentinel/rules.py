"""Built-in heuristics. Rules identify review candidates, not proven defects."""

from dataclasses import dataclass
import re

from codesentinel.model import Severity


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str


def call_pattern(*names: str) -> re.Pattern[str]:
    return re.compile(r"\b(?:" + "|".join(map(re.escape, names)) + r")[ \t]*\(")


RULES = (
    Rule("CS001", Severity.ERROR, call_pattern("gets"),
         "gets() cannot bound input size; use a bounded input API."),
    Rule("CS002", Severity.WARNING,
         call_pattern("strcpy", "strcat", "sprintf", "vsprintf"),
         "Unbounded string operation; verify destination capacity or use a bounded alternative."),
    Rule("CS003", Severity.WARNING, call_pattern("malloc", "calloc", "realloc", "free"),
         "Heap operation introduced; check allocation policy, failure handling and timing."),
    Rule("CS004", Severity.WARNING,
         call_pattern("__disable_irq", "taskDISABLE_INTERRUPTS", "portDISABLE_INTERRUPTS"),
         "Interrupt masking introduced; verify restoration and bounded critical-section latency."),
    Rule("CS005", Severity.WARNING, call_pattern("system", "popen"),
         "Shell execution introduced; review input trust and command construction."),
    Rule("CS006", Severity.WARNING,
         re.compile(r"^[ \t]*#[ \t]*pragma[ \t]+(?:GCC|clang)[ \t]+diagnostic[ \t]+ignored\b"),
         "Compiler diagnostic suppressed; justify the exception and its scope."),
)

RULE_IDS = frozenset(rule.id for rule in RULES)
