"""Explicit, validated TOML configuration; no executable policy extensions."""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
import re
import tomllib

from codesentinel.model import Severity
from codesentinel.rules import RULE_IDS


DEFAULT_EXTENSIONS = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".inl"})


@dataclass(frozen=True, slots=True)
class ArchitectureRule:
    id: str
    paths: tuple[str, ...]
    forbidden_includes: tuple[str, ...]
    severity: Severity
    message: str

    def applies(self, path: str, include: str) -> bool:
        return any(fnmatchcase(path, p) for p in self.paths) and any(
            fnmatchcase(include, p) for p in self.forbidden_includes
        )


@dataclass(frozen=True, slots=True)
class Policy:
    extensions: frozenset[str] = DEFAULT_EXTENSIONS
    max_file_bytes: int = 2 * 1024 * 1024
    fail_on: Severity = Severity.ERROR
    overrides: dict[str, Severity | None] = field(default_factory=dict)
    architecture: tuple[ArchitectureRule, ...] = ()

    def supports(self, path: str) -> bool:
        return Path(path).suffix.lower() in self.extensions


def _table(value: object, label: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a TOML table")
    return value


def _keys(table: dict, allowed: set[str], label: str) -> None:
    unknown = table.keys() - allowed
    if unknown:
        raise ValueError(f"unknown {label} keys: {', '.join(sorted(unknown))}")


def _strings(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(
        isinstance(v, str) and v.strip() for v in value
    ):
        raise ValueError(f"{label} must be a non-empty array of strings")
    return tuple(value)


def load_policy(path: Path | None) -> Policy:
    if path is None:
        return Policy()
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"cannot load policy {path}: {exc}") from exc

    _keys(data, {"scan", "rules", "architecture"}, "top-level")
    scan = _table(data.get("scan", {}), "scan")
    _keys(scan, {"extensions", "max_file_bytes", "fail_on"}, "scan")
    extensions = frozenset(
        ext.lower() for ext in _strings(
            scan.get("extensions", sorted(DEFAULT_EXTENSIONS)), "scan.extensions"
        )
    )
    if any(not re.fullmatch(r"\.[a-z0-9_+]+", ext) for ext in extensions):
        raise ValueError("scan.extensions entries must be dot-prefixed extensions")
    size = scan.get("max_file_bytes", 2 * 1024 * 1024)
    if type(size) is not int or not 1 <= size <= 64 * 1024 * 1024:
        raise ValueError("scan.max_file_bytes must be an integer from 1 to 67108864")
    fail_on = Severity.parse(scan.get("fail_on", "error"))

    overrides: dict[str, Severity | None] = {}
    for rule_id, value in _table(data.get("rules", {}), "rules").items():
        if rule_id not in RULE_IDS:
            raise ValueError(f"unknown built-in rule: {rule_id}")
        overrides[rule_id] = None if value == "off" else Severity.parse(value)

    items = data.get("architecture", [])
    if not isinstance(items, list):
        raise ValueError("architecture must be an array of tables")
    architecture = []
    seen = set(RULE_IDS)
    for entry in items:
        rule = _table(entry, "architecture entry")
        _keys(rule, {"id", "paths", "forbidden_includes", "severity", "message"}, "architecture")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Z][A-Z0-9_-]{1,31}", rule_id):
            raise ValueError("architecture.id must be an uppercase identifier")
        if rule_id in seen:
            raise ValueError(f"duplicate rule ID: {rule_id}")
        seen.add(rule_id)
        message = rule.get("message", "Forbidden architectural dependency.")
        if not isinstance(message, str) or not message.strip():
            raise ValueError("architecture.message must be a non-empty string")
        architecture.append(ArchitectureRule(
            rule_id,
            _strings(rule.get("paths"), f"{rule_id}.paths"),
            _strings(rule.get("forbidden_includes"), f"{rule_id}.forbidden_includes"),
            Severity.parse(rule.get("severity", "error")),
            message,
        ))
    return Policy(extensions, size, fail_on, overrides, tuple(architecture))
