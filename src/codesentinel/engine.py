"""Change-aware evaluation and scan accounting."""

from dataclasses import dataclass, field
import re

from codesentinel.git import GitError, Repository, added_lines
from codesentinel.lexer import mask_source
from codesentinel.model import Finding, ScanError, Severity
from codesentinel.policy import Policy
from codesentinel.rules import RULES


_INCLUDE = re.compile(
    r'^[ \t]*#[ \t]*include[ \t]*(?:"([^"\r\n]+)"|<([^>\r\n]+)>)'
)
_INCLUDE_DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*include\b")


@dataclass(slots=True)
class ScanResult:
    files_changed: int = 0
    files_scanned: int = 0
    added_lines: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)

    def exit_code(self, threshold: Severity) -> int:
        if self.errors:
            return 2
        return int(any(f.severity >= threshold for f in self.findings))

    def as_dict(self, threshold: Severity) -> dict:
        return {
            "schema_version": 1,
            "status": {0: "pass", 1: "blocked", 2: "incomplete"}[self.exit_code(threshold)],
            "fail_on": threshold.label,
            "files_changed": self.files_changed,
            "files_scanned": self.files_scanned,
            "added_lines": self.added_lines,
            "findings": [f.as_dict() for f in self.findings],
            "errors": [error.as_dict() for error in self.errors],
        }


def evaluate(path: str, source: str, changed: set[int], policy: Policy) -> list[Finding]:
    masked = mask_source(source)
    code_lines = masked.code.split("\n")
    uncommented_lines = masked.uncommented.split("\n")
    findings = []
    for number in sorted(changed):
        line = code_lines[number - 1]
        for rule in RULES:
            severity = policy.overrides.get(rule.id, rule.severity)
            if severity is None:
                continue
            for match in rule.pattern.finditer(line):
                findings.append(Finding(
                    rule.id, severity, path, number, match.start() + 1, rule.message
                ))

        # A raw string can contain a line beginning with #include. The masked
        # code must still contain a real preprocessor directive before matching.
        if _INCLUDE_DIRECTIVE.match(line):
            match = _INCLUDE.match(uncommented_lines[number - 1])
            if match:
                group = 1 if match.group(1) is not None else 2
                include = match.group(group)
                for rule in policy.architecture:
                    if rule.applies(path, include):
                        findings.append(Finding(
                            rule.id, rule.severity, path, number, match.start(group) + 1,
                            f"{rule.message} Include: {include!r}.",
                        ))
    return findings


def scan(repo: Repository, mode: str, base: str | None, head: str | None,
         policy: Policy) -> ScanResult:
    result = ScanResult()
    args = repo.diff_args(mode, base, head)
    changes = repo.changes(args)
    result.files_changed = len(changes)
    for change in changes:
        if not policy.supports(change.path):
            continue
        try:
            source = repo.snapshot(change, mode, policy.max_file_bytes)
            patch = repo.patch(args, change.path)
            added = added_lines(patch)
            actual = source.split(b"\n")
            for number, expected in added.items():
                if number < 1 or number > len(actual) or actual[number - 1] != expected:
                    raise GitError("patch and source snapshot differ; retry with a stable snapshot")
            # Decode strictly: malformed C source should not silently bypass rules.
            text = source.decode("utf-8")
            result.files_scanned += 1
            result.added_lines += len(added)
            result.findings.extend(evaluate(change.path, text, set(added), policy))
        except (GitError, UnicodeDecodeError, ValueError) as exc:
            result.errors.append(ScanError(change.path, str(exc)))

    # Index/working-tree changes during the scan can invalidate coverage.
    # Blob IDs detect index changes; worktree content is checked for added lines.
    if repo.changes(args) != changes:
        result.errors.append(ScanError(".", "Git change set changed during the scan; retry"))
    result.findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return result
