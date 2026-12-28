"""Command-line entry point. Exit statuses are stable for CI consumers."""

import argparse
import json
from pathlib import Path
import sys

from codesentinel import __version__
from codesentinel.engine import ScanResult, scan
from codesentinel.git import GitError, Repository
from codesentinel.model import ScanError, Severity
from codesentinel.policy import load_policy
from codesentinel.rules import RULES


def printable(value: str) -> str:
    """Escape terminal control characters and paths with malformed Unicode."""
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in value)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="codesentinel", description="Policy gate for C/C++ Git changes.")
    root.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = root.add_subparsers(dest="command", required=True)
    run = commands.add_parser("scan", help="scan a Git change set")
    run.add_argument("--repo", type=Path, default=Path("."), help="Git working tree (default: current directory)")
    mode = run.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="HEAD to Git index (default)")
    mode.add_argument("--worktree", action="store_true", help="Git index to tracked working-tree files")
    mode.add_argument("--base", help="base commit for a snapshot comparison")
    run.add_argument("--head", help="target commit for --base (default: HEAD)")
    run.add_argument("--config", type=Path, help="explicit TOML policy path")
    run.add_argument("--fail-on", choices=["info", "warning", "error"], help="override policy threshold")
    run.add_argument("--format", choices=["text", "json"], default="text", help="report format")
    commands.add_parser("rules", help="list built-in rules")
    return root


def report(result: ScanResult, threshold: Severity, output: str) -> None:
    if output == "json":
        print(json.dumps(result.as_dict(threshold), indent=2, ensure_ascii=True))
        return
    for finding in result.findings:
        print(f"{printable(finding.path)}:{finding.line}:{finding.column}: "
              f"{finding.severity.label} {finding.rule_id}: {printable(finding.message)}")
    for error in result.errors:
        print(f"{printable(error.path)}: scan error: {printable(error.message)}", file=sys.stderr)
    status = {0: "PASS", 1: "BLOCKED", 2: "INCOMPLETE"}[result.exit_code(threshold)]
    print(f"CodeSentinel {status} | {result.files_scanned}/{result.files_changed} files scanned "
          f"| {result.added_lines} added lines | {len(result.findings)} findings "
          f"| {len(result.errors)} scan errors | fail-on={threshold.label}")


def main(argv: list[str] | None = None) -> int:
    arg_parser = parser()
    args = arg_parser.parse_args(argv)
    if args.command == "rules":
        for rule in RULES:
            print(f"{rule.id} [{rule.severity.label}] {rule.message}")
        return 0
    if args.head is not None and args.base is None:
        arg_parser.error("--head requires --base")
    threshold = Severity.ERROR
    try:
        policy = load_policy(args.config)
        threshold = Severity.parse(args.fail_on) if args.fail_on else policy.fail_on
        mode = "range" if args.base is not None else "worktree" if args.worktree else "staged"
        result = scan(Repository(args.repo), mode, args.base, args.head, policy)
    except (ValueError, GitError) as exc:
        result = ScanResult(errors=[ScanError(".", str(exc))])
    report(result, threshold, args.format)
    return result.exit_code(threshold)


if __name__ == "__main__":
    raise SystemExit(main())
