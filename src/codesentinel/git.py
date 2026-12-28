"""Read Git snapshots and zero-context patches without checking out files."""

from dataclasses import dataclass
from pathlib import Path
import os
import re
import subprocess


class GitError(RuntimeError):
    """A repository or snapshot could not be read reliably."""


@dataclass(frozen=True, slots=True)
class Change:
    path: str
    mode: str
    oid: str


_HUNK = re.compile(rb"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def added_lines(patch: bytes) -> dict[int, bytes]:
    """Return destination line numbers and exact contents of added lines."""
    result: dict[int, bytes] = {}
    next_line = 0
    remaining = 0
    in_hunk = False
    for line in patch.split(b"\n"):
        match = _HUNK.match(line)
        if match:
            if remaining:
                raise GitError("incomplete patch hunk")
            next_line = int(match.group(1))
            remaining = int(match.group(2) or b"1")
            in_hunk = True
            continue
        if not in_hunk or line.startswith(b"\\"):
            continue
        if line.startswith((b"+", b" ")):
            if remaining <= 0:
                raise GitError("invalid destination line count in patch")
            if line.startswith(b"+"):
                result[next_line] = line[1:]
            next_line += 1
            remaining -= 1
        elif not line.startswith(b"-") and line:
            raise GitError("unexpected patch content")
    if remaining:
        raise GitError("incomplete patch hunk")
    return result


class Repository:
    def __init__(self, path: Path):
        self.root = path.resolve()
        try:
            root = self._git("rev-parse", "--show-toplevel")
        except GitError as exc:
            raise GitError(f"not a readable Git working tree: {path}") from exc
        self.root = Path(os.fsdecode(root.rstrip(b"\n")))

    def _git(self, *args: str) -> bytes:
        try:
            proc = subprocess.run(
                ["git", "-C", str(self.root), "--literal-pathspecs", *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
                check=False,
                env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise GitError(f"Git invocation failed: {exc}") from exc
        if proc.returncode:
            detail = proc.stderr.decode("utf-8", errors="replace").strip()
            raise GitError(detail or f"Git exited with status {proc.returncode}")
        return proc.stdout

    def commit(self, ref: str) -> str:
        return self._git(
            "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"
        ).decode("ascii").strip()

    def diff_args(self, mode: str, base: str | None, head: str | None) -> list[str]:
        if mode == "staged":
            return ["--cached"]
        if mode == "worktree":
            return []
        if mode == "range" and base is not None:
            return [self.commit(base), self.commit(head or "HEAD")]
        raise GitError("invalid scan mode")

    @staticmethod
    def _common() -> list[str]:
        return [
            "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
            "--diff-filter=AMT", "--ignore-submodules=none",
        ]

    def changes(self, args: list[str]) -> list[Change]:
        raw = self._git("diff", *self._common(), "--raw", "-z", "--no-abbrev", *args, "--")
        if not raw:
            return []
        fields = raw.rstrip(b"\0").split(b"\0")
        if len(fields) % 2:
            raise GitError("unexpected raw diff format")
        changes = []
        for i in range(0, len(fields), 2):
            header, path = fields[i : i + 2]
            parts = header.split()
            if len(parts) != 5 or not parts[0].startswith(b":"):
                raise GitError("unexpected raw diff header")
            changes.append(Change(os.fsdecode(path), parts[1].decode("ascii"), parts[3].decode("ascii")))
        return changes

    def patch(self, args: list[str], path: str) -> bytes:
        return self._git(
            "diff", *self._common(), "--text", "--unified=0", "--no-indent-heuristic",
            "--diff-algorithm=myers", *args, "--", path
        )

    def snapshot(self, change: Change, mode: str, max_bytes: int) -> bytes:
        if change.mode not in ("100644", "100755"):
            raise GitError("changed source is not a regular file")
        if mode == "worktree":
            path = self.root / change.path
            try:
                resolved = path.resolve(strict=True)
                if not resolved.is_relative_to(self.root.resolve()) or path.is_symlink():
                    raise GitError("source path escapes the repository or is a symbolic link")
                if not path.is_file():
                    raise GitError("changed source is not a regular file")
                with path.open("rb") as stream:
                    data = stream.read(max_bytes + 1)
            except OSError as exc:
                raise GitError(f"could not read working-tree source: {exc}") from exc
        else:
            size = int(self._git("cat-file", "-s", change.oid))
            if size > max_bytes:
                raise GitError(f"source exceeds configured size limit ({max_bytes} bytes)")
            data = self._git("cat-file", "blob", change.oid)
        if len(data) > max_bytes:
            raise GitError(f"source exceeds configured size limit ({max_bytes} bytes)")
        if b"\0" in data:
            raise GitError("binary content detected in a supported source file")
        return data
