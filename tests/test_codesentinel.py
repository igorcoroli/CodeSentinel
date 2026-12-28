import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from codesentinel.cli import main
from codesentinel.engine import evaluate, scan
from codesentinel.git import Repository, added_lines, GitError
from codesentinel.lexer import mask_source
from codesentinel.model import Severity
from codesentinel.policy import ArchitectureRule, Policy, load_policy


class LexerTests(unittest.TestCase):
    def test_comment_and_literal_masking_preserves_offsets(self):
        source = '/* gets(x);\n */\nchar *s = "gets(x)";\ngets(x); // strcpy(x,y);\n'
        masked = mask_source(source)
        self.assertEqual(len(masked.code), len(source))
        self.assertEqual(masked.code.count("\n"), source.count("\n"))
        self.assertEqual(masked.code.count("gets"), 1)
        self.assertNotIn("strcpy", masked.code)
        self.assertIn('"gets(x)"', masked.uncommented)

    def test_raw_strings_and_continued_comments(self):
        source = 'const char *s = R"tag(\ngets(x);\n)tag";\n// comment \\\ngets(x);\ngets(y);'
        masked = mask_source(source)
        self.assertEqual(masked.code.count("gets"), 1)

    def test_escaped_quotes(self):
        source = 'const char *s = "a \\" gets(x)"; gets(y);'
        self.assertEqual(mask_source(source).code.count("gets"), 1)


class RulesTests(unittest.TestCase):
    def test_new_lines_only(self):
        text = 'gets(old);\nstrcpy(dst, src);\n// gets(nothing);\n'
        findings = evaluate("a.c", text, {2, 3}, Policy())
        self.assertEqual([(f.rule_id, f.line) for f in findings], [("CS002", 2)])

    def test_warning_and_override(self):
        text = 'malloc(4);\ngets(s);'
        policy = Policy(overrides={"CS003": None, "CS001": Severity.WARNING})
        findings = evaluate("a.c", text, {1, 2}, policy)
        self.assertEqual([(f.rule_id, f.severity) for f in findings], [("CS001", Severity.WARNING)])

    def test_architecture_rule_includes_and_raw_strings(self):
        source = '#include "hal/private/gpio.h"\nconst char *s=R"(\n#include "hal/private/fake.h"\n)";\n'
        policy = Policy(architecture=(ArchitectureRule(
            "ARCH001", ("src/app/*",), ("hal/private/*",), Severity.ERROR, "Boundary violation."
        ),))
        findings = evaluate("src/app/main.cpp", source, {1, 3}, policy)
        self.assertEqual([(f.rule_id, f.line) for f in findings], [("ARCH001", 1)])
        self.assertFalse(evaluate("src/hal/main.cpp", source, {1}, policy))

    def test_identifier_boundaries(self):
        self.assertFalse(evaluate("a.c", 'target_gets(x);\n', {1}, Policy()))


class PatchTests(unittest.TestCase):
    def test_destination_positions(self):
        patch = b"@@ -1 +1,2 @@\n-before\n+after\n+new\n@@ -9,0 +11 @@\n+line\n"
        self.assertEqual(added_lines(patch), {1: b"after", 2: b"new", 11: b"line"})

    def test_no_final_newline(self):
        self.assertEqual(added_lines(b"@@ -0,0 +1 @@\n+gets(x);\n\\ No newline at end of file\n"), {1: b"gets(x);"})

    def test_deletion_only(self):
        self.assertEqual(added_lines(b"@@ -2 +1,0 @@\n-deleted\n"), {})

    def test_truncated_patch(self):
        with self.assertRaises(GitError):
            added_lines(b"@@ -0,0 +1,2 @@\n+one\n")


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "config.toml"

    def test_example_policy(self):
        policy = load_policy(Path(__file__).resolve().parents[1] / "codesentinel.toml")
        self.assertEqual(policy.overrides["CS002"], Severity.ERROR)
        self.assertEqual(len(policy.architecture), 1)

    def test_reject_unknown_rule(self):
        self.path.write_text('[rules]\nCS999="off"\n')
        with self.assertRaisesRegex(ValueError, "unknown built-in rule"):
            load_policy(self.path)

    def test_reject_invalid_severity(self):
        self.path.write_text('[scan]\nfail_on="fatal"\n')
        with self.assertRaises(ValueError):
            load_policy(self.path)


class GitIntegrationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.autocrlf", "false")
        self.write("main.c", "gets(existing);\nint safe = 1;\n")
        self.git("add", ".")
        self.git("commit", "-qm", "baseline")
        self.repo = Repository(self.path)

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.path), *args], stderr=subprocess.STDOUT
        ).decode().strip()

    def write(self, path, content):
        target = self.path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode() if isinstance(content, str) else content)

    def test_staged_snapshot_not_worktree(self):
        self.write("main.c", "gets(existing);\ngets(added);\n")
        self.git("add", "main.c")
        self.write("main.c", "gets(existing);\nint safe = 2;\n")
        result = scan(self.repo, "staged", None, None, Policy())
        self.assertFalse(result.errors, result.errors)
        self.assertEqual([(f.rule_id, f.line) for f in result.findings], [("CS001", 2)])
        self.assertEqual(result.exit_code(Severity.ERROR), 1)

    def test_worktree_delta_and_untracked(self):
        self.write("main.c", "gets(existing);\nmalloc(4);\n")
        self.write("untracked.c", "gets(ignored);")
        result = scan(self.repo, "worktree", None, None, Policy())
        self.assertFalse(result.errors)
        self.assertEqual([f.rule_id for f in result.findings], ["CS003"])
        self.assertEqual(result.exit_code(Severity.ERROR), 0)
        self.assertEqual(result.exit_code(Severity.WARNING), 1)

    def test_commit_range_uses_target_blob(self):
        base = self.git("rev-parse", "HEAD")
        self.write("main.c", "gets(existing);\nstrcpy(dst,src);\n")
        self.git("add", ".")
        self.git("commit", "-qm", "change")
        self.write("main.c", "safe();\n")
        result = scan(self.repo, "range", base, "HEAD", Policy())
        self.assertFalse(result.errors, result.errors)
        self.assertEqual([f.rule_id for f in result.findings], ["CS002"])

    def test_new_file_with_unusual_path_and_missing_newline(self):
        name = "src/a [x]\tname.cpp"
        self.write(name, "gets(x);")
        self.git("add", ".")
        result = scan(self.repo, "staged", None, None, Policy())
        self.assertFalse(result.errors, result.errors)
        self.assertEqual(result.findings[0].path, name)
        self.assertEqual(result.findings[0].line, 1)

    def test_unborn_repository(self):
        self.git("checkout", "--orphan", "new-root")
        self.git("rm", "-rf", ".")
        self.write("new.c", "gets(x);\n")
        self.git("add", ".")
        result = scan(self.repo, "staged", None, None, Policy())
        self.assertFalse(result.errors, result.errors)
        self.assertEqual(len(result.findings), 1)

    def test_deleted_and_non_source_files_are_ignored(self):
        self.git("rm", "main.c")
        self.write("README.md", "gets(x);\n")
        self.git("add", ".")
        result = scan(self.repo, "staged", None, None, Policy())
        self.assertEqual((result.files_scanned, result.exit_code(Severity.ERROR)), (0, 0))

    def test_binary_and_oversized_files_fail_closed(self):
        self.write("binary.c", b"\0\0")
        self.write("large.c", "a" * 100)
        self.git("add", ".")
        result = scan(self.repo, "staged", None, None, Policy(max_file_bytes=80))
        self.assertEqual(result.exit_code(Severity.ERROR), 2)
        self.assertEqual(len(result.errors), 2)

    def test_non_utf8_fails_closed(self):
        self.write("bad.c", b"\xff")
        self.git("add", ".")
        result = scan(self.repo, "staged", None, None, Policy())
        self.assertEqual(result.exit_code(Severity.ERROR), 2)
        self.assertEqual(len(result.errors), 1)

    def test_symlink_source_fails_closed(self):
        (self.path / "link.c").symlink_to("main.c")
        self.git("add", ".")
        result = scan(self.repo, "staged", None, None, Policy())
        self.assertEqual(result.exit_code(Severity.ERROR), 2)

    def test_cli_json_and_exit_code(self):
        self.write("main.c", "gets(existing);\ngets(new);\n")
        self.git("add", ".")
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = main(["scan", "--repo", str(self.path), "--format", "json"])
        parsed = json.loads(stream.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(parsed["status"], "blocked")
        self.assertEqual(parsed["findings"][0]["line"], 2)

    def test_cli_invalid_ref_is_incomplete(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = main(["scan", "--repo", str(self.path), "--base", "not-a-ref", "--format", "json"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(stream.getvalue())["status"], "incomplete")


if __name__ == "__main__":
    unittest.main()
