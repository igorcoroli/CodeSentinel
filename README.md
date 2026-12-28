# CodeSentinel

**A change-aware policy gate for AI-assisted C and C++ development.**

Version: **0.1.0** · Status: **working MVP / experimental**

CodeSentinel sits between a code change and its acceptance into a repository. It inspects the destination snapshot of a Git diff, evaluates newly introduced code against an explicit policy, and returns a machine-readable decision that can prevent a commit or merge.

It does not generate code, modify source files, or require an LLM. The same gate applies to human and agent-generated changes; provenance is not a prerequisite for enforcement.

## Why this exists

Code generation is becoming cheaper than code verification. That imbalance is particularly problematic in embedded systems, where an apparently small change can violate memory budgets, timing assumptions, interrupt handling or architectural boundaries.

A conventional review can miss violations introduced by a patch. CodeSentinel provides a deterministic first line of defense: identify the changed lines, apply project policy, report the exact evidence and fail the gate when required.

The intent is to complement compilers, static analyzers, tests and human review—not replace them.

## v0.1 capabilities

- Git index, working-tree and commit-to-commit scanning.
- C/C++-oriented rules for risky APIs and firmware-sensitive operations.
- Project-specific include dependency restrictions.
- Full-source lexical masking to avoid reporting examples inside comments and string literals.
- Severity overrides, configurable failure threshold and explicit TOML policy.
- Text and versioned JSON reports with stable exit codes.
- Pre-commit and GitHub Actions integration examples.
- No third-party Python runtime dependencies, network calls or source upload.
- Incomplete scans return a distinct nonzero exit code.

## Quick start

Requirements: Python 3.11+ and Git. The source distribution uses a standard setuptools build; the bundled wheel needs only pip.

From the extracted repository:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --no-index dist/codesentinel-0.1.0-py3-none-any.whl
codesentinel --version
```

For development instead, install the source with `python -m pip install -e .` (pip may obtain build dependencies). Or run directly without installing or downloading anything:

```bash
PYTHONPATH=src python3 -m codesentinel --help
make test
```

Run the disposable demonstration:

```bash
./examples/demo.sh
```

Expected output:

```text
Case 1: benign staged change (expected: PASS)
CodeSentinel PASS | 1/1 files scanned | 1 added lines | 0 findings | 0 scan errors | fail-on=error

Case 2: unsafe staged change (expected: BLOCKED)
main.c:2:26: error CS001: gets() cannot bound input size; use a bounded input API.
CodeSentinel BLOCKED | 1/1 files scanned | 2 added lines | 1 findings | 0 scan errors | fail-on=error
```

The demo succeeds only if the unsafe change returns exit code 1.

## Usage

Run from the repository being inspected (or pass `--repo /path/to/repository`).

| Command | Compared snapshots |
| --- | --- |
| `codesentinel scan` | HEAD → index (default) |
| `codesentinel scan --staged` | HEAD → index |
| `codesentinel scan --worktree` | Index → tracked working-tree files |
| `codesentinel scan --base main --head HEAD` | Commit `main` → commit `HEAD`, direct tree comparison |

The index mode also supports the first commit of a new repository. Working-tree mode excludes untracked files and staged changes. Stage new files before scanning them with index mode. Commit comparison uses the specified base tree, not an implicit merge base; for pull requests, calculate the merge base explicitly.

Apply a project policy or make warnings blocking:

```bash
codesentinel scan --staged --config codesentinel.toml
codesentinel scan --base HEAD~1 --head HEAD --fail-on warning --format json
codesentinel rules
```

Paths passed to `--config` are relative to the current working directory (not `--repo`). Rules are always evaluated locally. A policy is loaded only when explicitly specified.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan completed; no finding meets the configured failure threshold |
| 1 | Scan completed; at least one finding meets the threshold |
| 2 | Scan incomplete, invalid invocation or configuration error |

Both 1 and 2 should fail a CI quality gate. A passing result with zero eligible source files is not evidence that the entire repository is clean.

### JSON report

```json
{
  "schema_version": 1,
  "status": "blocked",
  "fail_on": "error",
  "files_changed": 1,
  "files_scanned": 1,
  "added_lines": 1,
  "findings": [
    {
      "rule_id": "CS001",
      "severity": "error",
      "path": "main.c",
      "line": 2,
      "column": 26,
      "message": "gets() cannot bound input size; use a bounded input API."
    }
  ],
  "errors": []
}
```

Findings are ordered by path, line, column and rule ID. Line and column coordinates are one-based; columns count decoded characters, not display cells. `files_changed` counts nondeleted Git additions, modifications and type changes across all file types. `files_scanned` counts successfully read supported source files. Scan errors take precedence over findings.

## Policy

The included `codesentinel.toml` is an **example firmware policy**, not a universal production standard. Adapt it to the target repository.

### Built-in rules

| Rule | Default severity | Purpose |
| --- | --- | --- |
| CS001 | Error | Prevent introduction of `gets()` |
| CS002 | Warning | Flag unbounded string operations (`strcpy`, `strcat`, `sprintf`, `vsprintf`) |
| CS003 | Warning | Review heap operations (`malloc`, `calloc`, `realloc`, `free`) |
| CS004 | Warning | Review interrupt-masking APIs in embedded/RTOS code |
| CS005 | Warning | Review shell execution through `system` and `popen` |
| CS006 | Warning | Review compiler diagnostic suppression |

A warning is a review signal, not necessarily a defect. The example firmware policy escalates CS002 and CS005 to errors. Rules may be assigned `info`, `warning`, `error` or `off`.

### Example: enforce hardware abstraction boundaries

```toml
[scan]
fail_on = "error"
max_file_bytes = 2097152

[rules]
CS002 = "error"
CS003 = "warning"

[[architecture]]
id = "ARCH001"
paths = ["src/app/*"]
forbidden_includes = ["hal/private/*", "drivers/internal/*"]
severity = "error"
message = "Application layer must use public hardware interfaces."
```

The rule rejects a newly introduced direct include of a private hardware header from an application-layer source file. Path patterns use case-sensitive Python shell-style matching; `*` also matches `/`. Paths are repository-relative with forward slashes. Include matching operates on the literal header spelling, without resolving search paths, macros or transitive dependencies. Repeated declarations and unknown configuration keys are rejected.

Supported source extensions and per-file size limits can be configured under `[scan]`. The default limit is 2 MiB per file. Unsupported source files are outside the gate; binary, symlink, oversized and malformed UTF-8 supported files produce explicit scan errors rather than a successful partial result.

## Architecture

```text
                  Git change set
                        |
                +-------v--------+
                | Snapshot reader|  index / worktree / commits
                +-------+--------+
                        |
                +-------v--------+
                | Changed lines  |  zero-context diff + line mapping
                +-------+--------+
                        |
                +-------v--------+
                | Lexical masker |  preserve source coordinates
                +-------+--------+
                        |
             +----------v-----------+
             | Policy / rule engine |
             +----------+-----------+
                        |
                +-------v--------+
                | Findings / gate|  PASS / BLOCKED / INCOMPLETE
                +----------------+
```

| Module | Responsibility |
| --- | --- |
| `git.py` | Read Git changes and destination snapshots without checkout or mutation |
| `lexer.py` | Mask lexical comments and literals while preserving positions |
| `rules.py` | Built-in C/C++ review heuristics |
| `policy.py` | TOML schema validation, rule configuration and architecture policy |
| `engine.py` | Evaluate changed lines, aggregate results and handle incomplete coverage |
| `cli.py` | Stable CLI, exit status and report serialization |

New rules can be registered in `rules.py` with a stable identifier, severity, expression and diagnostic. More sophisticated analysis should use a separate analyzer interface rather than expand regular expressions indefinitely.

## Integrating with the development workflow

### Local pre-commit

Install the wheel in an environment available to your Git hook. Copy and customize the policy in the target repository, then install the sample hook:

```bash
# Run inside the target repository, adjusting the source path.
cp /path/to/codesentinel/codesentinel.toml .
cp /path/to/codesentinel/examples/git-hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

Do not overwrite an existing hook; integrate the command into it instead. Repositories using a custom hooks directory should install the hook there. Local hooks are developer feedback, not a security boundary: they can be bypassed.

### CI / pull requests

The sample workflow is at `examples/github-actions/codesentinel.yml`. Copy it into the **consumer repository**, then:

1. Store the bundled, trusted wheel as `.ci/tools/codesentinel-0.1.0-py3-none-any.whl` on the protected base branch.
2. Commit a reviewed `codesentinel.toml` to that branch.
3. Configure the scan job as a required check in the repository's branch protection.
4. Restrict changes to the enforcing workflow and policy using repository governance outside the untrusted patch.

The workflow reads the policy and wheel from the base commit rather than accepting changes to those files from the PR. It calculates the merge base and scans the actual head commit. It saves the JSON result as a CI artifact even when findings block the job.

The sample workflow is a template, not a deployed integration. Pin third-party actions to approved immutable commit SHAs in a production environment, and ensure that a contributor cannot tamper with enforcement itself. Do not run untrusted code with secrets or privileged credentials.

### Regression validation

Run CodeSentinel alongside existing regression checks. A typical embedded CI pipeline is:

```text
CodeSentinel → compiler warnings / static analysis → unit and integration tests
             → RAM/Flash budget check → target or emulator tests → merge gate
```

Require all relevant jobs to pass. For CMake projects, for example, the independent build/test job can use `cmake --build build` and `ctest --test-dir build --output-on-failure` after configuration.

v0.1 does **not** execute project builds or test commands itself. It detects newly introduced policy violations; it does not claim to prove functional regressions have been prevented.

## Testing

```bash
make test
# or:
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Tests cover rule evaluation, comment/literal masking, configuration validation, patch mapping, actual Git repositories, staged-versus-working-tree isolation, commit comparisons, new sources, binary and oversized inputs, symbolic links and JSON exit status. The test suite uses temporary repositories and requires no real firmware hardware.

## Scope and limitations

- This version is a deterministic, line-oriented policy scanner—not a compiler, semantic analyzer, or vulnerability proof.
- It does not understand preprocessing, macro expansion, types, control/data flow, multiline API constructs or conditional compilation. Calls in disabled preprocessor branches can be flagged; alternative expressions can evade the patterns.
- Deleted lines, unchanged legacy defects, changed build flags and non-source configuration are not analyzed. Renames are treated as delete/add, so an entire renamed source can be reported as new.
- Working-tree scans are best-effort and must run against a quiescent repository. Use immutable commit snapshots for CI and a stable index for local hooks. Source lines are checked against the patch, but a concurrent editor is not fully isolated.
- Git, source code and policy are assumed to be locally available. Git may invoke repository-configured filters when reading a working tree; use trusted Git configuration and immutable commit comparisons in CI. No model attribution, chat-agent integration or autonomous patch interception is implemented. Agents are constrained only where the hook or required CI check is installed.
- This is not a hardened sandbox for adversarial inputs. The policy/tool must come from a trusted location, and the scanner must run under appropriate isolation in CI. A `PASS` means only that enabled checks completed without crossing the configured threshold.
- The v0.1 identifier is a working project name; trademark and package registry availability have not been evaluated.

## Roadmap

| Milestone | Acceptance criteria |
| --- | --- |
| v0.2 — analyzer integration | Normalize Clang-Tidy and compiler diagnostics; preserve added-line filtering; add fixtures with known findings |
| v0.3 — regression gate | Explicit, sandboxed build/test adapters; compare results and coverage with a known baseline |
| v0.4 — firmware budgets | Capture ELF/map-file RAM and Flash deltas, plus configured stack-budget thresholds |
| v0.5 — architecture | Resolve include graphs and compilation database boundaries, including transitive dependencies |
| v1.0 — managed gate | Repository policy governance, stable report schema, signed release artifacts and optional agent integrations |

This roadmap describes planned work, not implemented features. Distribution license and public package naming remain to be decided before publication.
