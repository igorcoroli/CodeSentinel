#!/bin/sh
# Disposable repository; does not touch the caller's Git index.
set -eu
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT HUP INT TERM

git -C "$root" init -q
git -C "$root" config user.name "CodeSentinel Demo"
git -C "$root" config user.email "demo@example.invalid"
git -C "$root" config commit.gpgsign false
printf '%s\n' 'int safe(void) { return 0; }' > "$root/main.c"
git -C "$root" add main.c
git -C "$root" commit -qm baseline

printf '%s\n' 'int safe(void) { return 1; }' > "$root/main.c"
git -C "$root" add main.c
echo "Case 1: benign staged change (expected: PASS)"
codesentinel scan --repo "$root" --staged

printf '%s\n' 'int safe(void) { return 1; }' 'void legacy(char *buf) { gets(buf); }' > "$root/main.c"
git -C "$root" add main.c
echo
echo "Case 2: unsafe staged change (expected: BLOCKED)"
status=0
codesentinel scan --repo "$root" --staged || status=$?
if [ "$status" -ne 1 ]; then
    printf 'Expected exit code 1, got %s\n' "$status" >&2
    exit 1
fi
