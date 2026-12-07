#!/bin/bash
# Proves the installed scanner on this runner reports a known finding and passes a clean history, so x64 and arm64
# runners can be compared on the same input. Runs after actions/gitleaks-scan put the pinned gitleaks on PATH.
# The token is generated at run time: a literal one would trip this repository's own scan. @see README.md
set -euo pipefail
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/finding-fixture.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
git_c=(git -C "$work/repo" -c user.email=ci@example.invalid -c user.name=ci -c core.hooksPath=/dev/null)
git init -q "$work/repo"
printf 'clean\n' > "$work/repo/readme.txt"
"${git_c[@]}" add readme.txt
"${git_c[@]}" commit -q -m clean
gitleaks git --no-banner --exit-code 1 "$work/repo" || { echo "::error::clean fixture reported a finding"; exit 1; }
printf 'token = "ghp_%s"\n' "$(openssl rand -hex 18)" > "$work/repo/config.txt"
"${git_c[@]}" add config.txt
"${git_c[@]}" commit -q -m finding
rc=0
gitleaks git --no-banner --exit-code 1 --report-format json --report-path "$work/report.json" "$work/repo" || rc=$?
[ "$rc" = 1 ] || { echo "::error::finding fixture: exit $rc, expected 1"; exit 1; }
rules=$(python3 -c 'import json, sys; print(" ".join(sorted({f["RuleID"] for f in json.load(open(sys.argv[1]))})))' \
  "$work/report.json")
[ "$rules" = github-pat ] || { echo "::error::finding fixture: rules '$rules', expected github-pat"; exit 1; }
echo "finding fixture: $(uname -m), gitleaks $(gitleaks version), clean 0, finding github-pat"
