#!/usr/bin/env bash
# Full verification gate: build, vet, golangci-lint, unit tests, race with
# repo-wide statement coverage, and a compile check of the integration-tagged
# tree.
# Local verification gate for the library. No credentials or network required.
# 0 = ran and passed · 1 = failed · 2 = could not run.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf 'step: %s\n' "$*"; }
failed() { echo "gate: failed"; exit 1; }
unverified() {
    printf '%s\n' "$*" >&2
    echo "gate: unverified"
    exit 2
}

command -v go >/dev/null 2>&1 ||
    unverified "go: not installed on this workstation (install Go 1.27+ and re-run)"
command -v golangci-lint >/dev/null 2>&1 ||
    unverified "golangci-lint: not installed on this workstation (install golangci-lint 2.16.0: https://golangci-lint.run/welcome/install/)"

salida="$(mktemp)"
cov="$(mktemp)"
trap 'rm -f "$salida" "$cov"' EXIT

step "gofmt"
unformatted="$(gofmt -l .)"
if [[ -n "$unformatted" ]]; then
    echo "gofmt: these files need formatting:" >&2
    echo "$unformatted" >&2
    failed
fi

step "go build ./..."
go build ./... || failed

step "cross build (darwin/arm64, windows/amd64, CGO_ENABLED=0)"
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./... || failed
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./... || failed

step "go vet ./..."
go vet ./... || failed

step "golangci-lint"
golangci-lint run --max-same-issues=0 --max-issues-per-linter=0 ./... || failed

step "go test ./..."
set +e
go test ./... 2>&1 | tee -a "$salida"
code=${PIPESTATUS[0]}
set -e
[[ "$code" -eq 0 ]] || { echo "gate: failed"; exit 1; }

COVERAGE_FLOOR=80
step "go test -race -cover ./api/... ./auth/... ./backup/... ./cache/... ./crypto/... ./drive/... ./session/..."
set +e
go test -race -covermode=atomic -coverprofile="$cov" ./api/... ./auth/... ./backup/... ./cache/... ./crypto/... ./drive/... ./session/... 2>&1 | tee -a "$salida"
code=${PIPESTATUS[0]}
set -e

step "go vet -tags integration ./integration/"
go vet -tags integration ./integration/ || failed

cov_bad=0
if [[ -s "$cov" ]]; then
    total="$(go tool cover -func="$cov" | awk '/^total:/ {print $3}' || true)"
    if [[ -n "$total" ]]; then
        printf 'coverage: %s of statements\n' "$total"
        pct="${total%\%}"
        if ! awk -v p="$pct" -v floor="$COVERAGE_FLOOR" 'BEGIN { exit !(p >= floor) }'; then
            echo "coverage: $total below floor ${COVERAGE_FLOOR}% (raise tests, or document any lowering in README)" >&2
            cov_bad=1
        fi
    else
        echo "coverage: no total in profile from go test" >&2
        cov_bad=1
    fi
else
    echo "coverage: no profile produced by go test" >&2
    cov_bad=1
fi

grep -E '^(ok|FAIL)[[:space:]]+\S+' "$salida" | awk '
    $1 == "FAIL" { bad[$2] = 1; next }
                 { ok[$2] = 1 }
    END {
        for (p in ok)  if (!(p in bad)) pass++
        for (p in bad) fail++
        printf "packages: %d passed, %d failed\n", pass, fail
    }'

if [[ "$code" -ne 0 || "$cov_bad" -ne 0 ]]; then
    failed
fi
echo "gate: ok"
