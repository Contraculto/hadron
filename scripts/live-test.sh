#!/usr/bin/env bash
# Run the live integration slices against a real Proton account.
#
# Credentials are read from the environment; never hard-code them and never
# write them to a file in the repo.
#
#   export PROTON_TEST_USER=you@proton.me
#   export PROTON_TEST_PASSWORD='...'
#   # optional: PROTON_TEST_MAILBOX_PASSWORD, PROTON_TEST_TOTP
#   scripts/live-test.sh [test name]     # default: all slices
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -z "${PROTON_TEST_USER:-}" || -z "${PROTON_TEST_PASSWORD:-}" ]]; then
	echo "set PROTON_TEST_USER and PROTON_TEST_PASSWORD first" >&2
	exit 1
fi

RUN="${1:-.}"
go test -tags=integration ./integration/ -run "$RUN" -v -timeout 10m
