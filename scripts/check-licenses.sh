#!/bin/sh
set -eu

report_file=$(mktemp)
trap 'rm -f "$report_file"' EXIT INT TERM HUP

go run github.com/google/go-licenses/v2@v2.0.1 report \
  --ignore github.com/c6svault/relay \
  ./cmd/c6s-relay >"$report_file"

awk -F, '
  NF != 3 { print "malformed license report: " $0 > "/dev/stderr"; failed = 1; next }
  $3 == "Apache-2.0" || $3 == "BSD-2-Clause" || $3 == "BSD-3-Clause" ||
  $3 == "ISC" || $3 == "MIT" { next }
  # Used unmodified. MPL-2.0 asks only for changes to its own files.
  $1 == "github.com/go-sql-driver/mysql" && $3 == "MPL-2.0" { next }
  { print "unapproved dependency license: " $1 " (" $3 ")" > "/dev/stderr"; failed = 1 }
  END { exit failed }
' "$report_file"

echo "c6s relay dependency licenses passed"

