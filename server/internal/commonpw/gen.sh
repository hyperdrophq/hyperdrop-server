#!/bin/sh
# gen.sh <SecLists file> [output]
#
# Writes the embedded common-password list (default: commonpw.txt beside this
# script) from the SecLists file SOURCE names, and prints the input's SHA-256.
# The filter, in rank order:
#   1. ASCII-lowercase each line.
#   2. Keep lines of 8 to 72 printable ASCII bytes.
#   3. Drop lines matching platforms/opensource/private-patterns.txt, ignoring case.
#   4. Keep the first occurrence of each line.
#   5. Take the first 10000.
#   6. Sort in byte order.
set -eu
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
src=${1:?usage: gen.sh <SecLists file> [output]}
out=${2:-$here/commonpw.txt}
patterns=$here/../../../platforms/opensource/private-patterns.txt

if command -v sha256sum >/dev/null 2>&1; then
	sum=$(sha256sum "$src" | cut -d' ' -f1)
else
	sum=$(shasum -a 256 "$src" | cut -d' ' -f1)
fi

tr 'A-Z' 'a-z' <"$src" |
	grep -E '^[ -~]{8,72}$' |
	grep -v -i -E -f "$patterns" |
	awk '!seen[$0]++' |
	head -n 10000 |
	sort >"$out"

echo "$sum"
