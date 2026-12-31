#!/bin/sh
# Runs one part of a Go package's tests under the race detector.
#
#   .github/race-shard.sh PACKAGE_DIR SHARD SHARDS
#
# Every test the package lists is in exactly one of the SHARDS parts. A part
# runs as one process per core, because most of these tests run one at a time.
# Temporary files go to memory: the database tests sync every commit.
set -eu
dir=${1:?usage: race-shard.sh PACKAGE_DIR SHARD SHARDS}
shard=${2:?} shards=${3:?}
jobs=$(nproc)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ -d /dev/shm ] && [ -w /dev/shm ]; then
  TMPDIR=$(mktemp -d /dev/shm/race.XXXXXX)
  export TMPDIR
  trap 'rm -rf "$work" "$TMPDIR"' EXIT
fi
cd "$dir"
go test -race -c -o "$work/race.test" .
"$work/race.test" -test.list . | grep -E '^(Test|Example|Fuzz)' >"$work/all"
awk -v n="$shards" -v i="$shard" -v jobs="$jobs" -v out="$work/batch." \
  'NR % n == i % n { print >(out (k++ % jobs)) }' "$work/all"
echo "shard $shard of $shards: $(cat "$work"/batch.* | wc -l) of $(wc -l <"$work/all") tests, $jobs at a time"
pids=
for batch in "$work"/batch.*; do
  "$work/race.test" -test.run "^($(paste -sd "|" "$batch"))\$" -test.paniconexit0 -test.timeout 80m >"$batch.log" 2>&1 &
  pids="$pids $!:$batch"
done
failed=0
for p in $pids; do
  wait "${p%%:*}" || { failed=1; cat "${p#*:}.log"; }
done
[ "$failed" = 0 ] && echo ok
exit "$failed"
