#!/bin/sh
# Pick the version of the next release.
#
#   next-version.sh <YYYYMMDD> < tags
#
# Prints <year>.<monthday>.<patch> for that UTC date, with the lowest patch no
# tag on stdin (one per line, `v`-prefixed) already holds. The caller owns
# which tags count as taken; resolve-release.yml says why drafts do.
set -eu

if [ "$#" -ne 1 ] || ! printf '%s\n' "$1" | grep -qxE '[0-9]{8}'; then
    echo "usage: next-version.sh <YYYYMMDD> < tags" >&2
    exit 1
fi

year="${1%????}"
# MMDD as a number: semver forbids the leading zero in "0810". A month has at
# most the one.
month_day="${1#????}"
month_day="${month_day#0}"

taken="$(cat)"
patch=0
# -F: the dots are dots, not "any character"
while printf '%s\n' "$taken" | grep -qxF "v${year}.${month_day}.${patch}"; do
    patch="$((patch + 1))"
done

echo "${year}.${month_day}.${patch}"
