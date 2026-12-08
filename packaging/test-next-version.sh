#!/bin/sh
# Checks next-version.sh numbers a release the way the tags already published
# are numbered. It only ever runs for real on a push to master, where a wrong
# answer is a release under a version that collides or sorts out of order.
set -eu
cd "$(dirname "$0")"

failed=0

# expect <what> <date> <expected>, with the taken tags on stdin
expect() {
    if ! actual="$(./next-version.sh "$2" 2>&1)" || [ "$actual" != "$3" ]; then
        echo "$1: expected $3, got: $actual" >&2
        failed=1
    fi
}
refused() {
    if ./next-version.sh "$@" < /dev/null > /dev/null 2>&1; then
        echo "should have been refused: $*" >&2
        failed=1
    fi
}

expect "the first release ever" 20260811 2026.811.0 < /dev/null

expect "a month with a leading zero" 20260105 2026.105.0 < /dev/null

expect "a day with a leading zero" 20261208 2026.1208.0 < /dev/null

expect "a second release on one day" 20260811 2026.811.1 << 'EOF'
v2026.811.0
v2026.810.0
EOF

expect "a third, the tags in the order the API lists them" 20260811 2026.811.2 << 'EOF'
v2026.811.1
v2026.811.0
EOF

expect "an eleventh, past a single digit" 20260811 2026.811.10 << 'EOF'
v2026.811.0
v2026.811.1
v2026.811.2
v2026.811.3
v2026.811.4
v2026.811.5
v2026.811.6
v2026.811.7
v2026.811.8
v2026.811.9
EOF

expect "other days' releases" 20260811 2026.811.0 << 'EOF'
v2026.810.0
v2026.81.0
v2025.811.0
v2026.1811.0
EOF

expect "tags that only resemble today's" 20260811 2026.811.0 << 'EOF'
v2026.811.0-rc.1
2026.811.0
v2026x811x0
EOF

refused
refused 2026-08-11
refused 202608
refused 20260811 extra

if [ "$failed" -ne 0 ]; then
    exit 1
fi
echo "next-version.sh: ok"
