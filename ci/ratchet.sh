# Shared ratchet: count PATTERN matches in production code of FILES (tests stripped), compare with
# BASELINE_FILE, fail when the count rises. Sourced by the ci/*-check.sh scripts, which set NAME,
# PATTERN, FILES, BASELINE_FILE and HINT first.

strip_tests() { awk -f ci/strip-tests.awk; }

COUNT=$(for f in $FILES; do strip_tests <"$f"; done | grep -oE "$PATTERN" | wc -l | tr -d ' ')

echo "$NAME: $COUNT site(s) outside the sanctioned module(s)"
for f in $FILES; do
    c=$(strip_tests <"$f" | grep -cE "$PATTERN")
    [ "$c" -gt 0 ] && echo "  $f:$c"
done

if [ ! -f "$BASELINE_FILE" ]; then
    echo "$COUNT" >"$BASELINE_FILE"
    echo "$NAME: baseline established at $COUNT"
    exit 0
fi

BASE=$(cat "$BASELINE_FILE")
if [ "$COUNT" -gt "$BASE" ]; then
    echo "$NAME: FAIL - rose from $BASE to $COUNT; $HINT"
    exit 1
fi
if [ "$COUNT" -lt "$BASE" ]; then
    echo "$NAME: count fell from $BASE to $COUNT; lower $BASELINE_FILE to ratchet it in"
fi
echo "$NAME: OK (baseline $BASE)"
