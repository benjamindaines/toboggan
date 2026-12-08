# Remove every #[cfg(test)] item from a Rust source file read on stdin. A block item (mod tests {,
# fn helper() {) is dropped from its opening to the closing brace at the attribute's own indentation
# (rustfmt aligns an item's closing brace with the item). A declaration (mod x; use ...;) has no
# block and is dropped as its single statement. Shared by the ci/*-check.sh ratchets; taken from
# gitomic's ci/write-gate-check.sh.
skip { if ($0 ~ endre) skip = 0; next }
pend {
    if ($0 ~ /;[[:space:]]*$/) { pend = 0; next }
    if ($0 ~ /\{/)            { pend = 0; skip = 1; next }
    next
}
match($0, /^[[:space:]]*#\[cfg\(test\)\]/) {
    ind = substr($0, 1, RLENGTH); sub(/#.*/, "", ind)
    endre = "^" ind "}"; pend = 1; next
}
{ print }
