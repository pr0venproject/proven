#!/bin/bash
# preflight: a bounty statement must NOT fall to a one-line tactic
# usage: preflight.sh <bounty-dir>
# Builds the statement in a temp folder and checks that it imports before trying any tactic, so a missing
# Lean or a statement that does not build can never look like "ok".
# exit 0 ok · 1 TRIVIAL (a one-liner proves it) · 2 could not check (no Lean, build failed, timeouts)
set -u
B=$(realpath "$1"); LH=${LEAN_HOME:-/opt/lean-4.34.0-linux}; export PATH=$LH/bin:$PATH
command -v lean >/dev/null || { echo "  NOCHECK: lean not found"; exit 2; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cp "$B/Bounty.lean" "$W/"
(cd "$W" && timeout 300 lean -o Bounty.olean Bounty.lean >"$W/build.log" 2>&1) || { echo "  NOCHECK: statement does not build"; exit 2; }
printf 'import Bounty\n#check Bounty.Target\n' > "$W/C.lean"
(cd "$W" && LEAN_PATH=$W:$LH/lib/lean timeout 60 lean C.lean >/dev/null 2>&1) || { echo "  NOCHECK: control import failed"; exit 2; }
DEFS=$(grep -oP '^def \K[A-Za-z]+' "$B/Bounty.lean" | grep -v Target | sed 's/^/Bounty./' | paste -sd, -)
TACS=("decide" "simp" "omega" "grind" "intros; omega" "intros; grind" "simp [Bounty.Target, $DEFS]" "intros; simp_all [$DEFS]" "intros; grind [$DEFS]" "unfold Bounty.Target; intros; simp [$DEFS]; omega")
trivial=0; inc=0
for t in "${TACS[@]}"; do
  printf 'import Bounty\nexample : Bounty.Target := by\n  unfold Bounty.Target\n  %s\n' "$t" > "$W/T.lean"
  (cd "$W" && LEAN_PATH=$W:$LH/lib/lean timeout 60 lean T.lean >/dev/null 2>&1); rc=$?
  if [ $rc = 0 ]; then echo "  TRIVIAL: '$t'"; trivial=1
  elif [ $rc = 124 ]; then echo "  timeout: '$t'"; inc=1; fi
done
[ $trivial = 1 ] && exit 1
[ $inc = 1 ] && { echo "  incomplete (timeouts)"; exit 2; }
echo "  ok"; exit 0
