#!/bin/bash
# preflight: a bounty statement must NOT fall to a one-line tactic
# usage: preflight.sh <bounty-dir>
set -u
B=$(realpath "$1"); export PATH=/opt/lean-4.34.0-linux/bin:$PATH
DEFS=$(grep -oP '^def \K[A-Za-z]+' "$B/Bounty.lean" | grep -v Target | sed 's/^/Bounty./' | paste -sd, -)
TACS=("decide" "simp" "omega" "grind" "intros; omega" "intros; grind" "simp [Bounty.Target, $DEFS]" "intros; simp_all [$DEFS]" "intros; grind [$DEFS]" "unfold Bounty.Target; intros; simp [$DEFS]; omega")
W=$(mktemp -d); trivial=0
for t in "${TACS[@]}"; do
  printf 'import Bounty\nexample : Bounty.Target := by\n  unfold Bounty.Target\n  %s\n' "$t" > $W/T.lean
  if (cd $W && LEAN_PATH=$B timeout 60 lean T.lean >/dev/null 2>&1); then echo "  TRIVIAL: '$t' proves it"; trivial=1; fi
done
rm -rf $W
[ $trivial = 0 ] && echo "  ok: no one-line tactic proves it"
exit $trivial
