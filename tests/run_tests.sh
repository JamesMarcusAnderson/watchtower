#!/bin/sh
# Watchtower end-to-end test.
# Proves: doctor passes, ungated tool executes, the HUMAN GATE blocks a
# gated task (no execution, parked in pending/), approve writes the
# artifact, the next run executes it, the scheduler enqueues due jobs,
# and the audit log records the whole sequence.
set -u
BIN="${1:-./watchtower}"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
HOME_T=$(mktemp -d)
trap 'rm -rf "$HOME_T"' EXIT
export WATCHTOWER_HOME="$HOME_T"
cp -r "$ROOT/tools.d" "$HOME_T/tools.d"

FAIL=0
check() { # check <label> <condition...>
    label=$1; shift
    if "$@"; then
        echo "ok - $label"
    else
        echo "NOT OK - $label"
        FAIL=1
    fi
}
contains() { grep -q -- "$2" "$1"; }
not_contains() { ! grep -q -- "$2" "$1"; }

WT() { "$BIN" "$@"; }

# --- doctor ---------------------------------------------------------
WT init >/dev/null
check "doctor passes" WT doctor
WT doctor > "$HOME_T/doctor.txt"
check "doctor sees echo tool" contains "$HOME_T/doctor.txt" "tool echo"
check "doctor sees shout tool gated" contains "$HOME_T/doctor.txt" "tool shout (gated=yes)"

# --- ungated path ----------------------------------------------------
ID1=$(WT enqueue echo "hello watchtower")
check "enqueue prints an id" test -n "$ID1"
WT run >/dev/null
check "echo result summary exists" test -f "$WATCHTOWER_HOME/results/$ID1.json"
check "echo stdout captured" test -f "$WATCHTOWER_HOME/results/$ID1.out"
check "echo payload reached the tool" contains "$WATCHTOWER_HOME/results/$ID1.out" "hello watchtower"
check "echo result status complete" contains "$WATCHTOWER_HOME/results/$ID1.json" '"status":"complete"'

# --- THE GATE ---------------------------------------------------------
ID2=$(WT enqueue shout "make me loud")
WT run >/dev/null
check "gated task did NOT execute (no result)" test ! -f "$WATCHTOWER_HOME/results/$ID2.json"
check "gated task did NOT execute (no stdout)" test ! -f "$WATCHTOWER_HOME/results/$ID2.out"
check "gated task parked in pending/" test -f "$WATCHTOWER_HOME/pending/$ID2.task"
check "gate-block written to audit log" contains "$WATCHTOWER_HOME/audit.log" "gate-block id=$ID2"
WT pending > "$HOME_T/pending.txt"
check "pending lists the gated task" contains "$HOME_T/pending.txt" "$ID2"

# approving a bogus id must fail
if WT approve t_does_not_exist >/dev/null 2>&1; then
    echo "NOT OK - approve rejects unknown id"
    FAIL=1
else
    echo "ok - approve rejects unknown id"
fi

check "approve writes the artifact" WT approve "$ID2"
check "approval artifact exists" test -f "$WATCHTOWER_HOME/approvals/$ID2.ok"
WT run >/dev/null
check "approved task executed" test -f "$WATCHTOWER_HOME/results/$ID2.json"
check "approved task left pending/" test ! -f "$WATCHTOWER_HOME/pending/$ID2.task"
check "shout uppercased the payload" contains "$WATCHTOWER_HOME/results/$ID2.out" "MAKE ME LOUD"

# --- scheduler ---------------------------------------------------------
cat > "$WATCHTOWER_HOME/jobs.d/heartbeat.job" <<'EOF'
tool=echo
payload=scheduled hello
every=5
EOF
WT tick > "$HOME_T/tick.txt"
check "tick enqueues a due job" contains "$HOME_T/tick.txt" "1 job(s) enqueued"
WT run >/dev/null
FOUND=0
for f in "$WATCHTOWER_HOME"/results/*.out; do
    if grep -q "scheduled hello" "$f"; then FOUND=1; fi
done
check "scheduled task executed" test "$FOUND" = 1
WT tick > "$HOME_T/tick2.txt"
check "tick does not re-enqueue before interval" contains "$HOME_T/tick2.txt" "0 job(s) enqueued"

# --- audit log: the full sequence, append-only -------------------------
A="$WATCHTOWER_HOME/audit.log"
check "audit has enqueue" contains "$A" "enqueue id=$ID1"
check "audit has dispatch" contains "$A" "dispatch id=$ID1"
check "audit has complete" contains "$A" "complete id=$ID1"
check "audit has gate-block" contains "$A" "gate-block id=$ID2"
check "audit has approve" contains "$A" "approve id=$ID2"
check "audit has gated complete" contains "$A" "complete id=$ID2"
check "audit has tick" contains "$A" "tick job=heartbeat"
# gate-block must come before approve in the log
GB=$(grep -n "gate-block id=$ID2" "$A" | head -1 | cut -d: -f1)
AP=$(grep -n "approve id=$ID2" "$A" | head -1 | cut -d: -f1)
check "gate-block precedes approve" test "$GB" -lt "$AP"
check "no failure events in audit" not_contains "$A" " fail "

if [ "$FAIL" = 0 ]; then
    echo "ALL PASS"
    exit 0
else
    echo "TESTS FAILED"
    exit 1
fi
