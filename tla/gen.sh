#!/bin/bash
# gen.sh NAME CHAIN "INVARIANTS" [VAR=VAL ...]  -> tla/NAME.cfg  (Account configs)
n=$1; CHAIN=$2; INV=$3; shift 3
for kv in "$@"; do export "$kv"; done
cd "$(dirname "$0")"
[ -z "$KEYS" ] && KEYS='{"mk1", "mk2", "ak1", "ak2"}'
[ -z "$DS" ] && DS='{"ak1"}'
cat > $n.cfg <<EOF
\\* Account config: $n
CONSTANTS
    Master0 = "mk1"
    Keys = $KEYS
    Compromised = {"ak2"}
    DoubleSign = $DS
    NL = ${NLV:-2}
    SelfDom = "A"
    Msgs = {"m1"}
    MaxTime = ${MT:-2}
    MaxDepth = 3
    MaxGrants = ${MG:-3}
    MaxChain = $CHAIN
    MaxReorgDepth = ${RD:-2}
    MaxReorgs = ${RN:-1}
    InitGrants <- ${IG:-IG_Std}
    HonestIntents <- ${HI:-HI_Safety}
    AdvIntents <- ${AI:-AI_Safety}
    AdvDowngradeOn = ${DOWN:-FALSE}
    GasGrief = TRUE
    TargetsMayFail = ${TMF:-TRUE}
    ApproveRule = "${AR:-REPLACE}"
    BugView1271 = ${B1:-FALSE}
    BugConsumeOnSuccess = ${B2:-FALSE}
    BugNoAncestorCheck = ${B3:-FALSE}
    BugNoAlgCommit = ${B4:-FALSE}
    BugNoDomain = ${B5:-FALSE}
    BugNoGasCheck = ${B6:-FALSE}
    BugInvalidateAnyKey = ${B7:-FALSE}
SPECIFICATION ${SPEC:-Spec}
EOF
[ -n "$INV" ] && echo "INVARIANTS $INV" >> $n.cfg
[ -n "$PROP" ] && echo "PROPERTIES $PROP" >> $n.cfg
true
