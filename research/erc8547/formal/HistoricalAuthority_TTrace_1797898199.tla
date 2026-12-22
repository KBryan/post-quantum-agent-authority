---- MODULE HistoricalAuthority_TTrace_1797898199 ----
EXTENDS HistoricalAuthority, Sequences, TLCExt, Toolbox, Naturals, TLC

_expression ==
    LET HistoricalAuthority_TEExpression == INSTANCE HistoricalAuthority_TEExpression
    IN HistoricalAuthority_TEExpression!expression
----

_trace ==
    LET HistoricalAuthority_TETrace == INSTANCE HistoricalAuthority_TETrace
    IN HistoricalAuthority_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        chain = (<<"propose", "acceptA", "acceptB", "trust", "recover", "execute">>)
        /\
        history = (FALSE)
    )
----

_init ==
    /\ history = _TETrace[1].history
    /\ chain = _TETrace[1].chain
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ history  = _TETrace[i].history
        /\ history' = _TETrace[j].history
        /\ chain  = _TETrace[i].chain
        /\ chain' = _TETrace[j].chain

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("HistoricalAuthority_TTrace_1797898199.json", _TETrace)

=============================================================================

 Note that you can extract this module `HistoricalAuthority_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `HistoricalAuthority_TEExpression.tla` file takes precedence 
  over the module `HistoricalAuthority_TEExpression` below).

---- MODULE HistoricalAuthority_TEExpression ----
EXTENDS HistoricalAuthority, Sequences, TLCExt, Toolbox, Naturals, TLC

expression == 
    [
        \* To hide variables of the `HistoricalAuthority` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        history |-> history
        ,chain |-> chain
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_historyUnchanged |-> history = history'
        
        \* Format the `history` variable as Json value.
        \* ,_historyJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(history)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_historyModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].history # _TETrace[s-1].history
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE HistoricalAuthority_TETrace ----
\*EXTENDS HistoricalAuthority, IOUtils, TLC
\*
\*trace == IODeserialize("HistoricalAuthority_TTrace_1797898199.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE HistoricalAuthority_TETrace ----
EXTENDS HistoricalAuthority, TLC

trace == 
    <<
    ([chain |-> <<>>,history |-> FALSE]),
    ([chain |-> <<"propose">>,history |-> FALSE]),
    ([chain |-> <<"propose", "acceptA">>,history |-> FALSE]),
    ([chain |-> <<"propose", "acceptA", "acceptB">>,history |-> FALSE]),
    ([chain |-> <<"propose", "acceptA", "acceptB", "trust">>,history |-> FALSE]),
    ([chain |-> <<"propose", "acceptA", "acceptB", "trust", "recover">>,history |-> FALSE]),
    ([chain |-> <<"propose", "acceptA", "acceptB", "trust", "recover", "execute">>,history |-> FALSE])
    >>
----


=============================================================================

---- CONFIG HistoricalAuthority_TTrace_1797898199 ----
CONSTANTS
    MaxLen = 9
    BlockSize = 2
    Precise = TRUE
    AtExecution = TRUE
    Gated = FALSE
    MissingIsFalse = TRUE

INVARIANT
    _inv

CHECK_DEADLOCK
    \* CHECK_DEADLOCK off because of PROPERTY or INVARIANT above.
    FALSE

INIT
    _init

NEXT
    _next

CONSTANT
    _TETrace <- _trace

ALIAS
    _expression
=============================================================================
\* Generated on Mon Dec 21 19:10:00 EST 2026