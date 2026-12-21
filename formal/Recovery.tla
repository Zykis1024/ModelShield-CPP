---------------------------- MODULE Recovery ----------------------------
EXTENDS Naturals, TLC

CONSTANTS MaxEpoch, MaxSeq, Fenced
VARIABLES epoch, head, archived, floor, pending, restore, installed, stale

vars == <<epoch, head, archived, floor, pending, restore, installed, stale>>
Nodes == {"east", "west"}
Empty == [term |-> 0, seq |-> 0]
Ticket == [term : 0..MaxEpoch, seq : 0..MaxSeq]

Init ==
    /\ epoch = 1 /\ head = 0 /\ archived = 0
    /\ floor = [i \in Nodes |-> 0]
    /\ pending = [i \in Nodes |-> Empty]
    /\ restore = Empty /\ installed = FALSE /\ stale = FALSE

Elect ==
    /\ epoch < MaxEpoch
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<head, archived, floor, pending, restore, installed, stale>>

Prepare(i) ==
    /\ head < MaxSeq
    /\ pending[i] = Empty
    /\ pending' = [pending EXCEPT ![i] = [term |-> epoch, seq |-> head + 1]]
    /\ UNCHANGED <<epoch, head, archived, floor, restore, installed, stale>>

Commit(i) ==
    /\ pending[i].seq = head + 1
    /\ pending[i].term = epoch
    /\ archived = head
    /\ head' = pending[i].seq
    /\ pending' = [pending EXCEPT ![i] = Empty]
    /\ UNCHANGED <<epoch, floor, archived, restore, installed, stale>>

Drop(i) ==
    /\ pending[i] # Empty
    /\ pending' = [pending EXCEPT ![i] = Empty]
    /\ UNCHANGED <<epoch, head, archived, floor, restore, installed, stale>>

Archive ==
    /\ archived < head
    /\ archived' = head
    /\ UNCHANGED <<epoch, head, pending, floor, restore, installed, stale>>

Observe(i) ==
    /\ head > floor[i]
    /\ floor' = [floor EXCEPT ![i] = head]
    /\ UNCHANGED <<epoch, head, archived, pending, restore, installed, stale>>

BeginRestore ==
    /\ restore = Empty /\ archived = head /\ head > 0
    /\ restore' = [term |-> epoch, seq |-> head]
    /\ UNCHANGED <<epoch, head, archived, pending, floor, installed, stale>>

Install ==
    /\ restore # Empty /\ ~installed
    /\ restore.term = epoch /\ restore.seq = head
    /\ installed' = TRUE
    /\ UNCHANGED <<epoch, head, archived, pending, floor, restore, stale>>

FinishRestore ==
    /\ restore # Empty /\ installed
    /\ (~Fenced \/ (restore.term = epoch /\ restore.seq = head))
    /\ stale' = (stale \/ restore.term # epoch \/ restore.seq # head)
    /\ restore' = Empty /\ installed' = FALSE
    /\ UNCHANGED <<epoch, head, archived, pending, floor>>

AbortRestore ==
    /\ restore # Empty
    /\ restore' = Empty /\ installed' = FALSE
    /\ UNCHANGED <<epoch, head, archived, pending, floor, stale>>

Next == Elect \/ Archive \/ BeginRestore \/ Install \/ FinishRestore \/ AbortRestore
        \/ (\E i \in Nodes : Prepare(i) \/ Commit(i) \/ Drop(i) \/ Observe(i))

TypeOK == /\ epoch \in 1..MaxEpoch /\ head \in 0..MaxSeq
          /\ archived \in 0..MaxSeq /\ floor \in [Nodes -> 0..MaxSeq]
          /\ pending \in [Nodes -> Ticket] /\ restore \in Ticket
          /\ stale \in BOOLEAN /\ installed \in BOOLEAN
          /\ (installed => restore # Empty)
Ordered == /\ archived <= head /\ head <= archived + 1
           /\ \A i \in Nodes : floor[i] <= head
Fresh == ~stale
=============================================================================
