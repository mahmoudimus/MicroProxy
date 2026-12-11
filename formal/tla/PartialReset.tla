---------------------------- MODULE PartialReset ----------------------------
(***************************************************************************)
(* Bounded model of a reliable stream reset (RESET_STREAM_AT,              *)
(* draft-ietf-quic-reliable-stream-reset-11 sections 4 and 5) between one  *)
(* sender and one receiver of a single stream of N bytes, over a network   *)
(* that loses, reorders and duplicates every frame.                        *)
(*                                                                         *)
(* The sender has written all N bytes; it sends and retransmits data,      *)
(* resets with a Reliable Size it may lower but never raise, retransmits   *)
(* the reset frame, and releases the stream once a frame carrying the      *)
(* current Reliable Size and every byte below it are acknowledged. The     *)
(* receiver takes data and reset frames in any order, keeps the smallest   *)
(* Reliable Size, lets the application read in order up to it, and only    *)
(* then reports the reset.                                                 *)
(*                                                                         *)
(* Mode selects the correct model ("safe") or one deliberate defect:       *)
(*   "unsafe-release"     the sender counts the acknowledgement of any     *)
(*                        reset frame, even one with an older, larger      *)
(*                        Reliable Size;                                   *)
(*   "unsafe-latest"      the receiver keeps the latest Reliable Size      *)
(*                        instead of the smallest;                         *)
(*   "unsafe-early-reset" the receiver reports the reset on its first      *)
(*                        frame, as RFC 9000 allows for RESET_STREAM.      *)
(* It is an independent model, not an extraction of the Java code.         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS N, Mode

ASSUME N \in Nat \ {0}
ASSUME Mode \in {"safe", "unsafe-release", "unsafe-latest", "unsafe-early-reset"}

None == N + 1                      \* "no Reliable Size yet"
Offsets == 0 .. (N - 1)
Sizes == 0 .. N

DataMsg(o) == [kind |-> "data", v |-> o]
ResetMsg(r) == [kind |-> "reset", v |-> r]
AckDataMsg(o) == [kind |-> "ackdata", v |-> o]
AckResetMsg(r) == [kind |-> "ackreset", v |-> r]

Messages == {DataMsg(o) : o \in Offsets} \cup {ResetMsg(r) : r \in Sizes}
            \cup {AckDataMsg(o) : o \in Offsets} \cup {AckResetMsg(r) : r \in Sizes}

VARIABLES
    rs,          \* sender: current Reliable Size, None before the reset
    acked,       \* sender: offsets acknowledged
    resetAcked,  \* sender: a frame carrying the current rs was acknowledged
    released,    \* sender: stream state released
    net,         \* frames in flight; delivery may leave a copy (duplication)
    rcvd,        \* receiver: offsets received
    minRs,       \* receiver: Reliable Size in force, None before a reset frame
    read,        \* receiver: bytes the application read, in order
    surfaced,    \* receiver: the reset was reported to the application
    reduced,     \* history: the sender lowered a nonzero Reliable Size
    lost         \* history: some frame was lost

vars == <<rs, acked, resetAcked, released, net, rcvd, minRs, read, surfaced, reduced, lost>>

Min(a, b) == IF a < b THEN a ELSE b

\* The bytes the sender still delivers: all of them before a reset, then the prefix
Limit == IF rs = None THEN N ELSE rs

TypeOK ==
    /\ rs \in Sizes \cup {None}
    /\ acked \subseteq Offsets
    /\ resetAcked \in BOOLEAN
    /\ released \in BOOLEAN
    /\ net \subseteq Messages
    /\ rcvd \subseteq Offsets
    /\ minRs \in Sizes \cup {None}
    /\ read \in 0 .. N
    /\ surfaced \in BOOLEAN
    /\ reduced \in BOOLEAN
    /\ lost \in BOOLEAN

Init ==
    /\ rs = None
    /\ acked = {}
    /\ resetAcked = FALSE
    /\ released = FALSE
    /\ net = {}
    /\ rcvd = {}
    /\ minRs = None
    /\ read = 0
    /\ surfaced = FALSE
    /\ reduced = FALSE
    /\ lost = FALSE

---------------------------------------------------------------------------
\* Sender (StreamsState.writeStreamFrames, retransmit, resetAt, writeControlFrames,
\* receivedAckOf, resetAcked)

\* A first transmission or a retransmission of an unacknowledged byte below the limit
SendData(o) ==
    /\ ~released
    /\ o < Limit
    /\ o \notin acked
    /\ net' = net \cup {DataMsg(o)}
    /\ UNCHANGED <<rs, acked, resetAcked, released, rcvd, minRs, read, surfaced, reduced, lost>>

\* The application resets, or lowers the Reliable Size (section 5.2)
Reset(r) ==
    /\ ~released
    /\ r <= Limit
    /\ r # rs
    /\ rs' = r
    /\ resetAcked' = FALSE
    /\ reduced' = (reduced \/ (rs # None /\ rs > 0))
    /\ net' = net \cup {ResetMsg(r)}
    /\ UNCHANGED <<acked, released, rcvd, minRs, read, surfaced, lost>>

\* A lost reset frame goes again, with the current Reliable Size
ResendReset ==
    /\ rs # None
    /\ ~resetAcked
    /\ ~released
    /\ net' = net \cup {ResetMsg(rs)}
    /\ UNCHANGED <<rs, acked, resetAcked, released, rcvd, minRs, read, surfaced, reduced, lost>>

RecvAckData(o) ==
    /\ AckDataMsg(o) \in net
    /\ acked' = acked \cup {o}
    /\ \/ net' = net \ {AckDataMsg(o)}
       \/ net' = net
    /\ UNCHANGED <<rs, resetAcked, released, rcvd, minRs, read, surfaced, reduced, lost>>

RecvAckReset(r) ==
    /\ AckResetMsg(r) \in net
    /\ resetAcked' = (resetAcked \/ r = rs \/ (Mode = "unsafe-release" /\ rs # None))
    /\ \/ net' = net \ {AckResetMsg(r)}
       \/ net' = net
    /\ UNCHANGED <<rs, acked, released, rcvd, minRs, read, surfaced, reduced, lost>>

\* Section 5.3: the reset frame with the current size and the whole prefix acknowledged
Release ==
    /\ rs # None
    /\ ~released
    /\ resetAcked
    /\ \A o \in Offsets : o < rs => o \in acked
    /\ released' = TRUE
    /\ UNCHANGED <<rs, acked, resetAcked, net, rcvd, minRs, read, surfaced, reduced, lost>>

---------------------------------------------------------------------------
\* Receiver (StreamsState.received, receivedResetAt, Recv.resetAt, Chunks.next)

RecvData(o) ==
    /\ DataMsg(o) \in net
    /\ rcvd' = rcvd \cup {o}
    /\ net' = (net \ {DataMsg(o)}) \cup {AckDataMsg(o)}
    /\ UNCHANGED <<rs, acked, resetAcked, released, minRs, read, surfaced, reduced, lost>>

\* A duplicated data frame: delivered and still in flight
RecvDataDup(o) ==
    /\ DataMsg(o) \in net
    /\ rcvd' = rcvd \cup {o}
    /\ net' = net \cup {AckDataMsg(o)}
    /\ UNCHANGED <<rs, acked, resetAcked, released, minRs, read, surfaced, reduced, lost>>

RecvReset(r) ==
    /\ ResetMsg(r) \in net
    /\ minRs' = IF minRs = None \/ Mode = "unsafe-latest" THEN r ELSE Min(minRs, r)
    /\ \/ net' = (net \ {ResetMsg(r)}) \cup {AckResetMsg(r)}
       \/ net' = net \cup {AckResetMsg(r)}
    /\ UNCHANGED <<rs, acked, resetAcked, released, rcvd, read, surfaced, reduced, lost>>

\* The application reads the next byte: never past the Reliable Size in force
Read ==
    /\ ~surfaced
    /\ read < N
    /\ read \in rcvd
    /\ (minRs = None \/ read < minRs)
    /\ read' = read + 1
    /\ UNCHANGED <<rs, acked, resetAcked, released, net, rcvd, minRs, surfaced, reduced, lost>>

\* The reset reaches the application once the prefix was read
Surface ==
    /\ ~surfaced
    /\ minRs # None
    /\ (read >= minRs \/ Mode = "unsafe-early-reset")
    /\ surfaced' = TRUE
    /\ UNCHANGED <<rs, acked, resetAcked, released, net, rcvd, minRs, read, reduced, lost>>

---------------------------------------------------------------------------
Lose(m) ==
    /\ m \in net
    /\ net' = net \ {m}
    /\ lost' = TRUE
    /\ UNCHANGED <<rs, acked, resetAcked, released, rcvd, minRs, read, surfaced, reduced>>

\* Both ends are done and nothing is in flight: an explicit end, not a deadlock
Done ==
    /\ released
    /\ surfaced
    /\ net = {}
    /\ UNCHANGED vars

Next ==
    \/ \E o \in Offsets : SendData(o) \/ RecvAckData(o) \/ RecvData(o) \/ RecvDataDup(o)
    \/ \E r \in Sizes : Reset(r) \/ RecvAckReset(r) \/ RecvReset(r)
    \/ ResendReset
    \/ Release
    \/ Read
    \/ Surface
    \/ \E m \in Messages : Lose(m)
    \/ Done

Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
\* Safety

\* The receiver reports the reset only after the application read the prefix (section 5)
NoEarlyReset == surfaced => (minRs # None /\ read >= minRs)

\* Reads stay in order and below the Reliable Size in force
ReadsInOrder == \A o \in Offsets : o < read => o \in rcvd

\* Once the sender forgets the stream, the receiver has a Reliable Size no larger than the
\* sender's and every byte below it: nothing it waits for depends on the sender any more
SenderReleaseSafe ==
    released => (minRs # None /\ minRs <= rs /\ \A o \in Offsets : o < minRs => o \in rcvd)

\* The Reliable Size never grows (section 5.2), checked as an action property
SizeNeverGrows == [][(rs # None /\ rs' # None) => rs' <= rs]_vars

\* Reachability witness, checked as a deliberately violated invariant: a run that loses a
\* frame, lowers a nonzero Reliable Size, reads part of the stream and completes both ends
NoCoverageWitness == ~(released /\ surfaced /\ reduced /\ lost /\ read > 0)

=============================================================================
