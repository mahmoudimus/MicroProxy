----------------------------- MODULE PartialReset -----------------------------
(***************************************************************************)
(* Bounded model of one QUIC stream reset with RESET_STREAM_AT             *)
(* (draft-ietf-quic-reliable-stream-reset-11): the sender's retransmission *)
(* buffer, the reliable prefix it must still deliver, a lossy, reordering, *)
(* duplicating network, and the receiver's reassembly buffer and           *)
(* application signals (data, clean end of stream, reset).                 *)
(*                                                                         *)
(* It models the intended design for issue #116 F6, not the Java code:     *)
(* see README.md for the mapping, the abstractions and the limits.         *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    MaxLen,        \* bytes the application may write; also the receiver's flow-control limit
    MaxLoss,       \* frames the network may drop per behavior (finite loss)
    EarlyRelease   \* unsafe sender: frees its whole retransmission buffer when it resets

ASSUME MaxLen \in Nat /\ MaxLen >= 1 /\ MaxLoss \in Nat /\ EarlyRelease \in BOOLEAN

None == -1
Offsets == 0..(MaxLen - 1)     \* one byte per offset; byte o is "the o-th byte written"
Sizes == 0..MaxLen
Max(a, b) == IF a >= b THEN a ELSE b
Min(a, b) == IF a <= b THEN a ELSE b
Below(n) == {o \in Offsets : o < n}

\* One record shape for every frame. data: a = offset. fin: a = final size (a FIN bit on an
\* empty STREAM frame at the final offset). reset: a = Reliable Size, b = Final Size of a
\* RESET_STREAM_AT frame; a = 0 is RESET_STREAM. The error code is one constant and the stream
\* ID is implicit (one stream).
Frame(k, a, b) == [k |-> k, a |-> a, b |-> b]
Data(o) == Frame("data", o, 0)
Fin(n) == Frame("fin", n, 0)
Reset(r, f) == Frame("reset", r, f)
Frames == {Data(o) : o \in Offsets} \cup {Fin(n) : n \in Sizes}
          \cup {Reset(r, f) : r \in Sizes, f \in Sizes}

VARIABLES
    sWritten,    \* bytes the application submitted (offsets 0..sWritten-1)
    sSentHigh,   \* one past the highest offset ever transmitted
    sBuf,        \* offsets the sender retains for (re)transmission
    sAcked,      \* offsets acknowledged
    sFin,        \* the application closed the stream with FIN
    sFinAcked,   \* the FIN was acknowledged
    sFinal,      \* the stream's final size once FIN or a reset fixed it; None before
    sRel,        \* the current (smallest) Reliable Size the sender sent; None before a reset
    sCurAcked,   \* the RESET_STREAM_AT frame carrying sRel was acknowledged
    rRcvd,       \* offsets the receiver ever received (it acknowledges them)
    rBuf,        \* received offsets held for in-order delivery to the application
    rRead,       \* bytes the application read, in order
    rFinal,      \* final size the receiver learned; None before
    rFin,        \* the receiver received the FIN
    rRel,        \* smallest Reliable Size received; None before any reset frame
    rResets,     \* Reliable Sizes of reset frames received (it acknowledges them)
    rApp,        \* what the application saw: "open" | "eof" | "reset" | "stopped"
    rErr,        \* the receiver closed the connection with a protocol error
    chan,        \* frames in flight: the network may drop, delay and reorder them
    lost         \* frames dropped so far

sender == <<sWritten, sSentHigh, sBuf, sAcked, sFin, sFinAcked, sFinal, sRel, sCurAcked>>
receiver == <<rRcvd, rBuf, rRead, rFinal, rFin, rRel, rResets, rApp, rErr>>
vars == <<sender, receiver, chan, lost>>

HighRcvd == IF rRcvd = {} THEN 0 ELSE 1 + CHOOSE o \in rRcvd : \A p \in rRcvd : p <= o

\* The sending part reached "Data Recvd" (draft section 5.3): the FIN and every byte below
\* the final size are acknowledged, or the frame carrying the smallest Reliable Size and every
\* byte below it are.
FinDone == sFin /\ sFinAcked /\ Below(sFinal) \subseteq sAcked
ResetDone == sRel # None /\ sCurAcked /\ Below(sRel) \subseteq sAcked
SenderDone == FinDone \/ ResetDone

Init ==
    /\ sWritten = 0 /\ sSentHigh = 0 /\ sBuf = {} /\ sAcked = {}
    /\ sFin = FALSE /\ sFinAcked = FALSE /\ sFinal = None
    /\ sRel = None /\ sCurAcked = FALSE
    /\ rRcvd = {} /\ rBuf = {} /\ rRead = 0 /\ rFinal = None /\ rFin = FALSE
    /\ rRel = None /\ rResets = {} /\ rApp = "open" /\ rErr = FALSE
    /\ chan = {} /\ lost = 0

Live == ~rErr

-----------------------------------------------------------------------------
(* Sender: application calls and transport.                                *)

\* What the sender keeps after a reset at Reliable Size r: the unacknowledged bytes below r
\* (draft section 5: "the initiator MUST guarantee reliable delivery of stream data of at
\* least Reliable Size bytes"); bytes at or above r are not retransmitted.
Retain(buf, r) == IF EarlyRelease THEN {} ELSE {o \in buf : o < r}

Write ==
    /\ Live /\ ~sFin /\ sRel = None /\ sWritten < MaxLen
    /\ sBuf' = sBuf \cup {sWritten}
    /\ sWritten' = sWritten + 1
    /\ UNCHANGED <<sSentHigh, sAcked, sFin, sFinAcked, sFinal, sRel, sCurAcked,
                   receiver, chan, lost>>

Close ==
    /\ Live /\ ~sFin /\ sRel = None
    /\ sFin' = TRUE
    /\ sFinal' = sWritten
    /\ chan' = chan \cup {Fin(sWritten)}
    /\ UNCHANGED <<sWritten, sSentHigh, sBuf, sAcked, sFinAcked, sRel, sCurAcked,
                   receiver, lost>>

\* The first reset fixes the final size: the FIN's when there was one (section 5.1), else any
\* size that covers every byte sent so far and the whole reliable prefix, sent or not (so the
\* Reliable Size never exceeds the Final Size, section 4), up to every byte written (which
\* stays within flow control, here MaxLen).
FinalSizes(r) == IF sFin THEN {sFinal} ELSE Max(sSentHigh, r)..sWritten

DoReset(r, f) ==
    /\ sRel' = r
    /\ sFinal' = f
    /\ sBuf' = Retain(sBuf, r)
    /\ sCurAcked' = FALSE
    /\ chan' = chan \cup {Reset(r, f)}

\* QuicStream.resetAt(errorCode, reliableSize): only a prefix already submitted.
ResetAt(r) ==
    /\ Live /\ sRel = None /\ ~SenderDone /\ r <= sWritten
    /\ \E f \in FinalSizes(r) : DoReset(r, f)
    /\ UNCHANGED <<sWritten, sSentHigh, sAcked, sFin, sFinAcked, receiver, lost>>

\* A later RESET_STREAM_AT (or RESET_STREAM, r = 0) may only reduce the Reliable Size
\* (section 5.2); the final size and the error code stay.
LowerReset(r) ==
    /\ Live /\ sRel # None /\ ~SenderDone /\ r < sRel
    /\ sRel' = r
    /\ sBuf' = Retain(sBuf, r)
    /\ sCurAcked' = FALSE
    /\ chan' = chan \cup {Reset(r, sFinal)}
    /\ UNCHANGED <<sWritten, sSentHigh, sAcked, sFin, sFinAcked, sFinal, receiver, lost>>

\* First transmission or retransmission of a retained byte. Sending a copy while one is in
\* flight is the same frame set; duplicates arise from retransmitting before the ACK arrives.
Transmit(o) ==
    /\ Live /\ ~SenderDone /\ o \in sBuf /\ Data(o) \notin chan
    /\ chan' = chan \cup {Data(o)}
    /\ sSentHigh' = Max(sSentHigh, o + 1)
    /\ UNCHANGED <<sWritten, sBuf, sAcked, sFin, sFinAcked, sFinal, sRel, sCurAcked,
                   receiver, lost>>

\* The FIN is retransmitted until acknowledged, unless a reset replaced it.
SendFin ==
    /\ Live /\ ~SenderDone /\ sFin /\ ~sFinAcked /\ sRel = None /\ Fin(sFinal) \notin chan
    /\ chan' = chan \cup {Fin(sFinal)}
    /\ UNCHANGED <<sender, receiver, lost>>

\* The frame carrying the current Reliable Size is retransmitted until acknowledged (sections
\* 4 and 5.2).
RetransmitReset ==
    /\ Live /\ ~SenderDone /\ sRel # None /\ ~sCurAcked /\ Reset(sRel, sFinal) \notin chan
    /\ chan' = chan \cup {Reset(sRel, sFinal)}
    /\ UNCHANGED <<sender, receiver, lost>>

\* ACKs. ACK frames repeat ranges, so a lost ACK is the same as a late one: the sender learns
\* an acknowledgement at any time after the receiver got the frame.
AckData(o) ==
    /\ Live /\ o \in rRcvd /\ o \notin sAcked
    /\ sAcked' = sAcked \cup {o}
    /\ sBuf' = sBuf \ {o}
    /\ UNCHANGED <<sWritten, sSentHigh, sFin, sFinAcked, sFinal, sRel, sCurAcked,
                   receiver, chan, lost>>

AckFin ==
    /\ Live /\ rFin /\ sFin /\ ~sFinAcked
    /\ sFinAcked' = TRUE
    /\ UNCHANGED <<sWritten, sSentHigh, sBuf, sAcked, sFin, sFinal, sRel, sCurAcked,
                   receiver, chan, lost>>

\* Only the acknowledgement of the frame carrying the current Reliable Size counts.
AckReset(r) ==
    /\ Live /\ r \in rResets /\ sRel # None /\ r = sRel /\ ~sCurAcked
    /\ sCurAcked' = TRUE
    /\ UNCHANGED <<sWritten, sSentHigh, sBuf, sAcked, sFin, sFinAcked, sFinal, sRel,
                   receiver, chan, lost>>

\* STOP_SENDING (RFC 9000 section 3.5): a stream in "Ready" or "Send" must be reset; with
\* RESET_STREAM_AT the Reliable Size should be zero (draft section 5.4). After a FIN or a
\* reset the sender may reset or lower (ResetAt, LowerReset), but need not. STOP_SENDING is
\* repeated until it takes effect, so its delivery is this one step.
OnStopSending ==
    /\ Live /\ rApp = "stopped" /\ sRel = None /\ ~sFin /\ ~SenderDone
    /\ \E f \in FinalSizes(0) : DoReset(0, f)
    /\ UNCHANGED <<sWritten, sSentHigh, sAcked, sFin, sFinAcked, receiver, lost>>

-----------------------------------------------------------------------------
(* Network.                                                                *)

Lose(m) ==
    /\ Live /\ m \in chan /\ lost < MaxLoss
    /\ chan' = chan \ {m}
    /\ lost' = lost + 1
    /\ UNCHANGED <<sender, receiver>>

-----------------------------------------------------------------------------
(* Receiver.                                                               *)

\* A STREAM frame: a byte at or past a known final size is FINAL_SIZE_ERROR (RFC 9000 section
\* 4.5). Otherwise it is acknowledged, and held for the application if the application still
\* reads and it is below the smallest Reliable Size; bytes past it are discarded.
RecvData(o) ==
    /\ IF rFinal # None /\ o >= rFinal
       THEN /\ rErr' = TRUE
            /\ UNCHANGED <<rRcvd, rBuf>>
       ELSE /\ rRcvd' = rRcvd \cup {o}
            /\ rBuf' = IF rApp = "open" /\ o >= rRead /\ (rRel = None \/ o < rRel)
                       THEN rBuf \cup {o} ELSE rBuf
            /\ UNCHANGED rErr
    /\ UNCHANGED <<rRead, rFinal, rFin, rRel, rResets, rApp>>

RecvFin(n) ==
    /\ IF (rFinal # None /\ n # rFinal) \/ HighRcvd > n
       THEN /\ rErr' = TRUE                                   \* FINAL_SIZE_ERROR
            /\ UNCHANGED <<rFinal, rFin>>
       ELSE /\ rFinal' = n
            /\ rFin' = TRUE
            /\ UNCHANGED rErr
    /\ UNCHANGED <<rRcvd, rBuf, rRead, rRel, rResets, rApp>>

\* Reliable Size above Final Size: FRAME_ENCODING_ERROR (section 4). A changed final size or
\* bytes already past it: FINAL_SIZE_ERROR (section 5.2). Otherwise keep the smallest Reliable
\* Size received, ignoring an increase (section 5.2), and discard held bytes past it.
RecvReset(r, f) ==
    /\ IF r > f \/ (rFinal # None /\ f # rFinal) \/ HighRcvd > f
       THEN /\ rErr' = TRUE
            /\ UNCHANGED <<rBuf, rFinal, rRel, rResets>>
       ELSE LET rel == IF rRel = None THEN r ELSE Min(rRel, r) IN
            /\ rFinal' = f
            /\ rRel' = rel
            /\ rResets' = rResets \cup {r}
            /\ rBuf' = {o \in rBuf : o < rel}
            /\ UNCHANGED rErr
    /\ UNCHANGED <<rRcvd, rRead, rFin, rApp>>

Deliver(m) ==
    /\ Live /\ m \in chan
    /\ chan' = chan \ {m}
    /\ CASE m.k = "data" -> RecvData(m.a)
         [] m.k = "fin" -> RecvFin(m.a)
         [] m.k = "reset" -> RecvReset(m.a, m.b)
    /\ UNCHANGED <<sender, lost>>

\* The application reads the next byte in order.
Read ==
    /\ Live /\ rApp = "open" /\ rRead \in rBuf
    /\ rBuf' = rBuf \ {rRead}
    /\ rRead' = rRead + 1
    /\ UNCHANGED <<sender, rRcvd, rFinal, rFin, rRel, rResets, rApp, rErr, chan, lost>>

\* Clean end of stream: every byte up to the FIN's final size was read.
SignalEof ==
    /\ Live /\ rApp = "open" /\ rFin /\ rRead = rFinal
    /\ rApp' = "eof"
    /\ UNCHANGED <<sender, rRcvd, rBuf, rRead, rFinal, rFin, rRel, rResets, rErr, chan, lost>>

\* The reset reaches the application only after the reliable prefix (draft section 1: "after
\* providing the stream data guaranteed by the Reliable Size, the QUIC implementation signals a
\* stream reset rather than a clean end of the stream").
SignalReset ==
    /\ Live /\ rApp = "open" /\ rRel # None /\ rRead >= rRel
    /\ rApp' = "reset"
    /\ rBuf' = {}
    /\ UNCHANGED <<sender, rRcvd, rRead, rFinal, rFin, rRel, rResets, rErr, chan, lost>>

\* The application stops reading (STOP_SENDING, RFC 9000 section 3.5) and drops held bytes.
StopReading ==
    /\ Live /\ rApp = "open"
    /\ rApp' = "stopped"
    /\ rBuf' = {}
    /\ UNCHANGED <<sender, rRcvd, rRead, rFinal, rFin, rRel, rResets, rErr, chan, lost>>

\* A closed connection, or both directions of the stream finished: no further obligations.
Done ==
    /\ rErr \/ (SenderDone /\ rApp # "open")
    /\ UNCHANGED vars

Next ==
    \/ Write \/ Close \/ SendFin \/ RetransmitReset \/ AckFin \/ OnStopSending
    \/ \E r \in Sizes : ResetAt(r) \/ LowerReset(r) \/ AckReset(r)
    \/ \E o \in Offsets : Transmit(o) \/ AckData(o)
    \/ \E m \in chan : Deliver(m) \/ Lose(m)
    \/ Read \/ SignalEof \/ SignalReset \/ StopReading
    \/ Done

Spec == Init /\ [][Next]_vars

\* Weak fairness for the transport and the reading application only, one condition per kind of
\* step: if some step of that kind stays enabled, some step of that kind is taken. The sending
\* application (Write, Close, ResetAt, LowerReset), StopReading and loss are not fair. Loss is
\* finite (MaxLoss), so weak fairness on delivery suffices; with unbounded loss a frame could be
\* lost every time and delivery would need strong fairness.
Fairness ==
    /\ WF_vars(\E o \in Offsets : Transmit(o))
    /\ WF_vars(\E o \in Offsets : AckData(o))
    /\ WF_vars(\E r \in Sizes : AckReset(r))
    /\ WF_vars(\E m \in chan : Deliver(m))
    /\ WF_vars(SendFin) /\ WF_vars(RetransmitReset) /\ WF_vars(AckFin) /\ WF_vars(OnStopSending)
    /\ WF_vars(Read) /\ WF_vars(SignalEof) /\ WF_vars(SignalReset)

LiveSpec == Spec /\ Fairness

-----------------------------------------------------------------------------
(* Properties.                                                             *)

TypeOK ==
    /\ sWritten \in Sizes /\ sSentHigh \in 0..sWritten
    /\ sBuf \subseteq Offsets /\ sAcked \subseteq Below(sWritten)
    /\ {sFin, sFinAcked, sCurAcked, rFin, rErr} \subseteq BOOLEAN
    /\ sFinal \in Sizes \cup {None} /\ sRel \in Sizes \cup {None}
    /\ rRcvd \subseteq Below(sWritten) /\ rBuf \subseteq rRcvd /\ rRead \in Sizes
    /\ rFinal \in Sizes \cup {None} /\ rRel \in Sizes \cup {None} /\ rResets \subseteq Sizes
    /\ rApp \in {"open", "eof", "reset", "stopped"}
    /\ chan \subseteq Frames /\ lost \in 0..MaxLoss

\* No frame the honest sender sends makes the receiver close the connection: Reliable Size
\* within Final Size, one final size, no byte past it.
NoProtocolError == ~rErr

\* The final size the receiver learned is the sender's, and no byte past it arrived.
FinalSizeAgreed == rFinal # None => rFinal = sFinal /\ HighRcvd <= rFinal

\* The application reads only bytes the sender's application wrote, in order.
ReadOnlyWritten == rRead <= sWritten

\* A clean end of stream only after the sender closed with FIN and every byte was read: a
\* reset never looks like a FIN.
NoPrematureEOF == rApp = "eof" => sFin /\ rRead = sFinal

\* The reset reaches the application only after the reliable prefix of the sender's last
\* resetAt call was read.
PrefixDeliveredBeforeReset == rApp = "reset" => sRel # None /\ rRead >= sRel

\* The receiver only ever lowers its required prefix to a Reliable Size the sender sent.
ReceiverRelSound == rRel # None => sRel # None /\ rRel >= sRel /\ rResets \subseteq sRel..MaxLen

\* Every byte of the sender's current reliable prefix is still obtainable by the receiver: it
\* has it, a copy is in flight, or the sender retains it for retransmission.
PrefixRecoverable ==
    sRel # None => \A o \in Below(sRel) : o \in rRcvd \/ Data(o) \in chan \/ o \in sBuf

\* Every byte the receiver still waits for (below its Reliable Size or, after a FIN, its final
\* size) is obtainable, or a reset lowering the prefix below it is still on its way.
Waiting ==
    IF rApp # "open" THEN {}
    ELSE IF rRel # None THEN {o \in Below(rRel) : o >= rRead /\ o \notin rBuf}
    ELSE IF rFin THEN {o \in Below(rFinal) : o >= rRead /\ o \notin rBuf}
    ELSE {}
Lowering(o) ==
    \/ \E m \in chan : m.k = "reset" /\ m.a <= o
    \/ sRel # None /\ sRel <= o /\ ~sCurAcked /\ ~SenderDone
ReceiverCanFinish ==
    \A o \in Waiting : Data(o) \in chan \/ o \in sBuf \/ Lowering(o)

\* Bounded retained state. The sender keeps only unacknowledged written bytes, after a reset
\* only those below the Reliable Size, and nothing once done. The receiver holds only bytes not
\* yet read below its limit (smallest Reliable Size, else final size), and nothing once the
\* application saw the end, the reset, or stopped.
SenderBounded ==
    /\ sBuf \subseteq Below(sWritten) \ sAcked
    /\ sRel # None => sBuf \subseteq Below(sRel)
    /\ SenderDone => sBuf = {}
RecvLimit == IF rRel # None THEN rRel ELSE IF rFinal # None THEN rFinal ELSE MaxLen
ReceiverBounded ==
    /\ \A o \in rBuf : rRead <= o /\ o < RecvLimit
    /\ rApp # "open" => rBuf = {}

\* Liveness, checked under Fairness only: once the sender closes or resets, or the application
\* stops reading, both sides finish and release all retained state.
EventuallyClosed ==
    (sFin \/ sRel # None \/ rApp = "stopped")
        ~> (SenderDone /\ rApp # "open" /\ sBuf = {} /\ rBuf = {})

\* Expected to be violated (a reachability witness, not a safety property): the sender finished
\* and the application saw the reset after a non-empty prefix shorter than the final size, after
\* a frame was lost, the Reliable Size was lowered (the receiver got a reset frame above the size
\* it kept), and with a duplicate of a byte the receiver already has still in flight.
NoCoverageWitness ==
    ~(/\ rApp = "reset" /\ SenderDone /\ lost > 0
      /\ 0 < rRel /\ rRel < rFinal /\ rRead >= rRel
      /\ \E r \in rResets : r > rRel
      /\ \E o \in rRcvd : Data(o) \in chan)
=============================================================================
